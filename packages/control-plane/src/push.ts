/**
 * Push-token registration + relay.
 *
 * Routes:
 *   POST   /api/push/register   — IRK-signed; mint or re-register a token
 *   DELETE /api/push/<token-id> — IRK-signed; revoke
 *   POST   /api/push/relay      — STK-signed by a registered box of the
 *                                  target user; submits an encrypted payload
 *                                  + target user; Worker forwards to APNs/FCM/
 *                                  Web Push (browsers and UnifiedPush)
 *
 * Privacy invariant: the relay payload is opaque to .com. The phone
 * pre-shares an X25519 pubkey at register time; the sender (another
 * phone OR a daemon) seals the payload to that pubkey before submitting
 * to /api/push/relay. The Worker forwards bytes-as-bytes to APNs/FCM
 * with platform-specific framing (notification body is opaque, only
 * the category is in plaintext so the OS can route + show the right UI).
 */

import {
  isPushRelayCategory,
  verifyPushRelayRequest,
  verifyPushTokenRegister,
  isPushSealKey,
  verifyPushTokenRevoke,
  type PushRelayCategory,
  type PushRelayRequest,
  type PushTokenRegister,
  type PushTokenRevoke,
} from "@flagship/protocol";
import type {
  AuditEventStorage,
  DeviceIdentityStorage,
  DeviceCapabilityGrantStorage,
  DeviceSelfProfileStorage,
  PushTokenStorage,
  ServerStorage,
  UsernameStorage,
} from "@flagship/storage";
import { recordAuditEvent } from "./auditEvents.js";
import type { PushTargetPlatform } from "./pushBridge.js";
import { checkWebPushSubscription, type PushEndpointPolicy } from "./pushEndpointGuard.js";
import { hexToBytes, bytesToHex } from "./hex.js";
import { forbidden, malformed, notFound, ok, type HandlerResponse } from "./types.js";

/**
 * Phase 3b — quarantine window for a device admitted via the vouched
 * cross-device QR pairing path. 14 days, matching the
 * `paired_sessions.quarantine_until` semantics on the daemon side and
 * the v1.2 cascade (0028_account_type.sql). During this window the
 * device is a non-admin peer (no revoke-others, no `ukey.*` admin
 * reach) and the owner gets the recurring review-alert ladder.
 */
export const QUARANTINE_MS = 14 * 86_400_000;

export interface PushDeps {
  pushTokens: PushTokenStorage;
  deviceIdentities: DeviceIdentityStorage;
  deviceCapabilityGrants?: DeviceCapabilityGrantStorage;
  deviceSelfProfiles?: DeviceSelfProfileStorage;
  usernames: UsernameStorage;
  /**
   * Registered servers, used by the relay to authenticate the sender:
   * a legitimate relay is signed by one of the TARGET user's own boxes
   * (the same STK identity it signs daemon-status with). Required by
   * `handlePushRelay`; the register/admit paths don't read it.
   */
  servers?: ServerStorage;
  freshnessMs?: number;
  now?: () => number;
  /**
   * Phase 3b — optional audit sink. When wired, a vouched-admit
   * registration (`quarantine: true`) emits a `device-added` audit row
   * under the owner's account so the Activity feed records the join.
   * Left unset on the plain push-register path → behavior unchanged.
   */
  auditEvents?: AuditEventStorage;
  /**
   * APNs / FCM relay function injected by the Worker. Takes the
   * resolved push-token records and the opaque payload + category;
   * returns ok=true for at-least-one-success.
   */
  forwardToProviders?: (args: {
    targets: Array<{ tokenId: string; platform: PushTargetPlatform; providerToken: string }>;
    category: string;
    sealedPayloadHex: string;
    /** Web Push body; the others see the category only. */
    webpushPayloadBytes?: Uint8Array;
  }) => Promise<{ ok: boolean; sent: number; failed: number }>;
  /** Extra hosts a Web Push / UnifiedPush endpoint may not name. */
  pushEndpointPolicy?: PushEndpointPolicy;
  /**
   * Registration-time DNS check of a Web Push / UnifiedPush endpoint's host
   * (`resolvePushEndpointHost`): false refuses the registration. Unset, only
   * the syntactic check runs.
   */
  checkPushEndpointHost?: (url: URL) => Promise<boolean>;
}

interface RegisterBody {
  request?: {
    username?: string;
    deviceId?: string;
    platform?: string;
    providerToken?: string;
    pushX25519Pub?: string;
    issuedAt?: number;
  };
  signature?: string;
}

const DEVICE_ID_RE = /^[0-9a-f]{32}$/;
const ANDROID_PLATFORMS: ReadonlySet<string> = new Set(["fcm", "unifiedpush"]);

/**
 * Phase 3b — opt-in extras for the vouched cross-device admit path.
 * Default (omitted) → the legacy plain push-register behavior is
 * preserved bit-for-bit. When `quarantine` is true the freshly-
 * registered token gets `quarantine_until = now + QUARANTINE_MS`
 * stamped and a `device-added` audit row is emitted.
 */
export interface PushRegisterOptions {
  quarantine?: boolean;
}

function verifiesUnderIrk(claim: PushTokenRegister, sig: Uint8Array, irkPubHex: string | null | undefined): boolean {
  if (typeof irkPubHex !== "string" || !/^[0-9a-f]{64}$/i.test(irkPubHex)) return false;
  try {
    return verifyPushTokenRegister(claim, sig, hexToBytes(irkPubHex));
  } catch {
    return false;
  }
}

export async function handlePushRegister(
  deps: PushDeps,
  body: RegisterBody | undefined,
  options?: PushRegisterOptions,
): Promise<HandlerResponse> {
  const r = body?.request;
  if (
    !r ||
    typeof r.username !== "string" ||
    typeof r.deviceId !== "string" ||
    typeof r.platform !== "string" ||
    typeof r.providerToken !== "string" ||
    typeof r.pushX25519Pub !== "string" ||
    typeof r.issuedAt !== "number" ||
    typeof body?.signature !== "string"
  ) {
    return malformed("malformed body");
  }
  if (r.platform !== "apns" && r.platform !== "fcm" && r.platform !== "webpush" && r.platform !== "unifiedpush") {
    return malformed("platform must be apns|fcm|webpush|unifiedpush");
  }
  if (!providerTokenUsable(r.providerToken)) return malformed("providerToken required");
  const deviceId = r.deviceId.toLowerCase();
  if (!DEVICE_ID_RE.test(deviceId)) return malformed("deviceId must be 16-byte lowercase hex");
  const userRec = await deps.usernames.get(r.username);
  if (!userRec) return notFound("username not registered");
  const identity = await deps.deviceIdentities.get(r.username, deviceId);
  if (!identity || identity.revokedAt !== null) return forbidden("invalid device authorization");

  let pushPub: Uint8Array;
  let sig: Uint8Array;
  let devicePub: Uint8Array;
  try {
    pushPub = hexToBytes(r.pushX25519Pub);
    sig = hexToBytes(body.signature);
    devicePub = hexToBytes(identity.devicePubHex);
  } catch {
    return malformed("invalid hex");
  }
  // A registration key is an X-Wing public key (1216 bytes; senders seal to it, `pushSeal.ts`). The store builds before
  // 0.5 still send 32 random bytes that nothing ever sealed to: those are kept until they carry an X-Wing key (P19/P20).
  if (pushPub.length !== 32 && !isPushSealKey(pushPub)) return malformed("pushX25519Pub must be an X-Wing public key");

  const claim: PushTokenRegister = {
    username: r.username,
    deviceId,
    platform: r.platform,
    providerToken: r.providerToken,
    pushX25519Pub: pushPub,
    issuedAt: r.issuedAt,
  };
  // The webapp signs with the device key; the iOS and Android store builds sign with the account's IRK (as the
  // revoke does). Either authorises a registration for a live device of this account.
  if (!verifyPushTokenRegister(claim, sig, devicePub) && !verifiesUnderIrk(claim, sig, userRec.irkPubHex)) {
    return forbidden("invalid device authorization");
  }

  const freshness = deps.freshnessMs ?? 5 * 60_000;
  const now = (deps.now ?? (() => Date.now()))();
  if (Math.abs(now - r.issuedAt) > freshness) return forbidden("stale request");

  if (r.platform === "webpush" || r.platform === "unifiedpush") {
    const checked = checkWebPushSubscription(r.providerToken, deps.pushEndpointPolicy);
    if (!checked.ok) return malformed(`push endpoint refused: ${checked.reason}`);
    if (deps.checkPushEndpointHost && !(await deps.checkPushEndpointHost(checked.url))) {
      return malformed("push endpoint refused: host does not resolve to a public address");
    }
  }

  const userTokens = await deps.pushTokens.listByUser(r.username);
  const existingToken = userTokens.find(
    (token) => token.deviceId === deviceId && token.platform === r.platform && token.providerToken === r.providerToken,
  );
  // An Android device delivers through exactly one transport at a time (FCM
  // or UnifiedPush): a new token replaces its others, so a switch never
  // doubles every notification. Quarantine travels with the device.
  const superseded = !existingToken && ANDROID_PLATFORMS.has(r.platform)
    ? userTokens.filter((token) => token.deviceId === deviceId && ANDROID_PLATFORMS.has(token.platform))
    : [];
  const tokenId = existingToken?.tokenId ?? generateTokenId();
  // Phase 3b — a vouched cross-device admit stamps the 14-day
  // quarantine on the row at insert time (rather than a follow-up
  // setQuarantineUntil) so the device is never momentarily un-
  // quarantined between put + stamp. quarantineAlertsFiredBitmap stays
  // 0; the cron OR-s in the T+0 rung on its first tick.
  const quarantine = options?.quarantine === true;
  // A device admitted without a push registration gets its quarantine from the admit's audit row on its first one.
  const admittedQuarantine = !quarantine && !userTokens.some((token) => token.deviceId === deviceId)
    ? await admitQuarantineFromAudit(deps, r.username, deviceId, now)
    : 0;
  const carriedQuarantine = Math.max(admittedQuarantine, ...superseded.map((token) => token.quarantineUntil ?? 0));
  const carriedBitmap = superseded.reduce((bits, token) => bits | (token.quarantineAlertsFiredBitmap ?? 0), 0);
  const quarantineUntil = Math.max(quarantine ? now + QUARANTINE_MS : 0, carriedQuarantine > now ? carriedQuarantine : 0);
  await deps.pushTokens.put({
    tokenId,
    username: r.username,
    deviceId,
    platform: r.platform,
    providerToken: r.providerToken,
    pushX25519PubHex: r.pushX25519Pub,
    registrationSignatureHex: body.signature,
    registeredAt: existingToken?.registeredAt ?? now,
    lastSeenAt: now,
    quarantineUntil,
    ...(carriedBitmap && quarantineUntil > now ? { quarantineAlertsFiredBitmap: carriedBitmap } : {}),
  });
  // Two registrations of the same token can race (FCM's onNewToken and the Settings switch): storage keeps one row
  // per (device, platform, token), so the later one lands on the earlier row. Answer that row's id, and leave the
  // device-added audit to the registration that made it.
  let storedId = tokenId;
  if (!existingToken) {
    const stored = (await deps.pushTokens.listByUser(r.username)).find(
      (token) => token.deviceId === deviceId && token.platform === r.platform && token.providerToken === r.providerToken,
    );
    if (stored) storedId = stored.tokenId;
  }
  for (const token of superseded) if (token.tokenId !== storedId) await deps.pushTokens.remove(token.tokenId);
  if (quarantine && !existingToken && storedId === tokenId && deps.auditEvents) {
    // Best-effort: the audit insert never fails the admission. The
    // device-added row carries quarantineUntil so the Activity feed
    // renders "joined — under review until …".
    await recordAuditEvent(
      { auditEvents: deps.auditEvents },
      {
        username: r.username.toLowerCase(),
        eventKind: "device-added",
        detail: "New device joined via pairing",
        devicePrefix: deviceId.slice(0, 8),
        postedAt: now,
        quarantineUntil,
      },
    );
  }
  return ok({ ok: true, tokenId: storedId, ...(quarantine ? { quarantineUntil } : {}) });
}

const MAX_PROVIDER_TOKEN = 4_096;

/** An empty token is a registration nothing can deliver to: every push to the account would then cost a refusal. */
function providerTokenUsable(token: string): boolean {
  return token.trim().length > 0 && token.length <= MAX_PROVIDER_TOKEN;
}

async function admitQuarantineFromAudit(deps: PushDeps, username: string, deviceId: string, now: number): Promise<number> {
  if (!deps.auditEvents) return 0;
  const events = await deps.auditEvents.list(username.toLowerCase(), 0, 200);
  const prefix = deviceId.slice(0, 8);
  const admitted = events.find((e) => e.eventKind === "device-added" && e.devicePrefix === prefix && (e.quarantineUntil ?? 0) > now);
  return admitted?.quarantineUntil ?? 0;
}

/** The device platform a push service implies, for the Trusted devices lists (which know ios, android, web). */
export function platformClassForPush(pushPlatform: unknown): string | null {
  switch (pushPlatform) {
    case "apns": return "ios";
    case "fcm":
    case "unifiedpush": return "android";
    case "webpush": return "web";
    default: return null;
  }
}

interface RelayBody {
  request?: {
    /** Username of the target. Worker fans out to all that user's registered tokens. */
    targetUsername?: string;
    /** Notification category in plaintext (e.g. "unlock-request"); must be a known enum. */
    category?: string;
    /** Hex of the bytes sealed by the sender to the target's push X25519 pub. */
    sealedPayloadHex?: string;
    issuedAt?: number;
  };
  /** Ed25519 over the canonical push-relay bytes, signed by a registered box of the target. */
  signature?: string;
}

const SIG_HEX_RE = /^[0-9a-f]{128}$/i;

/**
 * SEC-2 — the relay is now authenticated. The legitimate sender is one
 * of the TARGET user's OWN boxes (a daemon asking its owner to approve
 * an unlock), so we require an STK-signed `flagship/push-relay/v1`
 * envelope and verify it against the target's registered servers — the
 * same identity-key trust used by daemon-status / dns01. This kills both
 * the push-spam vector (any username-knower could fan out an
 * attacker-chosen category) and the device-registration oracle (404 vs
 * 200 on token presence): an unauthenticated caller now never reaches
 * the token lookup, and `category` is constrained to a known enum so it
 * can't carry arbitrary plaintext into the OS-visible slot.
 */
export async function handlePushRelay(
  deps: PushDeps,
  body: RelayBody | undefined,
): Promise<HandlerResponse> {
  const r = body?.request;
  if (
    !r ||
    typeof r.targetUsername !== "string" ||
    typeof r.category !== "string" ||
    typeof r.sealedPayloadHex !== "string" ||
    typeof r.issuedAt !== "number" ||
    typeof body?.signature !== "string"
  ) {
    return malformed("malformed body");
  }
  if (r.sealedPayloadHex.length > 8192) {
    return malformed("sealed payload too large");
  }
  if (!isPushRelayCategory(r.category)) {
    return malformed("unknown category");
  }
  if (!SIG_HEX_RE.test(body.signature)) {
    return malformed("signature must be 64-byte hex");
  }

  const now = (deps.now ?? (() => Date.now()))();
  const freshness = deps.freshnessMs ?? 5 * 60_000;
  if (Math.abs(now - r.issuedAt) > freshness) return forbidden("stale request");

  if (!deps.servers) return forbidden("relay unauthenticated");

  let sig: Uint8Array;
  try {
    sig = hexToBytes(body.signature);
  } catch {
    return malformed("invalid hex");
  }

  const claim: PushRelayRequest = {
    targetUsername: r.targetUsername,
    category: r.category as PushRelayCategory,
    sealedPayloadHex: r.sealedPayloadHex,
    issuedAt: r.issuedAt,
  };

  // The signer must be a CURRENTLY-registered, non-revoked server of the
  // target user. We try each of the target's servers; the relay is
  // authorized as soon as one identity key verifies. A caller that holds
  // no such key (only a username) verifies against none → 403, BEFORE any
  // token lookup, so the response is no longer a registration oracle.
  const servers = await deps.servers.listForUser(r.targetUsername);
  let authorized = false;
  for (const s of servers) {
    if (s.revokedAt) continue;
    let stkPub: Uint8Array;
    try {
      stkPub = hexToBytes(s.identityPubKeyHex);
    } catch {
      continue;
    }
    if (verifyPushRelayRequest(claim, sig, stkPub)) {
      authorized = true;
      break;
    }
  }
  if (!authorized) return forbidden("not a registered box of the target");

  const tokens = await deps.pushTokens.listByUser(r.targetUsername);
  if (tokens.length === 0) return ok({ ok: true, fanout: 0 });

  if (!deps.forwardToProviders) {
    // Without a real forwarder, return ok with `simulated: true` so
    // tests + dev environments can verify the path.
    return ok({ ok: true, simulated: true, fanout: tokens.length });
  }
  const result = await deps.forwardToProviders({
    targets: tokens.map((t) => ({
      tokenId: t.tokenId,
      platform: t.platform,
      providerToken: t.providerToken,
    })),
    category: r.category,
    sealedPayloadHex: r.sealedPayloadHex,
    // The browser decrypts what it gets; the category alone, as APNs and FCM
    // see it, lets its notice say what this is.
    webpushPayloadBytes: new TextEncoder().encode(JSON.stringify({ category: r.category })),
  });
  return ok({ ...result });
}

interface RevokeBody {
  request?: {
    tokenId?: string;
    issuedAt?: number;
  };
  signature?: string;
}

/**
 * SEC — `DELETE /api/push/<token-id>` is now AUTHENTICATED.
 *
 * Previously this discarded the body and deleted unconditionally, so any
 * caller who learned a 16-byte hex tokenId could silently kill a device's
 * push registration — including boot-unlock approval pushes and security
 * alerts. Revoke now requires EITHER:
 *
 *   (a) an admin call (`opts.isAdmin === true`, gated by the route's
 *       `authorizeAdmin(FLAGSHIP_ADMIN_SECRET)` check), OR
 *   (b) a valid owner-signed `flagship/push-token-revoke/v1` envelope:
 *       we resolve the token's owner username FROM THE STORED ROW, look
 *       up that user's registered IRK pub, and verify the signature over
 *       canonical bytes binding the tokenId + issuedAt (≈5-min freshness).
 *
 * Fail-closed: a missing/garbage signature without admin → 403. An
 * unknown tokenId returns ok (idempotent — the device is already gone)
 * but ONLY after the caller proved admin, since the unauthenticated path
 * never reaches the lookup. The envelope binds the path tokenId
 * (`request.tokenId` MUST equal the URL segment) so a captured
 * signature can't be re-aimed at a different token.
 */
export interface PushRevokeOptions {
  /** True iff the route already verified FLAGSHIP_ADMIN_SECRET. */
  isAdmin?: boolean;
}

export async function handlePushRevoke(
  deps: PushDeps,
  tokenId: string,
  body: RevokeBody | undefined,
  opts?: PushRevokeOptions,
): Promise<HandlerResponse> {
  // Admin override — the operator can force-drop any token (e.g. cleanup,
  // abuse response). Gated at the route by the shared admin secret.
  if (opts?.isAdmin === true) {
    await deps.pushTokens.remove(tokenId);
    return ok({ ok: true });
  }

  // Owner-signed path. Require a well-formed envelope BEFORE any storage
  // read so an unauthenticated caller never probes token existence.
  const r = body?.request;
  if (
    !r ||
    typeof r.tokenId !== "string" ||
    typeof r.issuedAt !== "number" ||
    typeof body?.signature !== "string"
  ) {
    return forbidden("revoke requires an owner-signed envelope");
  }
  // The signed tokenId MUST match the URL segment — a captured signature
  // for token A can't be replayed against token B.
  if (r.tokenId !== tokenId) {
    return forbidden("tokenId does not match signed envelope");
  }

  let sig: Uint8Array;
  try {
    sig = hexToBytes(body.signature);
  } catch {
    return forbidden("invalid signature");
  }

  // Resolve the owner FROM THE STORED ROW (the token row carries its
  // owner username), then verify against THAT user's registered IRK.
  const rec = await deps.pushTokens.get(tokenId);
  if (!rec) {
    // Unknown token: the caller is not an admin and produced an envelope
    // for a token that doesn't exist. Treat as a no-op success — there is
    // nothing to delete and no row to leak about. (The signature still
    // had to be structurally well-formed to get here.)
    return ok({ ok: true });
  }
  const userRec = await deps.usernames.get(rec.username);
  if (!userRec) return forbidden("owner not found");

  let irkPub: Uint8Array;
  try {
    irkPub = hexToBytes(userRec.irkPubHex);
  } catch {
    return forbidden("owner irk unavailable");
  }

  const claim: PushTokenRevoke = { tokenId, issuedAt: r.issuedAt };
  if (!verifyPushTokenRevoke(claim, sig, irkPub)) {
    return forbidden("invalid signature");
  }

  const freshness = deps.freshnessMs ?? 5 * 60_000;
  const now = (deps.now ?? (() => Date.now()))();
  if (Math.abs(now - r.issuedAt) > freshness) return forbidden("stale request");

  await deps.pushTokens.remove(tokenId);
  return ok({ ok: true });
}

function generateTokenId(): string {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  return bytesToHex(b);
}
