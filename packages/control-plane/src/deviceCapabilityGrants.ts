/**
 * v2 device-addressing — public + per-device handlers (S3.3).
 *
 * Two pure handlers (mint / revoke) for the
 * `device_capability_grants` table, plus the `requireDeviceScope`
 * helper every downstream "is this device allowed to do X?" call site
 * is meant to consume.
 *
 * Wire contract:
 *   POST /api/users/:u/device-grants          → handleMintDeviceGrant
 *   POST /api/users/:u/device-grants/revoke   → handleRevokeDeviceGrant
 *
 * `requireDeviceScope` answers the central question every
 * privileged-op call site needs:
 *   "given this signer pubkey + this user + this requested scope,
 *    is the operation allowed?"
 *
 * It returns a discriminated `{ ok: true } | { ok: false; reason }` so
 * the caller can fold the reason into its own 403 message without this
 * file knowing the response shape. The user-IRK fast path (legacy
 * single-IRK accounts) is checked first; only when the signer is NOT
 * the user IRK do we walk the device_capability_grants table. See
 * docs/v2-device-addressing-and-real-ticket.md §3.2 for the chain.
 */

import { selectCurrentBindings } from "./accountPqTrust.js";
import {
  DEVICE_SCOPES,
  isSensitiveScope,
  RELAY_LOG_GRANT_ID,
  REVOCATION_LIST_MAX_IDS,
  signDeviceRevocationList,
  verifyDeviceCapabilityGrant,
  verifyDeviceCapabilityGrantFast,
  verifyRevokeDeviceCapabilityGrant,
  type DeviceCapabilityGrant,
  type DeviceScope,
  type RevokeDeviceCapabilityGrant,
  type RevokeDeviceCapabilityGrantReason,
} from "@flagship/protocol";
import type {
  AuditEventStorage,
  DeviceCapabilityGrantRecord,
  DeviceCapabilityGrantStorage,
  DeviceIdentityStorage,
  PqTrustStorage,
  PushTokenRecord,
  PushTokenStorage,
  UsernameRecord,
  UsernameStorage,
} from "@flagship/storage";
import { HEX64, HEX128, hexToBytes, bytesToHex } from "./hex.js";
import type { CaIssuer } from "./pubkeyCert.js";
import { dropVoiciCallKeysOfRevokedDevices } from "./voiciCallKeyCleanup.js";
import type { VoiciCallStorage } from "@flagship/storage";
import {
  conflict,
  forbidden,
  malformed,
  notFound,
  ok,
  type HandlerResponseWithHeaders,
} from "./types.js";
import { badEd25519Key } from "./edKey.js";
import { authorizeSensitiveComOp } from "./adminAuthorityGate.js";
import { recordAuditEvent } from "./auditEvents.js";

export interface DeviceCapabilityGrantsDeps {
  storage: DeviceCapabilityGrantStorage;
  identities: DeviceIdentityStorage;
  usernames: UsernameStorage;
  /**
   * Architecture v2: when present, the list carries each grant's `device` key binding and the
   * account's `account-irk` / `admin-root` bindings (current keys only; the box verifies them).
   */
  pqTrust?: PqTrustStorage;
  /**
   * The CA operational key: when present, the list also carries `revocationList`, `.com`'s signed
   * list of the account's revoked grants (deviceRevocationList.ts) that keyd needs, fresh, to sign
   * master. The doorbell's digest reads the list without it, so its stamp stays stable.
   */
  ca?: CaIssuer;
  /** voi.ci calls: a revoked device's call-key binding is dropped (dropVoiciCallKeysOfRevokedDevices). */
  callKeys?: Pick<VoiciCallStorage, "deleteCallKeyForDevice">;
  /**
   * A device that registers itself with the account key alone (a key-file sign-in or cloud recovery's instant path)
   * is told to the account's other devices: an Activity row and, when wired, a content-free push.
   */
  auditEvents?: AuditEventStorage;
  pushTokens?: Pick<PushTokenStorage, "listByUser">;
  notifyDeviceSignedIn?: (targets: PushTokenRecord[]) => Promise<void>;
  now?: () => number;
}

// ──────────────────────────────────────────────────────────────────────
// Body shapes (mirrors the on-the-wire JSON the phone / CLI POSTs)
// ──────────────────────────────────────────────────────────────────────

interface MintBody {
  grant?: {
    grantId?: string;
    username?: string;
    deviceId?: string;
    devicePubKey?: string;
    scopes?: unknown;
    issuedAt?: number;
    expiresAt?: number;
  };
  signature?: string;
}

interface RevokeBody {
  request?: {
    grantId?: string;
    username?: string;
    reason?: string;
    issuedAt?: number;
  };
  signature?: string;
}

const VALID_SCOPES = new Set<string>(DEVICE_SCOPES);
const VALID_REVOKE_REASONS: ReadonlySet<RevokeDeviceCapabilityGrantReason> =
  new Set<RevokeDeviceCapabilityGrantReason>([
    "lost",
    "stolen",
    "decommissioned",
    "replaced",
  ]);

/**
 * What a device added by another device gets unless it is promoted to admin
 * (packages/protocol/test-vectors/device-pairing `memberScopes`). Every app
 * signs such a grant with the account key (IRK), which every device of the
 * account can derive, so on an account that pins an admin root the account
 * key may hand out these scopes and no others: anything more is the admin
 * root's to grant.
 */
export const MEMBER_DEVICE_SCOPES: ReadonlySet<DeviceScope> = new Set<DeviceScope>([
  "browse",
  "install-service",
  "vibe-code",
  "view-directory",
]);

export const ADMIN_KEY_REQUIRED_CODE = "admin-key-required";

/**
 * True when an account-key-signed grant may not carry `scopes`: the account
 * pins an admin root, is not a demo account, and a scope is beyond a member's.
 */
export function accountKeyScopesRefused(
  userRec: Pick<UsernameRecord, "adminRootPubHex" | "isDemo">,
  scopes: readonly string[],
): boolean {
  if (!userRec.adminRootPubHex || userRec.isDemo) return false;
  return scopes.some((s) => !MEMBER_DEVICE_SCOPES.has(s as DeviceScope));
}

export function parseScopes(raw: unknown): DeviceScope[] | null {
  if (!Array.isArray(raw)) return null;
  const out: DeviceScope[] = [];
  for (const s of raw) {
    if (typeof s !== "string" || !VALID_SCOPES.has(s)) return null;
    out.push(s as DeviceScope);
  }
  return out;
}

// ──────────────────────────────────────────────────────────────────────
// POST /api/users/:u/device-grants
// ──────────────────────────────────────────────────────────────────────

export async function handleMintDeviceGrant(
  deps: DeviceCapabilityGrantsDeps,
  body: MintBody | undefined,
): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? (() => Date.now()))();
  const g = body?.grant;
  if (
    !g ||
    typeof g.grantId !== "string" ||
    g.grantId.length === 0 ||
    typeof g.username !== "string" ||
    g.username.length === 0 ||
    typeof g.deviceId !== "string" ||
    typeof g.devicePubKey !== "string" ||
    !HEX64.test(g.devicePubKey) ||
    typeof g.issuedAt !== "number" ||
    typeof g.expiresAt !== "number" ||
    typeof body?.signature !== "string" ||
    !HEX128.test(body.signature)
  ) {
    return malformed("malformed body");
  }
  const badDeviceKey = badEd25519Key(g.devicePubKey);
  if (badDeviceKey) return badDeviceKey;
  // The relay log carries a revocation only for an id of this shape (hex digits and dashes, as the apps' UUIDs): a
  // grant it could not carry would never be revoked on the relays (security review 2026-11-02).
  if (!RELAY_LOG_GRANT_ID.test(g.grantId.toLowerCase())) {
    return malformed("grantId must be a UUID or hex (hex digits and dashes, at most 64)");
  }
  const scopes = parseScopes(g.scopes);
  if (!scopes || scopes.length === 0) {
    return malformed("scopes must be a non-empty array of known DeviceScope strings");
  }

  const usernameNorm = g.username.toLowerCase();
  const userRec = await deps.usernames.get(usernameNorm);
  if (!userRec) return notFound("username not registered");

  // Slice D §3.3 — the grant-signer discriminator, GATED by the clean-slate
  // transition. When the account has pinned an ADMIN MASTER ROOT, an
  // `admin`-scope (SENSITIVE) grant MUST be signed by that admin root (not the
  // membership IRK — otherwise a UMK holder or a compromised `.com` could forge
  // admin authority); it is verified under `admin_root_pub_hex` and stamped
  // `signer_root='admin-root'`. A legacy account with NO admin root keeps the
  // pre-D behavior unchanged (IRK-verified, stamped `'membership'`) so existing
  // flows don't break — the authority split only exists once a root is pinned.
  const wantsSensitive = scopes.some((s) => isSensitiveScope(s));
  const useAdminRoot = wantsSensitive && userRec.adminRootPubHex != null;
  const signerRoot: "membership" | "admin-root" = useAdminRoot ? "admin-root" : "membership";
  const authorityHex = useAdminRoot ? userRec.adminRootPubHex! : userRec.irkPubHex;

  if (signerRoot === "membership" && accountKeyScopesRefused(userRec, scopes)) {
    return {
      status: 403,
      body: { error: "these scopes need the admin root", code: ADMIN_KEY_REQUIRED_CODE },
    };
  }

  let authorityPub: Uint8Array;
  let devicePub: Uint8Array;
  let sig: Uint8Array;
  try {
    authorityPub = hexToBytes(authorityHex);
    devicePub = hexToBytes(g.devicePubKey);
    sig = hexToBytes(body.signature);
  } catch {
    return malformed("invalid hex");
  }

  const grant: DeviceCapabilityGrant = {
    grantId: g.grantId,
    username: usernameNorm,
    deviceId: g.deviceId,
    devicePubKey: devicePub,
    scopes,
    issuedAt: g.issuedAt,
    expiresAt: g.expiresAt,
  };

  // The protocol's verify rejects malformed envelopes (bad label, '|',
  // out-of-range expiry) by throwing inside the canonical-bytes pass;
  // the public `verifyDeviceCapabilityGrant` catches that into `false`.
  // We surface a single 403 either way (the caller doesn't get to
  // distinguish "bad signature" from "bad envelope"). An `admin`-scope grant
  // is verified under the ADMIN MASTER ROOT here (§3.3).
  if (!verifyDeviceCapabilityGrant(grant, sig, authorityPub)) {
    return forbidden("invalid signature");
  }

  if (grant.expiresAt <= now) return malformed("grant already expired");

  const devicePubHex = bytesToHex(devicePub).toLowerCase();
  const identity = await deps.identities.get(usernameNorm, grant.deviceId);
  // The account key signs and `.com` never held this device: it added itself with the key (a key file or cloud
  // recovery). Every other admission is vouched for (Add a device, an admin root grant) or keeps a known device.
  const selfAdded = !identity && signerRoot === "membership";
  if (identity) {
    if (identity.revokedAt !== null || identity.devicePubHex !== devicePubHex) {
      return forbidden("invalid device identity");
    }
  } else {
    const bound = await deps.identities.put({
      accountId: usernameNorm,
      deviceId: grant.deviceId,
      devicePubHex,
      platformClass: null,
      createdAt: now,
      lastSeenAt: now,
      revokedAt: null,
    });
    if (!bound.ok) return conflict(bound.reason);
  }

  // The admin root replacing a device's grant for the SAME device key retires the old one first: an account rename
  // moves the active grant to the new name, where its signed bytes still name the old one, and the apps then mint a
  // replacement before revoking it. Without this, one-active-grant-per-device (idx_dcg_username_device_active)
  // refuses the replacement (live gym, choose-name, 2026-11-23). Only the admin root, only the same key: a member
  // grant for a device that already has one is still refused, and a different key never gets this far.
  if (signerRoot === "admin-root") {
    const prior = await deps.storage.getActiveForUserDevice(usernameNorm, grant.deviceId);
    if (prior && prior.grantId !== grant.grantId && prior.devicePubHex.toLowerCase() === devicePubHex) {
      await deps.storage.revoke(prior.grantId, now);
    }
  }

  const putResult = await deps.storage.put({
    grantId: grant.grantId,
    username: usernameNorm,
    deviceId: grant.deviceId,
    devicePubHex,
    scopesJson: JSON.stringify(scopes),
    issuedAt: grant.issuedAt,
    expiresAt: grant.expiresAt,
    signatureHex: bytesToHex(sig),
    revokedAt: null,
    signerRoot,
  });
  if (!putResult.ok) {
    return conflict(putResult.reason);
  }
  if (selfAdded) await alertDeviceSignedIn(deps, usernameNorm, grant.deviceId, now);

  return ok({
    ok: true,
    grantId: grant.grantId,
    username: usernameNorm,
    deviceId: grant.deviceId,
    devicePubKey: bytesToHex(devicePub).toLowerCase(),
    scopes,
    issuedAt: grant.issuedAt,
    expiresAt: grant.expiresAt,
  });
}

/**
 * A new device signed in with the account key: the Activity row every device reads, and a content-free push to the
 * account's other devices (the new one has no push token yet; its own id is left out all the same). Best effort: the
 * device is admitted either way, and a failed alert never refuses it.
 */
async function alertDeviceSignedIn(
  deps: DeviceCapabilityGrantsDeps,
  username: string,
  deviceId: string,
  now: number,
): Promise<void> {
  const id = deviceId.toLowerCase();
  if (deps.auditEvents) {
    try {
      await recordAuditEvent(
        { auditEvents: deps.auditEvents },
        {
          username,
          eventKind: "device-signed-in",
          // The apps show the kind in the device's language; the row names no device beyond its id prefix.
          detail: "",
          devicePrefix: id.slice(0, 8),
          postedAt: now,
        },
      );
    } catch {
      // The grant stands; the row is lost.
    }
  }
  if (!deps.pushTokens || !deps.notifyDeviceSignedIn) return;
  try {
    const targets = (await deps.pushTokens.listByUser(username)).filter((t) => t.deviceId.toLowerCase() !== id);
    if (targets.length > 0) await deps.notifyDeviceSignedIn(targets);
  } catch {
    // A push that fails changes nothing: the Activity row stays.
  }
}

// ──────────────────────────────────────────────────────────────────────
// POST /api/users/:u/device-grants/revoke
// ──────────────────────────────────────────────────────────────────────

// NOTE (task #39): revoking a grant is now operationally meaningful —
// `serverRevocation.ts` authorizes the device-signed server-revoke path
// via `requireDeviceScope`, which re-checks `revokedAt` (and expiry) on
// every call. Flipping a grant's `revokedAt` here therefore immediately
// stops that device from revoking servers. The pinning test in
// `deviceCapabilityGrants.test.ts` ("requireDeviceScope production
// consumers") asserts the EXACT known-consumer set, so a NEW
// grant-accepting handler still fails the pin and forces the author to
// either prove the revocation path is covered or consciously update the
// list.
function existingGrantIsAdmin(rec: DeviceCapabilityGrantRecord): boolean {
  try {
    const scopes: unknown = JSON.parse(rec.scopesJson);
    return !Array.isArray(scopes) || scopes.includes("admin");
  } catch {
    return true;
  }
}

export async function handleRevokeDeviceGrant(
  deps: DeviceCapabilityGrantsDeps,
  body: RevokeBody | undefined,
): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? (() => Date.now()))();
  const r = body?.request;
  if (
    !r ||
    typeof r.grantId !== "string" ||
    r.grantId.length === 0 ||
    typeof r.username !== "string" ||
    r.username.length === 0 ||
    typeof r.reason !== "string" ||
    !VALID_REVOKE_REASONS.has(r.reason as RevokeDeviceCapabilityGrantReason) ||
    typeof r.issuedAt !== "number" ||
    typeof body?.signature !== "string" ||
    !HEX128.test(body.signature)
  ) {
    return malformed("malformed body");
  }

  const usernameNorm = r.username.toLowerCase();
  const userRec = await deps.usernames.get(usernameNorm);
  if (!userRec) return notFound("username not registered");

  const existing = await deps.storage.get(r.grantId);
  if (!existing) return notFound("unknown grantId");
  if (existing.username.toLowerCase() !== usernameNorm) {
    return malformed("username does not match grant");
  }

  let irkPub: Uint8Array;
  let sig: Uint8Array;
  try {
    irkPub = hexToBytes(userRec.irkPubHex);
    sig = hexToBytes(body.signature);
  } catch {
    return malformed("invalid hex");
  }

  const envelope: RevokeDeviceCapabilityGrant = {
    grantId: r.grantId,
    username: usernameNorm,
    reason: r.reason as RevokeDeviceCapabilityGrantReason,
    issuedAt: r.issuedAt,
  };
  // The admin root may revoke any grant; the account key, see below.
  let byAdminRoot = false;
  if (!verifyRevokeDeviceCapabilityGrant(envelope, sig, irkPub)) {
    try {
      byAdminRoot = !!userRec.adminRootPubHex &&
        verifyRevokeDeviceCapabilityGrant(envelope, sig, hexToBytes(userRec.adminRootPubHex));
    } catch {
      byAdminRoot = false;
    }
    if (!byAdminRoot) {
      // An admin promoted by grant revokes with its own key, but never a grant that carries `admin`: who the
      // admins are changes only under the bare root (docs/account-key-rotation.md "Bare admin root only").
      const byAdminGrant = !!userRec.adminRootPubHex && !existingGrantIsAdmin(existing) &&
        (await authorizeSensitiveComOp(
          { grants: deps.storage, now: () => now },
          { username: usernameNorm, userRec, verifyWith: (pub) => pub !== userRec.adminRootPubHex!.toLowerCase() &&
            verifyRevokeDeviceCapabilityGrant(envelope, sig, hexToBytes(pub)) },
        )).ok;
      if (!byAdminGrant) return forbidden("invalid signature");
      byAdminRoot = true;
    }
  }

  if (existing.revokedAt !== null) {
    return ok({ ok: true, grantId: r.grantId, revokedAt: existing.revokedAt });
  }

  // The account key signs this revoke, and every device can derive it: on an account that pins an admin root it
  // does not take an admin-root grant away. The apps' rename revokes the old grant only after the admin root minted
  // its replacement, which retires the old one first, so that revoke is answered above.
  if (!byAdminRoot && existing.signerRoot === "admin-root" && userRec.adminRootPubHex && !userRec.isDemo) {
    return {
      status: 403,
      body: { error: "revoking an admin grant needs the admin root", code: ADMIN_KEY_REQUIRED_CODE },
    };
  }

  await deps.storage.revoke(r.grantId, now);
  await dropVoiciCallKeysOfRevokedDevices({ grants: deps.storage, callKeys: deps.callKeys }, usernameNorm, [existing.deviceId]);
  return ok({ ok: true, grantId: r.grantId, revokedAt: now });
}

// ──────────────────────────────────────────────────────────────────────
// requireDeviceScope
// ──────────────────────────────────────────────────────────────────────

/**
 * Authoritative "may signer do operation X under username U?" check.
 *
 * Three branches:
 *   1. signerPubHex == user's IRK pub → allow (legacy single-IRK).
 *   2. signerPubHex matches an ACTIVE DeviceCapabilityGrant for U →
 *      re-verify the grant's signature, check expiry + scope coverage.
 *   3. otherwise → deny.
 *
 * The signature re-verification is defense-in-depth: the row was
 * already verified at mint time, but D1 corruption / a stale read /
 * a future migration drift would leave a record that doesn't actually
 * verify under the user's IRK. We re-verify so a downstream "this
 * device has install-service" never trusts a row whose canonical-bytes
 * shape doesn't match its stored signature.
 *
 * `reason` strings are deliberately specific — callers fold them into
 * their own 403 messages. They're NOT a security oracle: every failure
 * branch logs a single audit event with the original signerPubHex +
 * scope, so a curious attacker can't enumerate the state space by
 * watching message variants.
 */
export async function requireDeviceScope(
  deps: DeviceCapabilityGrantsDeps,
  signerPubHex: string,
  username: string,
  scope: DeviceScope,
): Promise<{ ok: true } | { ok: false; reason: string }> {
  const now = (deps.now ?? (() => Date.now()))();
  const userNorm = username.toLowerCase();
  const userRec = await deps.usernames.get(userNorm);
  if (!userRec) return { ok: false, reason: "username not registered" };

  // Look up the most-recent ACTIVE grant for this device pubkey. The
  // storage layer's getByDevicePub returns at most one row (the most-
  // recent active match); a re-labeled device that still has an old
  // revoked row never surfaces here.
  const grantRec = await deps.storage.getByDevicePub(signerPubHex.toLowerCase());
  if (!grantRec) return { ok: false, reason: "no active device grant" };
  if (grantRec.revokedAt !== null) return { ok: false, reason: "no active device grant" };
  const identity = await deps.identities.get(userNorm, grantRec.deviceId);
  if (!identity || identity.revokedAt !== null || identity.devicePubHex !== grantRec.devicePubHex.toLowerCase()) {
    return { ok: false, reason: "device identity inactive" };
  }

  if (grantRec.username.toLowerCase() !== userNorm) {
    return { ok: false, reason: "username mismatch" };
  }

  if (now >= grantRec.expiresAt) {
    return { ok: false, reason: "grant expired" };
  }

  // Defense-in-depth: re-verify the stored signature under the user's
  // IRK. The mint path already did this; we do it again here because
  // every privileged operation flows through here and the row could
  // have been corrupted / mis-migrated in storage since.
  let irkPub: Uint8Array;
  let devicePub: Uint8Array;
  let sig: Uint8Array;
  let scopes: DeviceScope[] | null;
  try {
    irkPub = hexToBytes(userRec.irkPubHex);
    devicePub = hexToBytes(grantRec.devicePubHex);
    sig = hexToBytes(grantRec.signatureHex);
    scopes = parseScopes(JSON.parse(grantRec.scopesJson));
  } catch {
    return { ok: false, reason: "grant row corrupted" };
  }
  if (!scopes) return { ok: false, reason: "grant row corrupted" };

  const grant: DeviceCapabilityGrant = {
    grantId: grantRec.grantId,
    username: grantRec.username,
    deviceId: grantRec.deviceId,
    devicePubKey: devicePub,
    scopes,
    issuedAt: grantRec.issuedAt,
    expiresAt: grantRec.expiresAt,
  };
  if (!(await verifyDeviceCapabilityGrantFast(grant, sig, irkPub))) {
    return { ok: false, reason: "grant signature failed verification" };
  }

  if (!scopes.includes(scope)) {
    return { ok: false, reason: `missing scope: ${scope}` };
  }
  // The grant verified under the account key: beyond a member's scopes it
  // carries no authority on an account whose admin root grants those.
  if (accountKeyScopesRefused(userRec, [scope])) {
    return { ok: false, reason: `scope needs the admin root: ${scope}` };
  }

  return { ok: true };
}

export const _internalParseScopes = parseScopes;

// ──────────────────────────────────────────────────────────────────────
// GET /api/users/:u/device-grants (account read token)
// ──────────────────────────────────────────────────────────────────────

/**
 * The account's active device grants, signatures included, for the account's
 * own servers (docs/service-access-gating.md, "Account members"): a box
 * verifies every grant itself under the keys it pins (admin root, owner IRK)
 * and learns which devices are admins, so `.com` can drop a device from this
 * list but never add or promote one. Device ids and public keys only; names
 * stay sealed in the account directory. The route requires the account read
 * token (a box mints it with its STK).
 */
export async function handleListAccountDeviceGrants(
  deps: DeviceCapabilityGrantsDeps,
  username: string,
): Promise<HandlerResponseWithHeaders> {
  const userNorm = username.toLowerCase();
  const userRec = await deps.usernames.get(userNorm);
  if (!userRec) return notFound("username not registered");
  // The bindings read joins the same batch: D1 picks the live devices inside the statement.
  const [grants, devices, pqRows] = await Promise.all([
    deps.storage.listForUser(userNorm),
    deps.identities.listForAccount(userNorm),
    deps.pqTrust ? deps.pqTrust.listAccountBindings(userNorm) : Promise.resolve(null),
  ]);
  const live = new Map(
    devices.filter((d) => d.revokedAt === null).map((d) => [d.deviceId, d.devicePubHex.toLowerCase()] as const),
  );
  const pq = pqRows ? selectCurrentBindings(pqRows, userRec, live) : null;
  const out: Array<Record<string, unknown>> = [];
  for (const g of grants) {
    if (g.revokedAt !== null || live.get(g.deviceId) !== g.devicePubHex.toLowerCase()) continue;
    let scopes: DeviceScope[] | null;
    try {
      scopes = parseScopes(JSON.parse(g.scopesJson));
    } catch {
      scopes = null;
    }
    if (!scopes) continue;
    out.push({
      grantId: g.grantId,
      username: g.username,
      deviceId: g.deviceId,
      devicePubHex: g.devicePubHex.toLowerCase(),
      scopes,
      issuedAt: g.issuedAt,
      expiresAt: g.expiresAt,
      signatureHex: g.signatureHex.toLowerCase(),
      signerRoot: g.signerRoot,
      ...(pq?.devices.get(g.deviceId) ? { pqKeyBinding: pq.devices.get(g.deviceId) } : {}),
      ...(g.pqSignatureJson ? { pqSignature: parseJsonOrNull(g.pqSignatureJson) } : {}),
    });
  }
  const pqBody = pq ? { pqKeyBindings: { accountIrk: pq.accountIrk, adminRoot: pq.adminRoot } } : {};
  // Every grant that no longer counts: revoked, or for a device that is gone or holds another key.
  const listBody = deps.ca && /^[0-9a-f]{64}$/.test(userRec.irkPubHex.toLowerCase())
    ? {
        revocationList: signDeviceRevocationList(
          {
            irkPubHex: userRec.irkPubHex.toLowerCase(),
            issuedAt: (deps.now ?? Date.now)(),
            grantIds: grants
              .filter((g) => g.revokedAt !== null || live.get(g.deviceId) !== g.devicePubHex.toLowerCase())
              .sort((a, b) => b.issuedAt - a.issuedAt)
              .map((g) => g.grantId)
              .filter((id) => /^[0-9a-zA-Z-]{8,64}$/.test(id))
              .slice(0, REVOCATION_LIST_MAX_IDS),
          },
          deps.ca.keypair.privateKey,
        ),
      }
    : {};
  return ok({ username: userNorm, grants: out, ...pqBody, ...listBody }, { "cache-control": "private, no-store" });
}

function parseJsonOrNull(s: string): unknown {
  try {
    return JSON.parse(s);
  } catch {
    return null;
  }
}

/**
 * A grant's hybrid companion as a client sends it (`{ suite, signature }`, pq-suites.md §20), as
 * the JSON `.com` stores and relays; boxes verify it. `undefined` when none was sent, `null` when
 * the field is not that shape.
 */
export function grantPqSignatureJson(raw: unknown): string | undefined | null {
  if (raw === undefined || raw === null) return undefined;
  const o = raw as { suite?: unknown; signature?: unknown };
  if (typeof o !== "object" || typeof o.suite !== "string" || typeof o.signature !== "string") return null;
  if (o.suite.length > 64 || !/^[0-9a-f]{2,8192}$/.test(o.signature)) return null;
  return JSON.stringify({ suite: o.suite, signature: o.signature });
}
