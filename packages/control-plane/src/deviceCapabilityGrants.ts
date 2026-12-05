/**
 * v2 device-addressing — public + per-device handlers (S3.3).
 *
 * The `requireDeviceScope` helper the remaining legacy call sites consume, and the device-grant book the box
 * doorbell digests. The mint and revoke routes are gone (0.5, pq-suites.md §26: credentials live in the
 * account's authorization state); the table goes with its last reader (P43).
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
  REVOCATION_LIST_MAX_IDS,
  signDeviceRevocationList,
  verifyDeviceCapabilityGrantFast,
  type DeviceCapabilityGrant,
  type DeviceScope,
} from "@flagship/protocol";
import type {
  AuditEventStorage,
  DeviceCapabilityGrantStorage,
  DeviceIdentityStorage,
  PqTrustStorage,
  PushTokenRecord,
  PushTokenStorage,
  UsernameRecord,
  UsernameStorage,
} from "@flagship/storage";
import { hexToBytes } from "./hex.js";
import type { CaIssuer } from "./pubkeyCert.js";
import type { VoiciCallStorage } from "@flagship/storage";
import {
  notFound,
  ok,
  type HandlerResponseWithHeaders,
} from "./types.js";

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

const VALID_SCOPES = new Set<string>(DEVICE_SCOPES);
/**
 * What a device added by another device gets unless it is promoted to admin
 * (the legacy member scopes; device pairing v2 and its vectors are gone, Q01 P08). Every app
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
