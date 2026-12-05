// An admin promoted by grant (docs/account-key-rotation.md "Admins by grant"): a browser that holds an
// admin-root-signed grant with the `admin` scope for its own account device key, but not the bare admin
// root. It signs every admin order with that device key; `.com` and the boxes accept it like the root,
// except for the acts that change who the admins are (rotating the account key or the admin root, and
// promoting another admin), which stay with a browser that holds the root.
//
// The grant comes from the account directory and is kept here only after it verifies under the admin
// root this browser pinned (lib/accountKeyChange.js), for this browser's own key. The servers check it
// again on every order; this copy only decides what the browser offers.

import { bytesToHex, deriveAccountDeviceSeedFromSeed, signWithAdminRoot } from "../keystore.js";
import { verifyEd25519Sync } from "./edKey.js";
import { getActiveProfile } from "./profiles.js";
import { ed25519 } from "../vendor/noble-post-quantum/pq-seal.js";

const GRANT_PREFIX = "flagship.adminGrant.";
const PIN_PREFIX = "flagship.adminRootPin.";
const HEX32 = /^[0-9a-f]{64}$/;
const lower = (s) => String(s ?? "").toLowerCase();

function read(key) {
  try {
    return globalThis.localStorage?.getItem(key) ?? null;
  } catch {
    return null;
  }
}

function write(key, value) {
  try {
    if (value === null) globalThis.localStorage?.removeItem(key);
    else globalThis.localStorage?.setItem(key, value);
  } catch {
    /* best-effort: the servers decide anyway */
  }
}

function scopesOf(grant) {
  if (Array.isArray(grant?.scopes)) return grant.scopes;
  try {
    const s = JSON.parse(grant?.scopesJson ?? "[]");
    return Array.isArray(s) ? s : [];
  } catch {
    return [];
  }
}

/**
 * Whether `grant` (a directory row) makes the device with `devicePubHex` an admin under `rootHex`: signed by
 * that admin root, carrying `admin`, for that key, for this account, not expired.
 */
export function adminGrantVerifies(grant, { accountId, devicePubHex, rootHex, now = Date.now() }) {
  if (!grant || grant.revokedAt != null || grant.signerRoot !== "admin-root" || !HEX32.test(lower(rootHex))) return false;
  const scopes = scopesOf(grant);
  if (!scopes.includes("admin")) return false;
  if (lower(grant.devicePubHex) !== lower(devicePubHex) || lower(grant.username) !== lower(accountId)) return false;
  if (typeof grant.expiresAt !== "number" || grant.expiresAt <= now) return false;
  try {
    const bytes = deviceGrantCanonicalBytes({ ...grant, scopes });
    return verifyEd25519Sync(lower(rootHex), lower(grant.signatureHex), bytes);
  } catch {
    return false;
  }
}

/** Keep (or drop) this browser's admin grant from a directory read. */
export async function rememberAdminGrant({ session, profile, directory }, deps = {}) {
  if (!(session?.umk instanceof Uint8Array) || !profile?.accountId || !/^[0-9a-f]{32}$/.test(profile.deviceId ?? "")) return false;
  const accountId = lower(profile.accountId);
  const rootHex = read(PIN_PREFIX + accountId);
  const seed = await (deps.deriveAccountDeviceSeed ?? deriveAccountDeviceSeedFromSeed)(session.umk, profile.accountId, profile.deviceId);
  const devicePubHex = bytesToHex(ed25519.getPublicKey(seed));
  const me = directory?.devices?.find((d) => d.deviceId === profile.deviceId);
  const grant = me?.grant ?? null;
  if (rootHex && adminGrantVerifies(grant, { accountId, devicePubHex, rootHex })) {
    write(GRANT_PREFIX + accountId, JSON.stringify({ grantId: grant.grantId, devicePubHex, rootHex: lower(rootHex), expiresAt: grant.expiresAt }));
    return true;
  }
  write(GRANT_PREFIX + accountId, null);
  return false;
}

/** Whether this browser is an admin by grant (it verified its grant under the admin root it pinned). */
export function isAdminByGrant(profile = getActiveProfile()) {
  const accountId = lower(profile?.accountId);
  if (!accountId) return false;
  let rec = null;
  try {
    rec = JSON.parse(read(GRANT_PREFIX + accountId) ?? "null");
  } catch {
    rec = null;
  }
  if (!rec || typeof rec.expiresAt !== "number" || rec.expiresAt <= Date.now()) return false;
  return rec.rootHex === lower(read(PIN_PREFIX + accountId));
}

/** Drop the grant copy (sign-out, removal). */
export function forgetAdminGrant(accountId) {
  write(GRANT_PREFIX + lower(accountId), null);
}

/**
 * The admin key of a browser that is an admin by grant: `{ pubHex, sign(bytes) }` over its own account device
 * key, or null.
 */
export async function adminGrantKey(session, profile = getActiveProfile(), deps = {}) {
  if (!(session?.umk instanceof Uint8Array) || !isAdminByGrant(profile)) return null;
  const seed = await (deps.deriveAccountDeviceSeed ?? deriveAccountDeviceSeedFromSeed)(session.umk, profile.accountId, profile.deviceId);
  return { pubHex: bytesToHex(ed25519.getPublicKey(seed)), sign: (bytes) => signWithAdminRoot(seed, bytes) };
}

// The legacy device-capability grant's canonical bytes (`flagship/device-capability-grant/v2`; mirrors
// packages/protocol/src/deviceCapability.ts). Only the pre-credential admin checks still read it (P29-P33 delete them).
export const TAG_DEVICE_GRANT = "flagship/device-capability-grant/v2";
const DEVICE_SCOPE_ORDER = [
  "browse", "install-service", "vibe-code", "add-device", "manage-services",
  "revoke-others", "demo-provision", "admin", "view-directory",
];

export function deviceGrantCanonicalBytes(grant) {
  const scopes = [...grant.scopes].sort((a, b) => DEVICE_SCOPE_ORDER.indexOf(a) - DEVICE_SCOPE_ORDER.indexOf(b));
  return new TextEncoder().encode([
    TAG_DEVICE_GRANT,
    grant.grantId,
    grant.username,
    grant.deviceId,
    String(grant.devicePubHex).toLowerCase(),
    scopes.join(","),
    grant.issuedAt,
    grant.expiresAt,
  ].join("|"));
}
