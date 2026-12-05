// Purpose sub-roots in the browser (pq-suites.md §26.3.1, §28.1.1, §34.5; Q01 P15). Port of
// packages/protocol/src/subRoots.ts; packages/protocol/test-vectors/sub-roots pins both.
//
// The webapp never holds the UMK or the SRK. Its credential was delivered the sub-roots it was granted (sealed to its
// kemBackup key at enrolment); every derivation that used to start from the UMK starts from one of them with the same
// formula, so the keystore's `...FromSeed(seed, …)` functions take the sub-root as their seed:
//   visitor root     → AID, per-app visitor ids        (use:apps)
//   directory key    → profile key, device labels      (use:directory)
//   household key    → itself                          (use:household)
//   thread-seed root → voi.ci keys                     (use:calls)
//   vault root       → Vault id, owner key, slots      (use:vault)
//   wallet key       → itself                          (wallet)

import { deriveSubRoots } from "./enrolmentV3.js";
import { aesGcm, hex, hexToBytes, hkdfSha256, isLowerHex, sha256 } from "./voiciCore.js";
import { validateProfileDisplayName } from "./accountMetadata.js";

export const TAG_CREDENTIAL_LABEL = "flagship/credential-label/v1";
export const TAG_PERSON_LABEL = "flagship/person-label/v1";
export const PROFILE_KEY_VERSION = 1;

/** The permission that unlocks each sub-root (§34.5). */
export const SUB_ROOT_PERMISSION = Object.freeze({
  "directory-key": "use:directory",
  "household-key": "use:household",
  "thread-seed-root": "use:calls",
  "vault-root": "use:vault",
  "visitor-root": "use:apps",
  wallet: "wallet",
});

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });

function fail(code, need) {
  throw Object.assign(new Error(`sub-roots: ${code}`), { code, ...(need ? { need } : {}) });
}

function need32(b) {
  if (!(b instanceof Uint8Array) || b.length !== 32) fail("bad-encoding");
  return b;
}

/** What a device holds from its delivered secrets: sub-roots (from the SRK when it holds one) and the wallet key. */
export function heldSubRoots(delivered) {
  const out = {};
  if (delivered.srk) Object.assign(out, deriveSubRoots(need32(delivered.srk)));
  for (const name of Object.keys(SUB_ROOT_PERMISSION)) if (delivered[name]) out[name] = need32(delivered[name]);
  if (!out.wallet && delivered.umk) out.wallet = hkdfSha256(need32(delivered.umk), "flagship/voucher-wallet/v1", 32);
  return out;
}

/** The named root, or a `needs-approval` error naming the permission an admin device must grant. */
export function requireSubRoot(held, name) {
  const v = held?.[name];
  if (!v) fail("needs-approval", SUB_ROOT_PERMISSION[name]);
  return need32(v);
}

// HKDF-SHA256 with 32 zero bytes as salt equals the empty salt (RFC 5869 §2.2), which hkdfSha256 uses.
const labelKey = (directoryKey, info) => hkdfSha256(need32(directoryKey), info, 32);

function labelAad(accountId, subjectId, subjectBytes) {
  if (!isLowerHex(accountId, 16) || !isLowerHex(subjectId, subjectBytes)) fail("bad-encoding");
  const a = hexToBytes(accountId);
  const s = hexToBytes(subjectId);
  const out = new Uint8Array(a.length + s.length);
  out.set(a);
  out.set(s, a.length);
  return out;
}

function sealLabel(key, aad, name, nonce) {
  const n = nonce ?? crypto.getRandomValues(new Uint8Array(12));
  if (n.length !== 12) fail("bad-encoding");
  return hex(n) + hex(aesGcm(key, n, aad).encrypt(enc.encode(validateProfileDisplayName(name))));
}

function openLabel(key, aad, label) {
  if (!isLowerHex(label) || label.length < 2 * 29) fail("bad-encoding");
  const b = hexToBytes(label);
  let pt;
  try {
    pt = aesGcm(key, b.subarray(0, 12), aad).decrypt(b.subarray(12));
  } catch {
    fail("decrypt-failed");
  }
  try {
    return validateProfileDisplayName(dec.decode(pt));
  } catch {
    fail("bad-encoding");
  }
}

/** §28.1.1: a credential's sealed device name, `nonce ‖ AES-256-GCM(…, aad = accountId(16) ‖ credId(32))`, hex. */
export function sealCredentialLabel(directoryKey, accountId, credId, name, nonce) {
  return sealLabel(labelKey(directoryKey, TAG_CREDENTIAL_LABEL), labelAad(accountId, credId, 32), name, nonce);
}

export function openCredentialLabel(directoryKey, accountId, credId, label) {
  return openLabel(labelKey(directoryKey, TAG_CREDENTIAL_LABEL), labelAad(accountId, credId, 32), label);
}

/** §28.1: a person's sealed name (`aad = accountId(16) ‖ personId(16)`). */
export function sealPersonLabel(directoryKey, accountId, personId, name, nonce) {
  return sealLabel(labelKey(directoryKey, TAG_PERSON_LABEL), labelAad(accountId, personId, 16), name, nonce);
}

export function openPersonLabel(directoryKey, accountId, personId, label) {
  return openLabel(labelKey(directoryKey, TAG_PERSON_LABEL), labelAad(accountId, personId, 16), label);
}

/** `com.profile-write`'s `profileDigest`: SHA-256(nonce ‖ ciphertext). */
export function profileDigest(nonceHex, ciphertextHex) {
  if (!isLowerHex(nonceHex, 12) || !isLowerHex(ciphertextHex)) fail("bad-encoding");
  return hex(sha256(hexToBytes(nonceHex + ciphertextHex)));
}

/** `com.device-label`'s `labelDigest`: SHA-256 of the sealed label. */
export function labelDigest(label) {
  if (!isLowerHex(label)) fail("bad-encoding");
  return hex(sha256(hexToBytes(label)));
}

/** `com.push-token`'s `tokenDigest`: SHA-256 of the provider token's UTF-8 bytes. */
export function pushTokenDigest(providerToken) {
  if (typeof providerToken !== "string" || !providerToken) fail("bad-encoding");
  return hex(sha256(enc.encode(providerToken)));
}
