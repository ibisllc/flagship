// Purpose sub-roots and what each one derives (pq-suites.md §26.3.1, §28.1.1, §34.5; Q01 P15).
//
// A member device or a browser never holds the UMK. It holds only the sub-roots its credential was granted (sealed to
// it at enrolment, §34.4), and every derivation that used to start from the UMK starts from one of them, with the
// same formula and label: `ikm(root)` stands where the UMK stood. An admin phone or the key surface derives the
// sub-roots from the SRK (`deriveSubRoots`) and then runs the same functions, so every device of an account reaches
// the same per-app ids and keys.
//
//   visitor root      → account id (AID), per-app visitor ids (`flagship/app-aid/v2`), contact ids
//   directory key     → the account profile key, the device-directory key, credential and person labels (§28.1.1)
//   household key     → itself (seals invite bundles and share owner notes)
//   thread-seed root  → voi.ci: messages secret, inbox and owner keys, drafts, messages state, call settings
//   vault root        → Vault id, owner key, per-server slot
//   wallet key        → itself (O-9: delivered only to credentials holding `wallet`)
import { gcm } from "@noble/ciphers/aes";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { deriveAccountProfileKey, deriveDeviceDirectoryKey, validateProfileDisplayName } from "./accountMetadata.js";
import { deriveSubRoots, type EnrolSecretName, type SubRootName } from "./enrolmentV3.js";
import { deriveAccountId, deriveAppAccountId } from "./keys.js";
import type { Bytes, Keypair, UserMasterKey } from "./types.js";
import { deriveVaultId, deriveVaultOwnerKey, deriveVaultSlot } from "./vault.js";
import { deriveVoiciCallSettingsKey } from "./voiciCallSettings.js";
import { deriveMessagesSecret, deriveMessagesStateKey, deriveVoiciDraftsKey, deriveVoiciInboxKey, deriveVoiciOwnerSignKey } from "./voiciMessages.js";
import { deriveVoucherWalletKey } from "./voucherWallet.js";
import { hexToBytes, isLowerHex } from "./webEnvelope.js";

export const TAG_CREDENTIAL_LABEL = "flagship/credential-label/v1";
export const TAG_PERSON_LABEL = "flagship/person-label/v1";
/** The account profile's key version while the SRK has no generation of its own (P27 bumps it with a fresh SRK). */
export const PROFILE_KEY_VERSION = 1;

/** The sub-root (or wallet key) each `use:*` / `wallet` permission unlocks (§34.5). */
export const SUB_ROOT_PERMISSION: Readonly<Record<SubRootName | "wallet", string>> = Object.freeze({
  "directory-key": "use:directory",
  "household-key": "use:household",
  "thread-seed-root": "use:calls",
  "vault-root": "use:vault",
  "visitor-root": "use:apps",
  wallet: "wallet",
});

export class SubRootError extends Error {
  constructor(readonly code: "bad-encoding" | "decrypt-failed" | "needs-approval", readonly need?: string) {
    super(`sub-roots: ${code}${need ? ` (${need})` : ""}`);
  }
}

const enc = new TextEncoder();
const dec = new TextDecoder("utf-8", { fatal: true });
const hex = (b: Bytes): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

function need32(root: Bytes | undefined): Bytes {
  if (!(root instanceof Uint8Array) || root.length !== 32) throw new SubRootError("bad-encoding");
  return root;
}

/** The root in the UMK's place: every downstream derivation keeps its formula with this IKM (§26.3.1). */
export function ikm(root: Bytes): UserMasterKey {
  return { seed: need32(root) };
}

/**
 * The sub-roots and wallet key a device holds, by name, from what it was delivered (§34.4) or, on an admin phone or
 * the key surface, from the UMK and SRK it keeps. Anything else in `delivered` (the UMK, the SRK) stays out.
 */
export function heldSubRoots(delivered: Partial<Record<EnrolSecretName, Bytes>>): Partial<Record<SubRootName | "wallet", Bytes>> {
  const out: Partial<Record<SubRootName | "wallet", Bytes>> = {};
  const srk = delivered.srk;
  if (srk) Object.assign(out, deriveSubRoots(srk));
  for (const name of Object.keys(SUB_ROOT_PERMISSION) as (SubRootName | "wallet")[]) {
    const v = delivered[name];
    if (v) out[name] = need32(v);
  }
  if (!out.wallet && delivered.umk) out.wallet = deriveVoucherWalletKey(ikm(delivered.umk));
  return out;
}

/** The named root, or `needs-approval` naming the permission an admin device must grant first. */
export function requireSubRoot(held: Partial<Record<SubRootName | "wallet", Bytes>>, name: SubRootName | "wallet"): Bytes {
  const v = held[name];
  if (!v) throw new SubRootError("needs-approval", SUB_ROOT_PERMISSION[name]);
  return need32(v);
}

// ── visitor root (`use:apps`) ──────────────────────────────────────────────

/** The account's AID (`flagship/account-id/v1`) from the visitor root. */
export function visitorAccountId(visitorRoot: Bytes): Keypair {
  return deriveAccountId(ikm(visitorRoot));
}

/** The per-app visitor id (`flagship/app-aid/v2|<zone>|<appRef>`) from the visitor root (O-14). */
export function visitorAppAccountId(visitorRoot: Bytes, accountZone: string, appRef: string): Keypair {
  return deriveAppAccountId(ikm(visitorRoot), accountZone, appRef);
}

// ── directory key (`use:directory`) ────────────────────────────────────────

/** The account profile key (the display name, `com.profile-write`). */
export function directoryProfileKey(directoryKey: Bytes): Bytes {
  return deriveAccountProfileKey(need32(directoryKey));
}

export function directoryDeviceKey(directoryKey: Bytes): Bytes {
  return deriveDeviceDirectoryKey(need32(directoryKey));
}

function labelKey(directoryKey: Bytes, info: string): Bytes {
  return hkdf(sha256, need32(directoryKey), new Uint8Array(32), enc.encode(info), 32);
}

function idBytes(id: string, n: number): Bytes {
  if (!isLowerHex(id, n)) throw new SubRootError("bad-encoding");
  return hexToBytes(id);
}

function labelAad(accountId: string, subjectId: string, subjectBytes: number): Bytes {
  const a = idBytes(accountId, 16);
  const s = idBytes(subjectId, subjectBytes);
  const out = new Uint8Array(a.length + s.length);
  out.set(a);
  out.set(s, a.length);
  return out;
}

function sealLabel(key: Bytes, aad: Bytes, name: string, nonce?: Bytes): string {
  const n = nonce ?? crypto.getRandomValues(new Uint8Array(12));
  if (n.length !== 12) throw new SubRootError("bad-encoding");
  const ct = gcm(key, n, aad).encrypt(enc.encode(validateProfileDisplayName(name)));
  return hex(n) + hex(ct);
}

function openLabel(key: Bytes, aad: Bytes, label: string): string {
  if (!isLowerHex(label) || label.length < 2 * (12 + 16 + 1)) throw new SubRootError("bad-encoding");
  const b = hexToBytes(label);
  let pt: Bytes;
  try {
    pt = gcm(key, b.subarray(0, 12), aad).decrypt(b.subarray(12));
  } catch {
    throw new SubRootError("decrypt-failed");
  }
  try {
    return validateProfileDisplayName(dec.decode(pt));
  } catch {
    throw new SubRootError("bad-encoding");
  }
}

/** §28.1.1: `nonce(12) ‖ AES-256-GCM(key, nonce, aad = accountId(16) ‖ credId(32), utf8(name))`, hex. */
export function sealCredentialLabel(directoryKey: Bytes, accountId: string, credId: string, name: string, nonce?: Bytes): string {
  return sealLabel(labelKey(directoryKey, TAG_CREDENTIAL_LABEL), labelAad(accountId, credId, 32), name, nonce);
}

export function openCredentialLabel(directoryKey: Bytes, accountId: string, credId: string, label: string): string {
  return openLabel(labelKey(directoryKey, TAG_CREDENTIAL_LABEL), labelAad(accountId, credId, 32), label);
}

/** §28.1: a person's sealed name, as §28.1.1 with `flagship/person-label/v1` and `aad = accountId(16) ‖ personId(16)`. */
export function sealPersonLabel(directoryKey: Bytes, accountId: string, personId: string, name: string, nonce?: Bytes): string {
  return sealLabel(labelKey(directoryKey, TAG_PERSON_LABEL), labelAad(accountId, personId, 16), name, nonce);
}

export function openPersonLabel(directoryKey: Bytes, accountId: string, personId: string, label: string): string {
  return openLabel(labelKey(directoryKey, TAG_PERSON_LABEL), labelAad(accountId, personId, 16), label);
}

/** The digest a `com.profile-write` command names: SHA-256(nonce ‖ ciphertext) of the sealed profile. */
export function profileDigest(nonceHex: string, ciphertextHex: string): string {
  if (!isLowerHex(nonceHex, 12) || !isLowerHex(ciphertextHex)) throw new SubRootError("bad-encoding");
  const n = hexToBytes(nonceHex);
  const c = hexToBytes(ciphertextHex);
  const b = new Uint8Array(n.length + c.length);
  b.set(n);
  b.set(c, n.length);
  return hex(sha256(b));
}

/** The digest a `com.device-label` command names: SHA-256 of the sealed label's bytes. */
export function labelDigest(label: string): string {
  if (!isLowerHex(label)) throw new SubRootError("bad-encoding");
  return hex(sha256(hexToBytes(label)));
}

/** The digest a `com.push-token` command names: SHA-256 of the provider token's UTF-8 bytes. */
export function pushTokenDigest(providerToken: string): string {
  if (typeof providerToken !== "string" || providerToken.length === 0) throw new SubRootError("bad-encoding");
  return hex(sha256(enc.encode(providerToken)));
}

// ── vault root (`use:vault`) ───────────────────────────────────────────────

export function vaultKeysOf(vaultRoot: Bytes, serverDomain?: string): { vaultId: string; owner: Keypair; slot: string | null } {
  const k = ikm(vaultRoot);
  return { vaultId: deriveVaultId(k), owner: deriveVaultOwnerKey(k), slot: serverDomain ? deriveVaultSlot(k, serverDomain) : null };
}

// ── thread-seed root (`use:calls`) ─────────────────────────────────────────

/** voi.ci's per-account secrets from the thread-seed root (the same labels the UMK used). */
export function threadKeysOf(threadSeedRoot: Bytes): { messagesSecret: Bytes; draftsKey: Bytes; messagesStateKey: Bytes; callSettingsKey: Bytes } {
  const k = ikm(threadSeedRoot);
  return {
    messagesSecret: deriveMessagesSecret(k),
    draftsKey: deriveVoiciDraftsKey(k),
    messagesStateKey: deriveMessagesStateKey(k),
    callSettingsKey: deriveVoiciCallSettingsKey(k),
  };
}

export function threadInboxKey(threadSeedRoot: Bytes, pageId: string, inboxEpoch: number): { seed: Bytes; publicKey: Bytes } {
  return deriveVoiciInboxKey(ikm(threadSeedRoot), pageId, inboxEpoch);
}

export function threadOwnerSignKey(threadSeedRoot: Bytes, pageId: string, inboxEpoch: number): { seed: Bytes; publicKey: Bytes } {
  return deriveVoiciOwnerSignKey(ikm(threadSeedRoot), pageId, inboxEpoch);
}
