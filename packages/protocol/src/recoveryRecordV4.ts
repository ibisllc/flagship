/**
 * Cloud recovery record v4, one per admin person, and the UMK seal beside it (docs/architecture-v2/pq-suites.md §32.1
 * R2; Q01 P12, P12R). A person's record holds that person's recovery authority seeds, escrow KEM seed and the state the
 * record was written against, sealed under a key from the person's recovery passkey's PRF output; the PRF salt is
 * chosen by the person's passphrase, so the record opens only with the passkey AND the passphrase. The UMK and the
 * sub-root key (SRK, §26.3.1) are not in the record: they are sealed to the person's escrow KEM key
 * (`flagship/escrow-umk/v1`), so any UMK holder can (re)write them for every admin person without anyone's passphrase.
 *
 * Before "recovery ready" the writer (and "Check my recovery") reopens the record and the seal and derives and compares
 * every public key the state names (`compareRecoveryWithState`), and anchors the record on the chain (`escrowAnchor`,
 * the §32.1 anchor fix: the record names the state it was written against; the hop that sets the person's
 * `escrowDigest` is signed by the record's own authority).
 *
 * One version only (§26.1): a plaintext with any other `v` is refused with `unsupported-version`.
 * Vectors: test-vectors/recovery-record-v4 (scripts/q01-vectors/recovery-record-v4.mjs).
 */
import { gcm } from "@noble/ciphers/aes";
import { argon2id } from "@noble/hashes/argon2";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import type { AuthState, AuthStateBody } from "./authState.js";
import { credentialId } from "./credential.js";
import {
  decodeEnvelope,
  hybridOpen,
  hybridSeal,
  hybridSealKeygen,
  hybridSealWithRandomness,
  mldsa65PublicKey,
  pqKeyId,
  SUITE_HYBRID_SEAL_V1,
} from "./pqHybrid.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import type { Bytes } from "./types.js";
import { canonicalJson } from "./webEnvelope.js";

export const TAG_RECOVERY_ARGON2_V4 = "flagship/recovery-argon2/v4";
export const TAG_RECOVERY_SALT_V4 = "flagship/recovery-salt/v4";
export const TAG_RECOVERY_WRAP_V4 = "flagship/recovery-wrap/v4";
export const TAG_RECOVERY_RECORD_V4 = "flagship/recovery-record/v4";
/** The UMK seal's purpose (§32.1): `hybridSeal(escrowKemPub_P, …, plaintext = UMK ‖ SRK)`. */
export const TAG_ESCROW_UMK = "flagship/escrow-umk/v1";

/** Argon2id parameters, as built for the recovery passphrase (§32.1). */
export const RECOVERY_ARGON2 = Object.freeze({ m: 46 * 1024, t: 3, p: 1, dkLen: 32 });
/** The shortest recovery passphrase the surfaces accept. */
export const RECOVERY_PASSPHRASE_MIN = 8;
const NONCE_LEN = 12;
const TAG_LEN = 16;
/** A v4 blob is a few hundred bytes; anything above this is refused before decryption. */
export const RECOVERY_BLOB_MAX = 4096;
/** A UMK seal: header + X-Wing ciphertext + 64-byte plaintext + tag, well under this. */
export const ESCROW_SEAL_MAX = 2048;
const ZERO32 = "0".repeat(64);

export type RecoveryRecordCode = "bad-encoding" | "unsupported-version" | "decrypt-failed" | "recovery-mismatch";

export class RecoveryRecordError extends Error {
  constructor(readonly code: RecoveryRecordCode, readonly got?: string) {
    super(code);
  }
}

/**
 * The record's plaintext (§32.1 R2). `head` is the state the record was written against: the `S_prev` of the hop that
 * sets the person's `escrowDigest`; at signup `{ version: 0, stateHash: 64 zeros }` with `genesisHash` the same zeros.
 */
export interface RecoveryPlaintextV4 {
  v: 4;
  accountId: string;
  personId: string;
  raEdSeed: string;
  raMldsaXi: string;
  escrowKemSeed: string;
  genesisHash: string;
  head: { version: number; stateHash: string };
}

const te = new TextEncoder();
const HEX = (n: number) => new RegExp(`^[0-9a-f]{${n * 2}}$`);
const ID16 = HEX(16);
const H32 = HEX(32);
const toHex = (b: Bytes) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
function fromHex(s: string): Bytes {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}
const isNonNegInt = (x: unknown): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= 0;
const isPosInt = (x: unknown): x is number => isNonNegInt(x) && x >= 1;
const isObj = (x: unknown): x is Record<string, unknown> => !!x && typeof x === "object" && !Array.isArray(x);
const isHexBlob = (s: unknown): s is string => typeof s === "string" && /^(?:[0-9a-f]{2})+$/.test(s);

function need16(id: string): Bytes {
  if (typeof id !== "string" || !ID16.test(id)) throw new RecoveryRecordError("bad-encoding");
  return fromHex(id);
}

function u64be(n: number): Bytes {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n));
  return b;
}

/** `master = Argon2id(passphrase, "flagship/recovery-argon2/v4|<accountId>|<personId>")` (§32.1 R2). */
export function recoveryMaster(passphrase: string, accountId: string, personId: string): Bytes {
  need16(accountId);
  need16(personId);
  if (typeof passphrase !== "string" || passphrase.length < RECOVERY_PASSPHRASE_MIN) throw new RecoveryRecordError("bad-encoding");
  return argon2id(te.encode(passphrase), te.encode(`${TAG_RECOVERY_ARGON2_V4}|${accountId}|${personId}`), RECOVERY_ARGON2);
}

/** The WebAuthn PRF input `eval.first` (§32.1); never leaves the device. */
export function recoveryPrfSalt(master: Bytes): Bytes {
  if (master.length !== 32) throw new RecoveryRecordError("bad-encoding");
  return hkdf(sha256, master, new Uint8Array(32), te.encode(TAG_RECOVERY_SALT_V4), 32);
}

/** `SHA-256(passkey credential id bytes)[0..16]`, hex: names the passkey without naming the credential id. */
export function recoveryRecipientKeyId(passkeyCredentialId: Bytes): string {
  if (passkeyCredentialId.length < 1 || passkeyCredentialId.length > 1023) throw new RecoveryRecordError("bad-encoding");
  return toHex(sha256(passkeyCredentialId).slice(0, 16));
}

/** The record's AES-256-GCM key: info = accountId(16) ‖ personId(16) ‖ recipientKeyId(16) (§32.1 R2). */
export function recoveryWrapKey(prfOut: Bytes, accountId: string, personId: string, recipientKeyId: string): Bytes {
  if (prfOut.length !== 32) throw new RecoveryRecordError("bad-encoding");
  const info = new Uint8Array(48);
  info.set(need16(accountId), 0);
  info.set(need16(personId), 16);
  info.set(need16(recipientKeyId), 32);
  return hkdf(sha256, prfOut, te.encode(TAG_RECOVERY_WRAP_V4), info, 32);
}

const aad = (accountId: string, personId: string, recipientKeyId: string) =>
  te.encode(`${TAG_RECOVERY_RECORD_V4}|${accountId}|${personId}|${recipientKeyId}`);

const PLAIN_KEYS = ["accountId", "escrowKemSeed", "genesisHash", "head", "personId", "raEdSeed", "raMldsaXi", "v"].join(",");

/** Strict field check of a v4 plaintext object (canonical JSON, exact keys, the anchor rule for version 0). */
export function parseRecoveryPlaintextV4(x: unknown): RecoveryPlaintextV4 {
  if (!isObj(x)) throw new RecoveryRecordError("bad-encoding");
  if (x.v !== 4) throw new RecoveryRecordError("unsupported-version", String(x.v));
  if (Object.keys(x).sort().join(",") !== PLAIN_KEYS) throw new RecoveryRecordError("bad-encoding");
  const head = x.head;
  if (typeof x.accountId !== "string" || !ID16.test(x.accountId) ||
      typeof x.personId !== "string" || !ID16.test(x.personId) ||
      typeof x.raEdSeed !== "string" || !H32.test(x.raEdSeed) ||
      typeof x.raMldsaXi !== "string" || !H32.test(x.raMldsaXi) ||
      typeof x.escrowKemSeed !== "string" || !H32.test(x.escrowKemSeed) ||
      typeof x.genesisHash !== "string" || !H32.test(x.genesisHash) ||
      !isObj(head) || Object.keys(head).sort().join(",") !== "stateHash,version" ||
      !isNonNegInt(head.version) || typeof head.stateHash !== "string" || !H32.test(head.stateHash)) {
    throw new RecoveryRecordError("bad-encoding");
  }
  // §32.1 anchor fix: a record written against the empty state (signup) names zeros for both; any other names real hashes.
  const empty = head.version === 0;
  if (empty !== (head.stateHash === ZERO32) || empty !== (x.genesisHash === ZERO32)) throw new RecoveryRecordError("bad-encoding");
  return x as unknown as RecoveryPlaintextV4;
}

/** Seals a person's record; `nonce` only for vectors (otherwise random). Returns the blob, lowercase hex. */
export function sealRecoveryRecordV4(p: RecoveryPlaintextV4, prfOut: Bytes, recipientKeyId: string, nonce?: Bytes): string {
  const plain = parseRecoveryPlaintextV4(p);
  const key = recoveryWrapKey(prfOut, plain.accountId, plain.personId, recipientKeyId);
  const n = nonce ?? crypto.getRandomValues(new Uint8Array(NONCE_LEN));
  if (n.length !== NONCE_LEN) throw new RecoveryRecordError("bad-encoding");
  const ct = gcm(key, n, aad(plain.accountId, plain.personId, recipientKeyId)).encrypt(te.encode(canonicalJson(plain)));
  key.fill(0);
  const out = new Uint8Array(NONCE_LEN + ct.length);
  out.set(n, 0);
  out.set(ct, NONCE_LEN);
  return toHex(out);
}

/** Shape check of a stored blob (`.com` intake): hex, at least nonce + tag, at most `RECOVERY_BLOB_MAX` bytes. */
export function recoveryBlobShapeOk(blobHex: unknown): blobHex is string {
  return isHexBlob(blobHex) && blobHex.length / 2 >= NONCE_LEN + TAG_LEN + 2 && blobHex.length / 2 <= RECOVERY_BLOB_MAX;
}

/** `people[P].recovery.escrowDigest = SHA-256(blob bytes)`, hex (§32.1). */
export function recoveryEscrowDigest(blobHex: string): string {
  if (!recoveryBlobShapeOk(blobHex)) throw new RecoveryRecordError("bad-encoding");
  return toHex(sha256(fromHex(blobHex)));
}

/**
 * Opens person `personId`'s record under the passkey `recipientKeyId`. A wrong passphrase picked another PRF salt, so it
 * lands here as `decrypt-failed`; so does a blob made for another account, person or passkey (all in the AAD and the
 * key). The decrypted object must name the same account and person.
 */
export function openRecoveryRecordV4(blobHex: string, prfOut: Bytes, accountId: string, personId: string, recipientKeyId: string): RecoveryPlaintextV4 {
  if (!recoveryBlobShapeOk(blobHex)) throw new RecoveryRecordError("bad-encoding");
  const blob = fromHex(blobHex);
  const key = recoveryWrapKey(prfOut, accountId, personId, recipientKeyId);
  let plain: Bytes;
  try {
    plain = gcm(key, blob.slice(0, NONCE_LEN), aad(accountId, personId, recipientKeyId)).decrypt(blob.slice(NONCE_LEN));
  } catch {
    throw new RecoveryRecordError("decrypt-failed");
  } finally {
    key.fill(0);
  }
  let text: string;
  let obj: unknown;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(plain);
    obj = JSON.parse(text);
  } catch {
    throw new RecoveryRecordError("bad-encoding");
  }
  const p = parseRecoveryPlaintextV4(obj);
  if (canonicalJson(p) !== text || p.accountId !== accountId || p.personId !== personId) throw new RecoveryRecordError("bad-encoding");
  return p;
}

// ── the UMK seal (§32.1 R2, §26.3.1) ──────────────────────────────────────

const umkSealContext = (accountId: string, personId: string, umkEpoch: number): Bytes[] => {
  if (!isPosInt(umkEpoch)) throw new RecoveryRecordError("bad-encoding");
  return [need16(accountId), need16(personId), u64be(umkEpoch)];
};

/**
 * `umkSeal[P, epoch] = hybridSeal(escrowKemPub_P, "flagship/escrow-umk/v1", sender key id = 32 zero bytes,
 * context [accountId, personId, u64be(umkEpoch)], UMK ‖ SRK)`, hex. `eseed` (64 B) only for vectors.
 */
export function sealEscrowUmk(p: {
  escrowKemPub: Bytes;
  accountId: string;
  personId: string;
  umkEpoch: number;
  umk: Bytes;
  srk: Bytes;
  issuedAt: number;
  eseed?: Bytes;
}): string {
  if (p.umk.length !== 32 || p.srk.length !== 32 || !isNonNegInt(p.issuedAt)) throw new RecoveryRecordError("bad-encoding");
  const ctx = umkSealContext(p.accountId, p.personId, p.umkEpoch);
  const plain = new Uint8Array(64);
  plain.set(p.umk, 0);
  plain.set(p.srk, 32);
  const opts = { purpose: TAG_ESCROW_UMK, senderKeyId: new Uint8Array(32), issuedAt: p.issuedAt };
  try {
    return toHex(p.eseed ? hybridSealWithRandomness(p.escrowKemPub, opts, ctx, plain, p.eseed) : hybridSeal(p.escrowKemPub, opts, ctx, plain));
  } catch (e) {
    if (e instanceof RecoveryRecordError) throw e;
    throw new RecoveryRecordError("bad-encoding");
  } finally {
    plain.fill(0);
  }
}

/** Shape of a stored UMK seal (`.com` intake) and the escrow KEM key id its header names, or null. */
export function escrowSealRecipient(sealHex: unknown): string | null {
  if (!isHexBlob(sealHex) || sealHex.length / 2 > ESCROW_SEAL_MAX) return null;
  try {
    const { header } = decodeEnvelope(fromHex(sealHex));
    if (header.suite !== SUITE_HYBRID_SEAL_V1 || header.purpose !== TAG_ESCROW_UMK || !header.recipientKeyId) return null;
    if (header.senderKeyId.some((b) => b !== 0)) return null;
    return toHex(header.recipientKeyId);
  } catch {
    return null;
  }
}

/** Opens the UMK seal with the record's escrow KEM seed: `{ umk, srk }` (the caller wipes both). */
export function openEscrowUmk(escrowKemSeed: Bytes, accountId: string, personId: string, umkEpoch: number, sealHex: string): { umk: Bytes; srk: Bytes } {
  if (!isHexBlob(sealHex) || sealHex.length / 2 > ESCROW_SEAL_MAX) throw new RecoveryRecordError("bad-encoding");
  const ctx = umkSealContext(accountId, personId, umkEpoch);
  let plain: Bytes;
  try {
    plain = hybridOpen(escrowKemSeed, TAG_ESCROW_UMK, ctx, fromHex(sealHex)).plaintext;
  } catch {
    throw new RecoveryRecordError("decrypt-failed");
  }
  if (plain.length !== 64) {
    plain.fill(0);
    throw new RecoveryRecordError("bad-encoding");
  }
  const out = { umk: plain.slice(0, 32), srk: plain.slice(32) };
  plain.fill(0);
  return out;
}

/** What the per-person download returns for the UMK: the current seal and, mid-migration, earlier epochs' (§33.5). */
export interface EscrowUmkSeals {
  umkEpoch: number;
  umkSeal: string;
  previousUmkSeals?: readonly { umkEpoch: number; umkSeal: string }[];
}

/**
 * §33.5 (finding 7): opens every UMK the download carries, the current seal first, then each previous one newest
 * first. A seal that does not open is skipped; none opening is `decrypt-failed`. The current epoch's UMK is the one
 * the state's proof key must match; the others only open disk backups not yet resealed to it. The caller wipes all.
 */
export function openEscrowUmks(escrowKemSeed: Bytes, accountId: string, personId: string, rec: EscrowUmkSeals): { umkEpoch: number; umk: Bytes; srk: Bytes }[] {
  const tries = [{ umkEpoch: rec.umkEpoch, umkSeal: rec.umkSeal }, ...[...(rec.previousUmkSeals ?? [])].sort((a, b) => b.umkEpoch - a.umkEpoch)];
  const out: { umkEpoch: number; umk: Bytes; srk: Bytes }[] = [];
  const seen = new Set<number>();
  for (const t of tries) {
    if (!Number.isSafeInteger(t.umkEpoch) || t.umkEpoch < 1 || seen.has(t.umkEpoch)) continue;
    seen.add(t.umkEpoch);
    try {
      out.push({ umkEpoch: t.umkEpoch, ...openEscrowUmk(escrowKemSeed, accountId, personId, t.umkEpoch, t.umkSeal) });
    } catch {
      // A damaged or foreign seal costs only that epoch.
    }
  }
  if (out.length === 0) throw new RecoveryRecordError("decrypt-failed");
  return out;
}

// ── derive and compare (§32.1 "before recovery ready", finding 7) ─────────

const umkDerive = (umk: Bytes, info: string) => hkdf(sha256, umk, new Uint8Array(32), te.encode(info), 32);

/** The person's recovery-set public keys from the record's seeds (the shape of `people[P].recovery` minus the digest). */
export function recoverySetFromRecord(p: RecoveryPlaintextV4): { id: string; edPub: string; mldsaPub: string; escrowKemPub: string; escrowKemKeyId: string } {
  const edPub = toHex(ed25519.getPublicKey(fromHex(p.raEdSeed)));
  const mldsaPub = toHex(mldsa65PublicKey(fromHex(p.raMldsaXi)));
  const kem = hybridSealKeygen(fromHex(p.escrowKemSeed)).publicKey;
  return { id: credentialId(edPub, mldsaPub), edPub, mldsaPub, escrowKemPub: toHex(kem), escrowKemKeyId: toHex(pqKeyId(SUITE_HYBRID_SEAL_V1, kem)) };
}

/** The UMK proof key and the account backup recipient a UMK derives (§26.3, §31.1). */
export function umkPublicKeys(umk: Bytes): { umkProofKey: { id: string; edPub: string; mldsaPub: string }; accountBackupRecipient: { keyId: string; xwingPub: string } } {
  if (umk.length !== 32) throw new RecoveryRecordError("bad-encoding");
  const edPub = toHex(ed25519.getPublicKey(umkDerive(umk, "flagship/umk-proof/ed25519/v1")));
  const mldsaPub = toHex(mldsa65PublicKey(umkDerive(umk, "flagship/umk-proof/mldsa65/v1")));
  const xwing = hybridSealKeygen(umkDerive(umk, "flagship/disk-backup/x-wing/v1")).publicKey;
  return {
    umkProofKey: { id: credentialId(edPub, mldsaPub), edPub, mldsaPub },
    accountBackupRecipient: { keyId: toHex(pqKeyId(SUITE_HYBRID_SEAL_V1, xwing)), xwingPub: toHex(xwing) },
  };
}

/**
 * Derive and compare (§32.1, §32.7 step 5): the record's authority and escrow KEM keys, `SHA-256(blob)`, and (with the
 * UMK opened from the seal) the UMK proof key and the account backup recipient must all be exactly what `state` (the
 * effective head) names for the record's person, an admin person. "ok" or `recovery-mismatch`.
 */
export function compareRecoveryWithState(p: { plaintext: RecoveryPlaintextV4; blobHex: string; umk: Bytes | null; state: AuthStateBody }): "ok" | "recovery-mismatch" {
  try {
    const { plaintext, state } = p;
    if (plaintext.accountId !== state.accountId) return "recovery-mismatch";
    const person = state.people.find((x) => x.id === plaintext.personId);
    if (!person || person.level !== "admin" || !person.recovery) return "recovery-mismatch";
    const want = recoverySetFromRecord(plaintext);
    const r = person.recovery;
    if (r.id !== want.id || r.edPub !== want.edPub || r.mldsaPub !== want.mldsaPub || r.escrowKemPub !== want.escrowKemPub || r.escrowKemKeyId !== want.escrowKemKeyId) {
      return "recovery-mismatch";
    }
    if (r.escrowDigest !== recoveryEscrowDigest(p.blobHex)) return "recovery-mismatch";
    if (p.umk) {
      const u = umkPublicKeys(p.umk);
      const k = state.umkProofKey;
      if (k.id !== u.umkProofKey.id || k.edPub !== u.umkProofKey.edPub || k.mldsaPub !== u.umkProofKey.mldsaPub) return "recovery-mismatch";
      const b = state.accountBackupRecipient;
      if (b.keyId !== u.accountBackupRecipient.keyId || b.xwingPub !== u.accountBackupRecipient.xwingPub) return "recovery-mismatch";
    }
    return "ok";
  } catch {
    return "recovery-mismatch";
  }
}

/**
 * The escrow anchor (§32.1 anchor fix, §28.11): `states` is the verified chain from genesis (states[i] has version
 * i + 1; the last is the effective head). The record's `head` must be in the chain (version 0 = before genesis, with
 * zero hashes), `genesisHash` must be the chain's genesis, and a later entry must set the person's recovery set to one
 * whose authority is the record's and whose `escrowDigest` is `SHA-256(blob)`; that set must still be the person's in
 * the head. The setting hop carries the authority's own signature (`recovery-authority` at genesis,
 * `recovery-authority-new` in a change, checked by `verifyHop`), which `.com` cannot forge without the record's seeds.
 * Returns the version of the setting entry, or `recovery-mismatch`.
 */
export function escrowAnchor(states: readonly AuthState[], plaintext: RecoveryPlaintextV4, blobHex: string): { ok: true; version: number } | { ok: false; code: "recovery-mismatch" } {
  const bad = { ok: false as const, code: "recovery-mismatch" as const };
  try {
    if (states.length === 0) return bad;
    const hv = plaintext.head.version;
    if (hv > 0) {
      if (states[0]!.stateHash !== plaintext.genesisHash) return bad;
      if (hv > states.length || states[hv - 1]!.stateHash !== plaintext.head.stateHash) return bad;
    }
    const digest = recoveryEscrowDigest(blobHex);
    const authority = recoverySetFromRecord(plaintext).id;
    const setOf = (s: AuthState | undefined) => s?.body.people.find((x) => x.id === plaintext.personId)?.recovery;
    const matches = (s: AuthState | undefined) => {
      const r = setOf(s);
      return !!r && r.escrowDigest === digest && r.id === authority;
    };
    if (!matches(states[states.length - 1])) return bad;
    for (let i = hv; i < states.length; i++) {
      if (!matches(states[i])) continue;
      const before = i === 0 ? undefined : setOf(states[i - 1]);
      if (before && before.escrowDigest === digest && before.id === authority) continue;
      // The set is introduced here; it must survive unchanged to the head.
      for (let j = i; j < states.length; j++) if (!matches(states[j])) return bad;
      return { ok: true, version: i + 1 };
    }
    return bad;
  } catch {
    return bad;
  }
}

/** The empty-state anchor a signup record names (§32.1 anchor fix). */
export const RECOVERY_ANCHOR_EMPTY = Object.freeze({ genesisHash: ZERO32, head: Object.freeze({ version: 0, stateHash: ZERO32 }) });
