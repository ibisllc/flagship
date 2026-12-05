/**
 * Cloud recovery record v4, the escrow (docs/architecture-v2/pq-suites.md §32.1; Q01 P12). It holds the UMK, the
 * recovery authority's seeds and the chain anchor, sealed under a key from the recovery passkey's PRF output; the PRF
 * salt is chosen by the recovery passphrase, so the escrow opens only with the passkey (+ user verification) AND the
 * passphrase. Written by the recovery surface at signup (and by an admin phone or the surface on a recovery change),
 * opened only there and on admin phones. Vectors: test-vectors/recovery-record-v4 (scripts/q01-vectors/).
 *
 * One version only (§26.1): a plaintext with any other `v` is refused with `unsupported-version`.
 */
import { gcm } from "@noble/ciphers/aes";
import { argon2id } from "@noble/hashes/argon2";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import type { Bytes } from "./types.js";
import { canonicalJson } from "./webEnvelope.js";

export const TAG_RECOVERY_ARGON2_V4 = "flagship/recovery-argon2/v4";
export const TAG_RECOVERY_SALT_V4 = "flagship/recovery-salt/v4";
export const TAG_RECOVERY_WRAP_V4 = "flagship/recovery-wrap/v4";
export const TAG_RECOVERY_RECORD_V4 = "flagship/recovery-record/v4";

/** Argon2id parameters, as built for the recovery passphrase (§32.1). */
export const RECOVERY_ARGON2 = Object.freeze({ m: 46 * 1024, t: 3, p: 1, dkLen: 32 });
/** The shortest recovery passphrase the surfaces accept. */
export const RECOVERY_PASSPHRASE_MIN = 8;
const NONCE_LEN = 12;
const TAG_LEN = 16;
/** A v4 blob is a few hundred bytes; anything above this is refused before decryption. */
export const RECOVERY_BLOB_MAX = 4096;

export type RecoveryRecordCode = "bad-encoding" | "unsupported-version" | "decrypt-failed";

export class RecoveryRecordError extends Error {
  constructor(readonly code: RecoveryRecordCode, readonly got?: string) {
    super(code);
  }
}

export interface RecoveryPlaintextV4 {
  v: 4;
  accountId: string;
  umk: string;
  umkEpoch: number;
  raEdSeed: string;
  raMldsaXi: string;
  genesisHash: string;
  head: { version: number; stateHash: string };
}

const te = new TextEncoder();
const HEX = (n: number) => new RegExp(`^[0-9a-f]{${n * 2}}$`);
const ACCOUNT_ID = HEX(16);
const H32 = HEX(32);
const toHex = (b: Bytes) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
function fromHex(s: string): Bytes {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}
const isPosInt = (x: unknown): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= 1;
const isObj = (x: unknown): x is Record<string, unknown> => !!x && typeof x === "object" && !Array.isArray(x);

function needAccountId(accountId: string): Bytes {
  if (!ACCOUNT_ID.test(accountId)) throw new RecoveryRecordError("bad-encoding");
  return fromHex(accountId);
}

/** `master = Argon2id(passphrase, "flagship/recovery-argon2/v4|<accountId>")` (§32.1). */
export function recoveryMaster(passphrase: string, accountId: string): Bytes {
  needAccountId(accountId);
  if (typeof passphrase !== "string" || passphrase.length < RECOVERY_PASSPHRASE_MIN) throw new RecoveryRecordError("bad-encoding");
  return argon2id(te.encode(passphrase), te.encode(`${TAG_RECOVERY_ARGON2_V4}|${accountId}`), RECOVERY_ARGON2);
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

/** The record's AES-256-GCM key from the PRF output (§32.1). */
export function recoveryWrapKey(prfOut: Bytes, accountId: string, recipientKeyId: string): Bytes {
  if (prfOut.length !== 32 || !ACCOUNT_ID.test(recipientKeyId)) throw new RecoveryRecordError("bad-encoding");
  const info = new Uint8Array(32);
  info.set(needAccountId(accountId), 0);
  info.set(fromHex(recipientKeyId), 16);
  return hkdf(sha256, prfOut, te.encode(TAG_RECOVERY_WRAP_V4), info, 32);
}

const aad = (accountId: string, recipientKeyId: string) => te.encode(`${TAG_RECOVERY_RECORD_V4}|${accountId}|${recipientKeyId}`);

/** Strict field check of a v4 plaintext object (canonical JSON, exact keys). */
export function parseRecoveryPlaintextV4(x: unknown): RecoveryPlaintextV4 {
  if (!isObj(x)) throw new RecoveryRecordError("bad-encoding");
  if (x.v !== 4) throw new RecoveryRecordError("unsupported-version", String(x.v));
  const keys = ["accountId", "genesisHash", "head", "raEdSeed", "raMldsaXi", "umk", "umkEpoch", "v"];
  if (Object.keys(x).sort().join(",") !== keys.join(",")) throw new RecoveryRecordError("bad-encoding");
  const head = x.head;
  if (typeof x.accountId !== "string" || !ACCOUNT_ID.test(x.accountId) ||
      typeof x.umk !== "string" || !H32.test(x.umk) || !isPosInt(x.umkEpoch) ||
      typeof x.raEdSeed !== "string" || !H32.test(x.raEdSeed) ||
      typeof x.raMldsaXi !== "string" || !H32.test(x.raMldsaXi) ||
      typeof x.genesisHash !== "string" || !H32.test(x.genesisHash) ||
      !isObj(head) || Object.keys(head).sort().join(",") !== "stateHash,version" ||
      !isPosInt(head.version) || typeof head.stateHash !== "string" || !H32.test(head.stateHash)) {
    throw new RecoveryRecordError("bad-encoding");
  }
  return x as unknown as RecoveryPlaintextV4;
}

/** Seals the escrow; `nonce` only for vectors (otherwise random). Returns the blob, lowercase hex. */
export function sealRecoveryRecordV4(p: RecoveryPlaintextV4, prfOut: Bytes, recipientKeyId: string, nonce?: Bytes): string {
  const plain = parseRecoveryPlaintextV4(p);
  const key = recoveryWrapKey(prfOut, plain.accountId, recipientKeyId);
  const n = nonce ?? crypto.getRandomValues(new Uint8Array(NONCE_LEN));
  if (n.length !== NONCE_LEN) throw new RecoveryRecordError("bad-encoding");
  const ct = gcm(key, n, aad(plain.accountId, recipientKeyId)).encrypt(te.encode(canonicalJson(plain)));
  const out = new Uint8Array(NONCE_LEN + ct.length);
  out.set(n, 0);
  out.set(ct, NONCE_LEN);
  return toHex(out);
}

/** Shape check of a stored blob (`.com` intake): hex, at least nonce + tag, at most `RECOVERY_BLOB_MAX` bytes. */
export function recoveryBlobShapeOk(blobHex: unknown): blobHex is string {
  return typeof blobHex === "string" && /^(?:[0-9a-f]{2})+$/.test(blobHex) &&
    blobHex.length / 2 >= NONCE_LEN + TAG_LEN + 2 && blobHex.length / 2 <= RECOVERY_BLOB_MAX;
}

/**
 * Opens the escrow for `accountId` under the passkey `recipientKeyId`. A wrong passphrase picked another PRF salt, so
 * it lands here as `decrypt-failed`; so does a blob made for another account or passkey (both are in the AAD and the
 * key). The decrypted object must name the same account.
 */
export function openRecoveryRecordV4(blobHex: string, prfOut: Bytes, accountId: string, recipientKeyId: string): RecoveryPlaintextV4 {
  if (!recoveryBlobShapeOk(blobHex)) throw new RecoveryRecordError("bad-encoding");
  const blob = fromHex(blobHex);
  const key = recoveryWrapKey(prfOut, accountId, recipientKeyId);
  let plain: Bytes;
  try {
    plain = gcm(key, blob.slice(0, NONCE_LEN), aad(accountId, recipientKeyId)).decrypt(blob.slice(NONCE_LEN));
  } catch {
    throw new RecoveryRecordError("decrypt-failed");
  }
  let obj: unknown;
  try {
    obj = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plain));
  } catch {
    throw new RecoveryRecordError("bad-encoding");
  }
  const p = parseRecoveryPlaintextV4(obj);
  if (canonicalJson(p) !== new TextDecoder().decode(plain) || p.accountId !== accountId) throw new RecoveryRecordError("bad-encoding");
  return p;
}
