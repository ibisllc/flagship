/**
 * Flagship Vault (docs/plans-and-backup-offer.md §10.4): end-to-end encrypted off-site space for a server's
 * scheduled archive. Everything `.com` sees is derived from the UMK, so any device of the account (or a recovered
 * UMK) finds the vault again, and nothing names the account or a server:
 *
 *   vaultId   = first 16 bytes of HKDF(UMK, "flagship/vault-id/v1")                       (hex)
 *   owner key = Ed25519 from HKDF(UMK, "flagship/vault-owner-key/v1")
 *   slot      = first 16 bytes of HKDF(UMK, "flagship/vault-slot/v1|<serverDomain>")      (hex, one per server)
 *
 * Signed bytes:
 *
 *   flagship/vault-open/v1|<vaultId>|<ownerPubHex>|<issuedAt>                      owner key; first key wins
 *   flagship/vault-writer/v1|<vaultId>|<slot>|<writerPubHex>|<issuedAt>            owner key: a box may write a slot
 *   flagship/vault-request/v1|<vaultId>|<signerPubHex>|<op>|<slot>|<object>|<arg>|<issuedAt>
 *                                                                                  a writer (its slot) or the owner
 *
 * What the archive holds is sealed by the archive's own keys (server-backup-and-clone.md), never by these.
 */
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { ed } from "./edSync.js";
import { HYBRID_SIG_LEN, HYBRID_SIG_PUBLIC_KEY_LEN, hybridSigKeygen, hybridSign, hybridVerify } from "./pqHybrid.js";
import type { Bytes, Keypair, UserMasterKey } from "./types.js";

export const TAG_VAULT_ID = "flagship/vault-id/v1";
export const TAG_VAULT_OWNER_KEY = "flagship/vault-owner-key/v1";
export const TAG_VAULT_OWNER_KEY_V2 = "flagship/vault-owner-key/v2";
export const TAG_VAULT_OWNER_KEY_V3 = "flagship/vault-owner-key/v3";
export const TAG_VAULT_SLOT = "flagship/vault-slot/v1";
export const TAG_VAULT_OPEN = "flagship/vault-open/v1";
export const TAG_VAULT_WRITER = "flagship/vault-writer/v1";
export const TAG_VAULT_REQUEST = "flagship/vault-request/v1";

/** Objects are padded to this step, and uploaded in parts of this size. */
export const VAULT_PAD_BYTES = 64 * 1024 * 1024;
/** How far a request's issuedAt may be from `.com`'s clock. */
export const VAULT_REQUEST_SKEW_MS = 5 * 60_000;

export const VAULT_OPS = [
  "status",
  "list",
  "upload-start",
  "upload-part",
  "upload-complete",
  "upload-abort",
  "download",
  "delete",
  "writer-revoke",
] as const;
export type VaultOp = (typeof VAULT_OPS)[number];

const HEX32 = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;
/**
 * Q01 P39 B-18: an owner or writer key is a legacy Ed25519 key (64 hex, 128-hex signatures) or an Ed25519 +
 * ML-DSA-65 hybrid key (3968 hex, 6746-hex signatures). The key's length says which; a signature of the other
 * form never verifies. `.com` can refuse the legacy form once the phones sign hybrid (`VAULT_REQUIRE_HYBRID`).
 */
const HYBRID_PUB_HEX = HYBRID_SIG_PUBLIC_KEY_LEN * 2;
const HEXKEY = new RegExp(`^(?:[0-9a-f]{64}|[0-9a-f]{${HYBRID_PUB_HEX}})$`);
export const isVaultKeyHex = (v: unknown): v is string => typeof v === "string" && HEXKEY.test(v);
/** What a writer is stored and revoked by: a legacy key itself, a hybrid key's SHA-256 (64 hex either way). */
export function vaultWriterId(pubHex: string): string {
  if (!HEXKEY.test(pubHex)) throw new Error("vault: bad key");
  return pubHex.length === 64 ? pubHex : toHex(sha256(Uint8Array.from(pubHex.match(/../g)!.map((b) => parseInt(b, 16)))));
}
export const isHybridVaultKeyHex = (v: unknown): v is string => typeof v === "string" && v.length === HYBRID_PUB_HEX && HEXKEY.test(v);
/** An object name inside a slot: an archive id. */
const OBJECT = /^[0-9a-f]{32}$/;
/** An op's argument: digits, hex, or empty. */
const ARG = /^[0-9a-z-]{0,128}$/;

const enc = (s: string) => new TextEncoder().encode(s);
const toHex = (b: Bytes) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

function derive(umk: UserMasterKey, info: string, n: number): Bytes {
  return hkdf(sha256, umk.seed, new Uint8Array(0), enc(info), 32).slice(0, n);
}

export function deriveVaultId(umk: UserMasterKey): string {
  return toHex(derive(umk, TAG_VAULT_ID, 16));
}

export function deriveVaultOwnerKey(umk: UserMasterKey): Keypair {
  const seed = derive(umk, TAG_VAULT_OWNER_KEY, 32);
  return { privateKey: seed, publicKey: ed.getPublicKey(seed) };
}

/** The hybrid owner key: Ed25519 seed (32) and ML-DSA-65 seed (32) from the UMK, independent of the legacy key. */
export function deriveVaultOwnerHybridKey(umk: UserMasterKey): { publicKey: Bytes; secretKey: Bytes } {
  const okm = hkdf(sha256, umk.seed, new Uint8Array(0), enc(TAG_VAULT_OWNER_KEY_V2), 64);
  try {
    return hybridSigKeygen(okm.slice(0, 32), okm.slice(32));
  } finally {
    okm.fill(0);
  }
}

/** Per-Vault owner derivation. The random Vault ID and generation must be retained in recovery metadata. */
export function deriveVaultOwnerHybridKeyV3(umk: UserMasterKey, vaultId: string, generation: number): { publicKey: Bytes; secretKey: Bytes } {
  if (umk.seed.length !== 32 || !HEX32.test(vaultId) || !Number.isSafeInteger(generation) || generation < 0) {
    throw new Error("vault: bad owner derivation input");
  }
  const context = `${TAG_VAULT_OWNER_KEY_V3}|${vaultId}|ed25519-mldsa65-v1|${generation}`;
  const edSeed = hkdf(sha256, umk.seed, new Uint8Array(0), enc(`${context}|ed25519`), 32);
  const mlSeed = hkdf(sha256, umk.seed, new Uint8Array(0), enc(`${context}|ml-dsa-65`), 32);
  try {
    return hybridSigKeygen(edSeed, mlSeed);
  } finally {
    edSeed.fill(0);
    mlSeed.fill(0);
  }
}

/** A hybrid signing key for a vault owner or writer (the 64-byte secret of `hybridSigKeygen`). */
export interface HybridVaultSigner {
  hybridSecretKey: Bytes;
}
export type VaultSigner = Keypair | HybridVaultSigner;

/** The public key hex a signer's signatures verify under. */
export function vaultSignerPubHex(k: VaultSigner): string {
  return "hybridSecretKey" in k ? toHex(hybridSigKeygen(k.hybridSecretKey.subarray(0, 32), k.hybridSecretKey.subarray(32)).publicKey) : toHex(k.publicKey);
}

function signWith(purpose: string, m: Bytes, k: VaultSigner): string {
  return "hybridSecretKey" in k ? toHex(hybridSign(k.hybridSecretKey, purpose, m)) : toHex(ed.sign(m, k.privateKey));
}

export function deriveVaultSlot(umk: UserMasterKey, serverDomain: string): string {
  if (serverDomain.length === 0 || serverDomain.includes("|")) throw new Error("vault: bad serverDomain");
  return toHex(derive(umk, `${TAG_VAULT_SLOT}|${serverDomain.toLowerCase()}`, 16));
}

export interface VaultOpen {
  vaultId: string;
  ownerPub: string;
  issuedAt: number;
}

export interface VaultWriter {
  vaultId: string;
  slot: string;
  writerPub: string;
  issuedAt: number;
}

export interface VaultRequest {
  vaultId: string;
  signerPub: string;
  op: VaultOp;
  /** The slot the request is about; empty for `status` and for an owner's `list` of every slot. */
  slot: string;
  /** An archive id; empty when the op names none. */
  object: string;
  /** upload-start: the padded size; upload-part: the part number; upload-complete: SHA-256 of the part ETags
   *  joined with "\n"; writer-revoke: the writer's public key; otherwise empty. */
  arg: string;
  issuedAt: number;
}

function checkTime(t: number): void {
  if (!Number.isSafeInteger(t) || t < 0) throw new Error("vault: bad issuedAt");
}

export function vaultOpenCanonicalBytes(o: VaultOpen): Bytes {
  if (!HEX32.test(o.vaultId) || !HEXKEY.test(o.ownerPub)) throw new Error("vault-open: bad field");
  checkTime(o.issuedAt);
  return enc([TAG_VAULT_OPEN, o.vaultId, o.ownerPub, String(o.issuedAt)].join("|"));
}

export function vaultWriterCanonicalBytes(o: VaultWriter): Bytes {
  if (!HEX32.test(o.vaultId) || !HEX32.test(o.slot) || !HEXKEY.test(o.writerPub)) throw new Error("vault-writer: bad field");
  checkTime(o.issuedAt);
  return enc([TAG_VAULT_WRITER, o.vaultId, o.slot, o.writerPub, String(o.issuedAt)].join("|"));
}

export function vaultRequestCanonicalBytes(r: VaultRequest): Bytes {
  if (!HEX32.test(r.vaultId) || !HEXKEY.test(r.signerPub)) throw new Error("vault-request: bad field");
  if (!(VAULT_OPS as readonly string[]).includes(r.op)) throw new Error("vault-request: bad op");
  if (r.slot !== "" && !HEX32.test(r.slot)) throw new Error("vault-request: bad slot");
  if (r.object !== "" && !OBJECT.test(r.object)) throw new Error("vault-request: bad object");
  if (!ARG.test(r.arg)) throw new Error("vault-request: bad arg");
  const needsSlot = r.op !== "status" && r.op !== "list";
  if (needsSlot && r.slot === "") throw new Error("vault-request: this op names a slot");
  const needsObject = r.op.startsWith("upload-") || r.op === "download" || r.op === "delete";
  if (needsObject !== (r.object !== "")) throw new Error("vault-request: object goes with upload, download and delete");
  checkTime(r.issuedAt);
  return enc([TAG_VAULT_REQUEST, r.vaultId, r.signerPub, r.op, r.slot, r.object, r.arg, String(r.issuedAt)].join("|"));
}

export function signVaultOpen(o: VaultOpen, owner: VaultSigner): string {
  return signWith(TAG_VAULT_OPEN, vaultOpenCanonicalBytes(o), owner);
}

export function signVaultWriter(o: VaultWriter, owner: VaultSigner): string {
  return signWith(TAG_VAULT_WRITER, vaultWriterCanonicalBytes(o), owner);
}

export function signVaultRequest(r: VaultRequest, signer: VaultSigner | ((m: Bytes) => Bytes)): string {
  const m = vaultRequestCanonicalBytes(r);
  return typeof signer === "function" ? toHex(signer(m)) : signWith(TAG_VAULT_REQUEST, m, signer);
}

const fromHex = (h: string): Bytes | null =>
  /^(?:[0-9a-f]{2})+$/.test(h) ? Uint8Array.from(h.match(/../g)!.map((b) => parseInt(b, 16))) : null;

function verify(purpose: string, sigHex: unknown, msg: () => Bytes, pubHex: string): boolean {
  try {
    if (typeof sigHex !== "string" || !HEXKEY.test(pubHex)) return false;
    const pub = fromHex(pubHex);
    const sig = fromHex(sigHex);
    if (!pub || !sig) return false;
    if (pub.length === HYBRID_SIG_PUBLIC_KEY_LEN) {
      if (sig.length !== HYBRID_SIG_LEN) return false;
      hybridVerify(pub, purpose, msg(), sig);
      return true;
    }
    return sigHex.length === 128 && ed.verify(sig, msg(), pub);
  } catch {
    return false;
  }
}

/** Never throws. */
export function verifyVaultOpen(o: VaultOpen, sigHex: unknown): boolean {
  return verify(TAG_VAULT_OPEN, sigHex, () => vaultOpenCanonicalBytes(o), o.ownerPub);
}

/** Never throws. `ownerPub` is the key the vault was opened with. */
export function verifyVaultWriter(o: VaultWriter, sigHex: unknown, ownerPub: string): boolean {
  return verify(TAG_VAULT_WRITER, sigHex, () => vaultWriterCanonicalBytes(o), ownerPub);
}

/** Never throws. Checks the signature under `r.signerPub` only; who that key may act for is the caller's question. */
export function verifyVaultRequest(r: VaultRequest, sigHex: unknown): boolean {
  return verify(TAG_VAULT_REQUEST, sigHex, () => vaultRequestCanonicalBytes(r), r.signerPub);
}

/** Shape-check an untrusted request (no signature check). */
export function parseVaultRequest(v: unknown): VaultRequest | null {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const x = v as Record<string, unknown>;
  const s = (k: string) => (typeof x[k] === "string" ? (x[k] as string) : null);
  const r = {
    vaultId: s("vaultId"),
    signerPub: s("signerPub"),
    op: s("op"),
    slot: s("slot") ?? "",
    object: s("object") ?? "",
    arg: s("arg") ?? "",
    issuedAt: x.issuedAt,
  };
  if (r.vaultId === null || r.signerPub === null || r.op === null || typeof r.issuedAt !== "number") return null;
  const out = r as VaultRequest;
  try {
    vaultRequestCanonicalBytes(out);
  } catch {
    return null;
  }
  return out;
}

/** The size an object is stored at: `bytes` rounded up to the next pad step (at least one step). */
export function vaultPaddedBytes(bytes: number): number {
  if (!Number.isSafeInteger(bytes) || bytes < 0) throw new Error("vault: bad size");
  return Math.max(1, Math.ceil(bytes / VAULT_PAD_BYTES)) * VAULT_PAD_BYTES;
}

/** SHA-256 hex of the part ETags in order (the `arg` of upload-complete). */
export function vaultPartsDigest(etags: readonly string[]): string {
  return toHex(sha256(enc(etags.join("\n"))));
}
