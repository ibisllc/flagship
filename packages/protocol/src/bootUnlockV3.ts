/**
 * Unlock v3 (docs/architecture-v2/pq-suites.md §30.3-§30.9): the box's request, the interactive reply, the
 * unattended lease and the checks the premount runs on them. The Go helper (`installer/unseal-helper`) and the Rust
 * boot client (`flagship-boot`) port the box side; vectors `test-vectors/boot-unlock-v3` (all three).
 *
 * - The request (§30.4) is signed by the boot hybrid key and names the projection the box will check the answer
 *   against (`projVersion`, `projHash`, `shareGen`) and its own 6-hour lifetime.
 * - A reply (§30.5) is sealed to the request's one-time reply key and signed (encrypt-then-sign) by a credential of
 *   the projection, or for `restore` by an admin person's recovery authority. Kind `unlock` carries the boot share
 *   S, kind `restore` the full disk passphrase P.
 * - A lease (§30.7) is sealed to the box's lease key and signed by a `lease` credential; the premount opens it only
 *   through its own verifier (§30.9) with a durable use count incremented before the seal is opened.
 *
 * Every check is exact agreement with the verified `/boot` projection, read at `bootNow` (§30.3).
 */
import { sha256 } from "@noble/hashes/sha256";
import { activeUnlockers, verifyUnlockProjection, AUTH_SKEW_MS, type UnlockProjectionBody, type UnlockProjectionRow } from "./authState.js";
import { credentialId, verifyCredentialSignature, type CredentialSig } from "./credential.js";
import {
  decodeEnvelope,
  hybridOpen,
  hybridSeal,
  hybridSealKeygen,
  hybridSealWithRandomness,
  hybridSign,
  hybridVerify,
  parseHybridSealPublicKey,
  pqKeyId,
  SUITE_HYBRID_SEAL_V1,
  SUITE_HYBRID_SIG_ED25519_MLDSA65_V1,
  HYBRID_SIG_LEN,
} from "./pqHybrid.js";
import { hexToBytes, isLowerHex } from "./webEnvelope.js";
import type { Bytes } from "./types.js";

/** §30.4 keeps the §19.2 tag; the statement gained the R2 fields after `issuedAt`. */
export const TAG_UNLOCK_REQUEST_V3 = "flagship/secret-request/v2";
export const TAG_BOOT_REPLY_V3 = "flagship/boot-reply/v3";
export const TAG_AUTO_UNLOCK_LEASE_V4 = "flagship/auto-unlock-lease/v4";
/** §30.8: a request lives 6 hours. */
export const REQUEST_LIFETIME_MS = 6 * 3_600_000;
/** §30.9 step 7. */
export const LEASE_MAX_USES = 16;
export const BOOT_SECRET_LEN = 64;
const KEM_PK_LEN = 1216;

export type BootUnlockV3Code =
  | "unsupported-version"
  | "bad-encoding"
  | "wrong-server"
  | "unlock-below-floor"
  | "bad-public-key"
  | "signature-missing"
  | "bad-signature"
  | "mixed-credential"
  | "signer-unknown"
  | "permission-denied"
  | "projection-mismatch"
  | "share-gen-mismatch"
  | "nonce-mismatch"
  | "reply-key-mismatch"
  | "decrypt-failed"
  | "replayed"
  | "not-yet-valid"
  | "expired"
  | "lease-exhausted";

export class BootUnlockV3Error extends Error {
  constructor(
    readonly code: BootUnlockV3Code,
    detail?: string,
  ) {
    super(detail ? `${code}: ${detail}` : code);
    this.name = "BootUnlockV3Error";
  }
}

function fail(code: BootUnlockV3Code, detail?: string): never {
  throw new BootUnlockV3Error(code, detail);
}

const enc = new TextEncoder();
const hex = (b: Bytes): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const isObj = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);
const isGen = (x: unknown): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= 1;
const isTime = (x: unknown): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= 0;
const DOMAIN = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

function exactKeys(o: Record<string, unknown>, keys: readonly string[]): void {
  const got = Object.keys(o).sort();
  const want = [...keys].sort();
  if (got.length !== want.length || got.some((k, i) => k !== want[i])) fail("bad-encoding", "fields");
}

function u64be(n: number): Bytes {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n));
  return b;
}

/** The X-Wing key id (suite 0x0003) the statements name. */
export const kemKeyId = (pk: Bytes): string => hex(pqKeyId(SUITE_HYBRID_SEAL_V1, pk));
/** The hybrid signature key id (suite 0x0002): `bootKeyId` of a boot key, `serverId` of an STK. */
export const sigKeyId = (pk: Bytes): string => hex(pqKeyId(SUITE_HYBRID_SIG_ED25519_MLDSA65_V1, pk));

/** §30.3 R2: the time every boot-time expiry is read at. `caTimeMs` only from a CA-signed answer the box checked. */
export function bootNow(x: { rtcMs: number; floorMs?: number; caTimeMs?: number }): number {
  return Math.max(x.rtcMs, x.floorMs ?? 0, x.caTimeMs ?? 0);
}

// ── the request (§30.4, box → apps) ─────────────────────────────────────────

export interface SecretRequestV3 {
  serverDomain: string;
  /** The boot key's Ed25519 half and the hybrid key id of Ed ‖ ML-DSA (the state's `bootKeyId`). */
  bootPubHex: string;
  bootKeyId: string;
  nonce: string;
  replyKemPub: string;
  issuedAt: number;
  expiresAt: number;
  projVersion: number;
  projHash: string;
  shareGen: number;
}
export interface SecretRequestV3Wire extends SecretRequestV3 {
  v: 3;
  purpose: "unlock-key";
  sig: string;
}
const REQUEST_KEYS = ["v", "purpose", "serverDomain", "bootPubHex", "bootKeyId", "nonce", "replyKemPub", "issuedAt", "expiresAt", "projVersion", "projHash", "shareGen", "sig"];

function checkRequest(r: SecretRequestV3): void {
  if (!DOMAIN.test(r.serverDomain) || !isLowerHex(r.bootPubHex, 32) || !isLowerHex(r.bootKeyId, 32) || !isLowerHex(r.nonce, 32)) fail("bad-encoding");
  if (!isLowerHex(r.replyKemPub, KEM_PK_LEN) || !isLowerHex(r.projHash, 32) || !isGen(r.projVersion) || !isGen(r.shareGen)) fail("bad-encoding");
  if (!isTime(r.issuedAt) || r.expiresAt !== r.issuedAt + REQUEST_LIFETIME_MS) fail("bad-encoding", "lifetime");
}

/**
 * `flagship/secret-request/v2|<domain>|<bootPubHex>|unlock-key|<nonce>|<replyKemKeyId>|<issuedAt>|<expiresAt>|
 * <projVersion>|<projHash>|<shareGen>` (§30.4; the boot key id is checked against the key that verifies).
 */
export function canonicalSecretRequestV3(r: SecretRequestV3): Bytes {
  checkRequest(r);
  return enc.encode(
    [TAG_UNLOCK_REQUEST_V3, r.serverDomain, r.bootPubHex, "unlock-key", r.nonce, kemKeyId(hexToBytes(r.replyKemPub)), r.issuedAt, r.expiresAt, r.projVersion, r.projHash, r.shareGen].join("|"),
  );
}

/** Box side: sign with the boot hybrid secret key. */
export function signSecretRequestV3(r: SecretRequestV3, bootHybridSecretKey: Bytes, opts: { deterministic?: boolean } = {}): SecretRequestV3Wire {
  const sig = hybridSign(bootHybridSecretKey, TAG_UNLOCK_REQUEST_V3, canonicalSecretRequestV3(r), opts);
  return { v: 3, purpose: "unlock-key", ...r, sig: hex(sig) };
}

/**
 * `.com` and the apps: the request under the boot hybrid key the state names (`bootHybridPublicKey` = boot Ed ‖ boot
 * ML-DSA from the v3 boot-key binding, whose key id must equal the state's `bootKeyId`). `now` refuses an expired
 * request (`expired`) and one from the future (`not-yet-valid`).
 */
export function verifySecretRequestV3(wire: unknown, bootHybridPublicKey: Bytes, now: number): SecretRequestV3Wire {
  if (!isObj(wire)) return fail("bad-encoding");
  if (wire.v !== 3) fail("unsupported-version", String(wire.v));
  exactKeys(wire, REQUEST_KEYS);
  if (wire.purpose !== "unlock-key" || typeof wire.sig !== "string") fail("bad-encoding");
  const r = wire as unknown as SecretRequestV3Wire;
  checkRequest(r);
  try {
    parseHybridSealPublicKey(hexToBytes(r.replyKemPub));
  } catch {
    fail("bad-public-key", "reply key");
  }
  if (sigKeyId(bootHybridPublicKey) !== r.bootKeyId || hex(bootHybridPublicKey.subarray(0, 32)) !== r.bootPubHex) fail("wrong-server", "boot key");
  if (!isLowerHex(r.sig, HYBRID_SIG_LEN)) fail("bad-signature");
  try {
    hybridVerify(bootHybridPublicKey, TAG_UNLOCK_REQUEST_V3, canonicalSecretRequestV3(r), hexToBytes(r.sig));
  } catch {
    fail("bad-signature");
  }
  if (r.issuedAt > now + AUTH_SKEW_MS) fail("not-yet-valid");
  if (now >= r.expiresAt) fail("expired");
  return r;
}

// ── shared: the signer of a reply or lease ─────────────────────────────────

/** A recovery authority signs with `role` and `person` in place of `cred` (§27.2, §28.2). */
export interface RecoveryAuthoritySig {
  role: "recovery-authority";
  person: string;
  ed: string;
  mldsa: string;
}
export type BootSig = CredentialSig | RecoveryAuthoritySig;

/** A signer that holds its own keys: a credential, or an admin person's recovery authority (restore only). */
export type BootSigner = (purpose: string, payload: Bytes) => BootSig;

const RA_PREFIX = "recovery-authority:";

function verifyBootSig(keys: { edPub: string; mldsaPub: string }, purpose: string, payload: Bytes, sig: unknown, ra: string | null): void {
  if (!isObj(sig)) fail("signature-missing");
  let s: unknown = sig;
  if (ra !== null) {
    if (sig.role !== "recovery-authority" || sig.person !== ra || "cred" in sig) fail("bad-encoding", "sig");
    s = { cred: credentialId(keys.edPub, keys.mldsaPub), ed: sig.ed, mldsa: sig.mldsa };
  } else if ("role" in sig) fail("bad-encoding", "sig");
  const r = verifyCredentialSignature(keys, purpose, payload, s);
  if (r !== "ok") fail(r === "pop-bad-signature" || r === "kem-confirm-failed" ? "bad-signature" : r);
}

/** §30.5 step 4 / §30.9 step 4: the row a signer answers with, from the rows unexpired at `bootNow`. */
function signerRow(p: UnlockProjectionBody, signer: string, perm: UnlockProjectionRow["perm"], bootNow: number): { edPub: string; mldsaPub: string } {
  const rows = activeUnlockers(p, bootNow).filter((u) => u.id === signer);
  if (rows.length === 0) fail("signer-unknown");
  const row = rows.find((u) => u.perm === perm);
  if (!row) fail("permission-denied");
  return row;
}

/** §30.3: the projection under the STK, not below the floor (and the TPM counter, folded into `floor` by the caller). */
function projection(file: unknown, stkPub: Bytes, floor: number): UnlockProjectionBody {
  const r = verifyUnlockProjection(file, stkPub, floor);
  if (!r.ok) fail(r.code as BootUnlockV3Code);
  return r.body;
}

/** The projection file's account id before it is verified (step 2 compares; step 3 then verifies the file). */
function claimedAccount(file: unknown): string | undefined {
  try {
    const f = (typeof file === "string" ? JSON.parse(file) : file) as { body?: { accountId?: unknown } };
    return typeof f?.body?.accountId === "string" ? f.body.accountId : undefined;
  } catch {
    return undefined;
  }
}

// ── the reply (§30.5, apps → box) ──────────────────────────────────────────

export type BootReplyKind = "unlock" | "restore";

export interface BootReplyV3Wire {
  v: 3;
  kind: BootReplyKind;
  accountId: string;
  serverId: string;
  signer: string;
  authVersion: number;
  shareGen: number;
  issuedAt: number;
  sealed: string;
  sig: BootSig;
}
const REPLY_KEYS = ["v", "kind", "accountId", "serverId", "signer", "authVersion", "shareGen", "issuedAt", "sealed", "sig"];

export interface BootReplyStatement {
  kind: BootReplyKind;
  accountId: string;
  serverId: string;
  bootKeyId: string;
  nonce: string;
  replyKemKeyId: string;
  signer: string;
  authVersion: number;
  projHash: string;
  shareGen: number;
  sealedDigest: string;
  issuedAt: number;
}

export function canonicalBootReplyV3(s: BootReplyStatement): Bytes {
  return enc.encode(
    [TAG_BOOT_REPLY_V3, s.kind, s.accountId, s.serverId, s.bootKeyId, s.nonce, s.replyKemKeyId, s.signer, s.authVersion, s.projHash, s.shareGen, s.sealedDigest, s.issuedAt].join("|"),
  );
}

function replyContext(kind: BootReplyKind, accountId: string, serverId: string, nonce: string, shareGen: number): Bytes[] {
  return [hexToBytes(accountId), hexToBytes(serverId), enc.encode(kind), hexToBytes(nonce), u64be(shareGen)];
}

function isSigner(s: unknown, kind: BootReplyKind): s is string {
  if (typeof s !== "string") return false;
  const str: string = s;
  if (str.length === 64 && isLowerHex(str)) return true;
  return kind === "restore" && str.startsWith(RA_PREFIX) && isLowerHex(str.slice(RA_PREFIX.length), 16);
}

/**
 * The app side: seal `secret` (S for `unlock`, P for `restore`) to the request's reply key and sign it. `request`
 * is a request already verified for the box's state; `answerFor` is the projection the request names. `eseed` is
 * for the vectors only.
 */
export function buildBootReplyV3(
  x: {
    kind: BootReplyKind;
    accountId: string;
    serverId: string;
    request: Pick<SecretRequestV3, "bootKeyId" | "nonce" | "replyKemPub" | "projVersion" | "projHash" | "shareGen">;
    /** A credId, or `recovery-authority:<personId>` (restore only). */
    signer: string;
    secret: Bytes;
    issuedAt: number;
  },
  sign: BootSigner,
  eseed?: Bytes,
): BootReplyV3Wire {
  if ((x.kind !== "unlock" && x.kind !== "restore") || !isSigner(x.signer, x.kind)) fail("bad-encoding");
  if (!isLowerHex(x.accountId, 16) || !isLowerHex(x.serverId, 32) || x.secret.length !== BOOT_SECRET_LEN || !isTime(x.issuedAt)) fail("bad-encoding");
  const q = x.request;
  const pk = hexToBytes(q.replyKemPub);
  const opts = { purpose: TAG_BOOT_REPLY_V3, senderKeyId: new Uint8Array(32), issuedAt: x.issuedAt, sessionNonce: hexToBytes(q.nonce) };
  const ctx = replyContext(x.kind, x.accountId, x.serverId, q.nonce, q.shareGen);
  const sealed = eseed ? hybridSealWithRandomness(pk, opts, ctx, x.secret, eseed) : hybridSeal(pk, opts, ctx, x.secret);
  const statement = canonicalBootReplyV3({
    kind: x.kind,
    accountId: x.accountId,
    serverId: x.serverId,
    bootKeyId: q.bootKeyId,
    nonce: q.nonce,
    replyKemKeyId: kemKeyId(pk),
    signer: x.signer,
    authVersion: q.projVersion,
    projHash: q.projHash,
    shareGen: q.shareGen,
    sealedDigest: hex(sha256(sealed)),
    issuedAt: x.issuedAt,
  });
  return {
    v: 3,
    kind: x.kind,
    accountId: x.accountId,
    serverId: x.serverId,
    signer: x.signer,
    authVersion: q.projVersion,
    shareGen: q.shareGen,
    issuedAt: x.issuedAt,
    sealed: hex(sealed),
    sig: sign(TAG_BOOT_REPLY_V3, statement),
  };
}

export function parseBootReplyV3(x: unknown): BootReplyV3Wire {
  if (!isObj(x)) return fail("bad-encoding");
  if (x.v !== 3) fail("unsupported-version", String(x.v));
  if (x.kind !== "unlock" && x.kind !== "restore") fail("unsupported-version", `kind ${String(x.kind)}`);
  exactKeys(x, REPLY_KEYS);
  if (!isLowerHex(x.accountId, 16) || !isLowerHex(x.serverId, 32) || !isSigner(x.signer, x.kind as BootReplyKind)) fail("bad-encoding");
  if (!isGen(x.authVersion) || !isGen(x.shareGen) || !isTime(x.issuedAt)) fail("bad-encoding");
  if (typeof x.sealed !== "string" || x.sealed.length === 0 || !isLowerHex(x.sealed)) fail("bad-encoding", "sealed");
  return x as unknown as BootReplyV3Wire;
}

/** What the premount holds for the request it is waiting on. */
export interface LiveRequest {
  nonce: string;
  bootKeyId: string;
  /** The one-time reply key's seed (32 bytes); its public key is derived. */
  replyKemSeed: Bytes;
}

/**
 * §30.5 steps 1-9 (step 10, erasing the reply key before `luksOpen`, is the helper's). Returns P: S ⊕ K_boot for
 * `unlock`, the secret itself for `restore`. `kBoot` is required for `unlock`.
 */
export function openBootReplyV3(x: {
  reply: unknown;
  projectionFile: unknown;
  stkPub: Bytes;
  floor: number;
  bootNow: number;
  request: LiveRequest;
  kBoot?: Bytes;
}): { P: Bytes; reply: BootReplyV3Wire } {
  // 1. version, kind, encoding
  const w = parseBootReplyV3(x.reply);
  // 2. this box
  if (w.serverId !== sigKeyId(x.stkPub) || w.accountId !== claimedAccount(x.projectionFile)) fail("wrong-server");
  // 3. projection
  const p = projection(x.projectionFile, x.stkPub, x.floor);
  // 4. signer and permission (rows unexpired at bootNow)
  let keys: { edPub: string; mldsaPub: string };
  let ra: string | null = null;
  if (w.signer.startsWith(RA_PREFIX)) {
    ra = w.signer.slice(RA_PREFIX.length);
    const a = p.recoveryAuthorities.find((r) => r.person === ra);
    if (!a) fail("signer-unknown");
    keys = a;
  } else {
    keys = signerRow(p, w.signer, w.kind === "unlock" ? "unlock" : "restore-unlock", x.bootNow);
  }
  // 5. exact agreement with the projection
  if (w.authVersion !== p.version || (w.kind === "unlock" && w.shareGen !== p.shareGen)) fail("projection-mismatch");
  // 6. signature over the statement (the box supplies projHash, bootKeyId, nonce and its reply key id)
  const sealed = hexToBytes(w.sealed);
  const replyKemPub = hybridSealKeygen(x.request.replyKemSeed).publicKey;
  const statement = canonicalBootReplyV3({
    kind: w.kind,
    accountId: w.accountId,
    serverId: w.serverId,
    bootKeyId: x.request.bootKeyId,
    nonce: x.request.nonce,
    replyKemKeyId: kemKeyId(replyKemPub),
    signer: w.signer,
    authVersion: w.authVersion,
    projHash: p.stateHash,
    shareGen: w.shareGen,
    sealedDigest: hex(sha256(sealed)),
    issuedAt: w.issuedAt,
  });
  verifyBootSig(keys, TAG_BOOT_REPLY_V3, statement, w.sig, ra);
  // 7. generation
  if (w.kind === "unlock" && w.shareGen !== p.shareGen) fail("share-gen-mismatch");
  // 8. the request's nonce and reply key, from the envelope header
  let header;
  try {
    header = decodeEnvelope(sealed).header;
  } catch {
    return fail("decrypt-failed");
  }
  if (!header.sessionNonce || hex(header.sessionNonce) !== x.request.nonce) fail("nonce-mismatch");
  if (!header.recipientKeyId || hex(header.recipientKeyId) !== kemKeyId(replyKemPub)) fail("reply-key-mismatch");
  // 9. open and combine
  let secret: Bytes;
  try {
    secret = hybridOpen(x.request.replyKemSeed, TAG_BOOT_REPLY_V3, replyContext(w.kind, w.accountId, w.serverId, x.request.nonce, w.shareGen), sealed).plaintext;
  } catch {
    return fail("decrypt-failed");
  }
  if (secret.length !== BOOT_SECRET_LEN) fail("decrypt-failed");
  if (w.kind === "restore") return { P: secret, reply: w };
  if (!x.kBoot || x.kBoot.length !== BOOT_SECRET_LEN) fail("decrypt-failed", "no boot share");
  const P = new Uint8Array(BOOT_SECRET_LEN);
  for (let i = 0; i < BOOT_SECRET_LEN; i++) P[i] = secret[i]! ^ x.kBoot[i]!;
  secret.fill(0);
  return { P, reply: w };
}

// ── the lease (§30.7, §30.9) ───────────────────────────────────────────────

export interface LeaseV4Wire {
  v: 4;
  accountId: string;
  serverId: string;
  leaseId: string;
  shareGen: number;
  credId: string;
  authVersion: number;
  issuedAt: number;
  expiresAt: number;
  maxUses: number;
  sealed: string;
  sig: CredentialSig;
}
const LEASE_KEYS = ["v", "accountId", "serverId", "leaseId", "shareGen", "credId", "authVersion", "issuedAt", "expiresAt", "maxUses", "sealed", "sig"];

export interface LeaseV4Statement {
  accountId: string;
  serverId: string;
  leaseKemKeyId: string;
  leaseId: string;
  shareGen: number;
  credId: string;
  authVersion: number;
  projHash: string;
  sealedDigest: string;
  issuedAt: number;
  expiresAt: number;
  maxUses: number;
}

export function canonicalLeaseV4(s: LeaseV4Statement): Bytes {
  return enc.encode(
    [TAG_AUTO_UNLOCK_LEASE_V4, s.accountId, s.serverId, s.leaseKemKeyId, s.leaseId, s.shareGen, s.credId, s.authVersion, s.projHash, s.sealedDigest, s.issuedAt, s.expiresAt, s.maxUses].join("|"),
  );
}

function leaseContext(accountId: string, serverId: string, leaseId: string, shareGen: number): Bytes[] {
  return [hexToBytes(accountId), hexToBytes(serverId), hexToBytes(leaseId), u64be(shareGen)];
}

const validMaxUses = (n: unknown): n is number => isGen(n) && n <= LEASE_MAX_USES;

/** The app side: seal S to the box's lease key for the projection `(authVersion, projHash, shareGen)` and sign it. */
export function sealLeaseV4(
  x: {
    accountId: string;
    serverId: string;
    leaseKemPub: string;
    leaseId: string;
    shareGen: number;
    credId: string;
    authVersion: number;
    projHash: string;
    share: Bytes;
    issuedAt: number;
    expiresAt: number;
    maxUses: number;
  },
  sign: (purpose: string, payload: Bytes) => CredentialSig,
  eseed?: Bytes,
): LeaseV4Wire {
  if (!isLowerHex(x.accountId, 16) || !isLowerHex(x.serverId, 32) || !isLowerHex(x.leaseId, 16) || !isLowerHex(x.credId, 32) || !isLowerHex(x.projHash, 32)) fail("bad-encoding");
  if (!isGen(x.shareGen) || !isGen(x.authVersion) || !isTime(x.issuedAt) || !isTime(x.expiresAt) || x.expiresAt <= x.issuedAt || !validMaxUses(x.maxUses)) fail("bad-encoding");
  if (x.share.length !== BOOT_SECRET_LEN) fail("bad-encoding", "share length");
  const pk = hexToBytes(x.leaseKemPub);
  const opts = { purpose: TAG_AUTO_UNLOCK_LEASE_V4, senderKeyId: new Uint8Array(32), issuedAt: x.issuedAt, expiresAt: x.expiresAt };
  const ctx = leaseContext(x.accountId, x.serverId, x.leaseId, x.shareGen);
  const sealed = eseed ? hybridSealWithRandomness(pk, opts, ctx, x.share, eseed) : hybridSeal(pk, opts, ctx, x.share);
  const statement = canonicalLeaseV4({ ...x, leaseKemKeyId: kemKeyId(pk), sealedDigest: hex(sha256(sealed)) });
  return {
    v: 4,
    accountId: x.accountId,
    serverId: x.serverId,
    leaseId: x.leaseId,
    shareGen: x.shareGen,
    credId: x.credId,
    authVersion: x.authVersion,
    issuedAt: x.issuedAt,
    expiresAt: x.expiresAt,
    maxUses: x.maxUses,
    sealed: hex(sealed),
    sig: sign(TAG_AUTO_UNLOCK_LEASE_V4, statement),
  };
}

export function parseLeaseV4(x: unknown): LeaseV4Wire {
  if (!isObj(x)) return fail("bad-encoding");
  if (x.v !== 4) fail("unsupported-version", String(x.v));
  exactKeys(x, LEASE_KEYS);
  if (!isLowerHex(x.accountId, 16) || !isLowerHex(x.serverId, 32) || !isLowerHex(x.leaseId, 16) || !isLowerHex(x.credId, 32)) fail("bad-encoding");
  if (!isGen(x.shareGen) || !isGen(x.authVersion) || !isTime(x.issuedAt) || !isTime(x.expiresAt) || x.expiresAt <= x.issuedAt || !validMaxUses(x.maxUses)) fail("bad-encoding");
  if (typeof x.sealed !== "string" || x.sealed.length === 0 || !isLowerHex(x.sealed)) fail("bad-encoding", "sealed");
  return x as unknown as LeaseV4Wire;
}

/**
 * The custody backend's monotonic per-lease use count (§30.9 step 8): a TPM NV counter per lease slot, or a file
 * on `/boot` written and fsynced. `consume` must be durable when it returns.
 */
export interface LeaseUseStore {
  uses(leaseId: string): number;
  consume(leaseId: string): void;
}

/** §30.9 in order. Returns P = S ⊕ K_boot; the use is spent (durably) before the seal is opened. */
export function verifyAndOpenLeaseV4(x: {
  lease: unknown;
  projectionFile: unknown;
  stkPub: Bytes;
  floor: number;
  bootNow: number;
  leaseKemSeed: Bytes;
  kBoot: Bytes;
  store: LeaseUseStore;
}): { P: Bytes; lease: LeaseV4Wire } {
  // 1. encoding, this box
  const l = parseLeaseV4(x.lease);
  if (l.serverId !== sigKeyId(x.stkPub) || l.accountId !== claimedAccount(x.projectionFile)) fail("wrong-server");
  // 2. projection, unattended consent
  const p = projection(x.projectionFile, x.stkPub, x.floor);
  if (p.unlockMode !== "lease") fail("permission-denied", "unattended mode is off");
  // 3. recipient: this box's lease key
  const sealed = hexToBytes(l.sealed);
  const leaseKemPub = hybridSealKeygen(x.leaseKemSeed).publicKey;
  let header;
  try {
    header = decodeEnvelope(sealed).header;
  } catch {
    return fail("bad-encoding", "sealed");
  }
  if (!header.recipientKeyId || hex(header.recipientKeyId) !== kemKeyId(leaseKemPub)) fail("wrong-server", "lease key");
  // 4. issuer
  const keys = signerRow(p, l.credId, "lease", x.bootNow);
  // 5. exact agreement
  if (l.authVersion !== p.version || l.shareGen !== p.shareGen) fail("projection-mismatch");
  // 6. signature
  const statement = canonicalLeaseV4({ ...l, leaseKemKeyId: kemKeyId(leaseKemPub), projHash: p.stateHash, sealedDigest: hex(sha256(sealed)) });
  verifyBootSig(keys, TAG_AUTO_UNLOCK_LEASE_V4, statement, l.sig, null);
  // 7. validity
  if (l.issuedAt > x.bootNow + AUTH_SKEW_MS) fail("not-yet-valid");
  if (x.bootNow >= l.expiresAt) fail("expired");
  // 8. durable consume before release
  if (x.store.uses(l.leaseId) >= l.maxUses) fail("lease-exhausted");
  x.store.consume(l.leaseId);
  let share: Bytes;
  try {
    share = hybridOpen(x.leaseKemSeed, TAG_AUTO_UNLOCK_LEASE_V4, leaseContext(l.accountId, l.serverId, l.leaseId, l.shareGen), sealed).plaintext;
  } catch {
    return fail("decrypt-failed");
  }
  if (share.length !== BOOT_SECRET_LEN || x.kBoot.length !== BOOT_SECRET_LEN) fail("decrypt-failed");
  const P = new Uint8Array(BOOT_SECRET_LEN);
  for (let i = 0; i < BOOT_SECRET_LEN; i++) P[i] = share[i]! ^ x.kBoot[i]!;
  share.fill(0);
  return { P, lease: l };
}

// ── `.com`'s mailbox checks (§30.4-§30.9): what it verifies before keeping a posted reply or lease ───────────────

/** What `.com` knows of a server's unlock authority: the projection body from the effective head (unlockProjection). */
export type MailboxProjection = Pick<UnlockProjectionBody, "accountId" | "serverId" | "version" | "stateHash" | "unlockMode" | "unlockers" | "recoveryAuthorities">;

/**
 * A reply posted for a parked request. `.com` is a mailbox, not the authority: it keeps the reply only when the signer
 * holds the permission on its effective head and the signature, the sealed header and the generations agree with the
 * request the box parked (the box checks all of it again at boot against its own projection).
 */
export function checkPostedReplyV3(x: { reply: unknown; request: SecretRequestV3Wire; head: MailboxProjection; now: number }): BootReplyV3Wire {
  const w = parseBootReplyV3(x.reply);
  if (w.serverId !== x.head.serverId || w.accountId !== x.head.accountId) fail("wrong-server");
  if (w.authVersion !== x.request.projVersion) fail("projection-mismatch");
  if (w.kind === "unlock" && w.shareGen !== x.request.shareGen) fail("share-gen-mismatch");
  let keys: { edPub: string; mldsaPub: string };
  let ra: string | null = null;
  if (w.signer.startsWith(RA_PREFIX)) {
    ra = w.signer.slice(RA_PREFIX.length);
    const a = x.head.recoveryAuthorities.find((r) => r.person === ra);
    if (!a) fail("signer-unknown");
    keys = a;
  } else {
    keys = signerRow(x.head as UnlockProjectionBody, w.signer, w.kind === "unlock" ? "unlock" : "restore-unlock", x.now);
  }
  const sealed = hexToBytes(w.sealed);
  const replyKemPub = hexToBytes(x.request.replyKemPub);
  const statement = canonicalBootReplyV3({
    kind: w.kind,
    accountId: w.accountId,
    serverId: w.serverId,
    bootKeyId: x.request.bootKeyId,
    nonce: x.request.nonce,
    replyKemKeyId: kemKeyId(replyKemPub),
    signer: w.signer,
    authVersion: w.authVersion,
    projHash: x.request.projHash,
    shareGen: w.shareGen,
    sealedDigest: hex(sha256(sealed)),
    issuedAt: w.issuedAt,
  });
  verifyBootSig(keys, TAG_BOOT_REPLY_V3, statement, w.sig, ra);
  let header;
  try {
    header = decodeEnvelope(sealed).header;
  } catch {
    return fail("decrypt-failed");
  }
  if (!header.sessionNonce || hex(header.sessionNonce) !== x.request.nonce) fail("nonce-mismatch");
  if (!header.recipientKeyId || hex(header.recipientKeyId) !== kemKeyId(replyKemPub)) fail("reply-key-mismatch");
  return w;
}

/**
 * A lease posted for a server: the signer holds `lease:<server>` on `.com`'s effective head, the server's mode is
 * `lease` (O-11), the lease names this head's version and the generation the box holds (`shareGen`), and it is sealed
 * to the box's lease key. `maxUses`/expiry are checked by form; the box counts uses.
 */
export function checkPostedLeaseV4(x: { lease: unknown; head: MailboxProjection; shareGen: number; leaseKemPub: Bytes; now: number }): LeaseV4Wire {
  const l = parseLeaseV4(x.lease);
  if (l.serverId !== x.head.serverId || l.accountId !== x.head.accountId) fail("wrong-server");
  if (x.head.unlockMode !== "lease") fail("permission-denied", "unattended mode is off");
  const keys = signerRow(x.head as UnlockProjectionBody, l.credId, "lease", x.now);
  if (l.authVersion !== x.head.version || l.shareGen !== x.shareGen) fail("projection-mismatch");
  const sealed = hexToBytes(l.sealed);
  let header;
  try {
    header = decodeEnvelope(sealed).header;
  } catch {
    return fail("bad-encoding", "sealed");
  }
  if (!header.recipientKeyId || hex(header.recipientKeyId) !== kemKeyId(x.leaseKemPub)) fail("wrong-server", "lease key");
  const statement = canonicalLeaseV4({ ...l, leaseKemKeyId: kemKeyId(x.leaseKemPub), projHash: x.head.stateHash, sealedDigest: hex(sha256(sealed)) });
  verifyBootSig(keys, TAG_AUTO_UNLOCK_LEASE_V4, statement, l.sig, null);
  if (l.issuedAt > x.now + AUTH_SKEW_MS) fail("not-yet-valid");
  if (x.now >= l.expiresAt) fail("expired");
  return l;
}
