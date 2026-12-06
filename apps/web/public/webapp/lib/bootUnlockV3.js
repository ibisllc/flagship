// Boot unlock v3 in the browser (pq-suites.md §30.4-§30.9; port of the app side of packages/protocol/src/bootUnlockV3.ts,
// same bytes and codes): check the box's hybrid-signed request, answer it with a reply sealed to its one-time reply key
// and signed by this browser's credential, and seal an unattended-start lease (O-11) to the box's lease key.
// The box side (reply and lease opening) lives only in the premount; the webapp never opens either.
// Vectors: packages/protocol/test-vectors/boot-unlock-v3 (apps/web/tests/webappBootUnlockV3.test.ts).

import { sha256 } from "../vendor/noble-post-quantum/pq-seal.js";
import { hybridOpen, hybridSeal, hybridSealWithRandomness, parseHybridSealPublicKey, pqKeyId, SUITE_HYBRID_SEAL_V1 } from "./voiciCore.js";
import { hybridVerify } from "./pqBinding.js";

export const TAG_UNLOCK_REQUEST_V3 = "flagship/secret-request/v2";
export const TAG_BOOT_REPLY_V3 = "flagship/boot-reply/v3";
export const TAG_AUTO_UNLOCK_LEASE_V4 = "flagship/auto-unlock-lease/v4";
export const REQUEST_LIFETIME_MS = 6 * 3_600_000;
export const LEASE_MAX_USES = 16;
export const BOOT_SECRET_LEN = 64;
const AUTH_SKEW_MS = 300_000;
const SUITE_HYBRID_SIG = 0x0002;
const KEM_PK_HEX = 1216 * 2;
const SIG_HEX = 3373 * 2;
const DOMAIN = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const enc = new TextEncoder();

export class BootUnlockV3Error extends Error {
  constructor(code, detail) {
    super(detail ? `${code}: ${detail}` : code);
    this.name = "BootUnlockV3Error";
    this.code = code;
  }
}
const fail = (code, detail) => {
  throw new BootUnlockV3Error(code, detail);
};

const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const fromHex = (h) => Uint8Array.from(String(h).match(/../g) ?? [], (x) => parseInt(x, 16));
const isHex = (s, bytes) => typeof s === "string" && /^[0-9a-f]*$/.test(s) && (bytes === undefined || s.length === bytes * 2);
const isGen = (n) => Number.isSafeInteger(n) && n >= 1;
const isTime = (n) => Number.isSafeInteger(n) && n >= 0;
const isObj = (x) => typeof x === "object" && x !== null && !Array.isArray(x);

export const kemKeyId = (pk) => toHex(pqKeyId(SUITE_HYBRID_SEAL_V1, pk));
export const sigKeyId = (pk) => toHex(pqKeyId(SUITE_HYBRID_SIG, pk));

function u64be(n) {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n));
  return b;
}

const REQUEST_KEYS = ["v", "purpose", "serverDomain", "bootPubHex", "bootKeyId", "nonce", "replyKemPub", "issuedAt", "expiresAt", "projVersion", "projHash", "shareGen", "sig"];

function exactKeys(o, keys) {
  const got = Object.keys(o).sort().join(",");
  if (got !== [...keys].sort().join(",")) fail("bad-encoding", "fields");
}

function checkRequest(r) {
  if (!DOMAIN.test(r.serverDomain) || !isHex(r.bootPubHex, 32) || !isHex(r.bootKeyId, 32) || !isHex(r.nonce, 32)) fail("bad-encoding");
  if (!isHex(r.replyKemPub) || r.replyKemPub.length !== KEM_PK_HEX || !isHex(r.projHash, 32) || !isGen(r.projVersion) || !isGen(r.shareGen)) fail("bad-encoding");
  if (!isTime(r.issuedAt) || r.expiresAt !== r.issuedAt + REQUEST_LIFETIME_MS) fail("bad-encoding", "lifetime");
}

export function canonicalSecretRequestV3(r) {
  checkRequest(r);
  return enc.encode([TAG_UNLOCK_REQUEST_V3, r.serverDomain, r.bootPubHex, "unlock-key", r.nonce, kemKeyId(fromHex(r.replyKemPub)), r.issuedAt, r.expiresAt, r.projVersion, r.projHash, r.shareGen].join("|"));
}

/** The request under the boot hybrid key (Ed ‖ ML-DSA) the verified boot-key binding names; same refusals as the TS. */
export function verifySecretRequestV3(wire, bootHybridPublicKey, now) {
  if (!isObj(wire)) fail("bad-encoding");
  if (wire.v !== 3) fail("unsupported-version", String(wire.v));
  exactKeys(wire, REQUEST_KEYS);
  if (wire.purpose !== "unlock-key" || typeof wire.sig !== "string") fail("bad-encoding");
  checkRequest(wire);
  try {
    parseHybridSealPublicKey(fromHex(wire.replyKemPub));
  } catch {
    fail("bad-public-key", "reply key");
  }
  if (sigKeyId(bootHybridPublicKey) !== wire.bootKeyId || toHex(bootHybridPublicKey.subarray(0, 32)) !== wire.bootPubHex) fail("wrong-server", "boot key");
  if (!isHex(wire.sig) || wire.sig.length !== SIG_HEX) fail("bad-signature");
  if (!hybridVerify(bootHybridPublicKey, TAG_UNLOCK_REQUEST_V3, canonicalSecretRequestV3(wire), fromHex(wire.sig))) fail("bad-signature");
  if (wire.issuedAt > now + AUTH_SKEW_MS) fail("not-yet-valid");
  if (now >= wire.expiresAt) fail("expired");
  return wire;
}

const RA_PREFIX = "recovery-authority:";

function isSigner(s, kind) {
  if (typeof s !== "string") return false;
  if (s.length === 64 && isHex(s)) return true;
  return kind === "restore" && s.startsWith(RA_PREFIX) && isHex(s.slice(RA_PREFIX.length), 16);
}

export function canonicalBootReplyV3(s) {
  return enc.encode([TAG_BOOT_REPLY_V3, s.kind, s.accountId, s.serverId, s.bootKeyId, s.nonce, s.replyKemKeyId, s.signer, s.authVersion, s.projHash, s.shareGen, s.sealedDigest, s.issuedAt].join("|"));
}

const replyContext = (kind, accountId, serverId, nonce, shareGen) => [fromHex(accountId), fromHex(serverId), enc.encode(kind), fromHex(nonce), u64be(shareGen)];

/**
 * Answer a verified request: seal `secret` (S for `unlock`, P for `restore`; 64 bytes) to its reply key and sign it
 * (encrypt-then-sign) with `sign(purpose, payload)`, this browser credential's signer (async; returns `{cred, ed, mldsa}`).
 * `request` is the verified wire; `eseed` is for vectors only.
 */
export async function buildBootReplyV3({ kind, accountId, serverId, request, signer, secret, issuedAt }, sign, eseed) {
  if ((kind !== "unlock" && kind !== "restore") || !isSigner(signer, kind)) fail("bad-encoding");
  if (!isHex(accountId, 16) || !isHex(serverId, 32) || secret.length !== BOOT_SECRET_LEN || !isTime(issuedAt)) fail("bad-encoding");
  const pk = fromHex(request.replyKemPub);
  const opts = { purpose: TAG_BOOT_REPLY_V3, senderKeyId: new Uint8Array(32), issuedAt, sessionNonce: fromHex(request.nonce) };
  const ctx = replyContext(kind, accountId, serverId, request.nonce, request.shareGen);
  const sealed = eseed ? hybridSealWithRandomness(pk, opts, ctx, secret, eseed) : hybridSeal(pk, opts, ctx, secret);
  const statement = canonicalBootReplyV3({
    kind, accountId, serverId, bootKeyId: request.bootKeyId, nonce: request.nonce, replyKemKeyId: kemKeyId(pk), signer,
    authVersion: request.projVersion, projHash: request.projHash, shareGen: request.shareGen, sealedDigest: toHex(sha256(sealed)), issuedAt,
  });
  return {
    v: 3, kind, accountId, serverId, signer, authVersion: request.projVersion, shareGen: request.shareGen, issuedAt,
    sealed: toHex(sealed), sig: await sign(TAG_BOOT_REPLY_V3, statement),
  };
}

export function canonicalLeaseV4(s) {
  return enc.encode([TAG_AUTO_UNLOCK_LEASE_V4, s.accountId, s.serverId, s.leaseKemKeyId, s.leaseId, s.shareGen, s.credId, s.authVersion, s.projHash, s.sealedDigest, s.issuedAt, s.expiresAt, s.maxUses].join("|"));
}

/**
 * Seal the boot share S to the box's lease key for the projection `(authVersion, projHash, shareGen)` and sign it (O-11:
 * only while the server's unlock mode is `lease`; the box refuses a lease otherwise). A lease is re-deposited when the
 * projection moves (a credential change, a new share generation): `.com` keeps at most four live leases a server.
 */
export async function sealLeaseV4(x, sign, eseed) {
  const { accountId, serverId, leaseKemPub, leaseId, shareGen, credId, authVersion, projHash, share, issuedAt, expiresAt, maxUses } = x;
  if (!isHex(accountId, 16) || !isHex(serverId, 32) || !isHex(leaseId, 16) || !isHex(credId, 32) || !isHex(projHash, 32)) fail("bad-encoding");
  if (!isGen(shareGen) || !isGen(authVersion) || !isTime(issuedAt) || !isTime(expiresAt) || expiresAt <= issuedAt) fail("bad-encoding");
  if (!isGen(maxUses) || maxUses > LEASE_MAX_USES) fail("bad-encoding");
  if (share.length !== BOOT_SECRET_LEN) fail("bad-encoding", "share length");
  const pk = typeof leaseKemPub === "string" ? fromHex(leaseKemPub) : leaseKemPub;
  const opts = { purpose: TAG_AUTO_UNLOCK_LEASE_V4, senderKeyId: new Uint8Array(32), issuedAt, expiresAt };
  const ctx = [fromHex(accountId), fromHex(serverId), fromHex(leaseId), u64be(shareGen)];
  const sealed = eseed ? hybridSealWithRandomness(pk, opts, ctx, share, eseed) : hybridSeal(pk, opts, ctx, share);
  const statement = canonicalLeaseV4({ accountId, serverId, leaseKemKeyId: kemKeyId(pk), leaseId, shareGen, credId, authVersion, projHash, sealedDigest: toHex(sha256(sealed)), issuedAt, expiresAt, maxUses });
  return { v: 4, accountId, serverId, leaseId, shareGen, credId, authVersion, issuedAt, expiresAt, maxUses, sealed: toHex(sealed), sig: await sign(TAG_AUTO_UNLOCK_LEASE_V4, statement) };
}

// ── the credential's own unlock wrap (§30.2) ─────────────────────────────────

export const TAG_DISK_UNLOCK_WRAP = "flagship/disk-unlock-wrap/v1";
const WRAP_KEYS = ["v", "accountId", "serverId", "credId", "shareGen", "shareId", "authVersion", "sealed"];

export function parseUnlockWrap(x) {
  if (!isObj(x)) fail("bad-encoding");
  if (x.v !== 1) fail("unsupported-version", String(x.v));
  exactKeys(x, WRAP_KEYS);
  if (!isHex(x.accountId, 16) || !isHex(x.serverId, 32) || !isHex(x.credId, 32) || !isHex(x.shareId, 16)) fail("bad-encoding");
  if (!isGen(x.shareGen) || !isGen(x.authVersion)) fail("bad-encoding");
  if (typeof x.sealed !== "string" || x.sealed.length === 0 || x.sealed.length % 2 !== 0 || !isHex(x.sealed)) fail("bad-encoding", "sealed");
  return x;
}

/** Opens this credential's wrap with its unlock KEM seed: returns S (64 bytes). Any cryptographic failure is `decrypt-failed`. */
export function openUnlockWrap(kemUnlockSeed, wire, expect) {
  const w = parseUnlockWrap(wire);
  if (w.accountId !== expect.accountId || w.serverId !== expect.serverId || w.credId !== expect.credId) fail("wrong-server");
  try {
    const ctx = [fromHex(w.accountId), fromHex(w.serverId), u64be(w.shareGen), fromHex(w.credId), u64be(w.authVersion)];
    const { header, plaintext } = hybridOpen(kemUnlockSeed, TAG_DISK_UNLOCK_WRAP, ctx, fromHex(w.sealed));
    if (toHex(header.senderKeyId) !== w.serverId || plaintext.length !== BOOT_SECRET_LEN) fail("decrypt-failed");
    return { share: plaintext, wrap: w };
  } catch (e) {
    if (e instanceof BootUnlockV3Error) throw e;
    return fail("decrypt-failed");
  }
}
