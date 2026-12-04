// Boot unlock v2 in the browser (pq-suites.md §19; port of packages/protocol/src/bootUnlockV2.ts, same bytes and
// codes): the box's v2 boot material (the STK's hybrid vouch for the boot key's ML-DSA half and lease key), the
// box's hybrid-signed request with its per-boot reply key, the hybrid-sealed reply signed by the account key's hybrid
// key (its ML-DSA half derived, lib/accountIrkPq.js), and v3 auto-unlock leases. Vectors:
// packages/protocol/test-vectors/boot-unlock-v2.

import { sha512 } from "../vendor/noble-post-quantum/pq-seal.js";
import { hybridSeal, hybridSealWithRandomness, parseHybridSealPublicKey, pqKeyId, SUITE_HYBRID_SEAL_V1, TAG_ENVELOPE_V2 } from "./voiciCore.js";
import { hybridVerify, verifyPqKeyBinding } from "./pqBinding.js";

export const TAG_BOOT_KEY_BINDING_V3 = "flagship/boot-key-binding/v3";
export const TAG_SECRET_REQUEST_V2 = "flagship/secret-request/v2";
export const TAG_BOOT_REPLY_V2 = "flagship/boot-reply/v2";
export const TAG_AUTO_UNLOCK_LEASE_V3 = "flagship/auto-unlock-lease/v3";
const SUITE_HYBRID_SIG = 0x0002;
const CUSTODIES = ["software", "tpm"];
const DOMAIN = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
const HEX32 = /^[0-9a-f]{64}$/;
const HEXRE = /^[0-9a-f]+$/;
const LEASE_ID = /^[0-9a-f]{32}$/;
const MLDSA_PK_HEX = 1952 * 2;
const KEM_PK_HEX = 1216 * 2;
const SIG_LEN = 3373;
const MAX_KEY = 1024;
const enc = new TextEncoder();

export class BootUnlockV2Error extends Error {
  constructor(code) {
    super(code);
    this.name = "BootUnlockV2Error";
    this.code = code;
  }
}
const fail = (code) => {
  throw new BootUnlockV2Error(code);
};

const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const fromHex = (h) => Uint8Array.from(String(h).match(/../g) ?? [], (x) => parseInt(x, 16));
const concat = (...a) => {
  const out = new Uint8Array(a.reduce((n, x) => n + x.length, 0));
  let o = 0;
  for (const x of a) {
    out.set(x, o);
    o += x.length;
  }
  return out;
};

export const hybridKeyIdHex = (pk) => toHex(pqKeyId(SUITE_HYBRID_SIG, pk));
export const kemKeyIdHex = (pk) => toHex(pqKeyId(SUITE_HYBRID_SEAL_V1, pk));

/** True when `sealed` is a v2 envelope (a v1 seal starts with a random X25519 point). */
export function isV2Sealed(sealed) {
  const magic = enc.encode(TAG_ENVELOPE_V2);
  if (sealed.length < magic.length + 1 || sealed[0] !== magic.length) return false;
  for (let i = 0; i < magic.length; i++) if (sealed[i + 1] !== magic[i]) return false;
  return true;
}

function checkStatement(s) {
  if (typeof s.serverDomain !== "string" || !DOMAIN.test(s.serverDomain)) fail("v2-malformed");
  if (typeof s.bootPubHex !== "string" || !HEX32.test(s.bootPubHex)) fail("v2-malformed");
  if (typeof s.bootMldsaPubHex !== "string" || s.bootMldsaPubHex.length !== MLDSA_PK_HEX || !HEXRE.test(s.bootMldsaPubHex)) fail("v2-malformed");
  if (typeof s.leaseKemPubHex !== "string" || s.leaseKemPubHex.length !== KEM_PK_HEX || !HEXRE.test(s.leaseKemPubHex)) fail("v2-malformed");
  if (!CUSTODIES.includes(s.custody)) fail("v2-malformed");
  if (!Number.isSafeInteger(s.issuedAt) || s.issuedAt < 0) fail("v2-malformed");
}

export function canonicalBootKeyBindingV3(s) {
  checkStatement(s);
  return enc.encode([
    TAG_BOOT_KEY_BINDING_V3, s.serverDomain, s.bootPubHex, hybridKeyIdHex(fromHex(s.bootPubHex + s.bootMldsaPubHex)),
    kemKeyIdHex(fromHex(s.leaseKemPubHex)), s.custody, String(s.issuedAt),
  ].join("|"));
}

/**
 * The box's v2 boot material `.com` serves as `pq` beside the boot-key binding, verified under what this browser
 * already trusts: the boot key it adopted through the pinned STK, and the STK's verified `box-stk` binding.
 */
export function verifyBootPq(wire, { serverDomain, bootPubHex, stkBinding, now, pinnedBootMldsaPubHex = null }) {
  if (typeof wire !== "object" || wire === null || Array.isArray(wire)) fail("v2-malformed");
  if (Object.keys(wire).sort().join(",") !== "bootBinding,bootMldsaPubHex,bootPubHex,custody,issuedAt,leaseKemPubHex,serverDomain,stkSignature,v" || wire.v !== 1) fail("v2-malformed");
  checkStatement(wire);
  if (typeof wire.stkSignature !== "string" || wire.stkSignature.length !== SIG_LEN * 2 || !HEXRE.test(wire.stkSignature)) fail("v2-malformed");
  if (wire.serverDomain !== String(serverDomain).toLowerCase() || wire.bootPubHex !== String(bootPubHex).toLowerCase()) fail("material-boot-key");
  if (!stkBinding || stkBinding.role !== "box-stk" || stkBinding.subjectId !== wire.serverDomain) fail("material-signature");
  let boot;
  try {
    boot = verifyPqKeyBinding(wire.bootBinding, {
      role: "boot-key", subjectId: wire.serverDomain, ed25519PubHex: wire.bootPubHex,
      mldsaPubHex: pinnedBootMldsaPubHex ?? wire.bootMldsaPubHex, now,
    });
  } catch {
    fail("material-binding");
  }
  if (boot.mldsaPubHex !== wire.bootMldsaPubHex) fail("material-binding");
  const kem = fromHex(wire.leaseKemPubHex);
  try {
    parseHybridSealPublicKey(kem);
  } catch {
    fail("v2-malformed");
  }
  if (!hybridVerify(stkBinding.hybridPublicKey, TAG_BOOT_KEY_BINDING_V3, canonicalBootKeyBindingV3(wire), fromHex(wire.stkSignature))) fail("material-signature");
  return Object.freeze({
    serverDomain: wire.serverDomain, bootPubHex: wire.bootPubHex, bootHybridPublicKey: boot.hybridPublicKey,
    leaseKemPublicKey: kem, leaseKemKeyIdHex: kemKeyIdHex(kem), custody: wire.custody, issuedAt: wire.issuedAt,
  });
}

export function canonicalSecretRequestV2(r) {
  if (!DOMAIN.test(r.serverDomain) || !HEX32.test(r.bootPubHex) || r.purpose !== "unlock-key" || !HEX32.test(r.nonceHex)) fail("v2-malformed");
  if (r.replyKemPubHex.length !== KEM_PK_HEX || !Number.isSafeInteger(r.issuedAt) || r.issuedAt < 0) fail("v2-malformed");
  return enc.encode([TAG_SECRET_REQUEST_V2, r.serverDomain, r.bootPubHex, r.purpose, r.nonceHex, kemKeyIdHex(fromHex(r.replyKemPubHex)), String(r.issuedAt)].join("|"));
}

/** The box's request `pq` wire, checked under the boot key's hybrid key from verified material; returns the reply key (hex). */
export function verifySecretRequestV2(v1, pq, material) {
  if (typeof pq !== "object" || pq === null) fail("v2-malformed");
  if (Object.keys(pq).sort().join(",") !== "replyKemPubHex,signature,v" || pq.v !== 2) fail("v2-malformed");
  if (typeof pq.replyKemPubHex !== "string" || typeof pq.signature !== "string" || pq.signature.length !== SIG_LEN * 2) fail("v2-malformed");
  if (String(v1.serverDomain).toLowerCase() !== material.serverDomain || String(v1.bootPubHex).toLowerCase() !== material.bootPubHex) fail("other-server");
  if (v1.purpose !== "unlock-key") fail("v2-malformed");
  const r = {
    serverDomain: material.serverDomain, bootPubHex: material.bootPubHex, purpose: "unlock-key",
    nonceHex: String(v1.nonceHex).toLowerCase(), replyKemPubHex: pq.replyKemPubHex.toLowerCase(), issuedAt: v1.issuedAt,
  };
  try {
    parseHybridSealPublicKey(fromHex(r.replyKemPubHex));
  } catch {
    fail("v2-malformed");
  }
  if (!hybridVerify(material.bootHybridPublicKey, TAG_SECRET_REQUEST_V2, canonicalSecretRequestV2(r), fromHex(pq.signature.toLowerCase()))) fail("request-signature");
  return r.replyKemPubHex;
}

export function canonicalBootReplyV2(c, keyDigestHex, issuedAt) {
  return enc.encode([TAG_BOOT_REPLY_V2, c.serverDomain, c.bootPubHex, "unlock-key", c.nonceHex, kemKeyIdHex(fromHex(c.replyKemPubHex)), keyDigestHex, String(issuedAt)].join("|"));
}

function packKeyAndSig(key, sig) {
  if (key.length === 0 || key.length > MAX_KEY) fail("v2-malformed");
  if (sig.length !== SIG_LEN) fail("owner-signature");
  return concat(Uint8Array.of(key.length >> 8, key.length & 0xff), key, sig);
}

function normCtx(c) {
  const n = { serverDomain: String(c.serverDomain).toLowerCase(), bootPubHex: String(c.bootPubHex).toLowerCase(), nonceHex: String(c.nonceHex).toLowerCase(), replyKemPubHex: String(c.replyKemPubHex).toLowerCase() };
  if (!DOMAIN.test(n.serverDomain) || !HEX32.test(n.bootPubHex) || !HEX32.test(n.nonceHex) || n.replyKemPubHex.length !== KEM_PK_HEX) fail("v2-malformed");
  return n;
}

/**
 * Seal `diskKey` to the request's reply key and sign it as the owner. `sign(purpose, payload)` is the account key's
 * hybrid signer (async, 3373 bytes); `randomness` is for vectors only.
 */
export async function buildBootReplyV2({ ctx, diskKey, ownerHybridPublicKey, sign, issuedAt, randomness }) {
  const c = normCtx(ctx);
  const sig = await sign(TAG_BOOT_REPLY_V2, canonicalBootReplyV2(c, toHex(sha512(diskKey)), issuedAt));
  const plaintext = packKeyAndSig(diskKey, sig);
  const opts = { purpose: TAG_BOOT_REPLY_V2, senderKeyId: pqKeyId(SUITE_HYBRID_SIG, ownerHybridPublicKey), issuedAt, sessionNonce: fromHex(c.nonceHex) };
  const context = [enc.encode(c.serverDomain), fromHex(c.bootPubHex), enc.encode("unlock-key"), fromHex(c.nonceHex)];
  try {
    return randomness
      ? hybridSealWithRandomness(fromHex(c.replyKemPubHex), opts, context, plaintext, randomness)
      : hybridSeal(fromHex(c.replyKemPubHex), opts, context, plaintext);
  } finally {
    plaintext.fill(0);
  }
}

export function canonicalLeaseV3(l, leaseKemKeyId, keyDigestHex) {
  if (!DOMAIN.test(l.serverDomain) || !HEX32.test(l.bootPubHex) || !LEASE_ID.test(l.leaseId)) fail("v2-malformed");
  return enc.encode([TAG_AUTO_UNLOCK_LEASE_V3, l.serverDomain, l.bootPubHex, leaseKemKeyId, l.leaseId, keyDigestHex, String(l.issuedAt), String(l.expiresAt), String(l.maxUses ?? -1)].join("|"));
}

function normLease(l) {
  const n = { serverDomain: String(l.serverDomain).toLowerCase(), bootPubHex: String(l.bootPubHex).toLowerCase(), leaseId: String(l.leaseId).toLowerCase(), issuedAt: l.issuedAt, expiresAt: l.expiresAt };
  if (l.maxUses !== undefined) n.maxUses = l.maxUses;
  if (!Number.isSafeInteger(n.issuedAt) || !Number.isSafeInteger(n.expiresAt) || n.expiresAt <= n.issuedAt) fail("v2-malformed");
  if (n.maxUses !== undefined && (!Number.isSafeInteger(n.maxUses) || n.maxUses < 1)) fail("v2-malformed");
  return n;
}

/** The `sealedKey` of a v3 lease: the disk key hybrid-sealed to the box's lease key, with the owner's signature inside. */
export async function sealLeaseV3({ lease, leaseKemPublicKey, diskKey, ownerHybridPublicKey, sign, randomness }) {
  const l = normLease(lease);
  const sig = await sign(TAG_AUTO_UNLOCK_LEASE_V3, canonicalLeaseV3(l, kemKeyIdHex(leaseKemPublicKey), toHex(sha512(diskKey))));
  const plaintext = packKeyAndSig(diskKey, sig);
  const opts = { purpose: TAG_AUTO_UNLOCK_LEASE_V3, senderKeyId: pqKeyId(SUITE_HYBRID_SIG, ownerHybridPublicKey), issuedAt: l.issuedAt, expiresAt: l.expiresAt };
  const context = [enc.encode(l.serverDomain), fromHex(l.bootPubHex), enc.encode(l.leaseId)];
  try {
    return randomness
      ? hybridSealWithRandomness(leaseKemPublicKey, opts, context, plaintext, randomness)
      : hybridSeal(leaseKemPublicKey, opts, context, plaintext);
  } finally {
    plaintext.fill(0);
  }
}
