// The box's X-Wing receive key (pq-suites.md §23; packages/protocol/src/boxKem.ts, same checks and codes).
// keyd holds it next to the STK; the STK's hybrid key vouches for it:
//   flagship/box-kem-binding/v1|<serverDomain>|<stkPubHex>|<kemKeyIdHex>|<issuedAt>
// The webapp seals the SWK, the CGK and their re-keys only to a receive key it verified under the box's
// box-stk binding, itself checked under the STK this browser pinned. Vectors: test-vectors/box-kem.

import { hybridOpen, hybridSeal, hybridSealWithRandomness, parseHybridSealPublicKey, pqKeyId, SUITE_HYBRID_SEAL_V1 } from "./voiciCore.js";
import { hybridVerify, verifyPqKeyBinding } from "./pqBinding.js";

export const TAG_BOX_KEM_BINDING = "flagship/box-kem-binding/v1";
export const PURPOSE_SWK_DELIVERY_V2 = "flagship/swk-delivery/v2";
export const PURPOSE_CGK_DELIVERY_V2 = "flagship/cgk-delivery/v2";
export const PURPOSE_SWK_REKEY_SEAL = "flagship/swk-rekey-seal/v1";
export const PURPOSE_CGK_REKEY_SEAL = "flagship/cgk-rekey-seal/v1";
export const PURPOSE_DISK_REKEY_SEAL = "flagship/disk-rekey-seal/v1";
const REKEY_WITH_EPOCH = new Set([PURPOSE_SWK_REKEY_SEAL, PURPOSE_CGK_REKEY_SEAL]);
const PURPOSES = new Set([PURPOSE_SWK_DELIVERY_V2, PURPOSE_CGK_DELIVERY_V2, PURPOSE_SWK_REKEY_SEAL, PURPOSE_CGK_REKEY_SEAL, PURPOSE_DISK_REKEY_SEAL]);
const DOMAIN = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
const HEX32 = /^[0-9a-f]{64}$/;
const SIG_HEX_LEN = 3373 * 2;
const enc = new TextEncoder();
const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const fromHex = (h) => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));

export class BoxKemError extends Error {
  constructor(code) {
    super(code);
    this.name = "BoxKemError";
    this.code = code;
  }
}
const fail = (code) => {
  throw new BoxKemError(code);
};

export function boxKemKeyIdHex(kemPub) {
  return toHex(pqKeyId(SUITE_HYBRID_SEAL_V1, kemPub));
}

function checkStatement(s) {
  if (typeof s.serverDomain !== "string" || !DOMAIN.test(s.serverDomain)) fail("kem-malformed");
  if (typeof s.stkPubHex !== "string" || !HEX32.test(s.stkPubHex)) fail("kem-malformed");
  if (typeof s.kemPubHex !== "string" || s.kemPubHex.length !== 2432 || !/^[0-9a-f]+$/.test(s.kemPubHex)) fail("kem-malformed");
  if (!Number.isSafeInteger(s.issuedAt) || s.issuedAt < 0) fail("kem-malformed");
  try {
    parseHybridSealPublicKey(fromHex(s.kemPubHex));
  } catch {
    fail("kem-malformed");
  }
}

export function canonicalBoxKemBinding(s) {
  checkStatement(s);
  return enc.encode([TAG_BOX_KEM_BINDING, s.serverDomain, s.stkPubHex, boxKemKeyIdHex(fromHex(s.kemPubHex)), String(s.issuedAt)].join("|"));
}

/** The receive key, verified under the box-stk binding `stkBinding` (from verifyPqKeyBinding). */
export function verifyBoxKemBinding(wire, { serverDomain, stkBinding }) {
  if (typeof wire !== "object" || wire === null || Array.isArray(wire)) fail("kem-malformed");
  if (Object.keys(wire).sort().join(",") !== "issuedAt,kemPubHex,serverDomain,signature,stkPubHex,v" || wire.v !== 1) fail("kem-malformed");
  checkStatement(wire);
  if (typeof wire.signature !== "string" || wire.signature.length !== SIG_HEX_LEN || !/^[0-9a-f]+$/.test(wire.signature)) fail("kem-malformed");
  const domain = String(serverDomain).toLowerCase();
  if (wire.serverDomain !== domain) fail("kem-stk");
  if (stkBinding.role !== "box-stk" || stkBinding.subjectId !== domain || stkBinding.ed25519PubHex !== wire.stkPubHex) fail("kem-stk");
  if (!hybridVerify(stkBinding.hybridPublicKey, TAG_BOX_KEM_BINDING, canonicalBoxKemBinding(wire), fromHex(wire.signature))) fail("kem-signature");
  return fromHex(wire.kemPubHex);
}

export function boxSealContext(serverDomain, purpose, toEpoch) {
  const domain = String(serverDomain).toLowerCase();
  if (!DOMAIN.test(domain) || !PURPOSES.has(purpose)) fail("kem-malformed");
  if (REKEY_WITH_EPOCH.has(purpose) !== (toEpoch !== undefined)) fail("kem-malformed");
  if (toEpoch !== undefined && (!Number.isSafeInteger(toEpoch) || toEpoch < 0)) fail("kem-malformed");
  return toEpoch === undefined ? [enc.encode(domain)] : [enc.encode(domain), enc.encode(String(toEpoch))];
}

/** Seals a secret to the box's receive key (`eseed` for vectors only). */
export function sealToBox({ boxKemPub, purpose, serverDomain, toEpoch, plaintext, issuedAt, eseed }) {
  const ctx = boxSealContext(serverDomain, purpose, toEpoch);
  const opts = { purpose, senderKeyId: new Uint8Array(32), issuedAt };
  return eseed ? hybridSealWithRandomness(boxKemPub, opts, ctx, plaintext, eseed) : hybridSeal(boxKemPub, opts, ctx, plaintext);
}

/** Tests only (keyd opens these on a box). */
export function openAtBox({ kemSeed, purpose, serverDomain, toEpoch, sealed }) {
  return hybridOpen(kemSeed, purpose, boxSealContext(serverDomain, purpose, toEpoch), sealed).plaintext;
}

/**
 * The box's receive key from `.com`, verified: the box-stk binding under the STK this browser pinned
 * (`stkPubHex`), then the receive key under that binding. Throws when either is missing or wrong:
 * nothing is sealed to a box whose receive key the browser could not check.
 */
export async function fetchVerifiedBoxKem({ comBase, serverDomain, stkPubHex, fetch: f = fetch, now = Date.now }) {
  const domain = String(serverDomain).toLowerCase();
  const get = async (path) => {
    const r = await f(`${comBase}/api/server/${encodeURIComponent(domain)}/${path}`, { cache: "no-store" });
    if (r.status === 404) throw new BoxKemError("kem-missing");
    if (!r.ok) throw new BoxKemError(`kem-http-${r.status}`);
    return r.json();
  };
  const stkBinding = verifyPqKeyBinding(await get("pq-key-binding"), { role: "box-stk", subjectId: domain, ed25519PubHex: stkPubHex, now: now() });
  return verifyBoxKemBinding(await get("box-kem"), { serverDomain: domain, stkBinding });
}
