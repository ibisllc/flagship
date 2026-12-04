/**
 * The box's receive key (pq-suites.md §23, 0.5 gate B-11): an X-Wing key keyd holds next to the
 * STK (`identity-kem.key`, OS RNG), the only key secrets are sealed to for the box itself. The STK's
 * hybrid key vouches for it:
 *
 *   flagship/box-kem-binding/v1|<serverDomain>|<stkPubHex>|<kemKeyIdHex>|<issuedAt>     (keyd sign.hybrid)
 *
 * `.com` stores the wire beside the box's `box-stk` binding (D1 0181) and serves it as `kem` on
 * `GET /api/server/:host/pq-key-binding`; phones verify it under the STK binding they verified.
 *
 * Seals to the box use `flagship/hybrid-seal/v1` with the purpose of what they carry and the
 * context [utf8(serverDomain), …]:
 *   flagship/swk-delivery/v2, flagship/cgk-delivery/v2          the owner's first SWK / CGK
 *   flagship/swk-rekey-seal/v1, flagship/cgk-rekey-seal/v1      a replacement after an account-key change
 *                                                               (context + decimal toEpoch)
 *   flagship/disk-rekey-seal/v1                                 the disk passphrase for a keyslot change
 *                                                               (its plaintext names the epoch)
 * Vectors: test-vectors/box-kem/vectors.json (tools/box-kem-vectors.ts).
 */
import {
  HYBRID_SIG_LEN,
  SUITE_HYBRID_SEAL_V1,
  hybridOpen,
  hybridSeal,
  hybridSealWithRandomness,
  hybridVerify,
  parseHybridSealPublicKey,
  pqKeyId,
} from "./pqHybrid.js";
import type { VerifiedPqKeyBinding } from "./pqTrust.js";
import type { Bytes } from "./types.js";

export const TAG_BOX_KEM_BINDING = "flagship/box-kem-binding/v1";
export const PURPOSE_SWK_DELIVERY_V2 = "flagship/swk-delivery/v2";
export const PURPOSE_CGK_DELIVERY_V2 = "flagship/cgk-delivery/v2";
export const PURPOSE_SWK_REKEY_SEAL = "flagship/swk-rekey-seal/v1";
export const PURPOSE_CGK_REKEY_SEAL = "flagship/cgk-rekey-seal/v1";
export const PURPOSE_DISK_REKEY_SEAL = "flagship/disk-rekey-seal/v1";
export type BoxSealPurpose =
  | typeof PURPOSE_DISK_REKEY_SEAL
  | typeof PURPOSE_SWK_DELIVERY_V2
  | typeof PURPOSE_CGK_DELIVERY_V2
  | typeof PURPOSE_SWK_REKEY_SEAL
  | typeof PURPOSE_CGK_REKEY_SEAL;

const BOX_SEAL_SENDER = new Uint8Array(32);
const DOMAIN = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
const HEX32 = /^[0-9a-f]{64}$/;
const KEM_PK_HEX = 1216 * 2;
const enc = new TextEncoder();

export class BoxKemError extends Error {
  constructor(readonly code: "kem-malformed" | "kem-stk" | "kem-signature") {
    super(code);
    this.name = "BoxKemError";
  }
}

const toHex = (b: Bytes) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const fromHex = (h: string): Bytes => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));

export function boxKemKeyIdHex(kemPub: Bytes): string {
  return toHex(pqKeyId(SUITE_HYBRID_SEAL_V1, kemPub));
}

export interface BoxKemStatement {
  serverDomain: string;
  stkPubHex: string;
  kemPubHex: string;
  issuedAt: number;
}

export interface BoxKemWire extends BoxKemStatement {
  v: 1;
  /** The STK's hybrid signature over the statement, hex. */
  signature: string;
}

function checkStatement(s: BoxKemStatement): void {
  if (typeof s.serverDomain !== "string" || !DOMAIN.test(s.serverDomain)) throw new BoxKemError("kem-malformed");
  if (typeof s.stkPubHex !== "string" || !HEX32.test(s.stkPubHex)) throw new BoxKemError("kem-malformed");
  if (typeof s.kemPubHex !== "string" || s.kemPubHex.length !== KEM_PK_HEX || !/^[0-9a-f]+$/.test(s.kemPubHex)) {
    throw new BoxKemError("kem-malformed");
  }
  if (!Number.isSafeInteger(s.issuedAt) || s.issuedAt < 0) throw new BoxKemError("kem-malformed");
  try {
    parseHybridSealPublicKey(fromHex(s.kemPubHex));
  } catch {
    throw new BoxKemError("kem-malformed");
  }
}

export function canonicalBoxKemBinding(s: BoxKemStatement): Bytes {
  checkStatement(s);
  return enc.encode(
    [TAG_BOX_KEM_BINDING, s.serverDomain, s.stkPubHex, boxKemKeyIdHex(fromHex(s.kemPubHex)), String(s.issuedAt)].join("|"),
  );
}

/** Box side: the wire, signed by keyd's `sign.hybrid` (the STK and its ML-DSA key). */
export function signBoxKemBinding(s: BoxKemStatement, stkHybrid: (msg: Bytes) => Bytes): BoxKemWire {
  const signature = stkHybrid(canonicalBoxKemBinding(s));
  return { v: 1, serverDomain: s.serverDomain, stkPubHex: s.stkPubHex, kemPubHex: s.kemPubHex, issuedAt: s.issuedAt, signature: toHex(signature) };
}

/**
 * Verifies the box's receive key under the STK binding the caller already verified (role
 * `box-stk`, subject the server). Returns the X-Wing public key. Codes: `kem-malformed`,
 * `kem-stk` (another server or STK), `kem-signature`.
 */
export function verifyBoxKemBinding(wire: unknown, expect: { serverDomain: string; stkBinding: VerifiedPqKeyBinding }): Bytes {
  if (typeof wire !== "object" || wire === null || Array.isArray(wire)) throw new BoxKemError("kem-malformed");
  const o = wire as Record<string, unknown>;
  if (Object.keys(o).sort().join(",") !== "issuedAt,kemPubHex,serverDomain,signature,stkPubHex,v" || o.v !== 1) {
    throw new BoxKemError("kem-malformed");
  }
  const w = o as unknown as BoxKemWire;
  checkStatement(w);
  if (typeof w.signature !== "string" || w.signature.length !== HYBRID_SIG_LEN * 2 || !/^[0-9a-f]+$/.test(w.signature)) {
    throw new BoxKemError("kem-malformed");
  }
  const domain = expect.serverDomain.toLowerCase();
  if (w.serverDomain !== domain) throw new BoxKemError("kem-stk");
  const b = expect.stkBinding;
  if (b.role !== "box-stk" || b.subjectId !== domain || b.ed25519PubHex !== w.stkPubHex) throw new BoxKemError("kem-stk");
  try {
    hybridVerify(b.hybridPublicKey, TAG_BOX_KEM_BINDING, canonicalBoxKemBinding(w), fromHex(w.signature));
  } catch {
    throw new BoxKemError("kem-signature");
  }
  return fromHex(w.kemPubHex);
}

export function boxSealContext(serverDomain: string, purpose: BoxSealPurpose, toEpoch?: number): Bytes[] {
  const domain = serverDomain.toLowerCase();
  if (!DOMAIN.test(domain)) throw new BoxKemError("kem-malformed");
  const rekey = purpose === PURPOSE_SWK_REKEY_SEAL || purpose === PURPOSE_CGK_REKEY_SEAL;
  if (rekey !== (toEpoch !== undefined)) throw new BoxKemError("kem-malformed");
  if (toEpoch !== undefined && (!Number.isSafeInteger(toEpoch) || toEpoch < 0)) throw new BoxKemError("kem-malformed");
  return toEpoch === undefined ? [enc.encode(domain)] : [enc.encode(domain), enc.encode(String(toEpoch))];
}

/** Seals a secret to the box's receive key. */
export function sealToBox(args: {
  boxKemPub: Bytes;
  purpose: BoxSealPurpose;
  serverDomain: string;
  toEpoch?: number;
  plaintext: Bytes;
  issuedAt: number;
  /** Vectors only. */
  eseed?: Bytes;
}): Bytes {
  const ctx = boxSealContext(args.serverDomain, args.purpose, args.toEpoch);
  const opts = { purpose: args.purpose, senderKeyId: BOX_SEAL_SENDER, issuedAt: args.issuedAt };
  return args.eseed
    ? hybridSealWithRandomness(args.boxKemPub, opts, ctx, args.plaintext, args.eseed)
    : hybridSeal(args.boxKemPub, opts, ctx, args.plaintext);
}

/** keyd side: opens a seal made with {@link sealToBox}. Throws the hybrid seal's codes. */
export function openAtBox(args: { kemSeed: Bytes; purpose: BoxSealPurpose; serverDomain: string; toEpoch?: number; sealed: Bytes }): Bytes {
  return hybridOpen(args.kemSeed, args.purpose, boxSealContext(args.serverDomain, args.purpose, args.toEpoch), args.sealed).plaintext;
}
