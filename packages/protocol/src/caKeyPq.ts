/**
 * The PQ half of `.com`'s CA signing key (0.5 runbook §13: hybrid wherever technically possible).
 *
 * The chain so far: the ca-track holder (YubiKey Ed25519 + the release ML-DSA-65 key, pinned in `CA_LEASE_PQ_PIN`)
 * signs a lease (v1, Ed25519) and its hybrid companion (`flagship/ca-lease/v2`, caLeasePq.ts) that give the CA's
 * Ed25519 key authority for a window. The CA itself signed classically. This adds the CA's own hybrid key:
 *
 * 1. The CA's binding: `flagship/pq-key-binding/v1`, role `ca-key`, subject `flagship-ca`, for the CA's Ed25519 key
 *    and a fresh ML-DSA-65 key, signed with both halves (proof of possession). Made when the CA key is made
 *    (scripts/rotate-and-endorse-ca.mjs --pq); the ML-DSA seed goes to the Worker beside the Ed25519 seed.
 * 2. The holder's statement, hybrid-signed under a pinned ca-track key, that names exactly that CA hybrid key:
 *
 *      flagship/ca-key-pq/v1|<ca Ed25519 pub hex>|<ca hybrid key id>|<holder hybrid key id>|<issuedAt>
 *
 *    A quantum attacker who forges the CA's Ed25519 key can make a binding for an ML-DSA key of their own, but not
 *    this statement, so their binding never counts.
 *
 * A CA artifact is then accepted only when: its CA Ed25519 key holds a live lease (the existing chain, PQ-gated by
 * the lease companions), the statement verifies under a pinned ca-track key and names the binding's key id, and the
 * artifact's hybrid signature verifies through `verifyCriticalSignature` under the strict profile (no classical
 * fallback). The two travel with each artifact as `caPq` (`CaKeyPqWire`), so a box needs nothing new on disk.
 * Vectors: test-vectors/ca-key-pq/vectors.json.
 */
import { CA_LEASE_PQ_PIN, caLeasePqPinConfigured, caTrackBindings, type CaLeasePqPin } from "./caLeasePq.js";
import { hybridSign, hybridSignExternal, hybridVerify, mldsa65PublicKey, pqKeyId, SUITE_HYBRID_SIG_ED25519_MLDSA65_V1 } from "./pqHybrid.js";
import {
  canonicalPqKeyBinding,
  pqBindingPublicKey,
  verifyCriticalSignature,
  verifyPqKeyBinding,
  type PqKeyBindingWire,
  type VerifiedPqKeyBinding,
} from "./pqTrust.js";
import { RELEASE_STRICT_POLICY } from "./releaseEndorsementPq.js";
import { ed } from "./edSync.js";
import type { Bytes } from "./types.js";

export const TAG_CA_KEY_PQ = "flagship/ca-key-pq/v1";
export const CA_KEY_PQ_KIND = "CaKeyPq" as const;
export const CA_KEY_BINDING_SUBJECT = "flagship-ca";

export interface CaKeyPqStatement {
  caEd25519PubHex: string;
  /** `pqKeyId(0x0002, ca ed25519 || ca mldsa65)`, lowercase hex. */
  caKeyId: string;
  /** The ca-track holder's hybrid key id that signs (in `CA_LEASE_PQ_PIN`). */
  holderKeyId: string;
  issuedAt: number;
}

/** The CA's hybrid signer as `.com` holds it: both seeds and the material that travels with each artifact. */
export interface CaHybridSigner {
  edSeed: Bytes;
  mldsaSeed: Bytes;
  caPq: CaKeyPqWire;
}

export interface CaKeyPqWire extends CaKeyPqStatement {
  kind: typeof CA_KEY_PQ_KIND;
  version: 1;
  /** The CA's `ca-key` binding (wire v1). */
  binding: PqKeyBindingWire;
  /** The holder's hybrid signature over the statement, lowercase hex. */
  signature: string;
}

const HEX32 = /^[0-9a-f]{64}$/;
const SIGHEX = /^(?:[0-9a-f]{2})+$/;

export function canonicalCaKeyPq(s: CaKeyPqStatement): Bytes {
  if (!HEX32.test(s.caEd25519PubHex) || !HEX32.test(s.caKeyId) || !HEX32.test(s.holderKeyId)) throw new Error(`${TAG_CA_KEY_PQ}: bad key`);
  if (!Number.isSafeInteger(s.issuedAt) || s.issuedAt < 0) throw new Error(`${TAG_CA_KEY_PQ}: bad issuedAt`);
  return new TextEncoder().encode([TAG_CA_KEY_PQ, s.caEd25519PubHex, s.caKeyId, s.holderKeyId, String(s.issuedAt)].join("|"));
}

function toHex(b: Bytes): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

function fromHex(s: string): Bytes {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** The CA's hybrid secret key (Ed25519 seed || ML-DSA-65 seed) as `hybridSign` takes it. */
export function caHybridSecret(caEdSeed: Bytes, caMldsaSeed: Bytes): Bytes {
  if (caEdSeed.length !== 32 || caMldsaSeed.length !== 32) throw new Error("ca-key-pq: seeds are 32 bytes");
  const sk = new Uint8Array(64);
  sk.set(caEdSeed, 0);
  sk.set(caMldsaSeed, 32);
  return sk;
}

/** The CA's `ca-key` binding, signed with both of its halves. */
export function makeCaKeyBinding(caEdSeed: Bytes, caMldsaSeed: Bytes, issuedAt: number, opts: { deterministic?: boolean } = {}): PqKeyBindingWire {
  const s = {
    role: "ca-key" as const,
    subjectId: CA_KEY_BINDING_SUBJECT,
    ed25519PubHex: toHex(ed.getPublicKey(caEdSeed)),
    mldsaPubHex: toHex(mldsa65PublicKey(caMldsaSeed)),
    issuedAt,
  };
  const sig = hybridSign(caHybridSecret(caEdSeed, caMldsaSeed), "flagship/pq-key-binding/v1", canonicalPqKeyBinding(s), opts);
  return { v: 1, ...s, signature: toHex(sig) };
}

/** The hybrid key id of a binding's key. */
export function caKeyIdOf(b: Pick<PqKeyBindingWire, "ed25519PubHex" | "mldsaPubHex">): string {
  return toHex(pqKeyId(SUITE_HYBRID_SIG_ED25519_MLDSA65_V1, pqBindingPublicKey(b)));
}

/** The holder's statement for a CA binding: the YubiKey signs the Ed25519 half, the release seed the ML-DSA half. */
export async function signCaKeyPq(
  binding: PqKeyBindingWire,
  holder: { ed25519PubHex: string; mldsaPubHex: string },
  ed25519Sign: (m: Bytes) => Promise<Bytes>,
  holderMldsaSeed: Bytes,
  issuedAt: number,
  opts: { deterministic?: boolean } = {},
): Promise<CaKeyPqWire> {
  const st: CaKeyPqStatement = {
    caEd25519PubHex: binding.ed25519PubHex.toLowerCase(),
    caKeyId: caKeyIdOf(binding),
    holderKeyId: caKeyIdOf(holder),
    issuedAt,
  };
  const pk = pqBindingPublicKey({ ed25519PubHex: holder.ed25519PubHex.toLowerCase(), mldsaPubHex: holder.mldsaPubHex.toLowerCase() });
  const sig = await hybridSignExternal(pk, TAG_CA_KEY_PQ, canonicalCaKeyPq(st), ed25519Sign, holderMldsaSeed, opts);
  return { kind: CA_KEY_PQ_KIND, version: 1, ...st, binding, signature: toHex(sig) };
}

export type CaKeyPqRefusal =
  | "ca-pq-pin-unconfigured"
  | "ca-pq-malformed"
  | "ca-pq-binding"
  | "ca-pq-holder-unknown"
  | "ca-pq-statement"
  | "ca-pq-key-mismatch"
  | "ca-pq-not-authorized";

/**
 * The CA's verified hybrid key, or the reason it doesn't count. `authorizedCaKeys` are the CA Ed25519 keys the lease
 * chain authorizes now (lowercase hex); `holderBindings` the ca-track bindings beside the leases
 * (`.maintainers/ca-pq/bindings`, or the Worker's bundle).
 */
export function verifyCaKeyPq(
  wire: unknown,
  opts: { authorizedCaKeys: readonly string[]; holderBindings: readonly unknown[]; now: number; pin?: CaLeasePqPin },
): { ok: true; binding: VerifiedPqKeyBinding } | { ok: false; reason: CaKeyPqRefusal } {
  const pin = opts.pin ?? CA_LEASE_PQ_PIN;
  if (!caLeasePqPinConfigured(pin)) return { ok: false, reason: "ca-pq-pin-unconfigured" };
  if (!wire || typeof wire !== "object") return { ok: false, reason: "ca-pq-malformed" };
  const w = wire as Partial<CaKeyPqWire>;
  if (w.kind !== CA_KEY_PQ_KIND || w.version !== 1 || typeof w.signature !== "string" || !SIGHEX.test(w.signature)) return { ok: false, reason: "ca-pq-malformed" };
  let st: Bytes;
  try {
    st = canonicalCaKeyPq({ caEd25519PubHex: w.caEd25519PubHex!, caKeyId: w.caKeyId!, holderKeyId: w.holderKeyId!, issuedAt: w.issuedAt! });
  } catch {
    return { ok: false, reason: "ca-pq-malformed" };
  }
  if (!opts.authorizedCaKeys.map((k) => k.toLowerCase()).includes(w.caEd25519PubHex!)) return { ok: false, reason: "ca-pq-not-authorized" };
  let binding: VerifiedPqKeyBinding;
  try {
    binding = verifyPqKeyBinding(w.binding, { role: "ca-key", subjectId: CA_KEY_BINDING_SUBJECT, ed25519PubHex: w.caEd25519PubHex!, now: opts.now });
  } catch {
    return { ok: false, reason: "ca-pq-binding" };
  }
  if (binding.keyIdHex !== w.caKeyId) return { ok: false, reason: "ca-pq-key-mismatch" };
  const holder = caTrackBindings(opts.holderBindings, pin, opts.now).get(w.holderKeyId!);
  if (!holder) return { ok: false, reason: "ca-pq-holder-unknown" };
  try {
    hybridVerify(holder.hybridPublicKey, TAG_CA_KEY_PQ, st, fromHex(w.signature));
  } catch {
    return { ok: false, reason: "ca-pq-statement" };
  }
  return { ok: true, binding };
}

/** The CA's hybrid signature over `message` (whose purpose is `purpose`), hex. */
export function signAsCaHybrid(caEdSeed: Bytes, caMldsaSeed: Bytes, purpose: string, message: Bytes, opts: { deterministic?: boolean } = {}): string {
  return toHex(hybridSign(caHybridSecret(caEdSeed, caMldsaSeed), purpose, message, opts));
}

/**
 * The one check for a CA artifact under §13: the CA's hybrid key verified (above), then the artifact's signature
 * through `verifyCriticalSignature` under the strict profile, so a classical-only signature never passes.
 */
export function verifyCaHybridArtifact(input: {
  message: Bytes;
  purpose: string;
  signatureHex: string;
  caPq: unknown;
  authorizedCaKeys: readonly string[];
  holderBindings: readonly unknown[];
  now: number;
  pin?: CaLeasePqPin;
}): { ok: true; caEd25519PubHex: string } | { ok: false; reason: CaKeyPqRefusal | "ca-pq-signature" } {
  const k = verifyCaKeyPq(input.caPq, input);
  if (!k.ok) return k;
  try {
    verifyCriticalSignature({
      message: input.message,
      expectedPurpose: input.purpose,
      envelope: { suite: "hybrid-ed25519-mldsa65/v1", signature: input.signatureHex },
      signerEd25519PubHex: k.binding.ed25519PubHex,
      binding: k.binding,
      policy: RELEASE_STRICT_POLICY,
    });
  } catch {
    return { ok: false, reason: "ca-pq-signature" };
  }
  return { ok: true, caEd25519PubHex: k.binding.ed25519PubHex };
}
