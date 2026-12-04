/**
 * Authenticated time for a box (architecture v2; docs/architecture-v2/pq-suites.md §17).
 *
 * A box at boot has only its own clock, which an attacker with the hypervisor or the RTC can set
 * back to revive an expired lease, grant or binding. The box asks `.com` for the time with a fresh
 * nonce; `.com` answers with its CA operational key over
 *
 *   flagship/signed-time/v1|<nonce hex>|<time ms>
 *
 * and the box accepts the answer only when that key is a CA key the box's own baked maintainer
 * pin authorizes at that time (the same chain every CA-signed artifact goes through), and the
 * nonce is the one it sent. `.com` can lie about the time only as far as its CA key is trusted,
 * and a replayed answer fails the nonce. The box keeps a monotonic floor of the newest time it
 * accepted, so its clock is never read earlier than that, after a restart too.
 *
 * 0.5 (post-quantum release gate, 0.5-RESUME §13): the answer also carries `pq`, the CA's hybrid
 * signature over the same bytes (purpose `flagship/signed-time/v1`) with the CA's `ca-key-pq`
 * statement, and a box takes the time only through `verifyCaHybridArtifact` (classical never
 * passes). The Ed25519 `signature` stays for boxes from before 0.5 and is removed with them.
 */
import { ed } from "./edSync.js";
import type { CaLeasePqPin } from "./caLeasePq.js";
import { signAsCaHybrid, verifyCaHybridArtifact, type CaHybridSigner, type CaKeyPqRefusal, type CaKeyPqWire } from "./caKeyPq.js";
import { authorizedCaKeysOrFailClosed, type CaTrustChain } from "./maintainerCa.js";
import type { Bytes } from "./types.js";

export const TAG_SIGNED_TIME = "flagship/signed-time/v1";

export interface SignedTimeWire {
  nonce: string;
  timeMs: number;
  keyHex: string;
  signature: string;
  /** The CA's hybrid signature over the same bytes and its `ca-key-pq` statement (0.5). */
  pq?: CaTimePq;
}

/** The CA's hybrid half of a signed time (signed-time/v1 and auth-time/v1 alike). */
export interface CaTimePq {
  signature: string;
  caPq: CaKeyPqWire;
}

/** What a verifier needs to check the CA's hybrid half: the ca-track bindings beside the leases, and the pin in tests. */
export interface CaTimePqTrust {
  holderBindings: readonly unknown[];
  caLeasePqPin?: CaLeasePqPin;
}

const HEX32 = /^[0-9a-f]{64}$/;

export function canonicalSignedTime(nonceHex: string, timeMs: number): Bytes {
  if (!HEX32.test(nonceHex)) throw new Error("signed-time: nonce must be 32-byte lowercase hex");
  if (!Number.isSafeInteger(timeMs) || timeMs <= 0) throw new Error("signed-time: bad time");
  return new TextEncoder().encode([TAG_SIGNED_TIME, nonceHex, timeMs].join("|"));
}

/**
 * `.com`'s answer. With `caHybrid` (the CA's hybrid signer) it carries `pq`; without it the answer is classical only
 * and a 0.5 box refuses it (`pq-required`).
 */
export function signSignedTime(nonceHex: string, timeMs: number, caPriv: Bytes, caHybrid?: CaHybridSigner | null): SignedTimeWire {
  const msg = canonicalSignedTime(nonceHex, timeMs);
  const sig = ed.sign(msg, caPriv);
  const wire: SignedTimeWire = { nonce: nonceHex, timeMs, keyHex: toHex(ed.getPublicKey(caPriv)), signature: toHex(sig) };
  if (caHybrid) wire.pq = { signature: signAsCaHybrid(caHybrid.edSeed, caHybrid.mldsaSeed, TAG_SIGNED_TIME, msg), caPq: caHybrid.caPq };
  return wire;
}

export type SignedTimeRefusal = "malformed" | "nonce" | "key-not-authorized" | "signature" | "pq-required" | CaKeyPqRefusal | "ca-pq-signature";

/**
 * The CA's hybrid half of a time answer, checked under the strict profile; null when it verifies and names the same CA
 * key the classical half used (`keyHex`), else why not.
 */
export function caTimePqRefusal(
  pq: unknown,
  message: Bytes,
  purpose: string,
  keyHex: string,
  authorizedCaKeys: readonly string[],
  at: number,
  trust: CaTimePqTrust,
): "pq-required" | CaKeyPqRefusal | "ca-pq-signature" | null {
  const p = pq as Partial<CaTimePq> | null | undefined;
  if (!p || typeof p !== "object" || typeof p.signature !== "string" || !/^(?:[0-9a-f]{2})+$/.test(p.signature)) return "pq-required";
  const v = verifyCaHybridArtifact({
    message,
    purpose,
    signatureHex: p.signature,
    caPq: p.caPq,
    authorizedCaKeys,
    holderBindings: trust.holderBindings,
    now: at,
    ...(trust.caLeasePqPin ? { pin: trust.caLeasePqPin } : {}),
  });
  if (!v.ok) return v.reason;
  return v.caEd25519PubHex.toLowerCase() === keyHex.toLowerCase() ? null : "ca-pq-not-authorized";
}

/**
 * The authenticated time, or why it is refused. `chain` is the box's baked-pin CA chain; `trust` the ca-track
 * bindings the CA's hybrid half is checked under (required: a classical-only answer is refused).
 */
export function verifySignedTime(
  wire: unknown,
  nonceHex: string,
  chain: CaTrustChain | null,
  trust: CaTimePqTrust & { pinnedMandateHash?: string },
): { ok: true; timeMs: number } | { ok: false; code: SignedTimeRefusal } {
  const pinnedMandateHash = trust.pinnedMandateHash;
  if (!wire || typeof wire !== "object") return { ok: false, code: "malformed" };
  const w = wire as Partial<SignedTimeWire>;
  if (typeof w.nonce !== "string" || typeof w.timeMs !== "number" || typeof w.keyHex !== "string" || typeof w.signature !== "string") {
    return { ok: false, code: "malformed" };
  }
  if (!Number.isSafeInteger(w.timeMs) || w.timeMs <= 0 || !HEX32.test(w.keyHex) || !/^[0-9a-f]{128}$/.test(w.signature)) {
    return { ok: false, code: "malformed" };
  }
  if (w.nonce !== nonceHex) return { ok: false, code: "nonce" };
  const gate = pinnedMandateHash === undefined
    ? authorizedCaKeysOrFailClosed(chain, w.timeMs)
    : authorizedCaKeysOrFailClosed(chain, w.timeMs, pinnedMandateHash);
  if (!gate.ok || !gate.keys.map((k) => k.toLowerCase()).includes(w.keyHex)) return { ok: false, code: "key-not-authorized" };
  let good = false;
  try {
    good = ed.verify(fromHex(w.signature), canonicalSignedTime(nonceHex, w.timeMs), fromHex(w.keyHex));
  } catch {
    good = false;
  }
  if (!good) return { ok: false, code: "signature" };
  const pq = caTimePqRefusal(w.pq, canonicalSignedTime(nonceHex, w.timeMs), TAG_SIGNED_TIME, w.keyHex, gate.keys, w.timeMs, trust);
  return pq === null ? { ok: true, timeMs: w.timeMs } : { ok: false, code: pq };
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
