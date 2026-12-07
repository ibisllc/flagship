import { hybridSign, hybridVerify, pqKeyId, HYBRID_SIG_PUBLIC_KEY_LEN, HYBRID_SIG_LEN, SUITE_HYBRID_SIG_ED25519_MLDSA65_V1 } from "./pqHybrid.js";
import type { Bytes } from "./types.js";
export const TAG_ENTITLEMENT_DELEGATION = "flagship/entitlement-delegation/v1";
const hex = (b: Bytes) => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
export const entitlementBytes = (s: string): Bytes => Uint8Array.from(s.match(/../g)!.map(x => parseInt(x, 16)));
const key = (s: unknown): s is string => typeof s === "string" && s.length === HYBRID_SIG_PUBLIC_KEY_LEN * 2 && /^[0-9a-f]+$/.test(s);
const signature = (s: unknown): s is string => typeof s === "string" && s.length === HYBRID_SIG_LEN * 2 && /^[0-9a-f]+$/.test(s);
export function entitlementKeyId(pub: string): string {
  if (!key(pub)) throw new Error("entitlement: invalid key");
  return hex(pqKeyId(SUITE_HYBRID_SIG_ED25519_MLDSA65_V1, entitlementBytes(pub)));
}
export interface EntitlementDelegation {
  version: 1;
  rootKeyId: string;
  issuerPub: string;
  epoch: number;
  issuedAt: number;
  expiresAt: number;
  signature: string;
}
export function canonicalEntitlementDelegation(d: Omit<EntitlementDelegation, "signature">): Bytes {
  if (d.version !== 1 || typeof d.rootKeyId !== "string" || !/^[0-9a-f]{64}$/.test(d.rootKeyId) || !key(d.issuerPub) ||
      ![d.epoch, d.issuedAt, d.expiresAt].every(x => Number.isSafeInteger(x) && x >= 0) || d.expiresAt <= d.issuedAt) throw new Error("entitlement: invalid delegation");
  return new TextEncoder().encode([TAG_ENTITLEMENT_DELEGATION, "hybrid-ed25519-mldsa65/v1", d.rootKeyId, d.issuerPub, d.epoch, d.issuedAt, d.expiresAt].join("|"));
}
export function signEntitlementDelegation(d: Omit<EntitlementDelegation, "signature">, offlineRootSecret: Bytes): EntitlementDelegation {
  return { ...d, signature: hex(hybridSign(offlineRootSecret, TAG_ENTITLEMENT_DELEGATION, canonicalEntitlementDelegation(d))) };
}
export interface EntitlementTrust {
  /** Independently pinned in the release, never supplied by the serving Worker or delegation. */
  rootPublicKeys: readonly string[];
  minimumEpoch: number;
  now: number;
}
export function verifyEntitlementDelegation(d: EntitlementDelegation, trust: EntitlementTrust): boolean {
  try {
    const message = canonicalEntitlementDelegation(d);
    if (!Number.isSafeInteger(trust.now) || !Number.isSafeInteger(trust.minimumEpoch) || trust.minimumEpoch < 0 ||
        d.epoch < trust.minimumEpoch || trust.now < d.issuedAt || trust.now >= d.expiresAt || !signature(d.signature)) return false;
    const root = trust.rootPublicKeys.find(pub => entitlementKeyId(pub) === d.rootKeyId);
    if (!root) return false;
    hybridVerify(entitlementBytes(root), TAG_ENTITLEMENT_DELEGATION, message, entitlementBytes(d.signature));
    return true;
  } catch { return false; }
}
export const isEntitlementSignature = signature;
