import { hybridSign, hybridVerify } from "./pqHybrid.js";
import { entitlementBytes, entitlementKeyId, isEntitlementSignature, type EntitlementTrust } from "./entitlementTrust.js";
import type { Bytes } from "./types.js";
export const TAG_ISSUER_DEPLOYMENT = "flagship/issuer-deployment/v1";
export const TAG_ISSUER_JOURNAL_APPEND = "flagship/issuer-journal-append/v1";
const hex = (b: Bytes) => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
const hash = (s: unknown): s is string => typeof s === "string" && /^[0-9a-f]{64}$/.test(s);
const uint = (n: number) => Number.isSafeInteger(n) && n >= 0;
export interface IssuerDeployment {
  version: 1;
  rootKeyId: string;
  epoch: number;
  deploymentPub: string;
  expectedSequence: number;
  expectedDigest: string;
  issuedAt: number;
  expiresAt: number;
  signature: string;
}
export function canonicalIssuerDeployment(d: Omit<IssuerDeployment, "signature">): Bytes {
  if (d.version !== 1 || !hash(d.rootKeyId) || !hash(d.expectedDigest) ||
      ![d.epoch, d.expectedSequence, d.issuedAt, d.expiresAt].every(uint) || d.epoch === 0 || d.expiresAt <= d.issuedAt ||
      (d.expectedSequence === 0 ? d.expectedDigest !== "0".repeat(64) : d.expectedDigest === "0".repeat(64))) throw new Error("issuer-deployment: malformed");
  entitlementKeyId(d.deploymentPub);
  return new TextEncoder().encode([TAG_ISSUER_DEPLOYMENT, "hybrid-ed25519-mldsa65/v1", d.rootKeyId, d.epoch, d.deploymentPub, d.expectedSequence, d.expectedDigest, d.issuedAt, d.expiresAt].join("|"));
}
export function signIssuerDeployment(d: Omit<IssuerDeployment, "signature">, rootSecret: Bytes): IssuerDeployment {
  return { ...d, signature: hex(hybridSign(rootSecret, TAG_ISSUER_DEPLOYMENT, canonicalIssuerDeployment(d))) };
}
export function verifyIssuerDeployment(d: IssuerDeployment, trust: EntitlementTrust): boolean {
  try {
    const msg = canonicalIssuerDeployment(d);
    if (!uint(trust.now) || !uint(trust.minimumEpoch) || d.epoch < trust.minimumEpoch || trust.now < d.issuedAt || trust.now >= d.expiresAt || !isEntitlementSignature(d.signature)) return false;
    const root = trust.rootPublicKeys.find(pub => entitlementKeyId(pub) === d.rootKeyId);
    if (!root) return false;
    hybridVerify(entitlementBytes(root), TAG_ISSUER_DEPLOYMENT, msg, entitlementBytes(d.signature));
    return true;
  } catch { return false; }
}
export interface IssuerJournalAppendProof { epoch: number; signature: string }
export interface IssuerJournalCommitment { sequence: number; previousDigest: string; digest: string }
export function canonicalIssuerJournalAppend(r: IssuerJournalCommitment, epoch: number): Bytes {
  if (!uint(epoch) || epoch === 0 || !uint(r.sequence) || r.sequence === 0 || !hash(r.previousDigest) || !hash(r.digest)) throw new Error("issuer-journal-append: malformed");
  return new TextEncoder().encode([TAG_ISSUER_JOURNAL_APPEND, epoch, r.sequence, r.previousDigest, r.digest].join("|"));
}
export function signIssuerJournalAppend(r: IssuerJournalCommitment, epoch: number, secret: Bytes): IssuerJournalAppendProof {
  return { epoch, signature: hex(hybridSign(secret, TAG_ISSUER_JOURNAL_APPEND, canonicalIssuerJournalAppend(r, epoch))) };
}
export function verifyIssuerJournalAppend(r: IssuerJournalCommitment, proof: IssuerJournalAppendProof, deployment: IssuerDeployment): boolean {
  try {
    if (proof.epoch !== deployment.epoch || !isEntitlementSignature(proof.signature)) return false;
    entitlementKeyId(deployment.deploymentPub);
    hybridVerify(entitlementBytes(deployment.deploymentPub), TAG_ISSUER_JOURNAL_APPEND, canonicalIssuerJournalAppend(r, proof.epoch), entitlementBytes(proof.signature));
    return true;
  } catch { return false; }
}
