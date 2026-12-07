import { signAsCaHybrid, verifyCaHybridArtifact, type CaHybridSigner, type CaKeyPqWire } from "./caKeyPq.js";
import { sha256 } from "@noble/hashes/sha256";
import { canonicalOrgSeatGrant, verifyOrgRecordedApprovals, type OrgApproval, type OrgAuthorityState, type OrgSeatBook, type OrgSeatGrant } from "./orgAuthority.js";
import type { Bytes } from "./types.js";

export const TAG_ORG_ADMISSION_ROSTER = "flagship/org-admission-roster/v1";
export const TAG_ORG_ADMISSION_CHECKPOINT = "flagship/org-admission-checkpoint/v1";
const HEX16 = /^[0-9a-f]{32}$/;
const HEX32 = /^[0-9a-f]{64}$/;
const ZERO = "0".repeat(64);
const encode = (s: string): Bytes => new TextEncoder().encode(s);
const hex = (b: Bytes): string => Array.from(b, (v) => v.toString(16).padStart(2, "0")).join("");
const natural = (n: number): boolean => Number.isSafeInteger(n) && n >= 0;

/** The digest commits to exact signed grant bodies, including roles and key identifiers. */
export function orgAdmissionRosterDigest(orgId: string, grants: readonly OrgSeatGrant[]): string {
  if (typeof orgId !== "string" || !HEX16.test(orgId) || grants.length > 100_000) throw new Error("org-admission: invalid roster");
  const seen = new Set<string>();
  const entries = grants.map((grant) => {
    if (grant.orgId !== orgId || seen.has(grant.seatId)) throw new Error("org-admission: duplicate or wrong-org grant");
    seen.add(grant.seatId);
    return `${grant.seatId}:${hex(sha256(canonicalOrgSeatGrant(grant)))}`;
  }).sort();
  return hex(sha256(encode([TAG_ORG_ADMISSION_ROSTER, orgId, String(entries.length), ...entries].join("|"))));
}

export interface OrgAdmissionCheckpoint {
  orgId: string;
  genesisHash: string;
  authorityHead: string;
  sequence: number;
  previousDigest: string;
  admissionEpoch: number;
  rightsDigest: string;
  rightsRevision: number;
  rosterDigest: string;
  activeCount: number;
  revocationHead: string;
}

/** Bytes both approving authorities must bind; authenticity and head freshness are checked separately. */
export function canonicalOrgAdmissionCheckpoint(c: OrgAdmissionCheckpoint): Bytes {
  if (typeof c.orgId !== "string" || !HEX16.test(c.orgId) || ![c.genesisHash, c.authorityHead, c.previousDigest, c.rightsDigest, c.rosterDigest, c.revocationHead].every((s) => typeof s === "string" && HEX32.test(s)) ||
      ![c.sequence, c.admissionEpoch, c.rightsRevision, c.activeCount].every(natural) ||
      (c.sequence === 0 ? c.previousDigest !== ZERO : c.previousDigest === ZERO)) throw new Error("org-admission: invalid checkpoint");
  return encode([TAG_ORG_ADMISSION_CHECKPOINT, c.orgId, c.genesisHash, c.authorityHead, String(c.sequence), c.previousDigest,
    String(c.admissionEpoch), c.rightsDigest, String(c.rightsRevision), c.rosterDigest, String(c.activeCount), c.revocationHead].join("|"));
}

export function orgAdmissionCheckpointDigest(c: OrgAdmissionCheckpoint): string {
  return hex(sha256(canonicalOrgAdmissionCheckpoint(c)));
}

/** Refuse a partial or substituted roster even when its checkpoint is otherwise valid. */
export function orgAdmissionRosterMatches(c: OrgAdmissionCheckpoint, grants: readonly OrgSeatGrant[]): boolean {
  try {
    canonicalOrgAdmissionCheckpoint(c);
    return c.activeCount === grants.length && c.rosterDigest === orgAdmissionRosterDigest(c.orgId, grants);
  } catch {
    return false;
  }
}

/** Check local continuity only; callers must independently authenticate both checkpoints and their authority chains. */
export function orgAdmissionExtends(previous: OrgAdmissionCheckpoint, next: OrgAdmissionCheckpoint): boolean {
  try {
    const previousDigest = orgAdmissionCheckpointDigest(previous);
    canonicalOrgAdmissionCheckpoint(next);
    return next.orgId === previous.orgId && next.genesisHash === previous.genesisHash &&
      next.sequence === previous.sequence + 1 && next.previousDigest === previousDigest &&
      next.admissionEpoch >= previous.admissionEpoch && next.rightsRevision >= previous.rightsRevision;
  } catch {
    return false;
  }
}

/** Verify the organization approval only. This does not verify the entitlement approval or freshness. */
export function verifyOrgAdmissionApproval(c: OrgAdmissionCheckpoint, state: OrgAuthorityState, book: OrgSeatBook, approvals: readonly OrgApproval[], now: number): boolean {
  try {
    if (c.orgId !== state.orgId || c.genesisHash !== state.genesisHash || c.authorityHead !== state.currentHash ||
        !Array.isArray(approvals) || approvals.length === 0 || approvals.some((a) => a.oarVersion !== state.current.version)) return false;
    verifyOrgRecordedApprovals(state, book, canonicalOrgAdmissionCheckpoint(c), approvals, state.current.version, now);
    return true;
  } catch {
    return false;
  }
}

export interface OrgAdmissionEntitlementApproval {
  version: 1;
  suite: "hybrid-ed25519-mldsa65/v1";
  checkpointDigest: string;
  signature: string;
  caPq: CaKeyPqWire;
}

/** Only a serialized entitlement issuer that checked active rights may call this signer. */
export function signOrgAdmissionEntitlement(c: OrgAdmissionCheckpoint, signer: CaHybridSigner): OrgAdmissionEntitlementApproval {
  const message = canonicalOrgAdmissionCheckpoint(c);
  return {
    version: 1, suite: "hybrid-ed25519-mldsa65/v1", checkpointDigest: orgAdmissionCheckpointDigest(c),
    signature: signAsCaHybrid(signer.edSeed, signer.mldsaSeed, TAG_ORG_ADMISSION_CHECKPOINT, message), caPq: signer.caPq,
  };
}

/** Authenticity only; a signed historical admission is not evidence of current heads or unrevoked seats. */
export function verifyOrgAdmissionEntitlement(c: OrgAdmissionCheckpoint, approval: OrgAdmissionEntitlementApproval,
  trust: Pick<Parameters<typeof verifyCaHybridArtifact>[0], "authorizedCaKeys" | "holderBindings" | "now" | "pin">): boolean {
  try {
    if (approval.version !== 1 || approval.suite !== "hybrid-ed25519-mldsa65/v1" || approval.checkpointDigest !== orgAdmissionCheckpointDigest(c)) return false;
    return verifyCaHybridArtifact({ ...trust, purpose: TAG_ORG_ADMISSION_CHECKPOINT, message: canonicalOrgAdmissionCheckpoint(c), signatureHex: approval.signature, caPq: approval.caPq }).ok;
  } catch {
    return false;
  }
}
