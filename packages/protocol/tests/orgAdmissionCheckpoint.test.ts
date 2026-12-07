import { hybridSigKeygen } from "../src/pqHybrid.js";
import { entitlementKeyId, signEntitlementDelegation } from "../src/entitlementTrust.js";
import { describe, expect, it } from "vitest";
import { signOrgAdmissionEntitlement, verifyOrgAdmissionEntitlement, canonicalOrgAdmissionCheckpoint, orgAdmissionCheckpointDigest, orgAdmissionRosterDigest, orgAdmissionRosterMatches, orgAdmissionExtends, type OrgAdmissionCheckpoint } from "../src/orgAdmissionCheckpoint.js";
import type { OrgSeatGrant } from "../src/orgAuthority.js";

const orgId = "ab".repeat(16);
const grant = (seat: string): OrgSeatGrant => ({ orgId, seatId: seat.repeat(16), labelSha256: "22".repeat(32), memberKeyId: "33".repeat(32), adminKeyId: "", rolesHash: "44".repeat(32), oarVersion: 0, issuedAt: 10, expiresAt: 20 });
const checkpoint = (): OrgAdmissionCheckpoint => ({ orgId, genesisHash: "55".repeat(32), authorityHead: "66".repeat(32), sequence: 0, previousDigest: "00".repeat(32), admissionEpoch: 0, rightsDigest: "77".repeat(32), rightsRevision: 1, rosterDigest: orgAdmissionRosterDigest(orgId, [grant("aa")]), activeCount: 1, revocationHead: "88".repeat(32) });

describe("organization admission checkpoint commitments", () => {
  it("binds the exact roster regardless of order", () => {
    const a = grant("aa"), b = grant("bb");
    expect(orgAdmissionRosterDigest(orgId, [a, b])).toBe(orgAdmissionRosterDigest(orgId, [b, a]));
    expect(orgAdmissionRosterDigest(orgId, [a])).not.toBe(orgAdmissionRosterDigest(orgId, [{ ...a, rolesHash: "99".repeat(32) }]));
    expect(() => orgAdmissionRosterDigest(orgId, [a, a])).toThrow();
    expect(() => orgAdmissionRosterDigest(orgId, [{ ...a, orgId: "99".repeat(16) }])).toThrow();
  });
  it("binds rights, revocations and predecessor to the checkpoint", () => {
    const c = checkpoint(), digest = orgAdmissionCheckpointDigest(c);
    expect(orgAdmissionRosterMatches(c, [grant("aa")])).toBe(true);
    expect(orgAdmissionRosterMatches(c, [])).toBe(false);
    expect(orgAdmissionRosterMatches(c, [grant("bb")])).toBe(false);
    for (const changed of [{ ...c, rightsRevision: 2 }, { ...c, revocationHead: "99".repeat(32) }, { ...c, activeCount: 2 }, { ...c, authorityHead: "aa".repeat(32) }]) expect(orgAdmissionCheckpointDigest(changed)).not.toBe(digest);
    expect(() => canonicalOrgAdmissionCheckpoint({ ...c, sequence: 1 })).toThrow();
    expect(() => canonicalOrgAdmissionCheckpoint({ ...c, activeCount: -1 })).toThrow();
    expect(() => canonicalOrgAdmissionCheckpoint({ ...c, orgId: c.orgId.toUpperCase() })).toThrow();
  });
  it("rejects rollback, forks, gaps and cross-org continuations", () => {
    const prior = { ...checkpoint(), admissionEpoch: 3, rightsRevision: 4 };
    const next = { ...prior, sequence: 1, previousDigest: orgAdmissionCheckpointDigest(prior) };
    expect(orgAdmissionExtends(prior, next)).toBe(true);
    for (const changed of [
      prior, { ...next, sequence: 2 }, { ...next, previousDigest: "99".repeat(32) },
      { ...next, orgId: "cd".repeat(16) }, { ...next, genesisHash: "aa".repeat(32) },
      { ...next, admissionEpoch: 2 }, { ...next, rightsRevision: 3 },
    ]) expect(orgAdmissionExtends(prior, changed)).toBe(false);
  });

  it("requires a hybrid entitlement signature for the exact checkpoint", () => {
    const root = hybridSigKeygen(new Uint8Array(32).fill(21), new Uint8Array(32).fill(22));
    const issuer = hybridSigKeygen(new Uint8Array(32).fill(23), new Uint8Array(32).fill(24));
    const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
    const delegation = signEntitlementDelegation({ version: 1, rootKeyId: entitlementKeyId(hex(root.publicKey)), issuerPub: hex(issuer.publicKey), epoch: 1, issuedAt: 10, expiresAt: 100 }, root.secretKey);
    const c = checkpoint();
    const approval = signOrgAdmissionEntitlement(c, { secretKey: issuer.secretKey, delegation });
    const trust = { rootPublicKeys: [hex(root.publicKey)], minimumEpoch: 1, now: 20 };
    expect(verifyOrgAdmissionEntitlement(c, approval, trust)).toBe(true);
    expect(verifyOrgAdmissionEntitlement({ ...c, activeCount: 2 }, approval, trust)).toBe(false);
    expect(verifyOrgAdmissionEntitlement(c, { ...approval, signature: "00".repeat(64) }, trust)).toBe(false);
    expect(verifyOrgAdmissionEntitlement(c, approval, { ...trust, rootPublicKeys: [] })).toBe(false);
    expect(verifyOrgAdmissionEntitlement(c, approval, { ...trust, minimumEpoch: 2 })).toBe(false);
    expect(verifyOrgAdmissionEntitlement(c, approval, { ...trust, now: 100 })).toBe(false);
    expect(verifyOrgAdmissionEntitlement(c, { ...approval, delegation: { ...delegation, epoch: 2 } }, trust)).toBe(false);
  });

});
