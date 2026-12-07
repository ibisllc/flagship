import { describe, expect, it } from "vitest";
import { hybridSigKeygen } from "../src/pqHybrid.js";
import { entitlementKeyId } from "../src/entitlementTrust.js";
import { signIssuerDeployment, verifyIssuerDeployment, signIssuerJournalAppend, verifyIssuerJournalAppend } from "../src/issuerFence.js";
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const root = hybridSigKeygen(new Uint8Array(32).fill(81), new Uint8Array(32).fill(82));
const deployment = hybridSigKeygen(new Uint8Array(32).fill(83), new Uint8Array(32).fill(84));
const certificate = () => signIssuerDeployment({ version: 1, rootKeyId: entitlementKeyId(hex(root.publicKey)), epoch: 1, deploymentPub: hex(deployment.publicKey), expectedSequence: 0, expectedDigest: "0".repeat(64), issuedAt: 100, expiresAt: 200 }, root.secretKey);
const trust = { rootPublicKeys: [hex(root.publicKey)], minimumEpoch: 1, now: 150 };
describe("issuer deployment fencing", () => {
  it("requires a pinned offline root and an in-date, unaltered certificate", () => {
    const c = certificate();
    expect(verifyIssuerDeployment(c, trust)).toBe(true);
    for (const altered of [{ ...c, epoch: 2 }, { ...c, expectedDigest: "aa".repeat(32) }, { ...c, deploymentPub: hex(root.publicKey) }, { ...c, signature: "00".repeat(64) }]) expect(verifyIssuerDeployment(altered, trust)).toBe(false);
    expect(verifyIssuerDeployment(c, { ...trust, rootPublicKeys: [] })).toBe(false);
    expect(verifyIssuerDeployment(c, { ...trust, minimumEpoch: 2 })).toBe(false);
    expect(verifyIssuerDeployment(c, { ...trust, now: 99 })).toBe(false);
    expect(verifyIssuerDeployment(c, { ...trust, now: 200 })).toBe(false);
  });
  it("binds append possession to deployment epoch and exact journal commitment", () => {
    const c = certificate(), record = { sequence: 1, previousDigest: "0".repeat(64), digest: "aa".repeat(32) };
    const proof = signIssuerJournalAppend(record, 1, deployment.secretKey);
    expect(verifyIssuerJournalAppend(record, proof, c)).toBe(true);
    expect(verifyIssuerJournalAppend(record, proof, { ...c, epoch: 2 })).toBe(false);
    expect(verifyIssuerJournalAppend({ ...record, digest: "bb".repeat(32) }, proof, c)).toBe(false);
    expect(verifyIssuerJournalAppend(record, { epoch: 1, signature: c.signature }, c)).toBe(false);
    expect(verifyIssuerJournalAppend(record, signIssuerJournalAppend(record, 1, root.secretKey), c)).toBe(false);
  });
});
