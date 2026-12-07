import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { hybridSigKeygen, entitlementKeyId, signEntitlementDelegation, verifyOrgAuthorityChain, buildOrgSeatBook, orgAdmissionRosterDigest, canonicalOrgAdmissionCheckpoint, signOrgApproval } from "@flagship/protocol";
import { commitOrgAdmission, type OrgAdmissionLedgerRow, type OrgAdmissionLedgerStorage } from "../src/orgAdmissionLedger.js";
const load = (path: string) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const V = load("../../protocol/test-vectors/org-authority/vectors.json");

const expand = (v: any): any => Array.isArray(v) ? v.map(expand) : v && typeof v === "object" ? v.$key ? V.keys[v.$key].binding : typeof v.$approval === "number" ? V.approvals[v.$approval] : Object.fromEntries(Object.entries(v).map(([k,x]) => [k,expand(x)])) : v;
const bytes = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
function setup() {
  const chain = expand(V.chains[0]);
  const now = chain.now;
  const state = verifyOrgAuthorityChain(chain.entries.slice(0, 2), { genesisHash: V.genesisHash, now });
  const grants = expand(V.seatBooks[0]).grants;
  const book = buildOrgSeatBook(state, { grants, revokes: [], freezes: [], overturns: [], now });
  const c = { orgId: V.orgId, genesisHash: V.genesisHash, authorityHead: state.currentHash, sequence: 0, previousDigest: "00".repeat(32), admissionEpoch: 0, rightsDigest: "77".repeat(32), rightsRevision: 1, rosterDigest: orgAdmissionRosterDigest(V.orgId, [...book.seats.values()].map(s => s.grant)), activeCount: book.seats.size, revocationHead: "88".repeat(32) };
  let row: OrgAdmissionLedgerRow = { revision: 0, orgId: c.orgId, genesisHash: c.genesisHash, authorityHead: c.authorityHead, revocationHead: c.revocationHead, rightsDigest: c.rightsDigest, rightsRevision: 1, admissionEpoch: 0, seatLimit: 10, activeUntil: now + 60_000, frozen: false, head: null, approval: null };
  const storage: OrgAdmissionLedgerStorage = { acknowledgeRecovery: async () => true, get: async () => structuredClone(row), replace: async (_org, revision, next) => { if (row.revision !== revision) return false; row = structuredClone(next); return true; } };
  const a = V.keys["A founder"];
  const approval = signOrgApproval({ orgId: c.orgId, oarVersion: state.current.version, order: canonicalOrgAdmissionCheckpoint(c), seatId: a.seatId, adminKeyId: a.keyId, issuedAt: now, notAfter: now + 3_600_000 }, bytes(a.edSeedHex + a.mldsaSeedHex));
  const root = hybridSigKeygen(new Uint8Array(32).fill(21), new Uint8Array(32).fill(22));
  const issuer = hybridSigKeygen(new Uint8Array(32).fill(23), new Uint8Array(32).fill(24));
  const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
  const delegation = signEntitlementDelegation({ version: 1, rootKeyId: entitlementKeyId(hex(root.publicKey)), issuerPub: hex(issuer.publicKey), epoch: 1, issuedAt: now, expiresAt: now + 60_000 }, root.secretKey);
  const input = { checkpoint: c, storage, state, book, approvals: [approval], now: () => now, signer: { secretKey: issuer.secretKey, delegation } };
  return { input, held: () => row, change: (patch: Partial<OrgAdmissionLedgerRow>) => { row = { ...row, ...patch }; } };
}
describe("protected organization admission commit", () => {
  it("returns an approval only for the winner of concurrent commits", async () => {
    const x = setup();
    const results = await Promise.all([commitOrgAdmission(x.input), commitOrgAdmission(x.input)]);
    expect(results.filter(r => r.ok)).toHaveLength(1);
    expect(x.held().revision).toBe(1);
    expect(x.held().approval).not.toBeNull();
  });
  it("refuses inactive rights, excessive seats and substituted rights", async () => {
    for (const patch of [{ frozen: true }, { activeUntil: 0 }, { seatLimit: 0 }, { rightsDigest: "99".repeat(32) }, { authorityHead: "99".repeat(32) }, { revocationHead: "99".repeat(32) }]) {
      const x = setup(); x.change(patch);
      expect((await commitOrgAdmission(x.input)).ok).toBe(false);
      expect(x.held().head).toBeNull();
    }
  });
  it("does not return an approval if lapse wins the commit race", async () => {
    const x = setup();
    x.input.storage.replace = async () => { x.change({ revision: 1, frozen: true }); return false; };
    expect(await commitOrgAdmission(x.input)).toEqual({ ok: false, reason: "head-conflict" });
    expect(x.held().approval).toBeNull();
  });
  it("withholds output until recovery acknowledgement and retries the exact committed result", async () => {
    const x = setup();
    let available = false;
    x.input.storage.acknowledgeRecovery = async () => available;
    expect(await commitOrgAdmission(x.input)).toEqual({ ok: false, reason: "recovery-pending" });
    expect(x.held().revision).toBe(1);
    const signature = x.held().approval!.signature;
    available = true;
    const retried = await commitOrgAdmission(x.input);
    expect(retried.ok && retried.approval.signature).toBe(signature);
    expect(x.held().revision).toBe(1);
  });

});
