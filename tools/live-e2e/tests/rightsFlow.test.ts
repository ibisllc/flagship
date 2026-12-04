// lib/rightsFlow.ts: gym documents are checked the way a gym box checks them, from what the gym serves, and the
// policy helpers the rights-policy group publishes with.
import { randomBytes } from "node:crypto";
import { mandatePinHash, pubKeyFromPriv, signCaEndorsement, signMandate } from "@ibisllc/maintainers";
import {
  CA_LEASE_PQ_BINDING_SUBJECT,
  SEED_RIGHTS_POLICY,
  canonicalPqKeyBindingV2,
  hybridSignExternal,
  makeCaKeyBinding,
  mldsa65PublicKey,
  pqBindingPublicKey,
  signCaKeyPq,
  signCaLeasePq,
  signFeatureRights,
  ed,
  type FeatureRightsDocument,
} from "@flagship/protocol";
import { describe, expect, it } from "vitest";
import { baselineRevision, pendingHarnessRevision, checkRights, classicalOnly, describeRights, gymCaMaterialFrom, heldAcrossExpiry, withRight, GYM_RIGHTS_LABEL, type AdminPolicyView } from "../lib/rightsFlow.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const seed = () => new Uint8Array(randomBytes(32));

/** A gym universe like scripts/gen-gym-trust-material.mjs + scripts/gym-ca-pq.mjs make: one key K, a hybrid CA. */
async function universe(opts: { companion?: boolean; statement?: boolean } = {}) {
  const kSeed = seed();
  const kPriv = hex(kSeed);
  const K = pubKeyFromPriv(kPriv);
  const rootUnsigned = {
    kind: "Mandate", version: 1, mandateId: "test0000-0000-4000-8000-000000000001", track: "ca", holder: K,
    issuedAt: "2026-01-01T00:00:00.000Z", expiresAt: "2125-01-01T00:00:00.000Z", successors: [K],
    approvalRule: { kind: "threshold", threshold: 1 }, minSuccessors: 1, maxDurationSeconds: 4102444800, defaultDurationSeconds: 8640000,
    project: { name: "test", contact: "test@example.test" }, signedBy: K,
  };
  const mandate = signMandate(rootUnsigned as never, [{ privKey: kPriv }]);
  const lease = signCaEndorsement({ kind: "CaEndorsement", version: 1, endorsementId: "testca00-0000-4000-8000-000000000010", track: "ca", caPubkey: K, scope: "flagship/directory-attestation", notBefore: "2024-01-01T00:00:00.000Z", notAfter: "2124-01-01T00:00:00.000Z", issuedAt: "2024-01-01T00:00:00.000Z", signedBy: K } as never, [{ privKey: kPriv }]);
  const holderSeed = seed();
  const sign = async (m: Uint8Array) => ed.sign(m, kSeed);
  const hs = { role: "release-key" as const, subjectId: CA_LEASE_PQ_BINDING_SUBJECT, ed25519PubHex: K, mldsaPubHex: hex(mldsa65PublicKey(holderSeed)), issuedAt: Date.now() - 1000 };
  const holder = { v: 2, ...hs, signature: hex(await hybridSignExternal(pqBindingPublicKey(hs), "flagship/pq-key-binding/v2", canonicalPqKeyBindingV2(hs), sign, holderSeed)) };
  const companion = await signCaLeasePq(lease as never, { ed25519PubHex: K, mldsaPubHex: hs.mldsaPubHex }, sign, holderSeed);
  const caMldsa = seed();
  const caBinding = makeCaKeyBinding(kSeed, caMldsa, Date.now() - 1000);
  const caPq = await signCaKeyPq(caBinding, { ed25519PubHex: K, mldsaPubHex: hs.mldsaPubHex }, sign, holderSeed, Date.now() - 1000);
  const blessing = {
    pinnedMandateHash: mandatePinHash(rootUnsigned as never),
    mandates: [mandate],
    caEndorsements: [lease],
    caLeasePq: { bindings: [holder], endorsements: opts.companion === false ? [] : [companion], caKeys: opts.statement === false ? [] : [caPq] },
  };
  const now = Date.now();
  const doc = signFeatureRights(
    { subjectKind: "account", subjectId: "gymuser", incarnation: 1, keyEpoch: 0, audience: "s:home.gymuser.example.test", plan: "free", policyRevision: 3, policyDigest: "ab".repeat(32), paidThrough: 0, graceUntil: 0, issuedAt: now - 1000, expiresAt: now + 3_600_000, runningUntil: now + 3_600_000, rights: { ...SEED_RIGHTS_POLICY.plans.free, "sync.apps": 1 } },
    { edSeed: kSeed, mldsaSeed: caMldsa, caPq },
  );
  return { blessing, doc, K };
}

describe("gym CA material", () => {
  it("pins the chain authority's ca-track holder and accepts a hybrid document; a classical-only copy is refused", async () => {
    const u = await universe();
    const m = gymCaMaterialFrom(u.blessing);
    expect(m.pin.keyIds).toHaveLength(1);
    expect(m.chain.authorizedCaKeys(Date.now())).toEqual([u.K]);
    expect(checkRights(u.doc, m, "gymuser").ok).toBe(true);
    expect(checkRights(classicalOnly(u.doc), m, "gymuser").ok).toBe(false);
    expect(describeRights(u.doc, m, "gymuser")).toMatchObject({ ok: true });
    expect(describeRights(u.doc, m, "someone-else").ok).toBe(false);
  });

  it("a lease without its companion gives no authority, so nothing verifies", async () => {
    const u = await universe({ companion: false });
    const m = gymCaMaterialFrom(u.blessing);
    expect(m.chain.authorizedCaKeys(Date.now())).toEqual([]);
    expect(describeRights(u.doc, m, "gymuser").ok).toBe(false);
  });

  it("a holder binding for another key than the chain's authority is not pinned", async () => {
    const u = await universe();
    const other = { ...u.blessing, caLeasePq: { ...u.blessing.caLeasePq, bindings: u.blessing.caLeasePq.bindings.map((b) => ({ ...b, ed25519PubHex: "cd".repeat(32) })) } };
    expect(gymCaMaterialFrom(other).pin.keyIds).toEqual([]);
  });

  it("the box's rights holder reads the limit in date and says unknown (null, not Free's 0) once the document expired", async () => {
    const u = await universe();
    const h = await heldAcrossExpiry(u.doc as FeatureRightsDocument, gymCaMaterialFrom(u.blessing), "sync.apps");
    expect(h.before).toEqual({ state: "known", limit: 1 });
    expect(h.after).toEqual({ state: "unknown", limit: null });
  });
});

describe("policy helpers", () => {
  it("withRight changes one right in a copy and refuses an unknown one", () => {
    const p = withRight(SEED_RIGHTS_POLICY, "free", "sync.apps", 1);
    expect(p.plans.free["sync.apps"]).toBe(1);
    expect(SEED_RIGHTS_POLICY.plans.free["sync.apps"]).toBe(0);
    expect(() => withRight(SEED_RIGHTS_POLICY, "free", "no.such-right", 1)).toThrow(/no right/);
  });

  it("the baseline is the newest revision this harness did not publish", () => {
    const h = (revision: number, publishedBy: string) => ({ revision, digest: String(revision), publishedBy, note: "", reactivates: null });
    const view = (history: AdminPolicyView["history"]): AdminPolicyView => ({ active: null, history });
    expect(baselineRevision(view([h(1, "seed"), h(2, "owner"), h(3, GYM_RIGHTS_LABEL), h(4, GYM_RIGHTS_LABEL)]))).toBe(2);
    expect(baselineRevision(view([h(1, GYM_RIGHTS_LABEL)]))).toBeNull();
  });

  it("finds a reduction this harness scheduled that hasn't activated (no revision may activate before it)", () => {
    const now = 1_000_000;
    const h = (revision: number, publishedBy: string, activatesAt: number) => ({ revision, digest: String(revision), publishedBy, note: "", reactivates: null, activatesAt });
    const view = (history: AdminPolicyView["history"]): AdminPolicyView => ({ active: null, history });
    expect(pendingHarnessRevision(view([h(1, "seed", 0), h(2, GYM_RIGHTS_LABEL, now - 1)]), now)).toBeNull();
    expect(pendingHarnessRevision(view([h(1, "seed", 0), h(2, GYM_RIGHTS_LABEL, now + 5)]), now)).toBe(2);
    expect(pendingHarnessRevision(view([h(1, "owner", now + 5)]), now)).toBeNull();
  });
});
