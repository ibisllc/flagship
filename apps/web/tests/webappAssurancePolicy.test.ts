// The browser's port of the assurance policy (lib/assurancePolicy.js) against the shared vectors
// packages/protocol/test-vectors/assurance-policy, and its chain replay against the TS original.
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  applyPolicyChange as tsApply,
  legacyPolicyState as tsLegacy,
  type AssurancePolicyChange,
} from "@flagship/protocol";
import {
  GENESIS_DIGEST,
  PolicyError,
  adoptStoredState,
  applyPolicyChange,
  assurancePolicyDigest,
  canonicalAssurancePolicyChange,
  legacyPolicyState,
  replayPolicyChain,
  strictInForce,
} from "../public/webapp/lib/assurancePolicy.js";

const V = JSON.parse(readFileSync(join(__dirname, "../../../packages/protocol/test-vectors/assurance-policy/vectors.json"), "utf8"));
const ok = () => ({ suiteVerified: true, signerActive: true });
const code = (f: () => unknown) => {
  try {
    f();
  } catch (e) {
    if (e instanceof PolicyError) return e.code;
    throw e;
  }
  return "ok";
};

describe("assurance policy in the webapp: shared vectors", () => {
  for (const c of V.cases) {
    it(c.name, () => {
      expect(new TextDecoder().decode(canonicalAssurancePolicyChange(c.change))).toBe(c.canonical);
      expect(assurancePolicyDigest(c.change)).toBe(c.digest);
    });
  }
});

describe("applying and replaying changes", () => {
  const scope = { kind: "installation", id: "home.alice.flagship.services" };
  const one: AssurancePolicyChange = {
    account: "alice", scope: scope as AssurancePolicyChange["scope"], prior: "compatibility", next: "strict", generation: 1, prevDigest: GENESIS_DIGEST,
    affectedPeersDigest: "aa".repeat(32), acknowledgedLoss: [], signerKind: "admin-device", signerKeyId: "ab".repeat(32), suite: "hybrid-ed25519-mldsa65/v1", issuedAt: 1,
  };
  const back = { ...one, prior: "strict", next: "compatibility", generation: 2, prevDigest: assurancePolicyDigest(one), acknowledgedLoss: ["classical-signatures-accepted"], issuedAt: 2 } as AssurancePolicyChange;
  const prepared = { ...legacyPolicyState(scope), rollout: "prepared" };

  it("matches the TS original step by step", () => {
    const tsPrepared = { ...tsLegacy(one.scope), rollout: "prepared" as const };
    const a = applyPolicyChange(prepared, one, ok);
    expect(a).toEqual(tsApply(tsPrepared, one, ok));
    expect(strictInForce(a)).toBe(true);
    expect(applyPolicyChange(a, back, ok)).toEqual(tsApply(tsApply(tsPrepared, one, ok), back, ok));
  });

  it("refuses what the TS original refuses", () => {
    expect(code(() => applyPolicyChange(legacyPolicyState(scope), one, ok))).toBe("not-prepared");
    expect(code(() => applyPolicyChange(prepared, { ...one, suite: "ed25519/v1" }, ok))).toBe("classical-signer-refused");
    expect(code(() => applyPolicyChange(prepared, { ...one, signerKind: "box" }, ok))).toBe("not-owner-authority");
    expect(code(() => applyPolicyChange(prepared, one, () => ({ suiteVerified: false, signerActive: true })))).toBe("bad-signature");
    expect(code(() => applyPolicyChange(prepared, { ...one, generation: 2 }, ok))).toBe("stale-generation");
    const a = applyPolicyChange(prepared, one, ok);
    expect(code(() => applyPolicyChange(a, { ...back, acknowledgedLoss: [] }, ok))).toBe("loss-not-acknowledged");
    expect(code(() => adoptStoredState(a, prepared))).toBe("rollback-refused");
  });

  it("replays a chain up to the first change that fails", () => {
    const chain = [{ change: one, signature: { suite: one.suite, signature: "" } }, { change: back, signature: { suite: back.suite, signature: "" } }];
    const all = replayPolicyChain(scope, chain, { prepared: () => true, check: ok });
    expect(all).toMatchObject({ profile: "compatibility", generation: 2, enforcedEver: true });
    const firstOnly = replayPolicyChain(scope, chain, { prepared: () => true, check: (_m: Uint8Array, c: AssurancePolicyChange) => ({ suiteVerified: c.generation === 1, signerActive: true }) });
    expect(firstOnly).toMatchObject({ profile: "strict", generation: 1 });
    expect(replayPolicyChain(scope, chain, { prepared: () => false, check: ok }).generation).toBe(0);
  });
});

describe("assurance policy carry in the webapp: shared vectors", async () => {
  const C = JSON.parse(readFileSync(join(__dirname, "../../../packages/protocol/test-vectors/assurance-policy/carry.json"), "utf8"));
  const carryLib = await import("../public/webapp/lib/assurancePolicy.js");
  const { ed25519 } = await import("../public/webapp/vendor/noble-post-quantum/pq-verify.js");
  const { canonicalNameChangeBytes } = await import("../public/webapp/lib/nameChange.js");
  const unhex = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));

  it("canonical bytes, digests and moved scope ids", () => {
    expect(new TextDecoder().decode(carryLib.canonicalAssurancePolicyCarry(C.carry.carry))).toBe(C.carry.canonical);
    expect(carryLib.assurancePolicyCarryDigest(C.carry.carry)).toBe(C.carry.digest);
    expect(carryLib.renameOrderDigest(C.cases[0].renameOrder.request)).toBe(C.renameOrderDigest);
    for (const s of C.renamedScopeIds) expect(carryLib.renamedPolicyScopeId(s.kind, s.id, s.oldName, s.newName)).toBe(s.expected);
    const again = carryLib.carryForRename({ state: C.cases[0].state, order: C.cases[0].renameOrder.request, signerKind: C.carry.carry.signerKind, signerKeyId: C.carry.carry.signerKeyId, suite: C.carry.carry.suite, issuedAt: C.carry.carry.issuedAt });
    expect(again).toEqual(C.carry.carry);
    for (const f of C.forRename) {
      const built = carryLib.carryForRename({ state: f.state, order: f.renameOrder.request, signerKind: f.signerKind, signerKeyId: f.signerKeyId, suite: f.suite, issuedAt: f.issuedAt });
      expect(built, f.name).toEqual(f.expected?.carry ?? null);
    }
  });

  for (const c of C.cases) {
    it(c.name, () => {
      if (c.renameOrder) expect(ed25519.verify(unhex(c.renameOrder.signatureHex), canonicalNameChangeBytes(c.renameOrder.request), unhex(C.authorityPubHex), { zip215: false })).toBe(true);
      let got: unknown;
      try {
        got = { ok: true, state: carryLib.applyPolicyCarry(c.state, c.carry, { account: c.account, renameOrder: c.renameOrder?.request ?? null, check: ok }) };
      } catch (e) {
        if (!(e instanceof PolicyError)) throw e;
        got = { ok: false, error: e.code };
      }
      expect(got).toEqual(c.expect);
    });
  }

  it("a replay follows a carried chain only with the account and a verified rename order", () => {
    const v = C.cases[0];
    const head = { change: { account: "brave-otter", scope: v.state.scope, prior: "compatibility", next: "strict", generation: 1, prevDigest: GENESIS_DIGEST, affectedPeersDigest: "aa".repeat(32), acknowledgedLoss: [], signerKind: "admin-root", signerKeyId: C.authorityPubHex, suite: "hybrid-ed25519-mldsa65/v1", issuedAt: 1 }, signature: { suite: "hybrid-ed25519-mldsa65/v1", signature: "00" } };
    const headDigest = assurancePolicyDigest(head.change);
    const carry = carryLib.carryForRename({ state: { ...v.state, generation: 1, headDigest }, order: v.renameOrder.request, signerKind: "admin-root", signerKeyId: C.authorityPubHex, suite: "hybrid-ed25519-mldsa65/v1", issuedAt: 2 });
    const chain = [head, { carry, renameOrder: v.renameOrder, signature: { suite: "hybrid-ed25519-mldsa65/v1", signature: "00" } }];
    const scope = { kind: "installation", id: carry.scope.id };
    const base = { prepared: () => true, check: ok };
    expect(replayPolicyChain(scope, chain, base).generation).toBe(0);
    expect(replayPolicyChain(scope, chain, { ...base, account: "alice", verifyRenameOrder: () => false }).generation).toBe(0);
    expect(replayPolicyChain(scope, chain, { ...base, account: "alice", verifyRenameOrder: () => true })).toMatchObject({ profile: "strict", generation: 2 });
  });
});
