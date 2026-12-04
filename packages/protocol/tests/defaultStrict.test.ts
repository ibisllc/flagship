import { describe, expect, it } from "vitest";
import {
  DEFAULT_STRICT_ACKNOWLEDGED_LOSS,
  compatibilityWithdrawn,
  advanceRollout,
  applyPolicyChange,
  defaultStrictChange,
  defaultStrictEligible,
  legacyPolicyState,
  strictInForce,
  type PolicyState,
} from "../src/assurancePolicy.js";

const scope = { kind: "installation", id: "home.plucky-avocet" } as const;
const ok = () => ({ suiteVerified: true, signerActive: true });
const prepared = (): PolicyState => {
  const ev = { capabilityAdvertised: true, boundPublicKeys: true, recipientsVerified: true, recoveryChecked: true };
  return advanceRollout(advanceRollout(legacyPolicyState(scope), "capable", ev), "prepared", ev);
};
const args = (state: PolicyState) => ({ account: "Plucky-Avocet", state, affectedPeersDigest: "a".repeat(64), signerKind: "admin-root" as const, signerKeyId: "B".repeat(64), issuedAt: 1 });

describe("strict by default", () => {
  it("signs strict with only the browser exception, and the box's rules accept it", () => {
    const c = defaultStrictChange(args(prepared()))!;
    expect(c.acknowledgedLoss).toEqual(["browser-without-pq-authentication"]);
    expect(DEFAULT_STRICT_ACKNOWLEDGED_LOSS).toEqual(c.acknowledgedLoss);
    expect(c.account).toBe("plucky-avocet");
    expect(c.signerKeyId).toBe("b".repeat(64));
    expect(c.suite).toBe("hybrid-ed25519-mldsa65/v1");
    const s = applyPolicyChange(prepared(), c, ok);
    expect(strictInForce(s)).toBe(true);
  });

  it("is refused before the server is prepared, so readiness decides", () => {
    const c = defaultStrictChange(args(legacyPolicyState(scope)))!;
    expect(() => applyPolicyChange(legacyPolicyState(scope), c, ok)).toThrow(/not ready/);
  });

  it("never touches a scope an owner already changed", () => {
    const on = applyPolicyChange(prepared(), defaultStrictChange(args(prepared()))!, ok);
    expect(defaultStrictEligible(on)).toBe(false);
    expect(defaultStrictChange(args(on))).toBeNull();
    const left = { ...on, profile: "compatibility" as const, generation: 2 };
    expect(defaultStrictEligible(left)).toBe(false);
    expect(defaultStrictEligible(prepared())).toBe(true);
  });

  it("no downgrade path: leaving strict is withdrawn except on a connector's own scope (0.5-RESUME §13)", () => {
    expect(compatibilityWithdrawn({ next: "compatibility", scope })).toBe(true);
    expect(compatibilityWithdrawn({ next: "compatibility", scope: { kind: "service", id: "home.plucky-avocet:chess" } })).toBe(true);
    expect(compatibilityWithdrawn({ next: "compatibility", scope: { kind: "connector", id: "home.plucky-avocet:ai-openai" } })).toBe(false);
    expect(compatibilityWithdrawn({ next: "strict", scope })).toBe(false);
  });
});

describe("strict from genesis (0.5 PQ gate B-1)", () => {
  it("every scope but a connector's is strict and enforced before any change, with the browser exception until B-5", async () => {
    const { effectivePolicy, effectiveAcknowledgedLoss, genesisStrict, GENESIS_ACKNOWLEDGED_LOSS } = await import("../src/assurancePolicy.js");
    for (const kind of ["installation", "service", "data", "device"] as const) {
      const s = legacyPolicyState({ kind, id: "home.plucky-avocet" });
      expect(genesisStrict(s.scope)).toBe(true);
      const e = effectivePolicy(s);
      expect(strictInForce(e)).toBe(true);
      expect(e.generation).toBe(0);
      expect(effectiveAcknowledgedLoss(s, [])).toEqual(["browser-without-pq-authentication"]);
    }
    expect(GENESIS_ACKNOWLEDGED_LOSS).toEqual(DEFAULT_STRICT_ACKNOWLEDGED_LOSS);
    const connector = legacyPolicyState({ kind: "connector", id: "home.plucky-avocet:ai-openai" });
    expect(strictInForce(effectivePolicy(connector))).toBe(false);
    expect(effectiveAcknowledgedLoss(connector, [])).toEqual([]);
  });

  it("a chain that reached strict keeps its own acknowledged losses; a pre-0.5 compatibility head is still enforced strict", async () => {
    const { effectivePolicy, effectiveAcknowledgedLoss } = await import("../src/assurancePolicy.js");
    const on = applyPolicyChange(prepared(), defaultStrictChange(args(prepared()))!, ok);
    expect(effectivePolicy(on)).toEqual(on);
    expect(effectiveAcknowledgedLoss(on, [])).toEqual([]);
    const left = { ...on, profile: "compatibility" as const, generation: 2 };
    expect(strictInForce(effectivePolicy(left))).toBe(true);
    expect(effectivePolicy(left).generation).toBe(2);
  });
});
