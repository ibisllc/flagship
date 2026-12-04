import { describe, expect, it } from "vitest";
import {
  CAPABILITY_IDS,
  FEATURE_CAPABILITIES,
  SEED_RIGHTS_POLICY,
  limitAllows,
  limitNumber,
  parseRightsPolicy,
  policyCapabilitiesFor,
  rightsPolicyDigest,
  rightsPolicyText,
} from "../src/index.js";

const clone = () => JSON.parse(JSON.stringify(SEED_RIGHTS_POLICY));

describe("feature rights policy", () => {
  it("the seed is complete and valid, and its digest is pinned (migration 0176 stores it)", () => {
    expect(parseRightsPolicy(SEED_RIGHTS_POLICY).ok).toBe(true);
    expect(rightsPolicyDigest(SEED_RIGHTS_POLICY)).toBe("f50a0e9684db8eaa3bffa2b2163022c6b1f3da4250b403259d4050565b4523e5");
  });

  it("seeds exactly the rights enforced on 2026-12-04", () => {
    const GiB = 1024 ** 3;
    const p = SEED_RIGHTS_POLICY.plans;
    expect([p.free["egress.monthly-bytes"], p.pro["egress.monthly-bytes"], p["pro-max"]["egress.monthly-bytes"]]).toEqual([25 * GiB, 250 * GiB, 500 * GiB]);
    expect([p.free["sync.apps"], p.pro["sync.apps"], p["pro-max"]["sync.apps"], p.business["sync.apps"]]).toEqual([0, 1, "unlimited", "unlimited"]);
    expect([p.free["cluster-backup.servers"], p.pro["cluster-backup.servers"], p["pro-max"]["cluster-backup.servers"]]).toEqual([0, 3, "unlimited"]);
    expect([p.free["custom-domains.count"], p.pro["custom-domains.count"], p["pro-max"]["custom-domains.count"]]).toEqual([0, 1, "unlimited"]);
    expect([p.free["co-manager.shares"], p.pro["co-manager.shares"], p["pro-max"]["co-manager.shares"]]).toEqual([5, 10, 25]);
    expect([p.free["vault.included-blocks"], p.pro["vault.included-blocks"], p["pro-max"]["vault.included-blocks"]]).toEqual([0, 1, 4]);
    expect([p.free["voici.names"], p.pro["voici.names"], p["pro-max"]["voici.names"]]).toEqual([5, 25, 100]);
    expect(p.business["egress.monthly-bytes-per-seat"]).toBe(100 * GiB);
  });

  it("every capability applies to some plan, and derived ones are never in a policy", () => {
    for (const id of CAPABILITY_IDS) {
      const spec = FEATURE_CAPABILITIES[id] as { derived?: true };
      const listed = policyCapabilitiesFor("account").includes(id) || policyCapabilitiesFor("org").includes(id);
      expect(listed).toBe(!spec.derived);
    }
  });

  const refusals: Array<[string, (p: any) => void]> = [
    ["a missing right", (p) => delete p.plans.pro["sync.apps"]],
    ["a missing plan", (p) => delete p.plans.business],
    ["an unknown plan", (p) => (p.plans.enterprise = {})],
    ["an unknown capability", (p) => (p.plans.free["teleport"] = true)],
    ["a capability of the other subject", (p) => (p.plans.free["org.directory-connectors"] = true)],
    ["a derived capability", (p) => (p.plans.business["org.seats"] = 10)],
    ["a negative limit", (p) => (p.plans.free["voici.names"] = -1)],
    ["a fractional limit", (p) => (p.plans.free["voici.names"] = 1.5)],
    ["a limit past 2^53", (p) => (p.plans.free["voici.names"] = 2 ** 53)],
    ["a string limit other than unlimited", (p) => (p.plans.free["voici.names"] = "lots")],
    ["null as a limit", (p) => (p.plans.free["voici.names"] = null)],
    ["a number for a flag", (p) => (p.plans.pro["outbound-proxy"] = 1)],
    ["unlimited for a flag", (p) => (p.plans.pro["outbound-proxy"] = "unlimited")],
    ["another version", (p) => (p.v = 2)],
    ["an extra top-level field", (p) => (p.revision = 9)],
  ];
  it.each(refusals)("refuses %s", (_n, mutate) => {
    const p = clone();
    mutate(p);
    expect(parseRightsPolicy(p).ok).toBe(false);
  });

  it("canonical text sorts keys, so equal policies have one digest", () => {
    const p = clone();
    const reordered = { plans: Object.fromEntries(Object.entries(p.plans).reverse()), v: 1 };
    const a = parseRightsPolicy(reordered);
    expect(a.ok && rightsPolicyText(a.policy)).toBe(rightsPolicyText(SEED_RIGHTS_POLICY));
    expect(a.ok && rightsPolicyDigest(a.policy)).toBe(rightsPolicyDigest(SEED_RIGHTS_POLICY));
    p.plans.pro["sync.apps"] = 2;
    const b = parseRightsPolicy(p);
    expect(b.ok && rightsPolicyDigest(b.policy)).not.toBe(rightsPolicyDigest(SEED_RIGHTS_POLICY));
  });

  it("a missing limit never grants", () => {
    expect(limitAllows(undefined, 0)).toBe(false);
    expect(limitNumber(undefined)).toBe(0);
    expect(limitAllows("unlimited", 1e9)).toBe(true);
    expect(limitAllows(1, 0)).toBe(true);
    expect(limitAllows(1, 1)).toBe(false);
  });
});
