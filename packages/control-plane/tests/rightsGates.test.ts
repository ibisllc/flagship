// `.com`'s remaining gates read the signed rights policy (0.5 runbook §11 B4): custom domains and voi.ci names follow
// a published change; an unreadable policy keeps existing things as they were and refuses new ones.
import { describe, expect, it, vi } from "vitest";
import { SEED_RIGHTS_POLICY, rightsPolicyDigest, rightsPolicyText } from "@flagship/protocol";
import { InMemoryRightsPolicyStorage, InMemoryTierStorage } from "@flagship/storage";
import { accountLimit, customDomainAllowance, publishRightsPolicy, voiciLinkState } from "../src/index.js";

const NOW = Date.UTC(2026, 11, 4);
const seed = () =>
  new InMemoryRightsPolicyStorage({ policyJson: rightsPolicyText(SEED_RIGHTS_POLICY), digest: rightsPolicyDigest(SEED_RIGHTS_POLICY), activatesAt: 0, publishedAt: 0, publishedBy: "seed", note: "", reactivates: null });
const changed = (f: (p: any) => void) => {
  const p = JSON.parse(JSON.stringify(SEED_RIGHTS_POLICY));
  f(p);
  return p;
};

describe("rights gates at .com", () => {
  it("custom domains: the policy's count for the plan; unreadable marks it so a new domain waits", async () => {
    const rights = seed();
    const tiers = new InMemoryTierStorage();
    expect(await customDomainAllowance(tiers, "alice", NOW, rights)).toEqual({ tier: "free", limit: 0 });
    await publishRightsPolicy(rights, { prevRevision: 1, policy: changed((p) => (p.plans.free["custom-domains.count"] = 1)), publishedBy: "ops", maxAheadDays: 35 }, NOW);
    expect(await customDomainAllowance(tiers, "alice", NOW, rights)).toEqual({ tier: "free", limit: 1 });
    await tiers.put({ username: "alice", tier: "maker", currentPeriodEnd: NOW + 86_400_000, updatedAt: 1 });
    expect((await customDomainAllowance(tiers, "alice", NOW, rights)).limit).toBe(Number.POSITIVE_INFINITY);
    vi.spyOn(rights, "active").mockRejectedValue(new Error("d1 down"));
    expect(await customDomainAllowance(tiers, "alice", NOW, rights)).toMatchObject({ unavailable: true });
  });

  it("the shared resolver: a missing or flag value is never a grant; an org's servers get Business", async () => {
    const rights = seed();
    const tiers = new InMemoryTierStorage();
    const orgs = { getOrgByName: async (n: string) => (n === "acme" ? ({ orgId: "x" } as never) : null) };
    expect(await accountLimit({ rights, tiers, orgs }, "acme", "sync.apps", NOW)).toBe("unlimited");
    expect(await accountLimit({ rights, tiers, orgs }, "bob", "sync.apps", NOW)).toBe(0);
    expect(await accountLimit({ rights, tiers, orgs }, "bob", "outbound-proxy", NOW)).toBe(0);
  });

  it("voi.ci names: the page shows the policy's limit and budget", async () => {
    const rights = seed();
    const tiers = new InMemoryTierStorage();
    await publishRightsPolicy(rights, { prevRevision: 1, policy: changed((p) => { p.plans.free["voici.names"] = 7; p.plans.free["voici.name-claims"] = 12; }), publishedBy: "ops", maxAheadDays: 35 }, NOW);
    const names = { getLiveByService: async () => null, countLive: async () => 0, claimsForUser: async () => [], changesForService: async () => [], lastChangeForService: async () => null, listChangesForService: async () => [] };
    const st = await voiciLinkState({ voiciNames: names as never, tiers, rights, now: () => NOW }, "alice", "alice--notes").catch((e) => e);
    if (st instanceof Error) throw st;
    expect(st).toMatchObject({ limit: 7, claimBudget: 12 });
  });
});
