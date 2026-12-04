// The egress meter reads its allowances from the feature-rights policy (0.5 runbook §11 B4): a published change
// takes effect at the next judgement, an unreadable policy keeps the last revision this isolate read.
import { describe, expect, it, vi } from "vitest";
import { SEED_RIGHTS_POLICY, rightsPolicyDigest, rightsPolicyText, type RightsPolicy } from "@flagship/protocol";
import { InMemoryMeterStorage, InMemoryOrgStorage, InMemoryRightsPolicyStorage, InMemoryTierStorage } from "@flagship/storage";
import { DEFAULT_PAYMENTS_CONFIG } from "@flagship/protocol";
import { meterCheck, meterRecord, orgEgressBytesFor, publishRightsPolicy } from "../src/index.js";

const GiB = 1024 ** 3;
const NOW = Date.UTC(2026, 11, 4, 12);
const seed = {
  policyJson: rightsPolicyText(SEED_RIGHTS_POLICY),
  digest: rightsPolicyDigest(SEED_RIGHTS_POLICY),
  activatesAt: 0,
  publishedAt: 0,
  publishedBy: "seed",
  note: "",
  reactivates: null,
};
const withFreeEgress = (gib: number): RightsPolicy => {
  const p = JSON.parse(JSON.stringify(SEED_RIGHTS_POLICY));
  p.plans.free["egress.monthly-bytes"] = gib * GiB;
  return p;
};

describe("egress against the rights policy", () => {
  it("a published change moves the allowance at the next judgement, for the same account", async () => {
    const rights = new InMemoryRightsPolicyStorage(seed);
    const deps = { meter: new InMemoryMeterStorage(), tiers: new InMemoryTierStorage(), rights, now: () => NOW };
    await meterRecord(deps, "alice", "egress", 26 * GiB);
    expect((await meterCheck(deps, "alice", "egress")).action).toBe("throttle");
    expect((await publishRightsPolicy(rights, { prevRevision: 1, policy: withFreeEgress(30), publishedBy: "ops", maxAheadDays: 35 }, NOW)).ok).toBe(true);
    const v = await meterCheck(deps, "alice", "egress");
    expect(v.allowance).toBe(30 * GiB);
    expect(v.action).toBe("allow");
  });

  it("an unreadable policy keeps judging against the last revision read, never throttling everyone", async () => {
    const rights = new InMemoryRightsPolicyStorage(seed);
    const deps = { meter: new InMemoryMeterStorage(), tiers: new InMemoryTierStorage(), rights, now: () => NOW };
    await publishRightsPolicy(rights, { prevRevision: 1, policy: withFreeEgress(40), publishedBy: "ops", maxAheadDays: 35 }, NOW);
    expect((await meterCheck(deps, "bob", "egress")).allowance).toBe(40 * GiB);
    vi.spyOn(console, "warn").mockImplementation(() => {});
    vi.spyOn(rights, "active").mockRejectedValue(new Error("d1 down"));
    expect((await meterCheck(deps, "bob", "egress")).allowance).toBe(40 * GiB);
    vi.restoreAllMocks();
  });

  it("Business per-seat egress is the policy's", async () => {
    const orgs = new InMemoryOrgStorage();
    await orgs.createOrg({ orgId: "ab".repeat(16), name: "acme", genesisHash: "00".repeat(32), planTier: "business", seatLimit: 10, paidUntil: null, createdAt: NOW, trialEndsAt: NOW + 86_400_000, paidSeats: 0 });
    const rights = new InMemoryRightsPolicyStorage(seed);
    const p = JSON.parse(JSON.stringify(SEED_RIGHTS_POLICY));
    p.plans.business["egress.monthly-bytes-per-seat"] = 170 * GiB;
    await publishRightsPolicy(rights, { prevRevision: 1, policy: p, publishedBy: "ops", maxAheadDays: 35 }, NOW);
    expect(await orgEgressBytesFor(orgs, DEFAULT_PAYMENTS_CONFIG, rights)("acme", NOW)).toBe(10 * 170 * GiB);
    expect(await orgEgressBytesFor(orgs, DEFAULT_PAYMENTS_CONFIG)("acme", NOW)).toBe(10 * 100 * GiB);
  });
});
