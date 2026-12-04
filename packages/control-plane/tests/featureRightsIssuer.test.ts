// The feature-rights issuer (0.5 runbook §11 B3): personal and org documents from the active policy, the one grace
// rule, the audience from the read token, signed Free, and no classical fallback when the CA has no hybrid key.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { DEFAULT_PAYMENTS_CONFIG, SEED_RIGHTS_POLICY, rightsPolicyDigest, rightsPolicyText, verifyFeatureRights } from "@flagship/protocol";
import { InMemoryOrgStorage, InMemoryRightsPolicyStorage, InMemoryTierStorage, InMemoryUsernameStorage } from "@flagship/storage";
import {
  caHybridFromEnv,
  handleOrgFeatureRights,
  handlePersonalFeatureRights,
  PLAN_GRACE_MS,
  rightsAudienceOf,
  type FeatureRightsDocument,
} from "../src/index.js";

const K = JSON.parse(readFileSync(new URL("../../protocol/test-vectors/ca-key-pq/vectors.json", import.meta.url), "utf8"));
const env = { FLAGSHIP_CA_PRIV_HEX: K.caEd25519SeedHex, FLAGSHIP_CA_MLDSA_SEED_HEX: K.caMldsaSeedHex };
const ca = caHybridFromEnv(env, [K.caPq]);
const verifyOpts = { authorizedCaKeys: [K.caEd25519PubHex], holderBindings: [K.holderBinding], pin: K.pin };
const NOW = 1_800_000_000_000;
const DAY = 86_400_000;
const BOX = "s:home.alice.flagship.services";

function world() {
  const rights = new InMemoryRightsPolicyStorage({
    policyJson: rightsPolicyText(SEED_RIGHTS_POLICY),
    digest: rightsPolicyDigest(SEED_RIGHTS_POLICY),
    activatesAt: 0,
    publishedAt: 0,
    publishedBy: "seed",
    note: "",
    reactivates: null,
  });
  const usernames = new InMemoryUsernameStorage();
  const tiers = new InMemoryTierStorage();
  return { rights, usernames, tiers, deps: (now = NOW) => ({ ca, rights, tiers, usernames, now: () => now }) };
}

const doc = (r: { body: unknown }) => r.body as FeatureRightsDocument;

describe("the CA's hybrid signer from the Worker's secrets", () => {
  it("needs both seeds and the holder's statement for exactly this CA key", () => {
    expect(ca).not.toBeNull();
    expect(caHybridFromEnv({ FLAGSHIP_CA_PRIV_HEX: K.caEd25519SeedHex }, [K.caPq])).toBeNull();
    expect(caHybridFromEnv(env, [])).toBeNull();
    expect(caHybridFromEnv({ ...env, FLAGSHIP_CA_PRIV_HEX: "77".repeat(32) }, [K.caPq])).toBeNull();
  });
  it("names the audience after the token's signer", () => {
    expect(rightsAudienceOf("s:home.alice.flagship.services")).toBe(BOX);
    expect(rightsAudienceOf("box:office.acme.flagship.services")).toBe("s:office.acme.flagship.services");
    expect(rightsAudienceOf(`seat:${"ab".repeat(16)}`)).toBe(`o:${"ab".repeat(16)}`);
    expect(rightsAudienceOf(undefined)).toBe("demo");
  });
});

describe("GET /api/users/<u>/feature-rights", () => {
  it("signs Pro for the asking box, binding the incarnation and key epoch, and capped at the grace", async () => {
    const w = world();
    await w.usernames.put({ username: "alice", irkPubHex: "11".repeat(32), claimedAt: 1234, keyEpoch: 3 } as never);
    await w.tiers.put({ username: "alice", tier: "hobby", currentPeriodEnd: NOW + 2 * 3_600_000, updatedAt: 1 });
    const r = await handlePersonalFeatureRights(w.deps(), "Alice", BOX);
    expect(r.status).toBe(200);
    const d = doc(r);
    expect(d).toMatchObject({ subjectKind: "account", subjectId: "alice", incarnation: 1234, keyEpoch: 3, audience: BOX, plan: "pro", policyRevision: 1 });
    expect(d.graceUntil).toBe(NOW + 2 * 3_600_000 + PLAN_GRACE_MS);
    expect(d.expiresAt).toBe(NOW + 26 * 3_600_000);
    const v = verifyFeatureRights(d, { subjectKind: "account", subjectId: "alice", audience: BOX, now: NOW, ...verifyOpts });
    expect(v.ok && v.value.rights).toEqual(SEED_RIGHTS_POLICY.plans.pro);
    // A copy presented by another box or for another account grants nothing.
    expect(verifyFeatureRights(d, { subjectKind: "account", subjectId: "alice", audience: "s:cabin.alice.flagship.services", now: NOW, ...verifyOpts }).ok).toBe(false);
    expect(verifyFeatureRights(d, { subjectKind: "account", subjectId: "mallory", audience: BOX, now: NOW, ...verifyOpts }).ok).toBe(false);
  });

  it("a paid document never outlives the grace; past it the account is signed Free", async () => {
    const w = world();
    await w.usernames.put({ username: "alice", irkPubHex: "11".repeat(32), claimedAt: 1 } as never);
    await w.tiers.put({ username: "alice", tier: "maker", currentPeriodEnd: NOW - PLAN_GRACE_MS + 3_600_000, updatedAt: 1 });
    const inGrace = doc(await handlePersonalFeatureRights(w.deps(), "alice", BOX));
    expect(inGrace.plan).toBe("pro-max");
    expect(inGrace.expiresAt).toBe(NOW + 3_600_000);
    const after = doc(await handlePersonalFeatureRights(w.deps(NOW + 3_600_000), "alice", BOX));
    expect(after).toMatchObject({ plan: "free", paidThrough: 0, graceUntil: 0 });
    expect(after.rights).toEqual(SEED_RIGHTS_POLICY.plans.free);
  });

  it("a changed policy reaches the next document; a broken policy or no hybrid CA key issues nothing", async () => {
    const w = world();
    await w.usernames.put({ username: "alice", irkPubHex: "11".repeat(32), claimedAt: 1 } as never);
    const p = JSON.parse(JSON.stringify(SEED_RIGHTS_POLICY));
    p.plans.free["sync.apps"] = 1;
    await w.rights.publish(1, { policyJson: rightsPolicyText(p), digest: rightsPolicyDigest(p), activatesAt: NOW, publishedAt: NOW, publishedBy: "ops", note: "", reactivates: null });
    expect(doc(await handlePersonalFeatureRights(w.deps(), "alice", BOX))).toMatchObject({ policyRevision: 2, rights: { "sync.apps": 1 } });
    await w.rights.publish(2, { policyJson: "{}", digest: "00".repeat(32), activatesAt: NOW + 1, publishedAt: NOW, publishedBy: "ops", note: "", reactivates: null });
    expect((await handlePersonalFeatureRights(w.deps(NOW + 1), "alice", BOX)).body).toMatchObject({ code: "rights-policy-unavailable" });
    expect((await handlePersonalFeatureRights({ ...w.deps(), ca: null }, "alice", BOX)).body).toMatchObject({ code: "rights-issuer-unavailable" });
    expect((await handlePersonalFeatureRights(w.deps(), "nobody", BOX)).status).toBe(404);
  });
});

describe("GET /api/orgs/<id>/feature-rights", () => {
  const ORG = "0123456789abcdef0123456789abcdef";
  it("signs Business from the org's own plan, with its seats; a lapsed org starts no new connector", async () => {
    const orgs = new InMemoryOrgStorage();
    await orgs.createOrg({ orgId: ORG, name: "acme", genesisHash: "00".repeat(32), planTier: "business", seatLimit: 10, paidUntil: null, createdAt: NOW - DAY, trialEndsAt: NOW + 10 * DAY, paidSeats: 0 });
    const w = world();
    const deps = (now: number) => ({ ca, rights: w.rights, orgs, payments: DEFAULT_PAYMENTS_CONFIG, now: () => now });
    const audience = `o:${"cd".repeat(16)}`;
    const trial = doc(await handleOrgFeatureRights(deps(NOW), ORG, audience));
    expect(trial).toMatchObject({ subjectKind: "org", subjectId: ORG, plan: "business", incarnation: NOW - DAY, rights: { "sync.apps": "unlimited", "org.seats": DEFAULT_PAYMENTS_CONFIG.business.trialSeats, "org.directory-connectors": true } });
    expect(verifyFeatureRights(trial, { subjectKind: "org", subjectId: ORG, audience, now: NOW, ...verifyOpts }).ok).toBe(true);
    // A row from before seat limits (null) keeps no limit, as orgTermsOf reads it.
    const legacy = new InMemoryOrgStorage();
    await legacy.createOrg({ orgId: ORG, name: "old", genesisHash: "00".repeat(32), planTier: "business", seatLimit: null, paidUntil: null, createdAt: NOW - DAY, trialEndsAt: NOW + 10 * DAY, paidSeats: 0 });
    expect(doc(await handleOrgFeatureRights({ ...deps(NOW), orgs: legacy }, ORG, audience)).rights["org.seats"]).toBe("unlimited");
    const lapsed = doc(await handleOrgFeatureRights(deps(NOW + 11 * DAY), ORG, audience));
    expect(lapsed).toMatchObject({ plan: "business-lapsed", rights: { "org.directory-connectors": false } });
  });
});
