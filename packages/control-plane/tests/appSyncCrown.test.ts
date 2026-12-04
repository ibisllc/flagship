import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { appSyncHelloBytes, ed, parseAppSyncCrown, verifyCaSignedAppSyncCrown, type AppSyncHello } from "@flagship/protocol";
import { InMemoryStorage, InMemorySyncCrownStorage, type SyncCrownRow } from "@flagship/storage";
import { handleAppSyncCrown, type AppSyncCrownAnswer } from "../src/appSyncCrown.js";

// The CA's hybrid key and the ca-track holder of the shared vectors (tools/feature-rights-vectors.ts).
const K = JSON.parse(readFileSync(new URL("../../protocol/test-vectors/ca-key-pq/vectors.json", import.meta.url), "utf8"));
const fromHex = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));
const ca = { edSeed: fromHex(K.caEd25519SeedHex), mldsaSeed: fromHex(K.caMldsaSeedHex), caPq: K.caPq };
const chain = { authorizedCaKeys: () => [K.caEd25519PubHex as string] };
const PIN = { holderBindings: [K.holderBinding], pinnedMandateHash: "cd".repeat(32), caLeasePqPin: K.pin };
const H = "home.alice.flagship.services";
const C = "cabin.alice.flagship.services";
const SID = "alice--notes";
const keys: Record<string, Uint8Array> = { [H]: new Uint8Array(32).fill(1), [C]: new Uint8Array(32).fill(2), "x.bob.flagship.services": new Uint8Array(32).fill(3) };
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

async function setup() {
  let t = 1_800_000_000_000;
  const storage = new InMemoryStorage();
  for (const [d, k] of Object.entries(keys)) {
    await storage.servers.put({ serverDomain: d, username: d.split(".")[1]!, identityPubKeyHex: hex(ed.getPublicKey(k)), registeredAt: 1 });
  }
  const crowns = new InMemorySyncCrownStorage();
  const deps = { ca, servers: storage.servers, crowns, directAccess: storage.directAccess, hosts: ["flagshipserver.com"], now: () => t };
  const claim = async (from: string, term: number, over: Partial<AppSyncHello> = {}, key = keys[from]!) => {
    const hello: AppSyncHello = { from, to: "flagshipserver.com", serviceId: SID, channel: "crown", orderIssuedAt: 0, term, issuedAt: t, ...over };
    return handleAppSyncCrown(deps, { hello, signature: hex(ed.sign(appSyncHelloBytes(hello), key)) });
  };
  return { storage, crowns, deps, claim, advance: (ms: number) => (t += ms), now: () => t };
}
const body = (r: { body: unknown }) => r.body as AppSyncCrownAnswer;

describe("POST /api/app-sync/crown", () => {
  it("grants the first crown, CA-signed, and the holder renews it", async () => {
    const w = await setup();
    const r = await w.claim(H, 1);
    expect(r.status).toBe(200);
    expect(body(r)).toMatchObject({ granted: true, crown: { term: 1, holder: H, username: "alice", serviceId: SID } });
    expect(verifyCaSignedAppSyncCrown(parseAppSyncCrown(body(r).crown)!, chain, w.now(), PIN)).toEqual({ ok: true });
    w.advance(30_000);
    expect(body(await w.claim(H, 1)).granted).toBe(true);
    expect((await w.crowns.get("alice", SID))!.confirmedAt).toBe(w.now());
  });
  it("refuses another server while the holder renews; grants it once the holder is stale", async () => {
    const w = await setup();
    await w.claim(H, 1);
    w.advance(60_000);
    expect(body(await w.claim(C, 2))).toMatchObject({ granted: false, reason: "held", crown: { term: 1, holder: H } });
    w.advance(31_000);
    expect(body(await w.claim(C, 2))).toMatchObject({ granted: true, crown: { term: 2, holder: C } });
  });
  it("refuses a stale term: the old holder learns the newer crown", async () => {
    const w = await setup();
    await w.claim(H, 1);
    w.advance(91_000);
    await w.claim(C, 2);
    expect(body(await w.claim(H, 1))).toMatchObject({ granted: false, reason: "stale-term", crown: { term: 2, holder: C } });
    expect(body(await w.claim(H, 2))).toMatchObject({ granted: false, crown: { term: 2, holder: C } });
    expect(body(await w.claim(H, 0))).toMatchObject({ granted: false, crown: { term: 2, holder: C } });
  });
  it("concurrent claims: exactly one server gets each term", async () => {
    for (let round = 0; round < 20; round++) {
      const w = await setup();
      const rs = await Promise.all([w.claim(H, 1), w.claim(C, 1), w.claim(H, 1), w.claim(C, 1)]);
      const holders = new Set(rs.filter((r) => body(r).granted).map((r) => body(r).crown!.holder));
      expect(holders.size).toBe(1);
      w.advance(91_000);
      const next = await Promise.all([w.claim(H, 2), w.claim(C, 2)]);
      expect(next.filter((r) => body(r).granted).length).toBeLessThanOrEqual(1);
    }
  });
  it("a compare-and-set that loses never overwrites the winner", async () => {
    const s = new InMemorySyncCrownStorage();
    const row: SyncCrownRow = { username: "alice", serviceId: SID, term: 1, holder: H, grantedAt: 1, confirmedAt: 1 };
    expect(await s.insert(row)).toBe(true);
    expect(await s.insert({ ...row, holder: C })).toBe(false);
    expect(await s.replace(row, { ...row, term: 2, holder: C })).toBe(true);
    expect(await s.replace(row, { ...row, term: 2, holder: H })).toBe(false);
    expect(await s.get("alice", SID)).toMatchObject({ term: 2, holder: C });
  });
  it("refuses a forged, foreign-host, stale or unknown request", async () => {
    const w = await setup();
    expect((await w.claim(H, 1, {}, keys[C])).status).toBe(403);
    expect((await w.claim(H, 1, { to: "evil.example" })).status).toBe(403);
    expect((await w.claim(H, 1, { issuedAt: w.now() - 6 * 60_000 })).status).toBe(403);
    expect((await w.claim("y.alice.flagship.services", 1, {}, keys[H])).status).toBe(403);
    expect((await w.claim(H, 1, { channel: "state" })).status).toBe(400);
  });
  it("an account's crown never names another account's server", async () => {
    const w = await setup();
    await w.claim(H, 1);
    const r = await w.claim("x.bob.flagship.services", 5);
    expect(body(r)).toMatchObject({ granted: true, crown: { username: "bob", holder: "x.bob.flagship.services" } });
    expect(await w.crowns.get("alice", SID)).toMatchObject({ holder: H });
  });
  it("refuses the crown for an app with a direct name (direct access has no failover)", async () => {
    const w = await setup();
    await w.storage.directAccess.putNameIfNewer({
      name: "notes--alice",
      username: "alice",
      kind: "derived",
      serverDomain: H,
      enabled: true,
      orderJson: "{}",
      signatureHex: "00".repeat(64),
      pqSignatureJson: null,
      issuedAt: 1,
      now: 1,
    });
    const r = await w.claim(H, 1);
    expect(r.status).toBe(409);
    expect(r.body).toMatchObject({ code: "sync-direct-access" });
    expect(await w.crowns.get("alice", SID)).toBeNull();
  });
});

describe("POST /api/app-sync/crown — the plan's sync.apps right (0.5 runbook §11 B4)", () => {
  it("counts a new app's first crown against the signed policy; renewals and failover never; a policy change applies at once", async () => {
    const { InMemoryRightsPolicyStorage, InMemoryTierStorage } = await import("@flagship/storage");
    const { SEED_RIGHTS_POLICY, rightsPolicyDigest, rightsPolicyText } = await import("@flagship/protocol");
    const { accountLimit, publishRightsPolicy } = await import("../src/index.js");
    const rights = new InMemoryRightsPolicyStorage({ policyJson: rightsPolicyText(SEED_RIGHTS_POLICY), digest: rightsPolicyDigest(SEED_RIGHTS_POLICY), activatesAt: 0, publishedAt: 0, publishedBy: "seed", note: "", reactivates: null });
    const tiers = new InMemoryTierStorage();
    const w = await setup();
    const deps = { ...w.deps, syncApps: (u: string, now: number) => accountLimit({ rights, tiers }, u, "sync.apps", now) };
    const claim = async (sid: string, term: number, from = H) => {
      const hello: AppSyncHello = { from, to: "flagshipserver.com", serviceId: sid, channel: "crown", orderIssuedAt: 0, term, issuedAt: w.now() };
      return handleAppSyncCrown(deps, { hello, signature: hex(ed.sign(appSyncHelloBytes(hello), keys[from]!)) });
    };
    // Free: no app may start syncing.
    expect((await claim(SID, 1)).body).toMatchObject({ code: "sync-plan-limit", limit: 0 });
    // Pro: one app.
    await tiers.put({ username: "alice", tier: "hobby", currentPeriodEnd: w.now() + 86_400_000, updatedAt: 1 });
    expect(body(await claim(SID, 1)).granted).toBe(true);
    expect((await claim("alice--chat", 1)).body).toMatchObject({ code: "sync-plan-limit", limit: 1, syncing: 1 });
    // The running app renews and fails over whatever the count.
    w.advance(91_000);
    expect(body(await claim(SID, 2, C)).granted).toBe(true);
    // The owner publishes Pro with two synced apps: the next request sees it.
    const p = JSON.parse(JSON.stringify(SEED_RIGHTS_POLICY));
    p.plans.pro["sync.apps"] = 2;
    expect((await publishRightsPolicy(rights, { prevRevision: 1, policy: p, publishedBy: "ops", maxAheadDays: 35 }, w.now())).ok).toBe(true);
    expect(body(await claim("alice--chat", 1)).granted).toBe(true);
  });
});
