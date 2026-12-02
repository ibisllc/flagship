import { describe, expect, it } from "vitest";
import { InMemoryStorage } from "@flagship/storage";
import {
  appMainName,
  bareDomainOf,
  cnameAccepted,
  cnameTargetsStub,
  userStub,
  runCustomDomainVerificationPass,
  GIVEUP_MS,
  REVERIFY_INTERVAL_MS,
  type VerifierDeps,
} from "../src/customDomainVerifier.js";

/** Every account on Pro Max (unlimited custom domains), so these tests keep
 *  exercising the order/verify mechanics; the tier rules are pinned in
 *  customDomainTier.test.ts. */
const UNLIMITED_TIERS = {
  get: async (username: string) => ({ username, tier: "maker" as const, updatedAt: 0 }),
  put: async () => {},
};


const USER = "harry";
const APP = "harry-game1";
const FQDN = "shop.example.com";
const POD = "home.harry.flagship.services";

function harness(opts: {
  cname?: string[];
  now: number;
}) {
  const s = new InMemoryStorage();
  const pushed: Array<{ op: string; fqdn: string; pod?: string }> = [];
  const deps: VerifierDeps = {
    customDomainOrders: s.customDomainOrders,
    servers: s.servers,
    tiers: UNLIMITED_TIERS,
    resolveCname: async () => opts.cname ?? [],
    pushRedirection: async (op, fqdn, podCanonical) => {
      pushed.push({ op, fqdn, pod: podCanonical });
    },
    now: () => opts.now,
  };
  return { s, deps, pushed };
}

async function seedPod(s: InMemoryStorage, revoked = false) {
  await s.servers.put({
    serverDomain: POD,
    username: USER,
    identityPubKeyHex: "11".repeat(32),
    registeredAt: 1,
    ...(revoked ? { revokedAt: 2 } : {}),
  });
}

async function pendingOrder(s: InMemoryStorage, createdAt: number) {
  await s.customDomainOrders.upsert({
    serviceId: APP, userId: USER, fqdn: FQDN, status: "pending",
    lastChanged: createdAt, failCount: 0, createdAt, updatedAt: createdAt,
  });
}

describe("cnameTargetsStub / userStub", () => {
  it("stub is <user>.flagship.services; match is exact within the chain", () => {
    expect(userStub("Harry")).toBe("harry.flagship.services");
    expect(cnameTargetsStub(["harry.flagship.services"], "harry")).toBe(true);
    expect(cnameTargetsStub(["x.cdn.net", "harry.flagship.services"], "harry")).toBe(true);
    expect(cnameTargetsStub(["mallory.flagship.services"], "harry")).toBe(false);
    expect(cnameTargetsStub([], "harry")).toBe(false);
  });
});

describe("runCustomDomainVerificationPass — pending", () => {
  it("CNAME ok + live pod → active, podCanonical stored, pushes add", async () => {
    const { s, deps, pushed } = harness({ cname: [userStub(USER)], now: 1_000 });
    await seedPod(s);
    await pendingOrder(s, 1_000);
    const r = await runCustomDomainVerificationPass(deps);
    expect(r.activated).toBe(1);
    const row = await s.customDomainOrders.get(USER, APP);
    expect(row).toMatchObject({ status: "active", podCanonical: POD, failCount: 0 });
    expect(pushed).toEqual([{ op: "add", fqdn: FQDN, pod: POD }]);
  });

  it("CNAME ok but NO live pod → stays pending, no push", async () => {
    const { s, deps, pushed } = harness({ cname: [userStub(USER)], now: 1_000 });
    await seedPod(s, /* revoked */ true);
    await pendingOrder(s, 1_000);
    const r = await runCustomDomainVerificationPass(deps);
    expect(r.stillPending).toBe(1);
    expect((await s.customDomainOrders.get(USER, APP))?.status).toBe("pending");
    expect(pushed).toEqual([]);
  });

  it("CNAME wrong, within grace → stays pending, failCount bumps", async () => {
    const { s, deps } = harness({ cname: ["mallory.flagship.services"], now: 5_000 });
    await seedPod(s);
    await pendingOrder(s, 5_000);
    const r = await runCustomDomainVerificationPass(deps);
    expect(r.stillPending).toBe(1);
    const row = await s.customDomainOrders.get(USER, APP);
    expect(row?.status).toBe("pending");
    expect(row?.failCount).toBe(1);
  });

  it("CNAME wrong, past 24h give-up → failed + delete push", async () => {
    const created = 1_000_000;
    const { s, deps, pushed } = harness({ cname: [], now: created + GIVEUP_MS + 1 });
    await seedPod(s);
    await pendingOrder(s, created);
    const r = await runCustomDomainVerificationPass(deps);
    expect(r.failed).toBe(1);
    expect((await s.customDomainOrders.get(USER, APP))?.status).toBe("failed");
    expect(pushed).toEqual([{ op: "delete", fqdn: FQDN, pod: undefined }]);
  });
});

describe("runCustomDomainVerificationPass — active #82 sweep", () => {
  async function activeOrder(s: InMemoryStorage, updatedAt: number, failCount = 0) {
    await s.customDomainOrders.upsert({
      serviceId: APP, userId: USER, fqdn: FQDN, status: "active", podCanonical: POD,
      lastChanged: updatedAt, failCount, createdAt: 1, updatedAt,
    });
  }

  it("not due (< 12h since updatedAt) → skipped", async () => {
    const { s, deps } = harness({ cname: [], now: 100 + REVERIFY_INTERVAL_MS - 1 });
    await seedPod(s);
    await activeOrder(s, 100);
    const r = await runCustomDomainVerificationPass(deps);
    expect(r).toMatchObject({ reverified: 0, invalidated: 0 });
    expect((await s.customDomainOrders.get(USER, APP))?.status).toBe("active");
  });

  it("due + CNAME ok → reverified, failCount self-heals to 0", async () => {
    const { s, deps } = harness({ cname: [userStub(USER)], now: 100 + REVERIFY_INTERVAL_MS });
    await seedPod(s);
    await activeOrder(s, 100, /* failCount */ 2);
    const r = await runCustomDomainVerificationPass(deps);
    expect(r.reverified).toBe(1);
    expect((await s.customDomainOrders.get(USER, APP))?.failCount).toBe(0);
  });

  it("due + CNAME broken: bumps failCount; invalidates on the 3rd → failed + delete", async () => {
    // failCount already 2; this due-fail makes it 3 → invalidate.
    const { s, deps, pushed } = harness({ cname: [], now: 100 + REVERIFY_INTERVAL_MS });
    await seedPod(s);
    await activeOrder(s, 100, /* failCount */ 2);
    const r = await runCustomDomainVerificationPass(deps);
    expect(r.invalidated).toBe(1);
    expect((await s.customDomainOrders.get(USER, APP))?.status).toBe("failed");
    expect(pushed).toEqual([{ op: "delete", fqdn: FQDN, pod: undefined }]);
  });

  it("due + CNAME broken but only 1st/2nd fail → stays active (not yet invalidated)", async () => {
    const { s, deps, pushed } = harness({ cname: [], now: 100 + REVERIFY_INTERVAL_MS });
    await seedPod(s);
    await activeOrder(s, 100, /* failCount */ 0);
    const r = await runCustomDomainVerificationPass(deps);
    expect(r.invalidated).toBe(0);
    const row = await s.customDomainOrders.get(USER, APP);
    expect(row?.status).toBe("active");
    expect(row?.failCount).toBe(1);
    expect(pushed).toEqual([]);
  });
});

describe("0.5: the domain follows the app's main name", () => {
  const APP = "harry--game1";
  const MAIN = "game1.harry.flagship.services";
  const WWW = "www.example.com";

  function appHarness(cname: string[], now: number) {
    const h = harness({ cname, now });
    h.deps.appTarget = async (userId, serviceId) =>
      appMainName(h.s.userServiceAliases, userId, serviceId);
    return h;
  }

  async function wwwOrder(s: InMemoryStorage, status: "pending" | "active", podCanonical?: string, updatedAt = 1_000) {
    await s.customDomainOrders.upsert({
      serviceId: APP, userId: USER, fqdn: WWW, status, ...(podCanonical ? { podCanonical } : {}),
      lastChanged: 1_000, failCount: 0, createdAt: 1_000, updatedAt,
    });
  }

  it("appMainName uses the alias, else the label derived from the service id", async () => {
    const s = new InMemoryStorage();
    expect(await appMainName(s.userServiceAliases, "Harry", APP)).toBe(MAIN);
    await s.userServiceAliases.upsert({ username: USER, serviceId: APP, displayLabel: "arcade", createdAt: 1, updatedAt: 1 });
    expect(await appMainName(s.userServiceAliases, USER, APP, "gym.flagship.services")).toBe("arcade.harry.gym.flagship.services");
  });

  it("accepts www CNAME to the main name and routes www and the bare domain there", async () => {
    const { s, deps, pushed } = appHarness([MAIN], 1_000);
    await seedPod(s);
    await wwwOrder(s, "pending");
    const r = await runCustomDomainVerificationPass(deps);
    expect(r.activated).toBe(1);
    expect((await s.customDomainOrders.get(USER, APP))?.podCanonical).toBe(MAIN);
    expect(pushed).toEqual([
      { op: "add", fqdn: WWW, pod: MAIN },
      { op: "add", fqdn: "example.com", pod: MAIN },
    ]);
  });

  it("still accepts the old <user> stub, and routes to the main name", async () => {
    const { s, deps, pushed } = appHarness([userStub(USER)], 1_000);
    await seedPod(s);
    await wwwOrder(s, "pending");
    await runCustomDomainVerificationPass(deps);
    expect(pushed[0]).toEqual({ op: "add", fqdn: WWW, pod: MAIN });
  });

  it("refuses another app's or another account's main name", async () => {
    const { s, deps, pushed } = appHarness(["other.harry.flagship.services", "game1.mallory.flagship.services"], 1_000);
    await seedPod(s);
    await wwwOrder(s, "pending");
    const r = await runCustomDomainVerificationPass(deps);
    expect(r.activated).toBe(0);
    expect(pushed).toEqual([]);
  });

  it("moves a domain routed to a server before 0.5 onto the main name at its re-verify", async () => {
    const { s, deps, pushed } = appHarness([userStub(USER)], 1_000 + REVERIFY_INTERVAL_MS);
    await seedPod(s);
    await wwwOrder(s, "active", POD);
    const r = await runCustomDomainVerificationPass(deps);
    expect(r.reverified).toBe(1);
    expect((await s.customDomainOrders.get(USER, APP))?.podCanonical).toBe(MAIN);
    expect(pushed).toEqual([
      { op: "add", fqdn: WWW, pod: MAIN },
      { op: "add", fqdn: "example.com", pod: MAIN },
    ]);
  });

  it("without appTarget keeps routing to the first live server", async () => {
    const { s, deps, pushed } = harness({ cname: [userStub(USER)], now: 1_000 });
    await seedPod(s);
    await wwwOrder(s, "pending");
    await runCustomDomainVerificationPass(deps);
    expect(pushed[0]).toEqual({ op: "add", fqdn: WWW, pod: POD });
  });

  it("derives a bare domain only from a plain www. order", () => {
    expect(bareDomainOf("www.example.com")).toBe("example.com");
    expect(bareDomainOf("shop.example.com")).toBeNull();
    expect(bareDomainOf("www.co.uk")).toBeNull();
    expect(bareDomainOf("www.www.example.com")).toBeNull();
    expect(cnameAccepted([MAIN], USER, MAIN)).toBe(true);
    expect(cnameAccepted([MAIN], USER, null)).toBe(false);
  });
});
