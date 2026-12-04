import { describe, expect, it, vi } from "vitest";
import {
  communityRelayId,
  ed,
  OHTTP_RELAY_CANARY_HEADER,
  OHTTP_RELAY_POLICY,
  parseOhttpPublicConfig,
  signCommunityHealth,
  signCommunityRegistration,
  verifyCommunityList,
} from "@flagship/protocol";
import { ipPrefixOf, cymruQueryName, asnFromCymruTxt, selectCommunityList, communityRelayWeight, afterCheck, type CommunityRelayRow } from "@flagship/control-plane";
import { createSqliteD1 } from "../../../packages/storage/tests/support/sqliteD1.js";
import { route, type RouteEnv } from "../src/route.js";
import { runOhttpCommunityCron } from "../src/ohttpCommunity.js";
import { tryOhttp } from "../src/ohttpRoutes.js";
import { memoryRateLimits } from "./rateLimitFakes.js";

const KEYS = `1:${"42".repeat(32)}`;
const CA_PRIV = "33".repeat(32);
const CA_PUB = Buffer.from(ed.getPublicKey(Buffer.from(CA_PRIV, "hex"))).toString("hex");
const ADMIN = "admin-secret";
const DAY = 86_400_000;
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const opKey = (n: number) => ({ priv: new Uint8Array(32).fill(n), pub: hex(ed.getPublicKey(new Uint8Array(32).fill(n))) });

function makeEnv(overrides: Partial<RouteEnv> = {}): RouteEnv {
  return {
    SERVICES_BASE_URL: "https://flagship.services",
    ASSETS: { fetch: async (req) => new Response(`asset:${new URL(req.url).pathname}`) },
    OHTTP_GATEWAY_KEYS: KEYS,
    OHTTP_RELAYS: JSON.stringify([{ url: "https://relay.oblivious.network/flagship", operator: "Oblivious Network", interim: false }]),
    OHTTP_COMMUNITY: "on",
    FLAGSHIP_CA_PRIV_HEX: CA_PRIV,
    FLAGSHIP_ADMIN_SECRET: ADMIN,
    DB: createSqliteD1() as never,
    RATE_LIMITS: memoryRateLimits().ns,
    ...overrides,
  } as RouteEnv;
}

const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
  new Request(`https://flagshipserver.com${path}`, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body) });

function registration(url: string, key = opKey(7), contact = "ops@example.org", issuedAt = Date.now()) {
  return signCommunityRegistration({ url, operatorKey: key.pub, contact, policy: OHTTP_RELAY_POLICY, issuedAt }, key.priv);
}

interface FakeRelay {
  url: string;
  key: { priv: Uint8Array; pub: string };
  ip: string;
  asn: string;
  leaks?: boolean;
  down?: boolean;
}

/** DNS-over-HTTPS, each relay's health answer, and each relay forwarding into the Worker's gateway in-process. */
function world(env: RouteEnv, relays: FakeRelay[], now: () => number) {
  return async (url: string, init: RequestInit = {}): Promise<Response> => {
    const u = new URL(url);
    if (u.hostname === "cloudflare-dns.com") {
      const name = u.searchParams.get("name")!;
      const type = u.searchParams.get("type");
      const r = relays.find((x) => new URL(x.url).hostname === name);
      if (type === "A") return Response.json({ Answer: r ? [{ type: 1, data: r.ip }] : [] });
      if (type === "AAAA") return Response.json({ Answer: [] });
      const byIp = relays.find((x) => cymruQueryName(x.ip) === name);
      return Response.json({ Answer: byIp ? [{ type: 16, data: `"${byIp.asn} | 10.0.0.0/8 | US | arin | 2020-01-01"` }] : [] });
    }
    const r = relays.find((x) => new URL(x.url).origin === u.origin);
    if (!r || r.down) throw new TypeError("fetch failed");
    if (u.pathname === "/.well-known/flagship-ohttp-relay") {
      return Response.json(
        signCommunityHealth({ url: r.url, challenge: u.searchParams.get("c")!, gateway: "https://flagshipserver.com/api/ohttp/gateway", policy: OHTTP_RELAY_POLICY, at: now() }, r.key.priv),
      );
    }
    if (url === r.url && init.method === "POST") {
      const h = new Headers(init.headers);
      const fwd: Record<string, string> = { "content-type": h.get("content-type")! };
      if (r.leaks) fwd[OHTTP_RELAY_CANARY_HEADER] = h.get(OHTTP_RELAY_CANARY_HEADER) ?? "";
      return route(new Request("https://flagshipserver.com/api/ohttp/gateway", { method: "POST", headers: fwd, body: init.body as Uint8Array }), env);
    }
    return new Response("not found", { status: 404 });
  };
}

async function config(env: RouteEnv) {
  return (await (await route(new Request("https://flagshipserver.com/api/ohttp/config"), env)).json()) as Record<string, unknown>;
}

describe("community relay registration", () => {
  it("is closed while OHTTP_COMMUNITY is off", async () => {
    const env = makeEnv({ OHTTP_COMMUNITY: "off" });
    const res = await route(post("/api/ohttp/relays/register", registration("https://r1.example.org/")), env);
    expect(res.status).toBe(404);
    expect(await res.json()).toMatchObject({ code: "community-relays-off" });
  });

  it("takes a signed registration, refuses forgeries, a taken URL, and a fourth relay per operator key", async () => {
    const env = makeEnv({ OHTTP_COMMUNITY: "register" });
    const ok = await route(post("/api/ohttp/relays/register", registration("https://r1.example.org/")), env);
    expect(ok.status).toBe(201);
    expect(await ok.json()).toEqual({ relayId: communityRelayId("https://r1.example.org/"), state: "pending" });

    const forged = { ...registration("https://r2.example.org/"), contact: "changed" };
    expect((await route(post("/api/ohttp/relays/register", forged), env)).status).toBe(400);
    const cf = await route(post("/api/ohttp/relays/register", registration("https://relay.workers.dev/")), env);
    expect(await cf.json()).toMatchObject({ code: "bad-url" });

    const taken = await route(post("/api/ohttp/relays/register", registration("https://r1.example.org/", opKey(8))), env);
    expect(taken.status).toBe(409);
    expect(await taken.json()).toMatchObject({ code: "url-taken" });

    // Re-registering one's own URL updates it.
    expect((await route(post("/api/ohttp/relays/register", registration("https://r1.example.org/", opKey(7), "")), env)).status).toBe(200);

    for (const n of [2, 3]) expect((await route(post("/api/ohttp/relays/register", registration(`https://r${n}.example.org/`)), env)).status).toBe(201);
    const fourth = await route(post("/api/ohttp/relays/register", registration("https://r4.example.org/")), env);
    expect(fourth.status).toBe(409);
    expect(await fourth.json()).toMatchObject({ code: "operator-cap" });

    const status = await route(new Request(`https://flagshipserver.com/api/ohttp/relays/${communityRelayId("https://r1.example.org/")}`), env);
    expect(await status.json()).toMatchObject({ state: "pending", listed: false, lastCheck: null });
  });

  it("is rate limited per address", async () => {
    const env = makeEnv({ OHTTP_COMMUNITY: "register" });
    const codes: number[] = [];
    for (let i = 0; i < 3; i++) {
      const res = await route(post("/api/ohttp/relays/register", registration(`https://rl${i}.example.org/`, opKey(20 + i)), { "cf-connecting-ip": "203.0.113.9" }), env);
      codes.push(res.status);
    }
    expect(codes).toEqual([201, 201, 429]);
  });
});

describe("gym OHTTP probe diagnostics", () => {
  it("returns category names only on the gym apex", async () => {
    for (const apex of ["gym.flagshipserver.com", "flagshipserver.com"]) {
      const url = new URL(`https://${apex}/api/ohttp/probe?n=${"a".repeat(32)}`);
      const request = new Request(url, { headers: {
        "x-flagship-ohttp-outer-leak": "1",
        "x-flagship-ohttp-gym-leak-details": "real-ip,forwarded-chain",
      } });
      const response = await tryOhttp(request, url, makeEnv(), { apex, boot: `boot.${apex}` }, async () => new Response());
      const result = await response!.json() as Record<string, unknown>;
      expect(result.leak).toBe(true);
      expect(result.leakDetails).toBe(apex.startsWith("gym.") ? "real-ip,forwarded-chain" : undefined);
    }
  });
});

describe("community relay checks and the signed list", () => {
  it("checks a relay, lists it after a day at weight 1, and the list verifies under the CA key", async () => {
    let t = Date.now();
    const env = makeEnv();
    const relays: FakeRelay[] = [{ url: "https://r1.example.org/ohttp", key: opKey(7), ip: "198.51.100.7", asn: "64500" }];
    await route(post("/api/ohttp/relays/register", registration(relays[0]!.url, opKey(7), "", t)), env);
    const f = world(env, relays, () => t);

    expect(await runOhttpCommunityCron(env, new Date(t), f)).toEqual({ checked: 1, listed: 0 });
    let cfg = await config(env);
    expect(verifyCommunityList(cfg.community, { caKeys: [CA_PUB], now: t, controlApex: "flagshipserver.com" })).toEqual([]);

    t += DAY + 60_000;
    expect(await runOhttpCommunityCron(env, new Date(t), f)).toEqual({ checked: 1, listed: 1 });
    cfg = await config(env);
    const parsed = parseOhttpPublicConfig(cfg, "flagshipserver.com");
    expect(verifyCommunityList(parsed.community, { caKeys: [CA_PUB], now: t, controlApex: "flagshipserver.com" })).toEqual([
      { url: relays[0]!.url, operatorKey: opKey(7).pub, weight: 1 },
    ]);
    // The listed relays stay as they were.
    expect(parsed.relays.map((r) => r.url)).toEqual(["https://relay.oblivious.network/flagship"]);
    // Payments config carries the same list.
    const pay = (await (await route(new Request("https://flagshipserver.com/api/payments/config"), env)).json()) as { ohttp?: { community?: unknown } };
    expect(pay.ohttp?.community).toEqual(cfg.community);

    const status = (await (await route(new Request(`https://flagshipserver.com/api/ohttp/relays/${communityRelayId(relays[0]!.url)}`), env)).json()) as Record<string, unknown>;
    expect(status).toMatchObject({ state: "active", healthy: true, listed: true, weight: 1, lastCheck: { ok: true, detail: "ok" } });
  });

  it("fails a relay that passes on caller headers, one on Cloudflare, and one that is down", async () => {
    const t = Date.now();
    const env = makeEnv();
    const relays: FakeRelay[] = [
      { url: "https://leaky.example.org/", key: opKey(1), ip: "198.51.100.1", asn: "64501", leaks: true },
      { url: "https://orange.example.org/", key: opKey(2), ip: "104.16.0.1", asn: "13335" },
      { url: "https://down.example.org/", key: opKey(3), ip: "198.51.101.1", asn: "64502", down: true },
    ];
    for (const r of relays) await route(post("/api/ohttp/relays/register", registration(r.url, r.key, "", t)), env);
    await runOhttpCommunityCron(env, new Date(t), world(env, relays, () => t));
    const details: Record<string, unknown> = {};
    for (const r of relays) {
      const s = (await (await route(new Request(`https://flagshipserver.com/api/ohttp/relays/${communityRelayId(r.url)}`), env)).json()) as { state: string; lastCheck: { ok: boolean; detail: string } };
      expect(s.state).toBe("pending");
      details[r.url] = s.lastCheck.detail;
    }
    expect(details).toEqual({
      "https://leaky.example.org/": "leaks-headers",
      "https://orange.example.org/": "cloudflare",
      "https://down.example.org/": "health-unreachable",
    });
  });

  it.each([
    ["A", "dns-address"],
    ["TXT", "dns-asn"],
  ])("records which DNS lookup failed without exposing its input", async (failedType, expected) => {
    const t = Date.now();
    const env = makeEnv();
    const relay: FakeRelay = { url: "https://dns-test.example.org/", key: opKey(9), ip: "198.51.100.9", asn: "64500" };
    await route(post("/api/ohttp/relays/register", registration(relay.url, relay.key, "", t)), env);
    const network = world(env, [relay], () => t);
    const fetch = async (url: string, init?: RequestInit) => {
      const u = new URL(url);
      if (u.hostname === "cloudflare-dns.com" && u.searchParams.get("type") === failedType) throw new Error("private diagnostic");
      return network(url, init);
    };
    await runOhttpCommunityCron(env, new Date(t), fetch);
    const response = await route(new Request(`https://flagshipserver.com/api/ohttp/relays/${communityRelayId(relay.url)}`), env);
    const status = await response.json() as { lastCheck: { ok: boolean; detail: string } };
    expect(status.lastCheck).toMatchObject({ ok: false, detail: expected });
  });

  it("serves no list in register mode, and an expired list is not served", async () => {
    const t = Date.UTC(2026, 11, 1);
    const env = makeEnv({ OHTTP_COMMUNITY: "register" });
    expect(await runOhttpCommunityCron(env, new Date(t), world(env, [], () => t))).toEqual({ checked: 0, listed: null });
    expect((await config(env)).community).toBeUndefined();
    const on = makeEnv();
    await runOhttpCommunityCron(on, new Date(t - 3 * DAY), world(on, [], () => t));
    expect((await config(on)).community).toBeUndefined();
  });
});

describe("community relay checker limits", () => {
  it("checks due active relays before pending ones, and refuses registrations while 100 wait", async () => {
    const t = Date.now();
    const env = makeEnv();
    const db = env.DB as unknown as { prepare(q: string): { bind(...v: unknown[]): { run(): Promise<unknown> } } };
    const insert = (i: number, state: string, lastCheck: number | null) =>
      db
        .prepare(
          `INSERT INTO ohttp_community_relays (relay_id, url, operator_key, policy, registered_at, state, last_check_at, healthy_since)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`,
        )
        .bind(i.toString(16).padStart(32, "0"), `https://x${i}.example.org/`, i.toString(16).padStart(64, "0"), OHTTP_RELAY_POLICY, t, state, lastCheck, state === "active" ? t - 40 * DAY : null)
        .run();
    for (let i = 1; i <= 100; i++) await insert(i, "pending", null);
    for (let i = 101; i <= 105; i++) await insert(i, "active", t - 13 * 3_600_000);
    const full = await route(post("/api/ohttp/relays/register", registration("https://late.example.org/")), env);
    expect(await full.json()).toMatchObject({ code: "registrations-full" });
    await runOhttpCommunityCron(env, new Date(t), world(env, [], () => t));
    const admin = (await (await route(post("/api/admin/ohttp-relays", { op: "list" }, { "x-admin-secret": ADMIN }), env)).json()) as {
      relays: Array<{ state: string; lastCheck: { at: number } | null }>;
    };
    const checkedNow = admin.relays.filter((r) => r.lastCheck?.at === t);
    expect(checkedNow).toHaveLength(5);
    expect(new Set(checkedNow.map((r) => r.state))).toEqual(new Set(["active"]));
  });
});

describe("community relay admin", () => {
  it("lists, pauses, bans an operator (and its new registrations), and unbans", async () => {
    const start = Date.now();
    let t = start;
    const env = makeEnv();
    const relays: FakeRelay[] = [
      { url: "https://a.example.org/", key: opKey(7), ip: "198.51.100.7", asn: "64500" },
      { url: "https://b.example.org/", key: opKey(9), ip: "198.51.102.7", asn: "64503" },
    ];
    for (const r of relays) await route(post("/api/ohttp/relays/register", registration(r.url, r.key, "", t)), env);
    const f = world(env, relays, () => t);
    await runOhttpCommunityCron(env, new Date(t), f);
    t += DAY + 60_000;
    await runOhttpCommunityCron(env, new Date(t), f);
    const admin = (body: unknown, secret = ADMIN) => route(post("/api/admin/ohttp-relays", body, { "x-admin-secret": secret }), env);
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(t);

    expect((await admin({ op: "list" }, "wrong")).status).toBe(403);
    const list = (await (await admin({ op: "list" })).json()) as { totals: Record<string, number>; relays: Array<{ url: string; listed: boolean; checksOk: number; asn: string }> };
    expect(list.totals).toMatchObject({ active: 2, listed: 2, healthy: 2 });
    expect(list.relays.map((r) => [r.url, r.listed, r.checksOk, r.asn])).toEqual([
      ["https://a.example.org/", true, 2, "64500"],
      ["https://b.example.org/", true, 2, "64503"],
    ]);
    const listedUrls = async () =>
      (verifyCommunityList((await config(env)).community, { caKeys: [CA_PUB], now: t, controlApex: "flagshipserver.com" }) ?? []).map((r) => r.url);

    expect((await admin({ op: "pause", relayId: communityRelayId("https://a.example.org/") })).status).toBe(200);
    expect(await listedUrls()).toEqual(["https://b.example.org/"]);
    expect((await admin({ op: "resume", relayId: communityRelayId("https://a.example.org/") })).status).toBe(200);

    expect((await admin({ op: "ban", operatorKey: opKey(9).pub, reason: "test" })).status).toBe(200);
    expect(await listedUrls()).toEqual([]);
    const again = await route(post("/api/ohttp/relays/register", registration("https://c.example.org/", opKey(9), "", t)), env);
    expect(await again.json()).toMatchObject({ code: "operator-banned" });
    // A relay of a banned operator is not unbanned on its own.
    await admin({ op: "unban", relayId: communityRelayId("https://b.example.org/") });
    let after = (await (await admin({ op: "list" })).json()) as { relays: Array<{ url: string; state: string }>; bannedOperators: unknown[] };
    expect(after.relays.find((r) => r.url === "https://b.example.org/")!.state).toBe("banned");
    await admin({ op: "unban", operatorKey: opKey(9).pub });
    after = (await (await admin({ op: "list" })).json()) as { relays: Array<{ url: string; state: string }>; bannedOperators: unknown[] };
    expect(after.relays.find((r) => r.url === "https://b.example.org/")!.state).toBe("pending");
    expect(after.bannedOperators).toEqual([]);
    vi.useRealTimers();
  });
});

describe("community relay policy (Sybil limits)", () => {
  const now = Date.UTC(2026, 11, 1);
  const row = (i: number, o: Partial<CommunityRelayRow> = {}): CommunityRelayRow => ({
    relayId: i.toString(16).padStart(32, "0"),
    url: `https://r${String(i).padStart(3, "0")}.example.org/`,
    operatorKey: (i % 250 + 1).toString(16).padStart(64, "0"),
    state: "active",
    lastCheckAt: now - 3_600_000,
    lastCheckOk: true,
    consecutiveFailures: 0,
    healthySince: now - 40 * DAY + i,
    ipPrefix: `10.${i}.0.0/24`,
    asn: String(64000 + i),
    ...o,
  });

  it("weights new relays low", () => {
    expect([0, 6.9, 7, 29, 30, 400].map((d) => communityRelayWeight(now - d * DAY, now))).toEqual([1, 1, 3, 3, 10, 10]);
  });

  it("caps per prefix, ASN, operator and in total; the longer streak wins", () => {
    const rows = [
      row(1, { ipPrefix: "10.0.0.0/24" }), row(2, { ipPrefix: "10.0.0.0/24" }), row(3, { ipPrefix: "10.0.0.0/24" }),
      row(4, { asn: "1" }), row(5, { asn: "1" }), row(6, { asn: "1" }), row(7, { asn: "1" }),
      row(8, { operatorKey: "ab".repeat(32) }), row(9, { operatorKey: "ab".repeat(32) }), row(10, { operatorKey: "ab".repeat(32) }), row(11, { operatorKey: "ab".repeat(32) }),
    ];
    const urls = selectCommunityList(rows, now).map((r) => r.url);
    expect(urls).toEqual(["https://r001.example.org/", "https://r002.example.org/", "https://r004.example.org/", "https://r005.example.org/", "https://r006.example.org/", "https://r008.example.org/", "https://r009.example.org/", "https://r010.example.org/"]);
    expect(selectCommunityList(Array.from({ length: 60 }, (_, i) => row(i + 100)), now)).toHaveLength(40);
  });

  it("leaves out unhealthy, new, paused, unplaced and Cloudflare relays", () => {
    const urls = selectCommunityList(
      [
        row(1, { lastCheckOk: false }),
        row(2, { lastCheckAt: now - 2 * DAY }),
        row(3, { healthySince: now - 3_600_000 }),
        row(4, { state: "paused" }),
        row(5, { asn: null }),
        row(6, { asn: "13335" }),
        row(7),
      ],
      now,
    ).map((r) => r.url);
    expect(urls).toEqual(["https://r007.example.org/"]);
  });

  it("two failures in a row restart the streak", () => {
    const one = afterCheck({ consecutiveFailures: 0, healthySince: 5 }, false, 100);
    expect(one).toEqual({ consecutiveFailures: 1, healthySince: 5 });
    expect(afterCheck(one, false, 200)).toEqual({ consecutiveFailures: 2, healthySince: null });
    expect(afterCheck({ consecutiveFailures: 2, healthySince: null }, true, 300)).toEqual({ consecutiveFailures: 0, healthySince: 300 });
  });

  it("places addresses", () => {
    expect(ipPrefixOf("198.51.100.7")).toBe("198.51.100.0/24");
    expect(ipPrefixOf("2001:db8:12:34::1")).toBe("2001:db8:12::/48");
    expect(ipPrefixOf("nonsense")).toBeNull();
    expect(cymruQueryName("198.51.100.7")).toBe("7.100.51.198.origin.asn.cymru.com");
    expect(cymruQueryName("2001:db8::1")).toBe("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.origin6.asn.cymru.com");
    expect(asnFromCymruTxt('"13335 | 104.16.0.0/13 | US | arin | 2014-03-28"')).toBe("13335");
    expect(asnFromCymruTxt("junk")).toBeNull();
  });
});
