// The ohttp-community group's flow (lib/ohttpCommunityFlow.ts), offline and complete: the kit (infra/ohttp-relay) runs
// in this process in community mode, `.com` is the real Worker on a real D1 schema, its cron is called with the clock
// moved a day, so the check, the CA-signed list, the sticky pick and the ban's removal from the list all run here.
import { mkdtempSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ed } from "@flagship/protocol";
import { route, type RouteEnv } from "../../../apps/com/src/route.js";
import { runOhttpCommunityCron } from "../../../apps/com/src/ohttpCommunity.js";
import { createSqliteD1 } from "../../../packages/storage/tests/support/sqliteD1.js";
import { memoryRateLimits } from "../../../apps/com/test/rateLimitFakes.js";
// @ts-expect-error the kit is plain JavaScript
import { createRelay, relayConfigFromEnv } from "../../../infra/ohttp-relay/relay.mjs";
import { ohttpCommunityFlow, servedCaKey } from "../lib/ohttpCommunityFlow.js";
import { RELEASE_05_GROUPS } from "../groups/release05/index.js";
import { GROUPS } from "../groups/index.js";
import { GYM_COMMUNITY_RELAY_URL, ohttpCommunity, standingRelay } from "../groups/release05/ohttpCommunity.js";

const APEX = "gym.flagshipserver.com";
const GATEWAY = `https://${APEX}/api/ohttp/gateway`;
const CA_PRIV = "33".repeat(32);
const CA_PUB = Buffer.from(ed.getPublicKey(Buffer.from(CA_PRIV, "hex"))).toString("hex");
const ADMIN = "admin-secret";
const SEED = "6b".repeat(32);
const PUBLIC = "https://community.example.org/ohttp";
const DAY = 86_400_000;

const closers: Array<() => void> = [];
afterEach(() => {
  while (closers.length) closers.pop()!();
  vi.useRealTimers();
});

describe("community relay flow (the ohttp-community gym group)", () => {
  it("health, registration, .com's check, the list a day later, a sticky pick, the ban and the re-signed list", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    let t = Date.now();
    vi.setSystemTime(t);
    const env = {
      SERVICES_BASE_URL: "https://gym.flagship.services",
      CONTROL_APEX: APEX,
      ASSETS: { fetch: async () => new Response("asset") },
      OHTTP_GATEWAY_KEYS: `1:${"42".repeat(32)}`,
      OHTTP_COMMUNITY: "on",
      FLAGSHIP_CA_PRIV_HEX: CA_PRIV,
      FLAGSHIP_ADMIN_SECRET: ADMIN,
      DB: createSqliteD1() as never,
      RATE_LIMITS: memoryRateLimits().ns,
    } as RouteEnv;
    const dir = mkdtempSync(join(tmpdir(), "gym-community-test-"));
    const keyFile = join(dir, "operator.key");
    writeFileSync(keyFile, `${SEED}\n`, { mode: 0o600 });
    const server = createRelay(relayConfigFromEnv({ PORT: "0", GATEWAY_URL: GATEWAY, RELAY_URL: PUBLIC, OPERATOR_KEY_FILE: keyFile, ALLOWED_ORIGINS: "" }), {
      fetch: (async (u: string, init: RequestInit) => route(new Request(u, { method: "POST", headers: init.headers, body: init.body as never }), env)) as never,
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    closers.push(() => server.close());
    const local = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const relayFetch = ((u: string, init?: RequestInit) => {
      const x = new URL(u);
      return fetch(`${local}${x.pathname}${x.search}`, init);
    }) as typeof fetch;
    // `.com`'s own outbound fetches: DNS-over-HTTPS answers, and the relay's public origin mapped onto the kit.
    const world = async (url: string, init: RequestInit = {}) => {
      const u = new URL(url);
      if (u.hostname === "cloudflare-dns.com") {
        const type = u.searchParams.get("type");
        if (type === "A") return Response.json({ Answer: [{ type: 1, data: "198.51.100.7" }] });
        if (type === "TXT") return Response.json({ Answer: [{ type: 16, data: '"64500 | 198.51.100.0/24 | NL | ripencc | 2020-01-01"' }] });
        return Response.json({ Answer: [] });
      }
      if (u.origin !== new URL(PUBLIC).origin) throw new TypeError("fetch failed");
      return relayFetch(url, init);
    };
    const fetchImpl = (async (input: string | URL, init?: RequestInit) => route(new Request(String(input), init), env)) as typeof fetch;
    const flow = ohttpCommunityFlow({ control: `https://${APEX}`, controlApex: APEX, relayUrl: PUBLIC, operatorSeedHex: SEED, relayFetch, fetchImpl, adminSecret: ADMIN, caKeys: [CA_PUB] });

    expect(await flow.kitHealth()).toMatch(/^signed by /);
    expect(await flow.register()).toMatch(/forgery 400; registered .* \(pending\); in the operators' list/);
    await expect(flow.checked()).rejects.toThrow(/not checked yet/);
    expect(await runOhttpCommunityCron(env, new Date(t), world as never)).toEqual({ checked: 1, listed: 0 });
    expect(await flow.checked()).toMatch(/^state active, healthy/);
    await expect(flow.inList()).rejects.toThrow(/does not name the relay yet/);
    t += DAY + 60_000;
    vi.setSystemTime(t);
    expect(await runOhttpCommunityCron(env, new Date(t), world as never)).toEqual({ checked: 1, listed: 1 });
    expect(await flow.inList()).toBe("1 relay(s), this one at weight 1");
    expect(await flow.stickyPick()).toMatch(/^stable within the epoch; picked by a client/);
    expect(await flow.ban()).toMatch(/^banned; registering again 403 operator-banned/);
    // The ban re-signs the list at once (the group reads it straight after).
    expect(await flow.goneFromList()).toBe("the list (0 relays) leaves it out");
    // The next run with the same standing relay lifts the ban first, then registers again.
    expect(await flow.unbanForRun()).toBe("the operator may register again");
    expect(await flow.register()).toMatch(/registered .* \(pending\)/);
    // A Worker without the gym-only on-demand route: the group falls back to the cron.
    expect(await flow.checkNow()).toBeNull();
    // The CA key the gym Worker serves is the list's signer.
    expect(await servedCaKey(`https://${APEX}`, fetchImpl)).toBe(CA_PUB);
    t += 2 * 3_600_000;
    vi.setSystemTime(t);
    await runOhttpCommunityCron(env, new Date(t), world as never);
    expect(await flow.goneFromList()).toBe("the list (0 relays) leaves it out");
  });

  it("is registered once, in the 0.5 groups, with no box", () => {
    expect(RELEASE_05_GROUPS).toContain(ohttpCommunity);
    expect(GROUPS.filter((g) => g.name === "ohttp-community")).toHaveLength(1);
    expect(ohttpCommunity.needs).toEqual([]);
  });

  it("uses the gym's standing relay when its operator key is at hand, else the kit in process", () => {
    const dir = mkdtempSync(join(tmpdir(), "gym-community-key-"));
    const file = join(dir, "k");
    writeFileSync(file, `${SEED.toUpperCase()}\n`);
    expect(standingRelay({ GYM_COMMUNITY_RELAY_KEY_FILE: file })).toEqual({ url: GYM_COMMUNITY_RELAY_URL, seed: SEED });
    expect(standingRelay({ GYM_COMMUNITY_RELAY_KEY: SEED, GYM_COMMUNITY_RELAY_URL: PUBLIC })).toEqual({ url: PUBLIC, seed: SEED });
    expect(standingRelay({ GYM_COMMUNITY_RELAY_KEY_FILE: join(dir, "missing") })).toBeNull();
    expect(standingRelay({ GYM_COMMUNITY_RELAY_KEY: "not-hex" , GYM_COMMUNITY_RELAY_KEY_FILE: join(dir, "missing") })).toBeNull();
  });
});
