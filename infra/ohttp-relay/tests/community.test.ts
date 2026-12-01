// The community relay kit (infra/ohttp-relay, docs/outbound-proxy.md "Community relays"): the relay's signed health
// answer and the CLI's signed registration verify under the protocol's checks, and `.com`'s check passes through a
// real relay process in community mode.
import { mkdtempSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { communityRelayId, verifyCommunityHealth, verifyCommunityRegistration } from "@flagship/protocol";
import { createRelay, healthAnswer, operatorKeyFromSeedHex, relayConfigFromEnv } from "../relay.mjs";
import { normalizeRelayUrl, publicKeyHex, relayIdOf, signedRegistration } from "../register.mjs";
import { route, type RouteEnv } from "../../../apps/com/src/route.js";
import { runOhttpCommunityCron } from "../../../apps/com/src/ohttpCommunity.js";
import { createSqliteD1 } from "../../../packages/storage/tests/support/sqliteD1.js";
import { memoryRateLimits } from "../../../apps/com/test/rateLimitFakes.js";

const SEED = "5a".repeat(32);
const GATEWAY = "https://flagshipserver.com/api/ohttp/gateway";
const closers: Array<() => void> = [];
afterEach(() => {
  while (closers.length) closers.pop()!();
});

describe("the community relay kit", () => {
  it("signs health answers and registrations the protocol accepts", () => {
    const key = operatorKeyFromSeedHex(SEED);
    const pub = publicKeyHex(key);
    const now = Date.now();
    const a = healthAnswer({ url: "https://relay.example.org/", challenge: "ab".repeat(16), gateway: GATEWAY, at: now }, key);
    expect(verifyCommunityHealth(a, { url: "https://relay.example.org/", challenge: "ab".repeat(16), gateway: GATEWAY, operatorKey: pub, now })).toEqual({ ok: true });
    const reg = signedRegistration({ url: normalizeRelayUrl("https://relay.example.org"), contact: "ops@example.org", issuedAt: now }, key);
    expect(reg.url).toBe("https://relay.example.org/");
    expect(verifyCommunityRegistration(reg, { controlApex: "flagshipserver.com", now })).toMatchObject({ ok: true });
    expect(relayIdOf(reg.url)).toBe(communityRelayId(reg.url));
    expect(() => normalizeRelayUrl("http://relay.example.org/")).toThrow();
    expect(() => normalizeRelayUrl("https://relay.example.org/?x=1")).toThrow();
  });

  it("passes .com's check end to end: registration, health challenge, a probe through the relay, the list", async () => {
    const dir = mkdtempSync(join(tmpdir(), "relay-kit-"));
    const keyFile = join(dir, "operator.key");
    writeFileSync(keyFile, `${SEED}\n`, { mode: 0o600 });
    const PUBLIC = "https://relay.example.org/ohttp";
    const env = {
      SERVICES_BASE_URL: "https://flagship.services",
      ASSETS: { fetch: async () => new Response("asset") },
      OHTTP_GATEWAY_KEYS: `1:${"42".repeat(32)}`,
      OHTTP_COMMUNITY: "on",
      FLAGSHIP_CA_PRIV_HEX: "33".repeat(32),
      DB: createSqliteD1() as never,
      RATE_LIMITS: memoryRateLimits().ns,
    } as RouteEnv;
    // The relay's own upstream is the Worker's gateway, in process; record what it sends.
    const upstream: Array<Record<string, string>> = [];
    const cfg = relayConfigFromEnv({ PORT: "0", GATEWAY_URL: GATEWAY, RELAY_URL: PUBLIC, OPERATOR_KEY_FILE: keyFile });
    const server = createRelay(cfg, {
      fetch: (async (u: string, init: RequestInit) => {
        upstream.push(init.headers as Record<string, string>);
        return route(new Request(u, { method: "POST", headers: init.headers, body: init.body as BodyInit }), env);
      }) as never,
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    closers.push(() => server.close());
    const local = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    const reg = signedRegistration({ url: PUBLIC, issuedAt: Date.now() }, operatorKeyFromSeedHex(SEED));
    const r = await route(new Request("https://flagshipserver.com/api/ohttp/relays/register", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(reg) }), env);
    expect(r.status).toBe(201);

    // `.com`'s outbound fetches: DNS answers, and the relay's public origin mapped onto the local process.
    const f = async (url: string, init: RequestInit = {}) => {
      const u = new URL(url);
      if (u.hostname === "cloudflare-dns.com") {
        const type = u.searchParams.get("type");
        if (type === "A") return Response.json({ Answer: [{ type: 1, data: "198.51.100.7" }] });
        if (type === "TXT") return Response.json({ Answer: [{ type: 16, data: '"64500 | 198.51.100.0/24 | NL | ripencc | 2020-01-01"' }] });
        return Response.json({ Answer: [] });
      }
      if (u.origin !== "https://relay.example.org") throw new TypeError("fetch failed");
      return fetch(`${local}${u.pathname}${u.search}`, init);
    };
    expect(await runOhttpCommunityCron(env, new Date(), f)).toEqual({ checked: 1, listed: 0 });
    const status = (await (await route(new Request(`https://flagshipserver.com/api/ohttp/relays/${relayIdOf(PUBLIC)}`), env)).json()) as Record<string, unknown>;
    expect(status).toMatchObject({ state: "active", healthy: true, lastCheck: { ok: true, detail: "ok" } });
    // The relay passed on nothing but the content type, though `.com` sent it a canary.
    expect(upstream).toEqual([{ "content-type": "message/ohttp-req" }]);
  });

  it("is a plain relay without an operator key", async () => {
    const s = createRelay(relayConfigFromEnv({ PORT: "0" }));
    await new Promise<void>((r) => s.listen(0, "127.0.0.1", () => r()));
    closers.push(() => s.close());
    const res = await fetch(`http://127.0.0.1:${(s.address() as AddressInfo).port}/.well-known/flagship-ohttp-relay?c=${"ab".repeat(16)}`);
    expect(res.status).toBe(404);
  });
});
