import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { sha256 } from "@noble/hashes/sha256";
import { ed, signDns01Publish, type Dns01PublishRequest } from "@flagship/protocol";

import handler, { _internal, type Env } from "../src/index.js";

const APEX = "flagship.services";
const SECRET_TOKEN = "super-secret-do-not-leak-XYZ123";
const ZONE = "zone-id-xyz";
const IPV4 = "149.248.216.86";

interface CapturedFetch {
  url: string;
  method: string;
  authHeader: string | null;
  body: string | null;
}

let calls: CapturedFetch[] = [];
const realFetch = globalThis.fetch;

function makeEnv(): Env {
  return {
    CLOUDFLARE_DNS_API_TOKEN: SECRET_TOKEN,
    CLOUDFLARE_SERVICES_ZONE_ID: ZONE,
    MAIN_WORKER_URL: "https://main.example",
    FLAGSHIP_APEX: APEX,
    SERVICES_PASSTHROUGH_IPV4: IPV4,
    RPC_REPLAY_WINDOW_MS: "300000",
  };
}

function kp(seed: number) {
  const sk = new Uint8Array(32).fill(seed);
  return { privateKey: sk, publicKey: ed.getPublicKey(sk) };
}

function toHex(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += b[i]!.toString(16).padStart(2, "0");
  return s;
}

beforeEach(() => {
  calls = [];
  _internal.ipBuckets.clear();
  globalThis.fetch = vi.fn(async (input: Request | string | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
    const headers = (init?.headers ?? (input instanceof Request ? input.headers : new Headers())) as
      | Record<string, string>
      | Headers;
    const auth = headers instanceof Headers
      ? headers.get("authorization")
      : ((headers as Record<string, string>).authorization
          ?? (headers as Record<string, string>).Authorization
          ?? null);
    const body = init?.body ? String(init.body) : null;
    calls.push({ url, method, authHeader: auth, body });
    // Default mock: main-worker pubkey lookups return pod identity for harry.
    if (url.startsWith("https://main.example/api/server/by-domain/")) {
      const id = decodeURIComponent(url.slice("https://main.example/api/server/by-domain/".length));
      const mock = serverLookups.get(id);
      if (!mock) return new Response(JSON.stringify({ error: "unknown" }), { status: 404 });
      return new Response(JSON.stringify(mock), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url.startsWith("https://main.example/api/users/")) {
      const username = decodeURIComponent(url.slice("https://main.example/api/users/".length).split("/")[0]!);
      const mock = userLookups.get(username);
      if (!mock) return new Response(JSON.stringify({ error: "unknown" }), { status: 404 });
      return new Response(JSON.stringify(mock), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    // CF API: by default return a synthetic success.
    if (url.startsWith("https://api.cloudflare.com/")) {
      const cf = cfNextResponse.shift();
      if (cf) return cf;
      return new Response(
        JSON.stringify({ success: true, result: { id: "cf-mocked-id" } }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    return new Response("unmocked", { status: 500 });
  }) as typeof globalThis.fetch;
});

afterEach(() => {
  globalThis.fetch = realFetch;
  serverLookups.clear();
  userLookups.clear();
  cfNextResponse.length = 0;
});

const serverLookups = new Map<string, { identityPubKey: string; revoked: unknown }>();
const userLookups = new Map<string, { binding: { pubKey: string } }>();
const cfNextResponse: Response[] = [];

describe("dns-broker Worker entry", () => {
  it("answers 404 for non-/rpc paths", async () => {
    const r = await handler.fetch(
      new Request("https://b/notrpc", { method: "POST" }),
      makeEnv(),
    );
    expect(r.status).toBe(404);
    expect(await r.text()).toBe('{"ok":false}');
  });

  it("answers 410 on /rpc once it is retired, before it reads the body, and keeps /service", async () => {
    const env = { ...makeEnv(), RPC_RETIRED: "1" };
    const r = await handler.fetch(new Request("https://b/rpc", { method: "POST", body: "{}" }), env);
    expect(r.status).toBe(410);
    expect(await r.text()).toBe('{"ok":false}');
    const svc = await handler.fetch(new Request("https://b/service", { method: "POST", body: "{}" }), env);
    expect(svc.status).not.toBe(410);
  });

  it("answers 503 when CF token isn't configured", async () => {
    const env = makeEnv();
    delete env.CLOUDFLARE_DNS_API_TOKEN;
    const r = await handler.fetch(
      new Request("https://b/rpc", { method: "POST", body: "{}" }),
      env,
    );
    expect(r.status).toBe(503);
    expect(await r.text()).toBe('{"ok":false}');
  });

  it("answers 400 for invalid JSON", async () => {
    const r = await handler.fetch(
      new Request("https://b/rpc", { method: "POST", body: "not-json" }),
      makeEnv(),
    );
    expect(r.status).toBe(400);
  });

  it("denies a forged publishTxtChallenge with a generic 403 body that doesn't leak the token", async () => {
    const podKey = kp(40);
    const wrongKey = kp(41);
    const serverId = `home.harry.${APEX}`;
    serverLookups.set(serverId, { identityPubKey: toHex(wrongKey.publicKey), revoked: null });
    const recordValue = "x";
    const hash = sha256(new TextEncoder().encode(recordValue));
    const recordName = `_acme-challenge.${serverId}`;
    const claim: Dns01PublishRequest = {
      serverId,
      recordName,
      recordValueHash: hash,
      issuedAt: Date.now(),
    };
    const sig = signDns01Publish(claim, podKey);
    const body = {
      kind: "publishTxtChallenge",
      recordName,
      recordValue,
      authority: {
        type: "pod",
        serverId,
        recordValueHashHex: toHex(hash),
        issuedAt: claim.issuedAt,
        signatureHex: toHex(sig),
      },
    };
    const r = await handler.fetch(
      new Request("https://b/rpc", { method: "POST", body: JSON.stringify(body) }),
      makeEnv(),
    );
    expect(r.status).toBe(403);
    const text = await r.text();
    expect(text).toBe('{"ok":false}');
    expect(text).not.toContain(SECRET_TOKEN);
    // No CF call must have been made
    expect(calls.filter((c) => c.url.startsWith("https://api.cloudflare.com/"))).toHaveLength(0);
  });

  it("refuses even a valid publishTxtChallenge (retired, plan H1): no Cloudflare call, nothing leaks", async () => {
    const podKey = kp(42);
    const serverId = `home.harry.${APEX}`;
    serverLookups.set(serverId, { identityPubKey: toHex(podKey.publicKey), revoked: null });
    const recordValue = "x";
    const hash = sha256(new TextEncoder().encode(recordValue));
    const recordName = `_acme-challenge.${serverId}`;
    const claim: Dns01PublishRequest = {
      serverId,
      recordName,
      recordValueHash: hash,
      issuedAt: Date.now(),
    };
    const sig = signDns01Publish(claim, podKey);
    const body = {
      kind: "publishTxtChallenge",
      recordName,
      recordValue,
      authority: {
        type: "pod",
        serverId,
        recordValueHashHex: toHex(hash),
        issuedAt: claim.issuedAt,
        signatureHex: toHex(sig),
      },
    };
    cfNextResponse.push(
      new Response(
        JSON.stringify({ success: true, result: { id: "cf-rec-AAA" } }),
        { status: 200 },
      ),
    );
    const r = await handler.fetch(
      new Request("https://b/rpc", { method: "POST", body: JSON.stringify(body) }),
      makeEnv(),
    );
    expect(r.status).toBe(403);
    const resp = await r.text();
    expect(calls.filter((c) => c.url.startsWith("https://api.cloudflare.com/"))).toHaveLength(0);
    expect(resp).not.toContain(SECRET_TOKEN);
    cfNextResponse.length = 0;
  });

  it("publishARecord is refused for a registered pod with the allowlisted IP: no Cloudflare call", async () => {
    const podKey = kp(51);
    const serverId = `home.dave.${APEX}`;
    serverLookups.set(serverId, { identityPubKey: toHex(podKey.publicKey), revoked: null });
    const body = { kind: "publishARecord", serverId, recordType: "A", targetIp: IPV4, recordName: "pod-apex" };
    const r = await handler.fetch(
      new Request("https://b/rpc", { method: "POST", body: JSON.stringify(body) }),
      makeEnv(),
    );
    expect(r.status).toBe(403);
    expect(calls.filter((c) => c.url.startsWith("https://api.cloudflare.com/")).length).toBe(0);
  });

  it("publishARecord is refused for an unknown pod and for arbitrary IPs", async () => {
    for (const body of [
      { kind: "publishARecord", serverId: `home.ghost.${APEX}`, recordType: "A", targetIp: IPV4, recordName: "pod-apex" },
      { kind: "publishARecord", serverId: `home.dave.${APEX}`, recordType: "A", targetIp: "192.0.2.5", recordName: "pod-apex" },
    ]) {
      const r = await handler.fetch(
        new Request("https://b/rpc", { method: "POST", body: JSON.stringify(body) }),
        makeEnv(),
      );
      expect(r.status).toBe(403);
    }
    expect(calls.filter((c) => c.url.startsWith("https://api.cloudflare.com/")).length).toBe(0);
  });

  it("rate-limits a single IP after the burst is exhausted", async () => {
    _internal.ipBuckets.clear();
    const bad = new Request("https://b/rpc", {
      method: "POST",
      body: "{}",
      headers: { "cf-connecting-ip": "203.0.113.7" },
    });
    let lastStatus = 0;
    for (let i = 0; i < _internal.RATE_LIMIT_BURST + 5; i++) {
      const r = await handler.fetch(bad.clone(), makeEnv());
      lastStatus = r.status;
    }
    expect(lastStatus).toBe(429);
  });

  it("logs the denial reason via console.warn but never via the response body", async () => {
    const spy = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      const r = await handler.fetch(
        new Request("https://b/rpc", { method: "POST", body: JSON.stringify({ kind: "unknown" }) }),
        makeEnv(),
      );
      expect(r.status).toBe(403);
      expect(await r.text()).toBe('{"ok":false}');
      // The reason ("malformed") is in the server-side log but not the body.
      const logged = spy.mock.calls.flat().join(" ");
      expect(logged).toContain("denied");
    } finally {
      spy.mockRestore();
    }
  });
});
