import { describe, expect, it, vi } from "vitest";
import {
  checkPipeUpgrade,
  checkRateLimit,
  clientIp,
  bindingSubject,
  endpointFor,
  extractIrkPub,
  extractUsernameHash,
  rateLimitedResponse,
  LIMITS,
  type RateLimitEnv,
  type RateLimitNamespace,
} from "../src/rateLimit.js";
import { hitWindows } from "../src/rateLimitCounter.js";
import { route, type RouteEnv } from "../src/route.js";
import { memoryRateLimits } from "./rateLimitFakes.js";

/** Counters that answer by policy instead of counting (true = allow). */
function makeCounters(policy: (key: string, callsForKey: number) => boolean) {
  return memoryRateLimits({ policy });
}

function allowAll() {
  return makeCounters(() => true);
}

/** A clock the test moves by hand. */
function clock(start = 1_000_000) {
  let t = start;
  return { now: () => t, advance: (sec: number) => (t += sec * 1000) };
}

describe("rateLimit — endpoint detection", () => {
  it("matches the four protected endpoints", () => {
    expect(endpointFor("POST", "/api/username/claim")).toBe("username-claim");
    expect(endpointFor("POST", "/api/auth-code/issue")).toBe("auth-code-issue");
    expect(endpointFor("POST", "/api/server/register")).toBe("server-register");
    expect(endpointFor("POST", "/api/app-sync/crown")).toBe("app-sync-crown");
    expect(endpointFor("POST", "/api/account/name-change")).toBe("name-dibs");
    expect(endpointFor("POST", "/api/account/name-change/quote")).toBe("name-change-quote");
    // The metadata GET has its own budget; the passphrase-gated fetch and the DELETE share the guessing budget.
    expect(endpointFor("GET", "/api/recovery/by-username/abc123")).toBe("recovery-meta");
    expect(endpointFor("DELETE", "/api/recovery/by-username/abc123")).toBe("recovery-by-username");
    expect(endpointFor("POST", "/api/recovery/by-username/abc123/fetch")).toBe("recovery-by-username");
    expect(endpointFor("POST", "/api/recovery/by-username/abc123")).toBeNull();
    expect(extractUsernameHash("/api/recovery/by-username/abc123")).toBe("abc123");
    // SEC-REPAIR-001: the passkey challenge has its own budget, keyed by the same account.
    expect(endpointFor("POST", "/api/recovery/by-username/abc123/challenge")).toBe("recovery-challenge");
    expect(extractUsernameHash("/api/recovery/by-username/Alice/challenge")).toBe("alice");
  });

  it("maps the #28 seal-to-box ACME delivery endpoints by method", () => {
    const p = "/api/server/nas.dani.flagship.services/acme-account-key";
    expect(endpointFor("POST", p)).toBe("acme-key-deposit");
    expect(endpointFor("GET", p)).toBe("acme-key-release");
    expect(endpointFor("DELETE", p)).toBe("acme-key-delivery-revoke");
    // The release (public box poll) is per-IP only.
    expect(LIMITS["acme-key-release"]?.every((a) => a.axis === "ip")).toBe(true);
    // The singular delivery path must NOT collide with the plural per-user
    // grant routes.
    expect(endpointFor("POST", "/api/users/dani/acme-account-keys")).toBe(
      "acme-account-keys-mint",
    );
  });

  it("rate-limits the SEC-2 push relay + SEC-3 llm-promo endpoints per-IP", () => {
    expect(endpointFor("POST", "/api/push/relay")).toBe("push-relay");
    expect(endpointFor("POST", "/api/llm-promo/issue")).toBe("llm-promo-issue");
    // Both are per-IP only at the edge (no signer pub on the wire).
    expect(LIMITS["push-relay"]?.every((a) => a.axis === "ip")).toBe(true);
    expect(LIMITS["llm-promo-issue"]?.every((a) => a.axis === "ip")).toBe(true);
    // llm-promo is the tightest (token-farming concern).
    expect(LIMITS["llm-promo-issue"]?.[0]?.limit).toBe(5);
  });

  it("limits free AI token mints and status reads per-IP, but not the shim's allowance check", () => {
    expect(endpointFor("POST", "/api/free-ai/token")).toBe("free-ai");
    expect(endpointFor("POST", "/api/free-ai/status")).toBe("free-ai");
    expect(endpointFor("POST", "/api/free-ai/allowance")).toBeNull();
    expect(LIMITS["free-ai"]?.every((a) => a.axis === "ip")).toBe(true);
  });

  it("rate-limits the IRK-signed push-token revoke per-IP", () => {
    expect(endpointFor("DELETE", "/api/push/0123456789abcdef")).toBe("push-revoke");
    expect(LIMITS["push-revoke"]?.every((a) => a.axis === "ip")).toBe(true);
    // The relay + register sub-paths are POSTs, so a DELETE there is still
    // the revoke; and a DELETE on /api/push/relay shouldn't slip through as
    // a "token id" of `relay` for any other endpoint.
    expect(endpointFor("POST", "/api/push/register")).not.toBe("push-revoke");
    expect(endpointFor("POST", "/api/push/relay")).not.toBe("push-revoke");
  });

  it("limits the PQ binding writes and policy changes per source and per server or account", () => {
    expect(endpointFor("PUT", "/api/server/home.alice.flagship.services/pq-key-binding")).toBe("pq-binding-put");
    expect(endpointFor("PUT", "/api/server/home.alice.flagship.services/boot-key")).toBe("pq-binding-put");
    expect(endpointFor("PUT", "/api/accounts/alice/pq-key-bindings")).toBeNull();
    expect(endpointFor("POST", "/api/accounts/alice/assurance-policy")).toBe("assurance-policy-post");
    expect(endpointFor("GET", "/api/server/home.alice.flagship.services/pq-key-binding")).toBeNull();
    expect(bindingSubject("pq-binding-put", "/api/server/Home.Alice.flagship.services/pq-key-binding")).toBe("server:home.alice.flagship.services");
    expect(bindingSubject("assurance-policy-post", "/api/accounts/alice/assurance-policy")).toBe("accounts:alice");
    expect(bindingSubject("free-ai", "/api/accounts/alice/assurance-policy")).toBeUndefined();
  });

  it("limits authorization-state hops, recovery cancels and checkpoints per source", () => {
    expect(endpointFor("POST", "/api/accounts/alice/auth-state")).toBe("auth-state-post");
    expect(endpointFor("POST", "/api/accounts/alice/recovery-cancel")).toBe("auth-state-post");
    expect(endpointFor("POST", "/api/accounts/alice/checkpoint")).toBe("auth-checkpoint-post");
    expect(endpointFor("GET", "/api/accounts/alice/auth-state")).toBeNull();
    expect(endpointFor("GET", "/api/accounts/alice/auth-state/head")).toBeNull();
    expect(endpointFor("POST", "/api/users/alice/device-grants")).toBeNull();
    expect(LIMITS["auth-state-post"].every((a) => a.axis === "ip")).toBe(true);
    expect(LIMITS["auth-checkpoint-post"].every((a) => a.axis === "ip")).toBe(true);
  });

  it("rate-limits the monetization voucher-redeem + allowance reads per-IP", () => {
    expect(endpointFor("POST", "/api/voucher/redeem")).toBe("voucher-redeem");
    expect(endpointFor("GET", "/api/users/alice/allowance")).toBe("user-allowance");
    expect(endpointFor("GET", "/api/users/alice/plan-attestation")).toBe("user-allowance");
    // The voucher ISSUE path is admin-only (no edge bucket); only redeem is here.
    expect(endpointFor("POST", "/api/admin/voucher/issue")).toBeNull();
    expect(LIMITS["voucher-redeem"]?.every((a) => a.axis === "ip")).toBe(true);
    expect(LIMITS["user-allowance"]?.every((a) => a.axis === "ip")).toBe(true);
  });

  it("rate-limits Stripe checkout + the install-what-you-own read per-IP (#14)", () => {
    expect(endpointFor("POST", "/api/stripe/checkout")).toBe("stripe-checkout");
    expect(endpointFor("POST", "/api/stripe/app-checkout")).toBe("stripe-checkout");
    expect(endpointFor("GET", "/api/users/alice/purchases")).toBe("user-purchases");
    // The webhook is signed by Stripe (no edge bucket); admin price/grant are admin-only.
    expect(endpointFor("POST", "/api/stripe/webhook")).toBeNull();
    expect(endpointFor("POST", "/api/admin/marketplace/acme/notes/price")).toBeNull();
    expect(LIMITS["stripe-checkout"]?.every((a) => a.axis === "ip")).toBe(true);
    expect(LIMITS["user-purchases"]?.every((a) => a.axis === "ip")).toBe(true);
  });

  it("returns null for unrelated routes (no false-positive rate limits)", () => {
    expect(endpointFor("GET", "/api/health")).toBeNull();
    expect(endpointFor("POST", "/api/marketplace/list")).toBeNull();
    expect(endpointFor("GET", "/api/username/harry")).toBeNull();
    expect(endpointFor("GET", "/api/recovery")).toBeNull();
  });

  it("methods are case-insensitive", () => {
    expect(endpointFor("post", "/api/username/claim")).toBe("username-claim");
  });
});

describe("rateLimit — checkRateLimit", () => {
  it("is a no-op when the RATE_LIMITS namespace isn't bound", async () => {
    const env: RateLimitEnv = {};
    const r = await checkRateLimit(env, { endpoint: "username-claim", ip: "1.2.3.4" });
    expect(r.limited).toBe(false);
  });

  it("applies the table's own limit and window: 5 per hour per IP for username-claim", async () => {
    const c = clock();
    const { ns } = memoryRateLimits({ now: c.now });
    const env: RateLimitEnv = { RATE_LIMITS: ns };
    for (let i = 0; i < 5; i++) {
      expect((await checkRateLimit(env, { endpoint: "username-claim", ip: "1.2.3.4" })).limited).toBe(false);
      c.advance(60);
    }
    const sixth = await checkRateLimit(env, { endpoint: "username-claim", ip: "1.2.3.4" });
    expect(sixth.limited).toBe(true);
    if (sixth.limited) {
      expect(sixth.axis).toBe("ip");
      expect(sixth.endpoint).toBe("username-claim");
      // The first request leaves the hour 3300 s after this one.
      expect(sixth.retryAfterSec).toBe(3600 - 5 * 60);
    }
    c.advance(3600 - 5 * 60);
    expect((await checkRateLimit(env, { endpoint: "username-claim", ip: "1.2.3.4" })).limited).toBe(false);
  });

  it("counts a 15-minute budget across the whole window, not per minute", async () => {
    const c = clock();
    const { ns } = memoryRateLimits({ now: c.now });
    const env: RateLimitEnv = { RATE_LIMITS: ns };
    const hit = (ip: string) =>
      checkRateLimit(env, { endpoint: "recovery-by-username", ip, usernameHash: "h" });
    for (let i = 0; i < 3; i++) {
      expect((await hit(`10.0.0.${i}`)).limited).toBe(false);
      c.advance(120);
    }
    const fourth = await hit("10.0.0.9");
    expect(fourth.limited).toBe(true);
    if (fourth.limited) expect(fourth.axis).toBe("usernameHash");
    c.advance(900 - 3 * 120);
    expect((await hit("10.0.0.10")).limited).toBe(false);
  });

  it("keeps refused requests out of the count", async () => {
    const c = clock();
    const { ns } = memoryRateLimits({ now: c.now });
    const env: RateLimitEnv = { RATE_LIMITS: ns };
    for (let i = 0; i < 3; i++) {
      await checkRateLimit(env, { endpoint: "recovery-by-username", ip: `10.0.1.${i}`, usernameHash: "x" });
    }
    for (let i = 0; i < 20; i++) {
      c.advance(10);
      await checkRateLimit(env, { endpoint: "recovery-by-username", ip: `10.0.2.${i}`, usernameHash: "x" });
    }
    c.advance(900 - 200);
    expect(
      (await checkRateLimit(env, { endpoint: "recovery-by-username", ip: "10.0.3.1", usernameHash: "x" })).limited,
    ).toBe(false);
  });

  it("keys one counter per endpoint, axis and identifier", async () => {
    const { ns, calls } = allowAll();
    const env: RateLimitEnv = { RATE_LIMITS: ns };
    await checkRateLimit(env, { endpoint: "username-claim", ip: "1.2.3.4" });
    await checkRateLimit(env, { endpoint: "auth-code-issue", ip: "1.2.3.4" });
    expect(calls).toContain("username-claim|ip|1.2.3.4");
    expect(calls).toContain("auth-code-issue|ip|1.2.3.4");
  });

  it("checks both windows of one axis in a single counter", async () => {
    const c = clock();
    const { ns, calls } = memoryRateLimits({ now: c.now });
    const env: RateLimitEnv = { RATE_LIMITS: ns };
    for (let i = 0; i < 30; i++) {
      expect((await checkRateLimit(env, { endpoint: "username-suggest", ip: "1.2.3.4" })).limited).toBe(false);
    }
    expect(new Set(calls)).toEqual(new Set(["username-suggest|ip|1.2.3.4"]));
    // 30 a minute trips first ...
    expect((await checkRateLimit(env, { endpoint: "username-suggest", ip: "1.2.3.4" })).limited).toBe(true);
    // ... and 200 an hour holds across minutes.
    for (let m = 0; m < 6; m++) {
      c.advance(61);
      for (let i = 0; i < 30; i++) await checkRateLimit(env, { endpoint: "username-suggest", ip: "1.2.3.4" });
    }
    c.advance(61);
    const r = await checkRateLimit(env, { endpoint: "username-suggest", ip: "1.2.3.4" });
    expect(r.limited).toBe(true);
    if (r.limited) expect(r.retryAfterSec).toBeGreaterThan(60);
  });

  it("counts different IPs independently", async () => {
    const { ns } = memoryRateLimits();
    const env: RateLimitEnv = { RATE_LIMITS: ns };
    for (let i = 0; i < 5; i++) await checkRateLimit(env, { endpoint: "username-claim", ip: "1.1.1.1" });
    expect((await checkRateLimit(env, { endpoint: "username-claim", ip: "1.1.1.1" })).limited).toBe(true);
    expect((await checkRateLimit(env, { endpoint: "username-claim", ip: "2.2.2.2" })).limited).toBe(false);
  });

  it("counts different IRKs independently", async () => {
    const { ns } = memoryRateLimits();
    const env: RateLimitEnv = { RATE_LIMITS: ns };
    const claim = (ip: string, irkPub: string) => checkRateLimit(env, { endpoint: "username-claim", ip, irkPub });
    expect((await claim("1.1.1.1", "aa".repeat(32))).limited).toBe(false);
    const again = await claim("2.2.2.2", "aa".repeat(32));
    expect(again.limited).toBe(true);
    if (again.limited) expect(again.axis).toBe("irk");
    expect((await claim("3.3.3.3", "bb".repeat(32))).limited).toBe(false);
  });

  it("skips the IRK axis when irkPub is not supplied (unsigned recovery endpoint case)", async () => {
    const { ns, calls } = allowAll();
    await checkRateLimit({ RATE_LIMITS: ns }, {
      endpoint: "recovery-by-username",
      ip: "1.2.3.4",
      usernameHash: "deadbeef",
    });
    expect(calls.some((k) => k.includes("|ip|"))).toBe(true);
    expect(calls.some((k) => k.includes("|usernameHash|"))).toBe(true);
    expect(calls.some((k) => k.includes("|irk|"))).toBe(false);
  });

  it("skips the ip axis when ip is null (defensive — never crashes)", async () => {
    const { ns, calls } = allowAll();
    await checkRateLimit({ RATE_LIMITS: ns }, { endpoint: "username-claim", ip: null });
    expect(calls.some((k) => k.startsWith("username-claim|ip|"))).toBe(false);
  });

  it("scales every limit by RATE_LIMIT_SCALE", async () => {
    const { ns } = memoryRateLimits();
    const env: RateLimitEnv = { RATE_LIMITS: ns, RATE_LIMIT_SCALE: "3" };
    for (let i = 0; i < 15; i++) {
      expect((await checkRateLimit(env, { endpoint: "username-claim", ip: "1.2.3.4" })).limited).toBe(false);
    }
    expect((await checkRateLimit(env, { endpoint: "username-claim", ip: "1.2.3.4" })).limited).toBe(true);
  });

  it("ignores a scale below 1 or not a number", async () => {
    for (const scale of ["0.1", "abc", ""]) {
      const { ns } = memoryRateLimits();
      const env: RateLimitEnv = { RATE_LIMITS: ns, RATE_LIMIT_SCALE: scale };
      for (let i = 0; i < 5; i++) await checkRateLimit(env, { endpoint: "username-claim", ip: "1.2.3.4" });
      expect((await checkRateLimit(env, { endpoint: "username-claim", ip: "1.2.3.4" })).limited).toBe(true);
    }
  });

  it("lets the metadata GETs of an app's Home through without spending the recovery attempts", async () => {
    const c = clock();
    const { ns } = memoryRateLimits({ now: c.now });
    const env: RateLimitEnv = { RATE_LIMITS: ns };
    const ip = "203.0.113.7";
    for (let i = 0; i < 6; i++) {
      expect((await checkRateLimit(env, { endpoint: "recovery-meta", ip, usernameHash: "owner" })).limited).toBe(false);
      c.advance(60);
    }
    expect((await checkRateLimit(env, { endpoint: "recovery-by-username", ip, usernameHash: "owner" })).limited).toBe(false);
  });

  it("keeps the recovery-meta budget generous but bounded (30 an hour per account)", async () => {
    const c = clock();
    const { ns } = memoryRateLimits({ now: c.now });
    const env: RateLimitEnv = { RATE_LIMITS: ns };
    for (let i = 0; i < 30; i++) {
      expect((await checkRateLimit(env, { endpoint: "recovery-meta", ip: `10.9.0.${i}`, usernameHash: "m" })).limited).toBe(false);
    }
    const r = await checkRateLimit(env, { endpoint: "recovery-meta", ip: "10.9.1.1", usernameHash: "m" });
    expect(r.limited).toBe(true);
    if (r.limited) expect(r.axis).toBe("usernameHash");
  });

  it("still refuses the 4th recovery fetch for one account in 15 minutes", async () => {
    const c = clock();
    const { ns } = memoryRateLimits({ now: c.now });
    const env: RateLimitEnv = { RATE_LIMITS: ns };
    for (let i = 0; i < 3; i++) {
      expect((await checkRateLimit(env, { endpoint: "recovery-by-username", ip: "1.2.3.4", usernameHash: "g" })).limited).toBe(false);
      c.advance(60);
    }
    const fourth = await checkRateLimit(env, { endpoint: "recovery-by-username", ip: "1.2.3.4", usernameHash: "g" });
    expect(fourth.limited).toBe(true);
    if (fourth.limited) expect(fourth.axis).toBe("usernameHash");
  });

  it("a request refused on one axis spends nothing on the others", async () => {
    const c = clock();
    const { ns } = memoryRateLimits({ now: c.now });
    const env: RateLimitEnv = { RATE_LIMITS: ns };
    const ip = "198.51.100.1";
    // Fill one account's 3-per-15-minutes window.
    for (let i = 0; i < 3; i++) {
      expect((await checkRateLimit(env, { endpoint: "recovery-by-username", ip, usernameHash: "full" })).limited).toBe(false);
    }
    // 20 refused tries at that account from the same network: the network's hourly budget (10) must not drain.
    for (let i = 0; i < 20; i++) {
      c.advance(5);
      const r = await checkRateLimit(env, { endpoint: "recovery-by-username", ip, usernameHash: "full" });
      expect(r.limited).toBe(true);
      if (r.limited) expect(r.axis).toBe("usernameHash");
    }
    // The network spent only its 3 passes: 7 more accounts still get through within the hour.
    for (let i = 0; i < 7; i++) {
      expect((await checkRateLimit(env, { endpoint: "recovery-by-username", ip, usernameHash: `other-${i}` })).limited).toBe(false);
    }
    const eleventh = await checkRateLimit(env, { endpoint: "recovery-by-username", ip, usernameHash: "other-x" });
    expect(eleventh.limited).toBe(true);
    if (eleventh.limited) expect(eleventh.axis).toBe("ip");
    // ... and the other way round: refused on the network's budget, the fresh account keeps all 3 of its tries.
    c.advance(3600);
    for (let i = 0; i < 10; i++) await checkRateLimit(env, { endpoint: "recovery-by-username", ip, usernameHash: `fill-${i}` });
    const byIp = await checkRateLimit(env, { endpoint: "recovery-by-username", ip, usernameHash: "fresh" });
    expect(byIp.limited).toBe(true);
    if (byIp.limited) expect(byIp.axis).toBe("ip");
    for (let i = 0; i < 3; i++) {
      expect((await checkRateLimit(env, { endpoint: "recovery-by-username", ip: `192.0.2.${i}`, usernameHash: "fresh" })).limited).toBe(false);
    }
  });

  it("refuses secret-guessing endpoints when the counter is unreachable, passes the rest", async () => {
    const { ns } = memoryRateLimits({ fail: true });
    const env: RateLimitEnv = { RATE_LIMITS: ns };
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      for (const endpoint of ["recovery-by-username", "recovery-challenge", "re-pair-initiate", "totp-verify"] as const) {
        const r = await checkRateLimit(env, { endpoint, ip: "1.2.3.4", usernameHash: "u" });
        expect(r.limited, endpoint).toBe(true);
      }
      expect((await checkRateLimit(env, { endpoint: "username-claim", ip: "1.2.3.4" })).limited).toBe(false);
      // The metadata GET gates no secret: a counter outage must not lock an owner out of Home.
      expect((await checkRateLimit(env, { endpoint: "recovery-meta", ip: "1.2.3.4", usernameHash: "u" })).limited).toBe(false);
    } finally {
      err.mockRestore();
    }
  });
});

describe("rateLimit — the counter's sliding log", () => {
  it("frees one slot as each request leaves the window", () => {
    const rules = [{ limit: 2, windowSec: 10 }];
    let logs = {};
    for (const t of [0, 3000]) logs = hitWindows(logs, rules, t).logs;
    const refused = hitWindows(logs, rules, 5000);
    expect(refused.result).toEqual({ ok: false, retryAfterSec: 5 });
    expect(hitWindows(logs, rules, 10_001).result.ok).toBe(true);
  });

  it("records nothing in any window when one window is full", () => {
    const rules = [
      { limit: 10, windowSec: 60 },
      { limit: 1, windowSec: 3600 },
    ];
    const first = hitWindows({}, rules, 0);
    const second = hitWindows(first.logs, rules, 1000);
    expect(second.result.ok).toBe(false);
    expect(second.logs["10/60"]).toEqual([0]);
  });
});

describe("rateLimit — IRK + usernameHash + IP extraction", () => {
  it("pulls IRK from /api/username/claim body shape", () => {
    const body = { request: { irkPub: "aa".repeat(32), username: "harry", issuedAt: 1 } };
    expect(extractIrkPub("username-claim", body)).toBe("aa".repeat(32));
  });

  it("pulls IRK from /api/auth-code/issue body shape (.code.userPubKey)", () => {
    const body = { code: { userPubKey: "bb".repeat(32), serial: "s" } };
    expect(extractIrkPub("auth-code-issue", body)).toBe("bb".repeat(32));
  });

  it("pulls IRK from /api/server/register body shape (.request.authCode.userPubKey)", () => {
    const body = { request: { authCode: { userPubKey: "cc".repeat(32) } } };
    expect(extractIrkPub("server-register", body)).toBe("cc".repeat(32));
  });

  it("returns undefined for non-hex64 candidates (malformed body just falls back to per-IP)", () => {
    expect(extractIrkPub("username-claim", { request: { irkPub: "not-hex" } })).toBeUndefined();
    expect(extractIrkPub("username-claim", { request: {} })).toBeUndefined();
    expect(extractIrkPub("username-claim", null)).toBeUndefined();
    expect(extractIrkPub("username-claim", "garbage")).toBeUndefined();
  });

  it("normalises hex case (so 'AA…' and 'aa…' map to the same bucket)", () => {
    const upper = extractIrkPub("username-claim", { request: { irkPub: "AA".repeat(32) } });
    const lower = extractIrkPub("username-claim", { request: { irkPub: "aa".repeat(32) } });
    expect(upper).toBe(lower);
  });

  it("pulls usernameHash from /api/recovery/by-username/<hash>", () => {
    expect(extractUsernameHash("/api/recovery/by-username/deadbeef")).toBe("deadbeef");
    expect(extractUsernameHash("/api/recovery/by-username/hash%2Dx")).toBe("hash-x");
    expect(extractUsernameHash("/api/recovery")).toBeUndefined();
    expect(extractUsernameHash("/api/recovery/by-username/")).toBeUndefined();
  });

  it("reads CF-Connecting-IP preferentially over X-Forwarded-For", () => {
    const req = new Request("https://x.example", {
      headers: { "cf-connecting-ip": "9.9.9.9", "x-forwarded-for": "1.1.1.1, 2.2.2.2" },
    });
    expect(clientIp(req)).toBe("9.9.9.9");
  });

  it("falls back to first X-Forwarded-For hop when CF-Connecting-IP missing", () => {
    const req = new Request("https://x.example", {
      headers: { "x-forwarded-for": "1.1.1.1, 2.2.2.2" },
    });
    expect(clientIp(req)).toBe("1.1.1.1");
  });

  it("returns null when no IP header is present (no synthetic placeholder)", () => {
    const req = new Request("https://x.example");
    expect(clientIp(req)).toBeNull();
  });
});

describe("rateLimit — 429 response shape", () => {
  it("emits 429 with the documented body and headers", () => {
    const resp = rateLimitedResponse({
      limited: true,
      endpoint: "username-claim",
      axis: "ip",
      retryAfterSec: 3600,
    });
    expect(resp.status).toBe(429);
    expect(resp.headers.get("retry-after")).toBe("3600");
    expect(resp.headers.get("cache-control")).toBe("no-store");
    expect(resp.headers.get("content-type")).toMatch(/application\/json/);
  });

  it("body identifies endpoint + axis so phones can show the right error", async () => {
    const resp = rateLimitedResponse({
      limited: true,
      endpoint: "recovery-by-username",
      axis: "usernameHash",
      retryAfterSec: 900,
    });
    const body = JSON.parse(await resp.text());
    expect(body).toEqual({
      error: "rate-limited",
      endpoint: "recovery-by-username",
      limit: "usernameHash",
      retryAfterSec: 900,
      message: "Too many tries for this account name. Try again in about 15 minutes.",
    });
  });
});

describe("rateLimit — wired into route()", () => {
  function makeEnv(rl: RateLimitNamespace | undefined, overrides: Partial<RouteEnv> = {}): RouteEnv {
    return {
      SERVICES_BASE_URL: "https://flagship.services",
      ASSETS: {
        async fetch(req) {
          return new Response(`asset:${new URL(req.url).pathname}`, { status: 200 });
        },
      },
      ...(rl ? { RATE_LIMITS: rl } : {}),
      ...overrides,
    };
  }

  it("lets unprotected /api/* routes through even when every counter refuses", async () => {
    const { ns } = makeCounters(() => false);
    const env = makeEnv(ns);
    // No upstream fetch needed because /api/health is served by the Worker.
    const r = await route(new Request("https://flagshipserver.com/api/health"), env);
    expect(r.status).toBe(200);
  });

  it("returns 429 when the counter refuses /api/username/claim", async () => {
    const { ns } = makeCounters(() => false);
    const env = makeEnv(ns);
    const r = await route(
      new Request("https://flagshipserver.com/api/username/claim", {
        method: "POST",
        body: JSON.stringify({ request: { irkPub: "aa".repeat(32), username: "h", issuedAt: 1 }, signature: "00" }),
        headers: { "content-type": "application/json", "cf-connecting-ip": "9.9.9.9" },
      }),
      env,
    );
    expect(r.status).toBe(429);
    expect(r.headers.get("retry-after")).toBeTruthy();
    const body = JSON.parse(await r.text());
    expect(body.error).toBe("rate-limited");
    expect(body.endpoint).toBe("username-claim");
  });

  it("passes the request through to the upstream proxy when the counter allows", async () => {
    const { ns } = allowAll();
    const env = makeEnv(ns);
    // Mock the upstream fetch so route() can proceed to proxy fallback
    // (DB binding is absent → control-plane local handler is skipped).
    const realFetch = globalThis.fetch;
    let proxied = false;
    globalThis.fetch = vi.fn(async () => {
      proxied = true;
      return new Response('{"ok":true}', { status: 200, headers: { "content-type": "application/json" } });
    }) as typeof globalThis.fetch;
    try {
      const r = await route(
        new Request("https://flagshipserver.com/api/username/claim", {
          method: "POST",
          body: JSON.stringify({ request: { irkPub: "aa".repeat(32), username: "h", issuedAt: 1 }, signature: "00" }),
          headers: { "content-type": "application/json", "cf-connecting-ip": "9.9.9.9" },
        }),
        env,
      );
      expect(r.status).toBe(200);
      expect(proxied).toBe(true);
    } finally {
      globalThis.fetch = realFetch;
    }
  });

  it("re-attaches the body to the request the upstream sees (no body loss after pre-parse)", async () => {
    const { ns } = allowAll();
    const env = makeEnv(ns);
    let receivedBody = "";
    const realFetch = globalThis.fetch;
    globalThis.fetch = vi.fn(async (input: Request | string | URL, init?: RequestInit) => {
      const req = input instanceof Request ? input : new Request(input.toString(), init);
      receivedBody = await req.text();
      return new Response("ok", { status: 200 });
    }) as typeof globalThis.fetch;
    try {
      await route(
        new Request("https://flagshipserver.com/api/username/claim", {
          method: "POST",
          body: JSON.stringify({ request: { irkPub: "aa".repeat(32), username: "h", issuedAt: 1 } }),
          headers: { "content-type": "application/json" },
        }),
        env,
      );
      expect(JSON.parse(receivedBody)).toEqual({
        request: { irkPub: "aa".repeat(32), username: "h", issuedAt: 1 },
      });
    } finally {
      globalThis.fetch = realFetch;
    }
  });

  it("rate-limits the per-share key attestation per source and per account before the handler runs", async () => {
    expect(endpointFor("POST", "/api/users/alice/share-key-attestation")).toBe("share-key-attestation");
    expect(endpointFor("GET", "/api/users/alice/share-key-attestation")).toBeNull();
    expect(extractUsernameHash("/api/users/Alice/share-key-attestation")).toBe("alice");
    expect(endpointFor("POST", "/api/accounts/bob/devices/0123/rollover-key-attestation")).toBe("rollover-key-attestation");
    expect(extractUsernameHash("/api/accounts/Bob/devices/0123/rollover-key-attestation")).toBe("bob");
    // The "Shared with me" inbox is metered per address (security report F1: anonymous writes must not fill D1).
    expect(endpointFor("POST", "/api/share-inbox")).toBe("share-inbox");
    expect(LIMITS["share-inbox"].every((r) => r.axis === "ip")).toBe(true);
    // Invite redeems are metered per address (security report F4).
    expect(endpointFor("POST", "/api/service-invites/redeem")).toBe("service-invite-redeem");
    expect(LIMITS["service-invite-redeem"].every((r) => r.axis === "ip")).toBe(true);
    expect(LIMITS["share-key-attestation"]?.map((a) => a.axis).sort()).toEqual(["ip", "ip", "usernameHash"]);
    const { ns, calls } = makeCounters((key) => !key.startsWith("share-key-attestation|usernameHash|"));
    const env = makeEnv(ns);
    const r = await route(
      new Request("https://flagshipserver.com/api/users/Alice/share-key-attestation", {
        method: "POST",
        body: JSON.stringify({ request: { username: "alice", keyPubHex: "aa".repeat(32), issuedAt: 1 }, signature: "bb".repeat(64) }),
        headers: { "content-type": "application/json", "cf-connecting-ip": "1.2.3.4" },
      }),
      env,
    );
    expect(r.status).toBe(429);
    const body = JSON.parse(await r.text());
    expect(body.endpoint).toBe("share-key-attestation");
    expect(body.limit).toBe("usernameHash");
    expect(calls.some((k) => k === "share-key-attestation|ip|1.2.3.4")).toBe(true);
    expect(calls.some((k) => k === "share-key-attestation|usernameHash|alice")).toBe(true);
  });

  it("rate-limits the signed voi.ci name set per source and per account before the handler runs (B2 #12)", async () => {
    expect(endpointFor("POST", "/api/users/alice/apps/alice--chess/voici-name")).toBe("voici-name-set");
    expect(endpointFor("GET", "/api/users/alice/apps/alice--chess/voici-name")).toBeNull();
    expect(extractUsernameHash("/api/users/Alice/apps/alice--chess/voici-name")).toBe("alice");
    expect(LIMITS["voici-name-set"]?.map((a) => a.axis).sort()).toEqual(["ip", "ip", "usernameHash"]);
    const { ns, calls } = makeCounters((key) => !key.startsWith("voici-name-set|usernameHash|"));
    const r = await route(
      new Request("https://flagshipserver.com/api/users/Alice/apps/alice--chess/voici-name", {
        method: "POST",
        body: JSON.stringify({ request: { username: "alice", serviceId: "alice--chess", name: "chess", issuedAt: 1 }, signature: "bb".repeat(64) }),
        headers: { "content-type": "application/json", "cf-connecting-ip": "1.2.3.4" },
      }),
      makeEnv(ns),
    );
    expect(r.status).toBe(429);
    const body = JSON.parse(await r.text());
    expect([body.endpoint, body.limit]).toEqual(["voici-name-set", "usernameHash"]);
    expect(calls).toContain("voici-name-set|ip|1.2.3.4");
    expect(calls).toContain("voici-name-set|usernameHash|alice");
  });

  it("rate-limits the re-pair veto per source and per (source, account), never per account alone (B2 #12)", async () => {
    expect(endpointFor("POST", "/api/users/alice/re-pair/veto")).toBe("re-pair-veto");
    expect(endpointFor("POST", "/api/users/alice/account-key-rotation")).toBe("account-key-rotation");
    expect(bindingSubject("account-key-rotation", "/api/users/Alice/account-key-rotation")).toBe("users:alice");
    expect(LIMITS["account-key-rotation"]?.map((a) => a.axis).sort()).toEqual(["ip", "ip", "ipSubject"]);
    expect(endpointFor("PUT", "/api/accounts/alice/devices/" + "a".repeat(32) + "/receive-key")).toBe("account-key-device");
    expect(endpointFor("GET", "/api/accounts/alice/devices/" + "a".repeat(32) + "/umk-rotation")).toBe("account-key-device");
    expect(endpointFor("PUT", "/api/users/alice/admin-root-attestation")).toBe("account-key-device");
    expect(endpointFor("POST", "/api/users/alice/re-pair")).toBe("re-pair-initiate");
    expect(bindingSubject("re-pair-veto", "/api/users/Alice/re-pair/veto")).toBe("users:alice");
    // A budget counted per account alone would let anyone spend it and keep the owner from vetoing a hostile recovery.
    expect(LIMITS["re-pair-veto"]?.map((a) => a.axis).sort()).toEqual(["ip", "ip", "ipSubject"]);
    const { ns, calls } = makeCounters((key) => !key.startsWith("re-pair-veto|ipSubject|"));
    const r = await route(
      new Request("https://flagshipserver.com/api/users/Alice/re-pair/veto", {
        method: "POST",
        body: JSON.stringify({ request: { username: "alice", issuedAt: 1 }, signature: "bb".repeat(64) }),
        headers: { "content-type": "application/json", "cf-connecting-ip": "1.2.3.4" },
      }),
      makeEnv(ns),
    );
    expect(r.status).toBe(429);
    const body = JSON.parse(await r.text());
    expect([body.endpoint, body.limit]).toEqual(["re-pair-veto", "ipSubject"]);
    expect(calls).toContain("re-pair-veto|ip|1.2.3.4");
    expect(calls).toContain("re-pair-veto|ipSubject|1.2.3.4|users:alice");
  });

  it("rate-limits the recovery metadata GET on its own budget", async () => {
    const { ns, calls } = makeCounters((key) => !key.startsWith("recovery-meta|usernameHash|"));
    const r = await route(
      new Request("https://flagshipserver.com/api/recovery/by-username/abc", {
        headers: { "cf-connecting-ip": "1.2.3.4" },
      }),
      makeEnv(ns),
    );
    expect(r.status).toBe(429);
    const body = JSON.parse(await r.text());
    expect([body.endpoint, body.limit]).toEqual(["recovery-meta", "usernameHash"]);
    expect(calls.some((k) => k.startsWith("recovery-by-username|"))).toBe(false);
  });

  it("rate-limits the recovery fetch (POST, pre-auth path with usernameHash axis)", async () => {
    const { ns, calls } = makeCounters((key) => !key.startsWith("recovery-by-username|usernameHash|"));
    const env = makeEnv(ns);
    const r = await route(
      new Request("https://flagshipserver.com/api/recovery/by-username/abc/fetch", {
        method: "POST",
        body: "{}",
        headers: { "cf-connecting-ip": "1.2.3.4", "content-type": "application/json" },
      }),
      env,
    );
    expect(r.status).toBe(429);
    const body = JSON.parse(await r.text());
    expect(body.endpoint).toBe("recovery-by-username");
    expect(body.limit).toBe("usernameHash");
    expect(calls.some((k) => k === "recovery-by-username|ip|1.2.3.4")).toBe(true);
    expect(calls.some((k) => k === "recovery-by-username|usernameHash|abc")).toBe(true);
  });

  describe("checkPipeUpgrade (P2)", () => {
    it("no-ops when client IP is null (CF didn't tell us)", async () => {
      const { ns, calls } = allowAll();
      const r = await checkPipeUpgrade({ RATE_LIMITS: ns }, "qr-pipe-upgrade", null);
      expect(r.limited).toBe(false);
      expect(calls).toEqual([]);
    });

    it("keys each pipe apart from the other and from control-plane keys", async () => {
      const { ns, calls } = allowAll();
      await checkPipeUpgrade({ RATE_LIMITS: ns }, "qr-pipe-upgrade", "1.2.3.4");
      await checkPipeUpgrade({ RATE_LIMITS: ns }, "builder-pipe-upgrade", "1.2.3.4");
      expect(calls).toEqual(["qr-pipe-upgrade|ip|1.2.3.4", "builder-pipe-upgrade|ip|1.2.3.4"]);
    });

    it("allows 30 upgrades a minute per IP, then a 429-shaped result", async () => {
      const { ns } = memoryRateLimits();
      const env: RateLimitEnv = { RATE_LIMITS: ns };
      for (let i = 0; i < 30; i++) {
        expect((await checkPipeUpgrade(env, "qr-pipe-upgrade", "1.2.3.4")).limited).toBe(false);
      }
      const r = await checkPipeUpgrade(env, "qr-pipe-upgrade", "1.2.3.4");
      expect(r.limited).toBe(true);
      if (!r.limited) throw new Error("expected limited result");
      expect(r.endpoint).toBe("qr-pipe-upgrade");
      expect(r.axis).toBe("ip");
      const res = rateLimitedResponse(r);
      expect(res.status).toBe(429);
      expect(JSON.parse(await res.text())).toMatchObject({ error: "rate-limited", endpoint: "qr-pipe-upgrade", limit: "ip" });
      expect(res.headers.get("retry-after")).toBeTruthy();
      expect((await checkPipeUpgrade(env, "qr-pipe-upgrade", "2.2.2.2")).limited).toBe(false);
    });
  });

  it("LIMITS table matches the design-decisions thresholds (regression guard)", () => {
    expect(LIMITS["username-claim"]).toEqual([
      { axis: "ip", limit: 5, windowSec: 3600 },
      { axis: "irk", limit: 1, windowSec: 60 },
    ]);
    expect(LIMITS["auth-code-issue"]).toEqual([
      { axis: "ip", limit: 20, windowSec: 3600 },
      { axis: "irk", limit: 10, windowSec: 3600 },
    ]);
    expect(LIMITS["server-register"]).toEqual([
      { axis: "ip", limit: 10, windowSec: 3600 },
      { axis: "irk", limit: 5, windowSec: 3600 },
    ]);
    expect(LIMITS["recovery-by-username"]).toEqual([
      { axis: "ip", limit: 10, windowSec: 3600 },
      { axis: "usernameHash", limit: 3, windowSec: 900 },
    ]);
    // #28 Option B seal-to-box delivery buckets.
    expect(LIMITS["acme-key-deposit"]).toEqual([
      { axis: "ip", limit: 10, windowSec: 60 },
      { axis: "irk", limit: 50, windowSec: 3600 },
    ]);
    expect(LIMITS["acme-key-release"]).toEqual([
      { axis: "ip", limit: 120, windowSec: 60 },
    ]);
    expect(LIMITS["acme-key-delivery-revoke"]).toEqual([
      { axis: "ip", limit: 10, windowSec: 60 },
      { axis: "irk", limit: 20, windowSec: 3600 },
    ]);
  });
});

describe("TOTP verify budget", () => {
  it("routes POST /api/users/:u/totp/verify to its own endpoint, keyed by target", () => {
    expect(endpointFor("POST", "/api/users/alice/totp/verify")).toBe("totp-verify");
    expect(extractUsernameHash("/api/users/alice/totp/verify")).toBe("alice");
  });

  it("allows 5 attempts per account in 15 minutes from any number of addresses", async () => {
    const { ns } = memoryRateLimits();
    const env: RateLimitEnv = { RATE_LIMITS: ns };
    const verify = (ip: string) => checkRateLimit(env, { endpoint: "totp-verify", ip, usernameHash: "alice" });
    for (let i = 0; i < 5; i++) expect((await verify(`10.9.0.${i}`)).limited).toBe(false);
    expect((await verify("10.9.0.99")).limited).toBe(true);
  });
});

describe("username keys", () => {
  it("count one account however the path spells it", () => {
    expect(extractUsernameHash("/api/users/Alice/re-pair")).toBe("alice");
    expect(extractUsernameHash("/api/users/%41lice/totp/verify")).toBe("alice");
    expect(extractUsernameHash("/api/users/%E0%A4%A/re-pair")).toBe("%e0%a4%a");
  });
});

describe("re-pair initiate budget", () => {
  it("routes POST /api/users/:u/re-pair to its own endpoint, keyed by target", () => {
    expect(endpointFor("POST", "/api/users/alice/re-pair")).toBe("re-pair-initiate");
    expect(extractUsernameHash("/api/users/alice/re-pair")).toBe("alice");
  });

  it("does NOT limit /object or /complete — both are bounded by the pending row", () => {
    expect(endpointFor("POST", "/api/users/alice/re-pair/object")).toBeNull();
    expect(endpointFor("POST", "/api/users/alice/re-pair/complete")).toBeNull();
  });

  it("budgets the target account tighter than the source IP", () => {
    const axes = LIMITS["re-pair-initiate"];
    const perUser = axes.find((a) => a.axis === "usernameHash");
    expect(perUser).toBeDefined();
    expect(perUser!.limit).toBeLessThanOrEqual(3);
  });
});

describe("the box's set-only lock is budgeted (N10)", () => {
  it("maps POST /api/boot/suspension/box to its own endpoint and nothing else on that path", async () => {
    const { endpointFor, LIMITS } = await import("../src/rateLimit.js");
    expect(endpointFor("POST", "/api/boot/suspension/box")).toBe("boot-suspension-box");
    expect(endpointFor("PUT", "/api/boot/suspension")).toBeNull(); // the owner's lock and resume are not throttled
    expect(LIMITS["boot-suspension-box"]).toEqual([{ axis: "ip", limit: 30, windowSec: 3600 }]);
  });
});
