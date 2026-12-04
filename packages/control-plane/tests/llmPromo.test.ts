/**
 * Tests for /api/llm-promo/issue + /api/llm-promo/status.
 */

import { describe, expect, it } from "vitest";
import { ed, signLlmPromoIssue, type Keypair } from "@flagship/protocol";
import {
  InMemoryDemoLlmLedgerStorage,
  InMemoryLlmPromoStorage,
  InMemoryMeterStorage,
  InMemoryTierStorage,
  InMemoryUsernameStorage,
} from "@flagship/storage";
import { handleLlmPromoIssue, handleLlmPromoStatus, handleLlmPromoUsage } from "../src/llmPromo.js";
import { verifyScopedInferenceToken, mintScopedInferenceToken } from "../src/inferenceToken.js";
import { METER_RESOURCES, meterPeriodKey } from "../src/meter.js";

function makeIrk(): Keypair {
  const priv = new Uint8Array(32);
  crypto.getRandomValues(priv);
  return { privateKey: priv, publicKey: ed.getPublicKey(priv) };
}
function bytesToHex(b: Uint8Array): string {
  let s = ""; for (const x of b) s += x.toString(16).padStart(2, "0"); return s;
}
async function seed(usernames: InMemoryUsernameStorage, name: string, irk: Keypair) {
  await usernames.put({ username: name, irkPubHex: bytesToHex(irk.publicKey), claimedAt: Date.now() });
}
const stubMint = async (args: { provider: string; expiresAt: number }) => ({
  key: `fk-${args.provider}-${args.expiresAt}`,
  providerKeyId: `pkid-${args.expiresAt}`,
});

function makeRequest(overrides: Partial<{ provider: "anthropic" | "openai" | "google" | "flagship"; desiredDailyInputTokenCap: number; desiredDailyOutputTokenCap: number; issuedAt: number }> = {}) {
  return {
    username: "alice",
    serverFqdn: "home.alice.flagship.services",
    provider: overrides.provider ?? "anthropic" as const,
    desiredDailyInputTokenCap: overrides.desiredDailyInputTokenCap ?? 1000,
    desiredDailyOutputTokenCap: overrides.desiredDailyOutputTokenCap ?? 500,
    issuedAt: overrides.issuedAt ?? Date.now(),
  };
}

describe("/api/llm-promo/issue", () => {
  it("mints a key for a free-tier user under the daily cap", async () => {
    const usernames = new InMemoryUsernameStorage();
    const llmPromo = new InMemoryLlmPromoStorage();
    const tiers = new InMemoryTierStorage();
    const irk = makeIrk(); await seed(usernames, "alice", irk);
    const claim = makeRequest();
    const sig = signLlmPromoIssue(claim, irk);
    const r = await handleLlmPromoIssue(
      { llmPromo, tiers, usernames, mintProviderKey: stubMint },
      { request: claim, signature: bytesToHex(sig) },
    );
    expect(r.status).toBe(200);
    const body = r.body as { ok: boolean; tier: string; apiKey: string };
    expect(body.ok).toBe(true);
    expect(body.tier).toBe("free");
    expect(body.apiKey).toMatch(/^fk-anthropic-/);
  });

  it("clamps requested per-call cap to the tier max", async () => {
    const usernames = new InMemoryUsernameStorage();
    const llmPromo = new InMemoryLlmPromoStorage();
    const tiers = new InMemoryTierStorage();
    const irk = makeIrk(); await seed(usernames, "alice", irk);
    const claim = makeRequest({ desiredDailyInputTokenCap: 999_999 });
    const sig = signLlmPromoIssue(claim, irk);
    const r = await handleLlmPromoIssue(
      { llmPromo, tiers, usernames, mintProviderKey: stubMint },
      { request: claim, signature: bytesToHex(sig) },
    );
    const body = r.body as { dailyInputTokenCap: number };
    expect(body.dailyInputTokenCap).toBe(1000); // free tier cap
  });

  it("returns 429 once daily cap reached", async () => {
    const usernames = new InMemoryUsernameStorage();
    const llmPromo = new InMemoryLlmPromoStorage();
    const tiers = new InMemoryTierStorage();
    const irk = makeIrk(); await seed(usernames, "alice", irk);
    const today = Math.floor(Date.now() / 86_400_000);
    // Pre-bump to 50 (free-tier daily cap).
    for (let i = 0; i < 50; i++) {
      await llmPromo.bumpDaily("alice", today, 0, 0);
    }
    const claim = makeRequest();
    const sig = signLlmPromoIssue(claim, irk);
    const r = await handleLlmPromoIssue(
      { llmPromo, tiers, usernames, mintProviderKey: stubMint },
      { request: claim, signature: bytesToHex(sig) },
    );
    expect(r.status).toBe(429);
    const body = r.body as { error: string; retryAt: number };
    expect(body.error).toContain("daily promo cap");
    expect(body.retryAt).toBeGreaterThan(Date.now());
  });

  it("returns 429 when lifetime cap reached (free-tier 200)", async () => {
    const usernames = new InMemoryUsernameStorage();
    const llmPromo = new InMemoryLlmPromoStorage();
    const tiers = new InMemoryTierStorage();
    const irk = makeIrk(); await seed(usernames, "alice", irk);
    for (let i = 0; i < 200; i++) {
      await llmPromo.bumpLifetime("alice", 0, 0, Date.now());
    }
    const claim = makeRequest();
    const sig = signLlmPromoIssue(claim, irk);
    const r = await handleLlmPromoIssue(
      { llmPromo, tiers, usernames, mintProviderKey: stubMint },
      { request: claim, signature: bytesToHex(sig) },
    );
    expect(r.status).toBe(429);
    const body = r.body as { error: string };
    expect(body.error).toContain("lifetime");
  });

  it("hobby tier sees a higher daily cap", async () => {
    const usernames = new InMemoryUsernameStorage();
    const llmPromo = new InMemoryLlmPromoStorage();
    const tiers = new InMemoryTierStorage();
    await tiers.put({ username: "alice", tier: "hobby", updatedAt: Date.now() });
    const irk = makeIrk(); await seed(usernames, "alice", irk);
    const today = Math.floor(Date.now() / 86_400_000);
    for (let i = 0; i < 50; i++) {
      await llmPromo.bumpDaily("alice", today, 0, 0);
    }
    const claim = makeRequest();
    const sig = signLlmPromoIssue(claim, irk);
    const r = await handleLlmPromoIssue(
      { llmPromo, tiers, usernames, mintProviderKey: stubMint },
      { request: claim, signature: bytesToHex(sig) },
    );
    expect(r.status).toBe(200); // hobby allows 100/day
  });

  it("rejects unknown username", async () => {
    const usernames = new InMemoryUsernameStorage();
    const llmPromo = new InMemoryLlmPromoStorage();
    const tiers = new InMemoryTierStorage();
    const irk = makeIrk();
    const claim = { ...makeRequest(), username: "ghost" };
    const sig = signLlmPromoIssue(claim, irk);
    const r = await handleLlmPromoIssue(
      { llmPromo, tiers, usernames, mintProviderKey: stubMint },
      { request: claim, signature: bytesToHex(sig) },
    );
    expect(r.status).toBe(404);
  });

  it("rejects wrong signature", async () => {
    const usernames = new InMemoryUsernameStorage();
    const llmPromo = new InMemoryLlmPromoStorage();
    const tiers = new InMemoryTierStorage();
    const real = makeIrk(); const evil = makeIrk();
    await seed(usernames, "alice", real);
    const claim = makeRequest();
    const sig = signLlmPromoIssue(claim, evil);
    const r = await handleLlmPromoIssue(
      { llmPromo, tiers, usernames, mintProviderKey: stubMint },
      { request: claim, signature: bytesToHex(sig) },
    );
    expect(r.status).toBe(403);
  });
});

describe("/api/llm-promo/issue — in-house flagship provider", () => {
  const endpoint = { baseUrl: "https://coder.runpod.example.com", model: "flagship-coder-v1" };
  const SECRET = "test-inference-secret";
  // Mirror the Worker's real minter so the test exercises the true token.
  const flagshipMint = async (args: {
    provider: string; username: string; serverFqdn: string;
    dailyInputTokenCap: number; dailyOutputTokenCap: number; expiresAt: number;
  }) => {
    if (args.provider !== "flagship") {
      return { key: `fk-${args.provider}-${args.expiresAt}`, providerKeyId: `pkid-${args.expiresAt}` };
    }
    const keyId = "fp-test-1";
    const key = await mintScopedInferenceToken(
      { username: args.username, keyId, iat: Date.now(), exp: args.expiresAt,
        dailyInputTokenCap: args.dailyInputTokenCap, dailyOutputTokenCap: args.dailyOutputTokenCap,
        serverFqdn: args.serverFqdn },
      SECRET,
    );
    return { key, providerKeyId: keyId };
  };

  it("mints a scoped token + surfaces baseUrl/model/source when the endpoint is configured", async () => {
    const usernames = new InMemoryUsernameStorage();
    const irk = makeIrk(); await seed(usernames, "alice", irk);
    const claim = makeRequest({ provider: "flagship" });
    const sig = signLlmPromoIssue(claim, irk);
    const r = await handleLlmPromoIssue(
      { llmPromo: new InMemoryLlmPromoStorage(), tiers: new InMemoryTierStorage(), usernames,
        inferenceEndpoint: endpoint, mintProviderKey: flagshipMint },
      { request: claim, signature: bytesToHex(sig) },
    );
    expect(r.status).toBe(200);
    const body = r.body as { apiKey: string; baseUrl: string; model: string; source: string };
    expect(body.baseUrl).toBe(endpoint.baseUrl);
    expect(body.model).toBe(endpoint.model);
    expect(body.source).toBe("promo");
    // The minted key verifies under the shared secret and carries the scope.
    const v = await verifyScopedInferenceToken(body.apiKey, SECRET);
    expect(v.ok).toBe(true);
    if (v.ok) {
      expect(v.claims.username).toBe("alice");
      expect(v.claims.dailyInputTokenCap).toBe(1000);
    }
  });

  it("refuses (503) a flagship issue when the endpoint is unconfigured", async () => {
    const usernames = new InMemoryUsernameStorage();
    const irk = makeIrk(); await seed(usernames, "alice", irk);
    const claim = makeRequest({ provider: "flagship" });
    const sig = signLlmPromoIssue(claim, irk);
    const r = await handleLlmPromoIssue(
      { llmPromo: new InMemoryLlmPromoStorage(), tiers: new InMemoryTierStorage(), usernames,
        inferenceEndpoint: null, mintProviderKey: flagshipMint },
      { request: claim, signature: bytesToHex(sig) },
    );
    expect(r.status).toBe(503);
    expect((r.body as { error: string }).error).toContain("inference not configured");
  });

  it("does not leak baseUrl/model on an upstream-provider issue", async () => {
    const usernames = new InMemoryUsernameStorage();
    const irk = makeIrk(); await seed(usernames, "alice", irk);
    const claim = makeRequest({ provider: "openai" });
    const sig = signLlmPromoIssue(claim, irk);
    const r = await handleLlmPromoIssue(
      { llmPromo: new InMemoryLlmPromoStorage(), tiers: new InMemoryTierStorage(), usernames,
        inferenceEndpoint: endpoint, mintProviderKey: flagshipMint },
      { request: claim, signature: bytesToHex(sig) },
    );
    expect(r.status).toBe(200);
    const body = r.body as Record<string, unknown>;
    expect(body.baseUrl).toBeUndefined();
    expect(body.source).toBeUndefined();
  });
});

describe("/api/llm-promo/issue — demo cap (#85)", () => {
  const NOW = 1_700_000_000_000;
  async function seedDemo(usernames: InMemoryUsernameStorage, irk: Keypair) {
    await seed(usernames, "alice", irk);
    await usernames.setDemo("alice", true);
  }

  it("denies a demo claim when no ledger dep is wired (fail closed)", async () => {
    const usernames = new InMemoryUsernameStorage();
    const irk = makeIrk(); await seedDemo(usernames, irk);
    const claim = makeRequest({ issuedAt: NOW });
    const sig = signLlmPromoIssue(claim, irk);
    const r = await handleLlmPromoIssue(
      { llmPromo: new InMemoryLlmPromoStorage(), tiers: new InMemoryTierStorage(), usernames, mintProviderKey: stubMint, now: () => NOW },
      { request: claim, signature: bytesToHex(sig) },
    );
    expect(r.status).toBe(403);
    expect((r.body as { error: string }).error).toBe("demo LLM disabled");
  });

  it("accrues the per-issue grant and hard-stops at the rolling cap", async () => {
    const usernames = new InMemoryUsernameStorage();
    const demoLlmLedger = new InMemoryDemoLlmLedgerStorage();
    const irk = makeIrk(); await seedDemo(usernames, irk);
    // free-tier grant per issue = 1000 in + 500 out = 1500. cap 2000 ⇒
    // first issue (used 0 + 1500) ok; second (1500 + 1500 > 2000) blocked.
    const deps = {
      llmPromo: new InMemoryLlmPromoStorage(),
      tiers: new InMemoryTierStorage(),
      usernames,
      demoLlmLedger,
      demoLlmTokenCap: 2000,
      mintProviderKey: stubMint,
      now: () => NOW,
    };
    const claim = makeRequest({ issuedAt: NOW });
    const sig = signLlmPromoIssue(claim, irk);
    const first = await handleLlmPromoIssue(deps, { request: claim, signature: bytesToHex(sig) });
    expect(first.status).toBe(200);
    expect(await demoLlmLedger.sumSince("alice", 0)).toBe(1500);
    const second = await handleLlmPromoIssue(deps, { request: claim, signature: bytesToHex(sig) });
    expect(second.status).toBe(429);
    const body = second.body as { error: string; demo: boolean; usedTokens: number; capTokens: number; windowMs: number };
    expect(body.error).toBe("demo quota reached");
    expect(body.demo).toBe(true);
    expect(body.usedTokens).toBe(1500);
    expect(body.capTokens).toBe(2000);
    expect(body.windowMs).toBe(24 * 60 * 60_000);
  });

  it("only counts grants inside the rolling window", async () => {
    const usernames = new InMemoryUsernameStorage();
    const demoLlmLedger = new InMemoryDemoLlmLedgerStorage();
    const irk = makeIrk(); await seedDemo(usernames, irk);
    // An old grant of 9999 tokens, 5s before NOW, with a 1s window ⇒
    // excluded from sumSince ⇒ a fresh 1500 issue stays under cap 2000.
    await demoLlmLedger.append("alice", NOW - 5000, 9999, 0);
    const claim = makeRequest({ issuedAt: NOW });
    const sig = signLlmPromoIssue(claim, irk);
    const r = await handleLlmPromoIssue(
      { llmPromo: new InMemoryLlmPromoStorage(), tiers: new InMemoryTierStorage(), usernames, demoLlmLedger, demoLlmTokenCap: 2000, demoLlmWindowMs: 1000, mintProviderKey: stubMint, now: () => NOW },
      { request: claim, signature: bytesToHex(sig) },
    );
    expect(r.status).toBe(200);
  });

  it("never touches the ledger for a non-demo user", async () => {
    const usernames = new InMemoryUsernameStorage();
    const demoLlmLedger = new InMemoryDemoLlmLedgerStorage();
    const irk = makeIrk(); await seed(usernames, "alice", irk); // not demo
    const claim = makeRequest({ issuedAt: NOW });
    const sig = signLlmPromoIssue(claim, irk);
    const r = await handleLlmPromoIssue(
      { llmPromo: new InMemoryLlmPromoStorage(), tiers: new InMemoryTierStorage(), usernames, demoLlmLedger, demoLlmTokenCap: 1, mintProviderKey: stubMint, now: () => NOW },
      { request: claim, signature: bytesToHex(sig) },
    );
    expect(r.status).toBe(200); // cap of 1 would block a demo user; ignored here
    expect(await demoLlmLedger.sumSince("alice", 0)).toBe(0);
  });
});

describe("/api/llm-promo/usage — metering webhook (model b)", () => {
  const SECRET = "shim-secret";
  async function tokenFor(username: string): Promise<string> {
    return mintScopedInferenceToken(
      { username, keyId: "fp-x", iat: Date.now(), exp: Date.now() + 3_600_000, dailyInputTokenCap: 100_000, dailyOutputTokenCap: 100_000 },
      SECRET,
    );
  }
  const verifyToken = async (token: string) => {
    const v = await verifyScopedInferenceToken(token, SECRET);
    return v.ok ? { ok: true as const, username: v.claims.username } : { ok: false as const };
  };

  it("records TRUE token usage against the token's account WITHOUT bumping call counts", async () => {
    const llmPromo = new InMemoryLlmPromoStorage();
    const token = await tokenFor("alice");
    const r = await handleLlmPromoUsage({ llmPromo, verifyToken }, { token, inputTokens: 1234, outputTokens: 567 });
    expect(r.status).toBe(200);
    const today = Math.floor(Date.now() / 86_400_000);
    const daily = await llmPromo.getDaily("alice", today);
    expect(daily?.dailyInputTokens).toBe(1234);
    expect(daily?.dailyOutputTokens).toBe(567);
    expect(daily?.dailyCount).toBe(0); // a usage report is NOT a new issuance
    const life = await llmPromo.getLifetime("alice");
    expect(life?.lifetimeInputTokens).toBe(1234);
    expect(life?.lifetimeCount).toBe(0);
  });

  it("rejects a report with an invalid/forged token", async () => {
    const llmPromo = new InMemoryLlmPromoStorage();
    const bad = await mintScopedInferenceToken(
      { username: "alice", keyId: "x", iat: Date.now(), exp: Date.now() + 1000, dailyInputTokenCap: 1, dailyOutputTokenCap: 1 },
      "WRONG-SECRET",
    );
    const r = await handleLlmPromoUsage({ llmPromo, verifyToken }, { token: bad, inputTokens: 10, outputTokens: 10 });
    expect(r.status).toBe(403);
  });

  it("rejects a malformed report", async () => {
    const llmPromo = new InMemoryLlmPromoStorage();
    const token = await tokenFor("alice");
    expect((await handleLlmPromoUsage({ llmPromo, verifyToken }, { token, inputTokens: -1, outputTokens: 0 })).status).toBe(400);
    expect((await handleLlmPromoUsage({ llmPromo, verifyToken }, { inputTokens: 1, outputTokens: 1 })).status).toBe(400);
  });
});

describe("/api/llm-promo/status", () => {
  it("returns the per-tier caps + current usage", async () => {
    const usernames = new InMemoryUsernameStorage();
    const llmPromo = new InMemoryLlmPromoStorage();
    const tiers = new InMemoryTierStorage();
    const irk = makeIrk(); await seed(usernames, "alice", irk);
    const today = Math.floor(Date.now() / 86_400_000);
    await llmPromo.bumpDaily("alice", today, 100, 50);
    const r = await handleLlmPromoStatus(
      { llmPromo, tiers, usernames, mintProviderKey: stubMint },
      "alice",
    );
    expect(r.status).toBe(200);
    const body = r.body as {
      tier: string;
      daily: { used: number; cap: number };
      lifetime: { used: number; cap: number };
    };
    expect(body.tier).toBe("free");
    expect(body.daily.used).toBe(1);
    expect(body.daily.cap).toBe(50);
    expect(body.lifetime.cap).toBe(200);
  });
});

describe("/api/llm-promo — ai-tokens through the metering core", () => {
  const SECRET = "shim-secret";
  const FREE_TOKENS = METER_RESOURCES["ai-tokens"].plans.free.allowance;
  const verifyToken = async (token: string) => {
    const v = await verifyScopedInferenceToken(token, SECRET);
    return v.ok ? { ok: true as const, username: v.claims.username } : { ok: false as const };
  };
  async function tokenFor(username: string): Promise<string> {
    return mintScopedInferenceToken(
      { username, keyId: "fp-x", iat: Date.now(), exp: Date.now() + 3_600_000, dailyInputTokenCap: 100_000, dailyOutputTokenCap: 100_000 },
      SECRET,
    );
  }
  async function world(rights?: import("@flagship/storage").RightsPolicyStorage) {
    const usernames = new InMemoryUsernameStorage();
    const irk = makeIrk(); await seed(usernames, "alice", irk);
    const llmPromo = new InMemoryLlmPromoStorage();
    const tiers = new InMemoryTierStorage();
    const meter = new InMemoryMeterStorage();
    let mints = 0;
    const mintProviderKey = async (args: { provider: string; expiresAt: number }) => {
      mints++;
      return stubMint(args);
    };
    const issue = async () => {
      const claim = makeRequest();
      return handleLlmPromoIssue(
        { llmPromo, tiers, usernames, meter, mintProviderKey, ...(rights ? { rights } : {}) },
        { request: claim, signature: bytesToHex(signLlmPromoIssue(claim, irk)) },
      );
    };
    return { usernames, llmPromo, tiers, meter, issue, mints: () => mints };
  }
  const month = () => meterPeriodKey("month", Date.now());

  it("usage records input + output as ai-tokens and replies with the allowance", async () => {
    const { llmPromo, tiers, meter } = await world();
    const token = await tokenFor("alice");
    const r = await handleLlmPromoUsage({ llmPromo, verifyToken, meter, tiers }, { token, inputTokens: 1200, outputTokens: 300 });
    expect(r.status).toBe(200);
    expect((await meter.get("alice", "ai-tokens", month()))?.amount).toBe(1500);
    const body = r.body as { aiTokens: { used: number; allowance: number; remaining: number; action: string } };
    expect(body.aiTokens).toMatchObject({ used: 1500, allowance: FREE_TOKENS, remaining: FREE_TOKENS - 1500, action: "allow" });
    // The promo's own token columns still see the report.
    expect((await llmPromo.getLifetime("alice"))?.lifetimeInputTokens).toBe(1200);
  });

  it("usage without a meter dep keeps the old reply", async () => {
    const llmPromo = new InMemoryLlmPromoStorage();
    const r = await handleLlmPromoUsage({ llmPromo, verifyToken }, { token: await tokenFor("alice"), inputTokens: 1, outputTokens: 1 });
    expect(r.body).toEqual({ ok: true });
  });

  it("the allowance is the rights policy's ai.monthly-tokens: a published raise lets the next issue through", async () => {
    const { InMemoryRightsPolicyStorage } = await import("@flagship/storage");
    const { SEED_RIGHTS_POLICY, rightsPolicyDigest, rightsPolicyText } = await import("@flagship/protocol");
    const rights = new InMemoryRightsPolicyStorage({ policyJson: rightsPolicyText(SEED_RIGHTS_POLICY), digest: rightsPolicyDigest(SEED_RIGHTS_POLICY), activatesAt: 0, publishedAt: 0, publishedBy: "seed", note: "", reactivates: null });
    const { llmPromo, tiers, meter, issue } = await world(rights);
    await meter.add("alice", "ai-tokens", month(), FREE_TOKENS, Date.now());
    expect((await issue()).status).toBe(429);
    const p = JSON.parse(JSON.stringify(SEED_RIGHTS_POLICY));
    p.plans.free["ai.monthly-tokens"] = FREE_TOKENS * 2;
    const { publishRightsPolicy } = await import("../src/index.js");
    expect((await publishRightsPolicy(rights, { prevRevision: 1, policy: p, publishedBy: "ops", maxAheadDays: 35 }, Date.now())).ok).toBe(true);
    expect((await issue()).status).toBe(200);
    const token = await tokenFor("alice");
    const r = await handleLlmPromoUsage({ llmPromo, verifyToken, meter, tiers, rights }, { token, inputTokens: 1, outputTokens: 0 });
    expect((r.body as { aiTokens: { allowance: number } }).aiTokens.allowance).toBe(FREE_TOKENS * 2);
  });

  it("issues while tokens remain", async () => {
    const { meter, issue } = await world();
    await meter.add("alice", "ai-tokens", month(), FREE_TOKENS - 1, Date.now());
    expect((await issue()).status).toBe(200);
  });

  it("stops issuing once the reported tokens use up the allowance, without minting or counting a call", async () => {
    const { llmPromo, tiers, meter, issue, mints } = await world();
    const token = await tokenFor("alice");
    const r = await handleLlmPromoUsage({ llmPromo, verifyToken, meter, tiers }, { token, inputTokens: FREE_TOKENS, outputTokens: 0 });
    expect((r.body as { aiTokens: { action: string } }).aiTokens.action).toBe("stop");

    const denied = await issue();
    expect(denied.status).toBe(429);
    const body = denied.body as { error: string; aiTokens: { remaining: number; resetsAt: number } };
    expect(body.error).toContain("AI token allowance");
    expect(body.aiTokens.remaining).toBe(0);
    expect(body.aiTokens.resetsAt).toBeGreaterThan(Date.now());
    expect(mints()).toBe(0);
    const today = Math.floor(Date.now() / 86_400_000);
    expect((await llmPromo.getDaily("alice", today))?.dailyCount ?? 0).toBe(0);
  });

  it("the per-call caps still apply under the token allowance", async () => {
    const { llmPromo, issue } = await world();
    const today = Math.floor(Date.now() / 86_400_000);
    for (let i = 0; i < 50; i++) await llmPromo.bumpDaily("alice", today, 1, 1);
    const r = await issue();
    expect(r.status).toBe(429);
    expect((r.body as { error: string }).error).toBe("daily promo cap reached");
  });

  it("status reports the ai-tokens allowance", async () => {
    const { usernames, llmPromo, tiers, meter } = await world();
    await meter.add("alice", "ai-tokens", month(), 42, Date.now());
    const r = await handleLlmPromoStatus({ llmPromo, tiers, usernames, meter, mintProviderKey: stubMint }, "alice");
    const body = r.body as { aiTokens: { used: number; allowance: number } };
    expect(body.aiTokens).toMatchObject({ used: 42, allowance: FREE_TOKENS });
  });
});
