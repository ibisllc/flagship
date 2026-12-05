import { describe, expect, it } from "vitest";
import {
  checkRateLimit,
  endpointFor,
  extractUsernameHash,
  LIMITS,
  type RateLimitEnv,
} from "../../../apps/com/src/rateLimit.js";
import { memoryRateLimits } from "../../../apps/com/test/rateLimitFakes.js";

/**
 * A person's gated recovery download (pq-suites.md §32.7) is metered per account: 3 fetches per 15 minutes, the
 * challenge on its own budget, and the code check on the code budget. Uses the real rateLimit.ts module against an
 * in-process binding stub.
 */

const ACCOUNT = "ab".repeat(16);
const PERSON = "cd".repeat(16);

describe("rate-limit on the gated fetch", () => {
  /** Real rate-limit counters, held in memory. */
  function counters() {
    return memoryRateLimits().ns;
  }

  it("endpoint matcher classifies a person's fetch as recovery-by-username and the challenge on its own budget", () => {
    expect(endpointFor("POST", `/api/recovery/accounts/${ACCOUNT}/people/${PERSON}/fetch`)).toBe("recovery-by-username");
    expect(endpointFor("POST", `/api/recovery/accounts/${ACCOUNT}/people/${PERSON}/challenge`)).toBe("recovery-challenge");
    // The deleted v3 routes are under no budget.
    expect(endpointFor("POST", "/api/recovery/by-username/abc/fetch")).toBeNull();
    expect(endpointFor("POST", "/api/recovery")).toBeNull();
  });

  it("a person's code check spends the code budget (5 per 15 min per account); a begin rides the challenge budget", () => {
    expect(endpointFor("POST", `/api/accounts/${ACCOUNT}/recovery-totp`)).toBe("totp-verify");
    expect(endpointFor("POST", `/api/accounts/${ACCOUNT}/recovery-totp/begin`)).toBe("recovery-challenge");
    expect(extractUsernameHash(`/api/accounts/${ACCOUNT.toUpperCase()}/recovery-totp`)).toBe(ACCOUNT);
    expect(LIMITS["totp-verify"].find((l) => l.axis === "usernameHash")).toMatchObject({ limit: 5, windowSec: 900 });
  });

  it("the per-account key is the account id for both the fetch and the challenge", () => {
    expect(extractUsernameHash(`/api/recovery/accounts/${ACCOUNT}/people/${PERSON}/fetch`)).toBe(ACCOUNT);
    expect(extractUsernameHash(`/api/recovery/accounts/${ACCOUNT}/people/${PERSON}/challenge`)).toBe(ACCOUNT);
  });

  it("matches OWASP guidance: 3-per-15min per usernameHash", () => {
    const axes = LIMITS["recovery-by-username"];
    const usernameAxis = axes.find((a) => a.axis === "usernameHash");
    expect(usernameAxis).toBeDefined();
    expect(usernameAxis!.limit).toBe(3);
    expect(usernameAxis!.windowSec).toBe(900); // 15 min
  });

  it("4th attempt within the window trips the username-hash axis", async () => {
    const env: RateLimitEnv = { RATE_LIMITS: counters() };
    const input = {
      endpoint: "recovery-by-username" as const,
      ip: "1.2.3.4",
      usernameHash: "abc123",
    };
    for (let i = 0; i < 3; i++) {
      const r = await checkRateLimit(env, input);
      expect(r.limited).toBe(false);
    }
    const fourth = await checkRateLimit(env, input);
    expect(fourth.limited).toBe(true);
    if (fourth.limited) {
      // The per-IP axis (10/h) still has room; the per-usernameHash
      // axis (3 per 15 min) is what refuses the 4th.
      expect(fourth.axis).toBe("usernameHash");
    }
  });

  it("a different usernameHash gets its own budget (axes are per-key)", async () => {
    const env: RateLimitEnv = { RATE_LIMITS: counters() };
    // Burn alice's budget.
    for (let i = 0; i < 3; i++) {
      await checkRateLimit(env, {
        endpoint: "recovery-by-username",
        ip: "1.2.3.4",
        usernameHash: "alice",
      });
    }
    const aliceFourth = await checkRateLimit(env, {
      endpoint: "recovery-by-username",
      ip: "1.2.3.4",
      usernameHash: "alice",
    });
    expect(aliceFourth.limited).toBe(true);
    // Bob is unaffected — different usernameHash, fresh budget.
    const bobFirst = await checkRateLimit(env, {
      endpoint: "recovery-by-username",
      ip: "5.6.7.8",
      usernameHash: "bob",
    });
    expect(bobFirst.limited).toBe(false);
  });
});
