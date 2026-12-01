// The key-rotation group's `.com` half (lib/keyRotationFlow.ts), offline against the real Worker on a real D1 schema:
// the admin key's escrow request (passkey proof, veto, a new request, early release refused, cancel), then the hop
// built by the webapp's rotator, the kept phone following, the lost device cut out.
import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import { signClaimUsername } from "@flagship/protocol";
import { route, type RouteEnv } from "../../../apps/com/src/route.js";
import { createSqliteD1 } from "../../../packages/storage/tests/support/sqliteD1.js";
import { memoryRateLimits } from "../../../apps/com/test/rateLimitFakes.js";
import { keyRotationFlow } from "../lib/keyRotationFlow.js";
import { accountReadHeadersVia } from "../lib/strictPqTestSupport.js";
import { RELEASE_05_GROUPS } from "../groups/release05/index.js";
import { GROUPS } from "../groups/index.js";
import { keyRotation } from "../groups/release05/keyRotation.js";

const APEX = "gym.flagshipserver.com";
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const kp = (seed: Uint8Array) => ({ privateKey: seed, publicKey: ed25519.getPublicKey(seed) });

describe("account key rotation on .com (the key-rotation gym group's account half)", () => {
  it("escrow request/veto/cancel, then the hop, the kept phone follows, the lost device is cut out", async () => {
    const env = {
      SERVICES_BASE_URL: "https://gym.flagship.services",
      CONTROL_APEX: APEX,
      ASSETS: { fetch: async () => new Response("asset") },
      DB: createSqliteD1() as never,
      RATE_LIMITS: memoryRateLimits().ns,
      ACCOUNT_READ_TOKEN_SECRET: "k".repeat(64),
      FLAGSHIP_RECOVERY_PROOF_SECRET: "p".repeat(64),
      RATE_LIMIT_SCALE: "10", // as the gym Worker runs
    } as unknown as RouteEnv;
    const f = (async (input: string | URL, init?: RequestInit) => route(new Request(String(input), init), env)) as typeof fetch;
    const sug = await f(`https://${APEX}/api/username/suggest`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ deviceKey: hex(randomBytes(32)) }) });
    const username = ((await sug.json()) as { name: string }).name;
    const irk = kp(new Uint8Array(randomBytes(32)));
    const aid = kp(new Uint8Array(randomBytes(32)));
    const root = kp(new Uint8Array(randomBytes(32)));
    const issuedAt = Date.now();
    const claim = await f(`https://${APEX}/api/username/claim`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        request: { username, irkPub: hex(irk.publicKey), issuedAt },
        signature: hex(signClaimUsername({ username, irkPub: irk.publicKey, aidPub: aid.publicKey, adminRootPub: root.publicKey, issuedAt }, irk)),
        adminRootPub: hex(root.publicKey),
        aidPub: hex(aid.publicKey),
      }),
    });
    expect(claim.status).toBe(200);
    const flow = keyRotationFlow({ control: `https://${APEX}`, controlApex: APEX, username, umk: new Uint8Array(randomBytes(32)), irk, aid, adminRoot: root, fetchImpl: f, readHeaders: (k) => accountReadHeadersVia(f, APEX, username, k) });
    expect(await flow.addDevices()).toBe("three devices granted");
    expect(await flow.adminRootRecovery()).toMatch(/^no proof 401; requested \(waits 72 h\); vetoed, the same key 429; a new request waiting, release early 4\d\d; cancelled/);
    expect(await flow.rotate()).toMatch(/^epoch 0 → 1, 2 kept, 1 removed; the replay applied:false$/);
    expect(await flow.keptFollows()).toMatch(/^1 delivery\(ies\); opened the new account key; acknowledged epoch 1$/);
    expect(await flow.lostCutOut()).toMatch(/no live grant$/);
  });

  it("is registered once, late, on the real account's box", () => {
    expect(RELEASE_05_GROUPS).toContain(keyRotation);
    expect(GROUPS.filter((g) => g.name === "key-rotation")).toHaveLength(1);
    expect(keyRotation.parallel).toBe(false);
  });
});
