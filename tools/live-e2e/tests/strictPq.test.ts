// The strict-pq group's `.com` half (lib/strictPqFlow.ts), offline against the real Worker on a real D1 schema: a real
// account (claimed with an admin root pinned, its admin device granted), the software passkey's recovery record, the
// roots bound, every grant's companion, then the default strict change on the device's own scope (a box's scope needs
// a registered box: live only), a classical-only change refused, leaving strict.
import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import { deriveAccountDeviceKeySeed, signClaimUsername, signDeviceCapabilityGrant, type DeviceCapabilityGrant } from "@flagship/protocol";
import { route, type RouteEnv } from "../../../apps/com/src/route.js";
import { createSqliteD1 } from "../../../packages/storage/tests/support/sqliteD1.js";
import { memoryRateLimits } from "../../../apps/com/test/rateLimitFakes.js";
import { strictPqFlow } from "../lib/strictPqFlow.js";
import { RELEASE_05_GROUPS } from "../groups/release05/index.js";
import { GROUPS } from "../groups/index.js";
import { strictPq } from "../groups/release05/strictPq.js";

const APEX = "gym.flagshipserver.com";
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const kp = (seed: Uint8Array) => ({ privateKey: seed, publicKey: ed25519.getPublicKey(seed) });
const DEVICE_ID = `${"0".repeat(31)}1`;

describe("strict by default on .com (the strict-pq gym group's account half)", () => {
  it("readiness, the default strict change hybrid by the admin root, classical refused, leaving strict", async () => {
    const env = {
      SERVICES_BASE_URL: "https://gym.flagship.services",
      CONTROL_APEX: APEX,
      ASSETS: { fetch: async () => new Response("asset") },
      DB: createSqliteD1() as never,
      RATE_LIMITS: memoryRateLimits().ns,
      ACCOUNT_READ_TOKEN_SECRET: "k".repeat(64),
    } as unknown as RouteEnv;
    const f = (async (input: string | URL, init?: RequestInit) => route(new Request(String(input), init), env)) as typeof fetch;
    const sug = await f(`https://${APEX}/api/username/suggest`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ deviceKey: hex(randomBytes(32)) }) });
    const username = ((await sug.json()) as { name: string }).name;
    const umk = new Uint8Array(randomBytes(32));
    const irk = kp(new Uint8Array(randomBytes(32)));
    const aid = kp(new Uint8Array(randomBytes(32)));
    const root = kp(new Uint8Array(randomBytes(32)));
    const device = kp(deriveAccountDeviceKeySeed(umk, username, DEVICE_ID));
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
    const ct = await claim.text(); if (claim.status !== 200) throw new Error(`claim ${claim.status} ${ct}`);
    const g: DeviceCapabilityGrant = { grantId: randomBytes(16).toString("hex"), username, deviceId: DEVICE_ID, devicePubKey: device.publicKey, scopes: ["admin", "view-directory", "browse"] as DeviceCapabilityGrant["scopes"], issuedAt, expiresAt: issuedAt + 7 * 86_400_000 };
    const grant = await f(`https://${APEX}/api/users/${username}/device-grants`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ grant: { ...g, devicePubKey: hex(device.publicKey) }, signature: hex(signDeviceCapabilityGrant(g, root)) }),
    });
    const gt = await grant.text(); if (grant.status !== 200) throw new Error(gt);
    // A real account reads with its account key's read token.
    const { accountReadHeadersVia } = await import("../lib/strictPqTestSupport.js");
    const flow = strictPqFlow({ control: `https://${APEX}`, controlApex: APEX, username, irkSeed: irk.privateKey, adminRootSeed: root.privateKey, fetchImpl: f, readHeaders: () => accountReadHeadersVia(f, APEX, username, irk) });
    const scope = { kind: "device" as const, id: DEVICE_ID };

    expect(await flow.recoveryWithPasskey()).toMatch(/^generation 1, passkey .* kept$/);
    expect(await flow.bindRoots()).toBe("admin root and account key bound");
    await flow.bindDevice(DEVICE_ID, device.privateKey);
    expect(await flow.companions()).toBe("1 companion(s) added over 1 grant(s)");
    expect(await flow.companions()).toBe("0 companion(s) added over 1 grant(s)");
    expect((await flow.state(scope)).evidence.recoveryChecked).toBe(true);
    expect(await flow.classicalRefused(scope, [])).toMatch(/^classical-only 403/);
    expect(await flow.goStrict(scope, [])).toMatch(/^strict at generation 1/);
    expect(await flow.leaveStrict(scope, [])).toMatch(/^classical-only leave 403; the hybrid leave taken \(generation 2/);
    await expect(flow.goStrict(scope, [])).rejects.toThrow(/not eligible for the default/);
  });

  it("is registered once, late, on home only", () => {
    expect(RELEASE_05_GROUPS).toContain(strictPq);
    expect(GROUPS.filter((g) => g.name === "strict-pq")).toHaveLength(1);
    expect(strictPq.needs).toEqual(["A1"]);
    expect(strictPq.parallel).toBe(false);
  });
});
