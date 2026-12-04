// The key-rotation group's `.com` half (lib/keyRotationFlow.ts), offline against the real Worker on a real D1 schema:
// the admin key's escrow request (passkey proof, veto, a new request, early release refused, cancel), then the hop
// built by the webapp's rotator, the kept phone following, the lost device cut out.
import { randomBytes } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import { accountKemPublicKey, deriveCGK, deriveSWK, openDiskDeposit, sealDiskDeposit, signClaimUsername, verifyAppAidRolloverSignatures, verifyShareMemberRolloverSignatures } from "@flagship/protocol";
import { checkRekey } from "../../../packages/server-daemon/src/serverRekeyConsumer.js";
import { appAidRolloverFor, appRolloverKeyPub, sendServerRekeys, shareRolloverFor, shareRolloverKeyPub, webappRekeyBuilders } from "../lib/rekeyClient.js";
import { route, type RouteEnv } from "../../../apps/com/src/route.js";
import { createSqliteD1 } from "../../../packages/storage/tests/support/sqliteD1.js";
import { memoryRateLimits } from "../../../apps/com/test/rateLimitFakes.js";
import { keyRotationFlow } from "../lib/keyRotationFlow.js";
import { accountReadHeadersVia } from "../lib/strictPqTestSupport.js";
import { boxKemFixture } from "../../../apps/web/tests/helpers/boxKemFixture.js";
import { RELEASE_05_GROUPS } from "../groups/release05/index.js";
import { GROUPS } from "../groups/index.js";
import { keyRotation } from "../groups/release05/keyRotation.js";

const APEX = "gym.flagshipserver.com";
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const kp = (seed: Uint8Array) => ({ privateKey: seed, publicKey: ed25519.getPublicKey(seed) });

afterEach(() => {
  vi.useRealTimers();
});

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
      FLAGSHIP_CA_PRIV_HEX: "33".repeat(32),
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
    const umk = new Uint8Array(randomBytes(32));
    const flow = keyRotationFlow({ control: `https://${APEX}`, controlApex: APEX, username, umk, irk, aid, adminRoot: root, fetchImpl: f, readHeaders: (k) => accountReadHeadersVia(f, APEX, username, k) });
    expect(await flow.addDevices()).toBe("three devices granted");
    expect(await flow.adminRootRecovery()).toMatch(/^no proof 401; requested \(waits 72 h\); vetoed, the same key 429; a new request waiting, release early 4\d\d; cancelled/);
    // Production's 3-day wait is longer than the group sits through: it SKIPs unless the gym Worker shortens it.
    await expect(flow.adminRootRelease({ maxWaitMs: 15 * 60_000 })).rejects.toMatchObject({ longWait: true });
    // The release itself, past the wait (the clock moved instead of waiting 3 days).
    vi.useFakeTimers({ toFake: ["Date"] });
    expect(await flow.adminRootRelease({ maxWaitMs: Infinity, waitUntil: async (t) => void vi.setSystemTime(t + 1_000) })).toMatch(/^waited 259200 s; released the escrowed admin root to the asking key; another key 4\d\d$/);
    vi.useRealTimers();
    expect(await flow.rotate()).toMatch(/^epoch 0 → 1, 2 kept, 1 removed; the replay applied:false$/);
    expect(await flow.keptFollows()).toMatch(/^1 delivery\(ies\); opened the new account key; acknowledged epoch 1$/);
    expect(await flow.lostCutOut()).toMatch(/no live grant$/);

    // The rollovers R sends to another account's box: the kept phone has each rollover key attested, and the moves
    // carry the old, new and rollover signatures a box checks first.
    const oldUmk = umk;
    const shareId = "ab".repeat(16);
    const host = "home.ga1x.gym.flagship.services";
    const att = await flow.attestRolloverKey(shareRolloverKeyPub(flow.newUmk!, host, shareId));
    expect(att.keyKind).toBe("rollover");
    const share = shareRolloverFor({ serverDomain: host, shareId, oldUmk, newUmk: flow.newUmk!, attestation: att });
    expect(share.rollover.rolloverKeyPubHex).toBe(att.keyPubHex);
    expect(verifyShareMemberRolloverSignatures(share)).toEqual({ ok: true });
    const zone = "ga1x.gym.flagship.services";
    const appRef = "ga1x--rollo";
    const aidAtt = await flow.attestRolloverKey(appRolloverKeyPub(flow.newUmk!, zone, appRef));
    const move = appAidRolloverFor({ accountZone: zone, appRef, oldUmk, newUmk: flow.newUmk!, attestation: aidAtt });
    expect(verifyAppAidRolloverSignatures(move)).toEqual({ ok: true });
    expect(move.rollover.oldAidPubHex).not.toBe(move.rollover.newAidPubHex);
  });

  it("the per-server re-keys a box takes: the disk copy sealed again, then CGK, SWK and the disk keyslot, each passing the box's own check", async () => {
    const C = await webappRekeyBuilders();
    const domain = "home.r1x.gym.flagship.services";
    const stkSeed = new Uint8Array(32).fill(5);
    const stkHex = hex(ed25519.getPublicKey(stkSeed));
    const fx = boxKemFixture(domain, stkSeed);
    const oldUmk = new Uint8Array(32).fill(1);
    const newUmk = new Uint8Array(32).fill(2);
    const root = kp(new Uint8Array(32).fill(3));
    const oldIrk = kp(new Uint8Array(32).fill(4));
    const newIrk = kp(new Uint8Array(32).fill(6));
    const diskKey = new Uint8Array(randomBytes(64));
    let sealedOnCom = hex(sealDiskDeposit({ accountKemPub: accountKemPublicKey(oldUmk), serverDomain: domain, diskKey, issuedAt: 1 }));
    const posted: Array<{ path: string; body: any }> = [];
    const com = fx.fetchFor(async (input: string | URL, init?: RequestInit) => {
      const path = new URL(String(input)).pathname;
      if (init?.method === "PUT" && path === "/api/accounts/r1x/account-kem") {
        posted.push({ path, body: JSON.parse(String(init.body)) });
        return new Response("{}", { status: 200 });
      }
      if (init?.method === "POST") {
        const body = JSON.parse(String(init.body));
        posted.push({ path, body });
        if (path.endsWith("/sealed-luks-key/rekey")) sealedOnCom = body.sealedKey;
        return new Response("{}", { status: 200 });
      }
      if (path.endsWith("/sealed-luks-key")) return new Response(JSON.stringify({ sealedKey: sealedOnCom }));
      return new Response("{}", { status: 404 });
    }) as typeof fetch;
    const out = await sendServerRekeys({ control: "https://gym.flagshipserver.com", username: "r1x", serverDomain: domain, stkHex, toEpoch: 1, oldUmk, newUmk, adminRootSeed: root.privateKey, oldIrkSeed: oldIrk.privateKey, newIrkSeed: newIrk.privateKey, families: ["cgk", "swk", "disk"], readHeaders: async () => ({}), fetchImpl: com });
    expect(out).toEqual({ sent: ["cgk", "swk", "disk"], diskCopy: "resealed" });
    // The new account key vouched for the new receive key first, and the copy on .com now opens with it only.
    expect(posted.find((p) => p.path.endsWith("/account-kem"))?.body.irkPubHex).toBe(hex(newIrk.publicKey));
    expect(hex(openDiskDeposit({ umkSeed: newUmk, serverDomain: domain, sealed: Buffer.from(sealedOnCom, "hex") }))).toBe(hex(diskKey));
    expect(() => openDiskDeposit({ umkSeed: oldUmk, serverDomain: domain, sealed: Buffer.from(sealedOnCom, "hex") })).toThrow();
    const carriers = posted.filter((p) => p.path.endsWith("/rekey-deposit")).map((p) => C.parseRekeyCarrier(p.body.deposit));
    const pin = { epoch: 1, irkPubHex: hex(newIrk.publicKey), aidPubHex: null, adminRootPubHex: hex(root.publicKey), laneConsumed: 1, lastDigestHex: null, updatedAt: Date.now(), rekeyDue: ["cgk", "swk", "disk"] };
    for (const c of carriers) expect(checkRekey(c, { serverDomain: domain, username: "r1x", pin, adminRootPub: root.publicKey, ownerIrkPub: newIrk.publicKey, pq: null })).toBe("ok");
    // Each carrier opens only at the box's receive key, under its own purpose (keyd's check).
    const K = await import(new URL("../../../apps/web/public/webapp/lib/boxKem.js", import.meta.url).href);
    const cgk = carriers.find((c: { kind: string }) => c.kind === "cgk-rekey");
    expect(hex(K.openAtBox({ kemSeed: fx.kemSeed, purpose: K.PURPOSE_CGK_REKEY_SEAL, serverDomain: domain, toEpoch: 1, sealed: Buffer.from(cgk.rekey.sealedHex, "hex") }))).toBe(hex(deriveCGK(newUmk)));
    const swk = carriers.find((c: { kind: string }) => c.kind === "swk-rekey");
    expect(hex(K.openAtBox({ kemSeed: fx.kemSeed, purpose: K.PURPOSE_SWK_REKEY_SEAL, serverDomain: domain, toEpoch: 1, sealed: Buffer.from(swk.rekey.sealedHex, "hex") }))).toBe(hex(deriveSWK({ seed: newUmk }, domain)));
    // A server with no disk copy on .com gets no disk re-key.
    const none = await sendServerRekeys({ control: "https://gym.flagshipserver.com", username: "r1x", serverDomain: domain, boxKemPubHex: hex(fx.kemPub), stkHex, toEpoch: 1, oldUmk, newUmk, adminRootSeed: root.privateKey, oldIrkSeed: oldIrk.privateKey, newIrkSeed: newIrk.privateKey, families: ["disk"], readHeaders: async () => ({}), fetchImpl: (async () => new Response("{}", { status: 404 })) as typeof fetch });
    expect(none).toEqual({ sent: [], diskCopy: "none" });
  });

  it("is registered once, late, on the real account's box", () => {
    expect(RELEASE_05_GROUPS).toContain(keyRotation);
    expect(GROUPS.filter((g) => g.name === "key-rotation")).toHaveLength(1);
    expect(keyRotation.parallel).toBe(false);
    expect(keyRotation.needs).toEqual(["R1", "A1"]);
  });
});
