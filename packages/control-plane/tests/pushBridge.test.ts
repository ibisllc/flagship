import { describe, expect, it } from "vitest";
import { base64UrlDecode, hybridSealKeygen, openPushPayload } from "@flagship/protocol";
import { apnsAlertFor, apnsLocalizedAlertFor, buildDeviceRemovedNotifier, buildPushForwarder, buildVoipPushSender, pushTargetForToken, secretRequestDisplayData } from "../src/pushBridge.js";

interface Captured {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string;
}

function fakeFetch(
  responses: Array<{ status: number; body: string }>,
): {
  f: (
    u: string,
    i?: { method?: string; headers?: Record<string, string>; body?: string },
  ) => Promise<{ ok: boolean; status: number; text: () => Promise<string>; json: () => Promise<unknown> }>;
  calls: Captured[];
} {
  let i = 0;
  const calls: Captured[] = [];
  const f: ReturnType<typeof fakeFetch>["f"] = async (url, init) => {
    calls.push({
      url,
      method: init?.method ?? "GET",
      headers: init?.headers ?? {},
      body: init?.body ?? "",
    });
    const r = responses[i++] ?? { status: 200, body: "{}" };
    return {
      ok: r.status >= 200 && r.status < 300,
      status: r.status,
      async text() { return r.body; },
      async json() { return JSON.parse(r.body); },
    };
  };
  return { f, calls };
}

// Real-shape ECDSA P-256 PKCS8 key for tests. Generated offline; this
// isn't real Apple credential material. APNs in tests never sees the
// signed JWT — the fake fetch swallows everything.
const APNS_TEST_KEY = `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgcVB2+bq/sRVh4a9z
XK+4vc8tAkTF5R7XlJLioNYePZehRANCAATxCC37T/vfvyrC9DWfgVwPQ21tFt1n
NCEaFHQPSliSCPNgeoIJnVCmBnBTHnJB70P222WNXY/q0LCdmx/jxPfr
-----END PRIVATE KEY-----`;

describe("buildPushForwarder — APNs", () => {
  it("mints a JWT, sends a notification with sealed payload, returns sent=1", async () => {
    const { f, calls } = fakeFetch([{ status: 200, body: "" }]);
    const forward = buildPushForwarder({
      apns: {
        keyId: "ABC1234567",
        teamId: "TEAM123456",
        privateKeyPem: APNS_TEST_KEY,
        bundleId: "com.flagship.app",
      },
      fetchImpl: f,
      now: () => 1_700_000_000_000,
    });
    const r = await forward({
      targets: [{ tokenId: "tok1", platform: "apns", providerToken: "ABCDEF1234" }],
      category: "cert-alert",
      sealedPayloadHex: "deadbeef",
    });
    expect(r.ok).toBe(true);
    expect(r.sent).toBe(1);
    expect(r.failed).toBe(0);
    const c = calls[0]!;
    expect(c.url).toBe("https://api.push.apple.com/3/device/ABCDEF1234");
    expect(c.headers["authorization"]).toMatch(/^bearer ey/);
    expect(c.headers["apns-topic"]).toBe("com.flagship.app");
    const body = JSON.parse(c.body);
    expect(body.aps.category).toBe("cert-alert");
    expect(body["flagship-sealed"]).toBe("deadbeef");
    // iOS shows nothing for a closed app without aps.alert.
    expect(body.aps.alert).toEqual({ title: "Flagship", body: "One of your servers needs your attention.", "loc-key": "One of your servers needs your attention." });
  });

  it("opens the provider seal only for the registered recipient without exposing its fields", async () => {
    const seed = new Uint8Array(32).fill(7);
    const tokenId = "ab".repeat(16);
    const upgraded = {
      tokenId,
      username: "fixture",
      deviceId: "af".repeat(32),
      platform: "apns" as const,
      providerToken: "UPGRADED",
      pushX25519PubHex: Buffer.from(hybridSealKeygen(seed).publicKey).toString("hex"),
      registrationSignatureHex: "",
      registeredAt: 1,
      lastSeenAt: 1,
    };
    const legacy = { ...upgraded, deviceId: "af".repeat(16), tokenId: "cd".repeat(16), providerToken: "LEGACY" };
    const browser = { ...upgraded, platform: "webpush" as const };
    const { f, calls } = fakeFetch([]);
    const forward = buildPushForwarder({
      apns: { keyId: "ABC1234567", teamId: "TEAM123456", privateKeyPem: APNS_TEST_KEY, bundleId: "com.flagship.app" },
      fetchImpl: f,
      now: () => 1_700_000_000_000,
    });
    const displayData = { kind: "device-removed", deepLink: "https://example.test/app" };
    expect(pushTargetForToken(browser).pushSealKeyHex).toBeUndefined();
    expect(await forward({
      targets: [upgraded, legacy].map(pushTargetForToken),
      category: "device-removed",
      sealedPayloadHex: "deadbeef",
      displayData,
    })).toEqual({ ok: true, sent: 2, failed: 0 });
    const body = JSON.parse(calls.find((c) => c.url.endsWith("/UPGRADED"))!.body);
    expect(body.aps.category).toBe("flagship-wake");
    expect(body.aps["content-available"]).toBe(1);
    expect(body["flagship-sealed"]).toBe("deadbeef");
    expect(body.kind).toBeUndefined();
    expect(body.deepLink).toBeUndefined();
    const envelope = base64UrlDecode(body.sealedPush)!;
    expect(JSON.parse(new TextDecoder().decode(openPushPayload(seed, tokenId, envelope).payload))).toEqual({
      ...displayData,
      category: "device-removed",
    });
    expect(() => openPushPayload(seed, legacy.tokenId, envelope)).toThrow();
    expect(JSON.parse(calls.find((c) => c.url.endsWith("/LEGACY"))!.body)).toMatchObject(displayData);

    calls.length = 0;
    expect(await forward({
      targets: [pushTargetForToken(upgraded)],
      category: "device-removed",
      sealedPayloadHex: "",
      displayData: { privateField: "a".repeat(5000) },
    })).toEqual({ ok: false, sent: 0, failed: 1 });
    expect(calls).toHaveLength(0);
  });

  it("wakes a removed device content-free: a fixed alert, a background wake on APNs, a data-only FCM message", async () => {
    const { f, calls } = fakeFetch([{ status: 200, body: "" }, { status: 200, body: JSON.stringify({ access_token: "t", expires_in: 3600 }) }, { status: 200, body: "{}" }]);
    const forward = buildPushForwarder({
      apns: { keyId: "ABC1234567", teamId: "TEAM123456", privateKeyPem: APNS_TEST_KEY, bundleId: "com.flagship.app" },
      fetchImpl: f,
      now: () => 1_700_000_000_000,
    });
    await buildDeviceRemovedNotifier(forward)([{ tokenId: "tok1", platform: "apns", providerToken: "ABCDEF1234" }]);
    const body = JSON.parse(calls[0]!.body);
    expect(body.aps.category).toBe("device-removed");
    expect(body.aps["content-available"]).toBe(1);
    expect(body.aps.alert).toEqual({
      title: "Flagship",
      body: "This device was removed from your Flagship account.",
      "loc-key": "This device was removed from your Flagship account.",
    });
    expect(body.kind).toBe("device-removed");
    expect(body["flagship-sealed"]).toBe("");
    // Other categories are not background wakes.
    const plain = fakeFetch([{ status: 200, body: "" }]);
    await buildPushForwarder({
      apns: { keyId: "ABC1234567", teamId: "TEAM123456", privateKeyPem: APNS_TEST_KEY, bundleId: "com.flagship.app" },
      fetchImpl: plain.f,
    })({ targets: [{ tokenId: "t", platform: "apns", providerToken: "X" }], category: "cert-alert", sealedPayloadHex: "" });
    expect(JSON.parse(plain.calls[0]!.body).aps["content-available"]).toBeUndefined();
  });

  it("gives every category a fixed alert that names no server, app or host", () => {
    expect(apnsAlertFor("app-access")).toEqual({ title: "Flagship", body: "One of your apps wants to reach the internet." });
    // the phone localises it: loc-key is the English sentence, a key the app's catalog carries
    expect(apnsLocalizedAlertFor("app-access")["loc-key"]).toBe("One of your apps wants to reach the internet.");
    expect(apnsAlertFor("some-future-category")).toEqual({ title: "Flagship", body: "Open Flagship to see what's new." });
    expect(apnsAlertFor("secret-request")).toEqual({ title: "Flagship", body: "A server is waiting for your approval." });
    expect(apnsAlertFor("account-key-rotated")).toEqual({
      title: "Flagship",
      body: "Your account key was changed. Open Flagship to keep using this device.",
    });
    expect(apnsAlertFor("secret-request", "share-start-up")).toEqual({
      title: "Flagship",
      body: "A server shared with you is asking you to unlock it.",
    });
  });

  it("calls fetch as a plain function (Workers' fetch throws Illegal invocation as a method)", async () => {
    const { f } = fakeFetch([{ status: 200, body: "" }]);
    const strict = function (this: unknown, u: string, i?: Parameters<typeof f>[1]) {
      if (this !== undefined && this !== globalThis) throw new TypeError("Illegal invocation");
      return f(u, i);
    };
    const forward = buildPushForwarder({
      apns: { keyId: "ABC1234567", teamId: "TEAM123456", privateKeyPem: APNS_TEST_KEY, bundleId: "com.flagship.app" },
      fetchImpl: strict,
      now: () => 1_700_000_000_000,
    });
    const r = await forward({ targets: [{ tokenId: "tok1", platform: "apns", providerToken: "ABCDEF1234" }], category: "cert-alert", sealedPayloadHex: "deadbeef" });
    expect(r.sent).toBe(1);
  });

  it("puts a secret-request's kind and approvals link at the top level of the APNs body", async () => {
    const { f, calls } = fakeFetch([{ status: 200, body: "" }]);
    const forward = buildPushForwarder({
      apns: { keyId: "K", teamId: "T", privateKeyPem: APNS_TEST_KEY, bundleId: "com.flagship.app" },
      fetchImpl: f,
      now: () => 1_700_000_000_000,
    });
    await forward({
      targets: [{ tokenId: "tok1", platform: "apns", providerToken: "ABC" }],
      category: "secret-request",
      sealedPayloadHex: "",
      displayData: secretRequestDisplayData("gym.flagshipserver.com"),
    });
    const body = JSON.parse(calls[0]!.body);
    expect(body.kind).toBe("secret-request");
    expect(body.deepLink).toBe("https://gym.flagshipserver.com/app/secret-requests");
    expect(body.aps.category).toBe("secret-request");
    expect(Object.keys(body).sort()).toEqual(["aps", "deepLink", "flagship-sealed", "kind"]);
  });

  it("counts a non-200 response as failed; returns ok=false when nothing sent", async () => {
    const { f } = fakeFetch([{ status: 410, body: "BadDeviceToken" }]);
    const forward = buildPushForwarder({
      apns: {
        keyId: "ABC1234567",
        teamId: "TEAM123456",
        privateKeyPem: APNS_TEST_KEY,
        bundleId: "com.flagship.app",
      },
      fetchImpl: f,
      now: () => 1_700_000_000_000,
    });
    const r = await forward({
      targets: [{ tokenId: "tok1", platform: "apns", providerToken: "X" }],
      category: "x",
      sealedPayloadHex: "00",
    });
    expect(r.ok).toBe(false);
    expect(r.failed).toBe(1);
    expect(r.sent).toBe(0);
  });

  it("counts unconfigured-platform targets as failed and skips them", async () => {
    const { f, calls } = fakeFetch([]);
    const forward = buildPushForwarder({ fetchImpl: f });
    const r = await forward({
      targets: [
        { tokenId: "tok1", platform: "apns", providerToken: "X" },
        { tokenId: "tok2", platform: "fcm", providerToken: "Y" },
      ],
      category: "x",
      sealedPayloadHex: "00",
    });
    expect(r.ok).toBe(false);
    expect(r.sent).toBe(0);
    expect(r.failed).toBe(2);
    expect(calls.length).toBe(0);
  });

  it("at-least-one-success returns ok=true even with mixed outcomes", async () => {
    const { f } = fakeFetch([
      { status: 200, body: "" },
      { status: 410, body: "fail" },
    ]);
    const forward = buildPushForwarder({
      apns: {
        keyId: "ABC1234567",
        teamId: "TEAM123456",
        privateKeyPem: APNS_TEST_KEY,
        bundleId: "com.flagship.app",
      },
      fetchImpl: f,
      now: () => 1_700_000_000_000,
    });
    const r = await forward({
      targets: [
        { tokenId: "a", platform: "apns", providerToken: "A" },
        { tokenId: "b", platform: "apns", providerToken: "B" },
      ],
      category: "x",
      sealedPayloadHex: "00",
    });
    expect(r.ok).toBe(true);
    expect(r.sent).toBe(1);
    expect(r.failed).toBe(1);
  });

  it("reuses a JWT across consecutive sends (token cache)", async () => {
    const { f, calls } = fakeFetch([
      { status: 200, body: "" },
      { status: 200, body: "" },
    ]);
    const forward = buildPushForwarder({
      apns: {
        keyId: "ABC1234567",
        teamId: "TEAM123456",
        privateKeyPem: APNS_TEST_KEY,
        bundleId: "com.flagship.app",
      },
      fetchImpl: f,
      now: () => 1_700_000_000_000,
    });
    await forward({
      targets: [{ tokenId: "a", platform: "apns", providerToken: "A" }],
      category: "x",
      sealedPayloadHex: "00",
    });
    await forward({
      targets: [{ tokenId: "b", platform: "apns", providerToken: "B" }],
      category: "x",
      sealedPayloadHex: "00",
    });
    expect(calls[0]!.headers["authorization"]).toBe(calls[1]!.headers["authorization"]);
  });

  it("refreshes the JWT after the cache TTL", async () => {
    const { f, calls } = fakeFetch([
      { status: 200, body: "" },
      { status: 200, body: "" },
    ]);
    let now = 1_700_000_000_000;
    const forward = buildPushForwarder({
      apns: {
        keyId: "ABC1234567",
        teamId: "TEAM123456",
        privateKeyPem: APNS_TEST_KEY,
        bundleId: "com.flagship.app",
      },
      fetchImpl: f,
      now: () => now,
    });
    await forward({
      targets: [{ tokenId: "a", platform: "apns", providerToken: "A" }],
      category: "x",
      sealedPayloadHex: "00",
    });
    // Advance well past the 50-min TTL.
    now += 51 * 60_000;
    await forward({
      targets: [{ tokenId: "b", platform: "apns", providerToken: "B" }],
      category: "x",
      sealedPayloadHex: "00",
    });
    expect(calls[0]!.headers["authorization"]).not.toBe(calls[1]!.headers["authorization"]);
  });

  it("no category asks for a critical alert", async () => {
    const { f, calls } = fakeFetch([{ status: 200, body: "" }]);
    const forward = buildPushForwarder({
      apns: {
        keyId: "ABC1234567",
        teamId: "TEAM123456",
        privateKeyPem: APNS_TEST_KEY,
        bundleId: "com.flagship.app",
      },
      fetchImpl: f,
      now: () => 1_700_000_000_000,
    });
    await forward({
      targets: [{ tokenId: "x", platform: "apns", providerToken: "X" }],
      category: "secret-request",
      sealedPayloadHex: "00",
    });
    const body = JSON.parse(calls[0]!.body);
    expect(body.aps.sound).toBeUndefined();
    expect(body.aps["interruption-level"]).toBeUndefined();
  });
});

describe("buildPushForwarder — Web Push (RFC 8030 + VAPID)", () => {
  // Reuse the APNS_TEST_KEY — both APNs and VAPID use ES256/P-256, the
  // PKCS8 shape is identical. (The real production VAPID key is a
  // separate Worker secret; tests just need a valid ES256 PKCS8.)
  const VAPID_PRIV = APNS_TEST_KEY;
  const VAPID_PUB =
    "BNQ_uncompressed_p256_pubkey_base64url_doesnt_matter_for_outgoing_test";
  const cfg = {
    webpush: {
      vapidPrivateKeyPem: VAPID_PRIV,
      vapidPublicKeyB64Url: VAPID_PUB,
      contact: "mailto:harry@flagship.services",
    },
  };

  function subscription(endpoint: string) {
    return JSON.stringify({
      endpoint,
      keys: { p256dh: "keyhex", auth: "authhex" },
    });
  }

  it("POSTs to the subscription endpoint with VAPID JWT + public key in Authorization", async () => {
    const { f, calls } = fakeFetch([{ status: 201, body: "" }]);
    const forward = buildPushForwarder({ ...cfg, fetchImpl: f, now: () => 1_700_000_000_000 });
    const r = await forward({
      targets: [{
        tokenId: "tok-web",
        platform: "webpush",
        providerToken: subscription("https://fcm.googleapis.com/wp/abc123"),
      }],
      category: "unlock-request",
      sealedPayloadHex: "deadbeef",
    });
    expect(r.ok).toBe(true);
    expect(r.sent).toBe(1);
    expect(calls[0]!.url).toBe("https://fcm.googleapis.com/wp/abc123");
    expect(calls[0]!.method).toBe("POST");
    expect(calls[0]!.headers["authorization"]).toMatch(/^vapid t=ey[A-Za-z0-9_-]+\.ey[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+, k=BNQ/);
    expect(calls[0]!.headers["ttl"]).toBe(String(60 * 60));
    // Empty-payload push: no body.
    expect(calls[0]!.body).toBe("");
    expect(calls[0]!.headers["content-length"]).toBe("0");
  });

  it("VAPID JWT audience is the endpoint origin (RFC 8292)", async () => {
    const { f, calls } = fakeFetch([{ status: 201, body: "" }]);
    const forward = buildPushForwarder({ ...cfg, fetchImpl: f, now: () => 1_700_000_000_000 });
    await forward({
      targets: [{
        tokenId: "t",
        platform: "webpush",
        providerToken: subscription("https://updates.push.services.mozilla.com/wpush/v2/abc"),
      }],
      category: "x",
      sealedPayloadHex: "",
    });
    const auth = calls[0]!.headers["authorization"]!;
    const jwt = auth.match(/t=([^,]+)/)![1]!;
    const payload = JSON.parse(
      Buffer.from(jwt.split(".")[1]!, "base64").toString("utf8"),
    );
    expect(payload.aud).toBe("https://updates.push.services.mozilla.com");
    expect(payload.sub).toBe("mailto:harry@flagship.services");
    expect(typeof payload.exp).toBe("number");
  });

  it("treats 410 Gone as a prune-the-token failure (counts as failed)", async () => {
    const { f } = fakeFetch([{ status: 410, body: "" }]);
    const forward = buildPushForwarder({ ...cfg, fetchImpl: f, now: () => 1 });
    const r = await forward({
      targets: [{
        tokenId: "t",
        platform: "webpush",
        providerToken: subscription("https://x/y"),
      }],
      category: "x",
      sealedPayloadHex: "",
    });
    expect(r.ok).toBe(false);
    expect(r.failed).toBe(1);
  });

  it("treats malformed providerToken (bad JSON / missing endpoint) as failed", async () => {
    const { f } = fakeFetch([]);
    const forward = buildPushForwarder({ ...cfg, fetchImpl: f, now: () => 1 });
    const r = await forward({
      targets: [
        { tokenId: "a", platform: "webpush", providerToken: "not-json" },
        { tokenId: "b", platform: "webpush", providerToken: '{"keys":{}}' }, // no endpoint
      ],
      category: "x",
      sealedPayloadHex: "",
    });
    expect(r.failed).toBe(2);
    expect(r.sent).toBe(0);
  });

  it("RFC 8291 encrypted-payload push: sets aes128gcm content-encoding + body has the spec header", async () => {
    // Generate a real P-256 keypair to play the role of the user-agent
    // — exporting raw gives us a 65-byte uncompressed pubkey.
    const uaKp = (await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"],
    )) as CryptoKeyPair;
    const uaP256dh = new Uint8Array(await crypto.subtle.exportKey("raw", uaKp.publicKey));
    const auth = crypto.getRandomValues(new Uint8Array(16));
    const subWithKeys = JSON.stringify({
      endpoint: "https://fcm.googleapis.com/wp/abc123",
      keys: {
        p256dh: Buffer.from(uaP256dh).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
        auth: Buffer.from(auth).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""),
      },
    });
    const { f, calls } = fakeFetch([{ status: 201, body: "" }]);
    const forward = buildPushForwarder({ ...cfg, fetchImpl: f, now: () => 1_700_000_000_000 });
    const r = await forward({
      targets: [{ tokenId: "tok-web", platform: "webpush", providerToken: subWithKeys }],
      category: "unlock-request",
      sealedPayloadHex: "",
      webpushPayloadBytes: new TextEncoder().encode('{"kind":"unlock-request","serverFqdn":"x.alice.flagship.services"}'),
    });
    expect(r.ok).toBe(true);
    expect(r.sent).toBe(1);
    const c = calls[0]!;
    expect(c.headers["content-encoding"]).toBe("aes128gcm");
    expect(c.headers["content-type"]).toBe("application/octet-stream");
    expect(c.headers["content-length"]).not.toBe("0");
    // RFC 8188 header: salt(16) | rs(4 BE = 4096) | idlen(1=65) | keyid(65)
    // = 86 bytes minimum, then ciphertext+tag. The fakeFetch stores
    // whatever init.body was — for the encrypted path that's an
    // ArrayBuffer; coerce to Uint8Array for byte-level assertions.
    const raw = c.body as unknown;
    const bodyBytes = raw instanceof Uint8Array
      ? raw
      : new Uint8Array(raw as ArrayBuffer);
    expect(bodyBytes.byteLength).toBeGreaterThan(86);
    // rs at offset 16 should be 0x00001000 (4096) big-endian.
    expect(bodyBytes[16]).toBe(0x00);
    expect(bodyBytes[17]).toBe(0x00);
    expect(bodyBytes[18]).toBe(0x10);
    expect(bodyBytes[19]).toBe(0x00);
    // idlen at offset 20 = 65.
    expect(bodyBytes[20]).toBe(65);
    // keyid first byte = 0x04 (uncompressed P-256 marker).
    expect(bodyBytes[21]).toBe(0x04);
  });

  it("falls back to empty-payload when payloadBytes omitted (existing behaviour preserved)", async () => {
    const { f, calls } = fakeFetch([{ status: 201, body: "" }]);
    const forward = buildPushForwarder({ ...cfg, fetchImpl: f, now: () => 1 });
    await forward({
      targets: [{ tokenId: "t", platform: "webpush", providerToken: subscription("https://push.example.net/y") }],
      category: "x",
      sealedPayloadHex: "",
    });
    expect(calls[0]!.body).toBe("");
    expect(calls[0]!.headers["content-encoding"]).toBeUndefined();
    expect(calls[0]!.headers["content-length"]).toBe("0");
  });

  it("rejects encrypted-payload request when subscription is missing keys (helpful error path)", async () => {
    const subNoKeys = JSON.stringify({ endpoint: "https://x/y" });
    const { f } = fakeFetch([]);
    const forward = buildPushForwarder({ ...cfg, fetchImpl: f, now: () => 1 });
    const r = await forward({
      targets: [{ tokenId: "t", platform: "webpush", providerToken: subNoKeys }],
      category: "x",
      sealedPayloadHex: "",
      webpushPayloadBytes: new TextEncoder().encode("hi"),
    });
    expect(r.failed).toBe(1);
    expect(r.sent).toBe(0);
  });

  it("counts as failed when webpush isn't configured (cfg.webpush undefined)", async () => {
    const { f } = fakeFetch([]);
    const forward = buildPushForwarder({ fetchImpl: f, now: () => 1 });
    const r = await forward({
      targets: [{
        tokenId: "t",
        platform: "webpush",
        providerToken: subscription("https://x/y"),
      }],
      category: "x",
      sealedPayloadHex: "",
    });
    expect(r.ok).toBe(false);
    expect(r.failed).toBe(1);
  });
});

// One team-scoped APNs key ("Flagship push": all topics, Sandbox & Production) signs every push. The JWT names only the
// key and the team, never a topic or an environment, so the app topic and `<bundle>.voip` take the same token, and
// APNS_HOST alone picks production or the sandbox. A key restricted to one topic is what Apple refused with
// TopicDisallowed on `.voip` in the gym (docs/runbooks/0.4-deploy-sheet.md, APNs).
describe("APNs with a team-scoped key", () => {
  const jwtParts = (auth: string) => {
    const [h, p] = auth.replace(/^bearer /, "").split(".");
    return { header: JSON.parse(Buffer.from(h!, "base64url").toString()), payload: JSON.parse(Buffer.from(p!, "base64url").toString()) };
  };
  const apns = { keyId: "TEAMKEY123", teamId: "TEAM123456", privateKeyPem: APNS_TEST_KEY, bundleId: "com.flagshipserver.app" };

  for (const host of [undefined, "api.sandbox.push.apple.com"]) {
    it(`sends alerts to the app topic and calls to .voip with one JWT shape (${host ?? "production"})`, async () => {
      const { f, calls } = fakeFetch([{ status: 200, body: "" }, { status: 200, body: "" }]);
      const cfg = { ...apns, ...(host ? { host } : {}) };
      const forward = buildPushForwarder({ apns: cfg, fetchImpl: f, now: () => 1_700_000_000_000 });
      await forward({ targets: [{ tokenId: "t", platform: "apns", providerToken: "ALERT0001" }], category: "cert-alert", sealedPayloadHex: "00" });
      const voip = buildVoipPushSender({ apns: cfg, fetchImpl: f, now: () => 1_700_000_000_000 });
      expect(await voip(["VOIP0001"], { id: "c1" }, 1_700_000_060)).toBe(1);
      const base = `https://${host ?? "api.push.apple.com"}/3/device/`;
      expect(calls.map((c) => c.url)).toEqual([`${base}ALERT0001`, `${base}VOIP0001`]);
      expect(calls[0]!.headers["apns-topic"]).toBe("com.flagshipserver.app");
      expect(calls[0]!.headers["apns-push-type"]).toBe("alert");
      expect(calls[1]!.headers["apns-topic"]).toBe("com.flagshipserver.app.voip");
      expect(calls[1]!.headers["apns-push-type"]).toBe("voip");
      for (const c of calls) {
        const { header, payload } = jwtParts(c.headers["authorization"]!);
        expect(header).toEqual({ alg: "ES256", kid: "TEAMKEY123" });
        expect(payload).toEqual({ iss: "TEAM123456", iat: 1_700_000_000 });
      }
    });
  }
  it("retries a development build's token (production says BadDeviceToken) on the sandbox host", async () => {
    const bad = { status: 400, body: JSON.stringify({ reason: "BadDeviceToken" }) };
    const { f, calls } = fakeFetch([bad, { status: 200, body: "" }, bad, { status: 200, body: "" }]);
    const forward = buildPushForwarder({ apns, fetchImpl: f, now: () => 1_700_000_000_000 });
    await forward({ targets: [{ tokenId: "t", platform: "apns", providerToken: "ALERT0001" }], category: "cert-alert", sealedPayloadHex: "00" });
    const voip = buildVoipPushSender({ apns, fetchImpl: f, now: () => 1_700_000_000_000 });
    expect(await voip(["VOIP0001"], { id: "c1" }, 1_700_000_060)).toBe(1);
    expect(calls.map((c) => c.url)).toEqual([
      "https://api.push.apple.com/3/device/ALERT0001",
      "https://api.sandbox.push.apple.com/3/device/ALERT0001",
      "https://api.push.apple.com/3/device/VOIP0001",
      "https://api.sandbox.push.apple.com/3/device/VOIP0001",
    ]);
  });

  it("does not retry other refusals or a configured host", async () => {
    const { f, calls } = fakeFetch([{ status: 400, body: JSON.stringify({ reason: "BadDeviceToken" }) }, { status: 403, body: JSON.stringify({ reason: "InvalidProviderToken" }) }]);
    const sandboxed = buildVoipPushSender({ apns: { ...apns, host: "api.sandbox.push.apple.com" }, fetchImpl: f, now: () => 1_700_000_000_000 });
    expect(await sandboxed(["VOIP0001"], { id: "c1" }, 1_700_000_060)).toBe(0);
    const prod = buildVoipPushSender({ apns, fetchImpl: f, now: () => 1_700_000_000_000 });
    expect(await prod(["VOIP0002"], { id: "c1" }, 1_700_000_060)).toBe(0);
    expect(calls).toHaveLength(2);
  });
});
