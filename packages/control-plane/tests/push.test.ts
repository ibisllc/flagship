import { describe, expect, it } from "vitest";
import { ed, signPushTokenRegister, type Keypair } from "@flagship/protocol";
import { InMemoryStorage } from "@flagship/storage";
import { handlePushRegister, platformClassForPush, QUARANTINE_MS } from "../src/push.js";

const deviceId = "01".repeat(16);
const pushPublicKey = new Uint8Array(32).fill(7);

function keypair(fill: number): Keypair {
  const privateKey = new Uint8Array(32).fill(fill);
  return { privateKey, publicKey: ed.getPublicKey(privateKey) };
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function harness() {
  const storage = new InMemoryStorage();
  const device = keypair(3);
  const irk = keypair(2);
  await storage.usernames.put({ username: "alice", irkPubHex: hex(irk.publicKey), claimedAt: 1 });
  await storage.deviceIdentities.put({
    accountId: "alice",
    deviceId,
    devicePubHex: hex(device.publicKey),
    platformClass: "ios",
    createdAt: 1,
    lastSeenAt: 1,
    revokedAt: null,
  });
  return { storage, device, irk };
}

function signedBody(device: Keypair, issuedAt: number) {
  const claim = {
    username: "alice",
    deviceId,
    platform: "apns" as const,
    providerToken: "provider-token",
    pushX25519Pub: pushPublicKey,
    issuedAt,
  };
  return {
    request: { ...claim, pushX25519Pub: hex(pushPublicKey) },
    signature: hex(signPushTokenRegister(claim, device)),
  };
}

describe("account-scoped push registration", () => {
  it("binds the provider token to an active opaque device identity", async () => {
    const { storage, device } = await harness();
    const response = await handlePushRegister({
      pushTokens: storage.pushTokens,
      deviceIdentities: storage.deviceIdentities,
      usernames: storage.usernames,
      now: () => 100,
    }, signedBody(device, 100));
    expect(response.status).toBe(200);
    const [record] = await storage.pushTokens.listByUser("alice");
    expect(record?.deviceId).toBe(deviceId);
    expect(record).not.toHaveProperty("label");
  });

  it("two registrations of the same token racing leave one row and answer the same token id", async () => {
    const { storage, device } = await harness();
    const deps = { pushTokens: storage.pushTokens, deviceIdentities: storage.deviceIdentities, usernames: storage.usernames, now: () => 100 };
    const [a, b] = await Promise.all([handlePushRegister(deps, signedBody(device, 100)), handlePushRegister(deps, signedBody(device, 100))]);
    expect([a.status, b.status]).toEqual([200, 200]);
    const rows = await storage.pushTokens.listByUser("alice");
    expect(rows).toHaveLength(1);
    expect((a.body as { tokenId: string }).tokenId).toBe(rows[0]!.tokenId);
    expect((b.body as { tokenId: string }).tokenId).toBe(rows[0]!.tokenId);
  });

  it("rejects a registration signed by any key other than the bound device", async () => {
    const { storage } = await harness();
    const response = await handlePushRegister({
      pushTokens: storage.pushTokens,
      deviceIdentities: storage.deviceIdentities,
      usernames: storage.usernames,
      now: () => 100,
    }, signedBody(keypair(9), 100));
    expect(response.status).toBe(403);
  });

  it("accepts the account IRK's signature for a live device (the iOS and Android store builds sign with it)", async () => {
    const { storage, irk } = await harness();
    const deps = { pushTokens: storage.pushTokens, deviceIdentities: storage.deviceIdentities, usernames: storage.usernames, now: () => 100 };
    expect((await handlePushRegister(deps, signedBody(irk, 100))).status).toBe(200);
    expect((await storage.pushTokens.listByUser("alice"))[0]?.deviceId).toBe(deviceId);
    await storage.deviceIdentities.revoke("alice", deviceId, 150);
    expect((await handlePushRegister(deps, signedBody(irk, 200))).status).toBe(403);
  });

  it("rejects a missing or revoked device identity", async () => {
    const { storage, device } = await harness();
    await storage.deviceIdentities.revoke("alice", deviceId, 50);
    const response = await handlePushRegister({
      pushTokens: storage.pushTokens,
      deviceIdentities: storage.deviceIdentities,
      usernames: storage.usernames,
      now: () => 100,
    }, signedBody(device, 100));
    expect(response.status).toBe(403);
  });

  it("applies quarantine without placing a presentation name in storage", async () => {
    const { storage, device } = await harness();
    const response = await handlePushRegister({
      pushTokens: storage.pushTokens,
      deviceIdentities: storage.deviceIdentities,
      usernames: storage.usernames,
      now: () => 100,
    }, signedBody(device, 100), { quarantine: true });
    expect(response.body).toMatchObject({ quarantineUntil: 100 + QUARANTINE_MS });
    expect(JSON.stringify(await storage.pushTokens.listByUser("alice"))).not.toContain("iPhone");
  });

  it("maps each push service to the device platform the Trusted devices lists know", () => {
    expect(platformClassForPush("apns")).toBe("ios");
    expect(platformClassForPush("fcm")).toBe("android");
    expect(platformClassForPush("unifiedpush")).toBe("android");
    expect(platformClassForPush("webpush")).toBe("web");
    expect(platformClassForPush(undefined)).toBeNull();
    expect(platformClassForPush("carrier-pigeon")).toBeNull();
  });
});

describe("push registrations need a provider token", () => {
  it("refuses an empty provider token at registration", async () => {
    const { storage, device } = await harness();
    const claim = { username: "alice", deviceId, platform: "fcm" as const, providerToken: "", pushX25519Pub: pushPublicKey, issuedAt: 100 };
    const r = await handlePushRegister(
      { pushTokens: storage.pushTokens, deviceIdentities: storage.deviceIdentities, usernames: storage.usernames, now: () => 100 },
      { request: { ...claim, pushX25519Pub: hex(pushPublicKey) }, signature: hex(signPushTokenRegister(claim, device)) },
    );
    expect(r.status).toBe(400);
    expect(r.body).toMatchObject({ error: "providerToken required" });
    expect(await storage.pushTokens.listByUser("alice")).toHaveLength(0);
  });
});

describe("handlePushRelay app-access", () => {
  it("relays a box-signed app-access alert and still refuses unknown categories", async () => {
    const { signPushRelayRequest } = await import("@flagship/protocol");
    const { handlePushRelay } = await import("../src/push.js");
    const stk = keypair(9);
    const now = 1_800_000_000_000;
    const deps = {
      pushTokens: { listByUser: async () => [] },
      servers: { listForUser: async () => [{ serverDomain: "home.alice.flagship.services", username: "alice", identityPubKeyHex: hex(stk.publicKey), registeredAt: 1 }] },
      now: () => now,
    } as never;
    const request = { targetUsername: "alice", category: "app-access" as const, sealedPayloadHex: "00".repeat(32), issuedAt: now };
    const ok = await handlePushRelay(deps, { request, signature: hex(signPushRelayRequest(request, stk)) });
    expect(ok.status).toBe(200);
    const bad = await handlePushRelay(deps, { request: { ...request, category: "app-access-x" }, signature: "00".repeat(64) });
    expect(bad.status).toBe(400);
  });
});
