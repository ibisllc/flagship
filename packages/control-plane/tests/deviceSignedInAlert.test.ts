/**
 * A device that registers itself with the account key alone (a key-file sign-in or cloud recovery's instant path:
 * both end in POST /api/users/:u/device-grants, account-key signed, for an id `.com` never held) is told to the
 * account's other devices: an Activity row and a content-free `device-signed-in` push. A vouched admission (an
 * admin-root grant) and a known device's new grant (a rename) are not.
 */

import { describe, expect, it } from "vitest";
import { ed, signDeviceCapabilityGrant, type DeviceScope, type Keypair } from "@flagship/protocol";
import { InMemoryStorage, type PushTokenRecord } from "@flagship/storage";
import { handleMintDeviceGrant, type DeviceCapabilityGrantsDeps } from "../src/deviceCapabilityGrants.js";
import { apnsAlertFor, buildDeviceSignedInNotifier, DEVICE_SIGNED_IN_KIND } from "../src/pushBridge.js";

const USER = "alice";
const OLD_DEVICE = "00112233445566778899aabbccddeeff";
const NEW_DEVICE = "ffeeddccbbaa99887766554433221100";
const NOW = 1_000_000;

function key(): Keypair {
  const priv = crypto.getRandomValues(new Uint8Array(32));
  return { privateKey: priv, publicKey: ed.getPublicKey(priv) };
}
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

function body(signer: Keypair, deviceId: string, opts: { devicePub?: Uint8Array; scopes?: DeviceScope[]; grantId?: string } = {}) {
  const devicePub = opts.devicePub ?? key().publicKey;
  const scopes = opts.scopes ?? ["browse", "install-service", "vibe-code", "view-directory"];
  const grantId = opts.grantId ?? crypto.randomUUID();
  const grant = { grantId, username: USER, deviceId, devicePubKey: devicePub, scopes, issuedAt: NOW, expiresAt: NOW + 86_400_000 };
  return {
    grant: { ...grant, devicePubKey: hex(devicePub) },
    signature: hex(signDeviceCapabilityGrant(grant, signer)),
  };
}

function token(deviceId: string, tokenId: string): PushTokenRecord {
  return {
    tokenId, username: USER, deviceId, platform: "apns", providerToken: `apns-${tokenId}`,
    pushX25519PubHex: "", registrationSignatureHex: "", registeredAt: 1, lastSeenAt: 1,
  };
}

async function harness(adminRoot?: Keypair) {
  const s = new InMemoryStorage();
  const irk = key();
  await s.usernames.put({
    username: USER, irkPubHex: hex(irk.publicKey), claimedAt: 1,
    ...(adminRoot ? { adminRootPubHex: hex(adminRoot.publicKey) } : {}),
  } as never);
  await s.pushTokens.put(token(OLD_DEVICE, "t-old"));
  const pushed: PushTokenRecord[][] = [];
  const deps: DeviceCapabilityGrantsDeps = {
    storage: s.deviceCapabilityGrants,
    identities: s.deviceIdentities,
    usernames: s.usernames,
    auditEvents: s.auditEvents,
    pushTokens: s.pushTokens,
    notifyDeviceSignedIn: async (targets) => { pushed.push(targets); },
    now: () => NOW,
  };
  return { s, irk, deps, pushed };
}

describe("device-signed-in alert on the account-key self-registration", () => {
  it("records an Activity row and pushes the other devices when a new device registers itself", async () => {
    const h = await harness(key());
    const r = await handleMintDeviceGrant(h.deps, body(h.irk, NEW_DEVICE));
    expect(r.status).toBe(200);
    const rows = await h.s.auditEvents.list(USER, 0, 10);
    expect(rows.map((e) => e.eventKind)).toEqual(["device-signed-in"]);
    expect(rows[0]!.devicePrefix).toBe(NEW_DEVICE.slice(0, 8));
    expect(h.pushed).toHaveLength(1);
    expect(h.pushed[0]!.map((t) => t.tokenId)).toEqual(["t-old"]);
  });

  it("never pushes the new device itself", async () => {
    const h = await harness();
    await h.s.pushTokens.put(token(NEW_DEVICE, "t-new"));
    await handleMintDeviceGrant(h.deps, body(h.irk, NEW_DEVICE));
    expect(h.pushed[0]!.map((t) => t.tokenId)).toEqual(["t-old"]);
  });

  it("stays quiet for an admin-root grant (a vouched admission)", async () => {
    const admin = key();
    const h = await harness(admin);
    const r = await handleMintDeviceGrant(h.deps, body(admin, NEW_DEVICE, { scopes: ["admin", "browse"] }));
    expect(r.status).toBe(200);
    expect(await h.s.auditEvents.list(USER, 0, 10)).toEqual([]);
    expect(h.pushed).toEqual([]);
  });

  it("stays quiet for a device `.com` already holds (a rename's new grant)", async () => {
    const h = await harness();
    const devicePub = key().publicKey;
    await h.s.deviceIdentities.put({
      accountId: USER, deviceId: NEW_DEVICE, devicePubHex: hex(devicePub), platformClass: "ios",
      createdAt: 1, lastSeenAt: 1, revokedAt: null,
    });
    const r = await handleMintDeviceGrant(h.deps, body(h.irk, NEW_DEVICE, { devicePub }));
    expect(r.status).toBe(200);
    expect(await h.s.auditEvents.list(USER, 0, 10)).toEqual([]);
    expect(h.pushed).toEqual([]);
  });

  it("does not alert on a refused grant", async () => {
    const h = await harness();
    const r = await handleMintDeviceGrant(h.deps, body(key(), NEW_DEVICE));
    expect(r.status).toBe(403);
    expect(await h.s.auditEvents.list(USER, 0, 10)).toEqual([]);
    expect(h.pushed).toEqual([]);
  });

  it("admits the device even when the push fails", async () => {
    const h = await harness();
    h.deps.notifyDeviceSignedIn = async () => { throw new Error("apns down"); };
    expect((await handleMintDeviceGrant(h.deps, body(h.irk, NEW_DEVICE))).status).toBe(200);
    expect((await h.s.auditEvents.list(USER, 0, 10)).map((e) => e.eventKind)).toEqual(["device-signed-in"]);
  });

  it("sends a content-free push: the kind and the Trusted devices link only", async () => {
    const sent: Array<Record<string, unknown>> = [];
    const notify = buildDeviceSignedInNotifier(async (req) => { sent.push(req as never); return { ok: true, sent: 1, failed: 0 }; }, "flagshipserver.com");
    await notify([token(OLD_DEVICE, "t-old")]);
    expect(sent).toHaveLength(1);
    const req = sent[0]!;
    expect(req.category).toBe(DEVICE_SIGNED_IN_KIND);
    expect(req.displayData).toEqual({ kind: DEVICE_SIGNED_IN_KIND, deepLink: "https://flagshipserver.com/app/account/devices" });
    const web = JSON.parse(new TextDecoder().decode(req.webpushPayloadBytes as Uint8Array));
    expect(web).toEqual({ category: DEVICE_SIGNED_IN_KIND, kind: DEVICE_SIGNED_IN_KIND, deepLink: "https://flagshipserver.com/app/account/devices" });
    expect(JSON.stringify(req)).not.toContain(USER);
    expect(apnsAlertFor(DEVICE_SIGNED_IN_KIND).body).toBe("A new device was added to your account with your key file or recovery.");
  });
});
