/**
 * The content-free `device-signed-in` push the account's other devices get when a device is added with the account
 * key alone (a key-file sign-in or cloud recovery's instant path).
 */

import { describe, expect, it } from "vitest";
import type { PushTokenRecord } from "@flagship/storage";
import { apnsAlertFor, buildDeviceSignedInNotifier, DEVICE_SIGNED_IN_KIND } from "../src/pushBridge.js";

const USER = "alice";
const OLD_DEVICE = "00112233445566778899aabbccddeeff";

function token(deviceId: string, tokenId: string): PushTokenRecord {
  return {
    tokenId, username: USER, deviceId, platform: "apns", providerToken: `apns-${tokenId}`,
    pushX25519PubHex: "", registrationSignatureHex: "", registeredAt: 1, lastSeenAt: 1,
  };
}

describe("device-signed-in push", () => {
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
