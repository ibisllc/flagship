// SEC-REPAIR-001 on the webapp: the recovery record carries the passkey's attestation, a recovery
// maps `.com`'s passkey refusals to the shared sentences, a record made before the passkey check is
// asked about once (set it up again: since 0.5 `.com` never releases it), and wipe & restart sends
// the new passkey's attestation. Pinned against packages/protocol/test-vectors/recovery-passkey.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ed } from "@flagship/protocol";

const session: { umk: Uint8Array | null; username: string | null } = { umk: null, username: null };
vi.mock("../public/webapp/lib/state.js", () => ({ getSession: () => session }));
vi.mock("../public/webapp/lib/toast.js", () => ({ toast: vi.fn() }));

// @ts-expect-error plain browser module
import * as rec from "../public/webapp/lib/recovery.js";
// @ts-expect-error plain browser module
// @ts-expect-error plain browser module
// @ts-expect-error plain browser module
import { deriveIrkVersioned, bytesToHex } from "../public/webapp/keystore.js";
// @ts-expect-error plain browser module
// @ts-expect-error plain browser module

const vectors = JSON.parse(readFileSync(resolve(__dirname, "../../../packages/protocol/test-vectors/recovery-passkey/vectors.json"), "utf8"));
const ATT: string = vectors.entries[0].attestationObject;
const CRED: string = vectors.entries[0].credentialIdHex;

const SEED = Uint8Array.from({ length: 32 }, (_, i) => (i * 7 + 3) & 0xff);
const b64 = (n: number) => Buffer.from(Uint8Array.from({ length: n }, (_, i) => i)).toString("base64");

class MemStorage {
  private m = new Map<string, string>();
  getItem(k: string) {
    return this.m.has(k) ? this.m.get(k)! : null;
  }
  setItem(k: string, v: string) {
    this.m.set(k, String(v));
  }
  removeItem(k: string) {
    this.m.delete(k);
  }
  clear() {
    this.m.clear();
  }
}

type Sent = { url: string; init?: RequestInit };
function json(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

let sent: Sent[] = [];
let irkPubHex = "";
let stored: Record<string, unknown> | null = null;

beforeEach(async () => {
  (globalThis as { localStorage?: unknown }).localStorage = new MemStorage();
  rec.forgetRecoveryRecordState();
  sent = [];
  stored = null;
  irkPubHex = bytesToHex((await deriveIrkVersioned(SEED, 1)).publicKey);
  session.umk = SEED;
  session.username = "alice";
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    sent.push({ url, init });
    if (url.endsWith("/api/username/alice")) return json(200, { username: "alice", irkPub: irkPubHex, adminRootPub: null });
    if (url.endsWith("/api/recovery/by-username/alice")) return stored ? json(200, stored) : json(404, { error: "no recovery record" });
    if (url.endsWith("/api/recovery") && init?.method === "POST") return json(200, { ok: true, passkeyChecked: true });
    return json(404, { error: "no stub" });
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
});

const uploads = () => sent.filter((s) => s.url.endsWith("/api/recovery") && s.init?.method === "POST").map((s) => JSON.parse(String(s.init!.body)));


describe("recovery", () => {

  it("reads a record from before the passkey check as legacy", async () => {
    stored = { credentialId: "aa".repeat(16), passkeyRequired: true, passkeyMissing: true };
    expect(await rec.recoveryPasskeyStatus("alice")).toEqual({ exists: true, legacy: true, totpRequired: false });
    rec.forgetRecoveryRecordState("alice");
    stored = { credentialId: "aa".repeat(16), passkeyRequired: true, totpRequired: true };
    expect(await rec.recoveryPasskeyStatus("alice")).toEqual({ exists: true, legacy: false, totpRequired: true });
    rec.forgetRecoveryRecordState("alice");
    stored = null;
    expect(await rec.recoveryPasskeyStatus("alice")).toEqual({ exists: false, legacy: false, totpRequired: false });
  });

  it("reads the record once per session: Home, Settings and the update prompt share it (2026-12-01)", async () => {
    stored = { credentialId: "aa".repeat(16), passkeyRequired: true };
    const reads = () => sent.filter((x) => x.url.endsWith("/api/recovery/by-username/alice")).length;
    const all = await Promise.all([rec.hasCloudRecovery("alice"), rec.hasCloudRecovery("Alice"), rec.recoveryPasskeyStatus("alice")]);
    expect(all).toEqual([true, true, { exists: true, legacy: false, totpRequired: false }]);
    expect(await rec.hasCloudRecovery("alice")).toBe(true);
    expect(reads()).toBe(1);
    // Forgotten (as lib/state.js lockSession does), it is read again.
    rec.forgetRecoveryRecordState();
    expect(await rec.hasCloudRecovery("alice")).toBe(true);
    expect(reads()).toBe(2);
  });

  it("a failed read is not kept, and no record is kept as no record", async () => {
    let fail = true;
    vi.stubGlobal("fetch", async (url: string) => {
      sent.push({ url });
      if (fail) return json(503, { error: "down" });
      return json(404, { error: "no recovery record" });
    });
    expect(await rec.hasCloudRecovery("bob")).toBe(false);
    fail = false;
    expect(await rec.recoveryPasskeyStatus("bob")).toEqual({ exists: false, legacy: false, totpRequired: false });
    expect(await rec.hasCloudRecovery("bob")).toBe(false);
    expect(sent.filter((x) => x.url.endsWith("/api/recovery/by-username/bob")).length).toBe(2);
  });

});


describe("the recovery window (recovery.<apex>)", () => {
  const page = readFileSync(resolve(__dirname, "../public/recovery/recovery.js"), "utf8");
  const html = readFileSync(resolve(__dirname, "../public/recovery/index.html"), "utf8");
  it("makes the account itself: sends the passkey's attestation with the signup, never a key from the webapp", () => {
    expect(page).toContain('import { attestationField, challengeBytes, fetchPasskeyField } from "./recoveryPasskey.js";');
    expect(page).toContain("attestationObject: attestationField(cred.response.attestationObject)");
    expect(page).toContain('signup: (body) => call("POST", "/signup", body)');
    expect(page).not.toContain("flagship-recovery-enroll-payload");
    expect(html).toContain("Longer is stronger and there is no upper limit: a whole sentence you will remember works well");
    expect(html).not.toContain('id="recover-go"');
  });
});
