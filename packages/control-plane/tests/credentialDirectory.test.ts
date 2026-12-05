// `.com`'s display name, device labels and push tokens as credential commands (pq-suites.md §29.5, Q01 P15).
import { describe, expect, it } from "vitest";
import {
  InMemoryCommandReplayStore,
  decryptAccountProfile,
  directoryProfileKey,
  encryptAccountProfile,
  labelDigest,
  openCredentialLabel,
  profileDigest,
  pushTokenDigest,
  sealCredentialLabel,
} from "@flagship/protocol";
import { InMemoryAuthStateStorage, InMemoryCredentialDirectoryStorage, InMemoryStorage } from "@flagship/storage";
import {
  handleGetDeviceLabels,
  handleGetProfile,
  handlePostDeviceLabel,
  handlePostProfile,
  handlePostPushToken,
  type CredentialDirectoryDeps,
} from "../src/credentialDirectory.js";
import { accountCommand, lifecycleAccount, seedLifecycleAccount } from "./support/lifecycleAccount.js";

const NOW = 1_790_000_000_000;
const DIR = new Uint8Array(32).fill(7);

async function setup() {
  const account = lifecycleAccount(NOW);
  const store = new InMemoryAuthStateStorage();
  await seedLifecycleAccount(store, "calm-heron", account, NOW);
  const replays = new Map<string, InMemoryCommandReplayStore>();
  const storage = new InMemoryStorage();
  const deps: CredentialDirectoryDeps = {
    store,
    replay: (id) => replays.get(id) ?? (replays.set(id, new InMemoryCommandReplayStore()), replays.get(id)!),
    now: () => NOW,
    directory: new InMemoryCredentialDirectoryStorage(),
    pushTokens: storage.pushTokens,
  };
  return { account, deps };
}

function sealedProfile(accountId: string, name: string, revision: number) {
  const e = encryptAccountProfile(name, directoryProfileKey(DIR), { accountId, revision, keyVersion: 1 });
  return { nonceHex: e.nonceHex, ciphertextHex: e.ciphertextHex };
}

describe("com.profile-write", () => {
  it("an order:lifecycle credential writes the sealed name; a newer revision only", async () => {
    const { account, deps } = await setup();
    const p = sealedProfile(account.accountId, "Alice Example", 1);
    const command = accountCommand(account, { op: "com.profile-write", payload: { revision: 1, keyVersion: 1, profileDigest: profileDigest(p.nonceHex, p.ciphertextHex) }, now: NOW, cred: account.lifecycle });
    expect((await handlePostProfile(deps, account.accountId, { command, profile: p })).status).toBe(200);
    const got = (await handleGetProfile(deps, account.accountId)).body as { profile: { accountId: string; revision: number; keyVersion: number; nonceHex: string; ciphertextHex: string } };
    expect(decryptAccountProfile(got.profile, directoryProfileKey(DIR)).displayName).toBe("Alice Example");

    const stale = accountCommand(account, { op: "com.profile-write", payload: { revision: 1, keyVersion: 1, profileDigest: profileDigest(p.nonceHex, p.ciphertextHex) }, now: NOW + 1, cred: account.lifecycle });
    const r = await handlePostProfile(deps, account.accountId, { command: stale, profile: p });
    expect(r.status).toBe(409);
    expect((r.body as { code: string }).code).toBe("stale-revision");
  });

  it("refuses a credential without order:lifecycle and a body that does not match the digest", async () => {
    const { account, deps } = await setup();
    const p = sealedProfile(account.accountId, "Alice", 1);
    const byBrowser = accountCommand(account, { op: "com.profile-write", payload: { revision: 1, keyVersion: 1, profileDigest: profileDigest(p.nonceHex, p.ciphertextHex) }, now: NOW, cred: account.browser });
    expect(((await handlePostProfile(deps, account.accountId, { command: byBrowser, profile: p })).body as { code: string }).code).toBe("permission-denied");
    const other = sealedProfile(account.accountId, "Mallory", 2);
    const swapped = accountCommand(account, { op: "com.profile-write", payload: { revision: 2, keyVersion: 1, profileDigest: profileDigest(p.nonceHex, p.ciphertextHex) }, now: NOW, cred: account.lifecycle });
    expect(((await handlePostProfile(deps, account.accountId, { command: swapped, profile: other })).body as { code: string }).code).toBe("bad-encoding");
    expect(((await handleGetProfile(deps, account.accountId)).body as { profile: unknown }).profile).toBeNull();
  });
});

describe("com.device-label", () => {
  it("a use:directory credential keeps its own label; one without it is refused", async () => {
    const { account, deps } = await setup();
    const label = sealCredentialLabel(DIR, account.accountId, account.browser.id, "Work laptop");
    const command = accountCommand(account, { op: "com.device-label", payload: { labelDigest: labelDigest(label) }, now: NOW, cred: account.browser });
    expect((await handlePostDeviceLabel(deps, account.accountId, { command, label })).status).toBe(200);
    const labels = ((await handleGetDeviceLabels(deps, account.accountId)).body as { labels: Record<string, string> }).labels;
    expect(openCredentialLabel(DIR, account.accountId, account.browser.id, labels[account.browser.id]!)).toBe("Work laptop");

    const keySurfaceLabel = sealCredentialLabel(DIR, account.accountId, account.keySurface.id, "Recovery");
    const denied = accountCommand(account, { op: "com.device-label", payload: { labelDigest: labelDigest(keySurfaceLabel) }, now: NOW, cred: account.keySurface });
    expect(((await handlePostDeviceLabel(deps, account.accountId, { command: denied, label: keySurfaceLabel })).body as { code: string }).code).toBe("permission-denied");
  });
});

describe("com.push-token", () => {
  it("any credential registers its own token, an Android transport replaces the other, a revoke drops it", async () => {
    const { account, deps } = await setup();
    const pushKey = "ab".repeat(32);
    const reg = (token: string, platform: string, now: number, change = "register") =>
      handlePostPushToken(deps, account.accountId, {
        command: accountCommand(account, { op: "com.push-token", payload: { change, platform, tokenDigest: pushTokenDigest(token), ...(change === "register" ? { pushKey } : {}) }, now, cred: account.browser }),
        providerToken: token,
      });
    expect((await reg("fcm-token-1", "fcm", NOW)).status).toBe(200);
    let rows = await deps.pushTokens.listByUser("calm-heron");
    expect(rows.map((r) => [r.deviceId, r.platform, r.providerToken])).toEqual([[account.browser.id, "fcm", "fcm-token-1"]]);
    expect((await reg("fcm-token-2", "fcm", NOW + 1)).status).toBe(200);
    rows = await deps.pushTokens.listByUser("calm-heron");
    expect(rows.map((r) => r.providerToken)).toEqual(["fcm-token-2"]);
    expect((await reg("fcm-token-2", "fcm", NOW + 2, "revoke")).status).toBe(200);
    expect(await deps.pushTokens.listByUser("calm-heron")).toEqual([]);
  });

  it("refuses a register without a push key and a token that does not match its digest", async () => {
    const { account, deps } = await setup();
    const noKey = accountCommand(account, { op: "com.push-token", payload: { change: "register", platform: "apns", tokenDigest: pushTokenDigest("t1") }, now: NOW, cred: account.lifecycle });
    expect(((await handlePostPushToken(deps, account.accountId, { command: noKey, providerToken: "t1" })).body as { code: string }).code).toBe("bad-encoding");
    const wrong = accountCommand(account, { op: "com.push-token", payload: { change: "register", platform: "apns", tokenDigest: pushTokenDigest("t1"), pushKey: "cd".repeat(32) }, now: NOW, cred: account.lifecycle });
    expect(((await handlePostPushToken(deps, account.accountId, { command: wrong, providerToken: "t2" })).body as { code: string }).code).toBe("bad-encoding");
    expect(await deps.pushTokens.listByUser("calm-heron")).toEqual([]);
  });
});
