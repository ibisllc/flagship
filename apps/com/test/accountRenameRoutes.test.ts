/**
 * After a rename, the account's other devices and its servers learn the new name (accountRenamed.ts), over a real
 * D1-over-sqlite binding: each signs with its own key for the OLD name and gets the current one; anyone else gets the
 * unknown-name answer, so a renamed account and a deleted one look the same to them.
 */
import { describe, expect, it } from "vitest";
import { tryBootHost, tryControlPlane, type ControlPlaneEnv } from "../src/controlPlaneRoutes.js";
import { signBootRequest } from "@flagship/boot-core";
import { D1Storage, type D1Database } from "@flagship/storage";
import { createSqliteD1 } from "../../../packages/storage/tests/support/sqliteD1.js";
import {
  deriveIRK,
  ed,
  signAccountDirectoryRequest,
  signBoxReadTokenRequest,
  signNameChange,
  verifyNameChange,
  walkRenameChain,
  type RenameHop,
} from "@flagship/protocol";

const ORIGIN = "https://flagshipserver.com";
const APEX = "flagship.services";
const irk = deriveIRK({ seed: new Uint8Array(32).fill(5) });
const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
const unhex = (h: string) => Uint8Array.from(Buffer.from(h, "hex"));
const AID = "ad".repeat(32);
const stkSeed = new Uint8Array(32).fill(9);
const stk = hex(ed.getPublicKey(stkSeed));
const deviceSeed = new Uint8Array(32).fill(7);
const devicePub = hex(ed.getPublicKey(deviceSeed));
const DEVICE = "0123456789abcdef0123456789abcdef";
const OLD_HOST = "home.brave-otter.flagship.services";

async function setup(renames: Array<[string, string]> = [["brave-otter", "alice"]], before?: (s: D1Storage) => Promise<void>) {
  const sqlite = createSqliteD1();
  const storage = new D1Storage(sqlite as unknown as D1Database);
  await storage.usernames.put({ username: "brave-otter", irkPubHex: hex(irk.publicKey), claimedAt: 1, aidPubHex: AID });
  await storage.deviceIdentities.put({ accountId: "brave-otter", deviceId: DEVICE, devicePubHex: devicePub, platformClass: "ios", createdAt: 1, lastSeenAt: 1, revokedAt: null });
  await storage.servers.put({ serverDomain: OLD_HOST, username: "brave-otter", identityPubKeyHex: stk, registeredAt: 1 });
  await before?.(storage);
  let at = Date.now() - 60_000;
  for (const [oldUsername, newUsername] of renames) {
    const request = { aidPubHex: AID, oldUsername, newUsername, issuedAt: at };
    const r = await storage.nameChanges.renameAccount({
      aidPubHex: AID, oldUsername, newUsername, at: at++,
      // As nameChange.ts keeps it: the claim's fields plus the command (a stand-in here; the box verifies the real one).
      requestJson: JSON.stringify({ ...request, command: { op: "com.account-rename", issuedAt: request.issuedAt, payload: { from: oldUsername, to: newUsername }, sig: { ed: hex(signNameChange(request, irk)) } } }),
      signatureHex: hex(signNameChange(request, irk)),
    });
    expect(r).toEqual({ ok: true });
  }
  const env: ControlPlaneEnv = { DB: sqlite as unknown as D1Database, ACCOUNT_READ_TOKEN_SECRET: "route-secret" };
  return { env, storage, close: () => sqlite.close() };
}

function deviceHeaders(account: string, path: string, seed = deviceSeed, deviceId = DEVICE) {
  const signerPubHex = hex(ed.getPublicKey(seed));
  const req = { accountId: account, deviceId, signerPubHex, method: "GET", path, requestId: hex(crypto.getRandomValues(new Uint8Array(16))), issuedAt: Date.now() };
  const signature = signAccountDirectoryRequest(req, { privateKey: seed, publicKey: unhex(signerPubHex) } as never);
  return {
    "x-flagship-device-id": deviceId,
    "x-flagship-device-pub": signerPubHex,
    "x-flagship-request-id": req.requestId,
    "x-flagship-issued-at": String(req.issuedAt),
    "x-flagship-signature": signature,
  };
}

async function askRenamed(env: ControlPlaneEnv, old: string, headers?: Record<string, string>) {
  const path = `/api/accounts/${old}/renamed`;
  return (await tryControlPlane(new Request(`${ORIGIN}${path}`, { headers: headers ?? {} }), env))!;
}

function boxBody(host: string, username: string, seed = stkSeed) {
  const box = { username, serverDomain: host, stkPubHex: hex(ed.getPublicKey(seed)), issuedAt: Date.now(), nonceHex: "ab".repeat(16) };
  return JSON.stringify({ box, signature: signBoxReadTokenRequest(box, { privateKey: seed, publicKey: ed.getPublicKey(seed) } as never) });
}

async function askServer(env: ControlPlaneEnv, host: string, body: string) {
  return (await tryControlPlane(new Request(`${ORIGIN}/api/server/${host}/rename`, { method: "POST", headers: { "content-type": "application/json" }, body }), env))!;
}

describe("a renamed account's devices", () => {
  it("learn the new name with the device key they hold for the old one", async () => {
    const { env, close } = await setup();
    try {
      const res = await askRenamed(env, "brave-otter", deviceHeaders("brave-otter", "/api/accounts/brave-otter/renamed"));
      expect(res.status).toBe(200);
      expect(await res.json()).toMatchObject({ renamed: true, username: "alice", names: ["brave-otter", "alice"] });
    } finally {
      close();
    }
  });

  it("follow two renames", async () => {
    const { env, close } = await setup([["brave-otter", "alice"], ["alice", "alice-home"]]);
    try {
      const res = await askRenamed(env, "brave-otter", deviceHeaders("brave-otter", "/api/accounts/brave-otter/renamed"));
      expect(await res.json()).toMatchObject({ username: "alice-home", names: ["brave-otter", "alice", "alice-home"] });
    } finally {
      close();
    }
  });

  it("anyone else gets the unknown-name answer", async () => {
    const { env, close } = await setup();
    try {
      for (const res of [
        await askRenamed(env, "brave-otter"),
        await askRenamed(env, "brave-otter", deviceHeaders("brave-otter", "/api/accounts/brave-otter/renamed", new Uint8Array(32).fill(8))),
        await askRenamed(env, "brave-otter", deviceHeaders("brave-otter", "/api/accounts/brave-otter/renamed", deviceSeed, "f".repeat(32))),
        await askRenamed(env, "brave-otter", deviceHeaders("someone-else", "/api/accounts/brave-otter/renamed")),
      ]) {
        expect(res.status).toBe(404);
        expect(await res.json()).toEqual({ error: "account-not-found", code: "account-not-found" });
      }
    } finally {
      close();
    }
  });

  it("a removed device learns nothing", async () => {
    const { env, storage, close } = await setup();
    try {
      await storage.deviceIdentities.revoke("alice", DEVICE, Date.now());
      expect((await askRenamed(env, "brave-otter", deviceHeaders("brave-otter", "/api/accounts/brave-otter/renamed"))).status).toBe(404);
    } finally {
      close();
    }
  });
});

describe("a renamed account's servers", () => {
  it("get the account's rename commands with each hop, which walk to the new name", async () => {
    const { env, close } = await setup([["brave-otter", "alice"], ["alice", "alice-home"]]);
    try {
      const res = await askServer(env, OLD_HOST, boxBody(OLD_HOST, "brave-otter"));
      expect(res.status).toBe(200);
      const body = (await res.json()) as { serverDomain: string; username: string; hops: RenameHop[] };
      expect(body.serverDomain).toBe("home.alice-home.flagship.services");
      const walked = walkRenameChain(OLD_HOST, APEX, body.hops, (h) => verifyNameChange(h.request, unhex(h.signatureHex), irk.publicKey));
      expect(walked).toMatchObject({ ok: true, serverDomain: "home.alice-home.flagship.services", username: "alice-home" });
      expect(body.hops.map((h) => (h.command as { op: string; payload: { to: string } }).payload.to)).toEqual(["alice", "alice-home"]);
      expect(Object.keys(body.hops[0]!.request).sort()).toEqual(["aidPubHex", "issuedAt", "newUsername", "oldUsername"]);
    } finally {
      close();
    }
  });

  it("another key, a live name or no rename gets the unknown-name answer", async () => {
    const { env, close } = await setup();
    try {
      expect((await askServer(env, OLD_HOST, boxBody(OLD_HOST, "brave-otter", new Uint8Array(32).fill(3)))).status).toBe(404);
      expect((await askServer(env, "home.alice.flagship.services", boxBody("home.alice.flagship.services", "alice"))).status).toBe(404);
      expect((await askServer(env, "home.carol.flagship.services", boxBody("home.carol.flagship.services", "carol"))).status).toBe(404);
    } finally {
      close();
    }
  });
});

describe("a box that was off through the rename", () => {
  const LEASE_AT = Date.now();
  const depositLease = async (s: D1Storage) =>
    s.boxSealedLeases.put({
      serverDomain: OLD_HOST,
      leaseId: "ab".repeat(16),
      stkPubHex: stk,
      sealedKeyHex: "cd".repeat(40),
      issuedAt: LEASE_AT,
      expiresAt: LEASE_AT + 86_400_000,
      maxUses: null,
      usesConsumed: 0,
      signatureHex: "ef".repeat(64),
      depositedAt: LEASE_AT,
    });

  function bootGet(host: string, path: string, seed = stkSeed) {
    const auth = signBootRequest(
      { role: "box", serverDomain: host, method: "GET", path, pubKeyHex: hex(ed.getPublicKey(seed)), nonceHex: hex(crypto.getRandomValues(new Uint8Array(32))), issuedAt: Date.now() },
      seed,
    );
    return new Request(`https://boot.flagshipserver.com${path}`, { headers: { authorization: auth } });
  }

  it("still finds its lease and lock under the old name it boots with", async () => {
    const { env, storage, close } = await setup([["brave-otter", "alice"]], depositLease);
    try {
      expect(await storage.servers.get(OLD_HOST)).toBeUndefined();
      expect((await storage.servers.get("home.alice.flagship.services"))?.username).toBe("alice");
      const lease = (await tryBootHost(bootGet(OLD_HOST, `/api/boot/lease/${OLD_HOST}`), env))!;
      expect(lease.status).toBe(200);
      expect(await lease.json()).toMatchObject({ serverDomain: OLD_HOST, leaseId: "ab".repeat(16) });
      const lock = (await tryBootHost(bootGet(OLD_HOST, `/api/boot/suspension/${OLD_HOST}`), env))!;
      expect(lock.status).toBe(200);
    } finally {
      close();
    }
  });

  it("another key under the old name gets nothing", async () => {
    const { env, close } = await setup([["brave-otter", "alice"]], depositLease);
    try {
      const res = (await tryBootHost(bootGet(OLD_HOST, `/api/boot/lease/${OLD_HOST}`, new Uint8Array(32).fill(3)), env))!;
      expect(res.status).toBe(403);
    } finally {
      close();
    }
  });
});
