import { describe, expect, it } from "vitest";
import {
  ed,
  signBoxReadTokenRequest,
  signPutSealedLuksKey,
  accountBackupRecipient,
  sealDiskBackup,
  type DiskBackupWire,
  type Keypair,
} from "@flagship/protocol";
import { InMemoryStorage, type DemoUserRecord } from "@flagship/storage";
import { handleMintAccountReadToken } from "../src/accountReadToken.js";
import { handleGetSealedLuksKey, handlePutSealedLuksKey } from "../src/luksKeys.js";
import { credentialReadToken, fixtureCredential, withCredentialReads } from "./support/credentialAccount.js";

const HOST = "home.alice.flagship.services";
const USERNAME = "alice";

function makeKey(): Keypair {
  const priv = new Uint8Array(32);
  crypto.getRandomValues(priv);
  return { privateKey: priv, publicKey: ed.getPublicKey(priv) };
}
function bytesToHex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

async function setup(opts: { irk: Keypair; identity: Keypair }): Promise<InMemoryStorage> {
  const s = new InMemoryStorage();
  await s.usernames.put({
    username: USERNAME,
    irkPubHex: bytesToHex(opts.irk.publicKey),
    claimedAt: 1,
  });
  await s.servers.put({
    serverDomain: HOST,
    username: USERNAME,
    identityPubKeyHex: bytesToHex(opts.identity.publicKey),
    registeredAt: 2,
  });
  return s;
}

const ACCOUNT_ID = "a1".repeat(16);
const SERVER_ID = "5e".repeat(32);
const RECIPIENT = accountBackupRecipient(new Uint8Array(32).fill(0x71));
/** A flagship/disk-backup/v3 copy of a 64-byte passphrase (pq-suites.md §31.2). */
function backup(umkEpoch = 1): DiskBackupWire {
  return sealDiskBackup({ recipient: RECIPIENT, accountId: ACCOUNT_ID, serverId: SERVER_ID, umkEpoch, issuedAt: 1_790_000_000_000, passphrase: new Uint8Array(64).fill(1) });
}
function hexBytes(h: string): Uint8Array {
  return Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
}
/** The server's signed PUT body for `wire`. */
function putBody(wire: unknown, signer: Keypair, host = HOST, issuedAt = Date.now()) {
  const sealed = (wire as { sealed?: string }).sealed ?? "";
  return { request: { serverId: host, backup: wire, issuedAt }, signature: bytesToHex(signPutSealedLuksKey({ serverId: host, sealedKey: hexBytes(sealed), issuedAt }, signer)) };
}
const putDeps = (storage: InMemoryStorage) => ({ servers: storage.servers, usernames: storage.usernames, luksKeys: storage.luksKeys });

describe("LUKS sealed key", () => {
  it("server stores sealed key with valid identity sig and gets it back", async () => {
    const irk = makeKey();
    const identity = makeKey();
    const storage = await setup({ irk, identity });
    const wire = backup();
    expect((await handlePutSealedLuksKey(putDeps(storage), HOST, putBody(wire, identity))).status).toBe(200);
    const got = await handleGetSealedLuksKey(readDeps(storage), HOST, `Bearer ${await ownerToken(storage)}`);
    expect(got.status).toBe(200);
    expect((got.body as { backup: unknown }).backup).toEqual(wire);
  });

  it("rejects an attacker's signature (403)", async () => {
    const irk = makeKey();
    const identity = makeKey();
    const attacker = makeKey();
    const storage = await setup({ irk, identity });
    const res = await handlePutSealedLuksKey(putDeps(storage), HOST, putBody(backup(), attacker));
    expect(res.status).toBe(403);
  });

  it("rejects mismatched host vs serverId (403)", async () => {
    const irk = makeKey();
    const identity = makeKey();
    const storage = await setup({ irk, identity });
    const res = await handlePutSealedLuksKey(putDeps(storage), "home.bob.flagship.services", putBody(backup(), identity));
    expect(res.status).toBe(403);
  });
});

class Nonces {
  seen = new Set<string>();
  async claim(k: string) {
    if (this.seen.has(k)) return false;
    this.seen.add(k);
    return true;
  }
}

function credentialDeps(storage: InMemoryStorage) {
  return withCredentialReads({ usernames: storage.usernames, servers: storage.servers, demoUsers: storage.demoUsers, nonces: new Nonces() });
}

const tokenDeps = new WeakMap<InMemoryStorage, ReturnType<typeof credentialDeps>>();
function readTokenDeps(storage: InMemoryStorage) {
  let d = tokenDeps.get(storage);
  if (!d) {
    d = credentialDeps(storage);
    tokenDeps.set(storage, d);
  }
  return d;
}
const readDeps = (storage: InMemoryStorage) => ({
  servers: storage.servers,
  luksKeys: storage.luksKeys,
  readTokens: readTokenDeps(storage),
});

async function minted(storage: InMemoryStorage, input: Parameters<typeof handleMintAccountReadToken>[2], user = USERNAME) {
  const r = await handleMintAccountReadToken(readTokenDeps(storage), user, input);
  expect(r.status).toBe(200);
  return (r.body as { token: string }).token;
}

async function ownerToken(storage: InMemoryStorage, cred?: string): Promise<string> {
  return credentialReadToken(readTokenDeps(storage), USERNAME, cred ? { cred: fixtureCredential(cred) } : {});
}

async function deposit(storage: InMemoryStorage): Promise<DiskBackupWire> {
  const wire = backup();
  await storage.luksKeys.putSealed({ serverDomain: HOST, serverId: SERVER_ID, accountId: ACCOUNT_ID, umkEpoch: 1, wireJson: JSON.stringify(wire), storedAt: 3 });
  return wire;
}

describe("downloading the sealed disk key", () => {
  it("refuses an anonymous caller, a junk token, and the same answer for a server with no deposit", async () => {
    const irk = makeKey();
    const storage = await setup({ irk, identity: makeKey() });
    const none = await handleGetSealedLuksKey(readDeps(storage), HOST, null);
    await deposit(storage);
    const anon = await handleGetSealedLuksKey(readDeps(storage), HOST, null);
    const junk = await handleGetSealedLuksKey(readDeps(storage), HOST, "Bearer art1.e30.AAAA");
    const unknown = await handleGetSealedLuksKey(readDeps(storage), "nope.alice.flagship.services", null);
    for (const r of [none, anon, junk, unknown]) {
      expect(r.status).toBe(401);
      expect(JSON.stringify(r.body)).not.toContain(SERVER_ID);
    }
    expect(anon.headers?.["cache-control"]).toBe("private, no-store");
  });

  it("answers the owner's credential tokens (a phone or browser, also a second admin phone after recovery)", async () => {
    const irk = makeKey();
    const storage = await setup({ irk, identity: makeKey() });
    const sealed = await deposit(storage);
    for (const cred of ["admin-phone", "admin-phone-2", "browser"]) {
      const r = await handleGetSealedLuksKey(readDeps(storage), HOST, `Bearer ${await ownerToken(storage, cred)}`);
      expect(r.status).toBe(200);
      expect((r.body as { backup: unknown }).backup).toEqual(sealed);
    }
  });

  it("refuses a box's own read token: no server reads the account's disk deposit", async () => {
    const irk = makeKey();
    const identity = makeKey();
    const storage = await setup({ irk, identity });
    await deposit(storage);
    const nonceHex = "bb".repeat(16);
    const box = { username: USERNAME, serverDomain: HOST, stkPubHex: bytesToHex(identity.publicKey), issuedAt: Date.now(), nonceHex };
    const token = await minted(storage, { body: { box, signature: signBoxReadTokenRequest(box, identity) } });
    expect((await handleGetSealedLuksKey(readDeps(storage), HOST, `Bearer ${token}`)).status).toBe(401);
  });

  it("refuses another account's token", async () => {
    const irk = makeKey();
    const storage = await setup({ irk, identity: makeKey() });
    await deposit(storage);
    const token = await credentialReadToken(credentialDeps(storage), "mallory");
    expect((await handleGetSealedLuksKey(readDeps(storage), HOST, `Bearer ${token}`)).status).toBe(401);
  });

  it("answers a demo account without a token, as /pods does", async () => {
    const irk = makeKey();
    const storage = await setup({ irk, identity: makeKey() });
    await deposit(storage);
    await storage.demoUsers.insert({ username: USERNAME } as DemoUserRecord);
    expect(await storage.usernames.setDemo(USERNAME, true)).toBe(true);
    expect((await handleGetSealedLuksKey(readDeps(storage), HOST, null)).status).toBe(200);
  });
});

describe("the disk-key backup v3 (pq-suites.md §31.2)", () => {
  it("refuses the §24 deposit form, another version and a malformed copy", async () => {
    const identity = makeKey();
    const storage = await setup({ irk: makeKey(), identity });
    const issuedAt = Date.now();
    const old = { request: { serverId: HOST, sealedKey: backup().sealed, issuedAt }, signature: bytesToHex(signPutSealedLuksKey({ serverId: HOST, sealedKey: hexBytes(backup().sealed), issuedAt }, identity)) };
    const r1 = await handlePutSealedLuksKey(putDeps(storage), HOST, old);
    expect(r1.status).toBe(400);
    expect((r1.body as { code: string }).code).toBe("bad-encoding");
    const r2 = await handlePutSealedLuksKey(putDeps(storage), HOST, putBody({ ...backup(), v: 2 }, identity));
    expect((r2.body as { code: string }).code).toBe("unsupported-version");
    const r3 = await handlePutSealedLuksKey(putDeps(storage), HOST, putBody({ ...backup(), issuedAt: 5 }, identity));
    expect((r3.body as { code: string }).code).toBe("bad-encoding");
    expect(await storage.luksKeys.getSealed(HOST)).toBeUndefined();
  });

  it("keeps one copy per server: the same or a newer account key replaces it, an older one is refused", async () => {
    const identity = makeKey();
    const storage = await setup({ irk: makeKey(), identity });
    expect((await handlePutSealedLuksKey(putDeps(storage), HOST, putBody(backup(2), identity))).status).toBe(200);
    expect((await handlePutSealedLuksKey(putDeps(storage), HOST, putBody(backup(1), identity))).status).toBe(409);
    expect((await storage.luksKeys.getSealed(HOST))?.umkEpoch).toBe(2);
    const same = backup(2);
    expect((await handlePutSealedLuksKey(putDeps(storage), HOST, putBody(same, identity))).status).toBe(200);
    expect(JSON.parse((await storage.luksKeys.getSealed(HOST))!.wireJson)).toEqual(same);
    expect((await handlePutSealedLuksKey(putDeps(storage), HOST, putBody(backup(3), identity))).status).toBe(200);
    expect((await storage.luksKeys.getSealed(HOST))?.umkEpoch).toBe(3);
  });

  it("refuses a stale copy", async () => {
    const identity = makeKey();
    const storage = await setup({ irk: makeKey(), identity });
    expect((await handlePutSealedLuksKey(putDeps(storage), HOST, putBody(backup(), identity, HOST, Date.now() - 10 * 60_000))).status).toBe(403);
  });
});
