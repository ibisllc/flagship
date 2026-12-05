import { describe, expect, it } from "vitest";
import {
  ed,
  signBoxReadTokenRequest,
  signPutSealedLuksKey,
  diskBackupManifestFields,
  diskKeyslotStatement,
  hybridSign,
  signDiskBackupManifest,
  PURPOSE_DISK_KEYSLOT,
  type DiskBackupManifestWire,
  type DiskBackupWire,
  type Keypair,
} from "@flagship/protocol";
import { InMemoryAuthStateStorage, InMemoryStorage, type DemoUserRecord } from "@flagship/storage";
import { readFileSync } from "node:fs";
import { handleMintAccountReadToken } from "../src/accountReadToken.js";
import { handleDiskKeyslotReport, handleGetSealedLuksKey, handlePutSealedLuksKey } from "../src/luksKeys.js";
import { credentialReadToken, fixtureCredential, withCredentialReads } from "./support/credentialAccount.js";

const HOST = "home.q01-fixture.flagship.services";
const USERNAME = "q01-fixture";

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
  await withHead(s);
  return s;
}

/** The shared vectors (pq-suites.md §31.2 R2): heads g1 (umkEpoch 1) and ur (umkEpoch 2), copies and STK seeds. */
const MV = JSON.parse(readFileSync(new URL("../../protocol/test-vectors/disk-backup-manifest/vectors.json", import.meta.url), "utf8"));
const AS = JSON.parse(readFileSync(new URL("../../protocol/test-vectors/auth-state/vectors.json", import.meta.url), "utf8"));
type Case = { name: string; input: Record<string, any>; output?: Record<string, any> };
const signCase = (n: string): Case => MV.cases.find((c: Case) => c.name === n);
const HOME = signCase("sign-home-gen1").input;
const WORK = signCase("sign-work-gen1").input;
const UMK2 = signCase("sign-home-umk2-gen4").input;
const P = hexBytes(MV.fixtures.passphrase);
const ACCOUNT_ID: string = MV.fixtures.accountId;
const SERVER_ID: string = MV.fixtures.servers.home;
const stkSecret = (c: Record<string, any>) => hexBytes(c.stkEdSeed + c.stkMldsaXi);
function hexBytes(h: string): Uint8Array {
  return Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
}
function backup(umkEpoch = 1): DiskBackupWire {
  return (umkEpoch === 2 ? UMK2 : HOME).backup;
}
/** The box's manifest for `wire` at `gen`, signed with `signer`'s STK (home by default). */
function manifest(wire: DiskBackupWire, gen: number, signer: Record<string, any> = HOME, issuedAt = 1_790_000_000_000): DiskBackupManifestWire {
  return signDiskBackupManifest(diskBackupManifestFields(wire, gen, P, issuedAt), stkSecret(signer), { deterministic: true });
}
/** The server's signed PUT body for `wire`. */
function putBody(wire: unknown, signer: Keypair, host = HOST, issuedAt = Date.now(), m: unknown = manifest(wire as DiskBackupWire, 1)) {
  const sealed = (wire as { sealed?: string }).sealed ?? "";
  return { request: { serverId: host, backup: wire, manifest: m, issuedAt }, signature: bytesToHex(signPutSealedLuksKey({ serverId: host, sealedKey: hexBytes(sealed), issuedAt }, signer)) };
}
/** Binds the account and stores `hop` (default g1) as its effective head. */
async function withHead(storage: InMemoryStorage, hop: any = AS.fixtures.hops.g1, version = 1): Promise<InMemoryAuthStateStorage> {
  const a = heads.get(storage) ?? new InMemoryAuthStateStorage();
  heads.set(storage, a);
  if (version === 1) await a.bindAccount(ACCOUNT_ID, USERNAME, 1);
  expect(await a.appendState({ accountId: ACCOUNT_ID, version, stateHash: String(version).repeat(64).slice(0, 64), transition: version === 1 ? "genesis" : "change", hopJson: JSON.stringify(hop), acceptedAt: version }, [])).toBe(true);
  return a;
}
const heads = new WeakMap<InMemoryStorage, InMemoryAuthStateStorage>();
const putDeps = (storage: InMemoryStorage) => ({ servers: storage.servers, usernames: storage.usernames, luksKeys: storage.luksKeys, authStates: heads.get(storage)! });
const code = (r: { body: unknown }) => (r.body as { code?: string }).code;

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
  await storage.luksKeys.putSealed({ serverDomain: HOST, keyslotGen: 1, serverId: SERVER_ID, accountId: ACCOUNT_ID, umkEpoch: 1, wireJson: JSON.stringify(wire), manifestJson: JSON.stringify(manifest(wire, 1)), storedAt: 3 });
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

describe("the disk-key backup v3 and its manifest (pq-suites.md §31.2 R2)", () => {
  it("refuses the §24 deposit form, another version, a malformed copy and a deposit without a manifest", async () => {
    const identity = makeKey();
    const storage = await setup({ irk: makeKey(), identity });
    const issuedAt = Date.now();
    const old = { request: { serverId: HOST, sealedKey: backup().sealed, issuedAt }, signature: bytesToHex(signPutSealedLuksKey({ serverId: HOST, sealedKey: hexBytes(backup().sealed), issuedAt }, identity)) };
    const r1 = await handlePutSealedLuksKey(putDeps(storage), HOST, old);
    expect(r1.status).toBe(400);
    expect(code(r1)).toBe("bad-encoding");
    expect(code(await handlePutSealedLuksKey(putDeps(storage), HOST, putBody({ ...backup(), v: 2 }, identity, HOST, Date.now(), manifest(backup(), 1))))).toBe("unsupported-version");
    expect(code(await handlePutSealedLuksKey(putDeps(storage), HOST, putBody({ ...backup(), issuedAt: 5 }, identity, HOST, Date.now(), manifest(backup(), 1))))).toBe("bad-encoding");
    const bare = putBody(backup(), identity);
    delete (bare.request as { manifest?: unknown }).manifest;
    expect(code(await handlePutSealedLuksKey(putDeps(storage), HOST, bare))).toBe("bad-encoding");
    expect(await storage.luksKeys.listSealed(HOST)).toEqual([]);
  });

  it("verifies the manifest under the STK the effective head lists", async () => {
    const identity = makeKey();
    const storage = await setup({ irk: makeKey(), identity });
    const byWork = await handlePutSealedLuksKey(putDeps(storage), HOST, putBody(backup(), identity, HOST, Date.now(), manifest(backup(), 1, WORK)));
    expect([byWork.status, code(byWork)]).toEqual([403, "bad-signature"]);
    const t = { ...manifest(backup(), 1), keyslotGen: 2 };
    expect(code(await handlePutSealedLuksKey(putDeps(storage), HOST, putBody(backup(), identity, HOST, Date.now(), t)))).toBe("bad-signature");
    const workCopy = await handlePutSealedLuksKey(putDeps(storage), HOST, putBody(WORK.backup, identity, HOST, Date.now(), manifest(WORK.backup, 1, WORK)));
    expect([workCopy.status, code(workCopy)]).toEqual([403, "wrong-server"]);
    const ok = await handlePutSealedLuksKey(putDeps(storage), HOST, putBody(backup(), identity));
    expect(ok).toEqual({ status: 200, body: { ok: true, keyslotGen: 1 } });
  });

  it("checks the account, the recipient and the epoch against the head", async () => {
    const identity = makeKey();
    const storage = await setup({ irk: makeKey(), identity });
    // umkEpoch 2's copy against the g1 head (umkEpoch 1).
    const r = await handlePutSealedLuksKey(putDeps(storage), HOST, putBody(backup(2), identity, HOST, Date.now(), manifest(backup(2), 1)));
    expect([r.status, code(r)]).toEqual([409, "backup-recipient"]);
    const other = await setup({ irk: makeKey(), identity });
    await heads.get(other)!.renameAccount(ACCOUNT_ID, "bob");
    expect(code(await handlePutSealedLuksKey(putDeps(other), HOST, putBody(backup(), identity)))).toBe("wrong-account");
    const none = new InMemoryStorage();
    await none.usernames.put({ username: USERNAME, irkPubHex: bytesToHex(makeKey().publicKey), claimedAt: 1 });
    await none.servers.put({ serverDomain: HOST, username: USERNAME, identityPubKeyHex: bytesToHex(identity.publicKey), registeredAt: 2 });
    const bare = new InMemoryAuthStateStorage();
    await bare.bindAccount(ACCOUNT_ID, USERNAME, 1);
    heads.set(none, bare);
    expect(code(await handlePutSealedLuksKey(putDeps(none), HOST, putBody(backup(), identity)))).toBe("no-auth-state");
  });

  it("at install (no head lists the server yet) checks only that the manifest describes the copy", async () => {
    const identity = makeKey();
    const storage = new InMemoryStorage();
    await storage.usernames.put({ username: USERNAME, irkPubHex: bytesToHex(makeKey().publicKey), claimedAt: 1 });
    await storage.servers.put({ serverDomain: HOST, username: USERNAME, identityPubKeyHex: bytesToHex(identity.publicKey), registeredAt: 2 });
    const g1 = AS.fixtures.hops.g1;
    await withHead(storage, { ...g1, body: { ...g1.body, servers: g1.body.servers.filter((x: { serverId: string }) => x.serverId !== SERVER_ID) } });
    const other = manifest(WORK.backup, 1, WORK);
    expect(code(await handlePutSealedLuksKey(putDeps(storage), HOST, putBody(backup(), identity, HOST, Date.now(), other)))).toBe("bad-encoding");
    expect((await handlePutSealedLuksKey(putDeps(storage), HOST, putBody(backup(), identity))).status).toBe(200);
  });

  it("keeps the current and the previous keyslot generation and refuses an older one", async () => {
    const identity = makeKey();
    const storage = await setup({ irk: makeKey(), identity });
    const put = (gen: number) => handlePutSealedLuksKey(putDeps(storage), HOST, putBody(backup(), identity, HOST, Date.now(), manifest(backup(), gen)));
    for (const g of [1, 2, 3]) expect((await put(g)).status).toBe(200);
    expect((await storage.luksKeys.listSealed(HOST)).map((c) => c.keyslotGen)).toEqual([3, 2]);
    const older = await put(1);
    expect([older.status, code(older)]).toEqual([409, "backup-generation"]);
    expect((await put(3)).status).toBe(200);
    const got = await handleGetSealedLuksKey(readDeps(storage), HOST, `Bearer ${await ownerToken(storage)}`);
    const body = got.body as { keyslotGen: number; manifest: DiskBackupManifestWire; copies: Array<{ keyslotGen: number }>; status: string };
    expect([body.keyslotGen, body.manifest.keyslotGen, body.copies.map((c) => c.keyslotGen), body.status]).toEqual([3, 3, [3, 2], "unchecked"]);
  });

  it("refuses a stale copy", async () => {
    const identity = makeKey();
    const storage = await setup({ irk: makeKey(), identity });
    expect((await handlePutSealedLuksKey(putDeps(storage), HOST, putBody(backup(), identity, HOST, Date.now() - 10 * 60_000))).status).toBe(403);
  });
});

describe("keyd's keyslot report on the heartbeat", () => {
  const report = (gen: number, signer: Record<string, any> = HOME, serverId = SERVER_ID) => {
    const r = { serverId, keyslotGen: gen, issuedAt: 1_790_000_000_000 };
    return { ...r, sig: bytesToHex(hybridSign(stkSecret(signer), PURPOSE_DISK_KEYSLOT, diskKeyslotStatement(r))) };
  };
  it("keeps a report verified under the head's STK, the highest generation, and serves it with the copy", async () => {
    const storage = await setup({ irk: makeKey(), identity: makeKey() });
    const deps = { luksKeys: storage.luksKeys, authStates: heads.get(storage)! };
    const reg = { serverDomain: HOST, username: USERNAME };
    expect(await handleDiskKeyslotReport(deps, reg, report(4, WORK))).toBe(false);
    expect(await handleDiskKeyslotReport(deps, reg, report(4, HOME, MV.fixtures.servers.work))).toBe(false);
    expect(await handleDiskKeyslotReport(deps, reg, { ...report(4), keyslotGen: 5 })).toBe(false);
    expect(await handleDiskKeyslotReport(deps, { ...reg, username: "bob" }, report(4))).toBe(false);
    expect(await handleDiskKeyslotReport(deps, reg, report(4))).toBe(true);
    expect(await handleDiskKeyslotReport(deps, reg, report(2))).toBe(true);
    expect((await storage.luksKeys.getKeyslot(HOST))?.keyslotGen).toBe(4);
    await deposit(storage);
    const got = await handleGetSealedLuksKey(readDeps(storage), HOST, `Bearer ${await ownerToken(storage)}`);
    expect((got.body as { keyslotReport: { keyslotGen: number } }).keyslotReport.keyslotGen).toBe(4);
  });
});
