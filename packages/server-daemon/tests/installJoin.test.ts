/**
 * The install-time server join (pq-suites.md §28.12) against `.com`'s own handlers: the box fills the reserved slot with
 * its keys (signed through keyd's sign policy), commands are accepted only once the history holds exactly those keys,
 * and a second machine holding the same recipe, at the same moment or later, gets nothing.
 */
import { randomBytes } from "node:crypto";
import { mkdtemp, readFile, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ed25519 } from "@noble/curves/ed25519.js";
import { describe, expect, it } from "vitest";
import {
  deriveJoinKey,
  founderGenesis,
  generateCredentialSecrets,
  hybridSign,
  hybridSigKeygen,
  messagePurpose,
  pqKeyId,
  reserveJoinSlots,
  signRecipeAuthPin,
  slotsChange,
  verifyBoxReadTokenRequest,
  type AuthHop,
  type CredentialSecrets,
} from "@flagship/protocol";
import { handleGetAuthState, handlePostAuthState, loadAuthHead, storeGenesis, type AuthStateServiceDeps } from "@flagship/control-plane";
import { KeydService } from "@flagship/keyd";
import { InMemoryAuthStateStorage } from "@flagship/storage";
import { BOX_SIGN_PURPOSES, checkSign } from "../../keyd/src/policy.js";
import { serverIdForDomain } from "../src/commandRoute.js";
import { bootKeyIdOf, InstallJoinError, joinAccount, joinOnce, persistInstallAuthorityPin, serverIdOf, type InstallJoinOptions } from "../src/installJoin.js";

const NOW = Date.UTC(2026, 11, 6);
const DOMAIN = "home.harry.flagship.services";
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

async function world() {
  const store = new InMemoryAuthStateStorage();
  const accountId = hex(randomBytes(16));
  const founder = generateCredentialSecrets("phone") as Required<CredentialSecrets>;
  const g = founderGenesis({ accountId, personId: hex(randomBytes(16)), umk: randomBytes(32), founder, issuedAt: NOW });
  const deps: AuthStateServiceDeps = {
    store,
    replay: () => {
      throw new Error("no commands");
    },
    now: () => NOW + 60_000,
  };
  expect((await storeGenesis(deps, "harry", g.hop)).ok).toBe(true);
  const head = async () => (await loadAuthHead(store, accountId))!;
  const post = async (hop: AuthHop) => (await handlePostAuthState(deps, accountId, { hops: [hop] })).status;

  // The creating admin: reserve the slot, then sign the recipe's pin over that head.
  const secret = randomBytes(32);
  const h0 = await head();
  const slots = reserveJoinSlots(h0.body, { domain: DOMAIN, enrolKey: deriveJoinKey(secret).pub, expiresAt: NOW + 3_600_000, unlockMode: "approve", signer: g.credId }, NOW + 1000);
  expect(await post(slotsChange(h0, slots, { credId: g.credId, secrets: founder }, NOW + 1000))).toBe(200);
  const h1 = await head();
  const authPin = signRecipeAuthPin(
    { v: 1, accountId, genesisHash: h0.stateHash, headVersion: h1.body.version, headHash: h1.stateHash, serverDomain: DOMAIN, serial: "fs-order", joinKeyId: deriveJoinKey(secret).pub.id, issuedAt: NOW + 2000 },
    founder,
  );

  /** `.com` as one machine sees it: each machine registered its own key (both admitted, to test the history's rules). */
  const comFor = (stkEd: string) => (async (input: string | URL, init?: RequestInit) => {
    const u = new URL(String(input));
    const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    if (u.pathname.endsWith("/read-token")) {
      const b = JSON.parse(String(init!.body));
      return verifyBoxReadTokenRequest(b.box, b.signature, Buffer.from(b.box.stkPubHex, "hex")) ? json(200, { token: "t" }) : json(401, {});
    }
    const mine = { ...deps, registeredServer: async () => ({ username: "harry", identityPubKeyHex: stkEd }) };
    const r = init?.method === "POST"
      ? await handlePostAuthState(mine, accountId, JSON.parse(String(init.body)))
      : await handleGetAuthState(mine, accountId, u.searchParams.get("after"));
    return json(r.status, r.body);
  }) as typeof fetch;

  /** A machine that booted this recipe: fresh keys, joining through keyd's own sign policy. */
  const machine = () => {
    const stkSeed = randomBytes(32);
    const pk = hybridSigKeygen(stkSeed, randomBytes(32));
    const stkEd = hex(pk.publicKey.subarray(0, 32));
    const stkMldsa = hex(pk.publicKey.subarray(32));
    const keys = {
      serverId: serverIdOf(stkEd, stkMldsa), domain: DOMAIN, stkEd, stkMldsa,
      bootKeyId: hex(randomBytes(32)), boxKemId: hex(randomBytes(32)), custody: "software" as const,
    };
    const o: InstallJoinOptions = {
      controlOrigin: "https://com.test",
      username: "harry",
      serverDomain: DOMAIN,
      pin: { accountId, genesisHash: h0.stateHash, headVersion: h1.body.version, headHash: h1.stateHash },
      authPin,
      serial: "fs-order",
      enrolmentSecret: secret,
      keys,
      stkPub: ed25519.getPublicKey(stkSeed),
      signAsBox: (m) => ed25519.sign(m, stkSeed),
      signJoin: (m) => {
        checkSign(m, stkEd, BOX_SIGN_PURPOSES, { mldsaPubHex: stkMldsa });
        return hybridSign(pk.secretKey, messagePurpose(m), m);
      },
      fetchImpl: comFor(stkEd),
      now: () => NOW + 60_000,
    };
    return { o, keys, stkEd };
  };
  return { head, machine, secret, authPin };
}

const code = (p: Promise<unknown>) => p.then(() => "ok", (e: unknown) => (e instanceof InstallJoinError ? e.code : String(e)));

describe("the install-time server join", () => {
  it("fills the slot, and only then does the box accept commands, under its exact keys", async () => {
    const w = await world();
    const m = w.machine();
    const own = { stkEd: m.keys.stkEd, stkMldsa: m.keys.stkMldsa };
    expect(serverIdForDomain(await w.head(), DOMAIN, own)).toBeNull();
    const r = await joinAccount(m.o);
    const head = await w.head();
    expect(r).toEqual({ version: head.body.version, serverId: m.keys.serverId });
    expect(head.body.servers).toEqual([{ ...m.keys, unlockMode: "approve" }]);
    expect(head.body.slots).toBeUndefined();
    expect(serverIdForDomain(head, DOMAIN, own)).toBe(m.keys.serverId);
    expect(serverIdForDomain(head, DOMAIN, { ...own, stkMldsa: null })).toBeNull();
    expect(serverIdForDomain(head, DOMAIN, { ...own, stkMldsa: w.machine().keys.stkMldsa })).toBeNull();
    // Run again (a retried install): already joined, nothing posted.
    expect(await joinOnce(m.o)).toEqual(r);
    expect((await w.head()).stateHash).toBe(head.stateHash);
  });

  it("pins keyd from the verified recipe before publishing the server join", async () => {
    const w = await world();
    const machine = w.machine();
    const root = await mkdtemp(join(tmpdir(), "flagship-join-authority-"));
    const stateDir = join(root, "keyd");
    const pinFile = join(stateDir, "authority.json");

    await expect(joinOnce({
      ...machine.o,
      pinAuthority: async () => { throw new Error("pin not saved"); },
    })).rejects.toThrow("pin not saved");
    expect((await w.head()).body.servers).toEqual([]);

    const opts = { ...machine.o, pinAuthority: (pin: InstallJoinOptions["pin"]) => persistInstallAuthorityPin(stateDir, pin) };
    const joined = await joinOnce(opts);
    expect(JSON.parse(await readFile(pinFile, "utf8"))).toEqual({
      v: 1, accountId: machine.o.pin.accountId, genesisHash: machine.o.pin.genesisHash,
      head: { version: machine.o.pin.headVersion, stateHash: machine.o.pin.headHash },
    });
    expect((await stat(pinFile)).mode & 0o777).toBe(0o600);
    const keyd = new KeydService({ identitySeed: randomBytes(32), authorityPinPath: pinFile });
    expect(() => keyd.handle({ id: 1, op: "authority.project", args: { chain: [] } })).toThrow("no-boot-share");
    expect(await joinOnce(opts)).toEqual(joined);
    await expect(persistInstallAuthorityPin(stateDir, {
      ...machine.o.pin, genesisHash: "aa".repeat(32),
    })).rejects.toThrow("already pinned to a different account");
  });

  it("gives one of two machines with the same recipe the server, even at once, and the other nothing", async () => {
    const w = await world();
    const a = w.machine();
    const b = w.machine();
    const results = await Promise.allSettled([joinOnce(a.o), joinOnce(b.o)]);
    const head = await w.head();
    expect(head.body.servers).toHaveLength(1);
    expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(1);
    const loser = head.body.servers[0]!.stkEd === a.stkEd ? b : a;
    expect(await code(joinAccount({ ...loser.o, waitMs: 0 }))).toBe("slot-unavailable");
    expect((await w.head()).stateHash).toBe(head.stateHash);
  });

  it("refuses a recipe whose pin names another enrolment key or order", async () => {
    const w = await world();
    const m = w.machine();
    expect(await code(joinOnce({ ...m.o, enrolmentSecret: randomBytes(32) }))).toBe("bad-pin");
    expect(await code(joinOnce({ ...m.o, serial: "other" }))).toBe("bad-pin");
    expect(await code(joinOnce({
      ...m.o, pin: { ...m.o.pin, headVersion: 1, headHash: m.o.pin.genesisHash },
    }))).toBe("bad-pin");
    expect((await w.head()).body.servers).toEqual([]);
  });

  it("names the boot key by its hybrid id, and a key nobody holds without one", async () => {
    const dir = await mkdtemp(join(tmpdir(), "flagship-join-boot-"));
    const edSeed = randomBytes(32);
    const mldsaSeed = randomBytes(32);
    const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), edSeed]);
    await writeFile(join(dir, "flagship-boot-key.pem"), `-----BEGIN PRIVATE KEY-----\n${der.toString("base64")}\n-----END PRIVATE KEY-----\n`);
    await writeFile(join(dir, "flagship-boot-mldsa.key"), `${hex(mldsaSeed)}\n`);
    expect(await bootKeyIdOf(dir)).toBe(hex(pqKeyId(0x0002, hybridSigKeygen(edSeed, mldsaSeed).publicKey)));
    const none = join(dir, "none");
    expect(await bootKeyIdOf(none)).not.toBe(await bootKeyIdOf(none));
  });
});
