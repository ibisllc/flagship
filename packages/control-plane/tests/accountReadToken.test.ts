import { describe, expect, it } from "vitest";
import { ed, signBoxReadTokenRequest, type Keypair } from "@flagship/protocol";
import { InMemoryStorage, type DemoUserRecord } from "@flagship/storage";
import {
  handleMintAccountReadToken,
  peekAccountReadToken,
  requireAccountRead,
  requireServerRead,
  type AccountReadTokenDeps,
} from "../src/accountReadToken.js";
import { handlePostAuthState } from "../src/authStateService.js";
import { rightsAudienceOf } from "../src/featureRightsIssuer.js";
import { InMemoryCommandReplayStore } from "@flagship/protocol";
import { InMemoryAuthStateStorage, type AuthStateStorage } from "@flagship/storage";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { credentialReadToken, fixtureCommand, fixtureCredential, FIXTURE_ACCOUNT_ID, seedCredentialAccount } from "./support/credentialAccount.js";

const V = JSON.parse(readFileSync(resolve(__dirname, "../../protocol/test-vectors/auth-state/vectors.json"), "utf8"));
const U = "plucky-avocet";
const NOW: number = V.now;
const DOMAIN = `home3.${U}.flagship.services`;

function key(seed: number): Keypair {
  const privateKey = Uint8Array.from({ length: 32 }, (_, i) => (seed + i) & 0xff);
  return { privateKey, publicKey: ed.getPublicKey(privateKey) };
}
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

class Nonces {
  seen = new Set<string>();
  async claim(k: string) {
    if (this.seen.has(k)) return false;
    this.seen.add(k);
    return true;
  }
}

async function harness(secret: string | null = "s3cret") {
  const storage = new InMemoryStorage();
  const irk = key(1);
  const stk = key(80);
  await storage.usernames.put({ username: U, irkPubHex: hex(irk.publicKey), claimedAt: 1 });
  await storage.servers.put({ serverDomain: DOMAIN, username: U, identityPubKeyHex: hex(stk.publicKey), registeredAt: 1 });
  let now = NOW;
  const authStates: AuthStateStorage = new InMemoryAuthStateStorage();
  const replay = new InMemoryCommandReplayStore();
  const deps: AccountReadTokenDeps & { authStates: AuthStateStorage } = {
    secret: secret ?? undefined,
    usernames: storage.usernames,
    servers: storage.servers,
    demoUsers: storage.demoUsers,
    nonces: new Nonces(),
    authStates,
    commandReplay: () => replay,
    now: () => now,
  };
  return { storage, deps, irk, stk, advance: (ms: number) => { now += ms; } };
}

function boxBody(stk: Keypair, nonceHex = "bb".repeat(16)) {
  const box = { username: U, serverDomain: DOMAIN, stkPubHex: hex(stk.publicKey), issuedAt: NOW, nonceHex };
  return { box, signature: signBoxReadTokenRequest(box, stk) };
}

async function mint(deps: AccountReadTokenDeps, input: Parameters<typeof handleMintAccountReadToken>[2]) {
  const r = await handleMintAccountReadToken(deps, U, input);
  return { status: r.status, token: (r.body as { token?: string }).token, body: r.body };
}

const read = (deps: AccountReadTokenDeps, token?: string, user = U) =>
  requireAccountRead(deps, user, token ? `Bearer ${token}` : null);

/** Moves the fixture account to g3, which drops admin-phone-2. */
async function dropAdminPhone2(h: Awaited<ReturnType<typeof harness>>) {
  const r = await handlePostAuthState(
    { store: h.deps.authStates, replay: () => new InMemoryCommandReplayStore(), now: () => NOW },
    FIXTURE_ACCOUNT_ID,
    { hops: [V.fixtures.hops.g2, V.fixtures.hops.g3] },
  );
  expect(r.status).toBe(200);
}

describe("minting an account read token", () => {
  it("mints for a credential of the account by its com.read-token command, the same token on a retry", async () => {
    const h = await harness();
    await seedCredentialAccount(h.deps.authStates, U);
    const command = fixtureCommand("com.read-token", { scope: "account" }, { now: NOW });
    const first = await mint(h.deps, { body: { command } });
    expect(first.status).toBe(200);
    expect(first.token).toMatch(/^art1\./);
    const again = await mint(h.deps, { body: { command } });
    expect(again.token).toBe(first.token);
    expect((await peekAccountReadToken("s3cret", `Bearer ${first.token}`))?.sub).toBe(`c:${fixtureCredential("admin-phone").id}`);
  });

  it("refuses an account-key (IRK) claim, a device request, a stranger's command and an account with no state", async () => {
    const h = await harness();
    expect((await mint(h.deps, { body: { auth: { username: U }, authSignature: "00".repeat(64) } })).status).toBe(403);
    expect((await mint(h.deps, { body: { command: fixtureCommand("com.read-token", { scope: "account" }, { now: NOW }) } })).status).not.toBe(200);
    await seedCredentialAccount(h.deps.authStates, U);
    const stranger = fixtureCommand("com.read-token", { scope: "account" }, { now: NOW, cred: fixtureCredential("stranger") });
    expect((await mint(h.deps, { body: { command: stranger } })).status).not.toBe(200);
    const otherOp = fixtureCommand("recovery.cancel", { proposalHash: "00".repeat(32) }, { now: NOW, serverId: "account" });
    expect((await mint(h.deps, { body: { command: otherOp } })).status).not.toBe(200);
  });

  it("mints for one of the account's servers by its STK", async () => {
    const h = await harness();
    expect((await mint(h.deps, { body: boxBody(h.stk) })).status).toBe(200);
    expect((await mint(h.deps, { body: boxBody(key(81), "cc".repeat(16)) })).status).toBe(403);
    await h.storage.servers.revoke(DOMAIN, "lost", NOW);
    expect((await mint(h.deps, { body: boxBody(h.stk, "dd".repeat(16)) })).status).toBe(403);
  });

  it("is off without a secret", async () => {
    const h = await harness(null);
    expect((await mint(h.deps, { body: { command: fixtureCommand("com.read-token", { scope: "account" }, { now: NOW }) } })).status).toBe(503);
  });
});

describe("reading with an account read token", () => {
  it("refuses a read without a token, with another account's token, or with a tampered one", async () => {
    const h = await harness();
    const token = await credentialReadToken(h.deps, U);
    expect((await read(h.deps)).ok).toBe(false);
    expect((await read(h.deps, token, "other-user")).ok).toBe(false);
    const [p, payload, mac] = token.split(".");
    expect((await read(h.deps, `${p}.${payload}.${mac!.slice(0, -2)}AA`)).ok).toBe(false);
    expect((await read(h.deps, token)).ok).toBe(true);
  });

  it("stops working once the credential leaves the state or the server is revoked", async () => {
    const h = await harness();
    const byAdmin2 = await credentialReadToken(h.deps, U, { cred: fixtureCredential("admin-phone-2") });
    const byAdmin = await credentialReadToken(h.deps, U);
    const byBox = (await mint(h.deps, { body: boxBody(h.stk) })).token!;
    for (const t of [byAdmin2, byAdmin, byBox]) expect((await read(h.deps, t)).ok).toBe(true);
    await dropAdminPhone2(h);
    await h.storage.servers.revoke(DOMAIN, "lost", NOW);
    expect((await read(h.deps, byAdmin2)).ok).toBe(false);
    expect((await read(h.deps, byBox)).ok).toBe(false);
    expect((await read(h.deps, byAdmin)).ok).toBe(true);
  });

  it("expires after 30 days", async () => {
    const h = await harness();
    const token = await credentialReadToken(h.deps, U);
    h.advance(29 * 24 * 60 * 60_000);
    expect((await read(h.deps, token)).ok).toBe(true);
    h.advance(2 * 24 * 60 * 60_000);
    expect((await read(h.deps, token)).ok).toBe(false);
  });

  it("lets anyone read a demo account", async () => {
    const h = await harness(null);
    await h.storage.demoUsers.insert({ username: U } as DemoUserRecord);
    await h.storage.usernames.setDemo(U, true);
    expect(await read(h.deps)).toEqual({ ok: true, demo: true });
  });

  it("names a demo account's token signer, so a document issued to its box carries the box's audience", async () => {
    const h = await harness();
    await h.storage.demoUsers.insert({ username: U } as DemoUserRecord);
    await h.storage.usernames.setDemo(U, true);
    const byBox = (await mint(h.deps, { body: boxBody(h.stk) })).token!;
    expect(byBox).toMatch(/^art1\./);
    expect(await read(h.deps, byBox)).toEqual({ ok: true, demo: true, sub: `s:${DOMAIN}` });
    const r = await read(h.deps, byBox);
    expect(rightsAudienceOf(r.ok ? r.sub : undefined)).toBe(`s:${DOMAIN}`);
    expect(await read(h.deps, "art1.garbage")).toEqual({ ok: true, demo: true });
    expect(await read(h.deps)).toEqual({ ok: true, demo: true });
  });

  it("answers a refusal with 401 and no-store", async () => {
    const h = await harness();
    const r = await read(h.deps);
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.response.status).toBe(401);
      expect(r.response.headers?.["cache-control"]).toBe("private, no-store");
    }
  });
});

describe("a read token whose MAC was already checked", () => {
  it("is still refused the moment its credential leaves the state", async () => {
    const h = await harness();
    const token = await credentialReadToken(h.deps, U, { cred: fixtureCredential("admin-phone-2") });
    expect((await read(h.deps, token)).ok).toBe(true);
    await dropAdminPhone2(h);
    expect((await read(h.deps, token)).ok).toBe(false);
  });

  it("is not honoured under a different secret", async () => {
    const h = await harness();
    const token = await credentialReadToken(h.deps, U);
    expect((await read(h.deps, token)).ok).toBe(true);
    expect((await read({ ...h.deps, secret: "another-secret" }, token)).ok).toBe(false);
  });

  it("a forged MAC is never remembered as good", async () => {
    const h = await harness();
    const token = await credentialReadToken(h.deps, U);
    const [p, payload, mac] = token.split(".");
    const forged = `${p}.${payload}.${mac!.slice(0, -2)}AA`;
    for (let i = 0; i < 3; i++) expect((await read(h.deps, forged)).ok).toBe(false);
  });

  it("peekAccountReadToken reads the claims of a good token and nothing else", async () => {
    const h = await harness();
    const token = await credentialReadToken(h.deps, U);
    const claims = await peekAccountReadToken("s3cret", `Bearer ${token}`);
    expect(claims?.u).toBe(U);
    expect(claims?.sub).toBe(`c:${fixtureCredential("admin-phone").id}`);
    expect(await peekAccountReadToken("wrong", `Bearer ${token}`)).toBeNull();
    expect(await peekAccountReadToken("s3cret", "Bearer nonsense")).toBeNull();
    expect(await peekAccountReadToken("s3cret", null)).toBeNull();
    expect(await peekAccountReadToken(undefined, `Bearer ${token}`)).toBeNull();
  });
});

describe("a server's read of its own consume-once deposit", () => {
  const OTHER = `home4.${U}.flagship.services`;

  it("passes only with that server's own token", async () => {
    const h = await harness();
    const other = key(82);
    await h.storage.servers.put({ serverDomain: OTHER, username: U, identityPubKeyHex: hex(other.publicKey), registeredAt: 1 });
    const byBox = (await mint(h.deps, { body: boxBody(h.stk) })).token!;
    const bySibling = (await mint(h.deps, {
      body: (() => {
        const box = { username: U, serverDomain: OTHER, stkPubHex: hex(other.publicKey), issuedAt: NOW, nonceHex: "ee".repeat(16) };
        return { box, signature: hex(signBoxReadTokenRequest(box, (m) => ed.sign(m, other.privateKey))) };
      })(),
    })).token!;
    const byDevice = await credentialReadToken(h.deps, U);
    expect((await requireServerRead(h.deps, DOMAIN, null)).ok).toBe(false);
    expect((await requireServerRead(h.deps, DOMAIN, `Bearer ${byDevice}`)).ok).toBe(false);
    expect((await requireServerRead(h.deps, DOMAIN, `Bearer ${bySibling}`)).ok).toBe(false);
    expect((await requireServerRead(h.deps, DOMAIN.toUpperCase(), `Bearer ${byBox}`)).ok).toBe(true);
    expect((await requireServerRead(h.deps, "nobody.example.flagship.services", `Bearer ${byBox}`)).ok).toBe(false);
  });

  it("stops once the server is revoked; a demo account reads without a token", async () => {
    const h = await harness();
    const byBox = (await mint(h.deps, { body: boxBody(h.stk) })).token!;
    await h.storage.servers.revoke(DOMAIN, "lost", NOW);
    expect((await requireServerRead(h.deps, DOMAIN, `Bearer ${byBox}`)).ok).toBe(false);
    const demo = `home.demo-user.flagship.services`;
    await h.storage.servers.put({ serverDomain: demo, username: "demo-user", identityPubKeyHex: hex(key(90).publicKey), registeredAt: 1 });
    await h.storage.demoUsers.insert({ username: "demo-user" } as unknown as DemoUserRecord);
    await h.storage.usernames.put({ username: "demo-user", irkPubHex: hex(key(91).publicKey), claimedAt: 1, isDemo: true });
    expect((await requireServerRead(h.deps, demo, null)).ok).toBe(true);
  });
});
