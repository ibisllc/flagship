import { describe, expect, it } from "vitest";
import { sha256 } from "@noble/hashes/sha256";
import { InMemoryCommandReplayStore, authCodeCanonicalBytes, ed, signServerRegister, type AuthCode, type Keypair } from "@flagship/protocol";
import { InMemoryAuthStateStorage, InMemoryStorage } from "@flagship/storage";
import { accountCommand, lifecycleAccount, seedLifecycleAccount } from "./support/lifecycleAccount.js";
import type { RecipeAccountPart } from "../src/recipeAccount.js";
import { testRecipeCa } from "./support/recipeCa.js";
import { COMMAND_AUTH_CODE_SIGNATURE, handleAuthCodeIssue, type AuthCodeDeps } from "../src/authCode.js";
import { handleServerRegister } from "../src/serverRegister.js";

// `com.server-create` (Q01 P34): an AuthCode is admitted on a command from a credential holding `admin`, with no IRK
// signature and no admin-root approval; the box registers with the zero marker.

const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
const key = (seed: number): Keypair => { const k = new Uint8Array(32).fill(seed); return { privateKey: k, publicKey: ed.getPublicKey(k) }; };
const NOW = Date.UTC(2026, 11, 1);
const ACCOUNT = lifecycleAccount(NOW);
const IRK = key(3);
const BOX = key(5);
const wire = (c: AuthCode) => ({ ...c, delegatedPubKey: hex(c.delegatedPubKey), userPubKey: hex(c.userPubKey) });

async function setup(over: Partial<AuthCodeDeps> = {}) {
  const storage = new InMemoryStorage();
  await storage.usernames.put({ username: "fresh-poppy", irkPubHex: hex(IRK.publicKey), claimedAt: 1, adminRootPubHex: "ee".repeat(32) });
  const authStates = new InMemoryAuthStateStorage();
  await seedLifecycleAccount(authStates, "fresh-poppy", ACCOUNT, NOW);
  const replay = new InMemoryCommandReplayStore();
  const deps: AuthCodeDeps = { storage: storage.authCodes, usernames: storage.usernames, authState: { store: authStates, replay: () => replay }, now: () => NOW, ...over };
  return { storage, deps };
}

const code = (serial = "cmdserial01"): AuthCode => ({
  version: 1, serial, username: "fresh-poppy", serverName: "home", serverDomain: "home.fresh-poppy.flagship.services",
  delegatedPubKey: BOX.publicKey, userPubKey: IRK.publicKey, issuedAt: NOW, expiresAt: NOW + 3_600_000,
});
const create = (c: AuthCode, cred = ACCOUNT.lifecycle, over: Record<string, unknown> = {}) => ({
  code: wire(c),
  command: accountCommand(ACCOUNT, { op: "com.server-create", payload: { name: c.serverName, authCodeDigest: hex(sha256(authCodeCanonicalBytes(c))), ...over }, now: NOW, cred }),
});

function registerBody(c: AuthCode, sigHex = COMMAND_AUTH_CODE_SIGNATURE) {
  const nonce = new Uint8Array(16).fill(9);
  const req = { authCode: c, authCodeUserSignature: Uint8Array.from(sigHex.match(/../g)!, (b) => parseInt(b, 16)), serverIdentityPubKey: BOX.publicKey, issuedAt: NOW, nonce };
  return { request: { authCode: wire(c), authCodeUserSignature: sigHex, serverIdentityPubKey: hex(BOX.publicKey), issuedAt: NOW, nonce: hex(nonce) }, signature: hex(signServerRegister(req, BOX)) };
}

describe("com.server-create", () => {
  it("admits a code on a command and the box registers with the marker", async () => {
    const { storage, deps } = await setup();
    const c = code();
    expect((await handleAuthCodeIssue(deps, create(c))).status).toBe(200);
    expect((await storage.authCodes.get(c.serial))?.userSignatureHex).toBe(COMMAND_AUTH_CODE_SIGNATURE);
    const reg = await handleServerRegister({ authCodes: storage.authCodes, servers: storage.servers, usernames: storage.usernames, now: () => NOW }, registerBody(c));
    expect(reg.status).toBe(200);
  });

  it("returns the account attestation only when a CA with a PQ lease can sign it", async () => {
    const { deps } = await setup();
    const r = await handleAuthCodeIssue(deps, create(code()));
    expect((r.body as { recipeAccount?: unknown }).recipeAccount).toBeUndefined();
    const { ca, pins, lease } = await testRecipeCa(NOW);
    const signed = await handleAuthCodeIssue({ ...deps, recipeCa: ca }, create(code("cmdserial02")));
    const part = (signed.body as { recipeAccount: RecipeAccountPart }).recipeAccount;
    expect(part.lease.endorsementId).toBe(lease.endorsementId);
    expect(part.account).toMatchObject({ username: "fresh-poppy", serial: "cmdserial02", credId: ACCOUNT.lifecycle.id, expiresAt: NOW + 3_600_000 });
    expect(pins.caLeasePq.keyIds).toContain(ca.pin!.keyIds[0]);
  });

  it("refuses a credential without admin, a stranger, a foreign account and another code", async () => {
    const { storage, deps } = await setup();
    const c = code();
    expect((await handleAuthCodeIssue(deps, create(c, ACCOUNT.browser))).status).toBe(403);
    expect((await handleAuthCodeIssue(deps, create(c, ACCOUNT.stranger))).status).toBe(403);
    expect((await handleAuthCodeIssue(deps, create(c, ACCOUNT.lifecycle, { authCodeDigest: "11".repeat(32) }))).status).toBe(400);
    expect((await handleAuthCodeIssue(deps, create(c, ACCOUNT.lifecycle, { name: "other" }))).status).toBe(400);
    expect(await storage.authCodes.get(c.serial)).toBeUndefined();
    await storage.usernames.put({ username: "other-name", irkPubHex: hex(IRK.publicKey), claimedAt: 1 });
    const foreign = { ...c, username: "other-name", serverDomain: "home.other-name.flagship.services" };
    expect((await handleAuthCodeIssue(deps, create(foreign))).status).toBe(403);
  });

  it("the marker registers only a code a command admitted", async () => {
    const { storage } = await setup();
    const c = code("irkserial01");
    await storage.authCodes.put({
      serial: c.serial, username: c.username, serverName: c.serverName, serverDomain: c.serverDomain,
      delegatedPubKeyHex: hex(c.delegatedPubKey), userPubKeyHex: hex(c.userPubKey), userSignatureHex: "ab".repeat(64),
      issuedAt: c.issuedAt, expiresAt: c.expiresAt, status: "active", recordedAt: NOW,
    });
    const reg = await handleServerRegister({ authCodes: storage.authCodes, servers: storage.servers, usernames: storage.usernames, now: () => NOW }, registerBody(c));
    expect(reg.status).toBe(403);
  });

  it("the IRK-signed issue is refused on a real account", async () => {
    const { deps } = await setup();
    const c = code();
    const r = await handleAuthCodeIssue(deps, { code: wire(c), signature: "ab".repeat(64) });
    expect(r.status).toBe(403);
    expect((await handleAuthCodeIssue(deps, create(c))).status).toBe(200);
  });
});
