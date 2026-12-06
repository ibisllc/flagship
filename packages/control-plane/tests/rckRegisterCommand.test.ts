import { describe, expect, it } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import { InMemoryCommandReplayStore, rckRegisterServerRef } from "@flagship/protocol";
import { InMemoryAuthStateStorage, InMemoryStorage } from "@flagship/storage";
import { accountCommand, lifecycleAccount, seedLifecycleAccount } from "./support/lifecycleAccount.js";
import { handleRegisterRck, type RoutingDeps } from "../src/routing.js";

// `com.rck-register` (Q01 P34, closes D15): an RCK is registered by a command from a credential holding `admin`.

const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
const NOW = Date.UTC(2026, 11, 1);
const ACCOUNT = lifecycleAccount(NOW);
const RCK = hex(ed25519.getPublicKey(new Uint8Array(32).fill(7)));
const SUB = "home.fresh-poppy.flagship.services";

async function setup(over: Partial<RoutingDeps> = {}) {
  const storage = new InMemoryStorage();
  await storage.usernames.put({ username: "fresh-poppy", irkPubHex: "ab".repeat(32), claimedAt: 1 });
  const authStates = new InMemoryAuthStateStorage();
  await seedLifecycleAccount(authStates, "fresh-poppy", ACCOUNT, NOW);
  const replay = new InMemoryCommandReplayStore();
  const deps: RoutingDeps = {
    routing: storage.routing,
    usernames: storage.usernames,
    authState: { store: authStates, replay: () => replay },
    now: () => NOW,
    ...over,
  };
  return { storage, deps };
}

const reg = (cred: typeof ACCOUNT.lifecycle, subdomain = SUB, rckPub = RCK, ref = rckRegisterServerRef(subdomain)) =>
  ({ subdomain, command: accountCommand(ACCOUNT, { op: "com.rck-register", payload: { server: ref, rckPub }, now: NOW, cred }) });

describe("com.rck-register", () => {
  it("registers the RCK for a credential holding admin", async () => {
    const { storage, deps } = await setup();
    const r = await handleRegisterRck(deps, reg(ACCOUNT.lifecycle));
    expect(r.body).toMatchObject({ ok: true });
    expect((await storage.routing.get(SUB))?.rckPubKeyHex).toBe(RCK);
  });

  it("refuses a credential without admin, a stranger and a foreign account", async () => {
    const { storage, deps } = await setup();
    expect((await handleRegisterRck(deps, reg(ACCOUNT.browser))).status).toBe(403);
    expect((await handleRegisterRck(deps, reg(ACCOUNT.stranger))).status).toBe(403);
    expect(await storage.routing.get(SUB)).toBeUndefined();
    await storage.usernames.put({ username: "other-name", irkPubHex: "cd".repeat(32), claimedAt: 1 });
    const foreign = await handleRegisterRck(deps, reg(ACCOUNT.lifecycle, "home.other-name.flagship.services"));
    expect(foreign.status).toBe(403);
  });

  it("refuses a subdomain outside the account's zone and a malformed key", async () => {
    const { deps } = await setup();
    expect((await handleRegisterRck(deps, reg(ACCOUNT.lifecycle, "home.flagship.services"))).status).toBe(400);
    expect((await handleRegisterRck(deps, reg(ACCOUNT.lifecycle, SUB, "zz"))).status).toBe(400);
    // A command made for one name cannot register another.
    const other = reg(ACCOUNT.lifecycle, SUB, RCK, rckRegisterServerRef("lab.fresh-poppy.flagship.services"));
    expect((await handleRegisterRck(deps, other)).status).toBe(400);
  });

  it("runs once: the same command again gets the stored answer", async () => {
    const { deps } = await setup();
    const c = reg(ACCOUNT.lifecycle);
    const first = await handleRegisterRck(deps, c);
    const second = await handleRegisterRck(deps, c);
    expect(second.status).toBe(first.status);
  });

  it("with requireCommand a real account's signed request is refused, a command still works", async () => {
    const { deps } = await setup({ requireCommand: true });
    const legacy = await handleRegisterRck(deps, { request: { username: "fresh-poppy", subdomain: SUB, rckPubKey: RCK, issuedAt: NOW }, signature: "ab".repeat(64) });
    expect(legacy.status).toBe(403);
    expect((await handleRegisterRck(deps, reg(ACCOUNT.lifecycle))).status).toBe(200);
  });
});
