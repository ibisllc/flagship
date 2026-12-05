// `.com`'s disk-unlock wraps (pq-suites.md §30.2; Q01 P17): the box's deposit and a credential's own read, against
// the in-memory store and the D1 adapter.
import { afterAll, describe, expect, it } from "vitest";
import { randomBytes } from "node:crypto";
import {
  commandOpId,
  InMemoryCommandReplayStore,
  makeUnlockWraps,
  openUnlockWrap,
  recordHash,
  signCommand,
  signUnlockWrapsDeposit,
  stateHash,
  xorShare,
  type AuthHop,
  type AuthState,
  type CommandReplayStore,
  type CredentialRecord,
} from "@flagship/protocol";
import { D1AuthStateStorage, D1CommandReplayStore, InMemoryAuthStateStorage, type AuthStateStorage } from "@flagship/storage";
import { handlePostUnlockWraps, handleReadUnlockWrap } from "../src/unlockWrapsService.js";
import type { AuthStateServiceDeps } from "../src/authStateService.js";
import { createSqliteD1, type SqliteD1 } from "../../storage/tests/support/sqliteD1.js";
import { Chain, type Cred } from "../../server-daemon/tests/authState/fixture.js";

const T0 = 1_780_000_000_000;
const handles: SqliteD1[] = [];
afterAll(() => {
  for (const h of handles) h.close();
});

const adapters: Array<[string, () => { store: AuthStateStorage; replay: (id: string) => CommandReplayStore }]> = [
  ["InMemory", () => {
    const r = new InMemoryCommandReplayStore();
    return { store: new InMemoryAuthStateStorage(), replay: () => r };
  }],
  ["D1", () => {
    const db = createSqliteD1();
    handles.push(db);
    return { store: new D1AuthStateStorage(db), replay: (id) => new D1CommandReplayStore(db, id) };
  }],
];

async function append(store: AuthStateStorage, hop: AuthHop): Promise<void> {
  const ok = await store.appendState(
    { accountId: hop.body.accountId, version: hop.body.version, stateHash: stateHash(hop.body), transition: hop.body.transition, hopJson: JSON.stringify(hop), acceptedAt: hop.body.issuedAt },
    hop.records.map((r: CredentialRecord) => ({ recordHash: recordHash(r), recordJson: JSON.stringify(r) })),
  );
  if (!ok) throw new Error("append refused");
}

function stateOf(c: Chain, hop: AuthHop = c.head): AuthState {
  const records = new Map<string, CredentialRecord>();
  for (const x of [c.admin, c.member, c.softAdmin]) records.set(x.recordHash, x.record);
  return { body: hop.body, stateHash: stateHash(hop.body), records };
}

function deposit(c: Chain, state: AuthState, now: number, shareGen = 1, P = randomBytes(64), kBoot = randomBytes(64)) {
  const made = makeUnlockWraps(state, c.server.entry.serverId, { P, kBoot, shareGen, issuedAt: now });
  const body = { v: 1 as const, accountId: c.accountId, serverId: c.server.entry.serverId, shareGen, shareId: made.shareId, authVersion: state.body.version, issuedAt: now, wraps: made.wraps };
  return { dep: signUnlockWrapsDeposit(body, c.server.stkSecret), P, kBoot };
}

function readCmd(c: Chain, by: Cred, server: string, now: number) {
  return signCommand(
    {
      v: 1,
      op: "com.unlock-wraps-read",
      accountId: c.accountId,
      serverId: "*",
      signer: by.id,
      authVersion: c.head.body.version,
      stateHash: stateHash(c.head.body),
      payload: { server, opId: commandOpId(now, randomBytes(8)) },
      nonce: randomBytes(16).toString("hex"),
      issuedAt: now,
      expiresAt: now + 240_000,
    } as Parameters<typeof signCommand>[0],
    by.secret.subarray(0, 32),
    by.secret.subarray(32),
  );
}

describe.each(adapters)("unlock wraps (%s)", (_n, make) => {
  async function world() {
    const { store, replay } = make();
    const c = new Chain(T0);
    c.change();
    for (const h of c.hops) await append(store, h);
    const now = c.head.body.issuedAt + 1000;
    const deps: AuthStateServiceDeps = { store, replay, now: () => now };
    return { store, c, now, deps };
  }

  it("stores a box's deposit and serves each holder only its own wrap, which opens S = P xor K_boot", async () => {
    const { c, now, deps } = await world();
    const { dep, P, kBoot } = deposit(c, stateOf(c), now);
    const r = await handlePostUnlockWraps(deps, c.server.entry.serverId, dep);
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ stored: 2, shareGen: 1 });
    for (const who of [c.admin, c.member]) {
      const g = await handleReadUnlockWrap(deps, c.accountId, readCmd(c, who, c.server.entry.serverId, now));
      expect(g.status).toBe(200);
      const { share, wrap } = openUnlockWrap(who.kemUnlockSeed, (g.body as { wrap: unknown }).wrap, { accountId: c.accountId, serverId: c.server.entry.serverId, credId: who.id });
      expect(wrap.credId).toBe(who.id);
      expect(Buffer.from(share).equals(Buffer.from(xorShare(P, kBoot)))).toBe(true);
    }
  });

  it("refuses a deposit under another key, for an old or unknown version, or with the wrong holders", async () => {
    const { c, now, deps } = await world();
    const state = stateOf(c);
    const { dep } = deposit(c, state, now);
    const forged = { ...dep, body: { ...dep.body, issuedAt: now + 1 } };
    expect((await handlePostUnlockWraps(deps, c.server.entry.serverId, forged)).status).toBe(403);
    expect((await handlePostUnlockWraps(deps, "ab".repeat(32), dep)).status).toBe(403);
    const old = deposit(c, stateOf(c, c.hops[0]!), now).dep;
    expect((await handlePostUnlockWraps(deps, c.server.entry.serverId, old)).body).toMatchObject({ code: "auth-state-stale" });
    // A set that leaves a holder out.
    const made = makeUnlockWraps(state, c.server.entry.serverId, { P: randomBytes(64), kBoot: randomBytes(64), shareGen: 1, issuedAt: now });
    const partial = signUnlockWrapsDeposit(
      { v: 1, accountId: c.accountId, serverId: c.server.entry.serverId, shareGen: 1, shareId: made.shareId, authVersion: state.body.version, issuedAt: now, wraps: made.wraps.slice(0, 1) },
      c.server.stkSecret,
    );
    expect((await handlePostUnlockWraps(deps, c.server.entry.serverId, partial)).body).toMatchObject({ code: "permission-denied" });
  });

  it("a revocation's deposit replaces the set: the revoked credential's wrap is gone, an older generation is refused", async () => {
    const { store, c, deps } = await world();
    let now = c.head.body.issuedAt + 1000;
    expect((await handlePostUnlockWraps({ store, now: () => now }, c.server.entry.serverId, deposit(c, stateOf(c), now).dep)).status).toBe(200);
    // Revoke the member.
    const hop = c.change({ credentials: [c.entry(c.admin, ["admin", "unlock:*"])] });
    await append(store, hop);
    now = hop.body.issuedAt + 1000;
    expect((await handlePostUnlockWraps({ store, now: () => now }, c.server.entry.serverId, deposit(c, stateOf(c), now, 2).dep)).status).toBe(200);
    expect(await store.unlockWrap(c.server.entry.serverId, c.member.id)).toBeUndefined();
    expect(await store.unlockWrap(c.server.entry.serverId, c.admin.id)).toMatchObject({ shareGen: 2, authVersion: hop.body.version });
    const back = await handlePostUnlockWraps({ store, now: () => now }, c.server.entry.serverId, deposit(c, stateOf(c), now, 1).dep);
    expect(back.body).toMatchObject({ code: "auth-state-rollback" });
    const g = await handleReadUnlockWrap({ ...deps, now: () => now }, c.accountId, readCmd(c, c.member, c.server.entry.serverId, now));
    expect(g.status).toBeGreaterThanOrEqual(400);
  });
  it("a lease:<server> holder gets a wrap and reads it; lease for another server gives neither (R2 §30.2)", async () => {
    const { store, c, deps } = await world();
    const sid = c.server.entry.serverId;
    const other = "ab".repeat(32);
    const hop = c.change({
      credentials: [c.entry(c.admin, ["admin", "unlock:*"]), c.entry(c.member, [`lease:${other}`]), c.entry(c.softAdmin, [`lease:${sid}`])].sort((a, b) => (a.id < b.id ? -1 : 1)),
    });
    await append(store, hop);
    const now = hop.body.issuedAt + 1000;
    const { dep, P, kBoot } = deposit(c, stateOf(c), now);
    expect(dep.body.wraps.map((w) => w.credId).sort()).toEqual([c.admin.id, c.softAdmin.id].sort());
    expect((await handlePostUnlockWraps({ store, now: () => now }, sid, dep)).status).toBe(200);
    const g = await handleReadUnlockWrap({ ...deps, now: () => now }, c.accountId, readCmd(c, c.softAdmin, sid, now));
    expect(g.status).toBe(200);
    const { share } = openUnlockWrap(c.softAdmin.kemUnlockSeed, (g.body as { wrap: unknown }).wrap, { accountId: c.accountId, serverId: sid, credId: c.softAdmin.id });
    expect(Buffer.from(share).equals(Buffer.from(xorShare(P, kBoot)))).toBe(true);
    const denied = await handleReadUnlockWrap({ ...deps, now: () => now }, c.accountId, readCmd(c, c.member, sid, now));
    expect(denied.body).toMatchObject({ code: "permission-denied" });
  });
});
