/**
 * AuthStateStorage (migration 0185): the account id binding, the append-on-head guard, checkpoints, the pending
 * recovery record and unlock wraps, against the InMemory adapter and the D1 adapter over a fully migrated node:sqlite.
 */
import { afterAll, describe, expect, it } from "vitest";
import { D1AuthStateStorage, InMemoryAuthStateStorage, type AuthStateRow, type AuthStateStorage, type RecoveryPendingRow } from "../src/index.js";
import { createSqliteD1, type SqliteD1 } from "./support/sqliteD1.js";

const handles: SqliteD1[] = [];
afterAll(() => {
  for (const h of handles) h.close();
});

const adapters: Array<[string, () => AuthStateStorage]> = [
  ["InMemory", () => new InMemoryAuthStateStorage()],
  [
    "D1",
    () => {
      const s = createSqliteD1();
      handles.push(s);
      return new D1AuthStateStorage(s);
    },
  ],
];

const A = "a".repeat(32);
const row = (version: number, extra: Partial<AuthStateRow> = {}): AuthStateRow => ({
  accountId: A,
  version,
  stateHash: String(version).repeat(64).slice(0, 64),
  transition: version === 1 ? "genesis" : "change",
  hopJson: `{"v":${version}}`,
  acceptedAt: 1000 + version,
  ...extra,
});

describe.each(adapters)("AuthStateStorage (%s)", (_name, make) => {
  it("binds one id per name and moves the name on rename", async () => {
    const s = make();
    expect(await s.bindAccount(A, "alice", 1)).toBe(true);
    expect(await s.bindAccount(A, "bob", 1)).toBe(false);
    expect(await s.bindAccount("b".repeat(32), "alice", 1)).toBe(false);
    expect(await s.accountIdFor("alice")).toBe(A);
    expect(await s.renameAccount(A, "carol")).toBe(true);
    expect(await s.accountIdFor("alice")).toBeUndefined();
    expect(await s.usernameFor(A)).toBe("carol");
  });

  it("appends only on top of the head and keeps every record once", async () => {
    const s = make();
    expect(await s.appendState(row(2), [])).toBe(false);
    expect(await s.appendState(row(1), [{ recordHash: "r1", recordJson: "{}" }])).toBe(true);
    expect(await s.appendState(row(1, { stateHash: "f".repeat(64) }), [])).toBe(false);
    expect(await s.appendState(row(3), [])).toBe(false);
    expect(await s.appendState(row(2), [{ recordHash: "r1", recordJson: "{\"x\":1}" }, { recordHash: "r2", recordJson: "{}" }])).toBe(true);
    expect((await s.head(A))?.version).toBe(2);
    expect((await s.hopsAfter(A, 0)).map((r) => r.version)).toEqual([1, 2]);
    expect((await s.stateAt(A, 1))?.transition).toBe("genesis");
    const recs = await s.records(A);
    expect([...recs.keys()].sort()).toEqual(["r1", "r2"]);
    expect(recs.get("r1")).toBe("{}");
  });

  it("keeps the newest checkpoint per credential", async () => {
    const s = make();
    await s.putCheckpoint({ accountId: A, credId: "c1", version: 1, issuedAt: 10, checkpointJson: "a" });
    await s.putCheckpoint({ accountId: A, credId: "c1", version: 1, issuedAt: 5, checkpointJson: "old" });
    await s.putCheckpoint({ accountId: A, credId: "c2", version: 2, issuedAt: 20, checkpointJson: "b" });
    const cps = await s.checkpoints(A);
    expect(cps.map((c) => c.checkpointJson)).toEqual(["b", "a"]);
  });

  it("stores the pending recovery and lists it when due", async () => {
    const s = make();
    const p: RecoveryPendingRow = {
      accountId: A, proposalHash: "p".repeat(64), baseVersion: 3, baseHash: "h".repeat(64), hopJson: "{}",
      firstSeenAt: 100, effectAt: 200, state: "pending", cancellable: true, cancelJson: null, lastCancelledAt: null, updatedAt: 100,
    };
    await s.putRecoveryPending(p);
    expect(await s.dueRecoveries(199, 10)).toEqual([]);
    expect((await s.dueRecoveries(200, 10)).map((r) => r.accountId)).toEqual([A]);
    await s.putRecoveryPending({ ...p, state: "cancelled", cancellable: false, cancelJson: "{}", lastCancelledAt: 150, updatedAt: 150 });
    expect(await s.dueRecoveries(300, 10)).toEqual([]);
    expect(await s.recoveryPending(A)).toMatchObject({ state: "cancelled", cancellable: false, lastCancelledAt: 150 });
  });

  it("reads the head by name in one call and drops everything of a deleted account", async () => {
    const s = make();
    await s.bindAccount(A, "alice", 1);
    await s.appendState(row(1), [{ recordHash: "r1", recordJson: "{}" }]);
    await s.appendState(row(2), []);
    await s.putCheckpoint({ accountId: A, credId: "c1", version: 2, issuedAt: 10, checkpointJson: "a" });
    expect((await s.headForName("alice"))?.version).toBe(2);
    expect(await s.headForName("bob")).toBeUndefined();
    await s.deleteAccount(A);
    expect(await s.headForName("alice")).toBeUndefined();
    expect(await s.accountIdFor("alice")).toBeUndefined();
    expect(await s.head(A)).toBeUndefined();
    expect(await s.checkpoints(A)).toEqual([]);
    expect((await s.records(A)).size).toBe(0);
    expect(await s.bindAccount("b".repeat(32), "alice", 2)).toBe(true);
  });

  it("replaces and prunes unlock wraps", async () => {
    const s = make();
    const sid = "5".repeat(64);
    await s.putUnlockWrap({ serverId: sid, credId: "c1", accountId: A, authVersion: 1, shareGen: 1, wrapJson: "w1", updatedAt: 1 });
    await s.putUnlockWrap({ serverId: sid, credId: "c2", accountId: A, authVersion: 2, shareGen: 1, wrapJson: "w2", updatedAt: 2 });
    expect(await s.deleteUnlockWrapsBelow(sid, 2)).toBe(1);
    expect(await s.unlockWrap(sid, "c1")).toBeUndefined();
    expect((await s.unlockWrap(sid, "c2"))?.wrapJson).toBe("w2");
  });
});
