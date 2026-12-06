/**
 * AuthStateStorage (migrations 0185, 0191): the account id binding, the append-on-head guard, the pending
 * recovery record, the all-or-nothing commit (head, recovery, history, grant, records v4) and unlock wraps, against the InMemory adapter and the D1 adapter over a fully migrated node:sqlite.
 */
import { afterAll, describe, expect, it } from "vitest";
import {
  D1AuthStateStorage,
  D1RecoveryRecordV4Storage,
  D1UmkRotationStorage,
  InMemoryAuthStateStorage,
  InMemoryRecoveryRecordV4Storage,
  InMemoryUmkRotationStorage,
  type UmkRotationRow,
  type UmkRotationStorage,
  type AuthStateRow,
  type AuthStateStorage,
  type RecoveryPendingRow,
  type RecoveryRecordV4Row,
  type RecoveryRecordV4Storage,
} from "../src/index.js";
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

  it("stores the pending recovery and lists it when due or when its reminder is", async () => {
    const s = make();
    const p: RecoveryPendingRow = {
      accountId: A, proposalHash: "p".repeat(64), baseVersion: 3, baseHash: "h".repeat(64), hopJson: "{}",
      firstSeenAt: 100, cancelBy: 190, effectAt: 200, state: "pending", cancelJson: null, cancelledAt: null, updatedAt: 100,
    };
    await s.putRecoveryPending(p);
    const BIG = 1_000_000;
    expect(await s.recoveryTickRows(199, BIG, 10)).toEqual([]);
    expect((await s.recoveryTickRows(200, BIG, 10)).map((r) => r.accountId)).toEqual([A]);
    // Still waiting, but a reminder is due 50 after the start: listed, claimed once, then not again until 50 more.
    expect((await s.recoveryTickRows(150, 50, 10)).map((r) => r.accountId)).toEqual([A]);
    expect(await s.markRecoveryReminded(A, p.proposalHash, 150, 50)).toBe(true);
    expect(await s.markRecoveryReminded(A, p.proposalHash, 150, 50)).toBe(false);
    expect(await s.recoveryTickRows(199, 50, 10)).toEqual([]);
    // A new proposal on the account starts the count again from its own start.
    await s.putRecoveryPending({ ...p, proposalHash: "q".repeat(64), firstSeenAt: 120, effectAt: 400 });
    expect(await s.markRecoveryReminded(A, "q".repeat(64), 170, 50)).toBe(true);
    await s.putRecoveryPending({ ...p, state: "cancelled", cancelJson: "{}", cancelledAt: 150, updatedAt: 150 });
    expect(await s.recoveryTickRows(300, 50, 10)).toEqual([]);
    expect(await s.markRecoveryReminded(A, p.proposalHash, 300, 50)).toBe(false);
    expect(await s.recoveryPending(A)).toMatchObject({ state: "cancelled", cancelBy: 190, cancelledAt: 150 });
  });

  it("reads the head by name in one call and drops everything of a deleted account", async () => {
    const s = make();
    await s.bindAccount(A, "alice", 1);
    await s.appendState(row(1), [{ recordHash: "r1", recordJson: "{}" }]);
    await s.appendState(row(2), []);
    expect((await s.headForName("alice"))?.version).toBe(2);
    expect(await s.headForName("bob")).toBeUndefined();
    await s.deleteAccount(A);
    expect(await s.headForName("alice")).toBeUndefined();
    expect(await s.accountIdFor("alice")).toBeUndefined();
    expect(await s.head(A)).toBeUndefined();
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

const withEscrow: Array<[string, () => { s: AuthStateStorage; esc: RecoveryRecordV4Storage }]> = [
  [
    "InMemory",
    () => {
      const esc = new InMemoryRecoveryRecordV4Storage();
      return { s: new InMemoryAuthStateStorage(esc), esc };
    },
  ],
  [
    "D1",
    () => {
      const h = createSqliteD1();
      handles.push(h);
      return { s: new D1AuthStateStorage(h), esc: new D1RecoveryRecordV4Storage(h) };
    },
  ],
];

const P = "b".repeat(32);
const escrowRow = (digest: string): RecoveryRecordV4Row => ({
  accountId: A, personId: P, escrowDigest: digest, state: "staged", recipientKeyId: "c".repeat(32), passkeyCredentialId: "d".repeat(32),
  passkeyCoseHex: "a1", passkeyAlg: -7, blob: "blob", umkSeal: "seal", umkEpoch: 1, previousUmkSeals: [], createdAt: 1, updatedAt: 1,
});
const pendingRow = (state: RecoveryPendingRow["state"], proposalHash = "p".repeat(64)): RecoveryPendingRow => ({
  accountId: A, proposalHash, baseVersion: 1, baseHash: row(1).stateHash, hopJson: "{}", firstSeenAt: 100, cancelBy: 190, effectAt: 191,
  state, cancelJson: null, cancelledAt: null, updatedAt: 100,
});
const grant = (grantId: string) => ({ grantId, accountId: A, personId: P, boundTo: "p".repeat(64), usedAt: 10, expiresAt: 3_600_010 });

describe.each(withEscrow)("AuthStateStorage.commit (%s)", (_name, make) => {
  it("commits the head, the recovery record, history, the grant and the records v4 together", async () => {
    const { s, esc } = make();
    await s.appendState(row(1), []);
    await esc.stage(escrowRow("e".repeat(64)));
    const ok = await s.commit({
      accountId: A,
      state: { row: row(2), prevHash: row(1).stateHash, records: [{ recordHash: "r2", recordJson: "{}" }] },
      pending: { expect: null, row: pendingRow("pending") },
      history: [{ accountId: A, proposalHash: "p".repeat(64), kind: "proposal", entryJson: "{}", at: 100 }],
      grant: grant("g1"),
      escrow: { retire: [], activate: [{ personId: P, escrowDigest: "e".repeat(64) }], at: 100 },
    });
    expect(ok).toBe(true);
    expect((await s.head(A))?.version).toBe(2);
    expect((await s.recoveryPending(A))?.state).toBe("pending");
    expect((await s.recoveryHistory(A)).map((h) => h.kind)).toEqual(["proposal"]);
    expect(await s.grantUsed("g1")).toBe(true);
    expect((await esc.active(A, P))?.escrowDigest).toBe("e".repeat(64));
  });

  it("writes nothing when any precondition fails", async () => {
    const { s, esc } = make();
    await s.appendState(row(1), []);
    await esc.stage(escrowRow("e".repeat(64)));
    await esc.activate(A, P, "e".repeat(64), 5);
    await s.commit({ accountId: A, grant: grant("used") });
    const before = { head: (await s.head(A))?.version, pending: await s.recoveryPending(A) };
    const tries = [
      // another writer's head
      { state: { row: row(2), prevHash: "f".repeat(64), records: [] } },
      { state: { row: row(3), prevHash: row(1).stateHash, records: [] } },
      // a recovery the transaction expected pending is not
      { pending: { expect: "p".repeat(64), row: pendingRow("cancelled") } },
      // a grant spent before
      { grant: grant("used") },
      // a record v4 that is not held
      { escrow: { retire: [], activate: [{ personId: P, escrowDigest: "9".repeat(64) }], at: 1 } },
    ];
    for (const t of tries) {
      const ok = await s.commit({
        accountId: A,
        history: [{ accountId: A, proposalHash: "x".repeat(64), kind: "decision", entryJson: "{}", at: 1 }],
        escrow: { retire: [P], activate: [], at: 1 },
        ...t,
      });
      expect(ok).toBe(false);
    }
    expect({ head: (await s.head(A))?.version, pending: await s.recoveryPending(A) }).toEqual(before);
    expect(await s.recoveryHistory(A)).toEqual([]);
    expect(await esc.active(A, P)).toBeDefined();
  });

  it("lets exactly one of a cancel and an effect commit on a pending recovery", async () => {
    const { s } = make();
    await s.appendState(row(1), []);
    await s.commit({ accountId: A, pending: { expect: null, row: pendingRow("pending") } });
    expect(await s.commit({ accountId: A, pending: { expect: null, row: pendingRow("pending", "q".repeat(64)) } })).toBe(false);
    const cancel = await s.commit({
      accountId: A,
      state: { row: row(2, { transition: "recovery-retire" }), prevHash: row(1).stateHash, records: [] },
      pending: { expect: "p".repeat(64), row: pendingRow("cancelled") },
    });
    const effect = await s.commit({
      accountId: A,
      state: { row: row(3, { transition: "recovery-replace" }), prevHash: row(2).stateHash, records: [] },
      pending: { expect: "p".repeat(64), row: pendingRow("effective") },
    });
    expect([cancel, effect]).toEqual([true, false]);
    expect((await s.recoveryPending(A))?.state).toBe("cancelled");
    // a new proposal may start once nothing is pending
    expect(await s.commit({ accountId: A, pending: { expect: null, row: pendingRow("pending", "q".repeat(64)) } })).toBe(true);
  });

  it("sweeps expired grants and drops history with the account", async () => {
    const { s } = make();
    await s.commit({ accountId: A, grant: grant("g"), history: [{ accountId: A, proposalHash: "p".repeat(64), kind: "proposal", entryJson: "{}", at: 1 }] });
    expect(await s.sweepGrants(3_600_010)).toBe(0);
    expect(await s.sweepGrants(3_600_011)).toBe(1);
    expect(await s.grantUsed("g")).toBe(false);
    await s.commit({ accountId: A, grant: grant("g2") });
    await s.deleteAccount(A);
    expect(await s.recoveryHistory(A)).toEqual([]);
    expect(await s.grantUsed("g2")).toBe(false);
  });
});

const withRotations: Array<[string, () => { s: AuthStateStorage; esc: RecoveryRecordV4Storage; umk: UmkRotationStorage }]> = [
  [
    "InMemory",
    () => {
      const esc = new InMemoryRecoveryRecordV4Storage();
      const umk = new InMemoryUmkRotationStorage();
      return { s: new InMemoryAuthStateStorage(esc, umk), esc, umk };
    },
  ],
  [
    "D1",
    () => {
      const h = createSqliteD1();
      handles.push(h);
      return { s: new D1AuthStateStorage(h), esc: new D1RecoveryRecordV4Storage(h), umk: new D1UmkRotationStorage(h) };
    },
  ],
];

const rotation = (migrationId: string, fromEpoch: number, version: number): UmkRotationRow => ({
  accountId: A, migrationId, fromEpoch, toEpoch: fromEpoch + 1, stateHash: row(version).stateHash, compromise: false, state: "staged",
  initiator: "c".repeat(64), sealsJson: "[]", deliveriesJson: "[]", createdAt: 1, updatedAt: 1,
});

describe.each(withRotations)("previous-epoch UMK seals during a rotation, §33.5 (%s)", (_name, make) => {
  const rotate = async (s: AuthStateStorage, umk: UmkRotationStorage, migrationId: string, fromEpoch: number, version: number, seal: string) => {
    await umk.stage(rotation(migrationId, fromEpoch, version));
    return s.commit({
      accountId: A,
      state: { row: row(version), prevHash: row(version - 1).stateHash, records: [] },
      umk: { migrationId, stateHash: row(version).stateHash, toEpoch: fromEpoch + 1, seals: [{ personId: P, umkSeal: seal }], at: 50 + version },
    });
  };

  it("keeps the replaced seal until its rotation is done, then drops only that epoch", async () => {
    const { s, esc, umk } = make();
    await s.appendState(row(1), []);
    await esc.stage(escrowRow("e".repeat(64)));
    await esc.activate(A, P, "e".repeat(64), 5);

    expect(await rotate(s, umk, "1".repeat(32), 1, 2, "seal2")).toBe(true);
    let r = await esc.active(A, P);
    expect([r?.umkSeal, r?.umkEpoch]).toEqual(["seal2", 2]);
    expect(r?.previousUmkSeals).toEqual([{ umkEpoch: 1, umkSeal: "seal" }]);

    // A second rotation before the first is done: both earlier epochs stay, newest first.
    expect(await rotate(s, umk, "2".repeat(32), 2, 3, "seal3")).toBe(true);
    r = await esc.active(A, P);
    expect(r?.previousUmkSeals).toEqual([{ umkEpoch: 2, umkSeal: "seal2" }, { umkEpoch: 1, umkSeal: "seal" }]);

    expect(await umk.markDone(A, "1".repeat(32), 60)).toBe(true);
    r = await esc.active(A, P);
    expect(r?.previousUmkSeals).toEqual([{ umkEpoch: 2, umkSeal: "seal2" }]);
    expect(r?.umkSeal).toBe("seal3");

    // Done twice changes nothing; the second rotation's done empties the list.
    expect(await umk.markDone(A, "1".repeat(32), 61)).toBe(false);
    expect((await esc.active(A, P))?.previousUmkSeals).toEqual([{ umkEpoch: 2, umkSeal: "seal2" }]);
    expect(await umk.markDone(A, "2".repeat(32), 62)).toBe(true);
    expect((await esc.active(A, P))?.previousUmkSeals).toEqual([]);
  });

  it("a failed commit keeps the seal and the list as they were", async () => {
    const { s, esc, umk } = make();
    await s.appendState(row(1), []);
    await esc.stage(escrowRow("e".repeat(64)));
    await esc.activate(A, P, "e".repeat(64), 5);
    await umk.stage(rotation("3".repeat(32), 1, 2));
    const ok = await s.commit({
      accountId: A,
      state: { row: row(2), prevHash: "f".repeat(64), records: [] },
      umk: { migrationId: "3".repeat(32), stateHash: row(2).stateHash, toEpoch: 2, seals: [{ personId: P, umkSeal: "seal2" }], at: 52 },
    });
    expect(ok).toBe(false);
    const r = await esc.active(A, P);
    expect([r?.umkSeal, r?.umkEpoch, r?.previousUmkSeals]).toEqual(["seal", 1, []]);
  });

  it("a person who sets new factors mid-rotation starts with no previous seal (the old seals name the old escrow key)", async () => {
    const { s, esc, umk } = make();
    await s.appendState(row(1), []);
    await esc.stage(escrowRow("e".repeat(64)));
    await esc.activate(A, P, "e".repeat(64), 5);
    await rotate(s, umk, "4".repeat(32), 1, 2, "seal2");
    await esc.stage({ ...escrowRow("7".repeat(64)), umkSeal: "fresh", umkEpoch: 2 });
    await esc.activate(A, P, "7".repeat(64), 70);
    const r = await esc.active(A, P);
    expect([r?.umkSeal, r?.previousUmkSeals]).toEqual(["fresh", []]);
  });
});
