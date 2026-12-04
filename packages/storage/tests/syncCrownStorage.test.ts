/**
 * SyncCrownStorage (migration 0174): live sync's crown rows, the three guarded writes, against the InMemory adapter
 * and the D1 adapter over a fully migrated node:sqlite.
 */
import { afterAll, describe, expect, it } from "vitest";
import { D1SyncCrownStorage, InMemorySyncCrownStorage, type SyncCrownRow, type SyncCrownStorage } from "../src/index.js";
import { createSqliteD1, type SqliteD1 } from "./support/sqliteD1.js";

const handles: SqliteD1[] = [];
afterAll(() => {
  for (const h of handles) h.close();
});

const adapters: Array<[string, () => SyncCrownStorage]> = [
  ["InMemory", () => new InMemorySyncCrownStorage()],
  [
    "D1",
    () => {
      const s = createSqliteD1();
      handles.push(s);
      return new D1SyncCrownStorage(s);
    },
  ],
];

const row: SyncCrownRow = { username: "alice", serviceId: "alice--notes", term: 1, holder: "home.alice.flagship.services", grantedAt: 10, confirmedAt: 10 };

describe.each(adapters)("SyncCrownStorage (%s)", (_name, make) => {
  it("inserts the first crown once", async () => {
    const s = make();
    expect(await s.get("alice", "alice--notes")).toBeNull();
    expect(await s.insert(row)).toBe(true);
    expect(await s.insert({ ...row, holder: "cabin.alice.flagship.services" })).toBe(false);
    expect(await s.get("Alice", "alice--notes")).toEqual(row);
  });
  it("renews only the holder at its term, never backwards", async () => {
    const s = make();
    await s.insert(row);
    expect(await s.renew("alice", "alice--notes", 1, row.holder, 50)).toBe(true);
    expect(await s.renew("alice", "alice--notes", 1, row.holder, 20)).toBe(true);
    expect((await s.get("alice", "alice--notes"))!.confirmedAt).toBe(50);
    expect(await s.renew("alice", "alice--notes", 1, "cabin.alice.flagship.services", 60)).toBe(false);
    expect(await s.renew("alice", "alice--notes", 2, row.holder, 60)).toBe(false);
  });
  it("replaces only by compare-and-set on the old values, and only upwards", async () => {
    const s = make();
    await s.insert(row);
    const next = { ...row, term: 2, holder: "cabin.alice.flagship.services", grantedAt: 200, confirmedAt: 200 };
    expect(await s.replace({ ...row, confirmedAt: 9 }, next)).toBe(false);
    expect(await s.replace(row, { ...next, term: 1 })).toBe(false);
    expect(await s.replace(row, next)).toBe(true);
    expect(await s.replace(row, { ...next, holder: row.holder, term: 3 })).toBe(false);
    expect(await s.get("alice", "alice--notes")).toEqual(next);
    expect((await s.listForHolder("cabin.alice.flagship.services")).map((r) => r.term)).toEqual([2]);
  });
});
