/** VaultStorage (migration 0171): vaults, writers, objects and the included-token ledger, on both adapters. */
import { afterAll, describe, expect, it } from "vitest";
import { D1VaultStorage, InMemoryVaultStorage, type VaultStorage } from "../src/index.js";
import { createSqliteD1, type SqliteD1 } from "./support/sqliteD1.js";

const handles: SqliteD1[] = [];
afterAll(() => {
  for (const h of handles) h.close();
});

const adapters: Array<[string, () => VaultStorage]> = [
  ["InMemory", () => new InMemoryVaultStorage()],
  [
    "D1",
    () => {
      const s = createSqliteD1();
      handles.push(s);
      return new D1VaultStorage(s);
    },
  ],
];

const V = "a".repeat(32);
const S = "b".repeat(32);
const W = "c".repeat(64);

describe.each(adapters)("VaultStorage (%s)", (_name, make) => {
  it("creates once, pays by compare-and-set, tracks use and the month's high water", async () => {
    const s = make();
    expect(await s.create(V, "d".repeat(64), 1)).toBe(true);
    expect(await s.create(V, "e".repeat(64), 2)).toBe(false);
    // Never paid: only once opened long enough ago.
    expect((await s.endedBefore(10, 1, 10)).length).toBe(0);
    expect((await s.endedBefore(10, 2, 10)).length).toBe(1);
    expect((await s.get(V))!.ownerPub).toBe("d".repeat(64));
    expect(await s.setPaidIf(V, 2, 100, 0)).toBe(true);
    expect(await s.setPaidIf(V, 3, 200, 0)).toBe(false);
    await s.addUsed(V, 50, "2026-11");
    await s.addUsed(V, -20, "2026-11");
    let v = (await s.get(V))!;
    expect([v.paidBlocks, v.paidUntil, v.usedBytes, v.highWaterBytes]).toEqual([2, 100, 30, 50]);
    await s.addUsed(V, 0, "2026-12");
    v = (await s.get(V))!;
    expect([v.highWaterMonth, v.highWaterBytes]).toEqual(["2026-12", 30]);
    await s.setIncluded(V, 1, 500);
    expect((await s.endedBefore(400, 0, 10)).length).toBe(0);
    expect((await s.endedBefore(600, 0, 10)).map((x) => x.vaultId)).toEqual([V]);
    await s.setLapsed(V, 600);
    expect((await s.lapsedBefore(700, 10)).map((x) => x.vaultId)).toEqual([V]);
    expect((await s.endedBefore(700, 0, 10)).length).toBe(0);
  });

  it("keeps writers and objects, and deletes a vault whole", async () => {
    const s = make();
    await s.create(V, "d".repeat(64), 1);
    await s.putWriter({ vaultId: V, writerPub: W, slot: S, createdAt: 3 });
    expect((await s.writer(V, W))!.slot).toBe(S);
    expect(await s.revokeWriter(V, W, 4)).toBe(true);
    expect(await s.revokeWriter(V, W, 5)).toBe(false);
    await s.putWriter({ vaultId: V, writerPub: W, slot: S, createdAt: 6 });
    expect((await s.writer(V, W))!.revokedAt).toBeNull();
    await s.putObject({ vaultId: V, slot: S, object: "0".repeat(32), bytes: 10, state: "uploading", uploadId: "u", createdAt: 7 });
    await s.putObject({ vaultId: V, slot: S, object: "1".repeat(32), bytes: 10, state: "stored", uploadId: null, createdAt: 8 });
    expect((await s.staleUploads(8, 10)).map((o) => o.object)).toEqual(["0".repeat(32)]);
    expect((await s.objects(V, S)).length).toBe(2);
    await s.deleteObject(V, S, "0".repeat(32));
    expect((await s.objects(V)).length).toBe(1);
    await s.delete(V);
    expect(await s.get(V)).toBeNull();
    expect(await s.objects(V)).toEqual([]);
    expect(await s.writer(V, W)).toBeNull();
  });

  it("issues included tokens once per account and month", async () => {
    const s = make();
    expect(await s.markIncludedIssued("alice", "2026-11", 1)).toBe(true);
    expect(await s.markIncludedIssued("alice", "2026-11", 2)).toBe(false);
    expect(await s.markIncludedIssued("alice", "2026-12", 3)).toBe(true);
  });
});
