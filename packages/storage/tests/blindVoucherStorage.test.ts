import { afterEach, describe, expect, it } from "vitest";
import { createSqliteD1, type SqliteD1 } from "./support/sqliteD1.js";
import {
  D1BlindVoucherStorage,
  D1VoucherSupplyStorage,
  InMemoryBlindVoucherStorage,
  InMemoryVoucherSupplyStorage,
  type BlindVoucherStorage,
  type VoucherSupplyStorage,
} from "../src/index.js";

// A spend is all its vouchers or none: every fresh nullifier in one call must come back as won. Production D1
// doesn't give each statement of a batch its own `meta.changes` (the live gym, 2026-11-17), so the D1 store is also
// run behind a wrapper that reports the batch's running total there.

/** D1 as the live gym showed it: in a batch, `meta.changes` is the running total of the batch's writes. */
function cumulativeChanges(db: SqliteD1): SqliteD1 {
  return {
    ...db,
    prepare: (q: string) => db.prepare(q),
    async batch(stmts) {
      const out = await db.batch(stmts);
      let total = 0;
      return out.map((r) => {
        total += r.meta?.changes ?? 0;
        return { ...r, meta: { ...r.meta, changes: total } };
      });
    },
  } as SqliteD1;
}

let db: SqliteD1 | undefined;
afterEach(() => {
  db?.close();
  db = undefined;
});

const stores: Array<[string, () => { s: BlindVoucherStorage; supply: VoucherSupplyStorage }]> = [
  [
    "in memory",
    () => {
      const supply = new InMemoryVoucherSupplyStorage();
      return { s: new InMemoryBlindVoucherStorage(supply), supply };
    },
  ],
  ["D1 (sqlite)", () => ({ s: new D1BlindVoucherStorage((db = createSqliteD1())), supply: new D1VoucherSupplyStorage(db) })],
  [
    "D1 (batch changes as a running total)",
    () => {
      const d = cumulativeChanges((db = createSqliteD1()));
      return { s: new D1BlindVoucherStorage(d), supply: new D1VoucherSupplyStorage(d) };
    },
  ],
];

describe.each(stores)("blind voucher nullifiers: %s", (_name, open) => {
  const item = (n: string) => ({ nullifier: n.repeat(64).slice(0, 64), keyId: "k1" });
  const make = async () => {
    const { s, supply } = open();
    await supply.addSigned("k1", "voucher", 100);
    return s;
  };
  const won = async (p: Promise<{ outcomes: string[] }>) => (await p).outcomes.map((o) => o === "won");

  it("several fresh vouchers in one spend are all won", async () => {
    const s = await make();
    expect(await won(s.spend([item("a"), item("b"), item("c")], "2026-11-17"))).toEqual([true, true, true]);
  });

  it("only the one already spent is lost, wherever it sits in the call", async () => {
    const s = await make();
    expect(await won(s.spend([item("b")], "2026-11-17"))).toEqual([true]);
    expect(await won(s.spend([item("a"), item("b"), item("c")], "2026-11-17"))).toEqual([true, false, true]);
    expect((await s.spend([item("a"), item("c")], "2026-11-17")).outcomes).toEqual(["spent", "spent"]);
  });

  it("unspend puts nullifiers back", async () => {
    const s = await make();
    await s.spend([item("a"), item("b")], "2026-11-17");
    await s.unspend([item("a").nullifier]);
    expect(await won(s.spend([item("a"), item("b")], "2026-11-17"))).toEqual([true, false]);
  });
});
