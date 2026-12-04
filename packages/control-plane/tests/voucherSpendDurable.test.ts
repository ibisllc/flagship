// Durable personal voucher spending (0.5 runbook §11 B2, D1 migration 0177) over the Worker's adapters on a fully
// migrated node:sqlite: concurrent spends both count, a retry counts once and gets the same reply, a changed quote or
// the wallet's cap consumes nothing, and an interrupted spend either never happened or is found by its retry.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_PAYMENTS_CONFIG, finalizeVoucher, newVoucherRequest, planUnitMs, type Voucher } from "@flagship/protocol";
import {
  D1BlindVoucherStorage,
  D1MeterStorage,
  D1RightsPolicyStorage,
  D1TierStorage,
  D1VoucherSpendTxnStorage,
  D1VoucherSupplyStorage,
  type D1Database,
} from "@flagship/storage";
import { createSqliteD1, type SqliteD1 } from "../../storage/tests/support/sqliteD1.js";
import { handleVoucherIssue, handleVoucherRedeem, voucherSigningKeysFromEnv, type VoucherRedeemDeps } from "../src/blindVouchers.js";

const here = dirname(fileURLToPath(import.meta.url));
const keyFile = JSON.parse(readFileSync(join(here, "../../protocol/test-vectors/vouchers/test-rsa-key.json"), "utf8"));
const keys = voucherSigningKeysFromEnv(JSON.stringify([{ jwk: keyFile.jwk }]));
const key = keys[0]!.pub;
const cfg = DEFAULT_PAYMENTS_CONFIG;
const NOW = Date.UTC(2026, 11, 4, 12);
const DAY = 86_400_000;
const PRO = planUnitMs(cfg, "pro");
const U = "plucky-avocet";
const op = (c: string) => c.repeat(32);

let db: SqliteD1 | undefined;
afterEach(() => {
  db?.close();
  db = undefined;
  vi.restoreAllMocks();
});

/** A database whose next batch fails before it runs ("before") or after it committed ("after": the reply is lost). */
function flaky(real: D1Database) {
  let mode: "none" | "before" | "after" = "none";
  const wrapped = new Proxy(real, {
    get(t, p, r) {
      if (p === "batch") {
        return async (stmts: unknown[]) => {
          const m = mode;
          mode = "none";
          if (m === "before") throw new Error("network: batch never ran");
          const out = await (t as D1Database).batch(stmts as never);
          if (m === "after") throw new Error("network: reply lost");
          return out;
        };
      }
      return Reflect.get(t, p, r);
    },
  });
  return { db: wrapped as D1Database, fail: (m: "before" | "after") => (mode = m) };
}

async function world() {
  db = createSqliteD1();
  const supply = new D1VoucherSupplyStorage(db);
  const f = flaky(db);
  const deps: VoucherRedeemDeps = {
    keys,
    config: cfg,
    store: new D1BlindVoucherStorage(db),
    tiers: new D1TierStorage(db),
    usernames: { async get(u: string) { return u === U ? ({ username: u } as never) : undefined; } },
    meter: new D1MeterStorage(db as never),
    spends: new D1VoucherSpendTxnStorage(f.db),
    rights: new D1RightsPolicyStorage(db),
    now: () => NOW,
  };
  const mint = async (n: number): Promise<Voucher[]> => {
    const reqs = Array.from({ length: n }, () => newVoucherRequest(key));
    const r = await handleVoucherIssue({ keys, config: cfg, supply }, { k: key.keyId, blinded: reqs.map((q) => q.blinded) });
    const sigs = (r.body as { sigs: string[] }).sigs;
    return reqs.map((q, i) => finalizeVoucher(key, q.pending, sigs[i]!));
  };
  const nullifiers = async () => Number((await db!.prepare("SELECT COUNT(*) AS n FROM voucher_nullifiers").bind().first<{ n: number }>())?.n);
  return { deps, mint, fail: f.fail, nullifiers };
}

const spend = (d: VoucherRedeemDeps, vouchers: Voucher[], extra: Record<string, unknown> = {}, what = "pro") =>
  handleVoucherRedeem(d, { v: 1, username: U, for: what, vouchers, ...extra });

describe("durable voucher spending (D1)", () => {
  it("two distinct simultaneous spends both count", async () => {
    const w = await world();
    const [a, b] = await Promise.all([spend(w.deps, await w.mint(2), { op: op("a") }), spend(w.deps, await w.mint(3), { op: op("b") })]);
    expect([a.status, b.status]).toEqual([200, 200]);
    expect((await w.deps.tiers.get(U))?.currentPeriodEnd).toBe(NOW + 5 * PRO);
    expect(await w.nullifiers()).toBe(5);
  });

  it("a repeated operation counts once and gets the same reply; the same vouchers under a new operation buy nothing", async () => {
    const w = await world();
    const v = await w.mint(2);
    const first = await spend(w.deps, v, { op: op("c") });
    const again = await spend(w.deps, v, { op: op("c") });
    expect(again).toEqual(first);
    expect((await w.deps.tiers.get(U))?.currentPeriodEnd).toBe(NOW + 2 * PRO);
    expect((await spend(w.deps, v, { op: op("d") })).body).toMatchObject({ code: "voucher-spent" });
    expect((await w.deps.tiers.get(U))?.currentPeriodEnd).toBe(NOW + 2 * PRO);
    // An operation id names one spend: another account or purpose can't read its reply.
    expect((await spend(w.deps, v, { op: op("c") }, "pro-max")).body).toMatchObject({ code: "op-mismatch" });
  });

  it("a changed quote or the wallet's own cap consumes nothing", async () => {
    const w = await world();
    const v = await w.mint(2);
    expect((await spend(w.deps, v, { op: op("e"), quote: { unitMs: PRO + 1 } })).body).toMatchObject({ code: "quote-changed", unitMs: PRO });
    expect((await spend(w.deps, v, { op: op("e"), quote: { maxPaidUntil: NOW + PRO } })).body).toMatchObject({ code: "over-spending-cap" });
    expect(await w.nullifiers()).toBe(0);
    expect(await w.deps.tiers.get(U)).toBeUndefined();
    expect((await spend(w.deps, v, { op: op("e"), quote: { unitMs: PRO, maxPaidUntil: NOW + 2 * PRO } })).status).toBe(200);
  });

  it("an overage quote is checked before the block is bought, and the block and its top-up commit together", async () => {
    const w = await world();
    await spend(w.deps, await w.mint(1), { op: op("f") });
    const block = await w.mint(cfg.overage.blockUnits);
    expect((await spend(w.deps, block, { op: op("1"), quote: { blockGb: cfg.overage.blockGb + 1 } }, "overage")).body).toMatchObject({ code: "quote-changed" });
    expect(await w.nullifiers()).toBe(1);
    const r = await spend(w.deps, block, { op: op("2"), quote: { blockGb: cfg.overage.blockGb, blockUnits: cfg.overage.blockUnits } }, "overage");
    expect(r.body).toMatchObject({ ok: true, topUpBytes: cfg.overage.blockGb * 1024 ** 3 });
    expect(await spend(w.deps, block, { op: op("2") }, "overage")).toEqual(r);
  });

  it("interrupted before the commit: nothing happened, so the spend reads again and commits once", async () => {
    const w = await world();
    const v = await w.mint(2);
    w.fail("before");
    const r = await spend(w.deps, v, { op: op("3") });
    expect(r.body).toMatchObject({ credited: 2, paidUntil: NOW + 2 * PRO });
    expect(await w.nullifiers()).toBe(2);
    expect(await spend(w.deps, v, { op: op("3") })).toEqual(r);
    expect((await w.deps.tiers.get(U))?.currentPeriodEnd).toBe(NOW + 2 * PRO);
  });

  it("interrupted after the commit (the reply lost): the retry gets the committed reply and spends nothing more", async () => {
    const w = await world();
    const v = await w.mint(2);
    w.fail("after");
    const lost = await spend(w.deps, v, { op: op("4") });
    // The adapter can't tell a lost reply from a failure, so it reads what happened: the operation committed.
    expect(lost.body).toMatchObject({ credited: 2, paidUntil: NOW + 2 * PRO });
    expect(await spend(w.deps, v, { op: op("4") })).toEqual(lost);
    expect(await w.nullifiers()).toBe(2);
    expect((await w.deps.tiers.get(U))?.currentPeriodEnd).toBe(NOW + 2 * PRO);
  });

  it("a concurrent change to the account row makes the spend read again instead of overwriting it", async () => {
    const w = await world();
    await spend(w.deps, await w.mint(1), { op: op("5") });
    // Another writer (a store renewal, an admin grant) moves the row between the spend's read and its commit.
    const tiers = w.deps.tiers;
    let once = true;
    const spends = w.deps.spends!;
    w.deps.spends = {
      ...spends,
      tierSnapshot: async (u) => {
        const s = await spends.tierSnapshot(u);
        if (once) {
          once = false;
          await tiers.put({ username: U, tier: "hobby", currentPeriodEnd: NOW + 9 * DAY, updatedAt: NOW + 1 });
        }
        return s;
      },
      getOp: (o) => spends.getOp(o),
      spentAmong: (n) => spends.spentAmong(n),
      commit: (c) => spends.commit(c),
    };
    expect((await spend(w.deps, await w.mint(1), { op: op("6") })).body).toMatchObject({ paidUntil: NOW + 9 * DAY + PRO });
  });

  it("keeps the policy revision with the receipt, and never a nullifier", async () => {
    const w = await world();
    await spend(w.deps, await w.mint(1), { op: op("7") });
    const row = await db!.prepare("SELECT * FROM voucher_spend_ops WHERE op = ?1").bind(op("7")).first<Record<string, unknown>>();
    expect(row).toMatchObject({ username: U, for_what: "pro", rights_revision: 1 });
    expect(Object.keys(row!).sort()).toEqual(["created_at", "for_what", "op", "result", "rights_revision", "username"]);
  });
});
