// The per-key supply ceiling (docs/pq-vouchers-research.md §3.3 and §8): spends under a key never exceed what `.com`
// signed under it, on D1 (the real batch, triggers and all) and in memory; every signing path counts; the 90 % and
// exhausted alarms; the daily rate alarm; and nothing about an account in the counters.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_PAYMENTS_CONFIG, finalizeVoucher, newVoucherRequest, signBlindedVoucher, voucherNullifier, type Voucher } from "@flagship/protocol";
import {
  D1BlindVoucherStorage,
  D1VoucherPaymentStorage,
  D1VoucherSupplyStorage,
  D1VoucherSpendTxnStorage,
  InMemoryBlindVoucherStorage,
  InMemoryMeterStorage,
  InMemoryTierStorage,
  InMemoryVoucherSupplyStorage,
  type BlindVoucherStorage,
  type VoucherSupplyStorage,
} from "@flagship/storage";
import { createSqliteD1, type SqliteD1 } from "../../storage/tests/support/sqliteD1.js";
import { handleVoucherExchange, handleVoucherIssue, handleVoucherRedeem, spendVouchersExactly, voucherSigningKeysFromEnv, type VoucherRedeemDeps } from "../src/blindVouchers.js";
import { handleVoucherSupplyReport, rateAlarms, RATE_MIN_SPENDS, runVoucherRateAlarm, VOUCHER_KEY_EXHAUSTED } from "../src/voucherSupply.js";

const here = dirname(fileURLToPath(import.meta.url));
const keyFile = JSON.parse(readFileSync(join(here, "../../protocol/test-vectors/vouchers/test-rsa-key.json"), "utf8"));
const keys = voucherSigningKeysFromEnv(JSON.stringify([{ jwk: keyFile.jwk }]));
const key = keys[0]!.pub;
const cfg = { ...DEFAULT_PAYMENTS_CONFIG, maxAheadDays: 100_000 };
const NOW = Date.UTC(2026, 11, 4, 12);
const U = "plucky-avocet";

/** Vouchers signed outside any counted path (a forger holding the private key). */
function forge(n: number): Voucher[] {
  const reqs = Array.from({ length: n }, () => newVoucherRequest(key));
  return reqs.map((q) => finalizeVoucher(key, q.pending, signBlindedVoucher(keys[0]!.sk, q.blinded)));
}

/** Vouchers through the admin/gym issue: signed AND counted. */
async function issue(supply: VoucherSupplyStorage, n: number): Promise<Voucher[]> {
  const reqs = Array.from({ length: n }, () => newVoucherRequest(key));
  const r = await handleVoucherIssue({ keys, config: cfg, supply }, { k: key.keyId, blinded: reqs.map((q) => q.blinded) });
  expect(r.status).toBe(200);
  const sigs = (r.body as { sigs: string[] }).sigs;
  return reqs.map((q, i) => finalizeVoucher(key, q.pending, sigs[i]!));
}

let db: SqliteD1 | undefined;
afterEach(() => {
  db?.close();
  db = undefined;
  vi.restoreAllMocks();
});

const worlds: Array<[string, () => { store: BlindVoucherStorage; supply: VoucherSupplyStorage }]> = [
  [
    "in memory",
    () => {
      const supply = new InMemoryVoucherSupplyStorage();
      return { store: new InMemoryBlindVoucherStorage(supply), supply };
    },
  ],
  ["D1", () => ({ store: new D1BlindVoucherStorage((db = createSqliteD1())), supply: new D1VoucherSupplyStorage(db) })],
];

function redeemDeps(store: BlindVoucherStorage, supply: VoucherSupplyStorage): VoucherRedeemDeps & { supply: VoucherSupplyStorage } {
  return {
    keys,
    config: cfg,
    store,
    supply,
    tiers: new InMemoryTierStorage(),
    usernames: { async get(u: string) { return u === U ? ({ username: u } as never) : undefined; } },
    meter: new InMemoryMeterStorage(),
    now: () => NOW,
  };
}
const redeem = (d: VoucherRedeemDeps, vouchers: Voucher[]) => handleVoucherRedeem(d, { v: 1, username: U, for: "pro", vouchers });

describe.each(worlds)("the supply ceiling (%s)", (_name, make) => {
  it("accepts spends up to exactly 100 % of what was signed, then refuses with voucher-key-exhausted", async () => {
    const { store, supply } = make();
    const d = redeemDeps(store, supply);
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const real = await issue(supply, 3);
    expect((await redeem(d, real)).status).toBe(200);
    expect(await supply.get(key.keyId)).toEqual({ keyId: key.keyId, purpose: "voucher", signed: 3, spent: 3 });
    // A forger's voucher verifies, but the key has nothing left: refused, nothing spent.
    const forged = forge(1);
    const r = await redeem(d, forged);
    expect(r.status).toBe(409);
    expect(r.body).toMatchObject({ code: VOUCHER_KEY_EXHAUSTED, exhausted: [voucherNullifier(forged[0]!)] });
    expect((await supply.get(key.keyId))?.spent).toBe(3);
    // A real spend that brings the request past the ceiling spends none of it (all or nothing).
    await supply.addSigned(key.keyId, "voucher", 1);
    const two = [...(await issue(supply, 1)), ...forge(1)];
    // signed is now 5 (one added by hand, one by the issue): 3 spent, both of these fit
    expect((await redeem(d, two)).status).toBe(200);
    expect(await supply.get(key.keyId)).toMatchObject({ signed: 5, spent: 5 });
    const over = forge(2);
    await supply.addSigned(key.keyId, "voucher", 1);
    const r2 = await redeem(d, over);
    expect(r2.body).toMatchObject({ code: VOUCHER_KEY_EXHAUSTED, exhausted: [voucherNullifier(over[1]!)] });
    expect(await supply.get(key.keyId)).toMatchObject({ signed: 6, spent: 5 });
    // The one that fit was put back: it can still be spent alone.
    expect((await redeem(d, [over[0]!])).status).toBe(200);
  });

  it("refuses at the ceiling on every spend path: exact spends and exchanges", async () => {
    const { store, supply } = make();
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const d = { keys, config: cfg, store, supply, now: () => NOW };
    const forged = forge(2);
    const exact = await spendVouchersExactly(d, forged, 2);
    expect(exact.ok).toBe(false);
    expect(!exact.ok && exact.response.body).toMatchObject({ code: VOUCHER_KEY_EXHAUSTED });
    const ex = await handleVoucherExchange(d, { v: 1, k: key.keyId, vouchers: forged, blinded: forged.map(() => newVoucherRequest(key).blinded) });
    expect(ex.body).toMatchObject({ code: VOUCHER_KEY_EXHAUSTED });
    // A refused exchange signs nothing it counts.
    expect(await supply.get(key.keyId)).toBeNull();
  });

  it("an exchange counts the fresh signatures it hands out", async () => {
    const { store, supply } = make();
    const old = await issue(supply, 2);
    const r = await handleVoucherExchange({ keys, config: cfg, store, supply, now: () => NOW }, { v: 1, k: key.keyId, vouchers: old, blinded: old.map(() => newVoucherRequest(key).blinded) });
    expect(r.status).toBe(200);
    expect(await supply.get(key.keyId)).toMatchObject({ signed: 4, spent: 2 });
  });

  it("alarms once a day when a key's spends reach 90 % of its signed total", async () => {
    const { store, supply } = make();
    const d = redeemDeps(store, supply);
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const v = await issue(supply, 10);
    expect((await redeem(d, v.slice(0, 8))).status).toBe(200);
    expect(warn).not.toHaveBeenCalled();
    expect((await redeem(d, v.slice(8, 9))).status).toBe(200);
    expect(warn).toHaveBeenCalledTimes(1);
    expect(String(warn.mock.calls[0]![0])).toMatch(/^\[voucher-supply\] near key=[0-9a-f]{16} spent=9 signed=10 \(90%\)$/);
    expect((await redeem(d, v.slice(9))).status).toBe(200);
    expect(warn).toHaveBeenCalledTimes(1); // once a day per key and kind
    expect(await supply.alarmsSince("2026-12-01")).toEqual([{ day: "2026-12-04", keyId: key.keyId, kind: "near", spent: 9, signed: 10, detail: 0 }]);
    // The refusal at the ceiling is its own alarm.
    await redeem(d, forge(1));
    expect(warn).toHaveBeenCalledTimes(2);
    expect(String(warn.mock.calls[1]![0])).toMatch(/exhausted key=.* spent=10 signed=10 refused=1/);
    const report = await handleVoucherSupplyReport(supply, NOW);
    expect((report.body as { alarms: unknown[] }).alarms).toHaveLength(2);
  });

  it("keeps purposes apart: a key counted for one purpose never signs for another", async () => {
    const { supply } = make();
    expect(await supply.addSigned("k-vault", "vault-included", 4)).toBe(true);
    expect(await supply.addSigned("k-vault", "voucher", 1)).toBe(false);
    expect(await supply.get("k-vault")).toEqual({ keyId: "k-vault", purpose: "vault-included", signed: 4, spent: 0 });
  });
});

describe("the supply ceiling on D1 under concurrency", () => {
  it("parallel redeems near the ceiling never spend more than was signed", async () => {
    db = createSqliteD1();
    const supply = new D1VoucherSupplyStorage(db);
    // The Worker's adapters: the D1 spend transaction (0177) over the same database.
    const d = { ...redeemDeps(new D1BlindVoucherStorage(db), supply), spends: new D1VoucherSpendTxnStorage(db) };
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const real = await issue(supply, 7);
    // 7 signed; 12 spends of 1 to 3 vouchers each race for them (forged ones too).
    const pool = [...real, ...forge(13)];
    const batches: Voucher[][] = [];
    for (let i = 0, n = 1; i < pool.length; i += n, n = (n % 3) + 1) batches.push(pool.slice(i, i + n));
    const res = await Promise.all(batches.map((b) => redeem(d, b)));
    const credited = res.filter((r) => r.status === 200).reduce((n, r) => n + (r.body as { credited: number }).credited, 0);
    const s = (await supply.get(key.keyId))!;
    expect(s.spent).toBeLessThanOrEqual(s.signed);
    expect(credited).toBe(s.spent);
    const rows = await db.prepare("SELECT COUNT(*) AS n FROM voucher_nullifiers WHERE key_id = ?1").bind(key.keyId).first<{ n: number }>();
    expect(Number(rows?.n)).toBe(s.spent);
    expect(res.every((r) => r.status === 200 || (r.body as { code: string }).code === VOUCHER_KEY_EXHAUSTED)).toBe(true);
    expect(res.some((r) => r.status === 409)).toBe(true);
    expect(s.spent).toBeGreaterThan(0);
  });
});

describe("every signing path counts", () => {
  it("a paid issue counts its units once, in the statement that records the payment; a refund marker counts nothing", async () => {
    db = createSqliteD1();
    const payments = new D1VoucherPaymentStorage(db);
    const supply = new D1VoucherSupplyStorage(db);
    const row = { paymentHash: "aa".repeat(32), rail: "apple", units: 10, keyId: key.keyId, blindedHash: "bb".repeat(32), day: "2026-12-04", state: "signed" as const };
    await payments.claim(row);
    await payments.claim(row); // the phone retries with the same set
    await payments.claim({ ...row, blindedHash: "cc".repeat(32) }); // another set for the same payment: refused, not counted
    await payments.markRefunded("dd".repeat(32), "stripe", "2026-12-04");
    expect(await supply.get(key.keyId)).toEqual({ keyId: key.keyId, purpose: "voucher", signed: 10, spent: 0 });
  });

  it("the admin and gym issue count what they sign; a refused issue counts nothing", async () => {
    const supply = new InMemoryVoucherSupplyStorage();
    await issue(supply, 5);
    const many = Array.from({ length: 31 }, () => newVoucherRequest(key).blinded);
    expect((await handleVoucherIssue({ keys, config: cfg, supply }, { k: key.keyId, blinded: many.slice(0, 11) }, 10)).status).toBe(400);
    expect(await supply.get(key.keyId)).toMatchObject({ signed: 5 });
  });
});

describe("no account in the counters", () => {
  it("the supply and alarm tables hold keys, numbers and days only", async () => {
    db = createSqliteD1();
    const cols = (t: string) => db!.raw.prepare(`PRAGMA table_info(${t})`).all().map((c) => (c as { name: string }).name).sort();
    expect(cols("voucher_key_supply")).toEqual(["key_id", "purpose", "signed", "spent"]);
    expect(cols("voucher_supply_alarms")).toEqual(["day", "detail", "key_id", "kind", "signed", "spent"]);
    const supply = new D1VoucherSupplyStorage(db);
    vi.spyOn(console, "warn").mockImplementation(() => {});
    const d = redeemDeps(new D1BlindVoucherStorage(db), supply);
    const v = await issue(supply, 2);
    expect((await redeem(d, v)).status).toBe(200);
    await redeem(d, forge(1));
    const dump = JSON.stringify([
      db.raw.prepare("SELECT * FROM voucher_key_supply").all(),
      db.raw.prepare("SELECT * FROM voucher_supply_alarms").all(),
      db.raw.prepare("SELECT * FROM voucher_nullifiers").all(),
    ]);
    expect(dump).not.toContain(U);
    expect(dump).toContain(key.keyId);
  });
});

describe("the daily spend-rate alarm", () => {
  const supply = [{ keyId: "k1", purpose: "voucher" as const, signed: 10_000, spent: 2_000 }];
  const steady = Array.from({ length: 28 }, (_, i) => ({ keyId: "k1", day: new Date(Date.UTC(2026, 10, 5 + i)).toISOString().slice(0, 10), spends: 30 }));

  it("is quiet on a normal day and fires on a day far above the baseline", () => {
    expect(rateAlarms(supply, [...steady, { keyId: "k1", day: "2026-12-03", spends: 60 }], "2026-12-03")).toEqual([]);
    expect(rateAlarms(supply, [...steady, { keyId: "k1", day: "2026-12-03", spends: 91 }], "2026-12-03")).toEqual([
      { day: "2026-12-03", keyId: "k1", kind: "rate", spent: 2_000, signed: 10_000, detail: 91 },
    ]);
  });

  it("fires when a day takes half the float that was left, and never below the minimum", () => {
    const low = [{ keyId: "k1", purpose: "voucher" as const, signed: 1_000, spent: 960 }];
    expect(rateAlarms(low, [...steady, { keyId: "k1", day: "2026-12-03", spends: 45 }], "2026-12-03")).toHaveLength(1);
    expect(rateAlarms(low, [{ keyId: "k1", day: "2026-12-03", spends: RATE_MIN_SPENDS - 1 }], "2026-12-03")).toEqual([]);
  });

  it("the cron reads yesterday from D1, records each alarm once and logs it", async () => {
    db = createSqliteD1();
    const s = new D1VoucherSupplyStorage(db);
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    await s.addSigned(key.keyId, "voucher", 100);
    const store = new D1BlindVoucherStorage(db);
    const items = Array.from({ length: 30 }, (_, i) => ({ nullifier: i.toString(16).padStart(64, "0"), keyId: key.keyId }));
    await store.spend(items, "2026-12-03");
    warn.mockClear();
    expect(await runVoucherRateAlarm(s, NOW)).toEqual({ day: "2026-12-03", alarms: 1 });
    expect(String(warn.mock.calls[0]![0])).toMatch(/^\[voucher-supply\] rate key=.* day=2026-12-03 spends=30 left=70$/);
    expect(await runVoucherRateAlarm(s, NOW)).toEqual({ day: "2026-12-03", alarms: 0 });
    // It only alarms: the key still spends.
    expect((await store.spend([{ nullifier: "f".repeat(64), keyId: key.keyId }], "2026-12-04")).outcomes).toEqual(["won"]);
  });
});
