/**
 * Payments that bought vouchers (migration 0153, docs/payments-privacy-and-rails.md §11): a hash of the rail's
 * payment id, never an account.
 */
import type { D1Database } from "./d1.js";
import type { InMemoryVoucherSupplyStorage } from "./voucherSupply.js";

export interface VoucherPaymentRow {
  paymentHash: string;
  rail: string;
  units: number;
  keyId: string;
  blindedHash: string;
  day: string;
  state: "signed" | "refunded";
}

export interface VoucherPaymentStorage {
  get(paymentHash: string): Promise<VoucherPaymentRow | null>;
  /**
   * Insert unless a row exists; returns the stored row (this one when it won). A new `signed` row counts its units
   * toward the key's supply in the same statement (migration 0175 trigger), so a retry never counts twice.
   */
  claim(row: VoucherPaymentRow): Promise<VoucherPaymentRow>;
  /** Mark refunded; writes a refused row (units 0) when nothing was signed yet. */
  markRefunded(paymentHash: string, rail: string, day: string): Promise<void>;
}

type Raw = { payment_hash: string; rail: string; units: number; key_id: string; blinded_hash: string; day: string; state: string };

const fromRaw = (r: Raw): VoucherPaymentRow => ({
  paymentHash: r.payment_hash,
  rail: r.rail,
  units: r.units,
  keyId: r.key_id,
  blindedHash: r.blinded_hash,
  day: r.day,
  state: r.state === "refunded" ? "refunded" : "signed",
});

export class D1VoucherPaymentStorage implements VoucherPaymentStorage {
  constructor(private readonly db: D1Database) {}

  async get(paymentHash: string) {
    const r = await this.db.prepare("SELECT * FROM voucher_payments WHERE payment_hash = ?1").bind(paymentHash).first<Raw>();
    return r ? fromRaw(r) : null;
  }

  async claim(row: VoucherPaymentRow) {
    await this.db
      .prepare(
        "INSERT OR IGNORE INTO voucher_payments (payment_hash, rail, units, key_id, blinded_hash, day, state) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
      )
      .bind(row.paymentHash, row.rail, row.units, row.keyId, row.blindedHash, row.day, row.state)
      .run();
    return (await this.get(row.paymentHash)) ?? row;
  }

  async markRefunded(paymentHash: string, rail: string, day: string) {
    await this.db.batch([
      this.db
        .prepare("INSERT OR IGNORE INTO voucher_payments (payment_hash, rail, units, key_id, blinded_hash, day, state) VALUES (?1, ?2, 0, '', '', ?3, 'refunded')")
        .bind(paymentHash, rail, day),
      this.db.prepare("UPDATE voucher_payments SET state = 'refunded' WHERE payment_hash = ?1").bind(paymentHash),
    ]);
  }
}

export class InMemoryVoucherPaymentStorage implements VoucherPaymentStorage {
  readonly rows = new Map<string, VoucherPaymentRow>();
  /** With a supply store, a new signed payment counts its units there (the D1 trigger's job). */
  constructor(readonly supply?: InMemoryVoucherSupplyStorage) {}
  async get(paymentHash: string) {
    return this.rows.get(paymentHash) ?? null;
  }
  async claim(row: VoucherPaymentRow) {
    const cur = this.rows.get(row.paymentHash);
    if (cur) return cur;
    this.rows.set(row.paymentHash, row);
    if (this.supply && row.state === "signed" && row.units > 0 && row.keyId) await this.supply.addSigned(row.keyId, "voucher", row.units);
    return row;
  }
  async markRefunded(paymentHash: string, rail: string, day: string) {
    const cur = this.rows.get(paymentHash);
    this.rows.set(paymentHash, cur ? { ...cur, state: "refunded" } : { paymentHash, rail, units: 0, keyId: "", blindedHash: "", day, state: "refunded" });
  }
}

/** Cash top-up codes by hash (0201): how many vouchers each one buys. */
export interface VoucherCashCodeStorage {
  units(codeHash: string): Promise<number | null>;
  create(codeHash: string, units: number, day: string): Promise<void>;
}

export class D1VoucherCashCodeStorage implements VoucherCashCodeStorage {
  constructor(private readonly db: D1Database) {}
  async units(codeHash: string) {
    const r = await this.db.prepare("SELECT units FROM voucher_cash_codes WHERE code_hash = ?1").bind(codeHash).first<{ units: number }>();
    return r ? r.units : null;
  }
  async create(codeHash: string, units: number, day: string) {
    await this.db.prepare("INSERT INTO voucher_cash_codes (code_hash, units, day) VALUES (?1, ?2, ?3)").bind(codeHash, units, day).run();
  }
}

export class InMemoryVoucherCashCodeStorage implements VoucherCashCodeStorage {
  readonly rows = new Map<string, { units: number; day: string }>();
  async units(codeHash: string) {
    return this.rows.get(codeHash)?.units ?? null;
  }
  async create(codeHash: string, units: number, day: string) {
    if (this.rows.has(codeHash)) throw new Error("code exists");
    this.rows.set(codeHash, { units, day });
  }
}
