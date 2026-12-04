/**
 * Durable personal voucher spending (migration 0177, 0.5 runbook §11 B2). One spend commits in one D1 batch: the
 * nullifiers under the supply ceiling, the account's paid-until by compare-and-set (or its egress top-up) and the
 * operation's reply. Any failed condition aborts the whole batch, so nothing is burnt without its credit and a retry
 * of the same operation gets the stored reply. The operation row holds the account and the reply only, never a
 * nullifier, so a spend stays unlinkable to the purchase.
 */
import type { D1Database, D1PreparedStatement } from "./d1.js";
import { alarmFromRaw, EXHAUSTED_ALARM_SQL, NEAR_ALARM_SQL, type AlarmRaw, type VoucherSupplyAlarm } from "./voucherSupply.js";

/** The account's tier row as the spend read it (null fields where absent). */
export interface TierSnapshot {
  tier: string;
  currentPeriodEnd: number | null;
  updatedAt: number;
  lastOp: string | null;
}

export interface SpendOpRow {
  op: string;
  username: string;
  forWhat: string;
  /** The reply, as JSON text. */
  result: string;
  rightsRevision: number | null;
  createdAt: number;
}

/** An org's or a vault's row as a spend read it. */
export interface SpendRowSnapshot {
  paidUntil: number | null;
  lastOp: string | null;
}

/**
 * A credit to an org's seats or a vault's blocks (0180): compare-and-set on the row read (`expect`), then `last_op` =
 * this operation, checked in the same batch. `fallback` serves stores without the transaction (tests' stand-in).
 */
export interface SpendRowCredit {
  table: "orgs" | "vaults";
  id: string;
  expect: SpendRowSnapshot;
  /** Columns written (fixed per table, see ROW_COLUMNS). */
  set: Record<string, number | string | null>;
  /** Org only: the plan terms row (paid seats, trial end) written with it. */
  orgTerms?: { paidSeats: number; trialEndsAt: number | null };
  fallback?: () => Promise<boolean>;
}

const ROW_ID: Record<SpendRowCredit["table"], string> = { orgs: "org_id", vaults: "vault_id" };
const ROW_COLUMNS: Record<SpendRowCredit["table"], readonly string[]> = {
  orgs: ["plan_tier", "seat_limit", "paid_until"],
  vaults: ["paid_blocks", "paid_until", "included_blocks", "included_until", "lapsed_at"],
};

export interface SpendCommit {
  op: string;
  username: string;
  forWhat: string;
  at: number;
  /** UTC day of the spend (the nullifier's only time). */
  day: string;
  rightsRevision: number | null;
  /** The nullifiers the request found unspent; every one must be spent by this commit or nothing is. */
  fresh: ReadonlyArray<{ nullifier: string; keyId: string }>;
  /** A plan spend: the row it read (null: none) and what it writes. */
  tier?: { expect: TierSnapshot | null; next: { tier: string; currentPeriodEnd: number } };
  /** An org seat or Vault block spend: the row it credits. */
  row?: SpendRowCredit;
  /** An overage spend: the counter it adds to. */
  meter?: { account: string; resource: string; period: string; amount: number };
  result: string;
}

export type SpendCommitOutcome =
  | { ok: true; alarms: VoucherSupplyAlarm[] }
  /** op-exists: this operation committed before (read its reply); race: the account row or a nullifier changed since
   *  the read (read again); exhausted: a key had no supply left (nothing spent). */
  | { ok: false; reason: "op-exists" | "race" | "exhausted"; exhausted?: string[]; alarms?: VoucherSupplyAlarm[] };

/** Operation rows are kept this long (a retry comes within minutes). */
export const SPEND_OP_KEEP_MS = 7 * 86_400_000;

export interface VoucherSpendTxnStorage {
  tierSnapshot(username: string): Promise<TierSnapshot | null>;
  /** An org's or a vault's paid end and last spend operation (null: no such row). */
  rowSnapshot(table: SpendRowCredit["table"], id: string): Promise<SpendRowSnapshot | null>;
  getOp(op: string): Promise<SpendOpRow | null>;
  /** Which of these nullifiers are spent now. */
  spentAmong(nullifiers: readonly string[]): Promise<Set<string>>;
  commit(c: SpendCommit): Promise<SpendCommitOutcome>;
}

type TierRaw = { tier: string; current_period_end: number | null; updated_at: number; last_op: string | null };
type OpRaw = { op: string; username: string; for_what: string; result: string; rights_revision: number | null; created_at: number };

const snapOf = (r: TierRaw): TierSnapshot => ({
  tier: r.tier,
  currentPeriodEnd: r.current_period_end == null ? null : Number(r.current_period_end),
  updatedAt: Number(r.updated_at),
  lastOp: r.last_op ?? null,
});
const opOf = (r: OpRaw): SpendOpRow => ({
  op: r.op,
  username: r.username,
  forWhat: r.for_what,
  result: r.result,
  rightsRevision: r.rights_revision == null ? null : Number(r.rights_revision),
  createdAt: Number(r.created_at),
});

const sameSnap = (a: TierSnapshot | null, b: TierSnapshot | null) =>
  a === null || b === null ? a === b : a.tier === b.tier && a.currentPeriodEnd === b.currentPeriodEnd && a.updatedAt === b.updatedAt && a.lastOp === b.lastOp;

const GUARD = (cond: string) => `INSERT INTO voucher_spend_guards (ok) SELECT CASE WHEN ${cond} THEN 1 END`;

export class D1VoucherSpendTxnStorage implements VoucherSpendTxnStorage {
  constructor(private readonly db: D1Database) {}

  async tierSnapshot(username: string) {
    const r = await this.db
      .prepare("SELECT tier, current_period_end, updated_at, last_op FROM tier_subscriptions WHERE username = ?1")
      .bind(username)
      .first<TierRaw>();
    return r ? snapOf(r) : null;
  }

  async rowSnapshot(table: SpendRowCredit["table"], id: string): Promise<SpendRowSnapshot | null> {
    const r = await this.db
      .prepare(`SELECT paid_until, last_op FROM ${table} WHERE ${ROW_ID[table]} = ?1`)
      .bind(id)
      .first<{ paid_until: number | null; last_op: string | null }>();
    return r ? { paidUntil: r.paid_until == null ? null : Number(r.paid_until), lastOp: r.last_op ?? null } : null;
  }

  async getOp(op: string) {
    const r = await this.db.prepare("SELECT * FROM voucher_spend_ops WHERE op = ?1").bind(op).first<OpRaw>();
    return r ? opOf(r) : null;
  }

  async spentAmong(nullifiers: readonly string[]) {
    const out = new Set<string>();
    for (let i = 0; i < nullifiers.length; i += 90) {
      const chunk = nullifiers.slice(i, i + 90);
      if (chunk.length === 0) continue;
      const r = await this.db
        .prepare(`SELECT nullifier FROM voucher_nullifiers WHERE nullifier IN (${chunk.map(() => "?").join(",")})`)
        .bind(...chunk)
        .all<{ nullifier: string }>();
      for (const x of r.results ?? []) out.add(x.nullifier);
    }
    return out;
  }

  async commit(c: SpendCommit): Promise<SpendCommitOutcome> {
    const db = this.db;
    const stmts: D1PreparedStatement[] = [];
    stmts.push(db.prepare("DELETE FROM voucher_spend_ops WHERE created_at < ?1").bind(c.at - SPEND_OP_KEEP_MS));
    // Fails on the primary key when the operation committed before: the whole batch then rolls back.
    stmts.push(
      db
        .prepare("INSERT INTO voucher_spend_ops (op, username, for_what, result, rights_revision, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)")
        .bind(c.op, c.username, c.forWhat, c.result, c.rightsRevision, c.at),
    );
    // A plain insert: a nullifier spent meanwhile fails the batch; a key at its ceiling inserts nothing (guard below).
    for (const f of c.fresh) {
      stmts.push(
        db
          .prepare(
            "INSERT INTO voucher_nullifiers (nullifier, key_id, spent_day) SELECT ?1, ?2, ?3 " +
              "WHERE EXISTS (SELECT 1 FROM voucher_key_supply WHERE key_id = ?2 AND spent < signed)",
          )
          .bind(f.nullifier, f.keyId, c.day),
      );
    }
    if (c.fresh.length > 0) {
      const ids = c.fresh.map((f) => f.nullifier);
      const ph = ids.map((_, i) => `?${i + 2}`).join(",");
      stmts.push(db.prepare(GUARD(`(SELECT COUNT(*) FROM voucher_nullifiers WHERE nullifier IN (${ph})) = ?1`)).bind(ids.length, ...ids));
    }
    if (c.tier) {
      const e = c.tier.expect;
      const n = c.tier.next;
      if (e === null) {
        stmts.push(
          db
            .prepare("INSERT INTO tier_subscriptions (username, tier, current_period_end, updated_at, last_op) VALUES (?1, ?2, ?3, ?4, ?5)")
            .bind(c.username, n.tier, n.currentPeriodEnd, c.at, c.op),
        );
      } else {
        stmts.push(
          db
            .prepare(
              "UPDATE tier_subscriptions SET tier = ?1, current_period_end = ?2, updated_at = ?3, last_op = ?4 " +
                "WHERE username = ?5 AND tier = ?6 AND current_period_end IS ?7 AND updated_at = ?8 AND last_op IS ?9",
            )
            .bind(n.tier, n.currentPeriodEnd, c.at, c.op, c.username, e.tier, e.currentPeriodEnd, e.updatedAt, e.lastOp),
        );
      }
      stmts.push(db.prepare(GUARD("(SELECT last_op FROM tier_subscriptions WHERE username = ?1) = ?2")).bind(c.username, c.op));
    }
    if (c.row) {
      const { table, id, expect, set } = c.row;
      const cols = Object.keys(set);
      if (cols.length === 0 || cols.some((k) => !ROW_COLUMNS[table].includes(k))) throw new Error(`spend row: bad columns for ${table}`);
      const assign = cols.map((k, i) => `${k} = ?${i + 4}`).join(", ");
      stmts.push(
        db
          .prepare(`UPDATE ${table} SET ${assign}, last_op = ?1 WHERE ${ROW_ID[table]} = ?2 AND IFNULL(paid_until, -1) = ?3 AND last_op IS ?${cols.length + 4}`)
          .bind(c.op, id, expect.paidUntil ?? -1, ...cols.map((k) => set[k]), expect.lastOp),
      );
      stmts.push(db.prepare(GUARD(`(SELECT last_op FROM ${table} WHERE ${ROW_ID[table]} = ?1) = ?2`)).bind(id, c.op));
      if (table === "orgs" && c.row.orgTerms) {
        stmts.push(
          db
            .prepare(
              `INSERT INTO org_plan_terms (org_id, trial_ends_at, paid_seats, updated_at)
               VALUES (?1, COALESCE(?2, (SELECT created_at FROM orgs WHERE org_id = ?1)), ?3, ?4)
               ON CONFLICT(org_id) DO UPDATE SET trial_ends_at = COALESCE(?2, trial_ends_at), paid_seats = ?3, updated_at = ?4`,
            )
            .bind(id, c.row.orgTerms.trialEndsAt, c.row.orgTerms.paidSeats, c.at),
        );
      }
    }
    if (c.meter) {
      stmts.push(
        db
          .prepare(
            "INSERT INTO meter_counters (account, resource, period, amount, updated_at) VALUES (?1, ?2, ?3, ?4, ?5) " +
              "ON CONFLICT(account, resource, period) DO UPDATE SET amount = meter_counters.amount + excluded.amount, updated_at = excluded.updated_at",
          )
          .bind(c.meter.account, c.meter.resource, c.meter.period, c.meter.amount, c.at),
      );
    }
    stmts.push(db.prepare("DELETE FROM voucher_spend_guards").bind());
    const keys = [...new Set(c.fresh.map((f) => f.keyId))];
    const alarmAt = stmts.length;
    for (const k of keys) stmts.push(db.prepare(NEAR_ALARM_SQL).bind(c.day, k));
    try {
      const res = await db.batch(stmts);
      const alarms: VoucherSupplyAlarm[] = [];
      for (let i = alarmAt; i < res.length; i++) for (const r of res[i]?.results ?? []) alarms.push(alarmFromRaw(r as AlarmRaw));
      return { ok: true, alarms };
    } catch {
      return this.classify(c);
    }
  }

  /** Why a batch rolled back, read after the fact. */
  private async classify(c: SpendCommit): Promise<SpendCommitOutcome> {
    if (await this.getOp(c.op)) return { ok: false, reason: "op-exists" };
    const spent = await this.spentAmong(c.fresh.map((f) => f.nullifier));
    if (spent.size > 0) return { ok: false, reason: "race" };
    if (c.tier && !sameSnap(c.tier.expect, await this.tierSnapshot(c.username))) return { ok: false, reason: "race" };
    if (c.row) {
      const now = await this.rowSnapshot(c.row.table, c.row.id);
      if (!now || now.paidUntil !== c.row.expect.paidUntil || now.lastOp !== c.row.expect.lastOp) return { ok: false, reason: "race" };
    }
    const exhaustedKeys: string[] = [];
    for (const k of new Set(c.fresh.map((f) => f.keyId))) {
      const r = await this.db.prepare("SELECT 1 AS x FROM voucher_key_supply WHERE key_id = ?1 AND spent < signed").bind(k).first<{ x: number }>();
      if (!r) exhaustedKeys.push(k);
    }
    if (exhaustedKeys.length === 0) return { ok: false, reason: "race" };
    const exhausted = c.fresh.filter((f) => exhaustedKeys.includes(f.keyId)).map((f) => f.nullifier);
    const alarms: VoucherSupplyAlarm[] = [];
    const ex = await this.db.batch(
      exhaustedKeys.map((k) => this.db.prepare(EXHAUSTED_ALARM_SQL).bind(c.day, k, c.fresh.filter((f) => f.keyId === k).length)),
    );
    for (const r of ex) for (const row of r.results ?? []) alarms.push(alarmFromRaw(row as AlarmRaw));
    return { ok: false, reason: "exhausted", exhausted, alarms };
  }
}
