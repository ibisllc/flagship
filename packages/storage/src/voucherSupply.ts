/**
 * The per-key supply ceiling for blind-signed tokens (migration 0175, docs/pq-vouchers-research.md §3.3): how many
 * tokens `.com` signed under each key and how many it accepted as spent, and the alarms the ceiling and the daily
 * rate check raised. Per key only: never an account, a payment or anything about who.
 *
 * `spent` moves in the same statement as a nullifier insert or delete (triggers, 0175); a paid issue's units count
 * in the statement that records the payment. Every other signing path calls {@link VoucherSupplyStorage.addSigned}.
 */
import type { D1Database } from "./d1.js";

/** What a key signs. One key serves one purpose: a key broken for one never mints for another. */
export type VoucherPurpose = "voucher" | "vault-included" | "peer-backup";

export interface VoucherKeySupply {
  keyId: string;
  purpose: VoucherPurpose;
  signed: number;
  spent: number;
}

export type VoucherAlarmKind = "near" | "exhausted" | "rate";

export interface VoucherSupplyAlarm {
  day: string;
  keyId: string;
  kind: VoucherAlarmKind;
  spent: number;
  signed: number;
  /** `rate`: the day's spends; `exhausted`: the spends refused in the call that raised it; `near`: 0. */
  detail: number;
}

/** What a spend did with each item: spent now, spent before, or refused at the key's ceiling. */
export type SpendOutcome = "won" | "spent" | "exhausted";

export interface SpendResult {
  outcomes: SpendOutcome[];
  /** The supply rows of the keys the call touched, after it. */
  supply: VoucherKeySupply[];
  /** Alarms this call raised for the first time today (log them). */
  alarms: VoucherSupplyAlarm[];
}

/** spent ≥ 90 % of signed. */
export const VOUCHER_SUPPLY_NEAR = 0.9;

export interface VoucherSupplyStorage {
  /** Count `n` tokens signed under `keyId`. False when the key is recorded for another purpose (refuse to sign). */
  addSigned(keyId: string, purpose: VoucherPurpose, n: number): Promise<boolean>;
  get(keyId: string): Promise<VoucherKeySupply | null>;
  list(): Promise<VoucherKeySupply[]>;
  /** Record an alarm once per day, key and kind; true when this call recorded it. */
  recordAlarm(a: VoucherSupplyAlarm): Promise<boolean>;
  alarmsSince(day: string): Promise<VoucherSupplyAlarm[]>;
  /** Spends per key and UTC day in [fromDay, toDay], vouchers and peer-backup tokens. Days with none are absent. */
  spendsByDay(fromDay: string, toDay: string): Promise<Array<{ keyId: string; day: string; spends: number }>>;
  pruneAlarms(beforeDay: string): Promise<void>;
}

type SupplyRaw = { key_id: string; purpose: string; signed: number; spent: number };
export type AlarmRaw = { day: string; key_id: string; kind: string; spent: number; signed: number; detail: number };

const supplyFromRaw = (r: SupplyRaw): VoucherKeySupply => ({
  keyId: r.key_id,
  purpose: r.purpose as VoucherPurpose,
  signed: Number(r.signed),
  spent: Number(r.spent),
});
export const alarmFromRaw = (r: AlarmRaw): VoucherSupplyAlarm => ({
  day: r.day,
  keyId: r.key_id,
  kind: r.kind as VoucherAlarmKind,
  spent: Number(r.spent),
  signed: Number(r.signed),
  detail: Number(r.detail),
});

export const isNearCeiling = (s: { signed: number; spent: number }): boolean => s.signed > 0 && s.spent * 10 >= s.signed * 9;

export const NEAR_ALARM_SQL =
  "INSERT OR IGNORE INTO voucher_supply_alarms (day, key_id, kind, spent, signed, detail) " +
  "SELECT ?1, key_id, 'near', spent, signed, 0 FROM voucher_key_supply WHERE key_id = ?2 AND signed > 0 AND spent * 10 >= signed * 9 " +
  "RETURNING day, key_id, kind, spent, signed, detail";
export const EXHAUSTED_ALARM_SQL =
  "INSERT OR IGNORE INTO voucher_supply_alarms (day, key_id, kind, spent, signed, detail) VALUES (?1, ?2, 'exhausted', " +
  "COALESCE((SELECT spent FROM voucher_key_supply WHERE key_id = ?2), 0), COALESCE((SELECT signed FROM voucher_key_supply WHERE key_id = ?2), 0), ?3) " +
  "RETURNING day, key_id, kind, spent, signed, detail";

/**
 * One D1 batch for a ceiling-checked spend: per item, the conditional insert (it happens only while the key has
 * room: the trigger then counts it) and a look at whether the nullifier exists now; then the near alarm and the
 * supply row of each key. A second statement records the exhausted alarm only when something was refused.
 */
export async function d1CappedSpend(
  db: D1Database,
  table: { insert: string; exists: string },
  items: ReadonlyArray<{ id: string; keyId: string; bind: unknown[] }>,
  day: string,
  /** Statements run first in the same batch (the peer-backup key's one-time seed). */
  pre: ReturnType<D1Database["prepare"]>[] = [],
): Promise<SpendResult> {
  if (items.length === 0) return { outcomes: [], supply: [], alarms: [] };
  const keys = [...new Set(items.map((i) => i.keyId))];
  const stmts = [...pre];
  for (const i of items) {
    stmts.push(db.prepare(table.insert).bind(...i.bind));
    stmts.push(db.prepare(table.exists).bind(i.id));
  }
  for (const k of keys) stmts.push(db.prepare(NEAR_ALARM_SQL).bind(day, k));
  for (const k of keys) stmts.push(db.prepare("SELECT key_id, purpose, signed, spent FROM voucher_key_supply WHERE key_id = ?1").bind(k));
  const res = (await db.batch(stmts)).slice(pre.length);
  const outcomes: SpendOutcome[] = items.map((it, n) => {
    const ins = res[2 * n]?.results ?? [];
    if (ins.length > 0) return "won";
    return (res[2 * n + 1]?.results ?? []).length > 0 ? "spent" : "exhausted";
  });
  const base = 2 * items.length;
  const alarms: VoucherSupplyAlarm[] = [];
  for (let k = 0; k < keys.length; k++) for (const r of res[base + k]?.results ?? []) alarms.push(alarmFromRaw(r as AlarmRaw));
  const supply: VoucherKeySupply[] = [];
  for (let k = 0; k < keys.length; k++) for (const r of res[base + keys.length + k]?.results ?? []) supply.push(supplyFromRaw(r as SupplyRaw));
  const refusedPerKey = new Map<string, number>();
  items.forEach((it, n) => {
    if (outcomes[n] === "exhausted") refusedPerKey.set(it.keyId, (refusedPerKey.get(it.keyId) ?? 0) + 1);
  });
  if (refusedPerKey.size > 0) {
    const ex = await db.batch([...refusedPerKey].map(([k, c]) => db.prepare(EXHAUSTED_ALARM_SQL).bind(day, k, c)));
    for (const r of ex) for (const row of r.results ?? []) alarms.push(alarmFromRaw(row as AlarmRaw));
  }
  return { outcomes, supply, alarms };
}

export class D1VoucherSupplyStorage implements VoucherSupplyStorage {
  constructor(private readonly db: D1Database) {}

  async addSigned(keyId: string, purpose: VoucherPurpose, n: number): Promise<boolean> {
    if (!Number.isSafeInteger(n) || n < 0) return false;
    const [, upd] = await this.db.batch([
      this.db.prepare("INSERT OR IGNORE INTO voucher_key_supply (key_id, purpose, signed, spent) VALUES (?1, ?2, 0, 0)").bind(keyId, purpose),
      this.db.prepare("UPDATE voucher_key_supply SET signed = signed + ?3 WHERE key_id = ?1 AND purpose = ?2 RETURNING key_id").bind(keyId, purpose, n),
    ]);
    return (upd?.results ?? []).length > 0;
  }

  async get(keyId: string) {
    const r = await this.db.prepare("SELECT key_id, purpose, signed, spent FROM voucher_key_supply WHERE key_id = ?1").bind(keyId).first<SupplyRaw>();
    return r ? supplyFromRaw(r) : null;
  }

  async list() {
    const r = await this.db.prepare("SELECT key_id, purpose, signed, spent FROM voucher_key_supply ORDER BY purpose, key_id").all<SupplyRaw>();
    return (r.results ?? []).map(supplyFromRaw);
  }

  async recordAlarm(a: VoucherSupplyAlarm) {
    const r = await this.db
      .prepare("INSERT OR IGNORE INTO voucher_supply_alarms (day, key_id, kind, spent, signed, detail) VALUES (?1, ?2, ?3, ?4, ?5, ?6) RETURNING day")
      .bind(a.day, a.keyId, a.kind, a.spent, a.signed, a.detail)
      .all();
    return (r.results ?? []).length > 0;
  }

  async alarmsSince(day: string) {
    const r = await this.db
      .prepare("SELECT day, key_id, kind, spent, signed, detail FROM voucher_supply_alarms WHERE day >= ?1 ORDER BY day DESC, key_id, kind")
      .bind(day)
      .all<AlarmRaw>();
    return (r.results ?? []).map(alarmFromRaw);
  }

  async spendsByDay(fromDay: string, toDay: string) {
    const from = Date.parse(`${fromDay}T00:00:00Z`);
    const to = Date.parse(`${toDay}T00:00:00Z`) + 86_400_000;
    const [v, p] = await this.db.batch([
      this.db
        .prepare("SELECT key_id, spent_day AS day, COUNT(*) AS n FROM voucher_nullifiers WHERE spent_day >= ?1 AND spent_day <= ?2 GROUP BY key_id, spent_day")
        .bind(fromDay, toDay),
      this.db
        .prepare(
          "SELECT key_id, strftime('%Y-%m-%d', spent_at / 1000, 'unixepoch') AS day, COUNT(*) AS n FROM pb_token_serials " +
            "WHERE spent_at >= ?1 AND spent_at < ?2 AND key_id <> '' GROUP BY key_id, day",
        )
        .bind(from, to),
    ]);
    const rows = [...(v?.results ?? []), ...(p?.results ?? [])] as Array<{ key_id: string; day: string; n: number }>;
    return rows.map((r) => ({ keyId: r.key_id, day: r.day, spends: Number(r.n) }));
  }

  async pruneAlarms(beforeDay: string) {
    await this.db.prepare("DELETE FROM voucher_supply_alarms WHERE day < ?1").bind(beforeDay).run();
  }
}

/** The same rules in memory, for tests. A store given to an in-memory spender enforces the ceiling. */
export class InMemoryVoucherSupplyStorage implements VoucherSupplyStorage {
  readonly rows = new Map<string, VoucherKeySupply>();
  readonly alarms = new Map<string, VoucherSupplyAlarm>();
  /** Spends per `${keyId}|${day}` (the in-memory spenders report them). */
  readonly daily = new Map<string, number>();

  async addSigned(keyId: string, purpose: VoucherPurpose, n: number) {
    if (!Number.isSafeInteger(n) || n < 0) return false;
    const cur = this.rows.get(keyId);
    if (cur && cur.purpose !== purpose) return false;
    this.rows.set(keyId, { keyId, purpose, signed: (cur?.signed ?? 0) + n, spent: cur?.spent ?? 0 });
    return true;
  }
  /** Take one unit under `keyId` if the key has room (the conditional insert). */
  take(keyId: string, day: string): boolean {
    const r = this.rows.get(keyId);
    if (!r || r.spent >= r.signed) return false;
    r.spent++;
    this.daily.set(`${keyId}|${day}`, (this.daily.get(`${keyId}|${day}`) ?? 0) + 1);
    return true;
  }
  /** Give one back (an unspend). */
  give(keyId: string): void {
    const r = this.rows.get(keyId);
    if (r && r.spent > 0) r.spent--;
  }
  async get(keyId: string) {
    const r = this.rows.get(keyId);
    return r ? { ...r } : null;
  }
  async list() {
    return [...this.rows.values()].map((r) => ({ ...r })).sort((a, b) => (a.purpose + a.keyId < b.purpose + b.keyId ? -1 : 1));
  }
  async recordAlarm(a: VoucherSupplyAlarm) {
    const k = `${a.day}|${a.keyId}|${a.kind}`;
    if (this.alarms.has(k)) return false;
    this.alarms.set(k, { ...a });
    return true;
  }
  async alarmsSince(day: string) {
    return [...this.alarms.values()].filter((a) => a.day >= day).sort((a, b) => (a.day < b.day ? 1 : a.day > b.day ? -1 : 0));
  }
  async spendsByDay(fromDay: string, toDay: string) {
    const out: Array<{ keyId: string; day: string; spends: number }> = [];
    for (const [k, n] of this.daily) {
      const [keyId, day] = k.split("|") as [string, string];
      if (day >= fromDay && day <= toDay) out.push({ keyId, day, spends: n });
    }
    return out;
  }
  async pruneAlarms(beforeDay: string) {
    for (const [k, a] of this.alarms) if (a.day < beforeDay) this.alarms.delete(k);
  }

  /** The in-memory form of {@link d1CappedSpend}'s tail: near alarms, the exhausted alarm, the touched rows. */
  async settle(touched: ReadonlyArray<{ keyId: string; outcome: SpendOutcome }>, day: string): Promise<Pick<SpendResult, "supply" | "alarms">> {
    const keys = [...new Set(touched.map((t) => t.keyId))];
    const alarms: VoucherSupplyAlarm[] = [];
    const supply: VoucherKeySupply[] = [];
    for (const k of keys) {
      const r = this.rows.get(k);
      if (!r) continue;
      if (isNearCeiling(r)) {
        const a: VoucherSupplyAlarm = { day, keyId: k, kind: "near", spent: r.spent, signed: r.signed, detail: 0 };
        if (await this.recordAlarm(a)) alarms.push(a);
      }
      supply.push({ ...r });
    }
    for (const k of keys) {
      const refused = touched.filter((t) => t.keyId === k && t.outcome === "exhausted").length;
      if (refused === 0) continue;
      const r = this.rows.get(k);
      const a: VoucherSupplyAlarm = { day, keyId: k, kind: "exhausted", spent: r?.spent ?? 0, signed: r?.signed ?? 0, detail: refused };
      if (await this.recordAlarm(a)) alarms.push(a);
    }
    return { supply, alarms };
  }
}
