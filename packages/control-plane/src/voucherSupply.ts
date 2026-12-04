// The per-key supply ceiling for blind-signed tokens (docs/pq-vouchers-research.md §3.3 and §8): `.com` never accepts
// more spends under a key than it signed under it. A forger who factors an RSA key (a quantum computer) can then take
// at most that key's unspent float before spends under it are refused, and the drain shows: honest late spenders hit
// the ceiling and the alarms fire. The counters are per key only (migration 0175): nothing about an account.
//
// - Every signing path counts what it signs before it returns the signatures (purchases through the payment row's
//   trigger; admin and gym issues, exchanges, Vault included space and peer-backup tokens through addSigned).
// - Every spend path spends through the store's capped spend, which checks the ceiling in the same D1 batch as the
//   nullifier insert; a refused one answers `voucher-key-exhausted` and nothing of that request is spent.
// - Alarms: `near` when a key's spends reach 90 % of its signed total, `exhausted` when a spend is refused at the
//   ceiling, `rate` from the daily cron when a day's spends run far above the key's baseline or take a large share
//   of what is left. Each is one log line (`[voucher-supply]`, seen in `npm run ops -- slow` and Workers logs) and
//   one row a key a day, read by `npm run ops -- vouchers`. Alarms never refuse anything.
import { voucherKeyFromRsa, type RsaPublicKey } from "@flagship/protocol";
import type { SpendOutcome, SpendResult, VoucherKeySupply, VoucherSupplyAlarm, VoucherSupplyStorage } from "@flagship/storage";
import { ok, type HandlerResponseWithHeaders } from "./types.js";

export const VOUCHER_KEY_EXHAUSTED = "voucher-key-exhausted";

/** Days of history the rate alarm averages over. */
export const RATE_BASELINE_DAYS = 28;
/** A day with fewer spends than this never raises a rate alarm (a launch-week trickle is not a drain). */
export const RATE_MIN_SPENDS = 20;
/** A day's spends above this multiple of the baseline day raise the alarm. */
export const RATE_FACTOR = 3;
/** Or a day that took at least this share of the float the key had left at its start. */
export const RATE_FLOAT_SHARE = 0.5;
/** Alarm rows are kept this long. */
export const ALARM_KEEP_DAYS = 90;

const DAY_MS = 86_400_000;
export const utcDayOf = (ms: number): string => new Date(ms).toISOString().slice(0, 10);

/** The supply-counter id of the peer-backup token key: its own namespace, never a voucher key id. */
export function pbSupplyKeyId(key: RsaPublicKey): string {
  return `pb-${voucherKeyFromRsa(key).keyId}`;
}

/** Split a capped spend's items by outcome. */
export function splitSpend<T extends { nullifier: string }>(items: readonly T[], outcomes: readonly SpendOutcome[]) {
  const fresh: string[] = [];
  const spent: string[] = [];
  const exhausted: string[] = [];
  items.forEach((it, n) => {
    const o = outcomes[n];
    (o === "won" ? fresh : o === "spent" ? spent : exhausted).push(it.nullifier);
  });
  return { fresh, spent, exhausted };
}

/** One log line per alarm raised for the first time today. */
export function logSupplyAlarms(alarms: readonly VoucherSupplyAlarm[], log: (line: string) => void = (l) => console.warn(l)): void {
  for (const a of alarms) {
    const pct = a.signed > 0 ? Math.floor((a.spent * 100) / a.signed) : 100;
    if (a.kind === "near") log(`[voucher-supply] near key=${a.keyId} spent=${a.spent} signed=${a.signed} (${pct}%)`);
    else if (a.kind === "exhausted") log(`[voucher-supply] exhausted key=${a.keyId} spent=${a.spent} signed=${a.signed} refused=${a.detail}: frozen at the ceiling, investigate as a possible break`);
    else log(`[voucher-supply] rate key=${a.keyId} day=${a.day} spends=${a.detail} left=${Math.max(0, a.signed - a.spent)}`);
  }
}

/** Log what a spend raised; true when the spend hit the ceiling. */
export function noteSpend(res: SpendResult): boolean {
  logSupplyAlarms(res.alarms);
  return res.outcomes.includes("exhausted");
}

export function exhaustedRefusal(exhausted: string[]): HandlerResponseWithHeaders {
  return {
    status: 409,
    body: { error: VOUCHER_KEY_EXHAUSTED, code: VOUCHER_KEY_EXHAUSTED, exhausted },
    headers: { "cache-control": "no-store" },
  };
}

function addDays(day: string, n: number): string {
  return utcDayOf(Date.parse(`${day}T00:00:00Z`) + n * DAY_MS);
}

/**
 * The rate alarms for `day` (a finished UTC day): per key, the day's spends against the average day of the
 * {@link RATE_BASELINE_DAYS} before it and against what the key had left. Pure.
 */
export function rateAlarms(
  supply: readonly VoucherKeySupply[],
  daily: ReadonlyArray<{ keyId: string; day: string; spends: number }>,
  day: string,
): VoucherSupplyAlarm[] {
  const from = addDays(day, -RATE_BASELINE_DAYS);
  const out: VoucherSupplyAlarm[] = [];
  for (const s of supply) {
    let today = 0;
    let before = 0;
    for (const d of daily) {
      if (d.keyId !== s.keyId) continue;
      if (d.day === day) today += d.spends;
      else if (d.day >= from && d.day < day) before += d.spends;
    }
    if (today < RATE_MIN_SPENDS) continue;
    const baseline = before / RATE_BASELINE_DAYS;
    const left = Math.max(0, s.signed - s.spent);
    if (today > RATE_FACTOR * baseline || today >= RATE_FLOAT_SHARE * (left + today)) {
      out.push({ day, keyId: s.keyId, kind: "rate", spent: s.spent, signed: s.signed, detail: today });
    }
  }
  return out;
}

/** The daily cron (scheduled.ts "voucher-rate-alarm"): yesterday's rate alarms, recorded and logged; old rows pruned. */
export async function runVoucherRateAlarm(supply: VoucherSupplyStorage, now: number): Promise<{ day: string; alarms: number }> {
  const day = utcDayOf(now - DAY_MS);
  const [rows, daily] = await Promise.all([supply.list(), supply.spendsByDay(addDays(day, -RATE_BASELINE_DAYS), day)]);
  const fresh: VoucherSupplyAlarm[] = [];
  for (const a of rateAlarms(rows, daily, day)) if (await supply.recordAlarm(a)) fresh.push(a);
  logSupplyAlarms(fresh);
  await supply.pruneAlarms(addDays(day, -ALARM_KEEP_DAYS));
  return { day, alarms: fresh.length };
}

/**
 * `GET /api/admin/voucher-supply?days=14` (admin secret, checked by the route): every key's signed and spent totals
 * and the alarms of the last `days` days, for `npm run ops -- vouchers`.
 */
export async function handleVoucherSupplyReport(supply: VoucherSupplyStorage, now: number, days = 14): Promise<HandlerResponseWithHeaders> {
  const d = Number.isSafeInteger(days) && days >= 1 && days <= 90 ? days : 14;
  const [keys, alarms] = await Promise.all([supply.list(), supply.alarmsSince(utcDayOf(now - d * DAY_MS))]);
  return ok({ now, days: d, keys, alarms }, { "cache-control": "no-store" });
}
