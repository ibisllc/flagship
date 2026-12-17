// A prepaid balance on the meter's own counters (meter_counters): what was bought and what was used are two counters,
// and a use is added only while it stays within what was bought, in one statement.
import type { D1Database } from "./d1.js";

export interface PrepaidCounterKey {
  account: string;
  bought: string;
  used: string;
  period: string;
}

export interface PrepaidCounterStorage {
  /** Uses one unit; false when nothing is left. */
  take(k: PrepaidCounterKey, now: number): Promise<boolean>;
  /** Puts one used unit back (what it paid for never happened). */
  giveBack(k: PrepaidCounterKey, now: number): Promise<void>;
}

export class D1PrepaidCounterStorage implements PrepaidCounterStorage {
  constructor(private readonly db: D1Database) {}

  async take(k: PrepaidCounterKey, now: number) {
    await this.db
      .prepare("INSERT OR IGNORE INTO meter_counters (account, resource, period, amount, updated_at) VALUES (?1, ?2, ?3, 0, ?4)")
      .bind(k.account, k.used, k.period, now)
      .run();
    const r = await this.db
      .prepare(
        "UPDATE meter_counters SET amount = amount + 1, updated_at = ?5 WHERE account = ?1 AND resource = ?2 AND period = ?4 " +
          "AND amount < COALESCE((SELECT amount FROM meter_counters WHERE account = ?1 AND resource = ?3 AND period = ?4), 0) RETURNING amount",
      )
      .bind(k.account, k.used, k.bought, k.period, now)
      .first();
    return r !== null;
  }

  async giveBack(k: PrepaidCounterKey, now: number) {
    await this.db
      .prepare("UPDATE meter_counters SET amount = amount - 1, updated_at = ?4 WHERE account = ?1 AND resource = ?2 AND period = ?3 AND amount > 0")
      .bind(k.account, k.used, k.period, now)
      .run();
  }
}
