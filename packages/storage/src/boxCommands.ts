/**
 * `.com`'s command lane to the boxes (pq-suites.md §29.5 window D, q01-plan-v2 P29; migration 0197): signed
 * `flagship/command/v1` commands with target `server` or `account` that an app deposits for a box it cannot reach
 * directly (an update, a decommission, the server order, the account-delete wipe). `.com` checks the signer on its own
 * head before it keeps one, but is never the authority: the box verifies every command again (§29.2) and runs it at
 * most once. A row stays until the command expires, so a box that comes back late still finds it; a server-target row
 * names its serverId, an account-target row `*` (every server of the account reads it).
 */
import type { D1Database } from "./d1.js";

export interface BoxCommandRow {
  accountId: string;
  /** The target serverId, or `*` for an account-target op. */
  serverId: string;
  /** SHA-256 of the canonical command bytes, hex: one row per command. */
  commandHash: string;
  op: string;
  /** `{ command, attachment? }` as JSON. */
  bodyJson: string;
  issuedAt: number;
  expiresAt: number;
}

export interface BoxCommandStorage {
  /** Keeps `row` (a repeat of the same command is a no-op); drops expired rows and keeps at most `cap` per account. */
  put(row: BoxCommandRow, now: number, cap: number): Promise<void>;
  /** The unexpired commands for `serverId` and the account-wide ones, oldest first. */
  forServer(accountId: string, serverId: string, now: number): Promise<BoxCommandRow[]>;
  /** The newest unexpired row of `op` for the account (`*` rows and every server's). */
  newest(accountId: string, op: string, now: number): Promise<BoxCommandRow | undefined>;
  deleteAccount(accountId: string): Promise<void>;
}

const COLS = "account_id, server_id, command_hash, op, body_json, issued_at, expires_at";

interface Db {
  account_id: string;
  server_id: string;
  command_hash: string;
  op: string;
  body_json: string;
  issued_at: number;
  expires_at: number;
}

const fromDb = (r: Db): BoxCommandRow => ({
  accountId: r.account_id,
  serverId: r.server_id,
  commandHash: r.command_hash,
  op: r.op,
  bodyJson: r.body_json,
  issuedAt: r.issued_at,
  expiresAt: r.expires_at,
});

export class D1BoxCommandStorage implements BoxCommandStorage {
  constructor(private readonly db: D1Database) {}

  async put(row: BoxCommandRow, now: number, cap: number): Promise<void> {
    await this.db.batch([
      this.db.prepare("DELETE FROM box_commands WHERE account_id = ?1 AND expires_at <= ?2").bind(row.accountId, now),
      this.db
        .prepare(`INSERT OR IGNORE INTO box_commands (${COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`)
        .bind(row.accountId, row.serverId, row.commandHash, row.op, row.bodyJson, row.issuedAt, row.expiresAt),
      this.db
        .prepare(
          "DELETE FROM box_commands WHERE account_id = ?1 AND command_hash NOT IN (SELECT command_hash FROM box_commands WHERE account_id = ?1 ORDER BY issued_at DESC LIMIT ?2)",
        )
        .bind(row.accountId, cap),
    ]);
  }

  async forServer(accountId: string, serverId: string, now: number): Promise<BoxCommandRow[]> {
    const r = await this.db
      .prepare(`SELECT ${COLS} FROM box_commands WHERE account_id = ?1 AND (server_id = ?2 OR server_id = '*') AND expires_at > ?3 ORDER BY issued_at ASC`)
      .bind(accountId, serverId, now)
      .all<Db>();
    return (r.results ?? []).map(fromDb);
  }

  /**
   * The hashes of the account's unexpired commands, in one query by username: the box doorbell's stamp. Account-wide on
   * purpose (no head read to learn the box's serverId): another server's command costs this box one extra lane read.
   */
  async hashesForUsername(username: string, now: number): Promise<string[]> {
    const r = await this.db
      .prepare(
        "SELECT command_hash FROM box_commands WHERE account_id = (SELECT account_id FROM account_ids WHERE username = ?1) AND expires_at > ?2 ORDER BY command_hash",
      )
      .bind(username, now)
      .all<{ command_hash: string }>();
    return (r.results ?? []).map((x) => x.command_hash);
  }

  async newest(accountId: string, op: string, now: number): Promise<BoxCommandRow | undefined> {
    const r = await this.db
      .prepare(`SELECT ${COLS} FROM box_commands WHERE account_id = ?1 AND op = ?2 AND expires_at > ?3 ORDER BY issued_at DESC LIMIT 1`)
      .bind(accountId, op, now)
      .first<Db>();
    return r ? fromDb(r) : undefined;
  }

  async deleteAccount(accountId: string): Promise<void> {
    await this.db.prepare("DELETE FROM box_commands WHERE account_id = ?1").bind(accountId).run();
  }
}

export class InMemoryBoxCommandStorage implements BoxCommandStorage {
  readonly rows = new Map<string, BoxCommandRow>();
  private key = (a: string, h: string) => `${a}|${h}`;

  async put(row: BoxCommandRow, now: number, cap: number): Promise<void> {
    for (const [k, r] of this.rows) if (r.accountId === row.accountId && r.expiresAt <= now) this.rows.delete(k);
    if (!this.rows.has(this.key(row.accountId, row.commandHash))) this.rows.set(this.key(row.accountId, row.commandHash), { ...row });
    const mine = [...this.rows.values()].filter((r) => r.accountId === row.accountId).sort((a, b) => b.issuedAt - a.issuedAt);
    for (const r of mine.slice(cap)) this.rows.delete(this.key(r.accountId, r.commandHash));
  }

  async forServer(accountId: string, serverId: string, now: number): Promise<BoxCommandRow[]> {
    return [...this.rows.values()]
      .filter((r) => r.accountId === accountId && (r.serverId === serverId || r.serverId === "*") && r.expiresAt > now)
      .sort((a, b) => a.issuedAt - b.issuedAt)
      .map((r) => ({ ...r }));
  }

  async newest(accountId: string, op: string, now: number): Promise<BoxCommandRow | undefined> {
    const r = [...this.rows.values()].filter((x) => x.accountId === accountId && x.op === op && x.expiresAt > now).sort((a, b) => b.issuedAt - a.issuedAt)[0];
    return r ? { ...r } : undefined;
  }

  async deleteAccount(accountId: string): Promise<void> {
    for (const [k, r] of this.rows) if (r.accountId === accountId) this.rows.delete(k);
  }
}
