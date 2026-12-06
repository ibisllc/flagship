/**
 * Each admin person's optional code check on their own recovery download (migration 0196, pq-suites.md §32.1 R2).
 * One row per (account, person): the authenticator secret, encrypted under `FLAGSHIP_TOTP_KEK` (null while the check
 * is off), the `issuedAt` of the `com.recovery-totp` command that set it (a later change must be newer, so an old "off"
 * can't be replayed) and that command. The secret only gates the download; it never decrypts anything.
 */
import type { D1Database } from "./d1.js";

export interface RecoveryTotpRecord {
  accountId: string;
  personId: string;
  /** Present while the check is on. */
  secretEncrypted?: string;
  /** The command's `issuedAt`. */
  changedAt: number;
  /** The `com.recovery-totp` command as the person's device sent it. */
  commandJson: string;
}

export interface RecoveryTotpStorage {
  get(accountId: string, personId: string): Promise<RecoveryTotpRecord | undefined>;
  /** Writes `rec` only while the stored row's `changedAt` is still `expectChangedAt` (null: no row yet). */
  put(rec: RecoveryTotpRecord, expectChangedAt: number | null): Promise<boolean>;
  /** Drops every person's row of the account (account deletion). */
  deleteAccount(accountId: string): Promise<number>;
}

interface Row {
  account_id: string;
  person_id: string;
  secret_encrypted: string | null;
  changed_at: number;
  command_json: string;
}

const changes = (r: unknown) => (r as { meta?: { changes?: number } }).meta?.changes ?? 0;

export class D1RecoveryTotpStorage implements RecoveryTotpStorage {
  constructor(private readonly db: D1Database) {}

  async get(accountId: string, personId: string): Promise<RecoveryTotpRecord | undefined> {
    const r = await this.db.prepare("SELECT * FROM recovery_totp WHERE account_id = ?1 AND person_id = ?2").bind(accountId, personId).first<Row>();
    if (!r) return undefined;
    return {
      accountId: r.account_id,
      personId: r.person_id,
      ...(r.secret_encrypted ? { secretEncrypted: r.secret_encrypted } : {}),
      changedAt: r.changed_at,
      commandJson: r.command_json,
    };
  }

  async put(rec: RecoveryTotpRecord, expectChangedAt: number | null): Promise<boolean> {
    if (expectChangedAt === null) {
      const r = await this.db
        .prepare(
          `INSERT INTO recovery_totp (account_id, person_id, secret_encrypted, changed_at, command_json) VALUES (?1, ?2, ?3, ?4, ?5)
           ON CONFLICT(account_id, person_id) DO NOTHING`,
        )
        .bind(rec.accountId, rec.personId, rec.secretEncrypted ?? null, rec.changedAt, rec.commandJson)
        .run();
      return changes(r) > 0;
    }
    const r = await this.db
      .prepare("UPDATE recovery_totp SET secret_encrypted = ?3, changed_at = ?4, command_json = ?5 WHERE account_id = ?1 AND person_id = ?2 AND changed_at = ?6")
      .bind(rec.accountId, rec.personId, rec.secretEncrypted ?? null, rec.changedAt, rec.commandJson, expectChangedAt)
      .run();
    return changes(r) > 0;
  }

  async deleteAccount(accountId: string): Promise<number> {
    return changes(await this.db.prepare("DELETE FROM recovery_totp WHERE account_id = ?1").bind(accountId).run());
  }
}

export class InMemoryRecoveryTotpStorage implements RecoveryTotpStorage {
  private rows = new Map<string, RecoveryTotpRecord>();

  async get(accountId: string, personId: string): Promise<RecoveryTotpRecord | undefined> {
    const r = this.rows.get(`${accountId}|${personId}`);
    return r ? { ...r } : undefined;
  }

  async put(rec: RecoveryTotpRecord, expectChangedAt: number | null): Promise<boolean> {
    const k = `${rec.accountId}|${rec.personId}`;
    if ((this.rows.get(k)?.changedAt ?? null) !== expectChangedAt) return false;
    this.rows.set(k, { ...rec });
    return true;
  }

  async deleteAccount(accountId: string): Promise<number> {
    let n = 0;
    for (const k of [...this.rows.keys()]) if (k.startsWith(`${accountId}|`) && this.rows.delete(k)) n++;
    return n;
  }
}
