/**
 * The admin's optional code check on the cloud-recovery download (migration 0183, docs/recovery-passkey-gate.md).
 * One row per account: the authenticator secret, encrypted under `FLAGSHIP_TOTP_KEK` (null while the check is off),
 * the `issuedAt` of the admin-signed change that set it (a later change must be newer, so an old "off" can't be
 * replayed) and that signed change itself. The secret only gates the download; it never decrypts anything.
 */
import type { D1Database } from "./d1.js";

export interface RecoveryTotpRecord {
  username: string;
  /** Present while the check is on. */
  secretEncrypted?: string;
  /** The signed change's `issuedAt`. */
  changedAt: number;
  /** `{ change, signature, pqSignature? }` as the admin sent it. */
  orderJson: string;
}

export interface RecoveryTotpStorage {
  get(username: string): Promise<RecoveryTotpRecord | undefined>;
  /** Writes `rec` only while the stored row's `changedAt` is still `expectChangedAt` (null: no row yet). */
  put(rec: RecoveryTotpRecord, expectChangedAt: number | null): Promise<boolean>;
  delete(username: string): Promise<boolean>;
}

interface Row {
  username: string;
  secret_encrypted: string | null;
  changed_at: number;
  order_json: string;
}

export class D1RecoveryTotpStorage implements RecoveryTotpStorage {
  constructor(private readonly db: D1Database) {}

  async get(username: string): Promise<RecoveryTotpRecord | undefined> {
    const r = await this.db.prepare("SELECT * FROM recovery_totp WHERE username = ?1").bind(username.toLowerCase()).first<Row>();
    if (!r) return undefined;
    return {
      username: r.username,
      ...(r.secret_encrypted ? { secretEncrypted: r.secret_encrypted } : {}),
      changedAt: r.changed_at,
      orderJson: r.order_json,
    };
  }

  async put(rec: RecoveryTotpRecord, expectChangedAt: number | null): Promise<boolean> {
    const u = rec.username.toLowerCase();
    const changes = (r: unknown) => (r as { meta?: { changes?: number } }).meta?.changes ?? 0;
    if (expectChangedAt === null) {
      const r = await this.db
        .prepare(
          `INSERT INTO recovery_totp (username, secret_encrypted, changed_at, order_json) VALUES (?1, ?2, ?3, ?4)
           ON CONFLICT(username) DO NOTHING`,
        )
        .bind(u, rec.secretEncrypted ?? null, rec.changedAt, rec.orderJson)
        .run();
      return changes(r) > 0;
    }
    const r = await this.db
      .prepare("UPDATE recovery_totp SET secret_encrypted = ?2, changed_at = ?3, order_json = ?4 WHERE username = ?1 AND changed_at = ?5")
      .bind(u, rec.secretEncrypted ?? null, rec.changedAt, rec.orderJson, expectChangedAt)
      .run();
    return changes(r) > 0;
  }

  async delete(username: string): Promise<boolean> {
    const r = await this.db.prepare("DELETE FROM recovery_totp WHERE username = ?1").bind(username.toLowerCase()).run();
    return ((r as { meta?: { changes?: number } }).meta?.changes ?? 0) > 0;
  }
}

export class InMemoryRecoveryTotpStorage implements RecoveryTotpStorage {
  private rows = new Map<string, RecoveryTotpRecord>();

  async get(username: string): Promise<RecoveryTotpRecord | undefined> {
    const r = this.rows.get(username.toLowerCase());
    return r ? { ...r } : undefined;
  }

  async put(rec: RecoveryTotpRecord, expectChangedAt: number | null): Promise<boolean> {
    const u = rec.username.toLowerCase();
    const cur = this.rows.get(u);
    if ((cur?.changedAt ?? null) !== expectChangedAt) return false;
    this.rows.set(u, { ...rec, username: u });
    return true;
  }

  async delete(username: string): Promise<boolean> {
    return this.rows.delete(username.toLowerCase());
  }
}
