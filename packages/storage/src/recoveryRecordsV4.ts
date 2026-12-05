/**
 * Cloud recovery record v4 on `.com` (pq-suites.md §32.1, migration 0186; Q01 P12): one escrow per account, keyed by
 * the random accountId. `.com` stores and gates the blob; it cannot open it.
 */
import type { D1Database } from "./d1.js";

export interface RecoveryRecordV4Row {
  accountId: string;
  recipientKeyId: string;
  passkeyCredentialId: string;
  passkeyCoseHex: string;
  passkeyAlg: number;
  blob: string;
  headVersion: number;
  headHash: string;
  createdAt: number;
  updatedAt: number;
}

export interface RecoveryRecordV4Storage {
  get(accountId: string): Promise<RecoveryRecordV4Row | undefined>;
  /** Writes the account's first record; false when one is already there (nothing changes). */
  create(row: RecoveryRecordV4Row): Promise<boolean>;
  delete(accountId: string): Promise<void>;
}

export class InMemoryRecoveryRecordV4Storage implements RecoveryRecordV4Storage {
  private readonly rows = new Map<string, RecoveryRecordV4Row>();
  async get(accountId: string): Promise<RecoveryRecordV4Row | undefined> {
    const r = this.rows.get(accountId);
    return r ? { ...r } : undefined;
  }
  async create(row: RecoveryRecordV4Row): Promise<boolean> {
    if (this.rows.has(row.accountId)) return false;
    this.rows.set(row.accountId, { ...row });
    return true;
  }
  async delete(accountId: string): Promise<void> {
    this.rows.delete(accountId);
  }
}

interface Row {
  account_id: string;
  recipient_key_id: string;
  passkey_credential_id: string;
  passkey_cose_hex: string;
  passkey_alg: number;
  blob: string;
  head_version: number;
  head_hash: string;
  created_at: number;
  updated_at: number;
}

export class D1RecoveryRecordV4Storage implements RecoveryRecordV4Storage {
  constructor(private readonly db: D1Database) {}

  async get(accountId: string): Promise<RecoveryRecordV4Row | undefined> {
    const r = await this.db.prepare("SELECT * FROM recovery_records_v4 WHERE account_id = ?").bind(accountId).first<Row>();
    if (!r) return undefined;
    return {
      accountId: r.account_id,
      recipientKeyId: r.recipient_key_id,
      passkeyCredentialId: r.passkey_credential_id,
      passkeyCoseHex: r.passkey_cose_hex,
      passkeyAlg: r.passkey_alg,
      blob: r.blob,
      headVersion: r.head_version,
      headHash: r.head_hash,
      createdAt: r.created_at,
      updatedAt: r.updated_at,
    };
  }

  async create(row: RecoveryRecordV4Row): Promise<boolean> {
    const res = await this.db
      .prepare(
        `INSERT OR IGNORE INTO recovery_records_v4
           (account_id, recipient_key_id, passkey_credential_id, passkey_cose_hex, passkey_alg, blob, head_version, head_hash, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        row.accountId, row.recipientKeyId, row.passkeyCredentialId, row.passkeyCoseHex, row.passkeyAlg,
        row.blob, row.headVersion, row.headHash, row.createdAt, row.updatedAt,
      )
      .run();
    return ((res as { meta?: { changes?: number } }).meta?.changes ?? 0) > 0;
  }

  async delete(accountId: string): Promise<void> {
    await this.db.prepare("DELETE FROM recovery_records_v4 WHERE account_id = ?").bind(accountId).run();
  }
}
