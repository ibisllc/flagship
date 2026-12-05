/** The 0.5 display name and device names (pq-suites.md §28.1.1, §29.5 P15; migration 0194): ciphertext only. */
import type { D1Database } from "./d1.js";

export interface AccountProfileV3Row {
  accountId: string;
  revision: number;
  keyVersion: number;
  nonceHex: string;
  ciphertextHex: string;
  signerCred: string;
  updatedAt: number;
}

export interface CredentialDirectoryStorage {
  getProfile(accountId: string): Promise<AccountProfileV3Row | null>;
  /** Writes when no row exists or `row.revision` is newer; false otherwise (a stale or replayed revision). */
  putProfile(row: AccountProfileV3Row): Promise<boolean>;
  listLabels(accountId: string): Promise<Array<{ credId: string; labelHex: string; updatedAt: number }>>;
  putLabel(accountId: string, credId: string, labelHex: string, updatedAt: number): Promise<void>;
  /**
   * §33.1 (P28): forget what `.com` keeps for credentials the head removed: their labels, their unlock wraps and their
   * push tokens (`push_tokens.device_id` is the credId under the account's current name).
   */
  dropCredentials(accountId: string, credIds: readonly string[]): Promise<void>;
}

interface ProfileRow {
  account_id: string;
  revision: number;
  key_version: number;
  nonce_hex: string;
  ciphertext_hex: string;
  signer_cred: string;
  updated_at: number;
}

export class D1CredentialDirectoryStorage implements CredentialDirectoryStorage {
  constructor(private readonly db: D1Database) {}

  async getProfile(accountId: string): Promise<AccountProfileV3Row | null> {
    const r = await this.db
      .prepare("SELECT account_id, revision, key_version, nonce_hex, ciphertext_hex, signer_cred, updated_at FROM account_profiles_v3 WHERE account_id = ?1")
      .bind(accountId)
      .first<ProfileRow>();
    return r
      ? { accountId: r.account_id, revision: r.revision, keyVersion: r.key_version, nonceHex: r.nonce_hex, ciphertextHex: r.ciphertext_hex, signerCred: r.signer_cred, updatedAt: r.updated_at }
      : null;
  }

  async putProfile(row: AccountProfileV3Row): Promise<boolean> {
    const r = await this.db
      .prepare(
        "INSERT INTO account_profiles_v3 (account_id, revision, key_version, nonce_hex, ciphertext_hex, signer_cred, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) " +
          "ON CONFLICT (account_id) DO UPDATE SET revision = excluded.revision, key_version = excluded.key_version, nonce_hex = excluded.nonce_hex, " +
          "ciphertext_hex = excluded.ciphertext_hex, signer_cred = excluded.signer_cred, updated_at = excluded.updated_at WHERE excluded.revision > account_profiles_v3.revision",
      )
      .bind(row.accountId, row.revision, row.keyVersion, row.nonceHex, row.ciphertextHex, row.signerCred, row.updatedAt)
      .run();
    return (r.meta?.changes ?? 0) > 0;
  }

  async listLabels(accountId: string): Promise<Array<{ credId: string; labelHex: string; updatedAt: number }>> {
    const r = await this.db
      .prepare("SELECT cred_id, label_hex, updated_at FROM credential_labels WHERE account_id = ?1 ORDER BY cred_id")
      .bind(accountId)
      .all<{ cred_id: string; label_hex: string; updated_at: number }>();
    return (r.results ?? []).map((x) => ({ credId: x.cred_id, labelHex: x.label_hex, updatedAt: x.updated_at }));
  }

  async putLabel(accountId: string, credId: string, labelHex: string, updatedAt: number): Promise<void> {
    await this.db
      .prepare(
        "INSERT INTO credential_labels (account_id, cred_id, label_hex, updated_at) VALUES (?1, ?2, ?3, ?4) " +
          "ON CONFLICT (account_id, cred_id) DO UPDATE SET label_hex = excluded.label_hex, updated_at = excluded.updated_at",
      )
      .bind(accountId, credId, labelHex, updatedAt)
      .run();
  }

  async dropCredentials(accountId: string, credIds: readonly string[]): Promise<void> {
    if (credIds.length === 0) return;
    const stmts = credIds.flatMap((credId) => [
      this.db.prepare("DELETE FROM credential_labels WHERE account_id = ?1 AND cred_id = ?2").bind(accountId, credId),
      this.db.prepare("DELETE FROM unlock_wraps WHERE account_id = ?1 AND cred_id = ?2").bind(accountId, credId),
      this.db
        .prepare("DELETE FROM push_tokens WHERE device_id = ?2 AND username = (SELECT username FROM account_ids WHERE account_id = ?1)")
        .bind(accountId, credId),
    ]);
    await this.db.batch(stmts);
  }
}

export class InMemoryCredentialDirectoryStorage implements CredentialDirectoryStorage {
  private readonly profiles = new Map<string, AccountProfileV3Row>();
  private readonly labels = new Map<string, Map<string, { labelHex: string; updatedAt: number }>>();

  async getProfile(accountId: string): Promise<AccountProfileV3Row | null> {
    const r = this.profiles.get(accountId);
    return r ? { ...r } : null;
  }

  async putProfile(row: AccountProfileV3Row): Promise<boolean> {
    const prev = this.profiles.get(row.accountId);
    if (prev && prev.revision >= row.revision) return false;
    this.profiles.set(row.accountId, { ...row });
    return true;
  }

  async listLabels(accountId: string): Promise<Array<{ credId: string; labelHex: string; updatedAt: number }>> {
    return [...(this.labels.get(accountId) ?? new Map()).entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([credId, v]) => ({ credId, ...v }));
  }

  async putLabel(accountId: string, credId: string, labelHex: string, updatedAt: number): Promise<void> {
    const m = this.labels.get(accountId) ?? new Map();
    m.set(credId, { labelHex, updatedAt });
    this.labels.set(accountId, m);
  }

  /** Labels only: the in-memory push-token and wrap stores are separate objects (tests pass them their own drops). */
  async dropCredentials(accountId: string, credIds: readonly string[]): Promise<void> {
    const m = this.labels.get(accountId);
    for (const id of credIds) m?.delete(id);
  }
}
