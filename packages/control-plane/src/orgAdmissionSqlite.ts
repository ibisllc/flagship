import { sha256 } from "@noble/hashes/sha256";
import type { OrgAdmissionLedgerRow, OrgAdmissionLedgerStorage } from "./orgAdmissionLedger.js";

export interface IssuerSqlite {
  exec<T extends Record<string, unknown> = Record<string, unknown>>(sql: string, ...values: (string | number | null)[]): { toArray(): T[] };
}
export interface IssuerRecoveryRecord {
  sequence: number;
  previousDigest: string;
  digest: string;
  payload: string;
}
export const issuerRecoveryDigest = (previous: string, sequence: number, payload: string): string =>
  Array.from(sha256(new TextEncoder().encode(`flagship/issuer-journal/v1|${sequence}|${previous}|${payload}`)), b => b.toString(16).padStart(2, "0")).join("");

/** One instance belongs to the singleton issuer DO. The recovery callback must authenticate the journal's exact-record acknowledgement. */
export class SqliteOrgAdmissionLedger implements OrgAdmissionLedgerStorage {
  private acknowledgements: Promise<unknown> = Promise.resolve();
  constructor(private readonly deps: {
    sql: IssuerSqlite;
    transactionSync<T>(action: () => T): T;
    now(): number;
    /** An independently established current deployment/recovery fence, not a flag from an HTTP request. */
    recoveryReady(): boolean;
    appendRecovery(record: IssuerRecoveryRecord): Promise<boolean>;
  }) {
    deps.sql.exec("CREATE TABLE IF NOT EXISTS issuer_orgs (org_id TEXT PRIMARY KEY, revision INTEGER NOT NULL, payload TEXT NOT NULL)");
    deps.sql.exec("CREATE TABLE IF NOT EXISTS issuer_journal (sequence INTEGER PRIMARY KEY, previous_digest TEXT NOT NULL, digest TEXT NOT NULL UNIQUE, org_id TEXT NOT NULL, revision INTEGER NOT NULL, payload TEXT NOT NULL, acknowledged INTEGER NOT NULL DEFAULT 0, UNIQUE(org_id, revision))");
  }

  async get(orgId: string): Promise<OrgAdmissionLedgerRow | null> {
    const row = this.deps.sql.exec<{ payload: string }>("SELECT payload FROM issuer_orgs WHERE org_id = ?", orgId).toArray()[0];
    return row ? JSON.parse(row.payload) as OrgAdmissionLedgerRow : null;
  }

  /** Protected provisioning only; rights were independently authenticated before reaching this boundary. */
  async initialize(row: OrgAdmissionLedgerRow): Promise<boolean> {
    if (!this.deps.recoveryReady() || row.revision !== 0 || row.head !== null || row.approval !== null) return false;
    return this.deps.transactionSync(() => {
      if (this.deps.sql.exec("SELECT org_id FROM issuer_orgs WHERE org_id = ?", row.orgId).toArray().length) return false;
      this.write(row);
      return true;
    });
  }

  async replace(orgId: string, expectedRevision: number, next: OrgAdmissionLedgerRow): Promise<boolean> {
    if (!this.deps.recoveryReady()) return false;
    return this.deps.transactionSync(() => {
      const raw = this.deps.sql.exec<{ revision: number; payload: string }>("SELECT revision, payload FROM issuer_orgs WHERE org_id = ?", orgId).toArray()[0];
      if (!raw || raw.revision !== expectedRevision || next.orgId !== orgId || next.revision !== expectedRevision + 1) return false;
      const old = JSON.parse(raw.payload) as OrgAdmissionLedgerRow;
      const now = this.deps.now();
      if (!Number.isSafeInteger(now) || !Number.isSafeInteger(old.activeUntil) || now >= old.activeUntil || old.frozen) return false;
      this.write(next);
      return true;
    });
  }

  private write(row: OrgAdmissionLedgerRow): void {
    const prior = this.deps.sql.exec<{ sequence: number; digest: string }>("SELECT sequence, digest FROM issuer_journal ORDER BY sequence DESC LIMIT 1").toArray()[0];
    const sequence = (prior?.sequence ?? 0) + 1;
    if (!Number.isSafeInteger(sequence)) throw new Error("issuer journal sequence exhausted");
    const previousDigest = prior?.digest ?? "0".repeat(64);
    const payload = JSON.stringify(row);
    const digest = issuerRecoveryDigest(previousDigest, sequence, payload);
    this.deps.sql.exec("INSERT INTO issuer_journal (sequence, previous_digest, digest, org_id, revision, payload) VALUES (?, ?, ?, ?, ?, ?)", sequence, previousDigest, digest, row.orgId, row.revision, payload);
    this.deps.sql.exec("INSERT INTO issuer_orgs (org_id, revision, payload) VALUES (?, ?, ?) ON CONFLICT(org_id) DO UPDATE SET revision = excluded.revision, payload = excluded.payload", row.orgId, row.revision, payload);
  }

  async acknowledgeRecovery(orgId: string, revision: number): Promise<boolean> {
    const task = this.acknowledgements.then(() => this.acknowledgeThrough(orgId, revision));
    this.acknowledgements = task.catch(() => {});
    return task;
  }

  private async acknowledgeThrough(orgId: string, revision: number): Promise<boolean> {
    if (!this.deps.recoveryReady()) return false;
    const target = this.deps.sql.exec<{ sequence: number }>("SELECT sequence FROM issuer_journal WHERE org_id = ? AND revision = ?", orgId, revision).toArray()[0];
    if (!target) return false;
    const pending = this.deps.sql.exec<{ sequence: number; previous_digest: string; digest: string; payload: string }>("SELECT sequence, previous_digest, digest, payload FROM issuer_journal WHERE sequence <= ? AND acknowledged = 0 ORDER BY sequence", target.sequence).toArray();
    for (const row of pending) {
      if (!this.deps.recoveryReady() || !await this.deps.appendRecovery({ sequence: row.sequence, previousDigest: row.previous_digest, digest: row.digest, payload: row.payload })) return false;
      if (!this.deps.recoveryReady()) return false;
      this.deps.sql.exec("UPDATE issuer_journal SET acknowledged = 1 WHERE sequence = ? AND digest = ?", row.sequence, row.digest);
    }
    return this.deps.recoveryReady();
  }
}
