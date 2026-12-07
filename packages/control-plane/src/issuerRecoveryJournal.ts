import { issuerRecoveryDigest, type IssuerRecoveryRecord, type IssuerSqlite } from "./orgAdmissionSqlite.js";

/** Hosted behind independent append-only authorization; this class exposes no rewrite or deletion operation. */
export class SqliteIssuerRecoveryJournal {
  constructor(private readonly deps: { sql: IssuerSqlite; transactionSync<T>(action: () => T): T }) {
    deps.sql.exec("CREATE TABLE IF NOT EXISTS recovery_records (sequence INTEGER PRIMARY KEY, previous_digest TEXT NOT NULL, digest TEXT NOT NULL UNIQUE, payload TEXT NOT NULL)");
  }
  async append(record: IssuerRecoveryRecord): Promise<boolean> {
    if (!Number.isSafeInteger(record.sequence) || record.sequence < 1 || typeof record.payload !== "string" || record.payload.length > 1_048_576 ||
        ![record.previousDigest, record.digest].every(s => typeof s === "string" && /^[0-9a-f]{64}$/.test(s)) ||
        record.digest !== issuerRecoveryDigest(record.previousDigest, record.sequence, record.payload)) return false;
    return this.deps.transactionSync(() => {
      const existing = this.deps.sql.exec<{ digest: string; previous_digest: string; payload: string }>("SELECT digest, previous_digest, payload FROM recovery_records WHERE sequence = ?", record.sequence).toArray()[0];
      if (existing) return existing.digest === record.digest && existing.previous_digest === record.previousDigest && existing.payload === record.payload;
      const head = this.deps.sql.exec<{ sequence: number; digest: string }>("SELECT sequence, digest FROM recovery_records ORDER BY sequence DESC LIMIT 1").toArray()[0];
      if (record.sequence !== (head?.sequence ?? 0) + 1 || record.previousDigest !== (head?.digest ?? "0".repeat(64))) return false;
      this.deps.sql.exec("INSERT INTO recovery_records (sequence, previous_digest, digest, payload) VALUES (?, ?, ?, ?)", record.sequence, record.previousDigest, record.digest, record.payload);
      return true;
    });
  }
}
