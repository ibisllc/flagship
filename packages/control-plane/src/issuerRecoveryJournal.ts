import { entitlementKeyId, verifyIssuerDeployment, verifyIssuerJournalAppend, type EntitlementTrust, type IssuerDeployment, type IssuerJournalAppendProof } from "@flagship/protocol";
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

export interface IssuerRecoveryHead {
  nonce: string;
  sequence: number;
  digest: string;
  epoch: number;
  deploymentKeyId: string;
}

/** All production append paths go through this wrapper, in addition to private service-binding authorization. */
export class FencedIssuerRecoveryJournal {
  readonly #journal: SqliteIssuerRecoveryJournal;
  constructor(private readonly deps: {
    sql: IssuerSqlite;
    transactionSync<T>(action: () => T): T;
    trust(): EntitlementTrust;
  }) {
    this.#journal = new SqliteIssuerRecoveryJournal(deps);
    deps.sql.exec("CREATE TABLE IF NOT EXISTS recovery_deployment (singleton INTEGER PRIMARY KEY CHECK(singleton = 1), epoch INTEGER NOT NULL, certificate TEXT NOT NULL)");
  }
  async activate(deployment: IssuerDeployment): Promise<boolean> {
    if (!verifyIssuerDeployment(deployment, this.deps.trust())) return false;
    return this.deps.transactionSync(() => {
      const old = this.current();
      if (old && deployment.epoch <= old.epoch) return JSON.stringify(deployment) === JSON.stringify(old);
      const head = this.deps.sql.exec<{ sequence: number; digest: string }>("SELECT sequence, digest FROM recovery_records ORDER BY sequence DESC LIMIT 1").toArray()[0];
      if (deployment.expectedSequence !== (head?.sequence ?? 0) || deployment.expectedDigest !== (head?.digest ?? "0".repeat(64))) return false;
      this.deps.sql.exec("INSERT INTO recovery_deployment (singleton, epoch, certificate) VALUES (1, ?, ?) ON CONFLICT(singleton) DO UPDATE SET epoch = excluded.epoch, certificate = excluded.certificate", deployment.epoch, JSON.stringify(deployment));
      return true;
    });
  }
  inspectHead(): { sequence: number; digest: string } {
    const head = this.deps.sql.exec<{ sequence: number; digest: string }>("SELECT sequence, digest FROM recovery_records ORDER BY sequence DESC LIMIT 1").toArray()[0];
    return head ?? { sequence: 0, digest: "0".repeat(64) };
  }
  readPage(target: { sequence: number; digest: string }, after: number, limit = 16): IssuerRecoveryRecord[] | null {
    if (!target || !Number.isSafeInteger(target.sequence) || target.sequence < 0 ||
        typeof target.digest !== "string" || !/^[0-9a-f]{64}$/.test(target.digest) ||
        !Number.isSafeInteger(after) || after < 0 || after > target.sequence ||
        !Number.isSafeInteger(limit) || limit < 1 || limit > 16) return null;
    if (target.sequence === 0) return target.digest === "0".repeat(64) ? [] : null;
    const held = this.deps.sql.exec<{ digest: string }>("SELECT digest FROM recovery_records WHERE sequence = ?", target.sequence).toArray()[0];
    if (held?.digest !== target.digest) return null;
    const rows = this.deps.sql.exec<{ sequence: number; previous_digest: string; digest: string; payload: string }>(
      "SELECT sequence, previous_digest, digest, payload FROM recovery_records WHERE sequence > ? AND sequence <= ? ORDER BY sequence LIMIT ?",
      after, target.sequence, limit,
    ).toArray();
    // Bound each RPC below the Worker message limit, even when records are near their maximum size.
    let bytes = 0;
    const records: IssuerRecoveryRecord[] = [];
    for (const row of rows) {
      bytes += new TextEncoder().encode(row.payload).byteLength;
      if (bytes > 2_097_152 && records.length > 0) break;
      records.push({ sequence: row.sequence, previousDigest: row.previous_digest, digest: row.digest, payload: row.payload });
    }
    return records;
  }
  currentHead(nonce: string): IssuerRecoveryHead | null {
    if (typeof nonce !== "string" || !/^[0-9a-f]{64}$/.test(nonce)) return null;
    const deployment = this.current();
    if (!deployment || !verifyIssuerDeployment(deployment, this.deps.trust())) return null;
    return { nonce, ...this.inspectHead(), epoch: deployment.epoch, deploymentKeyId: entitlementKeyId(deployment.deploymentPub) };
  }
  private current(): IssuerDeployment | null {
    const row = this.deps.sql.exec<{ certificate: string }>("SELECT certificate FROM recovery_deployment WHERE singleton = 1").toArray()[0];
    return row ? JSON.parse(row.certificate) as IssuerDeployment : null;
  }
  async append(record: IssuerRecoveryRecord, proof: IssuerJournalAppendProof): Promise<boolean> {
    // There is no await between checking the fence and the inner append transaction's synchronous write.
    const deployment = this.current();
    if (!deployment || !verifyIssuerDeployment(deployment, this.deps.trust()) || !verifyIssuerJournalAppend(record, proof, deployment)) return false;
    return this.#journal.append(record);
  }
}
