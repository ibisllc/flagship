/** `.com`'s transparency inbox (pq-suites.md §26.7.2, migration 0189): verified equivocation proofs, kept once each. */
import type { D1Database } from "./d1.js";

export interface EquivocationProofRow {
  id: string;
  accountId: string;
  reason: string;
  proofJson: string;
  receivedAt: number;
}

export interface EquivocationProofStorage {
  /** False when a proof with this id is already kept. */
  put(row: EquivocationProofRow): Promise<boolean>;
  listForAccount(accountId: string, limit: number): Promise<EquivocationProofRow[]>;
}

interface Row {
  id: string;
  account_id: string;
  reason: string;
  proof_json: string;
  received_at: number;
}

const fromRow = (r: Row): EquivocationProofRow => ({ id: r.id, accountId: r.account_id, reason: r.reason, proofJson: r.proof_json, receivedAt: r.received_at });

export class D1EquivocationProofStorage implements EquivocationProofStorage {
  constructor(private readonly db: D1Database) {}

  async put(row: EquivocationProofRow): Promise<boolean> {
    const r = await this.db
      .prepare("INSERT OR IGNORE INTO equivocation_proofs (id, account_id, reason, proof_json, received_at) VALUES (?1, ?2, ?3, ?4, ?5)")
      .bind(row.id, row.accountId, row.reason, row.proofJson, row.receivedAt)
      .run();
    return (r.meta?.changes ?? 0) > 0;
  }

  async listForAccount(accountId: string, limit: number): Promise<EquivocationProofRow[]> {
    const r = await this.db
      .prepare("SELECT id, account_id, reason, proof_json, received_at FROM equivocation_proofs WHERE account_id = ?1 ORDER BY received_at DESC LIMIT ?2")
      .bind(accountId, limit)
      .all<Row>();
    return (r.results ?? []).map(fromRow);
  }
}

export class InMemoryEquivocationProofStorage implements EquivocationProofStorage {
  private readonly rows = new Map<string, EquivocationProofRow>();

  async put(row: EquivocationProofRow): Promise<boolean> {
    if (this.rows.has(row.id)) return false;
    this.rows.set(row.id, { ...row });
    return true;
  }

  async listForAccount(accountId: string, limit: number): Promise<EquivocationProofRow[]> {
    return [...this.rows.values()].filter((r) => r.accountId === accountId).sort((a, b) => b.receivedAt - a.receivedAt).slice(0, limit);
  }
}
