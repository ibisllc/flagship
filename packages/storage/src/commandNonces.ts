/**
 * `.com`'s execute-once store for `flagship/command/v1` (pq-suites.md §29.4 R2, migration 0187): per account and op
 * family, a nonce table and an operation table, written in one D1 batch before dispatch. A Worker has no start-up to
 * notice a crash at, so a `reserved` row older than `runningLeaseMs` reads as `failed` (`not-started`; it can no
 * longer be marked running) and a `running` row older than it as `unknown` (`outcome-unknown`).
 */
import type { CommandOpEntry, CommandOpState, CommandReplayStore, CommandReserveFound, CommandReserveRow } from "@flagship/protocol";
import type { D1Database } from "./d1.js";

/** How long `.com` treats a reserved or running operation as still in flight. */
export const COMMAND_RUNNING_LEASE_MS = 60_000;

interface NonceRow {
  command_hash: string;
  op_id: string;
}

interface OpRow {
  op_binding: string;
  nonce: string;
  run_id: string;
  state: CommandOpState;
  reason: string | null;
  outcome_json: string | null;
  created_at: number;
  running_at: number | null;
  keep_until: number;
}

function runId(): string {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export class D1CommandReplayStore implements CommandReplayStore {
  constructor(
    private readonly db: D1Database,
    private readonly accountId: string,
    private readonly runningLeaseMs = COMMAND_RUNNING_LEASE_MS,
  ) {}

  private entry(r: OpRow, now: number): CommandOpEntry {
    let state = r.state;
    let reason = r.reason ?? undefined;
    if (state === "reserved" && now - r.created_at > this.runningLeaseMs) {
      state = "failed";
      reason = "not-started";
    } else if (state === "running" && now - (r.running_at ?? r.created_at) > this.runningLeaseMs) {
      state = "unknown";
    }
    return {
      opBinding: r.op_binding,
      state,
      nonce: r.nonce,
      createdAt: r.created_at,
      keepUntil: r.keep_until,
      ...(r.outcome_json !== null ? { outcome: JSON.parse(r.outcome_json) as unknown } : {}),
      ...(reason !== undefined ? { reason } : {}),
    };
  }

  async reserve(family: string, row: CommandReserveRow, now: number): Promise<CommandReserveFound> {
    const a = this.accountId;
    const id = runId();
    // One round trip: the prune, both conditional inserts and the read-back run as one D1 transaction.
    const res = await this.db.batch([
      this.db.prepare("DELETE FROM command_nonces WHERE account_id = ?1 AND family = ?2 AND keep_until < ?3").bind(a, family, now),
      this.db.prepare("DELETE FROM command_ops WHERE account_id = ?1 AND family = ?2 AND keep_until < ?3").bind(a, family, now),
      this.db
        .prepare(
          `INSERT INTO command_ops (account_id, family, op_id, op_binding, nonce, run_id, state, created_at, keep_until)
           SELECT ?1, ?2, ?3, ?4, ?5, ?6, 'reserved', ?7, ?8
           WHERE NOT EXISTS (SELECT 1 FROM command_ops WHERE account_id = ?1 AND family = ?2 AND op_id = ?3)
             AND NOT EXISTS (SELECT 1 FROM command_nonces WHERE account_id = ?1 AND family = ?2 AND nonce = ?5)`,
        )
        .bind(a, family, row.opId, row.opBinding, row.nonce, id, now, row.opKeepUntil),
      this.db
        .prepare(
          `INSERT INTO command_nonces (account_id, family, nonce, command_hash, op_id, keep_until)
           SELECT ?1, ?2, ?3, ?4, ?5, ?6
           WHERE EXISTS (SELECT 1 FROM command_ops WHERE account_id = ?1 AND family = ?2 AND op_id = ?5 AND run_id = ?7)`,
        )
        .bind(a, family, row.nonce, row.commandHash, row.opId, row.nonceKeepUntil, id),
      this.db.prepare("SELECT command_hash, op_id FROM command_nonces WHERE account_id = ?1 AND family = ?2 AND nonce = ?3").bind(a, family, row.nonce),
      this.db
        .prepare("SELECT op_binding, nonce, run_id, state, reason, outcome_json, created_at, running_at, keep_until FROM command_ops WHERE account_id = ?1 AND family = ?2 AND op_id = ?3")
        .bind(a, family, row.opId),
    ]);
    const n = (res[4]?.results?.[0] as NonceRow | undefined) ?? null;
    const o = (res[5]?.results?.[0] as OpRow | undefined) ?? null;
    if (o && o.run_id === id) return { kind: "reserved" };
    if (n && n.command_hash !== row.commandHash) return { kind: "replayed" };
    if (o) return o.op_binding === row.opBinding ? { kind: "existing", entry: this.entry(o, now) } : { kind: "op-conflict" };
    if (n) return { kind: "replayed" };
    throw new Error("command reservation: the batch left no row");
  }

  async markRunning(family: string, opId: string, nonce: string, now: number): Promise<boolean> {
    const r = await this.db
      .prepare(
        `UPDATE command_ops SET state = 'running', running_at = ?1
         WHERE account_id = ?2 AND family = ?3 AND op_id = ?4 AND nonce = ?5 AND state = 'reserved' AND created_at >= ?6`,
      )
      .bind(now, this.accountId, family, opId, nonce, now - this.runningLeaseMs)
      .run();
    const changes = (r as { meta?: { changes?: number } }).meta?.changes;
    if (changes !== undefined) return changes > 0;
    const o = await this.db
      .prepare("SELECT state, running_at, nonce FROM command_ops WHERE account_id = ?1 AND family = ?2 AND op_id = ?3")
      .bind(this.accountId, family, opId)
      .first<{ state: string; running_at: number | null; nonce: string }>();
    return o?.state === "running" && o.running_at === now && o.nonce === nonce;
  }

  async finish(family: string, opId: string, nonce: string, state: "done" | "failed", outcome: unknown): Promise<void> {
    await this.db
      .prepare("UPDATE command_ops SET state = ?1, outcome_json = ?2 WHERE account_id = ?3 AND family = ?4 AND op_id = ?5 AND nonce = ?6 AND state = 'running'")
      .bind(state, JSON.stringify(outcome ?? null), this.accountId, family, opId, nonce)
      .run();
  }

  async settleUnknown(family: string, opId: string, state: "done" | "failed", outcome: unknown, reason: string | undefined, now: number): Promise<boolean> {
    const lim = now - this.runningLeaseMs;
    const where = "account_id = ?4 AND family = ?5 AND op_id = ?6 AND (state = 'unknown' OR (state = 'running' AND running_at < ?7))";
    const r = await this.db
      .prepare(`UPDATE command_ops SET state = ?1, outcome_json = ?2, reason = ?3 WHERE ${where}`)
      .bind(state, JSON.stringify(outcome ?? null), reason ?? null, this.accountId, family, opId, lim)
      .run();
    const changes = (r as { meta?: { changes?: number } }).meta?.changes;
    if (changes !== undefined) return changes > 0;
    const o = await this.db
      .prepare("SELECT state FROM command_ops WHERE account_id = ?1 AND family = ?2 AND op_id = ?3")
      .bind(this.accountId, family, opId)
      .first<{ state: string }>();
    return o?.state === state;
  }

  async listUnknown(family: string, now: number): Promise<Array<{ opId: string; opBinding: string }>> {
    const r = await this.db
      .prepare("SELECT op_id, op_binding FROM command_ops WHERE account_id = ?1 AND family = ?2 AND (state = 'unknown' OR (state = 'running' AND running_at < ?3))")
      .bind(this.accountId, family, now - this.runningLeaseMs)
      .all<{ op_id: string; op_binding: string }>();
    return (r.results ?? []).map((x) => ({ opId: x.op_id, opBinding: x.op_binding }));
  }
}
