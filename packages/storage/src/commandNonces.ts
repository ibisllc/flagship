/**
 * `.com`'s execute-once store for `flagship/command/v1` (pq-suites.md §29.4, migration 0184): the D1 table keyed by
 * account, op family and nonce (plus op ids). A Worker has no start-up to notice a crash at, so a `running` row older
 * than `runningLeaseMs` answers as `unknown` (`outcome-unknown`).
 */
import type { CommandReplayBegin, CommandReplayEntry, CommandReplayFound, CommandReplayStore, CommandRunState } from "@flagship/protocol";
import type { D1Database } from "./d1.js";

/** How long `.com` treats a burned, unfinished command as still running. */
export const COMMAND_RUNNING_LEASE_MS = 60_000;

interface Row {
  key: string;
  nonce: string;
  command_hash: string;
  run_id: string;
  state: CommandRunState;
  outcome_json: string | null;
  started_at: number;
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

  private entry(r: Row, now: number): CommandReplayEntry {
    const state: CommandRunState = r.state === "running" && now - r.started_at > this.runningLeaseMs ? "unknown" : r.state;
    return {
      commandHash: r.command_hash,
      state,
      ...(r.outcome_json !== null ? { outcome: JSON.parse(r.outcome_json) as unknown } : {}),
      keepUntil: r.keep_until,
      startedAt: r.started_at,
    };
  }

  async begin(family: string, row: CommandReplayBegin, now: number): Promise<CommandReplayFound> {
    const a = this.accountId;
    const nKey = `n:${row.nonce}`;
    const oKey = row.opId ? `o:${row.opId}` : nKey;
    const id = runId();
    const stmts = [
      this.db.prepare("DELETE FROM command_nonces WHERE account_id = ?1 AND family = ?2 AND keep_until < ?3").bind(a, family, now),
      this.db
        .prepare(
          `INSERT INTO command_nonces (account_id, family, key, nonce, command_hash, run_id, state, started_at, keep_until)
           SELECT ?1, ?2, ?3, ?4, ?5, ?6, 'running', ?7, ?8
           WHERE NOT EXISTS (SELECT 1 FROM command_nonces WHERE account_id = ?1 AND family = ?2 AND key IN (?3, ?9))`,
        )
        .bind(a, family, nKey, row.nonce, row.commandHash, id, now, row.nonceKeepUntil, oKey),
    ];
    if (row.opId) {
      stmts.push(
        this.db
          .prepare(
            `INSERT INTO command_nonces (account_id, family, key, nonce, command_hash, run_id, state, started_at, keep_until)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, 'running', ?7, ?8
             WHERE EXISTS (SELECT 1 FROM command_nonces WHERE account_id = ?1 AND family = ?2 AND key = ?9 AND run_id = ?6)
               AND NOT EXISTS (SELECT 1 FROM command_nonces WHERE account_id = ?1 AND family = ?2 AND key = ?3)`,
          )
          .bind(a, family, oKey, row.nonce, row.commandHash, id, now, row.opIdKeepUntil ?? row.nonceKeepUntil, nKey),
      );
    }
    await this.db.batch(stmts);
    const rows = await this.db
      .prepare("SELECT key, nonce, command_hash, run_id, state, outcome_json, started_at, keep_until FROM command_nonces WHERE account_id = ?1 AND family = ?2 AND key IN (?3, ?4)")
      .bind(a, family, nKey, oKey)
      .all<Row>();
    const list = rows.results ?? [];
    const n = list.find((r) => r.key === nKey);
    if (n) return n.run_id === id ? { kind: "inserted" } : { kind: "nonce", entry: this.entry(n, now) };
    const o = list.find((r) => r.key === oKey);
    if (o) return { kind: "opId", entry: this.entry(o, now) };
    throw new Error("command nonce: the burn left no row");
  }

  async finish(family: string, nonce: string, opId: string | undefined, state: "done" | "failed", outcome: unknown): Promise<void> {
    await this.db
      .prepare("UPDATE command_nonces SET state = ?1, outcome_json = ?2 WHERE account_id = ?3 AND family = ?4 AND nonce = ?5 AND key IN (?6, ?7)")
      .bind(state, JSON.stringify(outcome ?? null), this.accountId, family, nonce, `n:${nonce}`, opId ? `o:${opId}` : `n:${nonce}`)
      .run();
  }
}
