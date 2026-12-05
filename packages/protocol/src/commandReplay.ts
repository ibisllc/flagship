/**
 * Execute-once for `flagship/command/v1` (pq-suites.md §29.4 R2, finding 6), shared by the box's file store and
 * `.com`'s D1 store. The unit of execution is the **operation** (`opId`), not the envelope: before dispatch, in one
 * durable write, the verifier reserves the nonce and the operation (its `opBinding`: account, target, op, payload).
 * A fresh nonce never authorizes a second run of a reserved operation; another payload under the same `opId` is
 * `op-conflict`; an `opId` older than the op's window is `op-expired`. States `reserved → running → done | failed`;
 * after a restart `reserved` becomes `failed` (`not-started`) and `running` becomes `unknown`, which survives
 * re-signing until the effect's owner reconciles it or an admin acknowledges it. Retention: nonces until
 * `expiresAt + SKEW`, operations until `intentAt + window + 2·SKEW`, so no command can name a dropped operation.
 * Claim: within one verifier and one `opId` lifetime an operation runs at most once (some crashes leave zero runs).
 */
import { COMMAND_SKEW_MS, commandHash, opBinding, opIdIntentAt, type Command, type CommandOpSpec } from "./command.js";

export type CommandOpState = "reserved" | "running" | "done" | "failed" | "unknown";

/** A reserved nonce: the envelope it belongs to and the operation it reserved. */
export interface CommandNonceEntry {
  commandHash: string;
  opId: string;
  keepUntil: number;
}

/** An operation's durable record (§29.4). */
export interface CommandOpEntry {
  opBinding: string;
  state: CommandOpState;
  /** The nonce whose command reserved it. */
  nonce: string;
  createdAt: number;
  keepUntil: number;
  outcome?: unknown;
  /** Why a `failed` entry failed without an outcome: `not-started` (restart before dispatch), `acknowledged`. */
  reason?: string;
}

export interface CommandReserveRow {
  nonce: string;
  commandHash: string;
  issuedAt: number;
  nonceKeepUntil: number;
  opId: string;
  intentAt: number;
  opBinding: string;
  opKeepUntil: number;
}

export type CommandReserveFound =
  | { kind: "reserved" }
  /** The nonce is known with another commandHash. */
  | { kind: "replayed" }
  /** The opId is known with another opBinding. */
  | { kind: "op-conflict" }
  /** The opId is known with this binding: answer from its state. */
  | { kind: "existing"; entry: CommandOpEntry }
  /** The store lost its history up to its floor (fail closed). */
  | { kind: "below-floor"; code: "replayed" | "outcome-unknown" };

/** One persisted store per op family (§29.4). Every method is one atomic write; each throws on a failed write. */
export interface CommandReplayStore {
  /** Rules 2-5 of §29.4 in one write: an existing nonce or operation, else reserve both. */
  reserve(family: string, row: CommandReserveRow, now: number): Promise<CommandReserveFound>;
  /** `reserved → running` for this nonce's reservation; false (and nothing changed) when it is no longer one. */
  markRunning(family: string, opId: string, nonce: string, now: number): Promise<boolean>;
  /** `running → done | failed` for this nonce's run. */
  finish(family: string, opId: string, nonce: string, state: "done" | "failed", outcome: unknown, now: number): Promise<void>;
  /** `unknown → done | failed` (a reconciliation, or an admin's acknowledgement); false when it is not unknown. */
  settleUnknown(family: string, opId: string, state: "done" | "failed", outcome: unknown, reason: string | undefined, now: number): Promise<boolean>;
  /** The operations currently `unknown` (start-up reconciliation). */
  listUnknown(family: string, now: number): Promise<Array<{ opId: string; opBinding: string }>>;
}

/**
 * Answers "did operation X happen" for an effect whose owner was handed the `opId` (an installed revision tagged with
 * it, the update marker, a D1 row); `null` when it cannot tell (the outcome stays `unknown`).
 */
export type CommandReconciler = (q: { family: string; opId: string; opBinding: string }) => Promise<{ state: "done" | "failed"; outcome: unknown } | null>;

export type CommandReplayRefusal = "replayed" | "op-expired" | "op-conflict" | "in-progress" | "outcome-unknown" | "nonce-store-failed";

export type CommandRunResult =
  | { ok: true; alreadyDone: boolean; state: "done" | "failed"; outcome: unknown; reason?: string }
  | { ok: false; code: CommandReplayRefusal };

/** §29.4 rule 1: an `opId` intended more than the op's window ago, or more than SKEW ahead, is `op-expired`. */
export function opIdExpired(opId: string, spec: Pick<CommandOpSpec, "window">, now: number): boolean {
  const t = opIdIntentAt(opId);
  return t < now - spec.window || t > now + COMMAND_SKEW_MS;
}

/** The reservation row of a verified command. */
export function reserveRow(cmd: Command, spec: Pick<CommandOpSpec, "window">): CommandReserveRow {
  const opId = cmd.payload.opId as string;
  const intentAt = opIdIntentAt(opId);
  return {
    nonce: cmd.nonce,
    commandHash: commandHash(cmd),
    issuedAt: cmd.issuedAt,
    nonceKeepUntil: cmd.expiresAt + COMMAND_SKEW_MS,
    opId,
    intentAt,
    opBinding: opBinding(cmd),
    opKeepUntil: intentAt + spec.window + 2 * COMMAND_SKEW_MS,
  };
}

function answer(entry: CommandOpEntry): CommandRunResult {
  switch (entry.state) {
    case "reserved":
    case "running":
      return { ok: false, code: "in-progress" };
    case "unknown":
      return { ok: false, code: "outcome-unknown" };
    default:
      return {
        ok: true, alreadyDone: true, state: entry.state, outcome: entry.outcome ?? null,
        ...(entry.reason !== undefined ? { reason: entry.reason } : {}),
      };
  }
}

function msg(e: unknown): string {
  return String((e as Error)?.message ?? e);
}

/**
 * Runs a verified command's operation at most once (§29.4). `execute` returns a JSON outcome (it reads the `opId` from
 * `cmd.payload` and passes it to the effect where it can); if it throws, the run is recorded `failed` with `{ error }`
 * and the error is rethrown. Every later submission of the same operation (any nonce) gets the recorded outcome
 * (`alreadyDone: true`), `in-progress`, or `outcome-unknown`; `reconcile` may settle an unknown one on the retry.
 */
export async function runCommandOnce(
  store: CommandReplayStore,
  cmd: Command,
  spec: CommandOpSpec,
  family: string,
  now: number,
  execute: () => Promise<unknown>,
  opts: { reconcile?: CommandReconciler } = {},
): Promise<CommandRunResult> {
  const opId = cmd.payload.opId;
  if (typeof opId !== "string") return { ok: false, code: "op-expired" };
  if (opIdExpired(opId, spec, now)) return { ok: false, code: "op-expired" };
  const row = reserveRow(cmd, spec);
  let found: CommandReserveFound;
  try {
    found = await store.reserve(family, row, now);
  } catch (e) {
    // §29.4 rule 5: nothing was reserved, so nothing runs (`nonce-store-failed`, HTTP 503; the client may resend).
    console.error(`[command] ${cmd.op}: the reservation could not be written, nothing ran (${msg(e)})`);
    return { ok: false, code: "nonce-store-failed" };
  }
  switch (found.kind) {
    case "below-floor":
      return { ok: false, code: found.code };
    case "replayed":
    case "op-conflict":
      return { ok: false, code: found.kind };
    case "existing": {
      if (found.entry.state === "unknown" && opts.reconcile) {
        const r = await opts.reconcile({ family, opId, opBinding: row.opBinding }).catch(() => null);
        if (r && (await store.settleUnknown(family, opId, r.state, r.outcome, undefined, now).catch(() => false))) {
          return { ok: true, alreadyDone: true, state: r.state, outcome: r.outcome ?? null };
        }
      }
      return answer(found.entry);
    }
    case "reserved":
      break;
  }
  try {
    // Persisted just before the side effect: a restart after this point leaves `unknown`, never a second run.
    if (!(await store.markRunning(family, opId, cmd.nonce, now))) return { ok: false, code: "in-progress" };
  } catch (e) {
    console.error(`[command] ${cmd.op}: could not mark the operation running, nothing ran (${msg(e)})`);
    return { ok: false, code: "nonce-store-failed" };
  }
  let outcome: unknown;
  try {
    outcome = await execute();
  } catch (e) {
    await store.finish(family, opId, cmd.nonce, "failed", { error: msg(e) }, now).catch(() => {});
    throw e;
  }
  await store.finish(family, opId, cmd.nonce, "done", outcome ?? null, now).catch((e) => {
    console.error(`[command] ${cmd.op}: ran, but its outcome could not be recorded; it reads as unknown after a restart (${msg(e)})`);
  });
  return { ok: true, alreadyDone: false, state: "done", outcome: outcome ?? null };
}

/** The ops whose effect is the verifier's own acknowledgement of an `unknown` operation (§29.4 R2). */
export const OP_ACK_OPS: ReadonlySet<string> = new Set(["server.op-ack", "com.op-ack"]);

/**
 * The effect of a verified `server.op-ack` / `com.op-ack` (§29.4 R2): the named operation, if it is still `unknown`
 * with exactly the acknowledged `opBinding`, becomes `failed` with reason `acknowledged` and is never re-run. The
 * outcome says whether it was (`not-unknown` when it was already settled, reconciled, dropped or bound otherwise).
 */
export async function acknowledgeUnknownOp(store: CommandReplayStore, cmd: Command, now: number): Promise<{ acknowledged: boolean; reason?: "not-unknown" }> {
  if (!OP_ACK_OPS.has(cmd.op)) throw new Error(`command: ${cmd.op} is not an acknowledgement`);
  const { family, ackOpId, ackBinding } = cmd.payload as { family: string; ackOpId: string; ackBinding: string };
  const listed = (await store.listUnknown(family, now)).find((u) => u.opId === ackOpId && u.opBinding === ackBinding);
  if (!listed || !(await store.settleUnknown(family, ackOpId, "failed", null, "acknowledged", now))) return { acknowledged: false, reason: "not-unknown" };
  return { acknowledged: true };
}

// ── the table one family keeps (the box's file and the in-memory store) ─────

export interface CommandReplayTable {
  v: 2;
  /** Commands issued, and operations intended, at or before this time are refused: the store lost its history. */
  floor?: number;
  nonces: Record<string, CommandNonceEntry>;
  ops: Record<string, CommandOpEntry>;
}

export function emptyReplayTable(): CommandReplayTable {
  return { v: 2, nonces: {}, ops: {} };
}

/** The pure step `reserve` applies to a table; `table` is non-null when it changed and must be written. */
export function replayTableReserve(t: CommandReplayTable, row: CommandReserveRow, now: number): { table: CommandReplayTable | null; found: CommandReserveFound } {
  const keep = replayTablePrune(t, now) ? t : null;
  if (t.floor !== undefined && row.issuedAt <= t.floor) return { table: keep, found: { kind: "below-floor", code: "replayed" } };
  const n = t.nonces[row.nonce];
  if (n && n.commandHash !== row.commandHash) return { table: keep, found: { kind: "replayed" } };
  const o = t.ops[row.opId];
  if (o) return { table: keep, found: o.opBinding === row.opBinding ? { kind: "existing", entry: { ...o } } : { kind: "op-conflict" } };
  if (n) return { table: keep, found: { kind: "replayed" } };
  if (t.floor !== undefined && row.intentAt <= t.floor) return { table: keep, found: { kind: "below-floor", code: "outcome-unknown" } };
  t.nonces[row.nonce] = { commandHash: row.commandHash, opId: row.opId, keepUntil: row.nonceKeepUntil };
  t.ops[row.opId] = { opBinding: row.opBinding, state: "reserved", nonce: row.nonce, createdAt: now, keepUntil: row.opKeepUntil };
  return { table: t, found: { kind: "reserved" } };
}

export function replayTableMarkRunning(t: CommandReplayTable, opId: string, nonce: string): boolean {
  const o = t.ops[opId];
  if (!o || o.nonce !== nonce || o.state !== "reserved") return false;
  o.state = "running";
  return true;
}

export function replayTableFinish(t: CommandReplayTable, opId: string, nonce: string, state: "done" | "failed", outcome: unknown): boolean {
  const o = t.ops[opId];
  if (!o || o.nonce !== nonce || o.state !== "running") return false;
  Object.assign(o, { state, outcome });
  return true;
}

export function replayTableSettleUnknown(t: CommandReplayTable, opId: string, state: "done" | "failed", outcome: unknown, reason: string | undefined): boolean {
  const o = t.ops[opId];
  if (!o || o.state !== "unknown") return false;
  Object.assign(o, { state, outcome, ...(reason !== undefined ? { reason } : {}) });
  return true;
}

/** A holder restarted (§29.4): `reserved` → `failed` (`not-started`), `running` → `unknown`. Returns whether anything changed. */
export function replayTableRestart(t: CommandReplayTable): boolean {
  let changed = false;
  for (const o of Object.values(t.ops)) {
    if (o.state === "reserved") {
      Object.assign(o, { state: "failed", reason: "not-started" });
      changed = true;
    } else if (o.state === "running") {
      o.state = "unknown";
      changed = true;
    }
  }
  return changed;
}

/** Drops entries past their retention; returns whether anything was dropped. */
export function replayTablePrune(t: CommandReplayTable, now: number): boolean {
  let changed = false;
  for (const [k, e] of Object.entries(t.nonces)) {
    if (e.keepUntil < now) {
      delete t.nonces[k];
      changed = true;
    }
  }
  for (const [k, e] of Object.entries(t.ops)) {
    if (e.keepUntil < now) {
      delete t.ops[k];
      changed = true;
    }
  }
  return changed;
}

export function replayTableUnknown(t: CommandReplayTable): Array<{ opId: string; opBinding: string }> {
  return Object.entries(t.ops).filter(([, o]) => o.state === "unknown").map(([opId, o]) => ({ opId, opBinding: o.opBinding }));
}

/** Parses a persisted table; anything else (an R1 v1 table included) is `null` (the caller fails closed). */
export function parseReplayTable(text: string): CommandReplayTable | null {
  try {
    const t = JSON.parse(text) as CommandReplayTable;
    if (!t || t.v !== 2 || typeof t.nonces !== "object" || typeof t.ops !== "object" || t.nonces === null || t.ops === null) return null;
    if (t.floor !== undefined && !Number.isSafeInteger(t.floor)) return null;
    return t;
  } catch {
    return null;
  }
}

/** A process-local store (tests; a single-process holder). `restart()` simulates a crash and start-up. */
export class InMemoryCommandReplayStore implements CommandReplayStore {
  private tables = new Map<string, CommandReplayTable>();
  /** Tests: the next reservation write fails. */
  failNextBurn = false;
  /** Tests: the next `reserved → running` write fails (a crash just before dispatch). */
  failNextRun = false;

  private table(family: string): CommandReplayTable {
    let t = this.tables.get(family);
    if (!t) this.tables.set(family, (t = emptyReplayTable()));
    return t;
  }

  async reserve(family: string, row: CommandReserveRow, now: number): Promise<CommandReserveFound> {
    if (this.failNextBurn) {
      this.failNextBurn = false;
      throw new Error("reservation failed (test)");
    }
    const copy = structuredClone(this.table(family));
    const r = replayTableReserve(copy, row, now);
    if (r.table) this.tables.set(family, r.table);
    return r.found;
  }

  async markRunning(family: string, opId: string, nonce: string): Promise<boolean> {
    if (this.failNextRun) {
      this.failNextRun = false;
      throw new Error("running write failed (test)");
    }
    return replayTableMarkRunning(this.table(family), opId, nonce);
  }

  async finish(family: string, opId: string, nonce: string, state: "done" | "failed", outcome: unknown): Promise<void> {
    replayTableFinish(this.table(family), opId, nonce, state, outcome);
  }

  async settleUnknown(family: string, opId: string, state: "done" | "failed", outcome: unknown, reason: string | undefined): Promise<boolean> {
    return replayTableSettleUnknown(this.table(family), opId, state, outcome, reason);
  }

  async listUnknown(family: string): Promise<Array<{ opId: string; opBinding: string }>> {
    return replayTableUnknown(this.table(family));
  }

  restart(): void {
    for (const t of this.tables.values()) replayTableRestart(t);
  }
}
