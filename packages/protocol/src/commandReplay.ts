/**
 * Execute-once for `flagship/command/v1` (pq-suites.md §29.4), shared by the box's file store and `.com`'s D1 store.
 * The nonce is burned (`running`) before the command executes; a failed burn means no execution. The same command
 * again answers `in-progress` while it runs and its recorded outcome once it finished (never a second execution); a
 * burned nonce with no outcome (the holder crashed mid-run) answers `outcome-unknown`. Ops with an `opId` are also
 * deduplicated on it, so a client that lost the answer and signs a fresh command cannot run the operation twice.
 */
import { COMMAND_SKEW_MS, commandHash, type Command, type CommandOpSpec } from "./command.js";

export type CommandRunState = "running" | "done" | "failed" | "unknown";

export interface CommandReplayEntry {
  commandHash: string;
  state: CommandRunState;
  outcome?: unknown;
  /** When the entry may be dropped (ms). */
  keepUntil: number;
  /** When it was burned (ms); `.com` uses it to tell a crashed run from a running one. */
  startedAt: number;
}

export interface CommandReplayBegin {
  nonce: string;
  commandHash: string;
  issuedAt: number;
  startedAt: number;
  nonceKeepUntil: number;
  opId?: string;
  opIdKeepUntil?: number;
}

export type CommandReplayFound =
  | { kind: "inserted" }
  | { kind: "nonce"; entry: CommandReplayEntry }
  | { kind: "opId"; entry: CommandReplayEntry }
  /** The store lost its history and refuses commands issued up to its floor (fail closed). */
  | { kind: "below-floor" };

/** One persisted store per op family (§29.4). `begin` and `finish` are each atomic. */
export interface CommandReplayStore {
  /** Atomically: an existing nonce entry, else an existing opId entry, else burn both as `running`. Throws on a failed write. */
  begin(family: string, row: CommandReplayBegin, now: number): Promise<CommandReplayFound>;
  finish(family: string, nonce: string, opId: string | undefined, state: "done" | "failed", outcome: unknown, now: number): Promise<void>;
}

export type CommandRunResult =
  | { ok: true; alreadyDone: boolean; state: "done" | "failed"; outcome: unknown }
  | { ok: false; code: "replayed" | "in-progress" | "outcome-unknown" };

/** Thrown when the nonce could not be burned: the command did not execute (§29.4 fail closed). */
export class CommandBurnError extends Error {
  constructor(cause: unknown) {
    super(`command: the nonce could not be burned, nothing ran (${String((cause as Error)?.message ?? cause)})`);
  }
}

function answer(entry: CommandReplayEntry): CommandRunResult {
  if (entry.state === "running") return { ok: false, code: "in-progress" };
  if (entry.state === "unknown") return { ok: false, code: "outcome-unknown" };
  return { ok: true, alreadyDone: true, state: entry.state, outcome: entry.outcome };
}

/**
 * Runs a verified command at most once. `execute` returns a JSON outcome; if it throws, the run is recorded as
 * `failed` with `{ error }` and the error is rethrown. A recorded outcome is returned to every later identical
 * submission (`alreadyDone: true`).
 */
export async function runCommandOnce(
  store: CommandReplayStore,
  cmd: Command,
  spec: CommandOpSpec,
  family: string,
  now: number,
  execute: () => Promise<unknown>,
): Promise<CommandRunResult> {
  const hash = commandHash(cmd);
  const opId = spec.opId && typeof cmd.payload.opId === "string" ? cmd.payload.opId : undefined;
  const row: CommandReplayBegin = {
    nonce: cmd.nonce,
    commandHash: hash,
    issuedAt: cmd.issuedAt,
    startedAt: now,
    nonceKeepUntil: cmd.expiresAt + COMMAND_SKEW_MS,
    ...(opId ? { opId, opIdKeepUntil: cmd.expiresAt + spec.window + COMMAND_SKEW_MS } : {}),
  };
  let found: CommandReplayFound;
  try {
    found = await store.begin(family, row, now);
  } catch (e) {
    throw new CommandBurnError(e);
  }
  if (found.kind === "below-floor") return { ok: false, code: "replayed" };
  if (found.kind === "nonce") {
    if (found.entry.commandHash !== hash) return { ok: false, code: "replayed" };
    return answer(found.entry);
  }
  if (found.kind === "opId") return answer(found.entry);
  let outcome: unknown;
  try {
    outcome = await execute();
  } catch (e) {
    const failed = { error: String((e as Error)?.message ?? e) };
    await store.finish(family, cmd.nonce, opId, "failed", failed, now).catch(() => {});
    throw e;
  }
  await store.finish(family, cmd.nonce, opId, "done", outcome ?? null, now).catch((e) => {
    console.error(`[command] ${cmd.op}: ran, but its outcome could not be recorded (${String((e as Error)?.message ?? e)})`);
  });
  return { ok: true, alreadyDone: false, state: "done", outcome: outcome ?? null };
}

/** The table one family keeps (the box's file and the in-memory store). */
export interface CommandReplayTable {
  v: 1;
  /** Commands issued at or before this time are refused: the store lost its history (fail closed). */
  floor?: number;
  nonces: Record<string, CommandReplayEntry>;
  opIds: Record<string, CommandReplayEntry & { nonce: string }>;
}

export function emptyReplayTable(): CommandReplayTable {
  return { v: 1, nonces: {}, opIds: {} };
}

/** The pure step `begin` applies to a table (the stores add atomicity and persistence). */
export function replayTableBegin(t: CommandReplayTable, row: CommandReplayBegin, now: number): { table: CommandReplayTable | null; found: CommandReplayFound } {
  replayTablePrune(t, now);
  if (t.floor !== undefined && row.issuedAt <= t.floor) return { table: null, found: { kind: "below-floor" } };
  const n = t.nonces[row.nonce];
  if (n) return { table: null, found: { kind: "nonce", entry: n } };
  if (row.opId) {
    const o = t.opIds[row.opId];
    if (o) {
      const live = t.nonces[o.nonce];
      return { table: null, found: { kind: "opId", entry: live ?? o } };
    }
  }
  t.nonces[row.nonce] = { commandHash: row.commandHash, state: "running", keepUntil: row.nonceKeepUntil, startedAt: row.startedAt };
  if (row.opId) {
    t.opIds[row.opId] = { nonce: row.nonce, commandHash: row.commandHash, state: "running", keepUntil: row.opIdKeepUntil ?? row.nonceKeepUntil, startedAt: row.startedAt };
  }
  return { table: t, found: { kind: "inserted" } };
}

export function replayTableFinish(t: CommandReplayTable, nonce: string, opId: string | undefined, state: "done" | "failed", outcome: unknown): void {
  const n = t.nonces[nonce];
  if (n) Object.assign(n, { state, outcome });
  const o = opId ? t.opIds[opId] : undefined;
  if (o && o.nonce === nonce) Object.assign(o, { state, outcome });
}

/** A holder restarted: every `running` entry becomes `unknown` (§29.4 crash rule). Returns whether anything changed. */
export function replayTableRestart(t: CommandReplayTable): boolean {
  let changed = false;
  for (const e of [...Object.values(t.nonces), ...Object.values(t.opIds)]) {
    if (e.state === "running") {
      e.state = "unknown";
      changed = true;
    }
  }
  return changed;
}

export function replayTablePrune(t: CommandReplayTable, now: number): void {
  for (const [k, e] of Object.entries(t.nonces)) if (e.keepUntil < now) delete t.nonces[k];
  for (const [k, e] of Object.entries(t.opIds)) if (e.keepUntil < now) delete t.opIds[k];
}

/** Parses a persisted table; anything else is `null` (the caller fails closed). */
export function parseReplayTable(text: string): CommandReplayTable | null {
  try {
    const t = JSON.parse(text) as CommandReplayTable;
    if (!t || t.v !== 1 || typeof t.nonces !== "object" || typeof t.opIds !== "object" || t.nonces === null || t.opIds === null) return null;
    if (t.floor !== undefined && !Number.isSafeInteger(t.floor)) return null;
    return t;
  } catch {
    return null;
  }
}

/** A process-local store (tests; a single-process holder). `restart()` simulates a crash and start-up. */
export class InMemoryCommandReplayStore implements CommandReplayStore {
  private tables = new Map<string, CommandReplayTable>();
  failNextBurn = false;

  private table(family: string): CommandReplayTable {
    let t = this.tables.get(family);
    if (!t) this.tables.set(family, (t = emptyReplayTable()));
    return t;
  }

  async begin(family: string, row: CommandReplayBegin, now: number): Promise<CommandReplayFound> {
    if (this.failNextBurn) {
      this.failNextBurn = false;
      throw new Error("burn failed (test)");
    }
    const copy = structuredClone(this.table(family));
    const r = replayTableBegin(copy, row, now);
    if (r.table) this.tables.set(family, r.table);
    return r.found;
  }

  async finish(family: string, nonce: string, opId: string | undefined, state: "done" | "failed", outcome: unknown): Promise<void> {
    replayTableFinish(this.table(family), nonce, opId, state, outcome);
  }

  restart(): void {
    for (const t of this.tables.values()) replayTableRestart(t);
  }
}
