/**
 * The box's gate for `flagship/command/v1` (pq-suites.md §29.2-§29.4 R2): every owner order with target `server` or
 * `account` goes through `submit`, which refuses in the §29.3 order and executes each operation (`opId`) at most
 * once. The store is one file per op family, `<dataDir>/command-ops/<family>.json` (the nonce table and the operation
 * table together), written through `durableFile` under its lock: the nonce and the operation are reserved in one
 * write before dispatch, and a failed write means nothing runs. At this process's first touch of a family (start-up)
 * a `reserved` operation becomes `failed` (`not-started`) and a `running` one `unknown`. An unreadable store is set
 * aside and replaced by an empty one whose floor refuses every command issued, and every operation intended, up to
 * the moment it was found (a lost history must not reopen a replay window).
 *
 * The effective head comes from the caller (the holder, P05); `refresh` lets the gate ask for a newer state once when
 * a command or a receipt names one. A head receipt riding beside the command is handed to `acceptReceipt` (P46
 * verifies it and offers it to the holder) before the verdict, so `F` ops (§29.5) can be fresh.
 */
import { join } from "node:path";
import {
  COMMAND_SKEW_MS,
  OP_ACK_OPS,
  acknowledgeUnknownOp,
  commandVerdict,
  emptyReplayTable,
  parseReplayTable,
  replayTableFinish,
  replayTableMarkRunning,
  replayTableReserve,
  replayTableRestart,
  replayTableSettleUnknown,
  replayTableUnknown,
  runCommandOnce,
  type Command,
  type CommandContext,
  type CommandFreshness,
  type CommandHead,
  type CommandReconciler,
  type CommandRefusal,
  type CommandReplayRefusal,
  type CommandReplayStore,
  type CommandReplayTable,
  type CommandReserveFound,
  type CommandReserveRow,
} from "@flagship/protocol";
import { keepCorruptAside, readStateFile, withFileLock } from "./durableFile.js";
import { trustedNow } from "./trustedClock.js";

const FAMILY_RE = /^[a-z][a-z0-9-]{0,31}$/;
/** §26.7.2 R2: its effect is the holder's, never the caller's executor. */
export const EQUIVOCATION_ACK_OP = "server.equivocation-ack";

class CorruptTable extends Error {
  constructor(readonly reason: unknown) {
    super("command operation table unreadable");
  }
}

/** The per-family nonce files of §29.4. One instance per daemon process: its first touch of a family is start-up. */
export class FileCommandReplayStore implements CommandReplayStore {
  private readonly started = new Set<string>();
  /** Floors raised in this process for tables found unreadable, applied until the file carries them. */
  private readonly floors = new Map<string, number>();

  constructor(private readonly dir: string) {}

  private path(family: string): string {
    if (!FAMILY_RE.test(family)) throw new Error(`command: bad family ${family}`);
    return join(this.dir, `${family}.json`);
  }

  /** Reads the table under the lock; throws `CorruptTable` (after raising the floor) when it is unreadable. */
  private async load(path: string, family: string, now: number, write: (d: string) => Promise<void>): Promise<CommandReplayTable> {
    const r = await readStateFile(path);
    const t = r.kind === "missing" ? emptyReplayTable() : r.kind === "ok" ? parseReplayTable(r.text) : null;
    if (!t) {
      if (!this.floors.has(family)) this.floors.set(family, now + COMMAND_SKEW_MS);
      throw new CorruptTable(r.kind === "unreadable" ? r.error : new Error("not a command operation table"));
    }
    let dirty = false;
    const floor = this.floors.get(family);
    if (floor !== undefined && (t.floor ?? -1) < floor) {
      t.floor = floor;
      dirty = true;
    }
    if (!this.started.has(family)) {
      this.started.add(family);
      if (replayTableRestart(t)) dirty = true;
    }
    if (dirty) await write(JSON.stringify(t));
    return t;
  }

  /** Runs `fn` on the table under the lock; an unreadable table is set aside first and replaced by a floor-only one. */
  private async transact<T>(family: string, now: number, fn: (t: CommandReplayTable, write: (d: string) => Promise<void>) => Promise<T>): Promise<T> {
    const path = this.path(family);
    for (let attempt = 0; ; attempt++) {
      try {
        return await withFileLock(path, async (write) => fn(await this.load(path, family, now, write), write));
      } catch (e) {
        if (!(e instanceof CorruptTable) || attempt > 0) throw e;
        await keepCorruptAside(path, e.reason, "commands issued and operations intended before now are refused");
        await withFileLock(path, async (write) => {
          const r = await readStateFile(path);
          if (r.kind === "ok" && parseReplayTable(r.text)) return;
          await write(JSON.stringify({ ...emptyReplayTable(), floor: this.floors.get(family) }));
        });
      }
    }
  }

  reserve(family: string, row: CommandReserveRow, now: number): Promise<CommandReserveFound> {
    return this.transact(family, now, async (t, write) => {
      const r = replayTableReserve(t, row, now);
      if (r.table) await write(JSON.stringify(r.table));
      return r.found;
    });
  }

  markRunning(family: string, opId: string, nonce: string, now: number): Promise<boolean> {
    return this.transact(family, now, async (t, write) => {
      if (!replayTableMarkRunning(t, opId, nonce)) return false;
      await write(JSON.stringify(t));
      return true;
    });
  }

  finish(family: string, opId: string, nonce: string, state: "done" | "failed", outcome: unknown, now: number): Promise<void> {
    return this.transact(family, now, async (t, write) => {
      if (replayTableFinish(t, opId, nonce, state, outcome)) await write(JSON.stringify(t));
    });
  }

  settleUnknown(family: string, opId: string, state: "done" | "failed", outcome: unknown, reason: string | undefined, now: number): Promise<boolean> {
    return this.transact(family, now, async (t, write) => {
      if (!replayTableSettleUnknown(t, opId, state, outcome, reason)) return false;
      await write(JSON.stringify(t));
      return true;
    });
  }

  listUnknown(family: string, now: number): Promise<Array<{ opId: string; opBinding: string }>> {
    return this.transact(family, now, async (t) => replayTableUnknown(t));
  }
}

export interface BoxCommandState {
  head: CommandHead;
  records: CommandContext["records"];
  /** §26.7.3 over the box's verified head receipts for its effective head (`receiptFreshness`). */
  freshness: (cmd: Command) => CommandFreshness;
}

export interface BoxCommandGateOptions {
  dataDir: string;
  /** This box's serverId (§26.2). */
  serverId: string;
  /** The accepted head, or `null` while the box has none it trusts (then every command is `auth-state-unknown`). */
  state: () => BoxCommandState | null;
  /** Fetch and accept newer states; resolves true when the head moved. */
  refresh?: () => Promise<boolean>;
  /**
   * A head receipt that rode beside a command (§29.3 step 8): P46 verifies it (signature, key certificate, account)
   * and offers it to the holder. Unset: receipts beside commands are ignored (the box uses the ones it fetched).
   */
  acceptReceipt?: (receipt: unknown) => Promise<unknown>;
  /**
   * The holder's effect for a verified `server.equivocation-ack` (§26.7.2 R2): clears the named proof. Unset: the op
   * fails (nothing clears a proof the gate cannot reach).
   */
  acknowledgeEquivocation?: (cmd: Command) => Promise<unknown>;
  /** Settles an `unknown` operation from its effect's own record (§29.4 "Reconciliation"); unset: it stays unknown. */
  reconcile?: CommandReconciler;
  now?: () => number;
  store?: CommandReplayStore;
}

export type BoxCommandResult =
  | { ok: true; op: string; alreadyDone: boolean; state: "done" | "failed"; outcome: unknown; reason?: string }
  | { ok: false; code: CommandRefusal | CommandReplayRefusal; got?: string };

export type CommandExecutor = (cmd: Command) => Promise<unknown>;

export class BoxCommandGate {
  private readonly store: CommandReplayStore;
  private readonly now: () => number;

  constructor(private readonly opts: BoxCommandGateOptions) {
    this.store = opts.store ?? new FileCommandReplayStore(join(opts.dataDir, "command-ops"));
    this.now = opts.now ?? trustedNow;
  }

  private verdict(input: unknown, asServerId: string = this.opts.serverId) {
    const s = this.opts.state();
    if (!s) return { ok: false as const, code: "auth-state-unknown" as const };
    return commandVerdict(input, { head: s.head, records: s.records, serverId: asServerId, now: this.now(), freshness: s.freshness });
  }

  /**
   * Judges a command addressed to ANOTHER server of the account, as that server would (§29.3 steps 1-9 with the command's
   * own `serverId`), without running or reserving anything: the new box of a migration checks the `server.migrate` the
   * old box was ordered to run (Q01 P29c). The caller decides what else must hold (the target is this box).
   */
  async witness(input: unknown, beside: { receipt?: unknown } = {}): Promise<{ ok: true; cmd: Command } | { ok: false; code: CommandRefusal; got?: string }> {
    if (beside.receipt !== undefined && this.opts.acceptReceipt) await this.opts.acceptReceipt(beside.receipt).catch(() => undefined);
    const sid = (input as { serverId?: unknown } | null)?.serverId;
    if (typeof sid !== "string" || !/^[0-9a-f]{64}$/.test(sid)) return { ok: false, code: "bad-encoding" };
    let v = this.verdict(input, sid);
    if (!v.ok && v.code === "auth-state-unknown" && this.opts.refresh) {
      if (await this.opts.refresh()) v = this.verdict(input, sid);
    }
    return v.ok ? { ok: true, cmd: v.cmd } : v.got !== undefined ? { ok: false, code: v.code, got: v.got } : { ok: false, code: v.code };
  }

  /**
   * Verifies `input` (§29.3) and runs `execute` at most once per operation (§29.4). `execute` sees only a verified
   * command; it passes `cmd.payload.opId` to the effect where the effect can record it (for reconciliation). A
   * `server.op-ack` never reaches `execute`: its effect is the gate's own acknowledgement of the operation it names;
   * nor does a `server.equivocation-ack`, whose effect is the holder's (`acknowledgeEquivocation`).
   */
  async submit(input: unknown, execute: CommandExecutor, beside: { receipt?: unknown } = {}): Promise<BoxCommandResult> {
    if (beside.receipt !== undefined && this.opts.acceptReceipt) {
      await this.opts.acceptReceipt(beside.receipt).catch((e) => console.warn(`[command] a receipt beside a command was not accepted: ${String((e as Error)?.message ?? e)}`));
    }
    let v = this.verdict(input);
    if (!v.ok && v.code === "auth-state-unknown" && this.opts.refresh) {
      if (await this.opts.refresh()) v = this.verdict(input);
    }
    if (!v.ok) return v.got !== undefined ? { ok: false, code: v.code, got: v.got } : { ok: false, code: v.code };
    const cmd = v.cmd;
    const effect = OP_ACK_OPS.has(cmd.op)
      ? () => this.acknowledgeUnknown(cmd)
      : cmd.op === EQUIVOCATION_ACK_OP
        ? () => this.acknowledgeEquivocation(cmd)
        : () => execute(cmd);
    const r = await runCommandOnce(this.store, cmd, v.spec, v.family, this.now(), effect, this.opts.reconcile ? { reconcile: this.opts.reconcile } : {});
    return r.ok ? { ok: true, op: cmd.op, alreadyDone: r.alreadyDone, state: r.state, outcome: r.outcome, ...(r.reason !== undefined ? { reason: r.reason } : {}) } : r;
  }

  /**
   * Start-up reconciliation (§29.4): for each family, every `unknown` operation the reconciler can answer is settled.
   * Returns how many were settled.
   */
  async reconcileUnknown(families: readonly string[]): Promise<number> {
    const reconcile = this.opts.reconcile;
    if (!reconcile) return 0;
    let n = 0;
    for (const family of families) {
      for (const u of await this.store.listUnknown(family, this.now())) {
        const r = await reconcile({ family, ...u }).catch(() => null);
        if (r && (await this.store.settleUnknown(family, u.opId, r.state, r.outcome, undefined, this.now()))) n++;
      }
    }
    return n;
  }

  /**
   * The effect of a verified `server.op-ack` (§29.4 R2): an operation whose outcome cannot be reconciled
   * (`server.power`) becomes `failed` with reason `acknowledged`, so the app can start a new intent. It is never
   * re-executed. Reached only through `submit`, so every acknowledgement is signed by an admin and audited.
   */
  private acknowledgeUnknown(cmd: Command): Promise<unknown> {
    return acknowledgeUnknownOp(this.store, cmd, this.now());
  }

  private acknowledgeEquivocation(cmd: Command): Promise<unknown> {
    if (!this.opts.acknowledgeEquivocation) return Promise.reject(new Error("equivocation-ack-unavailable"));
    return this.opts.acknowledgeEquivocation(cmd);
  }
}
