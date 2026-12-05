/**
 * `.com`'s gate for `flagship/command/v1` ops with target `com` (pq-suites.md §29.2): the same §29.3 refusal order as
 * the box (`verifyCommand` with no serverId; step 8 never runs here, `.com` judges on its own current head) and the
 * same operation-level execute-once rule (§29.4 R2) over a per-account store (D1 `command_nonces` + `command_ops`,
 * `D1CommandReplayStore`). A `com.op-ack` settles an `unknown` operation as `acknowledged` (never a re-run). The
 * account's head and record store come from the caller (P04 owns them); wiring each `.com` route onto the gate is P33.
 */
import {
  OP_ACK_OPS,
  acknowledgeUnknownOp,
  commandVerdict,
  runCommandOnce,
  type Command,
  type CommandContext,
  type CommandFreshness,
  type CommandHead,
  type CommandRefusal,
  type CommandReplayRefusal,
  type CommandReplayStore,
} from "@flagship/protocol";

export interface ComAccountCommandState {
  head: CommandHead;
  records: CommandContext["records"];
  freshness: (cmd: Command) => CommandFreshness;
}

export interface ComCommandGateDeps {
  /** The account's execute-once store (one per accountId). */
  store: (accountId: string) => CommandReplayStore;
  now: () => number;
}

export type ComCommandResult =
  | { ok: true; op: string; alreadyDone: boolean; state: "done" | "failed"; outcome: unknown; reason?: string }
  | { ok: false; code: CommandRefusal | CommandReplayRefusal; got?: string };

/**
 * Verifies `input` against `account` and runs `execute` at most once. `account` is the state of the account the
 * route resolved (by the URL, never by the command); `null` refuses every command (`auth-state-unknown`).
 */
export async function submitComCommand(
  deps: ComCommandGateDeps,
  account: ComAccountCommandState | null,
  input: unknown,
  execute: (cmd: Command) => Promise<unknown>,
): Promise<ComCommandResult> {
  if (!account) return { ok: false, code: "auth-state-unknown" };
  const now = deps.now();
  const v = commandVerdict(input, { head: account.head, records: account.records, serverId: null, now, freshness: account.freshness });
  if (!v.ok) return v.got !== undefined ? { ok: false, code: v.code, got: v.got } : { ok: false, code: v.code };
  const cmd = v.cmd;
  const store = deps.store(account.head.body.accountId);
  // §29.4 R2: `com.op-ack` is `.com`'s own acknowledgement of an `unknown` operation, never the route's effect.
  const effect = OP_ACK_OPS.has(cmd.op) ? () => acknowledgeUnknownOp(store, cmd, now) : () => execute(cmd);
  const r = await runCommandOnce(store, cmd, v.spec, v.family, now, effect);
  return r.ok ? { ok: true, op: cmd.op, alreadyDone: r.alreadyDone, state: r.state, outcome: r.outcome, ...(r.reason !== undefined ? { reason: r.reason } : {}) } : r;
}
