/**
 * `.com`'s gate for `flagship/command/v1` ops with target `com` (pq-suites.md §29.2): the same §29.3 refusal order as
 * the box (`verifyCommand` with no serverId; step 8 never runs here, `.com` judges on its own current head) and the
 * same operation-level execute-once rule (§29.4 R2) over a per-account store (D1 `command_nonces` + `command_ops`,
 * `D1CommandReplayStore`). The account's head and record store come from the caller (P04 owns them); wiring each
 * `.com` route onto the gate is P33.
 */
import {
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
  const r = await runCommandOnce(deps.store(account.head.body.accountId), cmd, v.spec, v.family, now, () => execute(cmd));
  return r.ok ? { ok: true, op: cmd.op, alreadyDone: r.alreadyDone, state: r.state, outcome: r.outcome, ...(r.reason !== undefined ? { reason: r.reason } : {}) } : r;
}
