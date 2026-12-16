/**
 * Test stand-ins for the admin's access commands (Q01 P30). The box command gate verifies the signature, the
 * `admin` permission and the head receipt (its own suite, `commandGate.test.ts`); these helpers run an executor on a
 * well-formed command the way the gate would after a verdict of "ok", and map a refusal the executor raises to the HTTP
 * status the old routes answered, so the access suites keep asserting behaviour (stale, unknown target, unknown app).
 */
import type { Command } from "@flagship/protocol";
import { CommandEffectError, type CommandExecution } from "../../src/commandRoute.js";

export const ADMIN = "c".repeat(64);
export const SERVER_ID = "b".repeat(64);

let counter = 0;

export function fakeCommand(op: string, payload: Record<string, unknown>, issuedAt: number, over: Partial<Command> = {}): Command {
  counter++;
  return {
    v: 1,
    op,
    accountId: "a".repeat(32),
    serverId: SERVER_ID,
    signer: ADMIN,
    authVersion: 3,
    stateHash: "d".repeat(64),
    payload: { ...payload, opId: counter.toString(16).padStart(32, "0") },
    nonce: counter.toString(16).padStart(32, "f"),
    issuedAt,
    expiresAt: issuedAt + 600_000,
    sig: { cred: ADMIN, ed: "a".repeat(128), mldsa: "9".repeat(64) },
    ...over,
  } as Command;
}

const STATUS: Record<string, number> = { stale: 409, "target-refused": 422, "bad-target": 400, "no-such-app": 404 };

/** Runs `exec` and answers `{ status, body }` like the retired route did (`CommandEffectError.code` picks the status). */
export async function run(exec: (cmd: Command, beside: { attachment?: string }) => Promise<CommandExecution>, cmd: Command, beside: { attachment?: string } = {}): Promise<{ status: number; body: unknown }> {
  try {
    const x = await exec(cmd, beside);
    return { status: 200, body: x.outcome };
  } catch (e) {
    if (e instanceof CommandEffectError) return { status: STATUS[e.code] ?? 400, body: { code: e.code, error: e.message } };
    throw e;
  }
}

export const rankCommand = (ref: string, target: string, rank: string, issuedAt: number) => fakeCommand("members.rank", { ref, target, rank }, issuedAt);
export const modeCommand = (ref: string, mode: "open" | "members", issuedAt: number) => fakeCommand("members.access-mode", { ref, mode }, issuedAt);
export const removeCommand = (ref: string, target: string, issuedAt: number) => fakeCommand("members.remove", { ref, target }, issuedAt);
export const withdrawCommand = (ref: string, inviteId: string, issuedAt: number) => fakeCommand("members.invite-withdraw", { ref, inviteId }, issuedAt);
