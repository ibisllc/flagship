/**
 * `.com`'s command lane to the boxes (pq-suites.md §29.2, §29.5 window D; q01-plan-v2 P29). An app that cannot reach a
 * box directly, or sends an order every server of the account must see (`server.order`, `server.self-delete`),
 * deposits the signed `flagship/command/v1` command here; each box reads its own and its account's commands and runs
 * them through its command gate, which verifies everything again and executes each operation at most once.
 *
 *   POST /api/accounts/:accountId/box-commands   { command, attachment? }   deposit (the command is its own auth)
 *   GET  /api/box-commands/:accountId/:serverId                              the box's read (public, revoke-tolerant)
 *
 * The deposit is checked on `.com`'s current head (§29.3 steps 1-7 and 9: the signer, its permission, the target,
 * the window), so `.com` keeps only commands a credential of the account could sign; it never runs step 8 or the
 * replay rule (the box does). The read is public: a command carries no secret (an attachment is sealed to the box) and
 * a box whose account was deleted, or that was revoked, must still find its `server.self-delete` or decommission.
 */
import { commandHash, commandVerdict, OPS, type Command } from "@flagship/protocol";
import type { BoxCommandStorage } from "@flagship/storage";
import type { ComAccountCommandState } from "./commandGate.js";
import type { HandlerResponseWithHeaders } from "./types.js";

/** At most this many pending commands per account (the oldest go first). */
export const BOX_COMMAND_CAP = 64;
const MAX_ATTACHMENT_HEX = 64 * 1024;
const ACCOUNT_RE = /^[0-9a-f]{32}$/;
const SID_RE = /^[0-9a-f]{64}$/;
const NO_STORE = { "cache-control": "no-store" };

export interface BoxCommandLaneDeps {
  commands: BoxCommandStorage;
  /** The account's head and records (`comAccountCommandState`), or null when it has none. */
  accountState: (accountId: string) => Promise<ComAccountCommandState | null>;
  now: () => number;
  /** Told after a `server.order` is kept, so `/pods` and the heartbeat reply can hand it on. */
  onServerOrder?: (accountId: string, command: Command) => Promise<void>;
  /** Told after a `server.decommission` is kept, with the target from the head: the eviction chain records it. */
  onDecommission?: (accountId: string, command: Command, server: { serverId: string; domain: string; stkEd: string }) => Promise<void>;
}

const refuse = (status: number, code: string, got?: string): HandlerResponseWithHeaders => ({
  status,
  body: { ok: false, code, ...(got !== undefined ? { got } : {}) },
  headers: NO_STORE,
});

export async function handlePostBoxCommand(deps: BoxCommandLaneDeps, accountId: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  const a = accountId.toLowerCase();
  if (!ACCOUNT_RE.test(a)) return refuse(400, "bad-encoding");
  const b = body as { command?: unknown; attachment?: unknown } | null;
  if (!b || typeof b !== "object" || !b.command || typeof b.command !== "object") return refuse(400, "bad-encoding");
  if (b.attachment !== undefined && (typeof b.attachment !== "string" || !/^(?:[0-9a-f]{2})*$/.test(b.attachment) || b.attachment.length > MAX_ATTACHMENT_HEX)) {
    return refuse(400, "bad-encoding");
  }
  const raw = b.command as { op?: unknown; serverId?: unknown };
  const spec = typeof raw.op === "string" && Object.prototype.hasOwnProperty.call(OPS, raw.op) ? OPS[raw.op] : undefined;
  if (!spec) return refuse(400, "unsupported-version", `op=${String(raw.op)}`);
  if (spec.target === "com") return refuse(400, "wrong-server");
  const state = await deps.accountState(a);
  if (!state) return refuse(404, "auth-state-unknown");
  // A server-target command must name one of the account's servers; an account-target one names `*`.
  const target = spec.target === "server" ? (typeof raw.serverId === "string" ? raw.serverId : "") : "*";
  if (spec.target === "server" && !state.head.body.servers?.some((s) => s.serverId === target)) return refuse(403, "wrong-server");
  const now = deps.now();
  const v = commandVerdict(b.command, {
    head: state.head,
    records: state.records,
    serverId: spec.target === "server" ? target : "deposit",
    now,
    // Step 8 is the box's: `.com` keeps the command and the box judges freshness on its own head.
    freshness: () => "fresh",
  });
  if (!v.ok) return refuse(v.code === "permission-denied" || v.code === "signer-unknown" || v.code === "bad-signature" ? 403 : 400, v.code, v.got);
  const cmd = v.cmd;
  await deps.commands.put(
    {
      accountId: a,
      serverId: target,
      commandHash: commandHash(cmd),
      op: cmd.op,
      bodyJson: JSON.stringify({ command: cmd, ...(typeof b.attachment === "string" ? { attachment: b.attachment } : {}) }),
      issuedAt: cmd.issuedAt,
      expiresAt: cmd.expiresAt,
    },
    now,
    BOX_COMMAND_CAP,
  );
  if (cmd.op === "server.order") await deps.onServerOrder?.(a, cmd);
  if (cmd.op === "server.decommission") {
    // `.com`'s head is the whole authorization state; the command view types only the ids.
    const servers = state.head.body.servers as ReadonlyArray<{ serverId: string; domain: string; stkEd: string }> | undefined;
    const s = servers?.find((x) => x.serverId === target);
    if (s) await deps.onDecommission?.(a, cmd, { serverId: s.serverId, domain: s.domain, stkEd: s.stkEd });
  }
  return { status: 200, body: { ok: true, expiresAt: cmd.expiresAt }, headers: NO_STORE };
}

export async function handleGetBoxCommands(deps: BoxCommandLaneDeps, accountId: string, serverId: string): Promise<HandlerResponseWithHeaders> {
  const a = accountId.toLowerCase();
  const s = serverId.toLowerCase();
  if (!ACCOUNT_RE.test(a) || !SID_RE.test(s)) return refuse(400, "bad-encoding");
  const rows = await deps.commands.forServer(a, s, deps.now());
  const commands: unknown[] = [];
  for (const r of rows) {
    try {
      commands.push(JSON.parse(r.bodyJson));
    } catch {
      /* a row we wrote ourselves; skip one that does not parse */
    }
  }
  return { status: 200, body: { commands }, headers: NO_STORE };
}

/** The newest kept `server.order` command of the account (for `/pods` and the heartbeat reply), or null. */
export async function newestServerOrderCommand(commands: BoxCommandStorage, accountId: string, now: number): Promise<Command | null> {
  const r = await commands.newest(accountId, "server.order", now);
  if (!r) return null;
  try {
    return (JSON.parse(r.bodyJson) as { command: Command }).command;
  } catch {
    return null;
  }
}
