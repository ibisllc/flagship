/**
 * Server-migration orchestration (docs/server-migration.md) — the `.com` lane
 * of the 8-phase state machine that moves a server to new hardware with the
 * SAME owner + SAME `<server>.<user>` name.
 *
 *   POST /api/server/:domain/migration                `server.migrate` command (deposited to the box lane, session recorded)
 *   GET  /api/server/:domain/migration                phase state (PUBLIC — both boxes + the phone poll it)
 *   GET  /api/server/:newBox/migration-assignment     the NEW box discovers its assignment (PUBLIC)
 *   POST /api/server/:domain/migration/attach         new box attaches itself (STK-signed)
 *   POST /api/server/:domain/migration/pre-seeded     new box reports restore complete (STK-signed)
 *   POST /api/server/:domain/migration/confirm-ready  `com.migration-control` command (confirm-ready)
 *   POST /api/server/:domain/migration/freeze         admin decommission deposit, session-validated (reuses the eviction lane)
 *   POST /api/server/:domain/migration/take-over      new box acks take-over (STK-signed) — the POINT OF NO RETURN
 *   POST /api/server/:domain/migration/abort          `com.migration-control` command (abort); rejected after take-over
 *
 * Invariants enforced HERE (server-side, not just client ordering):
 *   - wipe-only-after-takeover: the eviction's successor-confirm
 *     (`markNewAcked` — what the old box's wipe gate keys off) is set ONLY by
 *     the take-over handler, which itself requires the final-delta barrier
 *     (the eviction row's epochCompleteAt) to have been reported.
 *   - release-before-claim: freeze (which makes the old box release routing)
 *     must precede take-over (which rebinds the directory identity); a
 *     take-over ack in any earlier phase is rejected.
 *   - abort keeps the old box authoritative: abort deletes the un-honored
 *     eviction row (the old box never consumes a retracted order) and is
 *     REJECTED once take-over is recorded (the enforceable point of no
 *     return — after `markNewAcked` fires, `.com` cannot retract the old
 *     box's wipe confirm without racing its poll).
 *
 * Auth model: initiate / confirm-ready / abort are SENSITIVE (they retire,
 * wipe, and re-home a box) — owner mailbox-auth for the deposit + the Slice-D
 * master-admin gate (`authorizeSensitiveComOp`) for the order signature.
 * Attach / pre-seeded / take-over are box phase-acks, verified against the
 * new box's DIRECTORY-BOUND STK (registration is the authenticator; the box
 * itself never holds owner authority). The GETs are public: everything served
 * is admin-signed or non-secret phase state, and both boxes re-verify the
 * order under their config-pinned authority before acting.
 */

import {
  verifyServerMigrationAck,
  verifyServerMigrationAttach,
  type Command,
  type CommandReplayStore,
  type ServerMigrationAck,
  type ServerMigrationAttach,
} from "@flagship/protocol";
import type {
  AutoUnlockLeaseStorage,
  BoxSealedLeaseStorage,
  AuditEventStorage,
  ServerEvictionStorage,
  ServerMigrationRecord,
  ServerMigrationStorage,
  ServerStorage,
  UsernameStorage,
} from "@flagship/storage";
import { HEX64, hexToBytes } from "./hex.js";
import { submitComCommand, type ComAccountCommandState } from "./commandGate.js";
import { recordAuditEvent } from "./auditEvents.js";
import { conflict, forbidden, malformed, notFound, ok, type HandlerResponse } from "./types.js";

/** What the migration routes need of the account's authorization state and the box command lane (Q01 P29c). */
export interface MigrationAccount {
  /** The account of the host's owner, or null. */
  accountIdOf: (host: string) => Promise<string | null>;
  /** `.com`'s own head and records for the account (the commands are judged on it), or null. */
  state: (accountId: string) => Promise<ComAccountCommandState | null>;
  replay: (accountId: string) => CommandReplayStore;
  /** The box command lane's deposit (`handlePostBoxCommand`): checks the signer on `.com`'s head and keeps the command. */
  deposit: (body: unknown) => Promise<HandlerResponse>;
}

export interface ServerMigrationDeps {
  servers: ServerStorage;
  usernames: UsernameStorage;
  serverMigrations: ServerMigrationStorage;
  serverEvictions: ServerEvictionStorage;
  /** The account's state and the lane: the owner's commands are the authority, never a mailbox session. */
  account: MigrationAccount;
  /** At take-over the OLD box's boot-unlock leases are torn down (it can no
   *  longer unlock by lease). Optional: absent ⇒ the directory rebind alone gates it. */
  autoUnlockLeases?: AutoUnlockLeaseStorage;
  boxSealedLeases?: BoxSealedLeaseStorage;
  /** Account activity rows for started / taken-over / aborted. */
  auditEvents?: AuditEventStorage;
  now?: () => number;
}

async function auditMigration(
  deps: ServerMigrationDeps,
  username: string,
  eventKind: "server-migration-started" | "server-migration-taken-over" | "server-migration-aborted",
  detail: string,
  postedAt: number,
): Promise<void> {
  if (!deps.auditEvents) return;
  try {
    await recordAuditEvent({ auditEvents: deps.auditEvents }, { username, eventKind, detail, devicePrefix: "", postedAt });
  } catch {
    // The feed never undoes a migration step.
  }
}

/** Drop every boot-unlock lease for the host. Best-effort per lease. */
async function revokeHostLeases(deps: ServerMigrationDeps, host: string, now: number): Promise<void> {
  for (const store of [deps.autoUnlockLeases, deps.boxSealedLeases]) {
    if (!store) continue;
    try {
      for (const l of await store.list(host, now)) {
        try {
          await store.revoke(host, l.leaseId);
        } catch {
          /* swallow — the directory rebind is the gate; this is hardening */
        }
      }
    } catch {
      /* swallow */
    }
  }
}

const HEX_NONCE = /^[0-9a-f]{64}$/; // 32 bytes hex
const HEX_SIG = /^[0-9a-f]{128}$/; // 64 bytes hex
/** Box phase-acks must be fresh — same window as the peer-backup lane. */
const ACK_FRESHNESS_MS = 10 * 60_000;

/** Non-terminal phases — a new initiate is refused while one is live. */
const ACTIVE_PHASES: ReadonlySet<string> = new Set([
  "initiated",
  "provisioned",
  "pre-seeded",
  "ready",
  "freezing",
]);

// ──────────────────────────────────────────────────────────────────────
// 1. POST /api/server/:domain/migration  (admin-signed initiate)
// ──────────────────────────────────────────────────────────────────────

/** The head's `servers` entries (the view the gate types only by id). */
type HeadServer = { serverId: string; domain: string; stkEd: string };
const headServers = (st: ComAccountCommandState): readonly HeadServer[] => (st.head.body.servers as readonly HeadServer[] | undefined) ?? [];

/**
 * Starts a migration: the owner's `server.migrate` command (pq-suites.md §29.5, Q01 P29c) for the migrating server, naming
 * a target the account's state already lists (it joined through the normal add-a-server flow). `.com` checks the signer on
 * its own head and keeps the command in the box command lane, where the old box reads and runs it (it pauses its apps and
 * makes the move's backup) and the new box checks it again before it acts (`.com` is never a trust anchor). The session
 * is `.com`'s own record of the move; its `orderJson` is the command.
 */
export async function handlePostMigrationStart(
  deps: ServerMigrationDeps,
  host: string,
  body: unknown,
): Promise<HandlerResponse> {
  const now = (deps.now ?? (() => Date.now()))();
  const reg = await deps.servers.get(host);
  if (!reg) return notFound("unknown server");
  const command = (body as { command?: unknown } | null)?.command as Partial<Command> | undefined;
  if (!command || typeof command !== "object" || command.op !== "server.migrate") return malformed("send the server.migrate command");
  const accountId = await deps.account.accountIdOf(host);
  if (!accountId || command.accountId !== accountId) return forbidden("server belongs to a different account");
  const state = await deps.account.state(accountId);
  if (!state) return notFound("the account has no authorization state");
  const servers = headServers(state);
  const old = servers.find((x) => x.domain === host.toLowerCase());
  const target = servers.find((x) => x.serverId === (command.payload as { target?: unknown } | undefined)?.target);
  if (!old || command.serverId !== old.serverId) return forbidden("the command does not name this server");
  if (!target || target.serverId === old.serverId) return forbidden("the target is not another server of this account");
  // The command binds to the CURRENT live instance: the head's key for this name is the registered one.
  if (old.stkEd.toLowerCase() !== reg.identityPubKeyHex.toLowerCase()) {
    return conflict("the account state names another key for this server than the one that is registered");
  }
  const newReg = await deps.servers.get(target.domain);
  if (!newReg || newReg.revokedAt || newReg.username.toLowerCase() !== reg.username.toLowerCase()) {
    return forbidden("the target is not a running server of this account");
  }

  const existing = await deps.serverMigrations.getSession(host.toLowerCase());
  if (existing && ACTIVE_PHASES.has(existing.phase)) {
    // Idempotent re-deposit of the SAME command is fine; a different one must abort the live session first.
    const same = safeOrderNonce(existing.orderJson) === String(command.nonce).toLowerCase();
    if (!same) return conflict("a migration is already in progress for this server");
    return ok({ ok: true, phase: existing.phase });
  }

  const dep = await deps.account.deposit({ command });
  if (dep.status !== 200) return dep;
  await deps.serverMigrations.putSession({
    serverDomain: host.toLowerCase(),
    username: reg.username.toLowerCase(),
    oldStkPubHex: old.stkEd.toLowerCase(),
    orderJson: JSON.stringify(command),
    orderSignatureHex: String(command.sig?.ed ?? "").toLowerCase(),
    // A migration always wipes the old box once the new one took over (invariant 1: never before).
    disposition: "wipe-after-handoff",
    phase: "initiated",
    initiatedAt: now,
    newServerDomain: target.domain.toLowerCase(),
    newStkPubHex: null,
    attachedAt: null,
    preSeededAt: null,
    readyAt: null,
    freezeAt: null,
    takenOverAt: null,
    abortedAt: null,
  });
  await auditMigration(
    deps,
    reg.username,
    "server-migration-started",
    `Started moving ${host.toLowerCase()} to ${target.domain.toLowerCase()}.`,
    now,
  );
  return ok({ ok: true, phase: "initiated" });
}

function safeOrderNonce(orderJson: string): string | null {
  try {
    const n = (JSON.parse(orderJson) as { nonce?: unknown }).nonce;
    return typeof n === "string" ? n.toLowerCase() : null;
  } catch {
    return null;
  }
}

// ──────────────────────────────────────────────────────────────────────
// 2. GET phase state (both boxes + the phone) + the new box's assignment
// ──────────────────────────────────────────────────────────────────────

async function sessionStatusBody(
  deps: ServerMigrationDeps,
  s: ServerMigrationRecord,
): Promise<Record<string, unknown>> {
  // The final-delta barrier lives on the EVICTION row (the freeze phase reuses
  // the decommission lane); join it live rather than duplicating state.
  const ev = await deps.serverEvictions.getEviction(s.serverDomain, s.oldStkPubHex);
  const finalDeltaAt = ev?.epochCompleteAt ?? null;
  const oldClosedOutAt = ev?.oldAckedAt ?? null;
  return {
    serverDomain: s.serverDomain,
    phase: s.phase,
    orderJson: s.orderJson,
    orderSignatureHex: s.orderSignatureHex,
    disposition: s.disposition,
    oldStkPubHex: s.oldStkPubHex,
    newServerDomain: s.newServerDomain,
    newStkPubHex: s.newStkPubHex,
    initiatedAt: s.initiatedAt,
    attachedAt: s.attachedAt,
    preSeededAt: s.preSeededAt,
    readyAt: s.readyAt,
    freezeAt: s.freezeAt,
    finalDeltaAt,
    takenOverAt: s.takenOverAt,
    abortedAt: s.abortedAt,
    oldClosedOutAt,
    // "done" is derived: the new box took over AND the old box closed out.
    done: s.phase === "taken-over" && oldClosedOutAt != null,
  };
}

export async function handleGetMigration(
  deps: ServerMigrationDeps,
  host: string,
): Promise<HandlerResponse> {
  const s = await deps.serverMigrations.getSession(host.toLowerCase());
  if (!s) return notFound("no migration session");
  return ok(await sessionStatusBody(deps, s));
}

/**
 * The NEW box's discovery read: keyed by ITS OWN registered pod FQDN, returns
 * the account's migration session it should serve — either one already
 * attached to it, or an unattached `initiated` session awaiting a new box.
 */
/** The migration session that names `me` as its new box, if any. */
export function findMigrationAssignment<
  S extends { serverDomain: string; phase: string; newServerDomain: string | null },
>(sessions: readonly S[], me: string): S | undefined {
  // The session names its target when it starts (the target is already in the account's state), so no box can claim one.
  return sessions.find((s) => s.serverDomain !== me && s.phase !== "aborted" && s.newServerDomain === me);
}

export async function handleGetMigrationAssignment(
  deps: ServerMigrationDeps,
  newBoxDomain: string,
): Promise<HandlerResponse> {
  const me = newBoxDomain.toLowerCase();
  const reg = await deps.servers.get(me);
  if (!reg) return notFound("unknown server");
  const sessions = await deps.serverMigrations.listForUser(reg.username);
  const mine = findMigrationAssignment(sessions, me);
  if (!mine) return notFound("no migration assignment");
  return ok(await sessionStatusBody(deps, mine));
}

// ──────────────────────────────────────────────────────────────────────
// 3. POST .../migration/attach  (new box, STK-signed)
// ──────────────────────────────────────────────────────────────────────

export async function handlePostMigrationAttach(
  deps: ServerMigrationDeps,
  host: string,
  body: unknown,
): Promise<HandlerResponse> {
  const now = (deps.now ?? (() => Date.now()))();
  const b = body as { attach?: Record<string, unknown>; signatureHex?: unknown };
  const a = b?.attach ?? {};
  if (
    typeof a.serverDomain !== "string" ||
    typeof a.newServerDomain !== "string" ||
    typeof a.newStkPubHex !== "string" ||
    typeof a.issuedAt !== "number" ||
    typeof b?.signatureHex !== "string" ||
    !HEX_SIG.test(b.signatureHex.toLowerCase())
  ) {
    return malformed("malformed attach");
  }
  if (!HEX64.test(a.newStkPubHex.toLowerCase())) {
    return malformed("newStkPubHex must be 32 bytes hex");
  }
  if (a.serverDomain.toLowerCase() !== host.toLowerCase()) {
    return forbidden("attach serverDomain does not match the domain");
  }
  if (Math.abs(now - a.issuedAt) > ACK_FRESHNESS_MS) {
    return forbidden("stale attach");
  }

  const session = await deps.serverMigrations.getSession(host.toLowerCase());
  if (!session) return notFound("no migration session");
  if (session.phase === "aborted") return conflict("migration aborted");

  const newDomain = a.newServerDomain.toLowerCase();
  if (newDomain === host.toLowerCase()) {
    return forbidden("the new box cannot be the migrating server itself");
  }
  if (session.newServerDomain && session.newServerDomain !== newDomain) {
    return forbidden("this migration names another server as its target");
  }
  const newReg = await deps.servers.get(newDomain);
  if (!newReg) return notFound("new box is not a registered server");
  if (newReg.revokedAt) return forbidden("new box registration is revoked");
  if (newReg.username.toLowerCase() !== session.username) {
    return forbidden("new box belongs to a different account");
  }
  // The claimed STK must BE the new pod's directory-bound identity — the
  // registration is the authenticator, never the body's own word.
  if (newReg.identityPubKeyHex.toLowerCase() !== a.newStkPubHex.toLowerCase()) {
    return forbidden("newStkPubHex is not the registered identity of newServerDomain");
  }

  const attach: ServerMigrationAttach = {
    serverDomain: a.serverDomain,
    newServerDomain: a.newServerDomain,
    newStkPubHex: a.newStkPubHex,
    issuedAt: a.issuedAt,
  };
  let sigOk = false;
  try {
    sigOk = verifyServerMigrationAttach(
      attach,
      hexToBytes(b.signatureHex),
      hexToBytes(newReg.identityPubKeyHex),
    );
  } catch {
    sigOk = false;
  }
  if (!sigOk) return forbidden("invalid attach signature");

  if (session.phase !== "initiated") {
    // Idempotent re-attach by the SAME box is fine; a second box is not.
    if (session.newStkPubHex === a.newStkPubHex.toLowerCase()) {
      return ok({ ok: true, phase: session.phase });
    }
    return conflict("a different box is already attached");
  }
  await deps.serverMigrations.attachNewBox(
    host.toLowerCase(),
    newDomain,
    a.newStkPubHex.toLowerCase(),
    now,
  );
  return ok({ ok: true, phase: "provisioned" });
}

// ──────────────────────────────────────────────────────────────────────
// 4. POST .../migration/pre-seeded + .../migration/take-over  (new box acks)
// ──────────────────────────────────────────────────────────────────────

async function verifyNewBoxAck(
  deps: ServerMigrationDeps,
  host: string,
  body: unknown,
  expectedPhase: "pre-seeded" | "take-over",
): Promise<
  | { ok: true; session: ServerMigrationRecord }
  | { ok: false; response: HandlerResponse }
> {
  const now = (deps.now ?? (() => Date.now()))();
  const b = body as { ack?: Record<string, unknown>; signatureHex?: unknown };
  const a = b?.ack ?? {};
  if (
    typeof a.serverDomain !== "string" ||
    typeof a.stkPubHex !== "string" ||
    a.phase !== expectedPhase ||
    typeof a.issuedAt !== "number" ||
    typeof b?.signatureHex !== "string" ||
    !HEX_SIG.test(b.signatureHex.toLowerCase())
  ) {
    return { ok: false, response: malformed("malformed ack") };
  }
  if (a.serverDomain.toLowerCase() !== host.toLowerCase()) {
    return { ok: false, response: forbidden("ack serverDomain does not match the domain") };
  }
  if (Math.abs(now - a.issuedAt) > ACK_FRESHNESS_MS) {
    return { ok: false, response: forbidden("stale ack") };
  }
  const session = await deps.serverMigrations.getSession(host.toLowerCase());
  if (!session) return { ok: false, response: notFound("no migration session") };
  if (session.phase === "aborted") return { ok: false, response: conflict("migration aborted") };
  if (!session.newStkPubHex) {
    return { ok: false, response: conflict("no box attached to this migration") };
  }
  if (a.stkPubHex.toLowerCase() !== session.newStkPubHex) {
    return { ok: false, response: forbidden("ack is not from the attached box") };
  }
  const ack: ServerMigrationAck = {
    serverDomain: a.serverDomain,
    stkPubHex: a.stkPubHex,
    phase: expectedPhase,
    issuedAt: a.issuedAt,
  };
  let sigOk = false;
  try {
    sigOk = verifyServerMigrationAck(
      ack,
      hexToBytes(b.signatureHex),
      hexToBytes(session.newStkPubHex),
    );
  } catch {
    sigOk = false;
  }
  if (!sigOk) return { ok: false, response: forbidden("invalid ack signature") };
  return { ok: true, session };
}

export async function handlePostMigrationPreSeeded(
  deps: ServerMigrationDeps,
  host: string,
  body: unknown,
): Promise<HandlerResponse> {
  const now = (deps.now ?? (() => Date.now()))();
  const v = await verifyNewBoxAck(deps, host, body, "pre-seeded");
  if (!v.ok) return v.response;
  const { session } = v;
  if (session.phase === "provisioned") {
    await deps.serverMigrations.markPreSeeded(host.toLowerCase(), now);
    return ok({ ok: true, phase: "pre-seeded" });
  }
  // Already recorded (or the phone has advanced the machine further) — never
  // downgrade the phase on a re-poll.
  return ok({ ok: true, phase: session.phase, alreadyRecorded: true });
}

export async function handlePostMigrationTakeOver(
  deps: ServerMigrationDeps,
  host: string,
  body: unknown,
): Promise<HandlerResponse> {
  const now = (deps.now ?? (() => Date.now()))();
  const v = await verifyNewBoxAck(deps, host, body, "take-over");
  if (!v.ok) return v.response;
  const { session } = v;

  if (session.phase === "taken-over") {
    return ok({ ok: true, phase: "taken-over", alreadyRecorded: true });
  }
  // release-before-claim: take-over is legal ONLY out of the freeze phase (the
  // old box has been ordered to flush + release routing).
  if (session.phase !== "freezing") {
    return conflict("take-over requires the freeze phase");
  }
  // no-data-loss: the final delta MUST have been flushed (the old box's §9
  // epoch-complete report on the eviction row) before the name moves.
  const ev = await deps.serverEvictions.getEviction(host.toLowerCase(), session.oldStkPubHex);
  if (!ev || ev.epochCompleteAt == null) {
    return conflict("final delta not flushed yet");
  }

  // Effect order matters:
  //  1. rebind the directory identity (the new box IS <server>.<user> now —
  //     heartbeats / DNS-01 / mailbox / hub HELLO authenticate as it);
  //  2. record the phase;
  //  3. LAST, set the eviction successor-confirm — the old box's wipe gate
  //     only opens once the rebind is durable (a crash in between retries
  //     idempotently and never leaves the wipe authorized without a rebind).
  await deps.servers.put({
    serverDomain: host.toLowerCase(),
    username: session.username,
    identityPubKeyHex: session.newStkPubHex!,
    registeredAt: now,
  });
  await deps.serverMigrations.markTakenOver(host.toLowerCase(), now);
  // Brick the old box: its STK no longer matches the directory (so the unlock
  // relay, lease path and hub all refuse it), and its boot-unlock leases are
  // torn down so a stale lease can't release the disk key either. Done BEFORE
  // the successor-confirm so the wipe gate never opens ahead of the brick.
  await revokeHostLeases(deps, host.toLowerCase(), now);
  await deps.serverEvictions.markNewAcked(host.toLowerCase(), now);
  await auditMigration(
    deps,
    session.username,
    "server-migration-taken-over",
    `${host.toLowerCase()} moved to a new machine / VM; the old server is retired${session.disposition === "wipe-after-handoff" ? " and being wiped" : " (data kept)"}.`,
    now,
  );
  return ok({ ok: true, phase: "taken-over" });
}

// ──────────────────────────────────────────────────────────────────────
// 5. POST .../migration/confirm-ready + .../migration/abort  (admin-signed)
// ──────────────────────────────────────────────────────────────────────

/**
 * The two admin controls are `com.migration-control` commands (pq-suites.md §29.5): judged on `.com`'s own head like every
 * `com` op, executed once (§29.4), and aimed at one server of the account, the migrating one.
 */
async function runControl(
  deps: ServerMigrationDeps,
  host: string,
  body: unknown,
  action: "confirm-ready" | "abort",
  apply: (cmd: Command, username: string) => Promise<HandlerResponse>,
): Promise<HandlerResponse> {
  const now = (deps.now ?? (() => Date.now()))();
  const reg = await deps.servers.get(host);
  if (!reg) return notFound("unknown server");
  const command = (body as { command?: unknown } | null)?.command as Partial<Command> | undefined;
  if (!command || typeof command !== "object" || command.op !== "com.migration-control") return malformed("send the com.migration-control command");
  const accountId = await deps.account.accountIdOf(host);
  if (!accountId || command.accountId !== accountId) return forbidden("server belongs to a different account");
  const state = await deps.account.state(accountId);
  if (!state) return notFound("the account has no authorization state");
  const me = headServers(state).find((x) => x.domain === host.toLowerCase());
  const pl = command.payload as { server?: unknown; action?: unknown } | undefined;
  if (!me || pl?.server !== me.serverId || pl?.action !== action) return forbidden("the command is for another server or another step");
  let reply: HandlerResponse | null = null;
  const r = await submitComCommand({ store: deps.account.replay, now: () => now }, state, command, async (cmd) => {
    reply = await apply(cmd, reg.username.toLowerCase());
    return { status: reply.status };
  });
  if (!r.ok) return forbidden(`the command was refused (${r.code})`);
  // An operation that already ran answers what it answered: the session now says where it stands.
  if (reply) return reply;
  const s = await deps.serverMigrations.getSession(host.toLowerCase());
  return s ? ok({ ok: true, phase: s.phase, alreadyRecorded: true }) : notFound("no migration session");
}

export async function handlePostMigrationConfirmReady(
  deps: ServerMigrationDeps,
  host: string,
  body: unknown,
): Promise<HandlerResponse> {
  const now = (deps.now ?? (() => Date.now()))();
  return runControl(deps, host, body, "confirm-ready", async () => {
    const session = await deps.serverMigrations.getSession(host.toLowerCase());
    if (!session) return notFound("no migration session");
    if (session.phase === "ready") return ok({ ok: true, phase: "ready", alreadyRecorded: true });
    if (session.phase !== "pre-seeded") return conflict("confirm-ready requires a pre-seeded migration");
    await deps.serverMigrations.markReady(host.toLowerCase(), now);
    return ok({ ok: true, phase: "ready" });
  });
}

export async function handlePostMigrationAbort(
  deps: ServerMigrationDeps,
  host: string,
  body: unknown,
): Promise<HandlerResponse> {
  const now = (deps.now ?? (() => Date.now()))();
  return runControl(deps, host, body, "abort", async (_cmd, username) => {
    const session = await deps.serverMigrations.getSession(host.toLowerCase());
    if (!session) return notFound("no migration session");
    if (session.phase === "aborted") return ok({ ok: true, phase: "aborted", alreadyRecorded: true });
    // The POINT OF NO RETURN: once take-over is recorded the directory is rebound and the old box's wipe confirm is
    // already visible. Everything earlier (including freezing) aborts cleanly: the old box stays authoritative.
    if (session.phase === "taken-over") return conflict("migration already took over — past the point of no return");
    await deps.serverMigrations.markAborted(host.toLowerCase(), now);
    await auditMigration(deps, username, "server-migration-aborted", `Moving ${host.toLowerCase()} to a new machine / VM was cancelled.`, now);
    // Neutralize a deposited-but-unconsumed decommission order so the old box never learns of a retracted eviction.
    try {
      await deps.serverEvictions.deleteEviction(host.toLowerCase(), session.oldStkPubHex);
    } catch {
      // best-effort — the wipe gate still can't open (no successor confirm).
    }
    return ok({ ok: true, phase: "aborted" });
  });
}

// ──────────────────────────────────────────────────────────────────────
// 6. POST .../migration/freeze — admin decommission deposit, session-validated
// ──────────────────────────────────────────────────────────────────────

/**
 * Phase 5. The body carries the owner's `server.decommission` command v1 (`{ command }`, mode `after-migrate`;
 * Q01 P29) for the migrating instance; this handler checks it names that instance, then hands it to the box command
 * lane (`deposit`, which checks the signer on `.com`'s head and records the eviction) and stamps the freeze phase on
 * success. The old box verifies the command itself.
 */
export async function handlePostMigrationFreeze(
  deps: ServerMigrationDeps,
  host: string,
  body: unknown,
): Promise<HandlerResponse> {
  const now = (deps.now ?? (() => Date.now()))();
  const session = await deps.serverMigrations.getSession(host.toLowerCase());
  if (!session) return notFound("no migration session");
  if (session.phase === "aborted") return conflict("migration aborted");
  if (session.phase !== "ready" && session.phase !== "freezing") {
    return conflict("freeze requires a ready migration");
  }
  const c = (body as { command?: { op?: unknown; serverId?: unknown; payload?: { mode?: unknown } } } | null)?.command;
  if (!c || c.op !== "server.decommission" || c.payload?.mode !== "after-migrate") {
    return conflict("migration freeze requires the after-migrate decommission command");
  }
  const accountId = await deps.account.accountIdOf(host);
  const state = accountId ? await deps.account.state(accountId) : null;
  const sid = state ? headServers(state).find((x) => x.domain === host.toLowerCase())?.serverId : undefined;
  if (!sid || c.serverId !== sid) {
    return conflict("decommission order does not target the migrating instance");
  }

  const res = await deps.account.deposit({ command: c });
  if (res.status !== 200) return res;

  if (session.phase !== "freezing") {
    await deps.serverMigrations.markFreeze(host.toLowerCase(), now);
  }
  return ok({ ok: true, phase: "freezing" });
}
