/**
 * `.com`'s authorization-state service (pq-suites.md §28, §32.3; Q01 P04). `.com` is one of the two stateful holders
 * of each account's chain: it verifies every hop on intake (P02's `verifyHop`), keeps the head and the record store,
 * stores and relays checkpoints (it holds no key that can sign one), runs its own §32.3 delay for a
 * `recovery-replace` and serves the head and checkpoints to its command gate (`submitComCommand`).
 *
 * Routes (apps/com): `GET /api/accounts/:id/auth-state` (the chain, read-token gated), `POST` (new hops),
 * `GET …/auth-state/head` (public: version and hash only), `GET`/`POST …/checkpoint`, `GET …/recovery-pending`
 * (read-token gated; boxes replay the cancel `.com` honoured), `POST …/recovery-cancel`.
 */
import {
  canCancelRecoveryIn,
  commandVerdict,
  freshness,
  holderCheck,
  parseCommand,
  parseHop,
  recordHash,
  recoveryStep,
  runCommandOnce,
  stateHash,
  verifyCheckpoint,
  verifyHop,
  type AuthHop,
  type AuthState,
  type Command,
  type CommandReplayStore,
  type CredentialRecord,
  type RecoveryPendingRecord,
} from "@flagship/protocol";
import type { AuthStateStorage, RecoveryPendingRow } from "@flagship/storage";
import type { ComAccountCommandState } from "./commandGate.js";
import { verifyRecoveryProof, type RecoveryProofRecipient } from "./recoveryProofV3.js";
import { ok, type HandlerResponseWithHeaders } from "./types.js";

export const ACCOUNT_ID_RE = /^[0-9a-f]{32}$/;
/** At most this many hops in one POST (a client catching `.com` up after offline admin changes). */
export const MAX_HOPS_PER_POST = 32;
/** Due recoveries applied per cron tick. */
export const RECOVERY_TICK_LIMIT = 25;

export type AuthStateEvent =
  | { kind: "recovery-started"; proposalHash: string; effectAt: number; retry: boolean }
  | { kind: "recovery-cancelled"; proposalHash: string }
  | { kind: "recovery-void"; proposalHash: string }
  | { kind: "recovery-effective"; proposalHash: string; version: number }
  | { kind: "auth-state-fork"; version: number };

export interface AuthStateServiceDeps {
  store: AuthStateStorage;
  /** The account's execute-once store (D1 `command_nonces`). */
  replay: (accountId: string) => CommandReplayStore;
  now?: () => number;
  /** Gym builds only: accept a recoveryDelaySec other than 259200 (§28.1). */
  gym?: boolean;
  /** `.com`'s rp3 secret (§32.2); unset ⇒ every `recovery-replace` is refused. */
  recoveryProofSecret?: string;
  /** The account's recovery recipients, for rp3 (the v4 record store, P12); unset ⇒ none. */
  recoveryRecipients?: (accountId: string) => Promise<readonly RecoveryProofRecipient[]>;
  /** Content-free pushes to the account's devices (start, cancel, effect, fork). Best effort. */
  notify?: (accountId: string, event: AuthStateEvent) => Promise<void>;
}

const NO_STORE = { "cache-control": "private, no-store" } as const;
const refuse = (status: number, code: string, got?: string): HandlerResponseWithHeaders => ({
  status,
  body: got === undefined ? { error: code, code } : { error: code, code, got },
  headers: { ...NO_STORE },
});
/** The status a refusal code answers with. */
function statusOf(code: string): number {
  switch (code) {
    case "auth-state-rollback":
    case "auth-state-fork":
    case "auth-state-chain":
    case "recovery-pending":
    case "recovery-not-pending":
    case "recovery-effective":
    case "recovery-not-cancellable":
    case "in-progress":
    case "outcome-unknown":
    case "replayed":
      return 409;
    case "auth-state-unknown":
      return 404;
    case "signature-missing":
    case "bad-signature":
    case "mixed-credential":
    case "signer-unknown":
    case "permission-denied":
    case "custody-below-policy":
    case "auth-state-signers":
    case "auth-state-stale":
      return 403;
    default:
      return 400;
  }
}
const refusal = (code: string, got?: string): HandlerResponseWithHeaders => refuse(statusOf(code), code, got);

const nowOf = (deps: { now?: () => number }): number => (deps.now ?? (() => Date.now()))();

/** The accepted head of `accountId` with the records its credentials name, or null for an account with no state. */
export async function loadAuthHead(store: AuthStateStorage, accountId: string): Promise<AuthState | null> {
  const [row, recs] = await Promise.all([store.head(accountId), store.records(accountId)]);
  if (!row) return null;
  const hop = JSON.parse(row.hopJson) as AuthHop;
  const records = new Map<string, CredentialRecord>();
  for (const c of hop.body.credentials) {
    const json = recs.get(c.recordHash);
    if (json === undefined) throw new Error(`auth-state: record ${c.recordHash} of ${accountId} v${row.version} missing`);
    records.set(c.recordHash, JSON.parse(json) as CredentialRecord);
  }
  return { body: hop.body, stateHash: row.stateHash, records };
}

/** Checkpoints stored for the account, newest first, as the wire objects. */
async function loadCheckpoints(store: AuthStateStorage, accountId: string): Promise<unknown[]> {
  return (await store.checkpoints(accountId)).map((c) => JSON.parse(c.checkpointJson) as unknown);
}

/** The head, records and §28.7 freshness the `.com` command gate (`submitComCommand`) needs; null without a state. */
export async function comAccountCommandState(deps: AuthStateServiceDeps, accountId: string): Promise<ComAccountCommandState | null> {
  const [head, cps] = await Promise.all([loadAuthHead(deps.store, accountId), loadCheckpoints(deps.store, accountId)]);
  if (!head) return null;
  return commandStateOf(deps, head, cps);
}

function commandStateOf(deps: AuthStateServiceDeps, head: AuthState, cps: unknown[]): ComAccountCommandState {
  const records: Record<string, { edPub: string; mldsaPub: string; uv?: string }> = {};
  for (const [h, r] of head.records) records[h] = { edPub: r.edPub, mldsaPub: r.mldsaPub, ...(r.uv !== undefined ? { uv: r.uv } : {}) };
  return {
    head: { body: head.body, stateHash: head.stateHash },
    records,
    freshness: (cmd: Command) => freshness(head, cps, nowOf(deps), { signer: cmd.signer, issuedAt: cmd.issuedAt }),
  };
}

/** A route's `:id`: the 32-hex accountId itself, else a username bound to one. */
export async function resolveAccountId(store: AuthStateStorage, id: string): Promise<string | null> {
  const v = id.toLowerCase();
  if (ACCOUNT_ID_RE.test(v) && (await store.usernameFor(v)) !== undefined) return v;
  return (await store.accountIdFor(v)) ?? null;
}

function newRecords(hop: AuthHop): Array<{ recordHash: string; recordJson: string }> {
  return hop.records.map((r) => ({ recordHash: recordHash(r), recordJson: JSON.stringify(r) }));
}

// ── account creation (§28.3 genesis) ──────────────────────────────────────

export type GenesisResult = { ok: true; accountId: string; stateHash: string } | { ok: false; code: string; got?: string };

/** Verifies a genesis hop (stateless, §28.3); nothing is stored. */
export function verifyGenesis(deps: Pick<AuthStateServiceDeps, "now" | "gym">, genesis: unknown): GenesisResult {
  const r = verifyHop(null, genesis, undefined, nowOf(deps), { gym: deps.gym === true });
  if (!r.ok) return r.got === undefined ? { ok: false, code: r.code } : { ok: false, code: r.code, got: r.got };
  return { ok: true, accountId: r.state.body.accountId, stateHash: r.state.stateHash };
}

/**
 * Binds `username` to the genesis's accountId and stores the genesis as the head. Run by account creation after
 * `verifyGenesis` and the name checks; false when the id or the name is already bound.
 */
export async function storeGenesis(deps: AuthStateServiceDeps, username: string, genesis: unknown): Promise<GenesisResult> {
  const v = verifyGenesis(deps, genesis);
  if (!v.ok) return v;
  const parsed = parseHop(genesis, { gym: deps.gym === true });
  if (!parsed.ok) return { ok: false, code: parsed.code };
  const now = nowOf(deps);
  if (!(await deps.store.bindAccount(v.accountId, username, now))) return { ok: false, code: "account-id-taken" };
  const stored = await deps.store.appendState(
    { accountId: v.accountId, version: 1, stateHash: v.stateHash, transition: "genesis", hopJson: JSON.stringify(parsed.hop), acceptedAt: now },
    newRecords(parsed.hop),
  );
  return stored ? v : { ok: false, code: "auth-state-fork" };
}

// ── reads ─────────────────────────────────────────────────────────────────

/** `GET …/auth-state/head`: public, version and hash only (a version counter reveals no credential). */
export async function handleGetAuthStateHead(deps: AuthStateServiceDeps, accountId: string): Promise<HandlerResponseWithHeaders> {
  const row = await deps.store.head(accountId);
  if (!row) return refusal("auth-state-unknown");
  const hop = JSON.parse(row.hopJson) as AuthHop;
  return ok({ accountId, version: row.version, stateHash: row.stateHash, issuedAt: hop.body.issuedAt }, { ...NO_STORE });
}

function pendingWire(p: RecoveryPendingRow): Record<string, unknown> {
  return {
    proposalHash: p.proposalHash,
    baseVersion: p.baseVersion,
    baseHash: p.baseHash,
    state: p.state,
    firstSeenAt: p.firstSeenAt,
    cancelBy: p.cancelBy,
    effectAt: p.effectAt,
    retry: p.retry,
    hop: JSON.parse(p.hopJson) as unknown,
    ...(p.cancelledAt !== null ? { cancelledAt: p.cancelledAt } : {}),
    ...(p.cancelJson ? { cancel: JSON.parse(p.cancelJson) as unknown } : {}),
  };
}

/**
 * `GET /api/accounts/:id/auth-state?after=<version>`: the hops above `after` (0 = from genesis), the stored
 * checkpoints and the pending recovery record (with the cancel `.com` honoured, for boxes to replay). The route gates
 * it on the account's read token.
 */
export async function handleGetAuthState(deps: AuthStateServiceDeps, accountId: string, afterRaw: string | null): Promise<HandlerResponseWithHeaders> {
  const after = afterRaw === null || afterRaw === "" ? 0 : Number(afterRaw);
  if (!Number.isSafeInteger(after) || after < 0) return refusal("bad-encoding");
  const [rows, cps, pending] = await Promise.all([
    deps.store.hopsAfter(accountId, after),
    loadCheckpoints(deps.store, accountId),
    deps.store.recoveryPending(accountId),
  ]);
  const head = await deps.store.head(accountId);
  if (!head) return refusal("auth-state-unknown");
  return ok(
    {
      accountId,
      head: { version: head.version, stateHash: head.stateHash },
      hops: rows.map((r) => JSON.parse(r.hopJson) as unknown),
      checkpoints: cps,
      ...(pending ? { recovery: pendingWire(pending) } : {}),
    },
    { ...NO_STORE },
  );
}

/**
 * `GET /api/accounts/:id/recovery-pending` (§32.3): `.com`'s recovery record, with the cancel command it honoured, which
 * a box verifies itself before recording the proposal cancelled. 404 `recovery-not-pending` when none was ever kept.
 */
export async function handleGetRecoveryPending(deps: AuthStateServiceDeps, accountId: string): Promise<HandlerResponseWithHeaders> {
  const pending = await deps.store.recoveryPending(accountId);
  if (!pending) return refuse(404, "recovery-not-pending");
  return ok({ accountId, ...pendingWire(pending) }, { ...NO_STORE });
}

/** `GET /api/accounts/:id/checkpoint`: the stored checkpoints, newest first (each verified on intake; holders re-verify). */
export async function handleGetCheckpoints(deps: AuthStateServiceDeps, accountId: string): Promise<HandlerResponseWithHeaders> {
  if (!(await deps.store.head(accountId))) return refusal("auth-state-unknown");
  return ok({ accountId, checkpoints: await loadCheckpoints(deps.store, accountId) }, { ...NO_STORE });
}

// ── hop intake (§28.3, §28.5, §32.3) ──────────────────────────────────────

interface IntakeBody {
  hops?: unknown;
}

/**
 * `POST /api/accounts/:id/auth-state` with `{ hops: [hop, …] }`, ascending from the head. Each hop is checked against
 * `.com`'s floor (an accepted hop again is a no-op, another hash at an accepted version is a fork, older is a
 * rollback), verified by §28.3, then: a `change` or `umk-rotate` becomes the head, except while a recovery is pending,
 * when only a signer passing `canCancelRecovery` is accepted (it voids a proposal that is not a retry; everything else
 * is `recovery-pending`); a `recovery-replace` needs a valid rp3 and an `issuedAt` within SKEW and starts `.com`'s
 * delay (202).
 */
export async function handlePostAuthState(deps: AuthStateServiceDeps, accountId: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  const hops = (body as IntakeBody | null)?.hops;
  if (!Array.isArray(hops) || hops.length === 0 || hops.length > MAX_HOPS_PER_POST) return refusal("bad-encoding");
  let pendingOut: Record<string, unknown> | undefined;
  for (const raw of hops) {
    const r = await intakeOne(deps, accountId, raw);
    if (!r.ok) return r.response;
    if (r.pending) pendingOut = r.pending;
  }
  const head = await deps.store.head(accountId);
  return {
    status: pendingOut ? 202 : 200,
    body: { ok: true, head: head ? { version: head.version, stateHash: head.stateHash } : null, ...(pendingOut ? { recovery: pendingOut } : {}) },
    headers: { ...NO_STORE },
  };
}

type IntakeResult = { ok: true; pending?: Record<string, unknown> } | { ok: false; response: HandlerResponseWithHeaders };

async function intakeOne(deps: AuthStateServiceDeps, accountId: string, raw: unknown): Promise<IntakeResult> {
  const now = nowOf(deps);
  const opts = { gym: deps.gym === true };
  const parsed = parseHop(raw, opts);
  if (!parsed.ok) return { ok: false, response: refusal(parsed.code, parsed.got) };
  const hop = parsed.hop;
  const head = await loadAuthHead(deps.store, accountId);
  if (!head) return { ok: false, response: refusal("auth-state-unknown") };
  const offered = { version: hop.body.version, stateHash: stateHash(hop.body) };
  const known = offered.version < head.body.version ? await deps.store.stateAt(accountId, offered.version) : undefined;
  const floor = holderCheck(
    { version: head.body.version, stateHash: head.stateHash },
    offered,
    known ? new Map([[known.version, known.stateHash]]) : undefined,
  );
  if (!floor.ok) {
    if (floor.code === "auth-state-fork") await notify(deps, accountId, { kind: "auth-state-fork", version: offered.version });
    return { ok: false, response: refusal(floor.code) };
  }
  if (floor.result === "same") return { ok: true };
  if (offered.version !== head.body.version + 1) return { ok: false, response: refusal("auth-state-chain") };
  const v = verifyHop(head, raw, head.records, now, opts);
  if (!v.ok) return { ok: false, response: refusal(v.code, v.got) };

  if (hop.body.transition === "recovery-replace") return await intakeRecovery(deps, accountId, head, hop, offered.stateHash, now);

  // §32.3: while a recovery is pending the state is frozen except for a qualified admin's change, which voids it.
  const pending = await deps.store.recoveryPending(accountId);
  const signer = hop.sigs.find((x) => x.role === "credential")?.cred;
  const step = recoveryStep(
    pending ? toRecord(pending) : null,
    head,
    { type: "hop", transition: hop.body.transition as "change" | "umk-rotate", qualified: signer !== undefined && canCancelRecoveryIn(head, signer, now) },
    now,
    "com",
  );
  if (!step.ok) return { ok: false, response: refusal(step.code) };

  const appended = await deps.store.appendState(
    { accountId, version: offered.version, stateHash: offered.stateHash, transition: hop.body.transition, hopJson: JSON.stringify(hop), acceptedAt: now },
    newRecords(hop),
  );
  if (!appended) return { ok: false, response: refusal("auth-state-chain") };
  if (pending?.state === "pending" && step.record?.state === "void") {
    await deps.store.putRecoveryPending({ ...pending, state: "void", updatedAt: now });
    await notify(deps, accountId, { kind: "recovery-void", proposalHash: pending.proposalHash });
  }
  return { ok: true };
}

function toRecord(row: RecoveryPendingRow): RecoveryPendingRecord {
  return {
    proposalHash: row.proposalHash,
    baseVersion: row.baseVersion,
    baseHash: row.baseHash,
    hop: JSON.parse(row.hopJson) as AuthHop,
    firstSeenAt: row.firstSeenAt,
    cancelBy: row.cancelBy,
    effectAt: row.effectAt,
    retry: row.retry,
    state: row.state,
    ...(row.cancelledAt !== null ? { cancelledAt: row.cancelledAt } : {}),
  };
}

async function intakeRecovery(
  deps: AuthStateServiceDeps,
  accountId: string,
  head: AuthState,
  hop: AuthHop,
  proposalHash: string,
  now: number,
): Promise<IntakeResult> {
  if (!deps.recoveryProofSecret || !deps.recoveryRecipients) return { ok: false, response: refusal("signature-missing") };
  if (!hop.rp3) return { ok: false, response: refusal("signature-missing") };
  const recipients = await deps.recoveryRecipients(accountId);
  if (!(await verifyRecoveryProof(deps.recoveryProofSecret, hop.rp3, accountId, proposalHash, recipients, now))) {
    return { ok: false, response: refusal("bad-signature") };
  }
  const row = await deps.store.recoveryPending(accountId);
  const step = recoveryStep(row ? toRecord(row) : null, head, { type: "proposal", hop }, now, "com");
  if (!step.ok) return { ok: false, response: refusal(step.code) };
  const rec = step.record!;
  if (row?.state === "pending" && row.proposalHash === rec.proposalHash) return { ok: true, pending: pendingWire(row) };
  const next: RecoveryPendingRow = {
    accountId,
    proposalHash: rec.proposalHash,
    baseVersion: rec.baseVersion,
    baseHash: rec.baseHash,
    hopJson: JSON.stringify(hop),
    firstSeenAt: rec.firstSeenAt,
    cancelBy: rec.cancelBy,
    effectAt: rec.effectAt,
    retry: rec.retry,
    state: "pending",
    cancelJson: null,
    cancelledAt: null,
    updatedAt: now,
  };
  await deps.store.putRecoveryPending(next);
  await notify(deps, accountId, { kind: "recovery-started", proposalHash: next.proposalHash, effectAt: next.effectAt, retry: next.retry });
  return { ok: true, pending: pendingWire(next) };
}

/**
 * The cron half of §32.3: every pending proposal whose delay ran out becomes `.com`'s head, if it still continues
 * the head (a hop accepted since voided it already; a base that moved anyway marks it void).
 */
export async function runRecoveryTick(deps: AuthStateServiceDeps, limit = RECOVERY_TICK_LIMIT): Promise<{ applied: number; voided: number }> {
  const now = nowOf(deps);
  let applied = 0;
  let voided = 0;
  for (const row of await deps.store.dueRecoveries(now, limit)) {
    const head = await loadAuthHead(deps.store, row.accountId);
    if (!head) continue;
    const step = recoveryStep(toRecord(row), head, { type: "tick" }, now, "com");
    if (!step.ok || !step.accept) continue;
    const v = verifyHop(head, step.accept, head.records, now, { gym: deps.gym === true });
    const appended = v.ok
      ? await deps.store.appendState(
          {
            accountId: row.accountId,
            version: v.state.body.version,
            stateHash: v.state.stateHash,
            transition: "recovery-replace",
            hopJson: row.hopJson,
            acceptedAt: now,
          },
          newRecords(step.accept),
        )
      : false;
    if (!appended) {
      await deps.store.putRecoveryPending({ ...row, state: "void", updatedAt: now });
      voided++;
      continue;
    }
    await deps.store.putRecoveryPending({ ...row, state: "effective", updatedAt: now });
    await notify(deps, row.accountId, { kind: "recovery-effective", proposalHash: row.proposalHash, version: v.ok ? v.state.body.version : 0 });
    applied++;
  }
  return { applied, voided };
}

// ── recovery cancel (§32.3, owner decision O-12) ──────────────────────────

/**
 * `POST /api/accounts/:id/recovery-cancel` with a `recovery.cancel` command (§29.5, target `com`, window R). Only `.com`
 * decides a cancel: the command passes §29.3 with its signer rule `canCancelRecovery` (`admin`, custody `hardware` or
 * `hardware-wrapped`, record `uv: per-use`; anything else `permission-denied`), the record is pending and not a retry,
 * and `cmd.issuedAt < cancelBy`. The cancel runs once (§29.4); `.com` keeps the command so boxes can verify and replay it.
 */
export async function handleRecoveryCancel(deps: AuthStateServiceDeps, accountId: string, input: unknown): Promise<HandlerResponseWithHeaders> {
  const now = nowOf(deps);
  const parsed = parseCommand(input);
  if (!parsed.ok) return refusal(parsed.code, parsed.got);
  if (parsed.cmd.op !== "recovery.cancel") return refusal("unsupported-version", parsed.cmd.op);
  const [head, cps] = await Promise.all([loadAuthHead(deps.store, accountId), loadCheckpoints(deps.store, accountId)]);
  if (!head) return refusal("auth-state-unknown");
  const state = commandStateOf(deps, head, cps);
  const v = commandVerdict(input, { head: state.head, records: state.records, serverId: null, now, freshness: state.freshness });
  if (!v.ok) return refusal(v.code, v.got);
  const cmd = v.cmd;
  const proposalHash = cmd.payload.proposalHash as string;
  const qualified = canCancelRecoveryIn(head, cmd.signer, now);
  // The checks run inside the execute-once step, so a repeated identical command gets the first answer back.
  const r = await runCommandOnce(deps.replay(accountId), cmd, v.spec, v.family, now, async () => {
    const row = await deps.store.recoveryPending(accountId);
    const step = recoveryStep(row ? toRecord(row) : null, head, { type: "cancel", proposalHash, issuedAt: cmd.issuedAt, qualified }, now, "com");
    if (!step.ok) return { refused: step.code };
    await deps.store.putRecoveryPending({ ...row!, state: "cancelled", cancelJson: JSON.stringify(input), cancelledAt: cmd.issuedAt, updatedAt: now });
    await notify(deps, accountId, { kind: "recovery-cancelled", proposalHash });
    return { state: "cancelled", proposalHash };
  });
  if (!r.ok) return refusal(r.code);
  const refused = (r.outcome as { refused?: string } | null)?.refused;
  if (refused) return refusal(refused);
  return ok({ ok: true, alreadyDone: r.alreadyDone, outcome: r.outcome }, { ...NO_STORE });
}

// ── checkpoints (§28.7) ───────────────────────────────────────────────────

/**
 * `POST /api/accounts/:id/checkpoint`: a checkpoint is kept only when it verifies against `.com`'s head (signed by a
 * credential holding `admin` or `checkpoint`, naming the head, at most 24 h old). One naming a newer version means a
 * client holds a state `.com` was not sent: `auth-state-unknown`, so the client posts the hops first.
 */
export async function handlePostCheckpoint(deps: AuthStateServiceDeps, accountId: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = nowOf(deps);
  const head = await loadAuthHead(deps.store, accountId);
  if (!head) return refusal("auth-state-unknown");
  const r = verifyCheckpoint(head, body, now);
  if (r === "needs-fetch") return refusal("auth-state-unknown");
  if (r !== "ok") return refusal(r);
  const cp = body as { version: number; issuedAt: number; sig: { cred: string } };
  await deps.store.putCheckpoint({ accountId, credId: cp.sig.cred, version: cp.version, issuedAt: cp.issuedAt, checkpointJson: JSON.stringify(body) });
  return ok({ ok: true }, { ...NO_STORE });
}

async function notify(deps: AuthStateServiceDeps, accountId: string, event: AuthStateEvent): Promise<void> {
  if (!deps.notify) return;
  try {
    await deps.notify(accountId, event);
  } catch {
    // Best effort: a push failure never changes what the state holds.
  }
}
