/**
 * `.com`'s authorization-state service (pq-suites.md §28, §32.3; Q01 P04). `.com` is one of the two stateful holders
 * of each account's chain: it verifies every hop on intake (P02's `verifyHop`), keeps the head and the record store,
 * runs its own §32.3 delay for a `recovery-replace` delta and serves its head to its command gate (`submitComCommand`;
 * `.com` checks its own commands against its current head and never runs the receipt rule on itself, §26.7.3).
 *
 * Routes (apps/com): `GET /api/accounts/:id/auth-state` (the chain, read-token gated), `POST` (new hops and
 * proposals), `GET …/auth-state/head` (public: version and hash only), `GET …/recovery-pending` (read-token gated;
 * boxes replay the cancel `.com` decided), `POST …/recovery-cancel`.
 *
 * Every head read and accepted write carries `.com`'s head receipt, and decisions are signed by the receipt key
 * (`headReceiptService.ts`, P46) when `.com` holds one. Interim (→ P04R/P25): per-person factor records, the
 * factor-grant rp3 and compare-and-set publication; a cancel's factor grant is the old rp3 bound to the proposalHash.
 */
import {
  applyRecoveryDelta,
  holderCheck,
  hopTouchesPerson,
  isEffectEntry,
  parseHop,
  parseProposal,
  recordHash,
  recoveryStep,
  stateHash,
  verifyHop,
  verifyProposal,
  verifyRecoveryCancel,
  type AuthEffectEntry,
  type AuthHop,
  type AuthState,
  type CommandReplayStore,
  type CredentialRecord,
  type RecoveryPendingRecord,
  type RecoveryProposalHop,
} from "@flagship/protocol";
import type { AuthStateStorage, RecoveryPendingRow } from "@flagship/storage";
import type { ComAccountCommandState } from "./commandGate.js";
import { changedRecoverySets, parseEscrowItems, retiredPersons, stageForDelta, stageForHop, syncEscrow, type EscrowItem, type RecoveryEscrowDeps } from "./recoveryEscrow.js";
import { cancelledDecision, receiptField, signDecision } from "./headReceiptService.js";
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
  | { kind: "recovery-effective"; proposalHash: string; version: number }
  | { kind: "auth-state-fork"; version: number }
  /** §32.1 R2: a person's recovery factors were set, replaced or retired (immediate, so every admin is told). */
  | { kind: "recovery-factors-changed"; version: number; persons: string[] };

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
  /** The receipt key, edSeed ‖ mldsaSeed (§26.7.1): signs head receipts and recovery decisions; unset ⇒ neither. */
  receiptSecret?: Uint8Array;
  /** Content-free pushes to the account's devices (start, cancel, effect, fork). Best effort. */
  notify?: (accountId: string, event: AuthStateEvent) => Promise<void>;
  /**
   * The per-person recovery records (§32.1 R2, `recoveryEscrow.ts`): staged beside the hop naming their digest,
   * activated with it, dropped with a retired factor set. Unset only in tests that do not exercise recovery records.
   */
  escrow?: RecoveryEscrowDeps;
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
    case "recovery-late":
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
    case "factors-required":
    case "recovery-retired":
      return 403;
    case "recovery-record-missing":
      return 409;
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
  return loadStateOf(store, accountId, row.version, recs, row);
}

/** The state at `version` (an effect entry's state is recomputed from its predecessor and base, §28.3 R2). */
async function loadStateOf(
  store: AuthStateStorage,
  accountId: string,
  version: number,
  recs: Map<string, string>,
  given?: { version: number; stateHash: string; hopJson: string },
): Promise<AuthState> {
  const row = given ?? (await store.stateAt(accountId, version));
  if (!row) throw new Error(`auth-state: ${accountId} v${version} missing`);
  const entry = JSON.parse(row.hopJson) as AuthHop | AuthEffectEntry;
  if (isEffectEntry(entry)) {
    const e = entry as AuthEffectEntry;
    const prev = await loadStateOf(store, accountId, version - 1, recs);
    const base = await loadStateOf(store, accountId, e.delta.body.baseVersion, recs);
    const r = applyRecoveryDelta(prev, base, e.delta);
    if (!r.ok || r.state.stateHash !== row.stateHash) throw new Error(`auth-state: effect ${accountId} v${version} does not recompute`);
    return r.state;
  }
  const hop = entry as AuthHop;
  const records = new Map<string, CredentialRecord>();
  for (const c of hop.body.credentials) {
    const json = recs.get(c.recordHash);
    if (json === undefined) throw new Error(`auth-state: record ${c.recordHash} of ${accountId} v${row.version} missing`);
    records.set(c.recordHash, JSON.parse(json) as CredentialRecord);
  }
  return { body: hop.body, stateHash: row.stateHash, records };
}

/**
 * The head and records the `.com` command gate (`submitComCommand`) needs; null without a state. `.com` checks its own
 * commands against its current head, so its freshness is always `fresh` (§26.7.3: it never runs the receipt rule on
 * itself).
 */
export async function comAccountCommandState(deps: AuthStateServiceDeps, accountId: string): Promise<ComAccountCommandState | null> {
  const head = await loadAuthHead(deps.store, accountId);
  if (!head) return null;
  return commandStateOf(head);
}

function commandStateOf(head: AuthState): ComAccountCommandState {
  const records: Record<string, { edPub: string; mldsaPub: string }> = {};
  for (const [h, r] of head.records) records[h] = { edPub: r.edPub, mldsaPub: r.mldsaPub };
  return { head: { body: head.body, stateHash: head.stateHash }, records, freshness: () => "fresh" };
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
  const head = await loadAuthHead(deps.store, accountId);
  if (!head) return refusal("auth-state-unknown");
  return ok({ accountId, version: head.body.version, stateHash: head.stateHash, issuedAt: head.body.issuedAt, ...(await receiptField(deps, accountId)) }, { ...NO_STORE });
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
    ...(p.decisionJson ? { decision: JSON.parse(p.decisionJson) as unknown } : {}),
  };
}

/**
 * `GET /api/accounts/:id/auth-state?after=<version>`: the entries above `after` (0 = from genesis; hops and effect
 * entries) and the pending recovery record (with the cancel `.com` honoured, for boxes to replay). The route gates
 * it on the account's read token.
 */
export async function handleGetAuthState(deps: AuthStateServiceDeps, accountId: string, afterRaw: string | null): Promise<HandlerResponseWithHeaders> {
  const after = afterRaw === null || afterRaw === "" ? 0 : Number(afterRaw);
  if (!Number.isSafeInteger(after) || after < 0) return refusal("bad-encoding");
  const [rows, pending] = await Promise.all([deps.store.hopsAfter(accountId, after), deps.store.recoveryPending(accountId)]);
  const head = await deps.store.head(accountId);
  if (!head) return refusal("auth-state-unknown");
  return ok(
    {
      accountId,
      head: { version: head.version, stateHash: head.stateHash },
      hops: rows.map((r) => JSON.parse(r.hopJson) as unknown),
      ...(pending ? { recovery: pendingWire(pending) } : {}),
      ...(await receiptField(deps, accountId)),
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

// ── hop intake (§28.3, §28.5, §32.3) ──────────────────────────────────────

interface IntakeBody {
  hops?: unknown;
  recovery?: unknown;
}

/**
 * `POST /api/accounts/:id/auth-state` with `{ hops: [hop, …] }`, ascending from the head. Each hop is checked against
 * `.com`'s floor (an accepted hop again is a no-op, another hash at an accepted version is a fork, older is a
 * rollback), verified by §28.3, then becomes the head, except a hop touching the person whose recovery is pending
 * (`recovery-pending`, §32.3). A `recovery-replace` delta needs a valid rp3 and an `issuedAt` within SKEW and starts
 * `.com`'s delay (202); it is kept beside the chain until its effect.
 */
export async function handlePostAuthState(deps: AuthStateServiceDeps, accountId: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  const hops = (body as IntakeBody | null)?.hops;
  if (!Array.isArray(hops) || hops.length === 0 || hops.length > MAX_HOPS_PER_POST) return refusal("bad-encoding");
  const items = parseEscrowItems((body as IntakeBody).recovery);
  if (!items) return refusal("bad-encoding");
  let pendingOut: Record<string, unknown> | undefined;
  for (const raw of hops) {
    const r = await intakeOne(deps, accountId, raw, items);
    if (!r.ok) return r.response;
    if (r.pending) pendingOut = r.pending;
  }
  const head = await deps.store.head(accountId);
  return {
    status: pendingOut ? 202 : 200,
    body: {
      ok: true,
      head: head ? { version: head.version, stateHash: head.stateHash } : null,
      ...(pendingOut ? { recovery: pendingOut } : {}),
      ...(await receiptField(deps, accountId)),
    },
    headers: { ...NO_STORE },
  };
}

type IntakeResult = { ok: true; pending?: Record<string, unknown> } | { ok: false; response: HandlerResponseWithHeaders };

async function intakeOne(deps: AuthStateServiceDeps, accountId: string, raw: unknown, items: ReadonlyMap<string, EscrowItem> = new Map()): Promise<IntakeResult> {
  const now = nowOf(deps);
  const opts = { gym: deps.gym === true };
  const proposal = parseProposal(raw);
  if (proposal.ok) return await intakeRecovery(deps, accountId, raw, proposal.hop, now, items);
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

  // §32.3: while a recovery is pending, a hop touching the person being recovered is refused; others continue.
  const pending = await deps.store.recoveryPending(accountId);
  const rec = pending ? toRecord(pending) : null;
  const step = recoveryStep(rec, head, { type: "hop", touches: !!rec && hopTouchesPerson(head.body, hop.body, rec.person) }, now, "com");
  if (!step.ok) return { ok: false, response: refusal(step.code) };
  // §32.1: a hop that sets a person's factors needs that person's record staged beside it.
  if (deps.escrow && !(await stageForHop(deps.escrow, accountId, head.body, v.state.body, items, now))) {
    return { ok: false, response: refusal("recovery-record-missing") };
  }

  const appended = await deps.store.appendState(
    { accountId, version: offered.version, stateHash: offered.stateHash, transition: hop.body.transition, hopJson: JSON.stringify(hop), acceptedAt: now },
    newRecords(hop),
  );
  if (!appended) return { ok: false, response: refusal("auth-state-chain") };
  if (deps.escrow) await syncEscrow(deps.escrow.records, accountId, head.body, v.state.body, now);
  const persons = [...new Set([...changedRecoverySets(head.body, v.state.body).map((c) => c.personId), ...retiredPersons(head.body, v.state.body)])];
  if (persons.length) await notify(deps, accountId, { kind: "recovery-factors-changed", version: offered.version, persons });
  return { ok: true };
}

/** The D1 row as the §32.3 record (interim: the R1 row's `void` state reads as cancelled; P04R reshapes the table). */
function toRecord(row: RecoveryPendingRow): RecoveryPendingRecord {
  const hop = JSON.parse(row.hopJson) as RecoveryProposalHop;
  return {
    proposalHash: row.proposalHash,
    person: hop.body.person,
    baseVersion: row.baseVersion,
    baseHash: row.baseHash,
    hop,
    cancelBy: row.cancelBy,
    firstSeenAt: row.firstSeenAt,
    state: row.state === "void" ? "cancelled" : row.state,
  };
}

async function intakeRecovery(
  deps: AuthStateServiceDeps,
  accountId: string,
  raw: unknown,
  hop: RecoveryProposalHop,
  now: number,
  items: ReadonlyMap<string, EscrowItem>,
): Promise<IntakeResult> {
  const head = await loadAuthHead(deps.store, accountId);
  if (!head) return { ok: false, response: refusal("auth-state-unknown") };
  const v = verifyProposal(head, raw, now, { gym: deps.gym === true });
  if (!v.ok) return { ok: false, response: refusal(v.code, v.got) };
  const grant = await checkGrant(deps, accountId, hop.rp3, v.proposal.proposalHash, now);
  const row = await deps.store.recoveryPending(accountId);
  const step = recoveryStep(row ? toRecord(row) : null, head, { type: "proposal", proposal: v.proposal, grant }, now, "com");
  if (!step.ok) return { ok: false, response: refusal(step.code) };
  const rec = step.record!;
  if (row?.state === "pending" && row.proposalHash === rec.proposalHash) return { ok: true, pending: pendingWire(row) };
  // §32.1, §32.7 step 8: a delta that replaces the person's factors brings their new record, staged until the effect.
  if (deps.escrow && !(await stageForDelta(deps.escrow, accountId, head.body, hop.body, items, now))) {
    return { ok: false, response: refusal("recovery-record-missing") };
  }
  const { rp3: _rp3, ...stored } = hop;
  const next: RecoveryPendingRow = {
    accountId,
    proposalHash: rec.proposalHash,
    baseVersion: rec.baseVersion,
    baseHash: rec.baseHash,
    hopJson: JSON.stringify(stored),
    firstSeenAt: rec.firstSeenAt,
    cancelBy: rec.cancelBy,
    // `.com` applies at now > cancelBy (§32.3).
    effectAt: rec.cancelBy + 1,
    retry: false,
    state: "pending",
    cancelJson: null,
    cancelledAt: null,
    updatedAt: now,
  };
  await deps.store.putRecoveryPending(next);
  await notify(deps, accountId, { kind: "recovery-started", proposalHash: next.proposalHash, effectAt: next.effectAt, retry: false });
  return { ok: true, pending: pendingWire(next) };
}

/** The factor grant (interim: the R1 rp3 bound to the proposalHash; P25 makes it a per-person single-use grant). */
async function checkGrant(deps: AuthStateServiceDeps, accountId: string, rp3: string | undefined, boundTo: string, now: number): Promise<boolean> {
  if (!deps.recoveryProofSecret || !deps.recoveryRecipients || !rp3) return false;
  return verifyRecoveryProof(deps.recoveryProofSecret, rp3, accountId, boundTo, await deps.recoveryRecipients(accountId), now);
}

/**
 * The cron half of §32.3: every pending delta whose `cancelBy` passed takes effect on `.com`'s head: `S' =
 * apply(head, delta)` is appended as an effect entry (interim: the decision's fields unsigned; P04R/P46 sign it).
 */
export async function runRecoveryTick(deps: AuthStateServiceDeps, limit = RECOVERY_TICK_LIMIT): Promise<{ applied: number; voided: number }> {
  const now = nowOf(deps);
  let applied = 0;
  let voided = 0;
  for (const row of await deps.store.dueRecoveries(now, limit)) {
    const head = await loadAuthHead(deps.store, row.accountId);
    if (!head) continue;
    const rec = toRecord(row);
    const step = recoveryStep(rec, head, { type: "tick" }, now, "com");
    if (!step.ok || !step.effect) continue;
    let appended = false;
    let version = 0;
    try {
      const base = await loadStateOf(deps.store, row.accountId, rec.baseVersion, await deps.store.records(row.accountId));
      const r = base.stateHash === rec.baseHash ? applyRecoveryDelta(head, base, rec.hop, { gym: deps.gym === true }) : null;
      if (r?.ok) {
        version = r.state.body.version;
        const fields = {
          accountId: row.accountId, proposalHash: rec.proposalHash, outcome: "effective" as const, baseVersion: rec.baseVersion,
          baseHash: rec.baseHash, cancelBy: rec.cancelBy, decidedAt: now, cancelDigest: "none",
        };
        const entry: AuthEffectEntry = { effect: r.state.stateHash, delta: rec.hop, decision: signDecision(deps, fields) ?? { v: 1, ...fields } };
        appended = await deps.store.appendState(
          { accountId: row.accountId, version, stateHash: r.state.stateHash, transition: "recovery-replace", hopJson: JSON.stringify(entry), acceptedAt: now },
          rec.hop.records.map((x) => ({ recordHash: recordHash(x), recordJson: JSON.stringify(x) })),
        );
      }
    } catch {
      appended = false;
    }
    if (!appended) {
      await deps.store.putRecoveryPending({ ...row, state: "void", updatedAt: now });
      voided++;
      continue;
    }
    if (deps.escrow) {
      const effective = await loadAuthHead(deps.store, row.accountId);
      if (effective) await syncEscrow(deps.escrow.records, row.accountId, head.body, effective.body, now);
    }
    await deps.store.putRecoveryPending({ ...row, state: "effective", updatedAt: now });
    await notify(deps, row.accountId, { kind: "recovery-effective", proposalHash: row.proposalHash, version });
    applied++;
  }
  return { applied, voided };
}

// ── recovery cancel (§32.3, §32.6 R2) ─────────────────────────────────────

/**
 * `POST /api/accounts/:id/recovery-cancel` with a §32.6 cancel: an admin person's recovery authority and the base UMK
 * proof key sign it, its `retireHop` retires the recovered person's factors on `.com`'s head, its `rp3` is that
 * person's factor grant. `.com` alone judges it by receipt time (`recovery-late` after `cancelBy`). Commits the retire
 * hop as the head and keeps the cancel so boxes can verify it. No admin device cancels.
 */
export async function handleRecoveryCancel(deps: AuthStateServiceDeps, accountId: string, input: unknown): Promise<HandlerResponseWithHeaders> {
  const now = nowOf(deps);
  const [head, row] = await Promise.all([loadAuthHead(deps.store, accountId), deps.store.recoveryPending(accountId)]);
  if (!head) return refusal("auth-state-unknown");
  if (!row) return refusal("recovery-not-pending");
  const rec = toRecord(row);
  let base: AuthState;
  try {
    base = await loadStateOf(deps.store, accountId, rec.baseVersion, await deps.store.records(accountId));
  } catch {
    return refusal("auth-state-unknown");
  }
  const v = verifyRecoveryCancel(base, rec, input, head, now, { gym: deps.gym === true });
  if (!v.ok) return refusal(v.code, v.got);
  const grant = await checkGrant(deps, accountId, v.cancel.rp3, rec.proposalHash, now);
  const step = recoveryStep(rec, head, { type: "cancel", proposalHash: v.cancel.proposalHash, issuedAt: v.cancel.issuedAt, grant }, now, "com");
  if (!step.ok) return refusal(step.code);
  const retired = v.retired!;
  const retire = v.cancel.retireHop;
  const appended = await deps.store.appendState(
    { accountId, version: retired.body.version, stateHash: retired.stateHash, transition: "recovery-retire", hopJson: JSON.stringify(retire), acceptedAt: now },
    [],
  );
  if (!appended) return refusal("auth-state-chain");
  // §32.3: the cancel deletes the initiating person's passkey, record and seals with their retired factor set.
  if (deps.escrow) await syncEscrow(deps.escrow.records, accountId, head.body, retired.body, now);
  const { rp3: _rp3, ...kept } = v.cancel;
  const decision = signDecision(deps, cancelledDecision(row, kept, now));
  await deps.store.putRecoveryPending({
    ...row, state: "cancelled", cancelJson: JSON.stringify(kept), cancelledAt: v.cancel.issuedAt, updatedAt: now,
    ...(decision ? { decisionJson: JSON.stringify(decision) } : {}),
  });
  await notify(deps, accountId, { kind: "recovery-cancelled", proposalHash: rec.proposalHash });
  return ok(
    {
      ok: true, state: "cancelled", proposalHash: rec.proposalHash, head: { version: retired.body.version, stateHash: retired.stateHash },
      ...(decision ? { decision } : {}),
      ...(await receiptField(deps, accountId)),
    },
    { ...NO_STORE },
  );
}

async function notify(deps: AuthStateServiceDeps, accountId: string, event: AuthStateEvent): Promise<void> {
  if (!deps.notify) return;
  try {
    await deps.notify(accountId, event);
  } catch {
    // Best effort: a push failure never changes what the state holds.
  }
}
