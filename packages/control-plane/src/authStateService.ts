/**
 * `.com`'s authorization-state service (pq-suites.md §28, §32.3; Q01 P04). `.com` is one of the two stateful holders
 * of each account's chain: it verifies every hop on intake (P02's `verifyHop`), keeps the head and the record store,
 * runs its own §32.3 delay for a `recovery-replace` delta and serves its head to its command gate (`submitComCommand`;
 * `.com` checks its own commands against its current head and never runs the receipt rule on itself, §26.7.3).
 *
 * Routes (apps/com): `GET /api/accounts/:id/auth-state` (the chain, read-token gated), `POST` (new hops and
 * proposals), `GET …/auth-state/head` (public: version and hash only), `GET …/recovery-pending` (read-token gated;
 * boxes replay the cancel `.com` decided), `POST /api/recovery/cancel` (the factor-proved cancel, §32.6).
 *
 * R2 (P04R): publication is compare-and-set (a hop not built on `.com`'s head is `409 auth-state-conflict`, §28.11);
 * every new hop's `issuedAt` is within `SKEW` of `.com`'s clock (§28.3 step 3); each outcome is one transaction
 * (`AuthStateStorage.commit`): the head, the recovery record, the history, the spent factor grant (`rp3`, single use,
 * one admin person's, §32.2) and the per-person recovery records v4 change together. Every head read and accepted
 * write carries `.com`'s head receipt, and decisions are signed by the receipt key (`headReceiptService.ts`).
 */
import {
  AUTH_SKEW_MS,
  applyRecoveryDelta,
  hopTouchesPerson,
  isEffectEntry,
  parseHop,
  parseProposal,
  recordHash,
  recoveryStep,
  revokedCredentials,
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
import type { AuthCommit, AuthStateStorage, FactorGrantUse, RecoveryHistoryRow, RecoveryPendingRow, UmkRotationStorage } from "@flagship/storage";
import type { ComAccountCommandState } from "./commandGate.js";
import { changedRecoverySets, parseEscrowItems, retiredPersons, stageForDelta, stageForHop, type EscrowItem, type RecoveryEscrowDeps } from "./recoveryEscrow.js";
import { cancelledDecision, receiptField, signDecision } from "./headReceiptService.js";
import { verifyRecoveryProof, type RecoveryProofRecipient } from "./recoveryProofV3.js";
import { ok, type HandlerResponseWithHeaders } from "./types.js";
import { umkCommitFor } from "./umkRotationService.js";

export const ACCOUNT_ID_RE = /^[0-9a-f]{32}$/;
/** At most this many hops in one POST (a client catching `.com` up after offline admin changes). */
export const MAX_HOPS_PER_POST = 32;
/** Due recoveries applied per cron tick. */
export const RECOVERY_TICK_LIMIT = 25;
/** §32.3 R2: a pending recovery is announced again every 24 h until it ends. */
export const RECOVERY_REMINDER_EVERY_MS = 24 * 60 * 60_000;

export type AuthStateEvent =
  | { kind: "recovery-started"; proposalHash: string; effectAt: number }
  /** §32.3 R2: every 24 h while it waits. */
  | { kind: "recovery-reminder"; proposalHash: string; effectAt: number }
  | { kind: "recovery-cancelled"; proposalHash: string }
  | { kind: "recovery-effective"; proposalHash: string; version: number }
  /** §32.1 R2: a person's recovery factors were set, replaced or retired (immediate, so every admin is told). */
  | { kind: "recovery-factors-changed"; version: number; persons: string[] }
  /** §33.1 (P28): credentials left the state. Sent before their push tokens go, so the removed device wakes too. */
  | { kind: "credentials-revoked"; version: number; credIds: string[] };

export interface AuthStateServiceDeps {
  store: AuthStateStorage;
  /** The account's execute-once store (D1 `command_nonces`). */
  replay: (accountId: string) => CommandReplayStore;
  now?: () => number;
  /** Gym builds only: accept a recoveryDelaySec other than 259200 (§28.1). */
  gym?: boolean;
  /**
   * The server registry, for the join (§28.12): `.com` takes a `server-join` only for the box that registered the
   * domain under this account with that same STK (the registration used the recipe's one-time auth code). Unset ⇒
   * every join is refused.
   */
  registeredServer?: (serverDomain: string) => Promise<{ username: string; identityPubKeyHex: string; revokedAt?: number | null } | undefined>;
  /** `.com`'s rp3 secret (§32.2); unset ⇒ every action that needs a factor grant is refused (`factors-required`). */
  recoveryProofSecret?: string;
  /** Person P's active recovery record as a grant sees it (the v4 record store); unset or none ⇒ no grant of P verifies. */
  grantRecipient?: (accountId: string, personId: string) => Promise<RecoveryProofRecipient | undefined>;
  /** The receipt key, edSeed ‖ mldsaSeed (§26.7.1): signs head receipts and recovery decisions; unset ⇒ neither. */
  receiptSecret?: Uint8Array;
  /** Content-free pushes to the account's devices (start, cancel, effect, factors changed). Best effort. */
  notify?: (accountId: string, event: AuthStateEvent) => Promise<void>;
  /**
   * The per-person recovery records (§32.1 R2, `recoveryEscrow.ts`): staged beside the hop naming their digest,
   * activated with it, dropped with a retired factor set. Unset only in tests that do not exercise recovery records.
   */
  escrow?: RecoveryEscrowDeps;
  /** Staged UMK rotations (§33.2, `umkRotationService.ts`): a `umk-rotate` hop commits only on top of its staging. */
  umk?: UmkRotationStorage;
  /**
   * §33.1 (P28): after a head that removed credentials is committed, `.com` drops what it keeps for them (push tokens,
   * device labels, unlock wraps). Best effort after the commit: none of it is authority (the command gate already
   * refuses a credential the head no longer names) and a later head retries nothing, so it is called once.
   */
  dropRevoked?: (accountId: string, credIds: readonly string[]) => Promise<void>;
  /** §28.13 (P29c): a server went to `approve`: drop every unattended lease `.com` holds for it. */
  dropLeases?: (accountId: string, serverIds: readonly string[]) => Promise<void>;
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
    case "auth-state-conflict":
    case "auth-state-chain":
    case "recovery-pending":
    case "recovery-not-pending":
    case "recovery-effective":
    case "recovery-late":
    case "in-progress":
    case "outcome-unknown":
    case "replayed":
    case "slot-unavailable":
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
    case "server-not-registered":
      return 403;
    case "recovery-record-missing":
    case "umk-rotation-not-staged":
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
export async function loadStateOf(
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
  return stored ? v : { ok: false, code: "auth-state-conflict" };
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

// ── hop intake (§28.3, §28.11, §32.3) ─────────────────────────────────────

interface IntakeBody {
  hops?: unknown;
  recovery?: unknown;
}

/** `409 auth-state-conflict` with `.com`'s head, so the client re-fetches, re-applies its intent and signs again (§28.11). */
async function conflict(deps: AuthStateServiceDeps, accountId: string): Promise<HandlerResponseWithHeaders> {
  const head = await deps.store.head(accountId);
  return {
    status: 409,
    body: { error: "auth-state-conflict", code: "auth-state-conflict", head: head ? { version: head.version, stateHash: head.stateHash } : null },
    headers: { ...NO_STORE },
  };
}

/** §28.3 step 3 R2: `.com` takes a new hop only within `SKEW` of its own clock, ahead or behind. */
function intakeTime(issuedAt: number, now: number): string | null {
  if (issuedAt > now + AUTH_SKEW_MS) return "not-yet-valid";
  if (now - issuedAt > AUTH_SKEW_MS) return "expired";
  return null;
}

/**
 * `POST /api/accounts/:id/auth-state` with `{ hops: [hop, …], recovery?: [record v4, …] }`, ascending from the head.
 * A hop `.com` already holds is a no-op; any other hop must name `.com`'s head as `prevHash` (else `409
 * auth-state-conflict`: two admins never produce two accepted siblings, §28.11), be issued within `SKEW` of `.com`'s
 * clock, verify by §28.3, and not touch the person whose recovery is pending (`recovery-pending`, §32.3). A
 * `recovery-replace` delta needs P's factor grant and starts `.com`'s wait (202); it is kept beside the chain until its
 * effect. A standalone `recovery-retire` needs the retiring person's grant.
 */
export async function handlePostAuthState(deps: AuthStateServiceDeps, accountId: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  const hops = (body as IntakeBody | null)?.hops;
  if (!Array.isArray(hops) || hops.length === 0 || hops.length > MAX_HOPS_PER_POST) return refusal("bad-encoding");
  const items = parseEscrowItems((body as IntakeBody).recovery);
  if (!items) return refusal("bad-encoding");
  // §32.3: intake after `cancelBy` first runs the due effect, so `S'.issuedAt = cancelBy` precedes later hops.
  await applyDueFor(deps, accountId);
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
const fail = (response: HandlerResponseWithHeaders): IntakeResult => ({ ok: false, response });

async function intakeOne(deps: AuthStateServiceDeps, accountId: string, raw: unknown, items: ReadonlyMap<string, EscrowItem>): Promise<IntakeResult> {
  const now = nowOf(deps);
  const opts = { gym: deps.gym === true };
  const proposal = parseProposal(raw);
  if (proposal.ok) return await intakeRecovery(deps, accountId, raw, proposal.hop, now, items);
  const parsed = parseHop(raw, opts);
  if (!parsed.ok) return fail(refusal(parsed.code, parsed.got));
  const hop = parsed.hop;
  const head = await loadAuthHead(deps.store, accountId);
  if (!head) return fail(refusal("auth-state-unknown"));
  const offered = { version: hop.body.version, stateHash: stateHash(hop.body) };
  // Compare-and-set (§28.11): what `.com` holds at that version is the answer; anything else lost a race.
  if (offered.version <= head.body.version) {
    const held = offered.version === head.body.version ? { stateHash: head.stateHash } : await deps.store.stateAt(accountId, offered.version);
    return held?.stateHash === offered.stateHash ? { ok: true } : fail(await conflict(deps, accountId));
  }
  if (offered.version !== head.body.version + 1) return fail(refusal("auth-state-chain"));
  if (hop.body.prevHash !== head.stateHash) return fail(await conflict(deps, accountId));
  const late = intakeTime(hop.body.issuedAt, now);
  if (late) return fail(refusal(late));
  const v = verifyHop(head, raw, head.records, now, opts);
  if (!v.ok) return fail(refusal(v.code, v.got));

  // §28.12: the joining box is the one that registered the domain.
  if (hop.body.transition === "server-join" && !(await joinIsRegistered(deps, accountId, head, v.state))) {
    return fail(refusal("server-not-registered"));
  }

  // §32.3: while a recovery is pending, a hop touching the person being recovered is refused; others continue.
  const pending = await deps.store.recoveryPending(accountId);
  const rec = pending ? toRecord(pending) : null;
  const step = recoveryStep(rec, head, { type: "hop", touches: !!rec && hopTouchesPerson(head.body, hop.body, rec.person) }, now, "com");
  if (!step.ok) return fail(refusal(step.code));

  // §28.3, §32.6: a standalone retire is the retiring person's own, proved by that person's factor grant.
  let grant: FactorGrantUse | undefined;
  if (hop.body.transition === "recovery-retire") {
    const q = hop.sigs.find((s) => s.role === "recovery-authority")?.person;
    const removed = retiredPersons(head.body, v.state.body);
    if (!q || removed.length !== 1 || removed[0] !== q) return fail(refusal("auth-state-scope"));
    const g = await checkGrant(deps, accountId, q, hop.rp3, v.state.stateHash, now);
    if (!g) return fail(refusal("factors-required"));
    grant = g;
  }
  // §32.1: a hop that sets a person's factors needs that person's record staged beside it.
  if (deps.escrow && !(await stageForHop(deps.escrow, accountId, head.body, v.state.body, items, now))) {
    return fail(refusal("recovery-record-missing"));
  }
  // §33.2 step 3: a `umk-rotate` commits only on top of its staged seals and deliveries, in the same transaction.
  let umk: AuthCommit["umk"] | undefined;
  if (hop.body.transition === "umk-rotate") {
    const staged = await umkCommitFor(deps.umk, accountId, offered.stateHash, hop.body.umkEpoch, now);
    if (!staged) return fail(refusal("umk-rotation-not-staged"));
    umk = staged;
  }
  const { rp3: _rp3, ...stored } = hop;
  const commit: AuthCommit = {
    accountId,
    ...(umk ? { umk } : {}),
    state: {
      row: { accountId, version: offered.version, stateHash: offered.stateHash, transition: hop.body.transition, hopJson: JSON.stringify(stored), acceptedAt: now },
      prevHash: head.stateHash,
      records: newRecords(hop),
    },
    ...(grant ? { grant } : {}),
    ...escrowEffect(deps, head.body, v.state.body, now),
  };
  if (!(await deps.store.commit(commit))) return fail(grant && (await deps.store.grantUsed(grant.grantId)) ? refusal("factors-required") : await conflict(deps, accountId));
  const persons = [...new Set([...changedRecoverySets(head.body, v.state.body).map((c) => c.personId), ...retiredPersons(head.body, v.state.body)])];
  if (persons.length) await notify(deps, accountId, { kind: "recovery-factors-changed", version: offered.version, persons });
  await afterRevocation(deps, accountId, head.body, v.state.body);
  return { ok: true };
}

/** The entry a verified `server-join` added is the registered box of that name in this account. */
async function joinIsRegistered(deps: AuthStateServiceDeps, accountId: string, prev: AuthState, next: AuthState): Promise<boolean> {
  const left = new Set((next.body.slots ?? []).map((s) => s.domain));
  const slot = prev.body.slots?.find((s) => !left.has(s.domain));
  const entry = slot && next.body.servers.find((s) => s.domain === slot.domain);
  if (!entry || !deps.registeredServer) return false;
  const [username, reg] = await Promise.all([deps.store.usernameFor(accountId), deps.registeredServer(entry.domain)]);
  return !!reg && !reg.revokedAt && reg.username === username && reg.identityPubKeyHex.toLowerCase() === entry.stkEd;
}

/** The servers `next` switched from unattended to attended starts (§28.13): their stored leases are dead. */
async function afterAttendedSwitch(deps: AuthStateServiceDeps, accountId: string, prev: AuthState["body"], next: AuthState["body"]): Promise<void> {
  const was = new Map(prev.servers.map((s) => [s.serverId, s.unlockMode]));
  const ids = next.servers.filter((s) => s.unlockMode === "approve" && was.get(s.serverId) === "lease").map((s) => s.serverId);
  if (ids.length === 0 || !deps.dropLeases) return;
  try {
    await deps.dropLeases(accountId, ids);
  } catch {
    // Not authority: the box and `.com` refuse a lease while the head says `approve` (§30.9).
  }
}

/** §33.1 (P28): wake every device (the removed ones included), then drop what `.com` keeps for removed credentials. */
async function afterRevocation(deps: AuthStateServiceDeps, accountId: string, prev: AuthState["body"], next: AuthState["body"]): Promise<void> {
  await afterAttendedSwitch(deps, accountId, prev, next);
  const credIds = revokedCredentials(prev, next);
  if (credIds.length === 0) return;
  await notify(deps, accountId, { kind: "credentials-revoked", version: next.version, credIds });
  if (!deps.dropRevoked) return;
  try {
    await deps.dropRevoked(accountId, credIds);
  } catch {
    // Not authority: the gate refuses the credential from this head on, whatever is left.
  }
}

/** The records v4 a head change retires and activates, in the same transaction (§32.1). */
function escrowEffect(deps: AuthStateServiceDeps, prev: AuthState["body"], next: AuthState["body"], now: number): Pick<AuthCommit, "escrow"> {
  if (!deps.escrow) return {};
  const retire = retiredPersons(prev, next);
  const activate = changedRecoverySets(prev, next).map((c) => ({ personId: c.personId, escrowDigest: c.set.escrowDigest }));
  return retire.length || activate.length ? { escrow: { retire, activate, at: now } } : {};
}

/** The D1 row as the §32.3 record (`void`, an effect that could not apply, reads as no longer pending). */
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

const historyRow = (accountId: string, proposalHash: string, kind: RecoveryHistoryRow["kind"], entry: unknown, at: number): RecoveryHistoryRow => ({
  accountId,
  proposalHash,
  kind,
  entryJson: JSON.stringify(entry),
  at,
});

async function intakeRecovery(
  deps: AuthStateServiceDeps,
  accountId: string,
  raw: unknown,
  hop: RecoveryProposalHop,
  now: number,
  items: ReadonlyMap<string, EscrowItem>,
): Promise<IntakeResult> {
  const head = await loadAuthHead(deps.store, accountId);
  if (!head) return fail(refusal("auth-state-unknown"));
  const v = verifyProposal(head, raw, now, { gym: deps.gym === true });
  if (!v.ok) return fail(refusal(v.code, v.got));
  const row = await deps.store.recoveryPending(accountId);
  if (row?.state === "pending" && row.proposalHash === v.proposal.proposalHash) return { ok: true, pending: pendingWire(row) };
  const grant = await checkGrant(deps, accountId, v.proposal.person, hop.rp3, v.proposal.proposalHash, now);
  const step = recoveryStep(row ? toRecord(row) : null, head, { type: "proposal", proposal: v.proposal, grant: !!grant }, now, "com");
  if (!step.ok) return fail(refusal(step.code));
  const rec = step.record!;
  // §32.1, §32.7 step 8: a delta that replaces the person's factors brings their new record, staged until the effect.
  if (deps.escrow && !(await stageForDelta(deps.escrow, accountId, head.body, hop.body, items, now))) {
    return fail(refusal("recovery-record-missing"));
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
    state: "pending",
    cancelJson: null,
    cancelledAt: null,
    updatedAt: now,
  };
  const entry = { proposalHash: rec.proposalHash, person: rec.person, baseVersion: rec.baseVersion, baseHash: rec.baseHash, cancelBy: rec.cancelBy, hop: stored };
  const committed = await deps.store.commit({
    accountId,
    pending: { expect: null, row: next },
    history: [historyRow(accountId, rec.proposalHash, "proposal", entry, now)],
    grant: grant!,
  });
  if (!committed) {
    const cur = await deps.store.recoveryPending(accountId);
    return fail(refusal(cur?.state === "pending" ? "recovery-pending" : "factors-required"));
  }
  await notify(deps, accountId, { kind: "recovery-started", proposalHash: next.proposalHash, effectAt: next.effectAt });
  return { ok: true, pending: pendingWire(next) };
}

/**
 * Person `personId`'s factor grant `rp3`, bound to `boundTo` (a proposalHash, or a standalone retire's stateHash), when it
 * verifies under that person's current record and was not spent; null otherwise (§32.2).
 */
async function checkGrant(
  deps: AuthStateServiceDeps,
  accountId: string,
  personId: string,
  rp3: string | undefined,
  boundTo: string,
  now: number,
): Promise<FactorGrantUse | null> {
  if (!deps.recoveryProofSecret || !deps.grantRecipient || !rp3) return null;
  const g = await verifyRecoveryProof(deps.recoveryProofSecret, rp3, accountId, personId, await deps.grantRecipient(accountId, personId), now);
  if (!g || (await deps.store.grantUsed(g.grantId))) return null;
  return { grantId: g.grantId, accountId, personId, boundTo, usedAt: now, expiresAt: g.expiresAt };
}

// ── the effect (§32.3, §28.10) ────────────────────────────────────────────

type DueOutcome = "applied" | "voided" | "skipped";

/**
 * Takes a due recovery into effect on `.com`'s head, in one transaction: the effect entry `S' = apply(head, delta)` with
 * its signed `effective` decision, the record `effective`, the decision in the history and P's staged record active.
 * A delta that no longer applies (its base is gone) voids the record instead. A cancel that committed first wins.
 */
async function applyDue(deps: AuthStateServiceDeps, row: RecoveryPendingRow, now: number): Promise<DueOutcome> {
  const head = await loadAuthHead(deps.store, row.accountId);
  if (!head) return "skipped";
  const rec = toRecord(row);
  const step = recoveryStep(rec, head, { type: "tick" }, now, "com");
  if (!step.ok || !step.effect) return "skipped";
  let effective: AuthState | null = null;
  try {
    const base = await loadStateOf(deps.store, row.accountId, rec.baseVersion, await deps.store.records(row.accountId));
    const r = base.stateHash === rec.baseHash ? applyRecoveryDelta(head, base, rec.hop, { gym: deps.gym === true }) : null;
    effective = r?.ok ? r.state : null;
  } catch {
    effective = null;
  }
  if (!effective) {
    const voided = await deps.store.commit({ accountId: row.accountId, pending: { expect: row.proposalHash, row: { ...row, state: "void", updatedAt: now } } });
    return voided ? "voided" : "skipped";
  }
  const fields = {
    accountId: row.accountId,
    proposalHash: rec.proposalHash,
    outcome: "effective" as const,
    baseVersion: rec.baseVersion,
    baseHash: rec.baseHash,
    cancelBy: rec.cancelBy,
    decidedAt: now,
    cancelDigest: "none",
  };
  const decision = signDecision(deps, fields) ?? { v: 1, ...fields };
  const entry: AuthEffectEntry = { effect: effective.stateHash, delta: rec.hop, decision };
  const version = effective.body.version;
  const committed = await deps.store.commit({
    accountId: row.accountId,
    state: {
      row: { accountId: row.accountId, version, stateHash: effective.stateHash, transition: "recovery-replace", hopJson: JSON.stringify(entry), acceptedAt: now },
      prevHash: head.stateHash,
      records: rec.hop.records.map((x) => ({ recordHash: recordHash(x), recordJson: JSON.stringify(x) })),
    },
    pending: { expect: row.proposalHash, row: { ...row, state: "effective", decisionJson: JSON.stringify(decision), updatedAt: now } },
    history: [historyRow(row.accountId, row.proposalHash, "decision", decision, now)],
    ...escrowEffect(deps, head.body, effective.body, now),
  });
  if (!committed) return "skipped";
  await notify(deps, row.accountId, { kind: "recovery-effective", proposalHash: row.proposalHash, version });
  await afterRevocation(deps, row.accountId, head.body, effective.body);
  return "applied";
}

async function applyDueFor(deps: AuthStateServiceDeps, accountId: string): Promise<void> {
  const row = await deps.store.recoveryPending(accountId);
  const now = nowOf(deps);
  if (row?.state === "pending" && now > row.cancelBy) await applyDue(deps, row, now);
}

/**
 * The cron half of §32.3: every pending delta whose `cancelBy` passed takes effect, every one still waiting is
 * announced again once 24 h passed since its start or last reminder, and spent grants past expiry go.
 */
export async function runRecoveryTick(
  deps: AuthStateServiceDeps,
  limit = RECOVERY_TICK_LIMIT,
): Promise<{ applied: number; voided: number; reminded: number }> {
  const now = nowOf(deps);
  let applied = 0;
  let voided = 0;
  let reminded = 0;
  for (const row of await deps.store.recoveryTickRows(now, RECOVERY_REMINDER_EVERY_MS, limit)) {
    if (row.effectAt <= now) {
      const r = await applyDue(deps, row, now);
      if (r === "applied") applied++;
      else if (r === "voided") voided++;
      continue;
    }
    if (!(await deps.store.markRecoveryReminded(row.accountId, row.proposalHash, now, RECOVERY_REMINDER_EVERY_MS))) continue;
    reminded++;
    await notify(deps, row.accountId, { kind: "recovery-reminder", proposalHash: row.proposalHash, effectAt: row.effectAt });
  }
  await deps.store.sweepGrants(now);
  return { applied, voided, reminded };
}

// ── recovery cancel (§32.3, §32.6 R2) ─────────────────────────────────────

/**
 * `POST /api/recovery/cancel` with a §32.6 cancel `{ v, accountId, proposalHash, canceller, baseHash, issuedAt, sigs,
 * retireHop, rp3 }`: admin person Q's recovery authority and the base UMK proof key sign it, `rp3` is Q's factor grant,
 * and `retireHop` (on `.com`'s head, within `SKEW`) retires the recovered person P's factors. `.com` alone judges it by
 * receipt time (`recovery-late` after `cancelBy`). One transaction: the retire hop as the head, the record `cancelled`
 * with the signed decision, the cancel and decision in the history, Q's grant spent and P's records v4 (passkey,
 * blob, seals) deleted. No admin device cancels.
 */
export async function handleRecoveryCancel(deps: AuthStateServiceDeps, input: unknown): Promise<HandlerResponseWithHeaders> {
  const now = nowOf(deps);
  const accountId = (input as { accountId?: unknown } | null)?.accountId;
  if (typeof accountId !== "string" || !ACCOUNT_ID_RE.test(accountId)) return refusal("bad-encoding");
  const [head, row] = await Promise.all([loadAuthHead(deps.store, accountId), deps.store.recoveryPending(accountId)]);
  if (!head) return refusal("auth-state-unknown");
  if (row?.state !== "pending") return refusal("recovery-not-pending");
  const rec = toRecord(row);
  let base: AuthState;
  try {
    base = await loadStateOf(deps.store, accountId, rec.baseVersion, await deps.store.records(accountId));
  } catch {
    return refusal("auth-state-unknown");
  }
  const v = verifyRecoveryCancel(base, rec, input, head, now, { gym: deps.gym === true });
  if (!v.ok) return refusal(v.code, v.got);
  const retired = v.retired!;
  const retire = v.cancel.retireHop;
  const grant = await checkGrant(deps, accountId, v.cancel.canceller, v.cancel.rp3, rec.proposalHash, now);
  const step = recoveryStep(rec, head, { type: "cancel", proposalHash: v.cancel.proposalHash, issuedAt: v.cancel.issuedAt, grant: !!grant }, now, "com");
  if (!step.ok) return refusal(step.code);
  const late = intakeTime(retire.body.issuedAt, now);
  if (late) return refusal(late);
  const { rp3: _rp3, ...kept } = v.cancel;
  const fields = cancelledDecision(row, kept, now);
  const decision = signDecision(deps, fields) ?? { v: 1, ...fields };
  const committed = await deps.store.commit({
    accountId,
    state: {
      row: { accountId, version: retired.body.version, stateHash: retired.stateHash, transition: "recovery-retire", hopJson: JSON.stringify(retire), acceptedAt: now },
      prevHash: head.stateHash,
      records: [],
    },
    pending: {
      expect: row.proposalHash,
      row: { ...row, state: "cancelled", cancelJson: JSON.stringify(kept), cancelledAt: v.cancel.issuedAt, decisionJson: JSON.stringify(decision), updatedAt: now },
    },
    history: [historyRow(accountId, row.proposalHash, "cancel", kept, now), historyRow(accountId, row.proposalHash, "decision", decision, now)],
    grant: grant!,
    // §32.3: the cancel deletes the initiating person's passkey, record and seals with their retired factor set.
    ...escrowEffect(deps, head.body, retired.body, now),
  });
  if (!committed) {
    const [h, cur] = await Promise.all([deps.store.head(accountId), deps.store.recoveryPending(accountId)]);
    if (cur?.state !== "pending" || cur.proposalHash !== row.proposalHash) return refusal("recovery-not-pending");
    if (h?.stateHash !== head.stateHash) return await conflict(deps, accountId);
    return refusal("factors-required");
  }
  await notify(deps, accountId, { kind: "recovery-cancelled", proposalHash: rec.proposalHash });
  return ok(
    {
      ok: true,
      state: "cancelled",
      proposalHash: rec.proposalHash,
      head: { version: retired.body.version, stateHash: retired.stateHash },
      decision,
      ...(await receiptField(deps, accountId)),
    },
    { ...NO_STORE },
  );
}

/**
 * `GET /api/accounts/:id/recovery-history` (read-token gated): `.com`'s append-only record of every proposal, cancel
 * and decision for the account (§32.3), oldest first.
 */
export async function handleGetRecoveryHistory(deps: AuthStateServiceDeps, accountId: string): Promise<HandlerResponseWithHeaders> {
  const rows = await deps.store.recoveryHistory(accountId);
  return ok({ accountId, entries: rows.map((r) => ({ kind: r.kind, proposalHash: r.proposalHash, at: r.at, entry: JSON.parse(r.entryJson) as unknown })) }, { ...NO_STORE });
}

async function notify(deps: AuthStateServiceDeps, accountId: string, event: AuthStateEvent): Promise<void> {
  if (!deps.notify) return;
  try {
    await deps.notify(accountId, event);
  } catch {
    // Best effort: a push failure never changes what the state holds.
  }
}
