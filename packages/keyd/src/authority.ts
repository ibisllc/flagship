/**
 * keyd's `/boot` unlock projection (pq-suites.md §30.3, §28.6; q01-plan-v2 P05).
 *
 * The projection says which credentials may unlock this box's disk at boot. keyd signs it with the STK, so keyd
 * decides its content from evidence it checks itself, never from the daemon's word:
 *
 *  - the account and its genesis are pinned in keyd's state (`authority.json`), set once with the boot ceremony's
 *    token (`authority.pin`);
 *  - the daemon hands keyd the whole chain from genesis (`authority.project`); keyd verifies every hop
 *    (authState.ts, the box's own §28.3 rules) and keeps the head it last projected, refusing a chain that ends
 *    below it (`auth-state-rollback`) or forks from it (`auth-state-fork`);
 *  - keyd is a stateful holder of `recovery-replace` (§32.3) in its own right: it records when it first saw a
 *    proposal (the daemon passes the pending one as `proposal`) and takes a chain through that hop only once its
 *    own 72 h have passed, so a recovered credential cannot reach the unlock list before the veto window ends even
 *    if the daemon is compromised;
 *  - the projection is always for this box's own serverId (keyId of the STK hybrid key).
 *
 * The daemon writes the file to `/boot`, the floor next to it and the TPM counter (bootPqTpm.ts): keyd's sandbox
 * has no `/boot` and no devices. keyd's floor is the one that decides what it signs.
 *
 * The Rust backend (`rust/crates/flagship-keyd/src/authority.rs`) implements the same rule.
 */
import {
  AUTH_SKEW_MS,
  COMMAND_WINDOW_R,
  RECOVERY_RETRY_DELAY_MS,
  RECOVERY_RETRY_WINDOW_MS,
  stateHash,
  unlockProjection,
  verifyHop,
  type AuthHop,
  type AuthState,
  type UnlockProjectionBody,
} from "@flagship/protocol";

export const AUTHORITY_PIN_FILE = "authority.json";

const HEX16 = /^[0-9a-f]{32}$/;
const HEX32 = /^[0-9a-f]{64}$/;
const isObj = (x: unknown): x is Record<string, unknown> => !!x && typeof x === "object" && !Array.isArray(x);
const isPosInt = (x: unknown): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= 1;
const isTime = (x: unknown): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= 0;

export class AuthorityError extends Error {
  constructor(
    /** "malformed" (bad request) or a §26.5 code (forbidden). */
    readonly code: string,
    message: string,
    /** A pin to save even though the call is refused (a recovery proposal seen for the first time). */
    readonly pin?: AuthorityPin,
  ) {
    super(message);
  }
}

export interface AuthorityPin {
  v: 1;
  accountId: string;
  genesisHash: string;
  /** The head keyd last projected; a later chain must reach it. */
  head?: { version: number; stateHash: string };
  /**
   * The recovery-replace proposal keyd has seen, when it first saw it (its own clock), and whether keyd treats it as
   * a retry (7-day delay): keyd never sees cancels, so a proposal that follows a different, unapplied one within
   * 30 days is a retry for keyd. Stricter than the box at worst (a void is not a retry there), never looser.
   */
  proposal?: { hash: string; firstSeenAt: number; retry: boolean };
}

export function checkAuthorityPin(x: unknown): AuthorityPin {
  if (!isObj(x) || x.v !== 1) throw new AuthorityError("malformed", "not an authority pin");
  if (typeof x.accountId !== "string" || !HEX16.test(x.accountId)) throw new AuthorityError("malformed", "bad accountId");
  if (typeof x.genesisHash !== "string" || !HEX32.test(x.genesisHash)) throw new AuthorityError("malformed", "bad genesisHash");
  const pin: AuthorityPin = { v: 1, accountId: x.accountId, genesisHash: x.genesisHash };
  if (x.head !== undefined) {
    const h = x.head as Record<string, unknown>;
    if (!isObj(h) || !isPosInt(h.version) || typeof h.stateHash !== "string" || !HEX32.test(h.stateHash)) throw new AuthorityError("malformed", "bad head");
    pin.head = { version: h.version, stateHash: h.stateHash };
  }
  if (x.proposal !== undefined) {
    const p = x.proposal as Record<string, unknown>;
    if (!isObj(p) || typeof p.hash !== "string" || !HEX32.test(p.hash) || !isTime(p.firstSeenAt) || typeof p.retry !== "boolean") throw new AuthorityError("malformed", "bad proposal");
    pin.proposal = { hash: p.hash, firstSeenAt: p.firstSeenAt, retry: p.retry };
  }
  return pin;
}

/** The pin as stored, in a fixed field order (the Rust backend writes the same bytes). */
export function authorityPinJson(p: AuthorityPin): string {
  return JSON.stringify({
    v: 1,
    accountId: p.accountId,
    genesisHash: p.genesisHash,
    ...(p.head ? { head: { version: p.head.version, stateHash: p.head.stateHash } } : {}),
    ...(p.proposal ? { proposal: { hash: p.proposal.hash, firstSeenAt: p.proposal.firstSeenAt, retry: p.proposal.retry } } : {}),
  });
}

export interface ProjectArgs {
  chain: unknown;
  proposal?: unknown;
  shareGen: unknown;
  shareId: unknown;
}

export interface ProjectResult {
  body: UnlockProjectionBody;
  /** The pin to save (head moved forward, proposal first sight recorded). */
  pin: AuthorityPin;
}

/** `authority.project` without the signature: verifies, decides and builds the body (service.ts signs it). */
export function projectForKeyd(pin: AuthorityPin, serverId: string, args: ProjectArgs, now: number, opts: { gym?: boolean } = {}): ProjectResult {
  if (!Array.isArray(args.chain) || args.chain.length === 0 || args.chain.length > 4096) throw new AuthorityError("malformed", "the chain must be a non-empty list of hops");
  if (!isPosInt(args.shareGen) || typeof args.shareId !== "string" || !HEX16.test(args.shareId)) throw new AuthorityError("malformed", "bad shareGen or shareId");
  let state: AuthState | null = null;
  const seen = new Map<number, string>();
  let next: AuthorityPin = { ...pin };
  for (const raw of args.chain) {
    const r = verifyHop(state, raw, state?.records, now, opts);
    if (!r.ok) throw new AuthorityError(r.code, `hop refused: ${r.code}`);
    const s = r.state;
    if (!state && (s.body.accountId !== pin.accountId || s.stateHash !== pin.genesisHash)) {
      throw new AuthorityError("auth-state-chain", "the chain does not start at the pinned genesis");
    }
    if (s.body.transition === "recovery-replace" && s.body.version > (pin.head?.version ?? 0)) {
      const p = pin.proposal;
      if (!p || p.hash !== s.stateHash) {
        // First sight here: keyd's own delay starts now.
        throw new AuthorityError("recovery-pending", "keyd has not seen this account recovery for its full delay yet", {
          ...pin,
          proposal: sighting(pin.proposal, s.stateHash, s.body.issuedAt, now),
        });
      }
      if (now < keydEffectAt(p, s.body.issuedAt, state!.body.recoveryDelaySec)) {
        throw new AuthorityError("recovery-pending", "keyd has not seen this account recovery for its full delay yet");
      }
      // Taken: the proposal is spent.
      delete next.proposal;
    }
    seen.set(s.body.version, s.stateHash);
    state = s;
  }
  const head = state!;
  if (pin.head) {
    if (head.body.version < pin.head.version) throw new AuthorityError("auth-state-rollback", "the chain ends below the head keyd projected");
    if (seen.get(pin.head.version) !== pin.head.stateHash) throw new AuthorityError("auth-state-fork", "the chain forks from the head keyd projected");
  }
  if (args.proposal !== undefined) {
    const r = verifyHop(head, args.proposal, head.records, now, opts);
    if (!r.ok) throw new AuthorityError(r.code, `proposal refused: ${r.code}`);
    if (r.state.body.transition !== "recovery-replace") throw new AuthorityError("bad-encoding", "the proposal is not a recovery-replace");
    if (next.proposal?.hash !== r.state.stateHash) next.proposal = sighting(next.proposal, r.state.stateHash, r.state.body.issuedAt, now);
  }
  const body = unlockProjection(head, serverId, { shareGen: args.shareGen, shareId: args.shareId, issuedAt: now });
  if ("ok" in body && body.ok === false) throw new AuthorityError(body.code, "this box is not in the account's server set");
  next = { ...next, head: { version: head.body.version, stateHash: head.stateHash } };
  return { body: body as UnlockProjectionBody, pin: next };
}

/** A proposal seen for the first time; a retry when it follows a different, unapplied one within 30 days. */
function sighting(prev: AuthorityPin["proposal"], hash: string, issuedAt: number, now: number): NonNullable<AuthorityPin["proposal"]> {
  const retry = !!prev && prev.hash !== hash && issuedAt - prev.firstSeenAt < RECOVERY_RETRY_WINDOW_MS;
  return { hash, firstSeenAt: now, retry };
}

/** The box's rule (§32.3): max(firstSeenAt + delay, cancelBy + R + SKEW) with cancelBy = issuedAt + delay. */
function keydEffectAt(p: NonNullable<AuthorityPin["proposal"]>, issuedAt: number, recoveryDelaySec: number): number {
  const delay = p.retry ? RECOVERY_RETRY_DELAY_MS : recoveryDelaySec * 1000;
  return Math.max(p.firstSeenAt + delay, issuedAt + delay + COMMAND_WINDOW_R + AUTH_SKEW_MS);
}

/** Exposed for tests: the hash keyd records for a proposal hop. */
export function proposalHash(hop: AuthHop): string {
  return stateHash(hop.body);
}
