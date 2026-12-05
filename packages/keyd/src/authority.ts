/**
 * keyd's `/boot` unlock projection (pq-suites.md §30.3, §28.6; q01-plan-v2 P05).
 *
 * The projection says which credentials may unlock this box's disk at boot. keyd signs it with the STK, so keyd
 * decides its content from evidence it checks itself, never from the daemon's word:
 *
 *  - the account and its genesis are pinned in keyd's state (`authority.json`), set once with the boot ceremony's
 *    token (`authority.pin`);
 *  - the daemon hands keyd the whole chain from genesis (`authority.project`, and `unlock.wraps` in bootShare.ts); keyd verifies every hop
 *    (authState.ts, the box's own §28.3 rules) and keeps the head it last projected, refusing a chain that ends
 *    below it (`auth-state-rollback`) or forks from it (`auth-state-fork`);
 *  - keyd is a stateful holder of `recovery-replace` (§32.3 R2) in its own right: it records when it first saw a
 *    proposal (the daemon passes the pending delta as `proposal`) and takes a chain through that proposal's effect
 *    entry only once its own 72 h have passed, so a recovered credential cannot reach the unlock list before the
 *    cancel window ends even if the daemon is compromised. Interim until P05R/P46: the effect entry's decision is
 *    checked for its fields only (`decisionFields`; P46 adds the receipt-key signature) and keyd's wait runs on its
 *    trusted clock (P05R adds the elapsed clock);
 *  - the projection is always for this box's own serverId (keyId of the STK hybrid key).
 *
 * The daemon writes the file to `/boot`, the floor next to it and the TPM counter (bootPqTpm.ts): keyd's sandbox
 * has no `/boot` and no devices. keyd's floor is the one that decides what it signs.
 *
 * The Rust backend (`rust/crates/flagship-keyd/src/authority.rs`) implements the same rule.
 */
import {
  decisionFields,
  effectiveHead,
  isEffectEntry,
  parseProposal,
  proposalHash as deltaProposalHash,
  unlockProjection,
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
  /** The recovery-replace proposal keyd has seen (its proposalHash, §32.2) and when it first saw it (its own clock). */
  proposal?: { hash: string; firstSeenAt: number };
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
    if (!isObj(p) || typeof p.hash !== "string" || !HEX32.test(p.hash) || !isTime(p.firstSeenAt)) throw new AuthorityError("malformed", "bad proposal");
    pin.proposal = { hash: p.hash, firstSeenAt: p.firstSeenAt };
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
    ...(p.proposal ? { proposal: { hash: p.proposal.hash, firstSeenAt: p.proposal.firstSeenAt } } : {}),
  });
}

export interface ChainArgs {
  chain: unknown;
  proposal?: unknown;
}

export interface VerifiedChain {
  head: AuthState;
  /** The pin to save (head moved forward, proposal first sight recorded). */
  pin: AuthorityPin;
}

export interface ProjectResult {
  body: UnlockProjectionBody;
  pin: AuthorityPin;
}

/**
 * The check `authority.project` and `unlock.wraps` share: every hop from the pinned genesis, keyd's own recovery
 * delay, and the rollback/fork rule against the head keyd last accepted. Throws AuthorityError.
 */
export function verifyChainForKeyd(pin: AuthorityPin, args: ChainArgs, now: number, opts: { gym?: boolean } = {}): VerifiedChain {
  if (!Array.isArray(args.chain) || args.chain.length === 0 || args.chain.length > 4096) throw new AuthorityError("malformed", "the chain must be a non-empty list of hops");
  let next: AuthorityPin = { ...pin };
  // An effect entry keyd has not seen as a proposal starts keyd's own wait now (§32.3 "Boxes").
  // Entry i yields version i + 1; an effect at or below the head keyd already projected passed its wait then (the
  // fork check below confirms the chain reaches that head unchanged).
  const applied = new Set<string>();
  for (let i = 0; i < args.chain.length; i++) {
    const e = args.chain[i];
    if (!isEffectEntry(e)) continue;
    const d = parseProposal((e as { delta: unknown }).delta);
    if (!d.ok) throw new AuthorityError(d.code, `effect refused: ${d.code}`);
    const h = deltaProposalHash(d.hop);
    if (i + 1 <= (pin.head?.version ?? 0)) {
      applied.add(h);
      continue;
    }
    if (next.proposal?.hash !== h) {
      throw new AuthorityError("recovery-pending", "keyd has not seen this account recovery for its full delay yet", { ...pin, proposal: { hash: h, firstSeenAt: now } });
    }
  }
  // The account's delay (72 h; a gym build may shorten it) is fixed at genesis; the walk verifies it.
  const g = args.chain[0] as { body?: { recoveryDelaySec?: unknown } };
  const delayMs = typeof g?.body?.recoveryDelaySec === "number" ? g.body.recoveryDelaySec * 1000 : Number.MAX_SAFE_INTEGER;
  const seen = new Map<number, string>();
  let genesisHash: string | undefined;
  const r = effectiveHead(args.chain, {
    now,
    holder: "box",
    opts,
    verifyDecision: decisionFields,
    waitPassed: (h) => applied.has(h) || (next.proposal?.hash === h && now >= next.proposal.firstSeenAt + delayMs),
    onState: (s) => {
      genesisHash ??= s.stateHash;
      seen.set(s.body.version, s.stateHash);
    },
  });
  if (!r.ok) throw new AuthorityError(r.code, `hop refused: ${r.code}`);
  const head: AuthState = r.result.head;
  if (head.body.accountId !== pin.accountId || genesisHash !== pin.genesisHash) throw new AuthorityError("auth-state-chain", "the chain does not start at the pinned genesis");
  if (r.result.stop === "wait") throw new AuthorityError("recovery-pending", "keyd has not seen this account recovery for its full delay yet");
  if (r.result.pending > 0) throw new AuthorityError("authority-pending", "the chain goes past its effective head");
  if (pin.head) {
    if (head.body.version < pin.head.version) throw new AuthorityError("auth-state-rollback", "the chain ends below the head keyd accepted");
    if (seen.get(pin.head.version) !== pin.head.stateHash) throw new AuthorityError("auth-state-fork", "the chain forks from the head keyd accepted");
  }
  if (next.proposal && args.chain.some((e) => isEffectEntry(e) && effectHash(e) === next.proposal!.hash)) delete next.proposal;
  if (args.proposal !== undefined) {
    const d = parseProposal(args.proposal);
    if (!d.ok) throw new AuthorityError(d.code, `proposal refused: ${d.code}`);
    const h = deltaProposalHash(d.hop);
    if (next.proposal?.hash !== h) next.proposal = { hash: h, firstSeenAt: now };
  }
  next = { ...next, head: { version: head.body.version, stateHash: head.stateHash } };
  return { head, pin: next };
}

/** `authority.project` without the signature: verifies, decides and builds the body (service.ts signs it). */
export function projectForKeyd(
  pin: AuthorityPin,
  serverId: string,
  args: ChainArgs,
  share: { shareGen: number; shareId: string },
  now: number,
  opts: { gym?: boolean } = {},
): ProjectResult {
  const v = verifyChainForKeyd(pin, args, now, opts);
  const body = unlockProjection(v.head, serverId, { shareGen: share.shareGen, shareId: share.shareId, issuedAt: now });
  if ("ok" in body && body.ok === false) throw new AuthorityError(body.code, "this box is not in the account's server set");
  return { body: body as UnlockProjectionBody, pin: v.pin };
}

function effectHash(e: unknown): string | undefined {
  const d = parseProposal((e as { delta: unknown }).delta);
  return d.ok ? deltaProposalHash(d.hop) : undefined;
}

/** Exposed for tests: the hash keyd records for a proposal (§32.2 proposalHash). */
export { deltaProposalHash as proposalHash };
