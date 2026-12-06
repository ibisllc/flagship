/**
 * The box's holder of the account's authorization state (pq-suites.md §26.7, §28.3-§28.11, §32.3; q01-plan-v2 P05,
 * P05R).
 *
 * - Verifies every entry from the genesis the recipe pinned (`accountId`, `genesisHash`; the recipe's head
 *   `headVersion`/`headHash` must be reached before the box registers) with the protocol's `effectiveHead` (§28.10).
 * - **Adoption only through receipts** (§28.5): it commits a state only when a head receipt it verified (or the
 *   recipe's pin) names that version or a later one on the same chain; entries above are "seen, unconfirmed".
 * - Persists the effective head, its floor (store.ts) and the chain from genesis (effect entries included; keyd
 *   replays it for the `/boot` projection), and refuses a lower version (`auth-state-rollback`) or another hash at an
 *   accepted version (`auth-state-fork`, refused and alerted).
 * - Keeps the raw head receipts it verified in memory only (§26.7.4 reboot rule) and answers §26.7.3 `freshness`
 *   over them on the signed trusted clock (null ⇒ stale) and the elapsed clock (elapsedClock.ts).
 * - Cross-checks every receipt and decision it holds or is shown (heartbeat, gossip, beside commands) against the
 *   others (§26.7.2): a conflict is kept as an equivocation proof (persisted, alerted, sent to `.com`'s transparency
 *   inbox) and every `F` action answers `equivocation`.
 * - Is a stateful holder of `recovery-replace` (§32.3): a proposal is recorded at first sight in a receipt-covered
 *   chain (`recovery/pending.json`, every event appended to `recovery/history.jsonl`), a hop touching the person being
 *   recovered stops the walk while it waits, a cancel is taken with its receipt-key-signed decision, and an effect
 *   entry becomes effective only after the decision verifies AND the box's own wait has passed on both clocks; an
 *   offline box adopts up to the effective ancestor meanwhile and catches up afterwards.
 *
 * The holder never takes `.com`'s word for anything: `.com` can withhold a newer state (documented limit, §28.8)
 * but every entry, receipt and decision is verified here.
 */
import { mkdir, readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { performance } from "node:perf_hooks";
import {
  AUTH_SKEW_MS,
  canonicalJson,
  commandVerdict,
  crossCheck,
  decisionFields,
  effectiveHead,
  equivocationProofId,
  freshness as receiptFreshnessRule,
  holderCheck,
  hopTouchesPerson,
  isEffectEntry,
  parseProposal,
  proposalHash,
  receiptPending,
  recoveryStep,
  verifyHeadReceipt,
  verifyProposal,
  verifyRecoveryCancel,
  verifyRecoveryDecision,
  type AuthHeadRef,
  type AuthHop,
  type AuthRefusal,
  type AuthState,
  type AuthStateCode,
  type Command,
  type CommandFreshness,
  type CommandRefusal,
  type EquivocationProof,
  type HeadReceiptFields,
  type ReceiptKey,
  type RecoveryPendingRecord,
  type VerifiedRecoveryDecision,
} from "@flagship/protocol";
import type { BoxCommandGateOptions, BoxCommandState } from "../commandGate.js";
import { keepCorruptAside, readStateFile, writeFileDurable } from "../durableFile.js";
import { signedTrustedNow, trustedNow } from "../trustedClock.js";
import type { AuthStateSource, SourceChain } from "./source.js";
import { AuthStateStore, KNOWN_HASHES_KEPT, type HeadFile } from "./store.js";

export const RECOVERY_PENDING_FILE = "recovery/pending.json";
export const RECOVERY_HISTORY_FILE = "recovery/history.jsonl";
/** Every accepted entry from genesis to the head (hops and effect entries): keyd replays it for `/boot`. */
export const CHAIN_FILE = "auth-chain.json";
/** Equivocation proofs this box found or was shown (§26.7.2); kept until an admin acknowledges them. */
export const EQUIVOCATION_FILE = "equivocation-proofs.json";
/** The `proofId` a `server.equivocation-ack` names to clear the marker an unreadable proof file left (no proof to name). */
export const UNREADABLE_PROOF_ACK_ID = "0".repeat(64);
/** Head receipts kept (newest first); older ones never decide freshness once a newer one is held. */
export const RECEIPTS_KEPT = 16;
/** Verified decisions kept for the cross-check. */
export const DECISIONS_KEPT = 16;
/** Pages of a chain read before giving up (each page is what `.com` returns at once). */
const MAX_PAGES = 64;

/** The protocol codes plus the gate's "no trusted head here" (§26.5) and the receipt refusal (§26.7.2). */
export type HolderCode = AuthStateCode | "auth-state-unknown" | "receipt-bad";

/** What the recipe pins (§28.5): the account, its genesis, and the head the creating device saw. */
export interface AuthStatePin {
  accountId: string;
  genesisHash: string;
  headVersion?: number;
  headHash?: string;
}

export type AuthStateAlertKind =
  | "auth-state.fork"
  | "auth-state.equivocation"
  | "auth-state.equivocation-ack"
  | "auth-state.recovery-pending"
  | "auth-state.recovery-cancelled"
  | "auth-state.recovery-effective";

export interface AuthStateAlert {
  kind: AuthStateAlertKind;
  /** One sentence for the Activity log; names no person or device. */
  detail: string;
  /** False for the alerts the owner must act on. */
  ok: boolean;
}

export type HolderStatus =
  /** Nothing accepted yet (a new box before its first fetch). */
  | "none"
  /** A head is held and the recipe's head is reached. */
  | "ok"
  /** A head is held but it is older than the head the recipe pinned (do not register yet). */
  | "behind-recipe"
  /** Fail closed (§28.5) until a chain from genesis reaches the floor. */
  | "closed";

export interface BoxAuthStateHolderOptions {
  dataDir: string;
  pin: AuthStatePin;
  source: AuthStateSource;
  /** The box's clock for record keeping (first sight, acceptance); defaults to `trustedNow`. */
  now?: () => number;
  /** §26.7.4: the signed trusted clock, null while none verified this run (then nothing is fresh, no wait passes). */
  trustedNow?: () => number | null;
  /** The box's non-rewindable elapsed clock (§26.7.4, elapsedClock.ts); tests pass their own. */
  elapsed?: () => number;
  /** The certified receipt keys (receiptKeys.ts); none ⇒ no receipt or decision verifies. */
  receiptKeys?: () => readonly ReceiptKey[];
  /** Gym builds accept another recoveryDelaySec (§28.1). */
  gym?: boolean;
  alert?: (a: AuthStateAlert) => void;
  /** Called after the head moves (the `/boot` projection writer listens here). */
  onHead?: (state: AuthState) => void;
}

export type ApplyResult =
  | { ok: true; moved: boolean; pending?: string; unconfirmed?: number }
  | { ok: false; code: HolderCode; at?: number; got?: string };

export interface DeviceBookEntry {
  id: string;
  kind: string;
  custody: string;
  permissions: readonly string[];
  expiresAt?: number;
}

interface HeldReceipt {
  raw: unknown;
  r: HeadReceiptFields;
  firstVerifiedAt: number;
  firstVerifiedElapsedMs: number;
}

interface HeldProof {
  id: string;
  proof: EquivocationProof;
  foundAt: number;
}

export type RecoveryHistoryEvent = "seen" | "restarted" | "cancelled" | "effective";

export class BoxAuthStateHolder {
  private readonly store: AuthStateStore;
  private readonly now: () => number;
  private readonly trusted: () => number | null;
  private readonly elapsed: () => number;
  private readonly keys: () => readonly ReceiptKey[];
  private headState: AuthState | null = null;
  private headFile: HeadFile | null = null;
  /** The accepted entries from genesis to the head, or null when not held (then the next sync fetches them). */
  private chainEntries: unknown[] | null = null;
  /** `states[i]` = the state after `chainEntries[i]` (computed with the chain). */
  private states: AuthState[] | null = null;
  /** Entries above the head this box has seen but not adopted (not covered by a receipt, or not effective yet). */
  private above: unknown[] = [];
  private floor: AuthHeadRef | null = null;
  private known = new Map<number, string>();
  private st: HolderStatus = "none";
  private closedReason: string | null = null;
  /** Verified head receipts with this holder's own measurements; never persisted (§26.7.4 reboot rule). */
  private receipts: HeldReceipt[] = [];
  /** Verified recovery decisions (raw) for the cross-check. */
  private decisions: unknown[] = [];
  private proofs: HeldProof[] = [];
  /** The last recovery record, in any state. */
  private pending: RecoveryPendingRecord | null = null;
  private turn: Promise<unknown> = Promise.resolve();

  constructor(private readonly opts: BoxAuthStateHolderOptions) {
    this.store = new AuthStateStore(opts.dataDir);
    this.now = opts.now ?? trustedNow;
    this.trusted = opts.trustedNow ?? (opts.now ? opts.now : signedTrustedNow);
    this.elapsed = opts.elapsed ?? (() => performance.now());
    this.keys = opts.receiptKeys ?? (() => []);
  }

  /** Serializes every mutation (fetches, offers, ticks, cancels). */
  private exclusive<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.turn.then(fn, fn);
    this.turn = run.then(
      () => {},
      () => {},
    );
    return run;
  }

  // ── load ───────────────────────────────────────────────────────────────

  async load(): Promise<HolderStatus> {
    const l = await this.store.load();
    if (l.kind === "none") {
      this.st = "none";
    } else if (l.kind === "closed") {
      this.st = "closed";
      this.floor = l.floor;
      this.closedReason = l.reason;
    } else if (l.file.accountId !== this.opts.pin.accountId || l.file.genesisHash !== this.opts.pin.genesisHash) {
      this.st = "closed";
      this.floor = null;
      this.closedReason = "the stored authorization state belongs to another account";
    } else {
      this.setHead(l.file, l.state);
    }
    if (this.headState) await this.loadChain();
    await this.loadPending();
    await this.loadProofs();
    return this.st;
  }

  private setHead(file: HeadFile, state: AuthState): void {
    this.headFile = file;
    this.headState = state;
    this.floor = { version: file.version, stateHash: file.stateHash };
    this.known = new Map(file.known);
    this.closedReason = null;
    const pin = this.opts.pin;
    this.st = pin.headVersion !== undefined && file.version < pin.headVersion ? "behind-recipe" : "ok";
  }

  private async loadChain(): Promise<void> {
    const r = await readStateFile(join(this.opts.dataDir, CHAIN_FILE));
    if (r.kind !== "ok") return;
    let list: unknown;
    try {
      list = JSON.parse(r.text);
    } catch {
      return;
    }
    // Only a chain that ends at the head is kept; anything else is fetched again (keyd verifies it either way).
    if (!Array.isArray(list) || list.length !== this.headState!.body.version) return;
    const states = this.replayAccepted(list);
    if (!states || states[states.length - 1]!.stateHash !== this.headState!.stateHash) return;
    this.chainEntries = list;
    this.states = states;
  }

  /**
   * Replays a chain this box accepted before (its own file): every signature again, effect entries by their decision's
   * fields (they verified under a receipt key and passed the box's wait when adopted; the key may since have expired).
   */
  private replayAccepted(entries: readonly unknown[]): AuthState[] | null {
    const states: AuthState[] = [];
    const r = effectiveHead(entries, { now: this.now(), holder: "box", opts: { gym: this.opts.gym }, verifyDecision: decisionFields, waitPassed: () => true, onState: (s) => states.push(s) });
    if (!r.ok || r.result.pending > 0 || states.length !== entries.length) return null;
    if (states[0]!.stateHash !== this.opts.pin.genesisHash || states[0]!.body.accountId !== this.opts.pin.accountId) return null;
    return states;
  }

  private async loadPending(): Promise<void> {
    const path = join(this.opts.dataDir, RECOVERY_PENDING_FILE);
    const r = await readStateFile(path);
    if (r.kind === "missing") return;
    let rec: unknown = null;
    try {
      rec = r.kind === "ok" ? JSON.parse(r.text) : null;
    } catch {
      rec = null;
    }
    const ok =
      rec && typeof rec === "object" && typeof (rec as RecoveryPendingRecord).proposalHash === "string" &&
      typeof (rec as RecoveryPendingRecord).person === "string" && typeof (rec as RecoveryPendingRecord).cancelBy === "number" &&
      parseProposal((rec as RecoveryPendingRecord).hop).ok;
    if (!ok) {
      // A lost proposal restarts its delay when it is seen again: the safe direction.
      await keepCorruptAside(path, r.kind === "unreadable" ? r.error : new Error("not a recovery record"), "A pending account recovery, if any, restarts its 72-hour wait.");
      return;
    }
    const p = rec as RecoveryPendingRecord;
    if (proposalHash(p.hop) !== p.proposalHash) {
      await keepCorruptAside(path, new Error("proposal hash mismatch"), "A pending account recovery, if any, restarts its 72-hour wait.");
      return;
    }
    this.pending = p;
    // The elapsed clock went back (its file was lost or replaced): the wait starts again, never shorter.
    const e = this.elapsed();
    if (p.state === "pending" && (p.firstSeenElapsed === undefined || p.firstSeenElapsed > e)) {
      this.pending = { ...p, firstSeenAt: this.now(), firstSeenElapsed: e };
      await this.savePending();
      await this.history("restarted", this.pending);
    }
  }

  private async loadProofs(): Promise<void> {
    const r = await readStateFile(join(this.opts.dataDir, EQUIVOCATION_FILE));
    if (r.kind === "missing") return;
    try {
      const list = r.kind === "ok" ? (JSON.parse(r.text) as unknown) : null;
      if (!Array.isArray(list)) throw new Error("not a list");
      this.proofs = list.filter((x): x is HeldProof => !!x && typeof x === "object" && typeof (x as HeldProof).id === "string" && !!(x as HeldProof).proof);
    } catch (e) {
      // Fail closed: an unreadable proof file still blocks `F` actions until an admin looks.
      await keepCorruptAside(join(this.opts.dataDir, EQUIVOCATION_FILE), e, "Sensitive actions stay refused until an admin re-verifies the account.");
      this.proofs = [{ id: "unreadable", proof: null as unknown as EquivocationProof, foundAt: this.now() }];
    }
  }

  // ── reads ──────────────────────────────────────────────────────────────

  status(): HolderStatus {
    return this.st;
  }

  closedBecause(): string | null {
    return this.closedReason;
  }

  /** The effective head, or null while none is held or the holder is closed. */
  head(): AuthState | null {
    return this.st === "ok" || this.st === "behind-recipe" ? this.headState : null;
  }

  /** The highest `(version, stateHash)` this box accepted (survives a closed load). */
  floorRef(): AuthHeadRef | null {
    return this.floor;
  }

  /** True once the head is at least the recipe's head (the box may register, §28.5). */
  reachedRecipeHead(): boolean {
    const pin = this.opts.pin;
    if (!this.headState || (this.st !== "ok" && this.st !== "behind-recipe")) return false;
    if (pin.headVersion === undefined) return true;
    if (this.headState.body.version < pin.headVersion) return false;
    const atPin = pin.headVersion === this.headState.body.version ? this.headState.stateHash : this.known.get(pin.headVersion);
    return pin.headHash === undefined || atPin === undefined || atPin === pin.headHash;
  }

  /** The accepted chain from genesis to the head (effect entries included), or null when it is not held locally. */
  chain(): unknown[] | null {
    return this.head() ? this.chainEntries : null;
  }

  pendingRecovery(): RecoveryPendingRecord | null {
    return this.pending?.state === "pending" ? this.pending : null;
  }

  /** Equivocation proofs held (§26.7.2); non-empty ⇒ every `F` action answers `equivocation`. */
  equivocationProofs(): EquivocationProof[] {
    return this.proofs.map((p) => p.proof).filter(Boolean);
  }

  /** The newest receipt this box verified since it started, raw: attached to its heartbeat and gossip hello (§26.7.2). */
  newestReceipt(): unknown | null {
    return this.receipts[0]?.raw ?? null;
  }

  /** The device book: the head's credentials that have not expired on the box's clock. */
  deviceBook(): DeviceBookEntry[] {
    const h = this.head();
    if (!h) return [];
    const now = this.now();
    return h.body.credentials
      .filter((c) => c.expiresAt === undefined || now < c.expiresAt)
      .map((c) => ({ id: c.id, kind: c.kind, custody: c.custody, permissions: c.permissions, ...(c.expiresAt !== undefined ? { expiresAt: c.expiresAt } : {}) }));
  }

  /** The server set: every server of the account and its keys, from the signed state (replaces trust on first use). */
  serverSet(): AuthState["body"]["servers"] {
    return this.head()?.body.servers ?? [];
  }

  /**
   * §26.7.3 over the held receipts, re-verified under the current receipt keys on the signed trusted clock: a
   * credential's own signature never makes the head fresh. An equivocation proof held answers `equivocation`.
   */
  freshness(_cmd?: Pick<Command, "signer" | "issuedAt">): "fresh" | "needs-fetch" | "auth-state-stale" | "equivocation" | "auth-state-unknown" {
    const h = this.head();
    if (!h) return "auth-state-unknown";
    if (this.proofs.length > 0) return "equivocation";
    return receiptFreshnessRule(
      { accountId: h.body.accountId, version: h.body.version, stateHash: h.stateHash },
      this.receipts.map((x) => ({ receipt: x.raw, firstVerifiedAt: x.firstVerifiedAt, firstVerifiedElapsedMs: x.firstVerifiedElapsedMs, verifiedThisBoot: true })),
      { trustedNow: this.trusted(), elapsedMs: this.elapsed(), keys: this.keys() },
    );
  }

  /** The view the command gate (commandGate.ts) checks commands against; null while no trusted head is held. */
  commandState(): BoxCommandState | null {
    const h = this.head();
    if (!h) return null;
    const records: Record<string, { edPub: string; mldsaPub: string }> = {};
    for (const [k, r] of h.records) records[k] = { edPub: r.edPub, mldsaPub: r.mldsaPub };
    return {
      head: { body: { accountId: h.body.accountId, version: h.body.version, credentials: h.body.credentials, servers: h.body.servers }, stateHash: h.stateHash },
      records,
      freshness: (cmd: Command): CommandFreshness => {
        const f = this.freshness(cmd);
        return f === "fresh" || f === "needs-fetch" || f === "equivocation" ? f : "auth-state-stale";
      },
    };
  }

  /** The box command gate's hooks (§29.3): the state, the refresh, and the receipt that rides beside a command. */
  commandGateHooks(): Pick<BoxCommandGateOptions, "state" | "refresh" | "acceptReceipt" | "acknowledgeEquivocation"> {
    return {
      state: () => this.commandState(),
      refresh: () => this.sync(),
      acceptReceipt: (receipt: unknown) => this.offerReceipt(receipt),
      acknowledgeEquivocation: (cmd: Command) => this.acknowledgeEquivocation(cmd),
    };
  }

  /**
   * A `com` command `.com` executed and relays (the account rename, §29.5), checked here on the box's own chain: the
   * signer, its permission and the signature under the state the command names (`authVersion`, at or below the head
   * this box holds, with that state's hash), judged at the command's own `issuedAt` (§28.11 historical validation;
   * the command's window ran out long ago, and `.com` judged freshness when it ran it).
   */
  verifyRelayedComCommand(input: unknown): "ok" | CommandRefusal | "auth-state-unknown" {
    const h = this.head();
    if (!h) return "auth-state-unknown";
    const c = input as { authVersion?: unknown; issuedAt?: unknown } | null;
    if (!c || typeof c !== "object" || typeof c.authVersion !== "number" || typeof c.issuedAt !== "number") return "bad-encoding";
    if (c.authVersion > h.body.version) return "auth-state-unknown";
    const st = this.stateAt(c.authVersion);
    if (!st) return "auth-state-unknown";
    const records: Record<string, { edPub: string; mldsaPub: string }> = {};
    for (const [k, r] of st.records) records[k] = { edPub: r.edPub, mldsaPub: r.mldsaPub };
    const v = commandVerdict(input, {
      head: { body: { accountId: st.body.accountId, version: st.body.version, credentials: st.body.credentials, servers: st.body.servers }, stateHash: st.stateHash },
      records,
      serverId: null,
      now: c.issuedAt,
      freshness: () => "fresh",
    });
    return v.ok ? "ok" : v.code;
  }

  /**
   * A box command another server of the account ran and relays to this one (an app's access list is one list across the
   * account's servers, access-sync entries): the signer, its permission, the signature and the named server's membership
   * of the account under the state the command names (`authVersion`, at or below this box's head), judged as the server
   * the command is addressed to and at the command's own `issuedAt` (§28.11 historical validation). The executing box
   * judged freshness and ran it once; a sibling does not repeat either, it checks that the owner really signed it.
   */
  verifyRelayedBoxCommand(input: unknown): { ok: true; cmd: Command } | { ok: false; code: CommandRefusal | "auth-state-unknown" } {
    const h = this.head();
    if (!h) return { ok: false, code: "auth-state-unknown" };
    const c = input as { authVersion?: unknown; issuedAt?: unknown; serverId?: unknown } | null;
    if (!c || typeof c !== "object" || typeof c.authVersion !== "number" || typeof c.issuedAt !== "number" || typeof c.serverId !== "string") return { ok: false, code: "bad-encoding" };
    if (c.authVersion > h.body.version) return { ok: false, code: "auth-state-unknown" };
    const st = this.stateAt(c.authVersion);
    if (!st) return { ok: false, code: "auth-state-unknown" };
    if (!st.body.servers.some((s) => s.serverId === c.serverId)) return { ok: false, code: "wrong-server" };
    const records: Record<string, { edPub: string; mldsaPub: string }> = {};
    for (const [k, r] of st.records) records[k] = { edPub: r.edPub, mldsaPub: r.mldsaPub };
    const v = commandVerdict(input, {
      head: { body: { accountId: st.body.accountId, version: st.body.version, credentials: st.body.credentials, servers: st.body.servers }, stateHash: st.stateHash },
      records,
      serverId: c.serverId,
      now: c.issuedAt,
      freshness: () => "fresh",
    });
    return v.ok ? { ok: true, cmd: v.cmd } : { ok: false, code: v.code };
  }

  /** The state at `version` on the held chain (the head itself when it is the head), or null. */
  private stateAt(version: number): AuthState | null {
    const head = this.headState;
    if (!head || version < 1) return null;
    if (version === head.body.version) return head;
    return this.states?.[version - 1] ?? null;
  }

  // ── fetch and adopt ────────────────────────────────────────────────────

  /**
   * Fetches what `.com` holds and adopts what receipts cover: the chain from genesis while nothing is trusted (none,
   * closed, or the chain file lost), else the entries above the head when `.com`'s head is newer or entries wait
   * above. The answer's receipt and recovery record are verified first. Resolves true when the head moved. Network
   * errors propagate; refusals do not (the head stays).
   */
  sync(): Promise<boolean> {
    return this.exclusive(async () => {
      const before = this.headState?.stateHash ?? null;
      const accountId = this.opts.pin.accountId;
      const trusted = this.st === "ok" || this.st === "behind-recipe";
      if (!trusted || !this.chainEntries) {
        const got = await this.fetchFrom(1);
        await this.takeExtras(got);
        await this.adoptLocked(got.entries);
      } else {
        const ref = await this.opts.source.head(accountId);
        if (ref?.receipt !== undefined) await this.takeReceipt(ref.receipt);
        let advance = this.above.length > 0;
        // A receipt naming a recovery this box has not recorded: read .com's record now (§32.3 first sight).
        const named = receiptPendingHash(ref?.receipt);
        if (named && this.pending?.proposalHash !== named) advance = true;
        if (ref) {
          const c = holderCheck(this.floor, ref, this.known);
          if (!c.ok) {
            if (c.code === "auth-state-fork") this.alertFork(ref.version);
            // A lower head is .com withholding (documented limit); refused, nothing to alert.
          } else if (c.result === "advance") advance = true;
        }
        if (advance || this.pending?.state === "pending") {
          const got = await this.fetchFrom(this.headState!.body.version + 1);
          await this.takeExtras(got);
          if (got.entries.length > 0) this.above = got.entries;
          await this.adoptLocked([...this.chainEntries, ...this.above]);
        }
      }
      return (this.headState?.stateHash ?? null) !== before;
    });
  }

  /** Reads `.com`'s chain from `from`, page after page, until its head is reached or a page comes back empty. */
  private async fetchFrom(from: number): Promise<SourceChain> {
    const accountId = this.opts.pin.accountId;
    const first = await this.opts.source.chain(accountId, from);
    const entries = [...first.entries];
    for (let page = 1; page < MAX_PAGES && first.head && from + entries.length <= first.head.version; page++) {
      const more = await this.opts.source.chain(accountId, from + entries.length);
      if (more.entries.length === 0) break;
      entries.push(...more.entries);
    }
    return { ...first, entries };
  }

  /** The receipt and recovery record riding on a chain answer. */
  private async takeExtras(got: SourceChain): Promise<void> {
    if (got.receipt !== undefined) await this.takeReceipt(got.receipt);
    const rec = got.recovery as { hop?: unknown; state?: unknown; cancel?: unknown; decision?: unknown } | undefined;
    if (!rec || typeof rec !== "object") return;
    if (rec.decision !== undefined) this.takeDecision(rec.decision);
    if (rec.state === "pending" && rec.hop !== undefined && this.headState) await this.offerProposalLocked(rec.hop).catch(() => undefined);
    if (rec.state === "cancelled" && rec.cancel !== undefined && this.pending?.state === "pending") {
      await this.offerRelayedCancelLocked({ cancel: rec.cancel, decision: rec.decision });
    }
  }

  /**
   * Hops received another way (a push over the LAN): kept as "seen, unconfirmed" above the head and adopted only once
   * a receipt covers them (§28.5). They must start at the head's next version.
   */
  offerHops(hops: unknown[]): Promise<ApplyResult> {
    return this.exclusive(async () => {
      if (!this.headState || !this.chainEntries) return { ok: false, code: "auth-state-unknown" };
      const next = this.headState.body.version + 1;
      if (!isEffectEntry(hops[0]) && versionOf(hops[0]) !== next) return { ok: false, code: "auth-state-chain", at: 0 };
      this.above = hops;
      return this.adoptLocked([...this.chainEntries, ...this.above]);
    });
  }

  /**
   * The adoption walk (§28.5, §28.10, §32.3) over a chain from genesis: `effectiveHead` (receipt-key decisions, the
   * box's own wait), then the cover (the highest version a held receipt, or the recipe's pin, names with the same
   * hash on this chain), the fork rules against what was accepted, the floor from an untrusted start, and the stop at
   * a hop touching a person whose recovery is pending. Commits the state at `min(effective, covered)`; the rest stays
   * above the head.
   */
  private async adoptLocked(entries: unknown[]): Promise<ApplyResult> {
    if (entries.length === 0) return { ok: true, moved: false };
    const trusted = this.st === "ok" || this.st === "behind-recipe";
    const heldLen = trusted && this.chainEntries ? this.chainEntries.length : 0;
    const heldDecisions = new Set<string>();
    const heldEffects = new Set<string>();
    for (const e of (trusted && this.chainEntries) || []) {
      if (!isEffectEntry(e)) continue;
      heldDecisions.add(canonicalJson((e as { decision: unknown }).decision));
      const h = effectProposalHash(e);
      if (h) heldEffects.add(h);
    }
    const keys = this.keys();
    await this.firstSightOfEffects(entries, heldLen);
    const walk = (list: readonly unknown[]) => {
      const states: AuthState[] = [];
      const r = effectiveHead(list, {
        now: this.now(),
        holder: "box",
        opts: { gym: this.opts.gym },
        verifyDecision: (d) => (heldDecisions.has(canonicalJson(d)) ? decisionFields(d) : this.verifiedDecision(d, keys)),
        waitPassed: (h) => heldEffects.has(h) || this.waitPassed(h),
        onState: (s) => states.push(s),
      });
      return { r, states };
    };
    let { r, states } = walk(entries);
    let refused: ApplyResult | null = null;
    if (!r.ok) {
      refused = { ok: false, code: r.code as HolderCode, at: r.at, ...(r.got !== undefined ? { got: r.got } : {}) };
      if (r.code === "auth-state-fork") this.alertFork(r.at + 1);
      if (r.at === 0) return refused;
      ({ r, states } = walk(entries.slice(0, r.at)));
      if (!r.ok) return refused;
    }
    if (states.length === 0 || states[0]!.body.accountId !== this.opts.pin.accountId || states[0]!.stateHash !== this.opts.pin.genesisHash) {
      return { ok: false, code: "auth-state-chain", at: 0 };
    }
    // Forks against what this box accepted (the head and the hashes it keeps).
    const accepted = new Map(this.known);
    if (trusted && this.headState) accepted.set(this.headState.body.version, this.headState.stateHash);
    for (const [v, h] of accepted) {
      if (v <= states.length && states[v - 1]!.stateHash !== h) {
        this.alertFork(v);
        return { ok: false, code: "auth-state-fork", at: v - 1 };
      }
    }
    // The cover: receipts and the recipe's pin name a version with its hash; another hash on this chain is a fork.
    const cover: AuthHeadRef[] = [{ version: 1, stateHash: this.opts.pin.genesisHash }];
    if (this.opts.pin.headVersion !== undefined && this.opts.pin.headHash !== undefined) cover.push({ version: this.opts.pin.headVersion, stateHash: this.opts.pin.headHash });
    for (const x of this.receipts) cover.push({ version: x.r.version, stateHash: x.r.stateHash });
    // The head this box already accepted covers itself (receipts do not survive a restart, §26.7.4).
    if (trusted && this.headState) cover.push({ version: this.headState.body.version, stateHash: this.headState.stateHash });
    let covered = 0;
    for (const c of cover) {
      if (c.version > states.length) continue;
      if (states[c.version - 1]!.stateHash !== c.stateHash) {
        this.alertFork(c.version);
        return { ok: false, code: "auth-state-fork", at: c.version - 1 };
      }
      covered = Math.max(covered, c.version);
    }
    let target = Math.min(states.length, covered);
    // §32.3: a hop touching the person being recovered waits while the recovery is pending.
    let touched: ApplyResult | null = null;
    const p = this.pending?.state === "pending" ? this.pending : null;
    const from = trusted && this.headState ? this.headState.body.version : 0;
    if (p) {
      for (let v = Math.max(from, 1) + 1; v <= target; v++) {
        const e = entries[v - 1];
        // After the pending recovery's own effect the person is no longer waiting.
        if (isEffectEntry(e)) {
          if (effectProposalHash(e) === p.proposalHash) break;
          continue;
        }
        if (hopTouchesPerson(states[v - 2]!.body, states[v - 1]!.body, p.person)) {
          target = v - 1;
          touched = { ok: false, code: "recovery-pending", at: v - 1 };
          break;
        }
      }
    }
    const unconfirmed = entries.length - target;
    if (target <= from) {
      if (trusted && !this.chainEntries && target === from && from > 0) {
        // The chain file was lost: the fetched chain reaches the held head unchanged.
        this.chainEntries = entries.slice(0, from);
        this.states = states.slice(0, from);
        await writeFileDurable(join(this.opts.dataDir, CHAIN_FILE), JSON.stringify(this.chainEntries));
      }
      this.above = trusted ? entries.slice(Math.max(from, heldLen)) : [];
      return touched ?? refused ?? { ok: true, moved: false, ...(unconfirmed > 0 ? { unconfirmed } : {}) };
    }
    const state = states[target - 1]!;
    if (!trusted && this.floor) {
      if (state.body.version < this.floor.version) return { ok: false, code: "auth-state-rollback" };
      if (states[this.floor.version - 1]!.stateHash !== this.floor.stateHash) {
        this.alertFork(this.floor.version);
        return { ok: false, code: "auth-state-fork" };
      }
    }
    const known = new Map<number, string>();
    for (let v = Math.max(1, target - KNOWN_HASHES_KEPT); v < target; v++) known.set(v, states[v - 1]!.stateHash);
    const chain = entries.slice(0, target);
    await this.commitLocked(state, chain, states.slice(0, target), known);
    this.above = entries.slice(target);
    await this.markEffects(chain, from);
    if (touched) return touched;
    if (refused) return refused;
    return {
      ok: true,
      moved: true,
      ...(this.pending?.state === "pending" ? { pending: this.pending.proposalHash } : {}),
      ...(this.above.length > 0 ? { unconfirmed: this.above.length } : {}),
    };
  }

  /** A decision under the certified receipt keys, cross-checked and kept; a refusal otherwise. */
  private verifiedDecision(d: unknown, keys: readonly ReceiptKey[]): VerifiedRecoveryDecision | { ok: false; code: string } {
    const v = verifyRecoveryDecision(d, keys);
    if (!("ok" in v)) this.takeDecision(d);
    return v;
  }

  /**
   * An effect entry above the head whose proposal this box never saw (it was offline through the whole window)
   * starts the box's own wait now (§32.3 "however late"); its base must be a state on this chain.
   */
  private async firstSightOfEffects(entries: readonly unknown[], heldLen: number): Promise<void> {
    for (let i = heldLen; i < entries.length; i++) {
      const e = entries[i];
      if (!isEffectEntry(e)) continue;
      const d = parseProposal((e as { delta: unknown }).delta);
      if (!d.ok) return;
      const h = proposalHash(d.hop);
      if (this.pending?.proposalHash === h) return;
      if (this.pending?.state === "pending") return;
      const prefix = this.replayPrefix(entries, d.hop.body.baseVersion);
      if (!prefix) return;
      await this.recordProposal(prefix.base, prefix.head, d.hop);
      return;
    }
  }

  /** The states of `entries` up to `version` (signatures only; the walk decides effectiveness). */
  private replayPrefix(entries: readonly unknown[], version: number): { base: AuthState; head: AuthState } | null {
    if (version < 1) return null;
    const held = this.states;
    if (held && version <= held.length) return { base: held[version - 1]!, head: this.headState ?? held[version - 1]! };
    const states: AuthState[] = [];
    const r = effectiveHead(entries.slice(0, version), { now: this.now(), holder: "box", opts: { gym: this.opts.gym }, verifyDecision: decisionFields, waitPassed: () => true, onState: (s) => states.push(s) });
    if (!r.ok || states.length !== version) return null;
    return { base: states[version - 1]!, head: this.headState ?? states[version - 1]! };
  }

  /** The adopted chain took effect entries: their records become `effective` (history, alert). */
  private async markEffects(chain: readonly unknown[], from: number): Promise<void> {
    for (let i = from; i < chain.length; i++) {
      const e = chain[i];
      if (!isEffectEntry(e)) continue;
      const h = effectProposalHash(e);
      if (!h || this.pending?.proposalHash !== h || this.pending.state === "effective") continue;
      const dec = decisionFields((e as { decision: unknown }).decision);
      this.pending = { ...this.pending, state: "effective", ...("ok" in dec ? {} : { decision: dec }) };
      await this.savePending();
      await this.history("effective", this.pending);
      this.alert({ kind: "auth-state.recovery-effective", detail: "A cloud recovery of an admin of this account took effect on this server after its 72-hour wait.", ok: true });
    }
  }

  private async commitLocked(state: AuthState, chain: unknown[], states: AuthState[], known: Map<number, string>): Promise<void> {
    const kept = [...known.entries()].filter(([v]) => v < state.body.version).sort((a, b) => a[0] - b[0]).slice(-KNOWN_HASHES_KEPT);
    const last = chain[chain.length - 1];
    const hop: AuthHop = isEffectEntry(last) ? ({ body: state.body, sigs: [], records: [] } as unknown as AuthHop) : (last as AuthHop);
    const file: HeadFile = {
      v: 1,
      accountId: this.opts.pin.accountId,
      genesisHash: this.opts.pin.genesisHash,
      version: state.body.version,
      stateHash: state.stateHash,
      acceptedAt: this.now(),
      hop,
      records: [...state.records.values()],
      known: kept,
    };
    await writeFileDurable(join(this.opts.dataDir, CHAIN_FILE), JSON.stringify(chain));
    await this.store.save(file);
    this.setHead(file, state);
    this.chainEntries = chain;
    this.states = states;
    try {
      this.opts.onHead?.(state);
    } catch (e) {
      console.warn(`[auth-state] head listener failed: ${(e as Error).message}`);
    }
  }

  // ── head receipts and cross-checks (§26.7) ─────────────────────────────

  /**
   * Offers a head receipt (raw: from `.com`, the doorbell, beside a command, a sibling's gossip hello or heartbeat).
   * Verified under the certified receipt keys, cross-checked against everything held, kept with this holder's first
   * verification time and elapsed clock. One naming a newer version adopts what waits above or fetches it.
   */
  offerReceipt(raw: unknown): Promise<"fresh" | "needs-fetch" | "auth-state-stale" | "equivocation" | HolderCode> {
    return this.exclusive(async () => {
      const r = await this.takeReceipt(raw);
      if (r !== "ok") return r;
      const v = verifyHeadReceipt(raw, this.keys());
      if (v.ok && this.headState && this.chainEntries && v.receipt.version > this.headState.body.version) {
        if (this.above.length > 0) await this.adoptLocked([...this.chainEntries, ...this.above]);
        if (this.headState.body.version < v.receipt.version) {
          const got = await this.fetchFrom(this.headState.body.version + 1).catch(() => null);
          if (got) {
            await this.takeExtras(got);
            if (got.entries.length > 0) this.above = got.entries;
            await this.adoptLocked([...this.chainEntries, ...this.above]);
          }
        }
      }
      return this.freshness();
    });
  }

  /** Verifies, cross-checks and keeps a receipt (no fetch). */
  private async takeReceipt(raw: unknown): Promise<"ok" | HolderCode> {
    const keys = this.keys();
    const v = verifyHeadReceipt(raw, keys);
    if (!v.ok) return v.code === "receipt-bad" ? "receipt-bad" : v.code;
    if (v.receipt.accountId !== this.opts.pin.accountId) return "bad-encoding";
    const tn = this.trusted();
    if (tn !== null && v.receipt.issuedAt > tn + AUTH_SKEW_MS) return "not-yet-valid";
    const key = canonicalJson(raw);
    if (this.receipts.some((x) => canonicalJson(x.raw) === key)) return "ok";
    for (const other of [...this.receipts.map((x) => x.raw), ...this.decisions]) await this.check(raw, other, keys);
    this.receipts.push({ raw, r: v.receipt, firstVerifiedAt: tn ?? this.now(), firstVerifiedElapsedMs: this.elapsed() });
    this.receipts = this.receipts.sort((a, b) => b.r.issuedAt - a.r.issuedAt).slice(0, RECEIPTS_KEPT);
    return "ok";
  }

  /** Keeps a verified decision for the cross-check (callers verified it). */
  private takeDecision(raw: unknown): void {
    const keys = this.keys();
    const v = verifyRecoveryDecision(raw, keys);
    if ("ok" in v) return;
    const key = canonicalJson(raw);
    if (this.decisions.some((d) => canonicalJson(d) === key)) return;
    for (const other of [...this.receipts.map((x) => x.raw), ...this.decisions]) void this.check(raw, other, keys);
    this.decisions = [raw, ...this.decisions].slice(0, DECISIONS_KEPT);
  }

  /** One pairwise cross-check (§26.7.2); a conflict becomes a held proof. */
  private async check(a: unknown, b: unknown, keys: readonly ReceiptKey[]): Promise<void> {
    const c = crossCheck(a, b, keys);
    if (!c.ok && c.code === "equivocation") await this.recordProof(c.proof);
  }

  /** A proof shown by another holder (a sibling, a device): kept only if it verifies under the receipt keys. */
  offerEquivocationProof(proof: unknown): Promise<boolean> {
    return this.exclusive(async () => {
      const p = proof as EquivocationProof | null;
      if (!p || p.accountId !== this.opts.pin.accountId) return false;
      const c = crossCheck(p.a, p.b, this.keys());
      if (c.ok || c.code !== "equivocation") return false;
      await this.recordProof(c.proof);
      return true;
    });
  }

  private async recordProof(proof: EquivocationProof): Promise<void> {
    const id = equivocationProofId(proof);
    if (this.proofs.some((p) => p.id === id)) return;
    this.proofs.push({ id, proof, foundAt: this.now() });
    await writeFileDurable(join(this.opts.dataDir, EQUIVOCATION_FILE), JSON.stringify(this.proofs)).catch((e: Error) =>
      console.warn(`[auth-state] could not save an equivocation proof: ${e.message}`),
    );
    this.alert({
      kind: "auth-state.equivocation",
      detail: "The control service showed two different views of this account's authorization state. Sensitive actions on this server are refused until an admin re-verifies the account.",
      ok: false,
    });
    void this.opts.source.postEquivocation?.(proof).catch((e: Error) => console.warn(`[auth-state] could not send the equivocation proof: ${e.message}`));
  }

  /**
   * The effect of a verified `server.equivocation-ack` (§26.7.2 R2): an admin who re-verified the chain from genesis on
   * a device clears one held proof, only while this box's own head is the head that device verified (`headVersion`,
   * `headHash`). The cleared proof is dropped from the file before memory (a failed write clears nothing) and the
   * acknowledgement lands in Activity. Freshness returns once no proof is left.
   */
  acknowledgeEquivocation(cmd: Pick<Command, "signer" | "payload">): Promise<{ cleared: string; remaining: number }> {
    return this.exclusive(async () => {
      const p = cmd.payload as { proofId?: unknown; headVersion?: unknown; headHash?: unknown };
      const h = this.head();
      if (!h || p.headVersion !== h.body.version || p.headHash !== h.stateHash) throw new Error("equivocation-ack-head-mismatch");
      const id = p.proofId === UNREADABLE_PROOF_ACK_ID ? "unreadable" : p.proofId;
      if (!this.proofs.some((x) => x.id === id)) throw new Error("equivocation-ack-unknown-proof");
      const rest = this.proofs.filter((x) => x.id !== id);
      await writeFileDurable(join(this.opts.dataDir, EQUIVOCATION_FILE), JSON.stringify(rest));
      this.proofs = rest;
      this.alert({
        kind: "auth-state.equivocation-ack",
        detail: rest.length
          ? "An admin re-verified this account's authorization state and cleared one of the conflicting views this server held. Sensitive actions stay refused until every one is cleared."
          : "An admin re-verified this account's authorization state and cleared the conflicting views this server held. Sensitive actions work again.",
        ok: rest.length === 0,
      });
      return { cleared: String(p.proofId), remaining: rest.length };
    });
  }

  // ── recovery (§32.3) ───────────────────────────────────────────────────

  /**
   * Offers a `recovery-replace` proposal (a delta beside the chain, §28.3 R2): its base must be a state on the box's
   * own chain (an ancestor of the head, with the base hash: P02R), verified against that base, recorded at first
   * sight on both clocks, alerted.
   */
  offerProposal(hopJson: unknown): Promise<ApplyResult> {
    return this.exclusive(() => this.offerProposalLocked(hopJson));
  }

  private async offerProposalLocked(hopJson: unknown): Promise<ApplyResult> {
    const head = this.headState;
    if (!head) return { ok: false, code: "auth-state-unknown" };
    const parsed = parseProposal(hopJson);
    if (!parsed.ok) return refusal(parsed, 0);
    const base = this.stateAt(parsed.hop.body.baseVersion);
    if (!base) return { ok: false, code: "auth-state-unknown" };
    if (base.stateHash !== parsed.hop.body.baseHash) return { ok: false, code: "auth-state-fork" };
    return this.recordProposal(base, head, hopJson);
  }

  private async recordProposal(base: AuthState, head: AuthState, hopJson: unknown): Promise<ApplyResult> {
    const now = this.now();
    const v = verifyProposal(base, hopJson, now, { gym: this.opts.gym });
    if (!v.ok) return refusal(v, 0);
    // A proposal already decided here is never pending again.
    if (this.pending?.proposalHash === v.proposal.proposalHash && this.pending.state !== "pending") {
      return { ok: false, code: this.pending.state === "cancelled" ? "recovery-not-pending" : "recovery-effective" };
    }
    const s = recoveryStep(this.pending, head, { type: "proposal", proposal: v.proposal, elapsed: this.elapsed() }, now, "box");
    if (!s.ok) return refusal(s, 0);
    const fresh = s.record !== this.pending && s.record?.proposalHash !== this.pending?.proposalHash;
    if (fresh && s.record) {
      this.pending = s.record;
      await this.savePending();
      await this.history("seen", s.record);
      this.alert({
        kind: "auth-state.recovery-pending",
        detail: "Someone started a cloud recovery of an admin of this account. It takes effect here after 72 hours unless an admin's recovery factors cancel it.",
        ok: false,
      });
    }
    return { ok: true, moved: false, ...(this.pending?.state === "pending" ? { pending: this.pending.proposalHash } : {}) };
  }

  /** The box's own wait for `proposalHash` (§32.3): both the signed trusted clock and the elapsed clock. */
  private waitPassed(h: string): boolean {
    const p = this.pending;
    if (!p || p.proposalHash !== h || p.state !== "pending" || p.firstSeenElapsed === undefined) return false;
    const tn = this.trusted();
    const delay = (this.headState?.body.recoveryDelaySec ?? Number.MAX_SAFE_INTEGER / 1000) * 1000;
    return tn !== null && tn - p.firstSeenAt >= delay && this.elapsed() - p.firstSeenElapsed >= delay;
  }

  /** Runs the recovery clock: once the box's own wait passed, the effect waiting above the head is adopted. */
  tick(): Promise<boolean> {
    return this.exclusive(async () => {
      const p = this.pending;
      if (!p || p.state !== "pending" || !this.headState || !this.chainEntries || this.above.length === 0) return false;
      if (!this.waitPassed(p.proposalHash)) return false;
      const before = this.headState.stateHash;
      await this.adoptLocked([...this.chainEntries, ...this.above]);
      return this.headState.stateHash !== before;
    });
  }

  /**
   * A cancel `.com` decided and relays (§32.3: only `.com` judges cancels by receipt time): `{ cancel, decision }`. The
   * box verifies the cancel's two signatures itself under the base state (an admin person's authority and the base
   * UMK proof key) and the decision under the receipt keys, then records the proposal cancelled. The retire hop then
   * arrives on the chain.
   */
  offerRelayedCancel(input: unknown): Promise<{ ok: true } | { ok: false; code: HolderCode }> {
    return this.exclusive(() => this.offerRelayedCancelLocked(input));
  }

  private async offerRelayedCancelLocked(input: unknown): Promise<{ ok: true } | { ok: false; code: HolderCode }> {
    const rec = this.pending;
    if (!this.headState) return { ok: false, code: "auth-state-unknown" };
    if (!rec || rec.state !== "pending") return { ok: false, code: "recovery-not-pending" };
    const x = (input ?? {}) as { cancel?: unknown; decision?: unknown };
    const base = this.stateAt(rec.baseVersion);
    if (!base || base.stateHash !== rec.baseHash) return { ok: false, code: "auth-state-unknown" };
    const v = verifyRecoveryCancel(base, rec, x.cancel, undefined, undefined, { gym: this.opts.gym });
    if (!v.ok) return { ok: false, code: v.code };
    const d = verifyRecoveryDecision(x.decision, this.keys());
    if ("ok" in d) return { ok: false, code: d.code === "receipt-bad" ? "receipt-bad" : d.code };
    this.takeDecision(x.decision);
    const s = recoveryStep(rec, this.headState, { type: "cancel", proposalHash: rec.proposalHash, issuedAt: v.cancel.issuedAt, decision: d }, this.now(), "box");
    if (!s.ok) return s;
    if (s.record?.state !== "cancelled") return { ok: false, code: "recovery-not-pending" };
    this.pending = s.record;
    await this.savePending();
    await this.history("cancelled", s.record);
    this.alert({ kind: "auth-state.recovery-cancelled", detail: "An admin's recovery factors cancelled the pending cloud recovery.", ok: true });
    return { ok: true };
  }

  private async savePending(): Promise<void> {
    const path = join(this.opts.dataDir, RECOVERY_PENDING_FILE);
    await mkdir(dirname(path), { recursive: true });
    await writeFileDurable(path, JSON.stringify(this.pending));
  }

  /** `recovery/history.jsonl` (§32.3): append-only, every proposal seen, restart, cancel and effect. */
  private async history(event: RecoveryHistoryEvent, rec: RecoveryPendingRecord): Promise<void> {
    const path = join(this.opts.dataDir, RECOVERY_HISTORY_FILE);
    await mkdir(dirname(path), { recursive: true });
    const prev = await readFile(path, "utf8").catch(() => "");
    const line = JSON.stringify({
      event,
      at: this.now(),
      elapsed: this.elapsed(),
      proposalHash: rec.proposalHash,
      person: rec.person,
      baseVersion: rec.baseVersion,
      cancelBy: rec.cancelBy,
      ...(rec.decision ? { decision: rec.decision } : {}),
    });
    await writeFileDurable(path, `${prev}${line}\n`);
  }

  // ── alerts ─────────────────────────────────────────────────────────────

  private alertFork(version: number): void {
    this.alert({
      kind: "auth-state.fork",
      detail: `The control service offered a different authorization state at version ${version} than this server accepted. It was refused.`,
      ok: false,
    });
  }

  private alert(a: AuthStateAlert): void {
    try {
      this.opts.alert?.(a);
    } catch {
      /* alerting never breaks the holder */
    }
  }
}

function receiptPendingHash(r: unknown): string | null {
  const p = (r as { pending?: unknown } | null | undefined)?.pending;
  if (typeof p !== "string" || p === "none") return null;
  return receiptPending(p)?.proposalHash ?? null;
}

function effectProposalHash(e: unknown): string | null {
  const p = parseProposal((e as { delta?: unknown })?.delta);
  return p.ok ? proposalHash(p.hop) : null;
}

function versionOf(x: unknown): number {
  const v = (x as { body?: { version?: unknown } })?.body?.version;
  return typeof v === "number" && Number.isSafeInteger(v) ? v : 0;
}

function refusal(r: AuthRefusal, at: number): ApplyResult {
  return r.got !== undefined ? { ok: false, code: r.code, at, got: r.got } : { ok: false, code: r.code, at };
}
