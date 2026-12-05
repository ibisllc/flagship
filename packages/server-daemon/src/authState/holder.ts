/**
 * The box's holder of the account's authorization state (pq-suites.md §28.3-§28.7, §32.3; q01-plan-v2 P05).
 *
 * - Verifies every hop from the genesis the recipe pinned (`accountId`, `genesisHash`; the recipe's head
 *   `headVersion`/`headHash` must be reached before the box registers).
 * - Persists the newest accepted head and its floor (store.ts) and refuses a lower version (`auth-state-rollback`)
 *   or another hash at an accepted version (`auth-state-fork`, refused and alerted).
 * - Keeps the head receipts P46 verified, in memory only (a receipt verified before a restart never counts,
 *   §26.7.4), for the 24-hour freshness rule (§26.7.3, `receiptFreshness`).
 * - Is a stateful holder of `recovery-replace` (§32.3 R2): a proposal (a per-person delta beside the chain) is
 *   recorded at first sight, a hop touching the person being recovered is refused while it waits, a cancel `.com`
 *   decided is taken with its decision. Interim until P05R/P46: the walk stops at an effect entry (the box's own
 *   wait on the elapsed clock and the receipt-key check of the decision are P05R's and P46's), so a recovery never
 *   takes effect here before then (a stall, never early authority).
 *
 * The holder never takes `.com`'s word for anything: `.com` can withhold a newer state (documented limit, §28.8)
 * but every hop is verified here.
 */
import { join } from "node:path";
import {
  commandVerdict,
  decisionFields,
  holderCheck,
  hopTouchesPerson,
  isEffectEntry,
  parseProposal,
  proposalHash,
  receiptFreshness,
  recoveryStep,
  stateHash,
  verifyChain,
  verifyHop,
  verifyProposal,
  verifyRecoveryCancel,
  type AuthHeadRef,
  type AuthHop,
  type AuthRefusal,
  type AuthState,
  type AuthStateCode,
  type Command,
  type CommandFreshness,
  type CommandRefusal,
  type RecoveryPendingRecord,
  type VerifiedHeadReceipt,
} from "@flagship/protocol";
import type { BoxCommandState } from "../commandGate.js";
import { performance } from "node:perf_hooks";
import { keepCorruptAside, readStateFile, writeFileDurable } from "../durableFile.js";
import { trustedNow } from "../trustedClock.js";
import type { AuthStateSource } from "./source.js";
import { AuthStateStore, KNOWN_HASHES_KEPT, type HeadFile } from "./store.js";

export const RECOVERY_PENDING_FILE = "recovery-pending.json";
/** Every accepted hop from genesis to the head: keyd replays it for the `/boot` projection (keyd authority.ts). */
export const CHAIN_FILE = "auth-chain.json";
/** Head receipts kept (newest first); older ones never decide freshness once a newer one is held. */
export const RECEIPTS_KEPT = 16;

/** The fields of a head receipt P46 verified (signature, key certificate, account): §26.7.2. */
export type HeadReceiptFields = Pick<VerifiedHeadReceipt, "accountId" | "version" | "stateHash" | "pending" | "issuedAt">;

/** The protocol codes plus the gate's "no trusted head here" (§26.5 `auth-state-unknown`). */
export type HolderCode = AuthStateCode | "auth-state-unknown";

/** What the recipe pins (§28.5): the account, its genesis, and the head the creating device saw. */
export interface AuthStatePin {
  accountId: string;
  genesisHash: string;
  headVersion?: number;
  headHash?: string;
}

export type AuthStateAlertKind =
  | "auth-state.fork"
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
  now?: () => number;
  /** Gym builds accept another recoveryDelaySec (§28.1). */
  gym?: boolean;
  /** The box's elapsed clock (§26.7.4); defaults to the process's monotonic clock. P05R adds the TPM clock. */
  elapsed?: () => number;
  alert?: (a: AuthStateAlert) => void;
  /** Called after the head moves (the `/boot` projection writer listens here). */
  onHead?: (state: AuthState) => void;
}

export type ApplyResult =
  | { ok: true; moved: boolean; pending?: string }
  | { ok: false; code: HolderCode; at?: number; got?: string };

export interface DeviceBookEntry {
  id: string;
  kind: string;
  custody: string;
  permissions: readonly string[];
  expiresAt?: number;
}

export class BoxAuthStateHolder {
  private readonly store: AuthStateStore;
  private readonly now: () => number;
  private headState: AuthState | null = null;
  private headFile: HeadFile | null = null;
  /** The accepted chain from genesis, or null when it is not held (then the next sync fetches it). */
  private chainHops: AuthHop[] | null = null;
  private floor: AuthHeadRef | null = null;
  private known = new Map<number, string>();
  private st: HolderStatus = "none";
  private closedReason: string | null = null;
  /** Verified head receipts with this holder's own measurements; never persisted (§26.7.4 reboot rule). */
  private receipts: { r: HeadReceiptFields; firstVerifiedAt: number; verifiedElapsed: number }[] = [];
  /** The last recovery record, in any state. */
  private pending: RecoveryPendingRecord | null = null;
  private readonly elapsed: () => number;
  private turn: Promise<unknown> = Promise.resolve();

  constructor(private readonly opts: BoxAuthStateHolderOptions) {
    this.store = new AuthStateStore(opts.dataDir);
    this.now = opts.now ?? trustedNow;
    this.elapsed = opts.elapsed ?? (() => performance.now());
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
    const last = list[list.length - 1] as AuthHop;
    try {
      if (stateHash(last.body) !== this.headState!.stateHash) return;
    } catch {
      return;
    }
    this.chainHops = list as AuthHop[];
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
      // A lost proposal restarts its delay when .com offers it again: the safe direction.
      await keepCorruptAside(path, r.kind === "unreadable" ? r.error : new Error("not a recovery record"), "A pending account recovery, if any, restarts its 72-hour wait.");
      return;
    }
    const p = rec as RecoveryPendingRecord;
    if (proposalHash(p.hop) !== p.proposalHash) {
      await keepCorruptAside(path, new Error("proposal hash mismatch"), "A pending account recovery, if any, restarts its 72-hour wait.");
      return;
    }
    this.pending = p;
  }

  // ── reads ──────────────────────────────────────────────────────────────

  status(): HolderStatus {
    return this.st;
  }

  closedBecause(): string | null {
    return this.closedReason;
  }

  /** The accepted head, or null while none is held or the holder is closed. */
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

  /** The accepted chain from genesis to the head, or null when it is not held locally. */
  chain(): AuthHop[] | null {
    return this.head() ? this.chainHops : null;
  }

  pendingRecovery(): RecoveryPendingRecord | null {
    return this.pending?.state === "pending" ? this.pending : null;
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

  /** §26.7.3 over the held receipts: a credential's own signature never makes the head fresh. */
  freshness(_cmd?: Pick<Command, "signer" | "issuedAt">): "fresh" | "needs-fetch" | HolderCode {
    const h = this.head();
    if (!h) return "auth-state-unknown";
    const e = this.elapsed();
    return receiptFreshness(
      { accountId: h.body.accountId, version: h.body.version, stateHash: h.stateHash },
      this.receipts.map((x) => ({ ...x.r, firstVerifiedAt: x.firstVerifiedAt, elapsedSinceVerifyMs: e - x.verifiedElapsed, verifiedThisBoot: true })),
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
        return f === "fresh" || f === "needs-fetch" ? f : "auth-state-stale";
      },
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

  // ── fetch and apply ────────────────────────────────────────────────────

  /**
   * Fetches what `.com` holds and applies it: the chain from genesis while nothing is trusted (none or closed), else
   * the hops above the head when `.com`'s head is newer. Then the checkpoints and the recovery tick. Resolves true
   * when the head moved. Network errors propagate; refusals do not (the head stays).
   */
  sync(): Promise<boolean> {
    return this.exclusive(async () => {
      const before = this.headState?.stateHash ?? null;
      const accountId = this.opts.pin.accountId;
      const trusted = this.st === "ok" || this.st === "behind-recipe";
      if (!trusted) {
        await this.replayFromGenesisLocked();
      } else {
        const ref = await this.opts.source.head(accountId);
        if (ref) {
          const c = holderCheck(this.floor, ref, this.known);
          if (!c.ok) {
            if (c.code === "auth-state-fork") this.alertFork(ref.version);
            // A lower head is .com withholding (documented limit); refused, nothing to alert.
          } else if (c.result === "advance") {
            await this.fetchAboveLocked();
          }
        }
      }
      if ((this.st === "ok" || this.st === "behind-recipe") && !this.chainHops) await this.refetchChainLocked();
      if (this.pending?.state === "pending" && this.opts.source.recoveryCancel) {
        const relayed = await this.opts.source.recoveryCancel(accountId, this.pending.proposalHash);
        if (relayed) await this.offerRelayedCancelLocked(relayed);
      }
      return (this.headState?.stateHash ?? null) !== before;
    });
  }

  /** Offers hops received another way (a push); same rules as `sync`. */
  offerHops(hops: unknown[]): Promise<ApplyResult> {
    return this.exclusive(() => this.applyLocked(hops));
  }

  private async fetchAboveLocked(): Promise<void> {
    for (let guard = 0; guard < 64; guard++) {
      const from = (this.headState?.body.version ?? 0) + 1;
      const hops = await this.opts.source.hops(this.opts.pin.accountId, from);
      if (hops.length === 0) return;
      const r = await this.applyLocked(hops);
      if (!r.ok || !r.moved || r.pending) return;
    }
  }

  /** A held head without its chain (the chain file was lost): fetch it again, keep it only if it ends at the head. */
  private async refetchChainLocked(): Promise<void> {
    const head = this.headState!;
    const all: unknown[] = [];
    for (let guard = 0; guard < 64 && all.length < head.body.version; guard++) {
      const got = await this.opts.source.hops(this.opts.pin.accountId, all.length + 1);
      if (got.length === 0) break;
      all.push(...got);
    }
    const hops = all.filter((h) => !isEffectEntry(h) && versionOf(h) <= head.body.version).sort((a, b) => versionOf(a) - versionOf(b));
    if (hops.length !== head.body.version) return;
    let st: AuthState | null = null;
    const now = this.now();
    for (const raw of hops) {
      const r = verifyHop(st, raw, st?.records, now, { gym: this.opts.gym });
      if (!r.ok) return;
      st = r.state;
    }
    if (!st || st.stateHash !== head.stateHash || stateHash((hops[0] as AuthHop).body) !== this.opts.pin.genesisHash) return;
    this.chainHops = hops as AuthHop[];
    await writeFileDurable(join(this.opts.dataDir, CHAIN_FILE), JSON.stringify(this.chainHops));
  }

  private async replayFromGenesisLocked(): Promise<void> {
    const all: unknown[] = [];
    for (let guard = 0; guard < 64; guard++) {
      const got = await this.opts.source.hops(this.opts.pin.accountId, all.length + 1);
      if (got.length === 0) break;
      all.push(...got);
    }
    if (all.length > 0) await this.applyLocked(all);
  }

  /**
   * Applies hops in order. From an untrusted start (none / closed) the chain must begin at genesis and the result is
   * committed only when it reaches the floor (closed) — a shorter chain is a rollback. An effect entry (§28.3 R2)
   * stops the walk (interim until P05R: the box's own wait and the decision check); while a recovery is pending, a
   * hop touching the person being recovered is refused (`recovery-pending`, §32.3).
   */
  private async applyLocked(input: unknown[]): Promise<ApplyResult> {
    const now = this.now();
    const stopAt = input.findIndex((e) => isEffectEntry(e));
    const hops = (stopAt >= 0 ? input.slice(0, stopAt) : [...input]).sort((a, b) => versionOf(a) - versionOf(b));
    const trusted = this.st === "ok" || this.st === "behind-recipe";
    let work: AuthState | null = trusted ? this.headState : null;
    let workHop: AuthHop | null = trusted ? this.headFile!.hop : null;
    // The chain walked so far: the held chain (null when trusted without one: the walk keeps only new hops), else
    // every hop from genesis.
    let walked: AuthHop[] | null = trusted ? (this.chainHops ? [...this.chainHops] : null) : [];
    const known = new Map(this.known);
    let moved = false;
    for (let i = 0; i < hops.length; i++) {
      const raw = hops[i];
      const v = versionOf(raw);
      if (work && v <= work.body.version) {
        let h: string;
        try {
          h = stateHash((raw as AuthHop).body);
        } catch {
          return { ok: false, code: "bad-encoding", at: i };
        }
        const k = v === work.body.version ? work.stateHash : known.get(v);
        if (k !== undefined && k !== h) {
          this.alertFork(v);
          return { ok: false, code: "auth-state-fork", at: i };
        }
        continue;
      }
      if (work && v > work.body.version + 1) break;
      if (!work && v !== 1) return { ok: false, code: "auth-state-chain", at: i };
      const r = verifyHop(work, raw, work?.records, now, { gym: this.opts.gym });
      if (!r.ok) return refusal(r, i);
      const next = r.state;
      if (!work) {
        if (next.body.accountId !== this.opts.pin.accountId || next.stateHash !== this.opts.pin.genesisHash) return { ok: false, code: "auth-state-chain", at: i };
      }
      if (this.pending?.state === "pending" && work) {
        const st = recoveryStep(this.pending, work, { type: "hop", touches: hopTouchesPerson(work.body, next.body, this.pending.person) }, now, "box");
        if (!st.ok) return refusal(st, i);
      }
      if (work) known.set(work.body.version, work.stateHash);
      work = next;
      workHop = raw as AuthHop;
      walked?.push(raw as AuthHop);
    }
    if (!work || (trusted && work === this.headState)) return { ok: true, moved };
    if (!trusted) {
      const f = this.floorCheck(work, known);
      if (!f.ok) return f;
    }
    const c = await this.commitLocked(work, workHop!, known, now, walked);
    if (!c.ok) return c;
    return { ok: true, moved: true, ...(stopAt >= 0 && this.pending ? { pending: this.pending.proposalHash } : {}) };
  }

  /** A chain replayed from an untrusted start must reach the floor with the floor's hash (§28.5). */
  private floorCheck(work: AuthState, known: Map<number, string>): { ok: true } | { ok: false; code: HolderCode } {
    if (!this.floor) return { ok: true };
    if (work.body.version < this.floor.version) return { ok: false, code: "auth-state-rollback" };
    const atFloor = work.body.version === this.floor.version ? work.stateHash : known.get(this.floor.version);
    if (atFloor !== undefined && atFloor !== this.floor.stateHash) {
      this.alertFork(this.floor.version);
      return { ok: false, code: "auth-state-fork" };
    }
    return { ok: true };
  }

  private async commitLocked(
    state: AuthState,
    hop: AuthHop,
    known: Map<number, string>,
    now: number,
    chain: AuthHop[] | null,
  ): Promise<{ ok: true } | { ok: false; code: HolderCode }> {
    const kept = [...known.entries()].filter(([v]) => v < state.body.version).sort((a, b) => a[0] - b[0]).slice(-KNOWN_HASHES_KEPT);
    const file: HeadFile = {
      v: 1,
      accountId: this.opts.pin.accountId,
      genesisHash: this.opts.pin.genesisHash,
      version: state.body.version,
      stateHash: state.stateHash,
      acceptedAt: now,
      hop,
      records: [...state.records.values()],
      known: kept,
    };
    const fullChain = chain && chain.length === state.body.version ? chain : null;
    if (fullChain) await writeFileDurable(join(this.opts.dataDir, CHAIN_FILE), JSON.stringify(fullChain));
    await this.store.save(file);
    this.setHead(file, state);
    this.chainHops = fullChain;
    // Receipts naming older versions can no longer make the head fresh.
    this.receipts = this.receipts.filter((x) => x.r.version >= state.body.version);
    try {
      this.opts.onHead?.(state);
    } catch (e) {
      console.warn(`[auth-state] head listener failed: ${(e as Error).message}`);
    }
    return { ok: true };
  }

  // ── head receipts (§26.7) ──────────────────────────────────────────────

  /**
   * Offers a head receipt P46 has verified (signature, key certificate, this account). Kept with this holder's first
   * verification time and elapsed clock; one naming a newer version makes the box fetch it (§26.7.3 rule 2).
   */
  offerReceipt(r: HeadReceiptFields): Promise<"fresh" | "needs-fetch" | HolderCode> {
    return this.exclusive(async () => {
      if (!this.head()) return "auth-state-unknown";
      if (r.accountId !== this.opts.pin.accountId) return "bad-encoding";
      const key = `${r.version}|${r.stateHash}|${r.issuedAt}|${r.pending}`;
      if (!this.receipts.some((x) => `${x.r.version}|${x.r.stateHash}|${x.r.issuedAt}|${x.r.pending}` === key)) {
        this.receipts.push({ r: { ...r }, firstVerifiedAt: this.now(), verifiedElapsed: this.elapsed() });
        this.receipts = this.receipts.sort((a, b) => b.r.issuedAt - a.r.issuedAt).slice(0, RECEIPTS_KEPT);
      }
      if (r.version > this.headState!.body.version) await this.fetchAboveLocked();
      return this.freshness();
    });
  }

  // ── recovery (§32.3) ───────────────────────────────────────────────────

  /**
   * Offers a `recovery-replace` proposal (a delta beside the chain, §28.3 R2): verified against its base state (the
   * held chain), recorded at first sight with the elapsed clock (§32.3 "Boxes"), alerted.
   */
  offerProposal(hopJson: unknown): Promise<ApplyResult> {
    return this.exclusive(async () => {
      const head = this.headState;
      if (!head) return { ok: false, code: "auth-state-unknown" };
      const base = this.stateAt(hopVersionOf(hopJson));
      if (!base) return { ok: false, code: "auth-state-unknown" };
      const now = this.now();
      const v = verifyProposal(base, hopJson, now, { gym: this.opts.gym });
      if (!v.ok) return refusal(v, 0);
      const s = recoveryStep(this.pending, head, { type: "proposal", proposal: v.proposal, elapsed: this.elapsed() }, now, "box");
      if (!s.ok) return refusal(s, 0);
      const fresh = s.record !== this.pending;
      this.pending = s.record;
      if (fresh && s.record) {
        await this.savePending();
        this.alert({
          kind: "auth-state.recovery-pending",
          detail: "Someone started a cloud recovery of an admin of this account. It takes effect here after 72 hours unless an admin's recovery factors cancel it.",
          ok: false,
        });
      }
      return { ok: true, moved: false, ...(s.record ? { pending: s.record.proposalHash } : {}) };
    });
  }

  /** The state at `version` from the held chain (the head itself when it is the head), or null. */
  private stateAt(version: number): AuthState | null {
    const head = this.headState;
    if (!head || version < 1) return null;
    if (version === head.body.version) return head;
    if (!this.chainHops || version > this.chainHops.length) return null;
    const r = verifyChain(this.chainHops.slice(0, version), this.now(), { gym: this.opts.gym });
    return r.ok ? r.state : null;
  }

  /** Runs the recovery clock. Interim until P05R: without a verified decision a pending recovery stays pending. */
  tick(): Promise<boolean> {
    return this.exclusive(async () => {
      if (!this.pending || this.pending.state !== "pending" || !this.headState) return false;
      const s = recoveryStep(this.pending, this.headState, { type: "tick", elapsed: this.elapsed() }, this.now(), "box");
      if (s.ok && s.record !== this.pending) {
        this.pending = s.record;
        await this.savePending();
      }
      return false;
    });
  }

  /**
   * A cancel `.com` decided and relays (§32.3: only `.com` judges cancels by receipt time): `{ cancel, decision }`. The
   * box verifies the cancel's two signatures itself under the base state (an admin person's authority and the base
   * UMK proof key) and takes it with the `cancelled` decision (interim: the decision's fields only; P46 adds its
   * receipt-key signature). The retire hop then arrives on the chain.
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
    const d = decisionFields(x.decision);
    if ("ok" in d) return { ok: false, code: d.code };
    const s = recoveryStep(rec, this.headState, { type: "cancel", proposalHash: rec.proposalHash, issuedAt: v.cancel.issuedAt, decision: d }, this.now(), "box");
    if (!s.ok) return s;
    if (s.record?.state !== "cancelled") return { ok: false, code: "recovery-not-pending" };
    this.pending = s.record;
    await this.savePending();
    this.alert({ kind: "auth-state.recovery-cancelled", detail: "An admin's recovery factors cancelled the pending cloud recovery.", ok: true });
    return { ok: true };
  }

  private savePending(): Promise<void> {
    return writeFileDurable(join(this.opts.dataDir, RECOVERY_PENDING_FILE), JSON.stringify(this.pending));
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

function versionOf(x: unknown): number {
  const v = (x as { body?: { version?: unknown }; version?: unknown })?.body?.version ?? (x as { version?: unknown })?.version;
  return typeof v === "number" && Number.isSafeInteger(v) ? v : 0;
}

function hopVersionOf(x: unknown): number {
  const v = (x as { body?: { baseVersion?: unknown } })?.body?.baseVersion;
  return typeof v === "number" && Number.isSafeInteger(v) ? v : 0;
}

function refusal(r: AuthRefusal, at: number): ApplyResult {
  return r.got !== undefined ? { ok: false, code: r.code, at, got: r.got } : { ok: false, code: r.code, at };
}
