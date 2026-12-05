/**
 * The box's holder of the account's authorization state (pq-suites.md §28.3-§28.7, §32.3; q01-plan-v2 P05).
 *
 * - Verifies every hop from the genesis the recipe pinned (`accountId`, `genesisHash`; the recipe's head
 *   `headVersion`/`headHash` must be reached before the box registers).
 * - Persists the newest accepted head and its floor (store.ts) and refuses a lower version (`auth-state-rollback`)
 *   or another hash at an accepted version (`auth-state-fork`, refused and alerted).
 * - Keeps the checkpoints `.com` relays, verified against the head, for the 24-hour rule (§28.7).
 * - Is a stateful holder of `recovery-replace` (§32.3): a proposal waits its own 72 h from first sight here, a
 *   surviving admin's hop voids it, a `recovery.cancel` command cancels it.
 *
 * The holder never takes `.com`'s word for anything: `.com` can withhold a newer state (documented limit, §28.8)
 * but every hop and checkpoint is verified here.
 */
import { join } from "node:path";
import {
  canCancelRecoveryIn,
  commandCanonical,
  parseCommand,
  TAG_COMMAND_V1,
  verifyCredentialSignature,
  freshnessDetail,
  holderCheck,
  recoveryStep,
  stateHash,
  verifyCheckpoint,
  verifyHop,
  type AuthHeadRef,
  type AuthHop,
  type AuthRefusal,
  type AuthState,
  type AuthStateCode,
  type Command,
  type CommandFreshness,
  type RecoveryPendingRecord,
} from "@flagship/protocol";
import type { BoxCommandState } from "../commandGate.js";
import { keepCorruptAside, readStateFile, writeFileDurable } from "../durableFile.js";
import { trustedNow } from "../trustedClock.js";
import type { AuthStateSource } from "./source.js";
import { AuthStateStore, KNOWN_HASHES_KEPT, type HeadFile } from "./store.js";

export const CHECKPOINTS_FILE = "auth-checkpoints.json";
export const RECOVERY_PENDING_FILE = "recovery-pending.json";
/** Every accepted hop from genesis to the head: keyd replays it for the `/boot` projection (keyd authority.ts). */
export const CHAIN_FILE = "auth-chain.json";
/** Checkpoints kept (newest first); older ones never decide freshness once a newer one is held. */
export const CHECKPOINTS_KEPT = 16;
const DAY_MS = 86_400_000;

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
  | "auth-state.recovery-void"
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
  /** Gym builds only: a shorter retry delay and window (§32.3). */
  recoveryTiming?: { retryDelayMs?: number; retryWindowMs?: number };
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
  private checkpoints: unknown[] = [];
  /** The last recovery record, in any state: a cancelled one decides whether the next proposal is a retry (§32.3). */
  private pending: RecoveryPendingRecord | null = null;
  /** Whether `.com` served the pending proposal as its head at the last sync (a box applies it only then, §32.3). */
  private lastComHead = false;
  private turn: Promise<unknown> = Promise.resolve();

  constructor(private readonly opts: BoxAuthStateHolderOptions) {
    this.store = new AuthStateStore(opts.dataDir);
    this.now = opts.now ?? trustedNow;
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
    await this.loadCheckpoints();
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

  private async loadCheckpoints(): Promise<void> {
    const path = join(this.opts.dataDir, CHECKPOINTS_FILE);
    const r = await readStateFile(path);
    if (r.kind === "missing") return;
    let list: unknown;
    try {
      list = r.kind === "ok" ? JSON.parse(r.text) : null;
    } catch {
      list = null;
    }
    if (!Array.isArray(list)) {
      // Checkpoints are only freshness evidence: losing them makes sensitive orders wait for a new one.
      await keepCorruptAside(path, r.kind === "unreadable" ? r.error : new Error("not a checkpoint list"), "Sensitive orders wait for a new checkpoint.");
      return;
    }
    this.checkpoints = list;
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
      typeof (rec as RecoveryPendingRecord).effectAt === "number" && typeof (rec as RecoveryPendingRecord).cancelBy === "number" &&
      (rec as RecoveryPendingRecord).hop?.body?.transition === "recovery-replace";
    if (!ok) {
      // A lost proposal restarts its delay when .com offers it again: the safe direction.
      await keepCorruptAside(path, r.kind === "unreadable" ? r.error : new Error("not a recovery record"), "A pending account recovery, if any, restarts its 72-hour wait.");
      return;
    }
    const p = rec as RecoveryPendingRecord;
    if (stateHash(p.hop.body) !== p.proposalHash) {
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

  /** §28.7 over the held checkpoints (newest first), with the command as its own checkpoint when admin-signed. */
  freshness(cmd?: Pick<Command, "signer" | "issuedAt">): "fresh" | "needs-fetch" | HolderCode {
    const h = this.head();
    if (!h) return "auth-state-unknown";
    return freshnessDetail(h, this.checkpoints, this.now(), cmd ? { signer: cmd.signer, issuedAt: cmd.issuedAt } : undefined);
  }

  /** The view the command gate (commandGate.ts) checks commands against; null while no trusted head is held. */
  commandState(): BoxCommandState | null {
    const h = this.head();
    if (!h) return null;
    const records: Record<string, { edPub: string; mldsaPub: string }> = {};
    for (const [k, r] of h.records) records[k] = { edPub: r.edPub, mldsaPub: r.mldsaPub };
    return {
      head: { body: { accountId: h.body.accountId, version: h.body.version, credentials: h.body.credentials }, stateHash: h.stateHash },
      records,
      freshness: (cmd: Command): CommandFreshness => {
        const f = this.freshness(cmd);
        return f === "fresh" || f === "needs-fetch" ? f : "auth-state-stale";
      },
    };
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
        // A box applies a pending recovery only when .com serves it as its head (§32.3, "boxes follow .com").
        this.lastComHead = await this.comHoldsProposalLocked(ref);
        if (ref && !this.lastComHead) {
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
      await this.refreshCheckpointsLocked();
      // A recovery that takes effect here may have newer hops on top of it at .com.
      if (await this.tickLocked(this.lastComHead)) await this.fetchAboveLocked();
      return (this.headState?.stateHash ?? null) !== before;
    });
  }

  /** Offers hops received another way (a push); same rules as `sync`. */
  offerHops(hops: unknown[]): Promise<ApplyResult> {
    return this.exclusive(() => this.applyLocked(hops));
  }

  /** True when `.com`'s chain holds the pending proposal at its version (as its head or below newer hops). */
  private async comHoldsProposalLocked(ref: AuthHeadRef | null): Promise<boolean> {
    const p = this.pending;
    if (!ref || !p || p.state !== "pending") return false;
    const v = p.hop.body.version;
    if (ref.version < v) return false;
    if (ref.version === v) return ref.stateHash === p.proposalHash;
    const hops = await this.opts.source.hops(this.opts.pin.accountId, v);
    const at = hops.find((h) => versionOf(h) === v) as AuthHop | undefined;
    try {
      return !!at && stateHash(at.body) === p.proposalHash;
    } catch {
      return false;
    }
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
    const hops = all.filter((h) => versionOf(h) <= head.body.version).sort((a, b) => versionOf(a) - versionOf(b));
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
   * committed only when it reaches the floor (closed) — a shorter chain is a rollback. A `recovery-replace` above the
   * recipe head and the floor becomes a pending proposal (§32.3) and stops the walk.
   */
  private async applyLocked(input: unknown[]): Promise<ApplyResult> {
    const now = this.now();
    const hops = [...input].sort((a, b) => versionOf(a) - versionOf(b));
    const trusted = this.st === "ok" || this.st === "behind-recipe";
    let work: AuthState | null = trusted ? this.headState : null;
    let workHop: AuthHop | null = trusted ? this.headFile!.hop : null;
    // The chain walked so far: the held chain (null when trusted without one: the walk keeps only new hops), else
    // every hop from genesis.
    let walked: AuthHop[] | null = trusted ? (this.chainHops ? [...this.chainHops] : null) : [];
    const known = new Map(this.known);
    let moved = false;
    let voidRecord: RecoveryPendingRecord | null = null;
    const vouched = Math.max(this.opts.pin.headVersion ?? 0, this.floor?.version ?? 0);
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
      // The box already accepted (floor) or the recipe vouches for every version up to `vouched`.
      if (next.body.transition === "recovery-replace" && next.body.version > vouched) {
        if (!trusted || work !== this.headState) {
          // A proposal on top of an uncommitted walk: commit the walk first, then take the proposal on the new head.
          if (!trusted) {
            const f = this.floorCheck(work!, known);
            if (!f.ok) return f;
          }
          const committed = await this.commitLocked(work!, workHop!, known, now, walked);
          if (!committed.ok) return committed;
          moved = true;
        }
        const s = recoveryStep(this.pending, this.headState!, { type: "proposal", hop: raw as AuthHop }, now, "box", this.recoveryOpts());
        if (!s.ok) return refusal(s, i);
        const fresh = s.record !== this.pending;
        this.pending = s.record;
        if (fresh && s.record) {
          await this.savePending();
          this.alert({
            kind: "auth-state.recovery-pending",
            detail: `Someone started a cloud recovery of this account. It takes effect here after 72 hours unless an admin device cancels it.`,
            ok: false,
          });
        }
        return { ok: true, moved, pending: s.record?.proposalHash };
      }
      if ((next.body.transition === "change" || next.body.transition === "umk-rotate") && this.pending?.state === "pending" && work) {
        // While a recovery is pending only a qualified admin (O-12, canCancelRecovery) may change the state, and that
        // change voids the proposal; any other change, and every change during a retry, is refused (§32.3).
        const signer = (raw as AuthHop).sigs.find((x) => x.role === "credential")?.cred ?? "";
        const qualified = canCancelRecoveryIn(work, signer, now);
        const s = recoveryStep(this.pending, work, { type: "hop", transition: next.body.transition, qualified }, now, "box", this.recoveryOpts());
        if (!s.ok) return refusal(s, i);
        voidRecord = s.record;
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
    if (voidRecord && this.pending?.state === "pending") {
      this.pending = voidRecord;
      await this.savePending();
      this.alert({ kind: "auth-state.recovery-void", detail: "An admin device changed the account, so the pending cloud recovery no longer applies here.", ok: true });
    }
    return { ok: true, moved: true };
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
    // Checkpoints naming older versions can no longer make the head fresh.
    this.checkpoints = this.checkpoints.filter((c) => versionOf(c) >= state.body.version);
    await this.saveCheckpoints();
    try {
      this.opts.onHead?.(state);
    } catch (e) {
      console.warn(`[auth-state] head listener failed: ${(e as Error).message}`);
    }
    return { ok: true };
  }

  // ── checkpoints ────────────────────────────────────────────────────────

  /** Offers one checkpoint (a push, or one `.com` relayed). Kept when valid or naming a newer state. */
  offerCheckpoint(cp: unknown): Promise<"ok" | "needs-fetch" | HolderCode> {
    return this.exclusive(async () => {
      const r = this.addCheckpoint(cp);
      if (r === "ok" || r === "needs-fetch") await this.saveCheckpoints();
      return r;
    });
  }

  private addCheckpoint(cp: unknown): "ok" | "needs-fetch" | HolderCode {
    const h = this.head();
    if (!h) return "auth-state-unknown";
    const now = this.now();
    const r = verifyCheckpoint(h, cp, now);
    if (r !== "ok" && r !== "needs-fetch") return r;
    const key = JSON.stringify(cp);
    if (!this.checkpoints.some((c) => JSON.stringify(c) === key)) this.checkpoints.push(cp);
    this.checkpoints = this.checkpoints
      .filter((c) => now - issuedAtOf(c) <= DAY_MS + 300_000)
      .sort((a, b) => issuedAtOf(b) - issuedAtOf(a))
      .slice(0, CHECKPOINTS_KEPT);
    return r;
  }

  private async refreshCheckpointsLocked(): Promise<void> {
    if (!this.head()) return;
    const list = await this.opts.source.checkpoints(this.opts.pin.accountId);
    let changed = false;
    let newer = false;
    for (const cp of list) {
      const r = this.addCheckpoint(cp);
      if (r === "ok" || r === "needs-fetch") changed = true;
      if (r === "needs-fetch") newer = true;
    }
    if (changed) await this.saveCheckpoints();
    // A checkpoint naming a newer version: fetch once (§28.7 rule 2).
    if (newer) await this.fetchAboveLocked();
  }

  private saveCheckpoints(): Promise<void> {
    return writeFileDurable(join(this.opts.dataDir, CHECKPOINTS_FILE), JSON.stringify(this.checkpoints));
  }

  // ── recovery (§32.3) ───────────────────────────────────────────────────

  /** Runs the recovery clock: a pending proposal whose delay has passed becomes the head. */
  tick(): Promise<boolean> {
    return this.exclusive(() => this.tickLocked(this.lastComHead));
  }

  private async tickLocked(comHead: boolean): Promise<boolean> {
    if (!this.pending || this.pending.state !== "pending" || !this.headState) return false;
    const now = this.now();
    const s = recoveryStep(this.pending, this.headState, { type: "tick", comHead }, now, "box", this.recoveryOpts());
    if (!s.ok || !s.accept) return false;
    const v = verifyHop(this.headState, s.accept, this.headState.records, now, { gym: this.opts.gym });
    if (!v.ok) {
      // The head moved under the proposal without voiding it (cannot happen through applyLocked); drop it.
      this.pending = { ...this.pending, state: "void" };
      await this.savePending();
      return false;
    }
    const known = new Map(this.known);
    known.set(this.headState.body.version, this.headState.stateHash);
    this.pending = s.record;
    await this.savePending();
    const c = await this.commitLocked(v.state, s.accept, known, now, this.chainHops ? [...this.chainHops, s.accept] : null);
    if (c.ok) {
      this.alert({ kind: "auth-state.recovery-effective", detail: "The cloud recovery of this account took effect on this server.", ok: false });
    }
    return c.ok;
  }

  /**
   * A `recovery.cancel` command `.com` accepted and relays (§32.3: only `.com` decides a cancel; a box never takes
   * one from a device directly). The box checks it itself: a `recovery.cancel` for this account and proposal, signed
   * under the base state by a credential that passes `canCancelRecovery`, issued before `cancelBy` (its `expiresAt`
   * is not checked again for a relayed cancel).
   */
  offerRelayedCancel(input: unknown): Promise<{ ok: true } | { ok: false; code: HolderCode }> {
    return this.exclusive(() => this.offerRelayedCancelLocked(input));
  }

  private async offerRelayedCancelLocked(input: unknown): Promise<{ ok: true } | { ok: false; code: HolderCode }> {
    const head = this.headState;
    const rec = this.pending;
    if (!head) return { ok: false, code: "auth-state-unknown" };
    const p = parseCommand(input);
    if (!p.ok) return { ok: false, code: p.code === "unsupported-version" ? "unsupported-version" : "bad-encoding" };
    const cmd = p.cmd;
    if (cmd.op !== "recovery.cancel" || cmd.accountId !== head.body.accountId) return { ok: false, code: "bad-encoding" };
    if (!rec || rec.state !== "pending" || cmd.payload.proposalHash !== rec.proposalHash) return { ok: false, code: "recovery-not-pending" };
    if (cmd.authVersion !== rec.baseVersion || cmd.stateHash !== rec.baseHash || head.stateHash !== rec.baseHash) return { ok: false, code: "auth-state-chain" };
    const now = this.now();
    const entry = head.body.credentials.find((c) => c.id === cmd.signer && (c.expiresAt === undefined || now < c.expiresAt));
    const record = entry && head.records.get(entry.recordHash);
    if (!entry || !record) return { ok: false, code: "signer-unknown" };
    const v = verifyCredentialSignature(record, TAG_COMMAND_V1, new TextEncoder().encode(commandCanonical(cmd)), cmd.sig);
    if (v !== "ok") return { ok: false, code: v as HolderCode };
    const s = recoveryStep(rec, head, { type: "cancel", proposalHash: rec.proposalHash, issuedAt: cmd.issuedAt, qualified: canCancelRecoveryIn(head, cmd.signer, now) }, now, "box", this.recoveryOpts());
    if (!s.ok) return s;
    this.pending = s.record;
    await this.savePending();
    this.alert({ kind: "auth-state.recovery-cancelled", detail: "An admin device cancelled the pending cloud recovery.", ok: true });
    return { ok: true };
  }

  /** Gym builds may shorten the retry rule (§32.3); production uses the constants. */
  private recoveryOpts(): { retryDelayMs?: number; retryWindowMs?: number } {
    return this.opts.recoveryTiming ?? {};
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

function issuedAtOf(x: unknown): number {
  const t = (x as { issuedAt?: unknown })?.issuedAt;
  return typeof t === "number" ? t : 0;
}

function refusal(r: AuthRefusal, at: number): ApplyResult {
  return r.got !== undefined ? { ok: false, code: r.code, at, got: r.got } : { ok: false, code: r.code, at };
}
