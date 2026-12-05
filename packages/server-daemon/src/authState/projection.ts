/**
 * Writes `/boot/flagship-unlock-authority` (pq-suites.md §30.3; q01-plan-v2 P05): the credentials that may unlock
 * this disk at boot, signed by the STK. keyd decides and signs it from a chain it verifies itself (keyd
 * authority.ts); this writer only puts keyd's answer on `/boot`, raises the floor file, and on a TPM box raises the
 * NV counter (bootPqTpm.ts). keyd's sandbox has no `/boot` and no devices.
 *
 * The projection is rewritten whenever the head moves, and when a credential on it expires: the premount cannot see
 * `expiresAt`, so an expired credential would otherwise stay on the unlock list (P02 note).
 */
import { join } from "node:path";
import type { AuthHop, AuthState, RecoveryProposalHop, UnlockProjectionBody } from "@flagship/protocol";
import { defineUnlockCounter, raiseUnlockCounter, systemTpmRunner, UNLOCK_COUNTER_FILE, UNLOCK_COUNTER_NV_INDEX, type TpmRunner, type UnlockCounterFile } from "../bootPqTpm.js";
import { readStateFile, writeFileDurable } from "../durableFile.js";
import { trustedNow } from "../trustedClock.js";

export const UNLOCK_AUTHORITY_FILE = "flagship-unlock-authority";
export const UNLOCK_FLOOR_FILE = "flagship-unlock-authority.floor";
/** setTimeout's ceiling: a later expiry is re-armed when this fires. */
const MAX_TIMER_MS = 2 ** 31 - 1;

export interface KeydProjector {
  projectAuthority(args: { chain: unknown[]; proposal?: unknown; shareGen: number; shareId: string }):
    | { projection: { body: UnlockProjectionBody; sig: string }; version: number }
    | Promise<{ projection: { body: UnlockProjectionBody; sig: string }; version: number }>;
}

/** The boot share's generation and id (pq-suites §30.1; produced by unlock v3, P17). */
export interface BootShareRef {
  shareGen: number;
  shareId: string;
}

/** The TPM counter (bootPqTpm.ts) or null on a box without one. */
export interface UnlockCounter {
  raiseTo(version: number): Promise<void>;
}

export interface UnlockProjectionWriterOptions {
  bootDir?: string;
  keyd: KeydProjector;
  /** The current boot share, or null until unlock v3 has made one (then nothing is written). */
  share: () => BootShareRef | null;
  /** The accepted chain from genesis (holder.chain()), or null when it is not held. */
  chain: () => AuthHop[] | null;
  /** The pending recovery proposal, shown to keyd so its own 72 h start (holder.pendingRecovery()?.hop). */
  pending: () => RecoveryProposalHop | null;
  /** The holder's current head, for rewrites the writer schedules itself (an expiry). */
  head?: () => AuthState | null;
  counter?: UnlockCounter | null;
  now?: () => number;
  log?: (msg: string) => void;
}

export type ProjectionOutcome = "written" | "no-share" | "no-chain" | "refused";

export class UnlockProjectionWriter {
  private readonly bootDir: string;
  private readonly now: () => number;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private stopped = false;
  private running: Promise<ProjectionOutcome> | null = null;

  constructor(private readonly opts: UnlockProjectionWriterOptions) {
    this.bootDir = opts.bootDir ?? "/boot";
    this.now = opts.now ?? trustedNow;
  }

  /** The floor the premount enforces (decimal version), or 0 when none is written. */
  async floor(): Promise<number> {
    const r = await readStateFile(join(this.bootDir, UNLOCK_FLOOR_FILE));
    if (r.kind !== "ok") return 0;
    const n = Number(r.text.trim());
    return Number.isSafeInteger(n) && n >= 0 ? n : 0;
  }

  /** Asks keyd for the projection of `head` and writes it; one call at a time. */
  refresh(head: AuthState): Promise<ProjectionOutcome> {
    const prev = this.running ?? Promise.resolve("written" as ProjectionOutcome);
    const run = prev.then(
      () => this.refreshOnce(head),
      () => this.refreshOnce(head),
    );
    this.running = run;
    return run;
  }

  private async refreshOnce(head: AuthState): Promise<ProjectionOutcome> {
    if (this.stopped) return "refused";
    const share = this.opts.share();
    if (!share) return "no-share";
    const chain = this.opts.chain();
    if (!chain || chain.length === 0) return "no-chain";
    const pending = this.opts.pending();
    let r: Awaited<ReturnType<KeydProjector["projectAuthority"]>>;
    try {
      r = await this.opts.keyd.projectAuthority({ chain, ...(pending ? { proposal: pending } : {}), shareGen: share.shareGen, shareId: share.shareId });
    } catch (e) {
      // keyd refused (a recovery still inside keyd's own delay, a rollback): the projection on /boot stays.
      this.opts.log?.(`[unlock-authority] keyd refused the projection: ${(e as Error).message}`);
      this.schedule(head);
      return "refused";
    }
    await writeFileDurable(join(this.bootDir, UNLOCK_AUTHORITY_FILE), JSON.stringify(r.projection), 0o644);
    if (r.version > (await this.floor())) await writeFileDurable(join(this.bootDir, UNLOCK_FLOOR_FILE), `${r.version}\n`, 0o644);
    if (this.opts.counter) {
      try {
        await this.opts.counter.raiseTo(r.version);
      } catch (e) {
        this.opts.log?.(`[unlock-authority] the TPM counter did not move: ${(e as Error).message}`);
      }
    }
    this.schedule(head);
    return "written";
  }

  /** Arms a rewrite at the next expiry of an unlock-capable credential (and keeps a refused write retrying hourly). */
  private schedule(head: AuthState): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    if (this.stopped) return;
    const now = this.now();
    let next = Infinity;
    for (const c of head.body.credentials) {
      if (c.expiresAt === undefined || c.expiresAt <= now) continue;
      if (!c.permissions.some((p) => p.startsWith("unlock:") || p === "restore-unlock" || p.startsWith("lease:"))) continue;
      next = Math.min(next, c.expiresAt);
    }
    const pending = this.opts.pending();
    if (pending) next = Math.min(next, now + 3_600_000);
    if (next === Infinity) return;
    const delay = Math.min(Math.max(next - now + 1, 1_000), MAX_TIMER_MS);
    this.timer = setTimeout(() => {
      const h = this.opts.head?.() ?? head;
      void this.refresh(h);
    }, delay);
    this.timer.unref?.();
  }

  stop(): void {
    this.stopped = true;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  }
}

/**
 * The TPM counter for the projection (pq-suites §35.2): defined once, its base recorded in
 * `/boot/flagship-unlock-authority.tpm`, then raised to each projection's version.
 */
export class TpmUnlockCounter implements UnlockCounter {
  constructor(
    private readonly bootDir: string = "/boot",
    private readonly runner: TpmRunner = systemTpmRunner,
  ) {}

  private async base(): Promise<bigint> {
    const path = join(this.bootDir, UNLOCK_COUNTER_FILE);
    const r = await readStateFile(path);
    if (r.kind === "ok") {
      try {
        const f = JSON.parse(r.text) as UnlockCounterFile;
        if (f.v === 1 && /^\d{1,20}$/.test(f.base)) return BigInt(f.base);
      } catch {
        /* defined again below */
      }
    }
    const base = await defineUnlockCounter(this.runner);
    const file: UnlockCounterFile = { v: 1, index: `0x${UNLOCK_COUNTER_NV_INDEX.toString(16).padStart(8, "0")}`, base: base.toString() };
    await writeFileDurable(path, JSON.stringify(file), 0o644);
    return base;
  }

  async raiseTo(version: number): Promise<void> {
    await raiseUnlockCounter(version, await this.base(), this.runner);
  }
}
