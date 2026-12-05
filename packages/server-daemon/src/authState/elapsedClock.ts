/**
 * The box's non-rewindable elapsed clock (pq-suites.md §26.7.4): power-on time only, never going back, on one scale
 * across restarts and reboots. It measures receipt ages (§26.7.3) and the box's own recovery wait (§32.3).
 *
 * Scale: CLOCK_BOOTTIME (`/proc/uptime`) within one boot plus an accumulator persisted in `<dataDir>/elapsed.json`
 * through `durableFile` every 60 s. A daemon restart inside one boot (same `boot_id`) continues exactly; a reboot
 * continues from the last write, so up to one interval of power-on time before the reboot is lost (the safe direction:
 * holds get longer, and receipts never survive a restart anyway).
 *
 * The TPM 2.0 clock (TPM2_ReadClock, `safe` flag checked), where present, bounds the accumulator from above: someone who
 * writes the box's disk can move `elapsed.json` back (holds get longer) but not forward past what the TPM counted since
 * its anchor. A TPM clear or an unsafe reading re-anchors.
 */
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { readStateFile, writeFileDurable } from "../durableFile.js";
import type { TpmRunner } from "../bootPqTpm.js";

export const ELAPSED_FILE = "elapsed.json";
export const ELAPSED_PERSIST_INTERVAL_MS = 60_000;
/** Slack for the TPM bound (rounding, the TPM's own drift). */
export const TPM_BOUND_SLACK_MS = 120_000;

export interface TpmClockReading {
  clockMs: number;
  safe: boolean;
}

export interface ElapsedClockOptions {
  path: string;
  /** CLOCK_BOOTTIME in ms (Linux: `/proc/uptime`). */
  uptimeMs?: () => number;
  /** This boot's id (Linux: `/proc/sys/kernel/random/boot_id`). */
  bootId?: () => string;
  /** The TPM clock, or null where no TPM answers. */
  readTpm?: () => Promise<TpmClockReading | null>;
  log?: (m: string) => void;
}

interface ElapsedFile {
  v: 1;
  bootId: string;
  accumulatedMs: number;
  uptimeMs: number;
  tpmAnchor?: { tpmMs: number; elapsedMs: number };
}

export function linuxUptimeMs(): number {
  try {
    const s = Number(readFileSync("/proc/uptime", "utf8").split(" ")[0]);
    if (Number.isFinite(s) && s >= 0) return Math.floor(s * 1000);
  } catch {
    /* not Linux */
  }
  return processUptime();
}

const processStart = performance.now();
function processUptime(): number {
  return Math.floor(performance.now() - processStart);
}

let fallbackBootId: string | null = null;
export function linuxBootId(): string {
  try {
    const id = readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim();
    if (id) return id;
  } catch {
    /* not Linux: every process start counts as a new boot (conservative) */
  }
  fallbackBootId ??= `proc-${randomBytes(8).toString("hex")}`;
  return fallbackBootId;
}

/** `tpm2_readclock` → `{ clockMs, safe }`, or null when no TPM answers. */
export function tpmClockReader(r: TpmRunner): () => Promise<TpmClockReading | null> {
  return async () => {
    const out = await r.run("tpm2_readclock", []).catch(() => null);
    if (!out || out.code !== 0) return null;
    const text = out.stdout.toString("utf8");
    const clock = /^\s*clock:\s*(\d+)\s*$/m.exec(text);
    const safe = /^\s*safe:\s*(\S+)\s*$/m.exec(text);
    if (!clock) return null;
    const clockMs = Number(clock[1]);
    if (!Number.isSafeInteger(clockMs)) return null;
    return { clockMs, safe: safe ? /^(yes|1|true)$/i.test(safe[1]!) : false };
  };
}

const isMs = (x: unknown): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= 0;

export class ElapsedClock {
  private base = 0;
  private last = 0;
  private tpmAnchor: { tpmMs: number; elapsedMs: number } | null = null;
  private readonly uptime: () => number;
  private readonly bootId: () => string;
  private timer: NodeJS.Timeout | null = null;

  constructor(private readonly opts: ElapsedClockOptions) {
    this.uptime = opts.uptimeMs ?? linuxUptimeMs;
    this.bootId = opts.bootId ?? linuxBootId;
  }

  async load(): Promise<void> {
    const f = await this.readFile();
    const up = this.uptime();
    let acc = 0;
    if (f) {
      // Same boot: continue exactly. Another boot: this boot's uptime is new power-on time.
      acc = f.bootId === this.bootId() ? f.accumulatedMs - Math.min(f.uptimeMs, up) : f.accumulatedMs;
      if (f.tpmAnchor) this.tpmAnchor = f.tpmAnchor;
    }
    this.base = Math.max(0, acc);
    this.last = 0;
    await this.checkTpm();
    await this.persist();
  }

  /** The elapsed clock now (ms); never lower than an earlier answer. */
  now(): number {
    const v = this.base + this.uptime();
    if (v > this.last) this.last = v;
    return this.last;
  }

  /** Writes the accumulator every 60 s (and re-checks the TPM bound). */
  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => {
      void this.checkTpm()
        .then(() => this.persist())
        .catch((e: Error) => this.opts.log?.(`[elapsed] could not save the elapsed clock (${e.message})`));
    }, ELAPSED_PERSIST_INTERVAL_MS);
    this.timer.unref?.();
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  async persist(): Promise<void> {
    const file: ElapsedFile = {
      v: 1,
      bootId: this.bootId(),
      accumulatedMs: this.now(),
      uptimeMs: this.uptime(),
      ...(this.tpmAnchor ? { tpmAnchor: this.tpmAnchor } : {}),
    };
    await writeFileDurable(this.opts.path, JSON.stringify(file));
  }

  /** Clamps a forward-moved accumulator to what the TPM counted since its anchor; anchors on first or reset. */
  private async checkTpm(): Promise<void> {
    if (!this.opts.readTpm) return;
    const t = await this.opts.readTpm().catch(() => null);
    if (!t) return;
    const e = this.base + this.uptime();
    if (!t.safe || !this.tpmAnchor || t.clockMs < this.tpmAnchor.tpmMs) {
      this.tpmAnchor = { tpmMs: t.clockMs, elapsedMs: Math.max(e, this.last) };
      return;
    }
    const bound = this.tpmAnchor.elapsedMs + (t.clockMs - this.tpmAnchor.tpmMs) + TPM_BOUND_SLACK_MS;
    if (e > bound && this.last <= bound) {
      this.opts.log?.("[elapsed] the saved elapsed clock is ahead of the TPM clock; holding it to the TPM");
      this.base -= e - bound;
    }
  }

  private async readFile(): Promise<ElapsedFile | null> {
    const r = await readStateFile(this.opts.path).catch(() => null);
    if (!r || r.kind !== "ok") return null;
    try {
      const j = JSON.parse(r.text) as Partial<ElapsedFile>;
      if (j.v !== 1 || typeof j.bootId !== "string" || !isMs(j.accumulatedMs) || !isMs(j.uptimeMs)) return null;
      const a = j.tpmAnchor;
      return {
        v: 1,
        bootId: j.bootId,
        accumulatedMs: j.accumulatedMs,
        uptimeMs: j.uptimeMs,
        ...(a && isMs(a.tpmMs) && isMs(a.elapsedMs) ? { tpmAnchor: { tpmMs: a.tpmMs, elapsedMs: a.elapsedMs } } : {}),
      };
    } catch {
      return null;
    }
  }
}
