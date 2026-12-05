import { readFile } from "node:fs/promises";
import { removeDurable, writeFileDurable } from "./durableFile.js";
import {
  type Command,
  type DiskDisposition,
  type ServerDecommission,
} from "@flagship/protocol";
import { type CommandExecution } from "./commandRoute.js";

/**
 * The graceful decommission (docs/server-replacement-graceful-decommission.md §10 + §9) as the effect of a
 * `server.decommission` command v1 (pq-suites.md §29.5: `order:lifecycle`, F, window D, payload `{ mode: "wipe-now" |
 * "after-migrate", successor? }`; q01-plan-v2 P29). The box command gate has verified the command on the effective
 * head and that it targets THIS server (its serverId), and runs each operation once; `.com` records the eviction for
 * the chain when it keeps the command in its lane. This module runs the closeout once the outcome is recorded:
 *   - `after-migrate` → final flush (skipped when a Migrate already paused the apps), release routing, go idle; on
 *     the successor-restored confirm wipe + power off; on TIMEOUT power off WITHOUT wiping (the FAIL-SAFE) and finish
 *     at the next start (`resumeDecommissionAtStart`);
 *   - `wipe-now` → release routing, wipe content + key-scrub, lock + power off.
 * Idempotent: the marker (`/var/flagship/decommissioned`) stops a second closeout. Every side effect is injected.
 */

export interface DecommissionMarkerStore {
  has(): Promise<boolean>;
  mark(order: ServerDecommission): Promise<void>;
  /**
   * `wipe-after-handoff` timed out without a confirmation: the box is released
   * and powered off but NOT wiped, so the closeout is unfinished. A later boot
   * finishes it (re-checks the hand-off, wipes if confirmed) instead of
   * treating the timeout as final. The stage names the order (its nonce), so
   * only THAT order resumes; a later, different order runs the full closeout.
   * Optional: a store without it keeps the old terminal behaviour.
   */
  markAwaitingConfirm?(order: ServerDecommission): Promise<void>;
  /** The nonce of the order a timed-out closeout is waiting on, or null. */
  awaitingConfirmNonce?(): Promise<string | null>;
  /** The order a timed-out closeout is waiting on (saved whole, so the next start can finish it), or null. */
  awaitingOrder?(): Promise<ServerDecommission | null>;
  clearAwaitingConfirm?(): Promise<void>;
}

/** Default file-backed marker (a small JSON sentinel, default `/var/flagship/decommissioned`). */
export function fileMarkerStore(markerPath = "/var/flagship/decommissioned"): DecommissionMarkerStore {
  const pendingPath = `${markerPath}.awaiting-confirm`;
  return {
    async markAwaitingConfirm(order) {
      await writeFileDurable(pendingPath, JSON.stringify(order));
    },
    async awaitingOrder() {
      try {
        const v = JSON.parse(await readFile(pendingPath, "utf-8")) as ServerDecommission;
        return typeof v.nonce === "string" && typeof v.diskDisposition === "string" ? v : null;
      } catch {
        return null;
      }
    },
    async awaitingConfirmNonce() {
      try {
        const v = JSON.parse(await readFile(pendingPath, "utf-8")) as { nonce?: unknown };
        return typeof v.nonce === "string" ? v.nonce.toLowerCase() : null;
      } catch {
        return null;
      }
    },
    async clearAwaitingConfirm() {
      await removeDurable(pendingPath);
    },
    async has() {
      try {
        await readFile(markerPath, "utf-8");
        return true;
      } catch {
        return false;
      }
    },
    async mark(order) {
      await writeFileDurable(
        markerPath,
        JSON.stringify({
          decommissionedAt: order.issuedAt,
          retiredStkPubHex: order.retiredStkPubHex,
          diskDisposition: order.diskDisposition,
        }),
      );
    },
  };
}

export interface DecommissionOptions {
  /** This box's canonical FQDN (`<server>.<user>.flagship.services`). */
  serverDomain: string;
  /** This box's STK pubkey (hex) — the order must name it (I2). */
  myStkHex: string;
  /** `.com` base URL. */
  controlPlaneBaseUrl: string;

  /**
   * Final peer-backup flush at the order's `backupEpoch` (only when
   * `finalBackup` is true). Injected so the consumer is testable; the daemon
   * wires the real BackupLoop flush. Best-effort.
   */
  backupFlush: (epoch: number) => Promise<void>;
  /**
   * Drop the tunnel / stop serving (release routing). Injected; the daemon wires
   * `runtime.close()`. Best-effort — a failure here must not block the power-off.
   */
  releaseRouting: () => Promise<void>;
  /**
   * The destructive content wipe (+ key-scrub). Injected; the daemon wires
   * `realWipeContent`. Only invoked for `wipe-now` / a confirmed
   * `wipe-after-handoff`. Best-effort.
   */
  wipeContent: () => Promise<void>;
  /**
   * Lock (suppress auto-unlock) + power off. Injected; the daemon wires
   * `executeLockAndPower`. Every disposition converges here.
   */
  lockAndPower: () => Promise<void>;
  /**
   * `wipe-after-handoff` ONLY: wait (bounded) for `.com` to confirm the
   * replacement restored successfully (a successor `new_acked` / a later epoch in
   * the eviction chain). Resolves `true` if confirmed within the window, `false`
   * on timeout. Injected (the poll + the timeout) so the fail-safe is testable.
   */
  awaitHandoffConfirm?: () => Promise<boolean>;

  /** Idempotency marker store (default file-backed at `/var/flagship/decommissioned`). */
  markerStore: DecommissionMarkerStore;
  fetchImpl?: typeof fetch;
  now?: () => number;
  onLog?: (m: string) => void;
  /** Activity-feed hook: a stable kind plus one readable line. Never throws into the closeout. */
  onEvent?: (kind: string, detail: string, ok?: boolean) => void;
}

export type DecommissionOutcome =
  | { decommissioned: false; reason: "already-done" | "error" }
  | { decommissioned: true; disposition: DiskDisposition; wiped: boolean };

/** The closeout order a `server.decommission` command means for this box. */
export function decommissionOrderOf(cmd: Command, serverDomain: string, myStkHex: string): ServerDecommission {
  const p = cmd.payload as { mode: "wipe-now" | "after-migrate"; opId: string };
  return {
    podCanonical: serverDomain.toLowerCase(),
    retiredStkPubHex: myStkHex.toLowerCase(),
    finalBackup: p.mode === "after-migrate",
    diskDisposition: p.mode === "wipe-now" ? "wipe-now" : "wipe-after-handoff",
    backupEpoch: 0,
    nonce: p.opId,
    issuedAt: cmd.issuedAt,
  };
}

let closing: Promise<DecommissionOutcome> | null = null;

/**
 * The executor of `server.decommission` (registered with the box command route): the outcome (accepted, with the
 * disposition) is recorded first, then the closeout runs; a second command while one runs, or after the marker, does
 * nothing.
 */
export async function executeDecommissionCommand(opts: DecommissionOptions, cmd: Command): Promise<CommandExecution> {
  try {
    if (await opts.markerStore.has()) return { outcome: { accepted: false, already: true } };
  } catch {
    /* a missing/unreadable marker is treated as "not yet decommissioned" */
  }
  const order = decommissionOrderOf(cmd, opts.serverDomain, opts.myStkHex);
  return {
    outcome: { accepted: true, disposition: order.diskDisposition },
    afterRecorded: () => {
      if (!closing) closing = runDecommissionCloseout(opts, order).finally(() => (closing = null));
    },
  };
}

/** At start-up: finish a closeout that timed out waiting for the hand-off (the saved order), else do nothing. */
export async function resumeDecommissionAtStart(opts: DecommissionOptions): Promise<DecommissionOutcome | null> {
  const order = await opts.markerStore.awaitingOrder?.().catch(() => null);
  if (!order || closing) return null;
  closing = runDecommissionCloseout(opts, order).finally(() => (closing = null));
  return closing;
}

/** Runs the closeout of `order` (§6a). Never throws — returns an outcome. */
export async function runDecommissionCloseout(opts: DecommissionOptions, order: ServerDecommission): Promise<DecommissionOutcome> {
  const fetchImpl = opts.fetchImpl ?? fetch;
  const log = opts.onLog ?? (() => {});
  const base = opts.controlPlaneBaseUrl.replace(/\/+$/, "");
  try {
    if (await opts.markerStore.has()) return { decommissioned: false, reason: "already-done" };
  } catch {
    /* treated as not yet decommissioned */
  }
  let stagedNonce: string | null = null;
  try {
    stagedNonce = (await opts.markerStore.awaitingConfirmNonce?.()) ?? null;
  } catch {
    stagedNonce = null;
  }
  const emit = (kind: string, detail: string, ok = true) => {
    try {
      opts.onEvent?.(kind, detail, ok);
    } catch {
      /* the feed must never break a closeout */
    }
  };

  // Resume only the order the stage names. A stage left by an older order
  // (e.g. an aborted migration) must not let a new one skip its final flush.
  const resuming = stagedNonce !== null && stagedNonce === order.nonce.toLowerCase();
  if (stagedNonce !== null && !resuming) {
    await opts.markerStore.clearAwaitingConfirm?.().catch(() => {});
  }

  log(`[decommission] closing out ${opts.serverDomain} (disposition=${order.diskDisposition}, finalBackup=${order.finalBackup})`);

  // 5. Final peer-backup flush (§9 barrier) BEFORE releasing routing — the
  //    deposit rides the box's STK/namespace, not routing, so this is safe even
  //    though routing is already revoked (I3). Report epoch-complete so the
  //    successor's barrier clears. Best-effort throughout.
  if (order.finalBackup && !resuming) {
    try {
      await opts.backupFlush(order.backupEpoch);
      log(`[decommission] final backup flushed at epoch ${order.backupEpoch}`);
    } catch (e) {
      log(`[decommission] backupFlush failed (continuing): ${(e as Error).message}`);
    }
    try {
      await postBest(fetchImpl, `${base}/api/server/${encodeURIComponent(opts.serverDomain)}/decommission/epoch-complete`, {
        stk: opts.myStkHex.toLowerCase(),
      });
    } catch (e) {
      log(`[decommission] epoch-complete report failed (continuing): ${(e as Error).message}`);
    }
  }

  // 6. Release routing (drop the tunnel) — all dispositions stop serving now.
  if (!resuming) {
    try {
      await opts.releaseRouting();
      log("[decommission] routing released (tunnel dropped)");
    } catch (e) {
      log(`[decommission] releaseRouting failed (continuing): ${(e as Error).message}`);
    }
    emit(
      "server.decommission.released",
      order.diskDisposition === "wipe-after-handoff"
        ? "This server stopped serving; it will be wiped once the new server has taken over."
        : "This server stopped serving and is powering off.",
    );
  }

  // 7. Apply the SIGNED disk disposition (§6a).
  let wiped = false;
  if (order.diskDisposition === "wipe-now") {
    wiped = await safeWipe(opts, log);
  } else if (order.diskDisposition === "wipe-after-handoff") {
    // Go idle (de-routed, powered, data intact); wait (bounded) for the
    // replacement-restored confirm. FAIL-SAFE: on timeout (or no poll injected),
    // power off WITHOUT wiping — keep the data as the fallback.
    let confirmed = false;
    if (opts.awaitHandoffConfirm) {
      try {
        confirmed = await opts.awaitHandoffConfirm();
      } catch (e) {
        log(`[decommission] handoff-confirm poll failed (treating as timeout): ${(e as Error).message}`);
        confirmed = false;
      }
    }
    if (confirmed) {
      log("[decommission] replacement restore CONFIRMED; wiping then powering off");
      wiped = await safeWipe(opts, log);
      emit(
        wiped ? "server.decommission.wiped" : "server.decommission.wipe-failed",
        wiped
          ? "The new server took over and this server's data was wiped."
          : "The new server took over, but wiping this server's data failed.",
        wiped,
      );
    } else if (resuming) {
      log("[decommission] handoff still unconfirmed; staying idle and checking again later");
      return { decommissioned: false, reason: "error" };
    } else if (opts.markerStore.markAwaitingConfirm) {
      log("[decommission] handoff confirm TIMED OUT; powering off WITHOUT wiping — will finish at the next boot");
      try {
        await opts.markerStore.markAwaitingConfirm(order);
      } catch (e) {
        log(`[decommission] failed to write awaiting-confirm marker (continuing): ${(e as Error).message}`);
      }
      emit(
        "server.decommission.awaiting-handoff",
        "The new server hasn't confirmed the take-over yet. This server is off and not wiped; it will wipe itself when it next starts and the hand-off is confirmed.",
        false,
      );
      try {
        await opts.lockAndPower();
      } catch (e) {
        log(`[decommission] lockAndPower failed: ${(e as Error).message}`);
      }
      return { decommissioned: true, disposition: order.diskDisposition, wiped: false };
    } else {
      log("[decommission] handoff confirm TIMED OUT; powering off WITHOUT wiping (data preserved as fallback)");
    }
  } else {
    // keep — power off, data intact.
    log("[decommission] disposition=keep; powering off with data intact");
  }

  // 8. Write the idempotency marker BEFORE the power-off (best-effort) so a
  //    re-poll never re-fires. A marker-write failure must not loop — it is
  //    logged and we proceed (the power-off is the terminal act anyway).
  try {
    await opts.markerStore.mark(order);
    await opts.markerStore.clearAwaitingConfirm?.();
  } catch (e) {
    log(`[decommission] failed to write marker (continuing): ${(e as Error).message}`);
  }
  if (order.diskDisposition !== "wipe-after-handoff") {
    emit(
      "server.decommission.closed",
      order.diskDisposition === "wipe-now" ? (wiped ? "This server was wiped and powered off." : "This server powered off; wiping failed.") : "This server powered off with its data kept.",
      order.diskDisposition !== "wipe-now" || wiped,
    );
  }

  // 9. Ack consume (advisory GC) — best-effort.
  try {
    await postBest(fetchImpl, `${base}/api/server/${encodeURIComponent(opts.serverDomain)}/decommission/ack-old`, {
      stk: opts.myStkHex.toLowerCase(),
    });
  } catch (e) {
    log(`[decommission] ack-old failed (continuing): ${(e as Error).message}`);
  }

  // 10. The terminal act: lock + power off (every disposition converges here).
  try {
    await opts.lockAndPower();
  } catch (e) {
    log(`[decommission] lockAndPower failed: ${(e as Error).message}`);
  }

  return { decommissioned: true, disposition: order.diskDisposition, wiped };
}

/** Run the injected wipe best-effort; returns whether it ran without throwing. */
async function safeWipe(opts: DecommissionOptions, log: (m: string) => void): Promise<boolean> {
  try {
    await opts.wipeContent();
    return true;
  } catch (e) {
    // The wipe is best-effort; we still power off (a partial wipe is acceptable —
    // the box is being retired and will be reburned). Report it as not-wiped so a
    // caller can distinguish, but never throw.
    log(`[decommission] wipeContent failed (continuing to power-off): ${(e as Error).message}`);
    return false;
  }
}

/** Fire-and-forget best-effort POST of a small JSON body; never throws. */
async function postBest(fetchImpl: typeof fetch, url: string, body: unknown): Promise<void> {
  await fetchImpl(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
}

/**
 * Whether the eviction chain proves a successor took over from `myStk`: a
 * LATER order (issued after this box's, and only the owner can deposit one)
 * retired a successor that had flushed. Older rows (this name's earlier
 * tenants, kept because wipe orders outlive the GC) never count. `newAckedAt`
 * is not evidence: the ack-new report is unauthenticated.
 */
export function successorRestored(
  chain: Array<{ orderJson?: string; epochCompleteAt?: number | null }>,
  myStk: string,
): boolean {
  const parsed = chain.map((ev) => {
    try {
      const o = JSON.parse(ev.orderJson ?? "{}") as Partial<ServerDecommission>;
      return { stk: String(o.retiredStkPubHex ?? "").toLowerCase(), issuedAt: Number(o.issuedAt ?? NaN), ev };
    } catch {
      return { stk: "", issuedAt: NaN, ev };
    }
  });
  const mine = parsed.find((p) => p.stk === myStk.toLowerCase());
  if (!mine || !Number.isFinite(mine.issuedAt)) return false;
  return parsed.some((p) => p.stk && p.stk !== mine.stk && p.ev.epochCompleteAt != null && p.issuedAt > mine.issuedAt);
}

/**
 * The production "replacement restored" confirm poll for `wipe-after-handoff`.
 * Polls `GET /api/server/:domain/eviction-chain` a bounded number of times,
 * looking for evidence the SUCCESSOR is up: a chain entry for a DIFFERENT STK
 * that has flushed its own epoch (`epochCompleteAt != null`) — i.e. the new box
 * restored and is running. Resolves `true` on first such evidence, `false` once
 * the attempt budget is exhausted (the fail-safe timeout). Never throws.
 *
 * Injected into the consumer as `awaitHandoffConfirm`; broken out here so the
 * daemon wires the real `.com` poll and tests inject a deterministic predicate.
 */
export async function pollReplacementRestored(args: {
  serverDomain: string;
  myStkHex: string;
  controlPlaneBaseUrl: string;
  /** Max number of polls before giving up (the timeout). */
  maxAttempts: number;
  /** Delay between polls (ms). */
  intervalMs: number;
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  onLog?: (m: string) => void;
}): Promise<boolean> {
  const fetchImpl = args.fetchImpl ?? fetch;
  const sleep = args.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const log = args.onLog ?? (() => {});
  const base = args.controlPlaneBaseUrl.replace(/\/+$/, "");
  const url = `${base}/api/server/${encodeURIComponent(args.serverDomain)}/eviction-chain`;
  const myStk = args.myStkHex.toLowerCase();

  for (let attempt = 0; attempt < args.maxAttempts; attempt++) {
    if (attempt > 0) await sleep(args.intervalMs);
    try {
      const res = await fetchImpl(url, { method: "GET" });
      if (res.ok) {
        const body = (await res.json()) as {
          evictions?: Array<{ orderJson?: string; epochCompleteAt?: number | null }>;
        };
        if (successorRestored(body?.evictions ?? [], myStk)) {
          log("[decommission] eviction-chain shows a restored successor; handoff confirmed");
          return true;
        }
      }
    } catch (e) {
      log(`[decommission] eviction-chain poll failed (will retry): ${(e as Error).message}`);
    }
  }
  return false;
}
