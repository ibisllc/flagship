/**
 * Graceful server-replacement decommission (docs/server-replacement-graceful-decommission.md): the eviction chain.
 * The order itself is a `server.decommission` command v1 the owner deposits in the box command lane
 * (boxCommandLane.ts, Q01 P29); when `.com` keeps one it records the retiring instance here
 * (`recordDecommissionCommand`). The chain (one row per retired STK for a pod) is what the retiring box reads to
 * learn its successor took over, and the §9 final-flush barrier.
 *
 *   GET  /api/server/:domain/eviction-chain              the full chain (PUBLIC)
 *   POST /api/server/:domain/decommission/epoch-complete the §9 barrier report
 *   POST /api/server/:domain/decommission/ack-old        retiring box acked (advisory)
 *   POST /api/server/:domain/decommission/ack-new        successor acked (advisory)
 *
 * The chain read and the reports are public and non-destructive: they only advance GC and the barrier.
 */

import type { Command } from "@flagship/protocol";
import type { ServerEvictionStorage, ServerStorage, UsernameStorage } from "@flagship/storage";
import { HEX64 } from "./hex.js";
import { malformed, notFound, ok, type HandlerResponse } from "./types.js";

export interface ServerDecommissionDeps {
  servers: ServerStorage;
  usernames: UsernameStorage;
  serverEvictions: ServerEvictionStorage;
  now?: () => number;
}

/**
 * Records the eviction a kept `server.decommission` command (box command lane, Q01 P29) means for the chain: the
 * retiring instance's STK and the command's date, which the successor-restored check reads (`successorRestored` on
 * the box). The box verifies the command itself; this row is bookkeeping for the hand-off, never an authority.
 */
export async function recordDecommissionCommand(
  evictions: ServerEvictionStorage,
  command: Command,
  server: { domain: string; stkEd: string },
): Promise<void> {
  await evictions.recordEviction({
    podCanonical: server.domain.toLowerCase(),
    retiredStkPubHex: server.stkEd.toLowerCase(),
    orderJson: JSON.stringify({ retiredStkPubHex: server.stkEd.toLowerCase(), issuedAt: command.issuedAt, command }),
    orderSignatureHex: "",
    issuedAt: command.issuedAt,
    oldAckedAt: null,
    newAckedAt: null,
    epochCompleteAt: null,
  });
}

// ──────────────────────────────────────────────────────────────────────
// 3. GET /api/server/:domain/eviction-chain  (successor, PUBLIC)
//
// The successor instance fetches the full revoked-set chain for the pod (every
// retired STK, ordered by issuedAt). Owner-IRK-signed orders ⇒ public is safe.
// ──────────────────────────────────────────────────────────────────────

export async function handleGetEvictionChain(
  deps: ServerDecommissionDeps,
  host: string,
): Promise<HandlerResponse> {
  const rows = await deps.serverEvictions.listEvictions(host.toLowerCase());
  return ok({
    evictions: rows.map((r) => ({
      orderJson: r.orderJson,
      orderSignatureHex: r.orderSignatureHex,
      epochCompleteAt: r.epochCompleteAt,
    })),
  });
}

// ──────────────────────────────────────────────────────────────────────
// 4. POST /api/server/:domain/decommission/epoch-complete  (retiring box)
//
// The retiring box reports it flushed its final-backup epoch — the §9 barrier
// the successor polls (#3, epochCompleteAt) before it starts serving. Public +
// non-destructive (it only stamps the barrier column).
// ──────────────────────────────────────────────────────────────────────

export async function handlePostEpochComplete(
  deps: ServerDecommissionDeps,
  host: string,
  body: unknown,
): Promise<HandlerResponse> {
  const now = deps.now ?? (() => Date.now());
  const b = body as { stk?: unknown };
  if (typeof b?.stk !== "string" || !HEX64.test(b.stk.toLowerCase())) {
    return malformed("stk must be 32 bytes hex");
  }
  const marked = await deps.serverEvictions.markEpochComplete(
    host.toLowerCase(),
    b.stk.toLowerCase(),
    now(),
  );
  if (!marked) return notFound("no decommission order");
  return ok({ ok: true });
}

// ──────────────────────────────────────────────────────────────────────
// 5. POST .../decommission/ack-old + .../decommission/ack-new  (advisory)
//
// Advisory, public, non-destructive acks that only advance GC: the retiring box
// confirms it consumed its order (ack-old, per-STK); the successor confirms it
// holds the chain (ack-new, per-pod). Neither tears anything down.
// ──────────────────────────────────────────────────────────────────────

export async function handlePostAckOld(
  deps: ServerDecommissionDeps,
  host: string,
  body: unknown,
): Promise<HandlerResponse> {
  const now = deps.now ?? (() => Date.now());
  const b = body as { stk?: unknown };
  if (typeof b?.stk !== "string" || !HEX64.test(b.stk.toLowerCase())) {
    return malformed("stk must be 32 bytes hex");
  }
  const marked = await deps.serverEvictions.markOldAcked(
    host.toLowerCase(),
    b.stk.toLowerCase(),
    now(),
  );
  if (!marked) return notFound("no decommission order");
  return ok({ ok: true });
}

export async function handlePostAckNew(
  deps: ServerDecommissionDeps,
  host: string,
): Promise<HandlerResponse> {
  const now = deps.now ?? (() => Date.now());
  const marked = await deps.serverEvictions.markNewAcked(host.toLowerCase(), now());
  return ok({ ok: true, marked });
}
