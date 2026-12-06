/**
 * boot.flagshipserver.com — the dedicated, cloneable boot worker routes.
 *
 * Every route is identity-gated (see gate.ts): box-STK signatures may
 * READ; owner-IRK signatures may WRITE. The signature travels in the
 * `Authorization` header; the body carries only ciphertext + the
 * box/owner-verifiable lease/response artifacts. The worker never sees
 * plaintext keys (invariant I1 carried over from the relay model).
 *
 * Endpoint contract (FIXED — box + mobile are wired to these):
 *   PUT    /api/boot/lease                          owner-IRK  deposit box-sealed lease
 *   GET    /api/boot/lease/:serverDomain            box-STK    fetch the sealed lease
 *   DELETE /api/boot/lease/:serverDomain/:leaseId   owner-IRK  revoke (kill switch)
 *   POST   /api/boot/request                        box-STK    announce need → notify pipe
 *   GET    /api/boot/response/:serverDomain/:nonce  box-STK    poll for the sealed response
 *   POST   /api/boot/response                       owner-IRK  post the sealed response
 *   DELETE /api/boot/lease/:serverDomain            owner-IRK  revoke EVERY lease for the server
 *   PUT    /api/boot/suspension                     owner-IRK  lock / resume (new epoch)
 *   POST   /api/boot/suspension/box                 box-STK    set-only lock (dead-man, manual)
 *   GET    /api/boot/suspension/:serverDomain       owner|box  read the lock state
 */

import {
  verifyAutoUnlockLeaseV2,
  parseWatchBootDeposit,
  verifyWatchBootDelegate,
  WATCH_BOOT_MAX_MS,
  verifyBootSuspension,
  initialSuspension,
  type BootSuspensionOrder,
  verifySecretRequest,
  type AutoUnlockLeaseV2,
  type SecretPurpose,
  type SecretRequest,
} from "@flagship/protocol";
import type {
  BootSuspensionStorage,
  BoxSealedLeaseStorage,
  WatchBootKeyStorage,
  SecretMailboxStorage,
  SecretMailboxPurpose,
} from "@flagship/storage";
import { gate, type GateDeps } from "./gate.js";
import { equalHex, hexToBytes } from "./hex.js";
import type { DirectoryClient } from "./directory.js";
import type { NotifyPipe } from "./notify.js";

const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;
const HEX_NONCE = /^[0-9a-f]{64}$/; // 32 bytes
const LEASE_ID = /^[0-9a-fA-F]{16,128}$/;

// 10 min — the LIVENESS window, not a deadline. The box waits for the phone
// effectively forever and re-announces (heartbeat) every ~2 min, refreshing
// this row's expiry, so a waiting box keeps the request visible + approvable
// indefinitely. Once the box powers off the heartbeats stop and the row lapses
// in ~10 min, which is how the phone honestly flips from "waiting" to "box
// stopped — power-cycle it." Re-announce refreshes expiry but does NOT re-push.
const DEFAULT_MAILBOX_TTL_MS = 10 * 60_000;
const DEFAULT_MAX_AGE_MS = 5 * 60_000;
const DEFAULT_PUSH_DEDUP_MS = 60_000;

const PURPOSES: ReadonlySet<SecretMailboxPurpose> = new Set<SecretMailboxPurpose>([
  "unlock-key",
  "entitlement",
]);

/**
 * `.com`'s boot-unlock v3 mailbox (pq-suites.md §30.4-§30.9), behind the routes under `/api/boot/unlock/`. The port is
 * the control plane's `bootUnlockV3Service`; this package keeps only the routing and the box/owner gate.
 */
export interface UnlockV3Port {
  postRequest(body: unknown): Promise<BootResponse>;
  postReply(body: unknown): Promise<BootResponse>;
  getReply(serverDomain: string, nonce: string): Promise<BootResponse>;
  putLease(serverDomain: string, body: unknown): Promise<BootResponse>;
  getLeases(serverDomain: string): Promise<BootResponse>;
  deleteLeases(serverDomain: string, leaseId: string | null): Promise<BootResponse>;
}

export interface BootRouteDeps {
  /** Boot unlock v3. Absent: its routes answer 404. */
  unlockV3?: UnlockV3Port;
  boxSealedLeases: BoxSealedLeaseStorage;
  /**
   * The disk key sealed to a watch's boot-only key, so a start-up can be approved from the watch with the
   * phone locked (option (a) in docs/watch-boot-approval-without-unlock.md). Optional: without it the
   * routes answer 404 and a delegate's approval is the signature alone, as before.
   */
  watchBootKeys?: WatchBootKeyStorage;
  bootSuspensions: BootSuspensionStorage;
  secretMailbox: SecretMailboxStorage;
  directory: DirectoryClient;
  notify: NotifyPipe;
  gate: GateDeps;
  maxAgeMs?: number;
  mailboxTtlMs?: number;
  /** Skip the notify push if one fired for this row within this window. */
  pushDedupMs?: number;
  now?: () => number;
  /**
   * Boot unlock v2: parks a request's `pq` extension (reply key + the boot key's hybrid
   * signature) for the phone. Absent: a v2 request is parked without it, so phones see v1.
   */
  requestPq?: { put(serverDomain: string, nonceHex: string, pqJson: string, expiresAt: number): Promise<void> };
  /**
   * The name a server's stored state lives under now. A rename moves a server's leases, lock and watch keys to its
   * new name, while a box that was off through it still boots with the old one in `/boot/server-domain`
   * (docs/naming-recovery-and-name-change.md §5). Signatures stay bound to the name the signer used; only the
   * storage key follows. Absent: every name is its own.
   */
  canonicalDomain?: (serverDomain: string) => Promise<string>;
}

async function stored(deps: BootRouteDeps, serverDomain: string): Promise<string> {
  return deps.canonicalDomain ? await deps.canonicalDomain(serverDomain) : serverDomain;
}

const HEX_KEM_PUB = /^[0-9a-f]{2432}$/;
const HEX_HYBRID_SIG = /^[0-9a-f]{6746}$/;

/** The v2 extension's shape (the phone verifies the signature under the boot key's hybrid key). */
function requestPqJson(pq: unknown): string | null | "bad" {
  if (pq === undefined || pq === null) return null;
  if (typeof pq !== "object" || Array.isArray(pq)) return "bad";
  const o = pq as Record<string, unknown>;
  if (Object.keys(o).sort().join(",") !== "replyKemPubHex,signature,v" || o.v !== 2) return "bad";
  if (typeof o.replyKemPubHex !== "string" || !HEX_KEM_PUB.test(o.replyKemPubHex)) return "bad";
  if (typeof o.signature !== "string" || !HEX_HYBRID_SIG.test(o.signature)) return "bad";
  return JSON.stringify({ v: 2, replyKemPubHex: o.replyKemPubHex, signature: o.signature });
}

export interface BootResponse {
  status: number;
  body: unknown;
}

const ROUTE_RE = {
  V3_REQUEST: /^\/api\/boot\/unlock\/request$/,
  V3_REPLY_POST: /^\/api\/boot\/unlock\/reply$/,
  V3_REPLY_GET: /^\/api\/boot\/unlock\/reply\/([^/]+)\/([^/]+)$/,
  V3_LEASE: /^\/api\/boot\/unlock\/lease\/([^/]+)$/,
  V3_LEASE_ONE: /^\/api\/boot\/unlock\/lease\/([^/]+)\/([^/]+)$/,
  LEASE_DEPOSIT: /^\/api\/boot\/lease$/,
  LEASE_GET: /^\/api\/boot\/lease\/([^/]+)$/,
  LEASE_REVOKE: /^\/api\/boot\/lease\/([^/]+)\/([^/]+)$/,
  LEASE_REVOKE_ALL: /^\/api\/boot\/lease\/([^/]+)$/,
  SUSPENSION_SET: /^\/api\/boot\/suspension$/,
  SUSPENSION_BOX: /^\/api\/boot\/suspension\/box$/,
  SUSPENSION_GET: /^\/api\/boot\/suspension\/([^/]+)$/,
  REQUEST_POST: /^\/api\/boot\/request$/,
  RESPONSE_GET: /^\/api\/boot\/response\/([^/]+)\/([^/]+)$/,
  RESPONSE_POST: /^\/api\/boot\/response$/,
  SHARE_PENDING: /^\/api\/boot\/share\/pending\/([^/]+)$/,
  SHARE_KEY: /^\/api\/boot\/share\/key\/([^/]+)$/,
  WATCH_KEY_DEPOSIT: /^\/api\/boot\/watch-key$/,
  WATCH_KEY: /^\/api\/boot\/watch-key\/([^/]+)$/,
} as const;

/**
 * Dispatch a /api/boot/* request. Returns null when the path isn't a
 * boot route (the caller falls through to a 404). The router applies
 * `Cache-Control: no-store` (rule 5) to every boot response.
 */
export async function routeBoot(
  deps: BootRouteDeps,
  method: string,
  path: string,
  authHeader: string | null,
  body: unknown,
): Promise<BootResponse | null> {
  const m = method.toUpperCase();
  let g: RegExpMatchArray | null;

  if (path.startsWith("/api/boot/unlock/")) return routeUnlockV3(deps, m, path, authHeader, body);

  if (m === "PUT" && ROUTE_RE.LEASE_DEPOSIT.test(path)) {
    return handleDepositLease(deps, path, authHeader, body);
  }
  if (m === "GET" && (g = path.match(ROUTE_RE.LEASE_GET))) {
    return handleGetLease(deps, path, authHeader, decodeURIComponent(g[1]!));
  }
  if (m === "DELETE" && (g = path.match(ROUTE_RE.LEASE_REVOKE))) {
    return handleRevokeLease(
      deps,
      path,
      authHeader,
      decodeURIComponent(g[1]!),
      decodeURIComponent(g[2]!),
      body,
    );
  }
  if (m === "DELETE" && (g = path.match(ROUTE_RE.LEASE_REVOKE_ALL))) {
    return handleRevokeAllLeases(deps, path, authHeader, decodeURIComponent(g[1]!));
  }
  if (m === "PUT" && ROUTE_RE.WATCH_KEY_DEPOSIT.test(path)) {
    return handleDepositWatchKey(deps, path, authHeader, body);
  }
  if (m === "GET" && (g = path.match(ROUTE_RE.WATCH_KEY))) {
    return handleGetWatchKey(deps, path, authHeader, decodeURIComponent(g[1]!));
  }
  if (m === "DELETE" && (g = path.match(ROUTE_RE.WATCH_KEY))) {
    return handleRevokeWatchKey(deps, path, authHeader, decodeURIComponent(g[1]!));
  }
  if (m === "PUT" && ROUTE_RE.SUSPENSION_SET.test(path)) {
    return handleSetSuspension(deps, path, authHeader, body, "owner");
  }
  if (m === "POST" && ROUTE_RE.SUSPENSION_BOX.test(path)) {
    return handleSetSuspension(deps, path, authHeader, body, "box");
  }
  if (m === "GET" && (g = path.match(ROUTE_RE.SUSPENSION_GET)) && g[1] !== "box") {
    return handleGetSuspension(deps, path, authHeader, decodeURIComponent(g[1]!));
  }
  if (m === "POST" && ROUTE_RE.REQUEST_POST.test(path)) {
    return handlePostRequest(deps, path, authHeader, body);
  }
  if (m === "GET" && (g = path.match(ROUTE_RE.RESPONSE_GET))) {
    return handleGetResponse(
      deps,
      path,
      authHeader,
      decodeURIComponent(g[1]!),
      decodeURIComponent(g[2]!),
    );
  }
  if (m === "POST" && ROUTE_RE.RESPONSE_POST.test(path)) {
    return handlePostResponse(deps, path, authHeader, body);
  }
  if (m === "GET" && (g = path.match(ROUTE_RE.SHARE_PENDING))) {
    return handleSharePending(deps, path, authHeader, decodeURIComponent(g[1]!));
  }
  if (m === "GET" && (g = path.match(ROUTE_RE.SHARE_KEY))) {
    return handleShareKey(deps, path, authHeader, decodeURIComponent(g[1]!));
  }
  return null;
}

/**
 * Boot unlock v3. The request, the reply and the lease deposit carry their own authority (the boot key's, a
 * credential's), so they take no Authorization header; the box's reads and the owner's revokes go through the gate.
 */
async function routeUnlockV3(deps: BootRouteDeps, m: string, path: string, authHeader: string | null, body: unknown): Promise<BootResponse | null> {
  const port = deps.unlockV3;
  if (!port) return { status: 404, body: { error: "not available" } };
  let g: RegExpMatchArray | null;
  if (m === "POST" && ROUTE_RE.V3_REQUEST.test(path)) return port.postRequest(body);
  if (m === "POST" && ROUTE_RE.V3_REPLY_POST.test(path)) return port.postReply(body);
  if (m === "GET" && (g = path.match(ROUTE_RE.V3_REPLY_GET))) {
    const domain = decodeURIComponent(g[1]!);
    const auth = await gate(deps.gate, { role: "box", serverDomain: domain, method: "GET", path, allowBootKey: true }, authHeader);
    if (!auth.ok) return { status: auth.status, body: { error: auth.error } };
    return port.getReply(await stored(deps, domain), decodeURIComponent(g[2]!).toLowerCase());
  }
  if (m === "PUT" && (g = path.match(ROUTE_RE.V3_LEASE))) return port.putLease(await stored(deps, decodeURIComponent(g[1]!)), body);
  if (m === "GET" && (g = path.match(ROUTE_RE.V3_LEASE))) {
    const domain = decodeURIComponent(g[1]!);
    const auth = await gate(deps.gate, { role: "box", serverDomain: domain, method: "GET", path, allowBootKey: true }, authHeader);
    if (!auth.ok) return { status: auth.status, body: { error: auth.error } };
    return port.getLeases(await stored(deps, domain));
  }
  if (m === "DELETE" && ((g = path.match(ROUTE_RE.V3_LEASE_ONE)) || (g = path.match(ROUTE_RE.V3_LEASE)))) {
    const domain = decodeURIComponent(g[1]!);
    const auth = await gate(deps.gate, { role: "owner", serverDomain: domain, method: "DELETE", path }, authHeader);
    if (!auth.ok) return { status: auth.status, body: { error: auth.error } };
    return port.deleteLeases(await stored(deps, domain), g[2] === undefined ? null : decodeURIComponent(g[2]).toLowerCase());
  }
  return null;
}

// ──────────────────────────────────────────────────────────────────────
// PUT /api/boot/lease  — owner-IRK deposit of a box-sealed lease.
// ──────────────────────────────────────────────────────────────────────

async function handleDepositLease(
  deps: BootRouteDeps,
  path: string,
  authHeader: string | null,
  body: unknown,
): Promise<BootResponse> {
  const now = deps.now ?? (() => Date.now());
  const maxAgeMs = deps.maxAgeMs ?? DEFAULT_MAX_AGE_MS;

  // Rule 1 — malformed body rejected before any auth work.
  const b = body as { lease?: Record<string, unknown>; signature?: unknown };
  const l = b?.lease ?? {};
  if (
    typeof l.serverDomain !== "string" ||
    typeof l.stkPub !== "string" ||
    typeof l.leaseId !== "string" ||
    typeof l.sealedKey !== "string" ||
    typeof l.issuedAt !== "number" ||
    typeof l.expiresAt !== "number" ||
    typeof b?.signature !== "string" ||
    (l.maxUses !== undefined && typeof l.maxUses !== "number")
  ) {
    return { status: 400, body: { error: "malformed body" } };
  }
  if (!LEASE_ID.test(l.leaseId)) return { status: 400, body: { error: "leaseId must be 16-128 hex chars" } };
  if (!HEX64.test(l.stkPub.toLowerCase())) return { status: 400, body: { error: "stkPub must be 32 bytes hex" } };
  const sealedKeyHex = l.sealedKey.toLowerCase();
  if (!/^[0-9a-f]+$/.test(sealedKeyHex) || sealedKeyHex.length > 65536) {
    return { status: 400, body: { error: "sealedKey must be hex within bounds" } };
  }
  if (!HEX128.test(b.signature.toLowerCase())) return { status: 400, body: { error: "signature must be 64 bytes hex" } };
  if (l.expiresAt <= now()) return { status: 400, body: { error: "expiresAt already past" } };
  if (l.maxUses !== undefined && (!Number.isInteger(l.maxUses) || l.maxUses < 1)) {
    return { status: 400, body: { error: "maxUses must be a positive integer" } };
  }

  // Rules 2-4 — owner-IRK gate bound to (PUT, this path, serverDomain).
  const auth = await gate(deps.gate, { role: "owner", serverDomain: l.serverDomain, method: "PUT", path }, authHeader);
  if (!auth.ok) return { status: auth.status, body: { error: auth.error } };

  // I2 — the lease's pinned recipient MUST be the directory-bound box
  // STK; the worker never accepts a lease that seals for another box.
  // The recipient is the box's STK-bound boot key (new boxes keep only that on
  // /boot) or, for a box without one, the STK itself.
  const dirStk = await deps.directory.boxStkForDomain(l.serverDomain);
  if (dirStk === null) return { status: 404, body: { error: "unknown server" } };
  if (!equalHex(l.stkPub, dirStk)) {
    const bootKey = deps.directory.boxBootKeyForDomain ? await deps.directory.boxBootKeyForDomain(l.serverDomain) : null;
    if (bootKey === null || !equalHex(l.stkPub, bootKey)) {
      return { status: 403, body: { error: "stkPub does not match the registered server" } };
    }
  }

  // The lease body is ALSO IRK-signed (signature_hex is released to the
  // box so it can re-verify the lease independently of the worker). Verify
  // it against the SAME account IRK the gate bound — the body signature
  // and the Authorization signature are by the same owner key.
  let stkPub: Uint8Array;
  let sealedKey: Uint8Array;
  let sig: Uint8Array;
  try {
    stkPub = hexToBytes(l.stkPub);
    sealedKey = hexToBytes(l.sealedKey);
    sig = hexToBytes(b.signature);
  } catch {
    return { status: 400, body: { error: "invalid hex" } };
  }
  const lease: AutoUnlockLeaseV2 = {
    serverDomain: l.serverDomain,
    stkPub,
    leaseId: l.leaseId,
    sealedKey,
    issuedAt: l.issuedAt,
    expiresAt: l.expiresAt,
    ...(l.maxUses !== undefined ? { maxUses: l.maxUses } : {}),
  };
  if (!verifyAutoUnlockLeaseV2(lease, sig, hexToBytes(auth.pubKeyHex))) {
    return { status: 403, body: { error: "invalid lease signature" } };
  }

  await deps.boxSealedLeases.put({
    serverDomain: await stored(deps, l.serverDomain),
    leaseId: l.leaseId,
    stkPubHex: l.stkPub.toLowerCase(),
    sealedKeyHex,
    issuedAt: l.issuedAt,
    expiresAt: l.expiresAt,
    maxUses: l.maxUses ?? null,
    usesConsumed: 0,
    signatureHex: b.signature.toLowerCase(),
    depositedAt: now(),
  });
  return { status: 200, body: { ok: true, leaseId: l.leaseId } };
}

// ──────────────────────────────────────────────────────────────────────
// PUT /api/boot/suspension (owner) and POST /api/boot/suspension/box (STK):
// set the durable boot suspension (SEC-LOCK-001). The body is an order signed
// by the same key the Authorization header names; the record keeps that
// signature so the box and the phones can check it themselves.
// ──────────────────────────────────────────────────────────────────────

const SUSPENSION_REASONS = new Set(["manual-lock", "dead-man", "box-fail-closed", "owner-suspend", "owner-resume"]);

async function handleSetSuspension(
  deps: BootRouteDeps,
  path: string,
  authHeader: string | null,
  body: unknown,
  signer: "owner" | "box",
): Promise<BootResponse> {
  const now = deps.now ?? (() => Date.now());
  const b = body as { order?: Record<string, unknown>; signature?: unknown };
  const o = b?.order ?? {};
  if (
    typeof o.serverDomain !== "string" || o.serverDomain.length === 0 || o.serverDomain !== o.serverDomain.toLowerCase() ||
    !Number.isSafeInteger(o.epoch) || !Number.isSafeInteger(o.seq) || !Number.isSafeInteger(o.issuedAt) ||
    (o.action !== "suspend" && o.action !== "resume") ||
    typeof o.reason !== "string" || !SUSPENSION_REASONS.has(o.reason) ||
    o.signer !== signer ||
    typeof b?.signature !== "string" || !HEX128.test(b.signature.toLowerCase())
  ) {
    return { status: 400, body: { error: "malformed body" } };
  }
  const order = o as unknown as BootSuspensionOrder;

  const auth = await gate(deps.gate, { role: signer, serverDomain: order.serverDomain, method: signer === "owner" ? "PUT" : "POST", path }, authHeader);
  if (!auth.ok) return { status: auth.status, body: { error: auth.error } };

  let sig: Uint8Array;
  try {
    sig = hexToBytes(b.signature);
  } catch {
    return { status: 400, body: { error: "invalid hex" } };
  }
  if (!verifyBootSuspension(order, sig, hexToBytes(auth.pubKeyHex))) {
    return { status: 403, body: { error: "invalid suspension signature" } };
  }

  let outcome;
  try {
    outcome = await deps.bootSuspensions.apply({ ...order, serverDomain: await stored(deps, order.serverDomain) }, b.signature.toLowerCase(), now());
  } catch {
    // Could not record it: say so. The caller must not believe it is locked.
    return { status: 503, body: { error: "could not record the suspension", durable: false } };
  }
  if (!outcome.ok) {
    return { status: 409, body: { error: "suspension refused", code: outcome.code, current: publicSuspension(outcome.current) } };
  }
  let leasesRevoked = 0;
  if (outcome.state.suspended) {
    // Anything deposited before a lock must not come back on resume: the owner
    // deposits a fresh, bounded lease after resuming.
    try {
      const at = await stored(deps, order.serverDomain);
      leasesRevoked = await deps.boxSealedLeases.revokeAll(at);
      await deps.watchBootKeys?.revoke(at);
    } catch {
      return { status: 503, body: { error: "suspended, but the leases could not be removed", durable: true, state: publicSuspension(outcome.state) } };
    }
  }
  return { status: 200, body: { ok: true, durable: true, changed: outcome.changed, leasesRevoked, state: publicSuspension(outcome.state) } };
}

async function handleGetSuspension(
  deps: BootRouteDeps,
  path: string,
  authHeader: string | null,
  serverDomain: string,
): Promise<BootResponse> {
  const auth = await gate(deps.gate, { role: ["owner", "box"], serverDomain, method: "GET", path }, authHeader);
  if (!auth.ok) return { status: auth.status, body: { error: auth.error } };
  try {
    const st = (await deps.bootSuspensions.get(await stored(deps, serverDomain))) ?? initialSuspension(serverDomain);
    return { status: 200, body: publicSuspension(st) };
  } catch {
    return { status: 503, body: { error: "could not read the suspension" } };
  }
}

function publicSuspension(st: ReturnType<typeof initialSuspension>) {
  return {
    serverDomain: st.serverDomain,
    suspended: st.suspended,
    epoch: st.epoch,
    seq: st.seq,
    reason: st.reason,
    signer: st.signer,
    orderIssuedAt: st.orderIssuedAt,
    updatedAt: st.updatedAt,
    signature: st.signatureHex,
  };
}

// ──────────────────────────────────────────────────────────────────────
// GET /api/boot/lease/:serverDomain  — box-STK fetch of the sealed lease.
// ──────────────────────────────────────────────────────────────────────

async function handleGetLease(
  deps: BootRouteDeps,
  path: string,
  authHeader: string | null,
  serverDomain: string,
): Promise<BootResponse> {
  const now = deps.now ?? (() => Date.now());
  const auth = await gate(deps.gate, { role: "box", serverDomain, method: "GET", path, allowBootKey: true }, authHeader);
  if (!auth.ok) return { status: auth.status, body: { error: auth.error } };

  const row = await deps.boxSealedLeases.release(await stored(deps, serverDomain), now());
  if (!row) {
    // release() hands out nothing for a suspended server; say so, so the box
    // asks the phone instead of retrying. Never reveals more than the lock bit.
    let suspended = false;
    try {
      const st = await deps.bootSuspensions.get(await stored(deps, serverDomain));
      suspended = st?.suspended === true;
    } catch {
      suspended = true;
    }
    return suspended
      ? { status: 423, body: { error: "suspended", suspended: true } }
      : { status: 404, body: { error: "no active lease" } };
  }
  return {
    status: 200,
    body: {
      // The name the box asked under: a lease is signed over the name the box boots with, which a rename does not
      // change on a box that was off through it (the row itself moved to the new name).
      serverDomain: serverDomain.toLowerCase(),
      leaseId: row.leaseId,
      stkPub: row.stkPubHex,
      // SEALED — never plaintext (I1). The box unseals with its STK key.
      sealedKey: row.sealedKeyHex,
      issuedAt: row.issuedAt,
      expiresAt: row.expiresAt,
      maxUses: row.maxUses,
      usesConsumed: row.usesConsumed,
      signature: row.signatureHex,
    },
  };
}

// ──────────────────────────────────────────────────────────────────────
// DELETE /api/boot/lease/:serverDomain/:leaseId  — owner-IRK revoke.
// ──────────────────────────────────────────────────────────────────────

async function handleRevokeLease(
  deps: BootRouteDeps,
  path: string,
  authHeader: string | null,
  serverDomain: string,
  leaseId: string,
  _body: unknown,
): Promise<BootResponse> {
  if (!LEASE_ID.test(leaseId)) return { status: 400, body: { error: "leaseId must be 16-128 hex chars" } };
  const auth = await gate(deps.gate, { role: "owner", serverDomain, method: "DELETE", path }, authHeader);
  if (!auth.ok) return { status: auth.status, body: { error: auth.error } };

  const removed = await deps.boxSealedLeases.revoke(await stored(deps, serverDomain), leaseId);
  return { status: 200, body: { ok: true, removed } };
}

// ──────────────────────────────────────────────────────────────────────
// DELETE /api/boot/lease/:serverDomain  — owner-IRK revoke of every lease.
// Used when the dead-man switch is switched on: no lease deposited before it
// may outlive the affirmation (SEC-DEADMAN-001).
// ──────────────────────────────────────────────────────────────────────

async function handleRevokeAllLeases(
  deps: BootRouteDeps,
  path: string,
  authHeader: string | null,
  serverDomain: string,
): Promise<BootResponse> {
  const auth = await gate(deps.gate, { role: "owner", serverDomain, method: "DELETE", path }, authHeader);
  if (!auth.ok) return { status: auth.status, body: { error: auth.error } };
  const removed = await deps.boxSealedLeases.revokeAll(await stored(deps, serverDomain));
  return { status: 200, body: { ok: true, removed } };
}

// ──────────────────────────────────────────────────────────────────────
// POST /api/boot/request  — box-STK announces it needs approval.
//
// Parks the request (single-use nonce) and fires the NOTIFY PIPE,
// DEDUPED per (serverDomain, requestNonce): a re-announce of the same
// nonce collapses to ONE push. Idempotent — a re-post returns 200.
// ──────────────────────────────────────────────────────────────────────

async function handlePostRequest(
  deps: BootRouteDeps,
  path: string,
  authHeader: string | null,
  body: unknown,
): Promise<BootResponse> {
  const now = deps.now ?? (() => Date.now());
  const ttlMs = deps.mailboxTtlMs ?? DEFAULT_MAILBOX_TTL_MS;
  // Push dedup is no longer consulted on a re-announce: a heartbeat (duplicate
  // nonce) refreshes the TTL and returns deduped WITHOUT re-notifying, so a
  // single push fires per nonce regardless of heartbeat cadence. The
  // pushDedupMs config surface is retained for callers but unused here.
  void (deps.pushDedupMs ?? DEFAULT_PUSH_DEDUP_MS);

  // Rule 1 — malformed body (the box's STK-signed SecretRequest envelope).
  const b = body as {
    request?: Record<string, unknown>;
    signature?: unknown;
    deviceInfo?: unknown;
    pq?: unknown;
  };
  const r = b?.request ?? {};
  if (
    typeof r.serverDomain !== "string" ||
    typeof r.stkPub !== "string" ||
    typeof r.purpose !== "string" ||
    typeof r.nonce !== "string" ||
    typeof r.issuedAt !== "number" ||
    typeof b?.signature !== "string"
  ) {
    return { status: 400, body: { error: "malformed body" } };
  }
  if (!PURPOSES.has(r.purpose as SecretMailboxPurpose)) return { status: 400, body: { error: "unknown purpose" } };
  if (!HEX_NONCE.test(r.nonce.toLowerCase())) return { status: 400, body: { error: "nonce must be 32 bytes hex" } };
  if (!HEX64.test(r.stkPub.toLowerCase())) return { status: 400, body: { error: "stkPub must be 32 bytes hex" } };
  if (!HEX128.test(b.signature.toLowerCase())) return { status: 400, body: { error: "signature must be 64 bytes hex" } };
  const pqJson = requestPqJson(b.pq);
  if (pqJson === "bad" || (pqJson !== null && r.purpose !== "unlock-key")) {
    return { status: 400, body: { error: "malformed v2 extension" } };
  }

  // Rules 2-4 — box-STK gate bound to (POST, this path, serverDomain).
  const auth = await gate(deps.gate, { role: "box", serverDomain: r.serverDomain, method: "POST", path, allowBootKey: true }, authHeader);
  if (!auth.ok) return { status: auth.status, body: { error: auth.error } };

  // The Authorization signer is the directory-bound box STK (gate rule
  // 4). The request body's `stkPub` MUST equal it — the request is for
  // the same box that announced it.
  if (!equalHex(r.stkPub, auth.pubKeyHex)) {
    return { status: 403, body: { error: "request stkPub does not match the announcing box" } };
  }
  if (auth.boxKey === "boot-key" && r.purpose !== "unlock-key") {
    return { status: 403, body: { error: "the boot key can only ask for the disk unlock" } };
  }

  // Re-verify the SecretRequest body signature against the box STK — the
  // phone will re-verify this exact artifact against its directory, so
  // the worker stores a genuine signature, not whatever the transport
  // claimed.
  let stkPub: Uint8Array;
  let nonce: Uint8Array;
  let sig: Uint8Array;
  try {
    stkPub = hexToBytes(r.stkPub);
    nonce = hexToBytes(r.nonce);
    sig = hexToBytes(b.signature);
  } catch {
    return { status: 400, body: { error: "invalid hex" } };
  }
  const claim: SecretRequest = {
    serverDomain: r.serverDomain,
    stkPub,
    purpose: r.purpose as SecretPurpose,
    nonce,
    issuedAt: r.issuedAt,
  };
  if (!verifySecretRequest(claim, sig, stkPub)) {
    return { status: 403, body: { error: "invalid request signature" } };
  }

  // Device-info is a display hint only (NOT signed, NOT the boundary).
  let deviceInfoJson: string | null = null;
  if (b.deviceInfo !== undefined && b.deviceInfo !== null) {
    if (typeof b.deviceInfo !== "object" || JSON.stringify(b.deviceInfo).length > 4096) {
      return { status: 400, body: { error: "deviceInfo too large" } };
    }
    deviceInfoJson = JSON.stringify(b.deviceInfo);
  }

  // Scope the parked row to the OWNING account so the phone's per-account
  // `/api/secret-requests` listing surfaces it. In the CONSOLIDATED (apps/com)
  // deployment this row IS the row the phone reads, so the real username is
  // load-bearing. The standalone worker also benefits (its row is then
  // self-describing), and the directory is the authority for the mapping.
  // Falls back to the serverDomain only if the directory can't resolve a
  // username (it just resolved the box STK in the gate, so this is rare).
  const nonceHex = r.nonce.toLowerCase();
  const owningUsername =
    (await deps.directory.usernameForDomain(r.serverDomain)) ?? usernameOrDomain(r.serverDomain);
  const put = await deps.secretMailbox.putRequest({
    serverDomain: r.serverDomain,
    username: owningUsername,
    requestNonceHex: nonceHex,
    stkPubHex: r.stkPub.toLowerCase(),
    purpose: r.purpose as SecretMailboxPurpose,
    requestIssuedAt: r.issuedAt,
    requestSignatureHex: b.signature.toLowerCase(),
    deviceInfoJson,
    postedAt: now(),
    expiresAt: now() + ttlMs,
    lastPushAt: 0,
    responseSealedHex: null,
    responseIssuedAt: null,
    respondedAt: null,
    consumedAt: null,
  });

  if (pqJson !== null && deps.requestPq) {
    await deps.requestPq.put(r.serverDomain, nonceHex, pqJson, now() + ttlMs);
  }

  // Idempotency + per-nonce dedup. A duplicate nonce is NOT an error — it is
  // the box's HEARTBEAT re-announcing the SAME parked request (same nonce). A
  // heartbeat must (a) refresh the row's TTL so a short DEFAULT_MAILBOX_TTL_MS
  // stays alive while the box waits, and (b) NEVER re-notify — the first
  // announce already pushed the phone. So on a duplicate we bump expires_at and
  // return deduped without touching the notify pipe.
  if (!put.ok) {
    if (put.reason !== "duplicate nonce") {
      return { status: 409, body: { error: put.reason } };
    }
    const refreshedExpiry = now() + ttlMs;
    await deps.secretMailbox.refreshExpiry(r.serverDomain, nonceHex, refreshedExpiry);
    return {
      status: 200,
      body: { ok: true, requestNonceHex: nonceHex, deduped: true, expiresAt: refreshedExpiry },
    };
  }

  // Fire the notify pipe (server-to-server → identity plane → push).
  // Marked-before-send so a concurrent re-announce within the window
  // dedups even if the push round-trip is slow.
  await deps.secretMailbox.touchLastPushAt(r.serverDomain, nonceHex, now());
  void deps.notify
    .notifyOwner({
      serverDomain: r.serverDomain,
      // Forward the box's STK-signed SecretRequest verbatim — the
      // identity plane re-verifies it against its directory (does NOT
      // trust the worker's echo) before pushing.
      signedRequest: {
        request: r,
        signature: b.signature,
        ...(b.deviceInfo ? { deviceInfo: b.deviceInfo } : {}),
        ...(pqJson !== null ? { pq: JSON.parse(pqJson) as unknown } : {}),
      },
      purpose: r.purpose as SecretMailboxPurpose,
    })
    .catch(() => {});

  return { status: 200, body: { ok: true, requestNonceHex: nonceHex, expiresAt: now() + ttlMs } };
}

// ──────────────────────────────────────────────────────────────────────
// GET /api/boot/response/:serverDomain/:nonce  — box-STK poll.
// ──────────────────────────────────────────────────────────────────────

async function handleGetResponse(
  deps: BootRouteDeps,
  path: string,
  authHeader: string | null,
  serverDomain: string,
  nonceHex: string,
): Promise<BootResponse> {
  const now = deps.now ?? (() => Date.now());
  if (!HEX_NONCE.test(nonceHex.toLowerCase())) {
    return { status: 400, body: { error: "nonce must be 32 bytes hex" } };
  }
  const auth = await gate(deps.gate, { role: "box", serverDomain, method: "GET", path, allowBootKey: true }, authHeader);
  if (!auth.ok) return { status: auth.status, body: { error: auth.error } };

  const row = await deps.secretMailbox.consumeResponse(serverDomain, nonceHex.toLowerCase(), now());
  if (!row || row.responseSealedHex === null) {
    return { status: 404, body: { error: "no reply ready" } };
  }
  return {
    status: 200,
    body: {
      serverDomain: row.serverDomain,
      requestNonceHex: row.requestNonceHex,
      purpose: row.purpose,
      sealed: row.responseSealedHex,
      issuedAt: row.responseIssuedAt,
    },
  };
}

// ──────────────────────────────────────────────────────────────────────
// POST /api/boot/response  — owner-IRK posts the sealed response.
// ──────────────────────────────────────────────────────────────────────

async function handlePostResponse(
  deps: BootRouteDeps,
  path: string,
  authHeader: string | null,
  body: unknown,
): Promise<BootResponse> {
  const now = deps.now ?? (() => Date.now());

  // Rule 1 — malformed body.
  const b = body as { response?: Record<string, unknown> };
  const resp = b?.response ?? {};
  if (
    typeof resp.serverDomain !== "string" ||
    typeof resp.requestNonceHex !== "string" ||
    typeof resp.purpose !== "string" ||
    typeof resp.sealed !== "string" ||
    typeof resp.issuedAt !== "number"
  ) {
    return { status: 400, body: { error: "malformed body" } };
  }
  if (!PURPOSES.has(resp.purpose as SecretMailboxPurpose)) return { status: 400, body: { error: "unknown purpose" } };
  if (!HEX_NONCE.test(resp.requestNonceHex.toLowerCase())) {
    return { status: 400, body: { error: "requestNonceHex must be 32 bytes hex" } };
  }
  const sealedHex = resp.sealed.toLowerCase();
  if (!/^[0-9a-f]*$/.test(sealedHex) || sealedHex.length === 0 || sealedHex.length > 65536) {
    return { status: 400, body: { error: "sealed must be non-empty hex within bounds" } };
  }

  // Rules 2-4 — the boot-approval write. This is the ONE route a watch
  // delegate may sign: the owner IRK (full biometric) OR an active
  // boot-approval delegate (the phone's .userPresence key, triggered from
  // the Watch without a fresh Face ID prompt). Every other owner route
  // (deposit/revoke lease) stays IRK-only — least-destructive scoping.
  const auth = await gate(
    deps.gate,
    { role: ["owner", "delegate", "share"], serverDomain: resp.serverDomain, method: "POST", path },
    authHeader,
  );
  if (!auth.ok) return { status: auth.status, body: { error: auth.error } };
  // A locked server is started from the phone with the account key, never by a delegate (SEC-LOCK-001).
  if (auth.role === "delegate") {
    let locked = true;
    try {
      locked = (await deps.bootSuspensions.get(await stored(deps, resp.serverDomain)))?.suspended === true;
    } catch {
      locked = true;
    }
    if (locked) return { status: 423, body: { error: "this server is locked: approve its start-up from your phone", locked: true } };
  }
  // A share may approve the disk unlock only; the entitlement is the owner's.
  if (auth.role === "share" && resp.purpose !== "unlock-key") {
    return { status: 403, body: { error: "a share can only approve the disk unlock" } };
  }

  // The pending row must exist + not be expired + match the purpose.
  const reqRow = await deps.secretMailbox.getRequest(resp.serverDomain, resp.requestNonceHex.toLowerCase());
  if (!reqRow || reqRow.expiresAt <= now()) {
    return { status: 404, body: { error: "unknown or expired request" } };
  }
  if (reqRow.purpose !== resp.purpose) return { status: 400, body: { error: "purpose mismatch" } };

  const put = await deps.secretMailbox.putResponse(
    resp.serverDomain,
    resp.requestNonceHex.toLowerCase(),
    sealedHex,
    resp.issuedAt,
    now(),
  );
  if (!put.ok) {
    const status = put.reason === "already answered" ? 409 : 404;
    return { status, body: { error: put.reason } };
  }
  return { status: 200, body: { ok: true } };
}

/** The mailbox row's username field is informational on the boot worker
 *  (the identity plane resolves the real account for the push). We park
 *  the serverDomain so the row is self-describing without a directory
 *  read on every announce. */
function usernameOrDomain(serverDomain: string): string {
  return serverDomain.toLowerCase();
}

// ──────────────────────────────────────────────────────────────────────
// Shares (docs/share-a-server.md §5.4): another account whose per-share key
// holds a sealed copy of the disk key reads the server's pending start-up
// requests and its own copy, then answers through POST /api/boot/response.
// ──────────────────────────────────────────────────────────────────────

async function handleSharePending(
  deps: BootRouteDeps,
  path: string,
  authHeader: string | null,
  serverDomain: string,
): Promise<BootResponse> {
  const now = deps.now ?? (() => Date.now());
  const auth = await gate(deps.gate, { role: "share", serverDomain, method: "GET", path }, authHeader);
  if (!auth.ok) return { status: auth.status, body: { error: auth.error } };
  const user = await deps.directory.usernameForDomain(serverDomain);
  if (!user) return { status: 404, body: { error: "unknown server" } };
  const rows = await deps.secretMailbox.listPendingForUser(user, now(), 50);
  const requests = rows
    .filter((r) => r.serverDomain.toLowerCase() === serverDomain.toLowerCase() && r.purpose === "unlock-key")
    .map((r) => ({
      request: {
        serverDomain: r.serverDomain,
        stkPub: r.stkPubHex,
        purpose: r.purpose,
        nonce: r.requestNonceHex,
        issuedAt: r.requestIssuedAt,
      },
      signature: r.requestSignatureHex,
      postedAt: r.postedAt,
      expiresAt: r.expiresAt,
    }));
  return { status: 200, body: { requests } };
}

async function handleShareKey(
  deps: BootRouteDeps,
  path: string,
  authHeader: string | null,
  serverDomain: string,
): Promise<BootResponse> {
  const auth = await gate(deps.gate, { role: "share", serverDomain, method: "GET", path }, authHeader);
  if (!auth.ok) return { status: auth.status, body: { error: auth.error } };
  const copy = await deps.directory.shareUnlockForMember?.(serverDomain, auth.pubKeyHex);
  if (!copy) return { status: 404, body: { error: "no copy for this share" } };
  return { status: 200, body: { sealedKey: copy.sealedKeyHex } };
}

// ──────────────────────────────────────────────────────────────────────
// Watch boot key (option (a), docs/watch-boot-approval-without-unlock.md).
// ──────────────────────────────────────────────────────────────────────

/** PUT /api/boot/watch-key: an admin device deposits the disk key sealed to the watch's boot-only key. */
async function handleDepositWatchKey(
  deps: BootRouteDeps,
  path: string,
  authHeader: string | null,
  body: unknown,
): Promise<BootResponse> {
  if (!deps.watchBootKeys) return { status: 404, body: { error: "not available" } };
  const now = deps.now ?? (() => Date.now());
  const maxAgeMs = deps.maxAgeMs ?? DEFAULT_MAX_AGE_MS;
  const dep = parseWatchBootDeposit((body as { deposit?: unknown } | null)?.deposit);
  if (!dep) return { status: 400, body: { error: "malformed body" } };
  if (dep.expiresAt <= now()) return { status: 400, body: { error: "expiresAt already past" } };
  if (dep.expiresAt - now() > WATCH_BOOT_MAX_MS) return { status: 400, body: { error: "a watch boot key lasts at most 7 days" } };
  if (Math.abs(now() - dep.issuedAt) > maxAgeMs) return { status: 400, body: { error: "stale deposit" } };

  const auth = await gate(deps.gate, { role: "owner", serverDomain: dep.serverDomain, method: "PUT", path }, authHeader);
  if (!auth.ok) return { status: auth.status, body: { error: auth.error } };
  if (!(await deps.directory.boxStkForDomain(dep.serverDomain))) return { status: 404, body: { error: "unknown server" } };

  // The signing key must be an active boot-approval delegate of this account, and the copy may not
  // outlive it.
  const delegates = await deps.directory.activeBootDelegatesForDomain(dep.serverDomain);
  const delegate = delegates?.find((d) => equalHex(d.pubKeyHex, dep.delegatePubHex));
  if (!delegate) return { status: 403, body: { error: "that watch is not an active delegate of this account" } };
  if (dep.expiresAt > delegate.expiresAt) return { status: 400, body: { error: "a copy cannot outlast its watch delegate" } };

  let sig: Uint8Array;
  try {
    sig = hexToBytes(dep.signatureHex);
  } catch {
    return { status: 400, body: { error: "invalid hex" } };
  }
  if (!verifyWatchBootDelegate(dep, sig, hexToBytes(auth.pubKeyHex))) return { status: 403, body: { error: "invalid attestation signature" } };

  await deps.watchBootKeys.put({
    serverDomain: (await stored(deps, dep.serverDomain)).toLowerCase(),
    delegatePubHex: dep.delegatePubHex,
    decryptPubHex: dep.decryptPubHex,
    sealedKeyHex: dep.sealedKeyHex,
    keySha256Hex: dep.keySha256Hex,
    issuedAt: dep.issuedAt,
    expiresAt: dep.expiresAt,
    signatureHex: dep.signatureHex,
    depositedAt: now(),
  });
  return { status: 200, body: { ok: true, expiresAt: dep.expiresAt } };
}

/**
 * GET /api/boot/watch-key/:serverDomain. The delegate gets ITS copy (sealed, with the attestation so it
 * can check what it opens); the owner gets only who holds a copy and until when. A locked server gives the
 * delegate nothing.
 */
async function handleGetWatchKey(
  deps: BootRouteDeps,
  path: string,
  authHeader: string | null,
  serverDomain: string,
): Promise<BootResponse> {
  if (!deps.watchBootKeys) return { status: 404, body: { error: "not available" } };
  const now = deps.now ?? (() => Date.now());
  const auth = await gate(deps.gate, { role: ["owner", "delegate"], serverDomain, method: "GET", path }, authHeader);
  if (!auth.ok) return { status: auth.status, body: { error: auth.error } };
  if (auth.role === "owner") {
    const rows = await deps.watchBootKeys.list(await stored(deps, serverDomain), now());
    return { status: 200, body: { copies: rows.map((r) => ({ delegatePubHex: r.delegatePubHex, decryptPubHex: r.decryptPubHex, expiresAt: r.expiresAt, depositedAt: r.depositedAt })) } };
  }
  let locked = true;
  try {
    locked = (await deps.bootSuspensions.get(await stored(deps, serverDomain)))?.suspended === true;
  } catch {
    locked = true;
  }
  if (locked) return { status: 423, body: { error: "this server is locked: approve its start-up from your phone", locked: true } };
  const row = await deps.watchBootKeys.release(await stored(deps, serverDomain), auth.pubKeyHex, now());
  if (!row) return { status: 404, body: { error: "no copy for this watch" } };
  return {
    status: 200,
    body: {
      deposit: {
        serverDomain: row.serverDomain,
        delegatePubHex: row.delegatePubHex,
        decryptPubHex: row.decryptPubHex,
        keySha256Hex: row.keySha256Hex,
        issuedAt: row.issuedAt,
        expiresAt: row.expiresAt,
        sealedKeyHex: row.sealedKeyHex,
        signatureHex: row.signatureHex,
      },
    },
  };
}

/** DELETE /api/boot/watch-key/:serverDomain: the owner takes every watch copy for the server away. */
async function handleRevokeWatchKey(
  deps: BootRouteDeps,
  path: string,
  authHeader: string | null,
  serverDomain: string,
): Promise<BootResponse> {
  if (!deps.watchBootKeys) return { status: 404, body: { error: "not available" } };
  const auth = await gate(deps.gate, { role: "owner", serverDomain, method: "DELETE", path }, authHeader);
  if (!auth.ok) return { status: auth.status, body: { error: auth.error } };
  return { status: 200, body: { ok: true, removed: await deps.watchBootKeys.revoke(await stored(deps, serverDomain)) } };
}
