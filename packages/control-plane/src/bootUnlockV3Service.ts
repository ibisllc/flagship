/**
 * `.com`'s boot-unlock v3 mailbox (pq-suites.md §30.4-§30.9; q01-plan-v2 P18, D1 0192). The service keeps what the box
 * parked and what the apps answered, and refuses what could never reach a box's disk key; it decides nothing for the
 * box, which checks everything again from its own `/boot` projection.
 *
 *  - request: the box's signed v3 request, with no credentials of its own (the boot key's hybrid signature is the
 *    authority). A re-post of the same nonce is the heartbeat; the first one notifies the account.
 *  - reply: a credential of the account (or an admin's recovery authority, restore only) answers a parked request.
 *    `.com` keeps it only when the signer holds the permission on `.com`'s effective head and the signature, the sealed
 *    header and the generations agree with the parked request.
 *  - lease: a credential with `lease:<server>` deposits an unattended-start lease while the server is in `lease` mode
 *    (O-11); at most four stay live (the TPM slots).
 */
import {
  BootUnlockV3Error,
  checkPostedLeaseV4,
  checkPostedReplyV3,
  hexToBytes,
  parseBootReplyV3,
  parseLeaseV4,
  unlockProjection,
  verifySecretRequestV3,
  type AuthState,
  type MailboxProjection,
  type SecretRequestV3Wire,
} from "@flagship/protocol";
import { BOOT_LEASE_SLOTS, type AuthStateStorage, type BootLeaseV4Row, type BootUnlockV3Storage, type PqTrustStorage, type ServerBootKeyStorage, type ServerStorage } from "@flagship/storage";
import { loadAuthHead } from "./authStateService.js";
import type { HandlerResponseWithHeaders } from "./types.js";

const NO_STORE = { "cache-control": "private, no-store" } as const;
const HEX64 = /^[0-9a-f]{64}$/;

export interface BootUnlockV3Deps {
  mailbox: BootUnlockV3Storage;
  authStates: AuthStateStorage;
  servers: ServerStorage;
  serverBootKeys: ServerBootKeyStorage;
  pqTrust: PqTrustStorage;
  /** The account that owns this server name (the directory). */
  accountForDomain: (serverDomain: string) => Promise<string | null>;
  /** True while the server's leases are suspended (manual lock, dead-man, …). */
  isSuspended?: (serverDomain: string) => Promise<boolean>;
  /** The push for a request's first post (content-free). */
  notify?: (x: { accountId: string; serverDomain: string; serverId: string; nonce: string; expiresAt: number }) => Promise<void>;
  now?: () => number;
}

function out(status: number, body: unknown): HandlerResponseWithHeaders {
  return { status, body, headers: { ...NO_STORE } };
}

function refuse(code: string, detail?: string): HandlerResponseWithHeaders {
  const status =
    code === "not-found" || code === "auth-state-unknown"
      ? 404
      : code === "expired" || code === "projection-mismatch" || code === "no-slot" || code === "lease-no-slot"
        ? 409
        : code === "bad-signature" || code === "permission-denied" || code === "signer-unknown" || code === "wrong-server" || code === "mixed-credential"
          ? 403
          : 400;
  return out(status, detail === undefined ? { error: code, code } : { error: code, code, detail });
}

function codeOf(e: unknown): HandlerResponseWithHeaders {
  if (e instanceof BootUnlockV3Error) return refuse(e.code);
  throw e;
}

interface ServerContext {
  accountId: string;
  head: AuthState;
  serverId: string;
  projection: MailboxProjection;
  bootHybridPub: Uint8Array;
  leaseKemPub: Uint8Array;
}

/** The server a request or deposit is about: its account's effective head, its STK-keyed head entry and its boot keys. */
async function serverContext(deps: BootUnlockV3Deps, serverDomain: string, now: number): Promise<ServerContext | HandlerResponseWithHeaders> {
  const domain = serverDomain.toLowerCase();
  const reg = await deps.servers.get(domain);
  if (!reg || reg.revokedAt) return refuse("not-found", "unknown server");
  const accountId = await deps.accountForDomain(domain);
  if (!accountId) return refuse("not-found", "unknown server");
  const head = await loadAuthHead(deps.authStates, accountId);
  if (!head) return refuse("auth-state-unknown");
  const entry = head.body.servers.find((s) => s.stkEd.toLowerCase() === reg.identityPubKeyHex.toLowerCase());
  if (!entry) return refuse("wrong-server", "not in the account's authority state");
  const boot = await deps.serverBootKeys.get(domain);
  const pq = deps.pqTrust.getBootPq ? await deps.pqTrust.getBootPq(domain) : null;
  if (!boot || !pq || boot.stkPubHex !== reg.identityPubKeyHex.toLowerCase() || pq.bootKeyPubHex !== boot.bootKeyPubHex || pq.stkPubHex !== boot.stkPubHex) {
    return refuse("not-found", "no boot v3 key on file");
  }
  const wire = JSON.parse(pq.wireJson) as { bootMldsaPubHex: string; leaseKemPubHex: string };
  const projection = unlockProjection(head, entry.serverId, { shareGen: 1, shareId: "0".repeat(16), issuedAt: now });
  if ("ok" in projection) return refuse(projection.code);
  return {
    accountId,
    head,
    serverId: entry.serverId,
    projection,
    bootHybridPub: hexToBytes(boot.bootKeyPubHex + wire.bootMldsaPubHex),
    leaseKemPub: hexToBytes(wire.leaseKemPubHex),
  };
}

const isRefusal = (x: ServerContext | HandlerResponseWithHeaders): x is HandlerResponseWithHeaders => "status" in x;

/** POST /api/boot/request: the box parks its request (heartbeat while it waits). No Authorization header. */
export async function handlePostRequestV3(deps: BootUnlockV3Deps, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? Date.now)();
  // The box sends `{ request, deviceInfo? }`: the signed wire, and a display hint nothing here keeps.
  const wireIn = (body as { request?: unknown } | null)?.request;
  const domain = (wireIn as { serverDomain?: unknown } | null)?.serverDomain;
  if (typeof domain !== "string") return refuse("bad-encoding", "serverDomain");
  const ctx = await serverContext(deps, domain, now);
  if (isRefusal(ctx)) return ctx;
  let req: SecretRequestV3Wire;
  try {
    req = verifySecretRequestV3(wireIn, ctx.bootHybridPub, now);
  } catch (e) {
    return codeOf(e);
  }
  if (req.serverDomain !== domain.toLowerCase()) return refuse("wrong-server", "serverDomain");
  const put = await deps.mailbox.putRequest({
    serverId: ctx.serverId,
    nonce: req.nonce,
    accountId: ctx.accountId,
    serverDomain: req.serverDomain,
    requestJson: JSON.stringify(req),
    projVersion: req.projVersion,
    shareGen: req.shareGen,
    postedAt: now,
    expiresAt: req.expiresAt,
    lastPushAt: 0,
    replyJson: null,
    replySigner: null,
    repliedAt: null,
  });
  if (!put.fresh) return out(200, { ok: true, nonce: req.nonce, deduped: true, expiresAt: req.expiresAt });
  await deps.mailbox.touchPush(ctx.serverId, req.nonce, now);
  if (deps.notify) void deps.notify({ accountId: ctx.accountId, serverDomain: req.serverDomain, serverId: ctx.serverId, nonce: req.nonce, expiresAt: req.expiresAt }).catch(() => {});
  return out(200, { ok: true, nonce: req.nonce, expiresAt: req.expiresAt });
}

/** POST /api/boot/reply: `{ serverId, nonce, reply }`. Self-authenticating (the credential's signature). */
export async function handlePostReplyV3(deps: BootUnlockV3Deps, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? Date.now)();
  const b = body as { serverId?: unknown; nonce?: unknown; reply?: unknown } | null;
  if (!b || typeof b.serverId !== "string" || !HEX64.test(b.serverId) || typeof b.nonce !== "string" || !/^[0-9a-f]{64}$/.test(b.nonce)) return refuse("bad-encoding");
  const row = await deps.mailbox.getRequest(b.serverId, b.nonce);
  if (!row || row.expiresAt <= now) return refuse("not-found", "no such request");
  const head = await loadAuthHead(deps.authStates, row.accountId);
  if (!head) return refuse("auth-state-unknown");
  const projection = unlockProjection(head, b.serverId, { shareGen: row.shareGen, shareId: "0".repeat(16), issuedAt: now });
  if ("ok" in projection) return refuse(projection.code);
  try {
    const wire = parseBootReplyV3(b.reply);
    if (wire.serverId !== b.serverId) return refuse("wrong-server");
    checkPostedReplyV3({ reply: wire, request: JSON.parse(row.requestJson) as SecretRequestV3Wire, head: projection, now });
    const kept = await deps.mailbox.putReply(b.serverId, b.nonce, JSON.stringify(wire), wire.signer, now, now);
    return kept ? out(200, { ok: true }) : refuse("expired");
  } catch (e) {
    return codeOf(e);
  }
}

/** GET /api/boot/reply/:serverDomain/:nonce (the box, authenticated by the route): the reply, kept until its request expires. */
export async function handleGetReplyV3(deps: BootUnlockV3Deps, serverDomain: string, nonce: string): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? Date.now)();
  if (!/^[0-9a-f]{64}$/.test(nonce)) return refuse("bad-encoding", "nonce");
  const ctx = await serverContext(deps, serverDomain, now);
  if (isRefusal(ctx)) return ctx;
  const row = await deps.mailbox.getRequest(ctx.serverId, nonce);
  if (!row || row.expiresAt <= now || row.replyJson === null) return refuse("not-found", "no reply ready");
  return out(200, JSON.parse(row.replyJson) as unknown);
}

/** The pending requests of an account, as the apps list them. */
export async function handleListPendingV3(deps: BootUnlockV3Deps, accountId: string): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? Date.now)();
  const rows = await deps.mailbox.pendingForAccount(accountId, now, 50);
  return out(200, { requests: rows.map((r) => ({ serverId: r.serverId, serverDomain: r.serverDomain, request: JSON.parse(r.requestJson) as unknown, postedAt: r.postedAt, expiresAt: r.expiresAt })) });
}

/** PUT /api/boot/lease/:serverDomain: `{ lease }`. */
export async function handlePutLeaseV3(deps: BootUnlockV3Deps, serverDomain: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? Date.now)();
  const ctx = await serverContext(deps, serverDomain, now);
  if (isRefusal(ctx)) return ctx;
  try {
    const parsed = parseLeaseV4((body as { lease?: unknown } | null)?.lease);
    const wraps = await deps.authStates.unlockWrapHead(ctx.serverId);
    if (!wraps) return refuse("not-found", "the box has not deposited its wraps");
    const l = checkPostedLeaseV4({ lease: parsed, head: ctx.projection, shareGen: wraps.shareGen, leaseKemPub: ctx.leaseKemPub, now });
    const row: BootLeaseV4Row = {
      serverId: ctx.serverId,
      leaseId: l.leaseId,
      accountId: ctx.accountId,
      credId: l.credId,
      authVersion: l.authVersion,
      shareGen: l.shareGen,
      leaseJson: JSON.stringify(l),
      issuedAt: l.issuedAt,
      expiresAt: l.expiresAt,
      depositedAt: now,
    };
    if (!(await deps.mailbox.putLease(row, now))) return refuse("lease-no-slot", `at most ${BOOT_LEASE_SLOTS} leases a server`);
    return out(200, { ok: true, leaseId: l.leaseId, expiresAt: l.expiresAt });
  } catch (e) {
    return codeOf(e);
  }
}

/** GET /api/boot/unlock/lease/:serverDomain (the box): its newest live lease (the box opens one); 423 while suspended. */
export async function handleGetLeasesV3(deps: BootUnlockV3Deps, serverDomain: string): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? Date.now)();
  let suspended = true;
  try {
    suspended = deps.isSuspended ? await deps.isSuspended(serverDomain) : false;
  } catch {
    suspended = true;
  }
  if (suspended) return out(423, { error: "leases are suspended", locked: true });
  const ctx = await serverContext(deps, serverDomain, now);
  if (isRefusal(ctx)) return ctx;
  const rows = await deps.mailbox.leasesFor(ctx.serverId, now);
  return rows[0] ? out(200, JSON.parse(rows[0].leaseJson) as unknown) : refuse("not-found", "no lease");
}

/** DELETE /api/boot/lease/:serverDomain[/:leaseId]: the owner takes one lease or every lease away. */
export async function handleDeleteLeasesV3(deps: BootUnlockV3Deps, serverDomain: string, leaseId: string | null): Promise<HandlerResponseWithHeaders> {
  const now = (deps.now ?? Date.now)();
  const ctx = await serverContext(deps, serverDomain, now);
  if (isRefusal(ctx)) return ctx;
  if (leaseId === null) return out(200, { ok: true, removed: await deps.mailbox.revokeLeases(ctx.serverId) });
  if (!/^[0-9a-f]{32}$/.test(leaseId)) return refuse("bad-encoding", "leaseId");
  return out(200, { ok: true, removed: (await deps.mailbox.revokeLease(ctx.serverId, leaseId)) ? 1 : 0 });
}
