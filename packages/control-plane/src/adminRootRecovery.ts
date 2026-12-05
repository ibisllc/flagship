/**
 * Recovering the admin key after the device that held it is lost (docs/account-key-rotation.md "Lost the device that
 * held the admin key").
 *
 * The cloud-recovery record holds the admin root wrapped under the recovery passkey. The gated recovery fetch no
 * longer hands that copy out on an account that pins an admin root: a new device asks for it here, with a fresh request
 * key and the proof the passkey-checked fetch just minted, and `.com` releases the ciphertext to that request key only
 * once the wait is over and no admin vetoed. Every device of the account is told when a request starts; the admin
 * root or any device with an admin grant may veto during the wait. `.com` never sees the root.
 *
 *   POST /api/users/:u/admin-root-recovery           { request, signature, recoveryProof }    start (or the same again)
 *   GET  /api/users/:u/admin-root-recovery                                                     where it stands
 *   POST /api/users/:u/admin-root-recovery/veto      { veto, signature }                       an admin says no
 *   POST /api/users/:u/admin-root-recovery/cancel    { cancel, signature }                     the asker stops
 *   POST /api/users/:u/admin-root-recovery/release   { release, signature }                    after the wait
 */
import {
  ADMIN_ROOT_RECOVERY_RELEASE_WINDOW_MS,
  ADMIN_ROOT_RECOVERY_VETO_BLOCK_MS,
  ADMIN_ROOT_RECOVERY_WAIT_MS,
  isAcceptableEd25519PublicKey,
  parseAdminRootRecoveryCancel,
  parseAdminRootRecoveryRelease,
  parseAdminRootRecoveryRequest,
  parseAdminRootRecoveryVeto,
  verifyAdminRootRecoveryCancel,
  verifyAdminRootRecoveryRelease,
  verifyAdminRootRecoveryRequest,
  verifyAdminRootRecoveryVeto,
} from "@flagship/protocol";
import type {
  AdminRootRecoveryRecord,
  AdminRootRecoveryStorage,
  AuditEventStorage,
  DeviceCapabilityGrantStorage,
  PushTokenStorage,
  UsernameStorage,
  WebauthnRecoveryStorage,
} from "@flagship/storage";
import { authorizeSensitiveComOp } from "./adminAuthorityGate.js";
import { recordAuditEvent } from "./auditEvents.js";
import { appRouteLink } from "./appLink.js";
import { recoveryRecordBinding, verifyRecoveryProof } from "./recoveryProof.js";
import type { V12PushFanout } from "./totp.js";
import { conflict, forbidden, malformed, notFound, ok, type HandlerResponse } from "./types.js";

export interface AdminRootRecoveryDeps {
  usernames: UsernameStorage;
  recoveries: AdminRootRecoveryStorage;
  webauthnRecovery: WebauthnRecoveryStorage;
  /** `FLAGSHIP_RECOVERY_PROOF_SECRET`; without it nothing starts (fail closed). */
  recoveryProofSecret?: string;
  grants?: DeviceCapabilityGrantStorage;
  pushTokens?: PushTokenStorage;
  pushFanout?: V12PushFanout;
  auditEvents?: AuditEventStorage;
  now?: () => number;
  waitMs?: number;
  windowMs?: number;
}

const MAX_AGE_MS = 5 * 60_000;
const FUTURE_SKEW_MS = 60_000;

function refuse(status: number, code: string, error: string, extra: Record<string, unknown> = {}): HandlerResponse {
  return { status, body: { error, code, ...extra } };
}

function fresh(now: number, issuedAt: number): boolean {
  return issuedAt <= now + FUTURE_SKEW_MS && now - issuedAt <= MAX_AGE_MS;
}

type State = "waiting" | "ready" | "released" | "vetoed" | "cancelled" | "expired";

function stateOf(r: AdminRootRecoveryRecord, now: number, windowMs: number): State {
  if (r.endKind === "vetoed") return "vetoed";
  if (r.endKind === "cancelled") return "cancelled";
  if (now >= r.completesAt + windowMs) return "expired";
  if (now < r.completesAt) return "waiting";
  return r.releasedAt !== null ? "released" : "ready";
}

function view(r: AdminRootRecoveryRecord, now: number, windowMs: number) {
  return {
    requestPubHex: r.requestPubHex,
    adminRootPubHex: r.adminRootPubHex,
    initiatedAt: r.initiatedAt,
    completesAt: r.completesAt,
    state: stateOf(r, now, windowMs),
  };
}

function live(s: State): boolean {
  return s === "waiting" || s === "ready" || s === "released";
}

async function notify(deps: AdminRootRecoveryDeps, username: string, title: string, body: string, eventKind: string): Promise<void> {
  if (!deps.pushFanout || !deps.pushTokens) return;
  try {
    const targets = await deps.pushTokens.listByUser(username);
    if (targets.length === 0) return;
    await deps.pushFanout({
      username,
      targets: targets.map((p) => ({ tokenId: p.tokenId, platform: p.platform, providerToken: p.providerToken })),
      payload: {
        category: "re-pair-initiated",
        title,
        body,
        deepLink: appRouteLink("account/security", { u: username }),
        meta: { eventKind },
      },
    });
  } catch {
    /* a wake-up hint only: the devices read where it stands at their next unlock */
  }
}

async function audit(deps: AdminRootRecoveryDeps, username: string, eventKind: "admin-key-recovery-started" | "admin-key-recovery-vetoed" | "admin-key-recovery-cancelled" | "admin-key-recovery-released", detail: string, requestPubHex: string, at: number) {
  if (!deps.auditEvents) return;
  try {
    await recordAuditEvent({ auditEvents: deps.auditEvents }, { username, eventKind, detail, devicePrefix: requestPubHex.slice(0, 8), postedAt: at });
  } catch {
    /* the change itself is what counts */
  }
}

async function account(deps: AdminRootRecoveryDeps, username: string) {
  const u = username.toLowerCase();
  const userRec = await deps.usernames.get(u);
  if (!userRec) return { error: notFound("username not registered") } as const;
  const root = userRec.adminRootPubHex?.toLowerCase();
  if (!root || userRec.isDemo) {
    return { error: refuse(409, "admin-key-recovery-not-needed", "this account has no admin key held back for a recovery") } as const;
  }
  return { u, userRec, root } as const;
}

/** POST /api/users/:u/admin-root-recovery */
export async function handleStartAdminRootRecovery(deps: AdminRootRecoveryDeps, username: string, body: unknown): Promise<HandlerResponse> {
  const now = (deps.now ?? Date.now)();
  const waitMs = deps.waitMs ?? ADMIN_ROOT_RECOVERY_WAIT_MS;
  const windowMs = deps.windowMs ?? ADMIN_ROOT_RECOVERY_RELEASE_WINDOW_MS;
  const b = (body ?? {}) as Record<string, unknown>;
  const req = parseAdminRootRecoveryRequest(b.request);
  if (!req) return malformed("malformed admin key recovery request");
  if (req.username !== username.toLowerCase()) return forbidden("request is for another account");
  if (!fresh(now, req.issuedAt)) return refuse(403, "stale", "stale request");
  if (!isAcceptableEd25519PublicKey(req.requestPubHex) || !verifyAdminRootRecoveryRequest(req, b.signature)) return forbidden("invalid signature");
  const a = await account(deps, username);
  if ("error" in a) return a.error!;
  if (req.adminRootPubHex !== a.root) return refuse(409, "admin-root-changed", "the admin key changed since this recovery began");
  if (!deps.recoveryProofSecret) return { status: 503, body: { error: "recovery is not configured", code: "recovery-unavailable" } };
  const rec = await deps.webauthnRecovery.get(a.u);
  if (!rec?.wrappedAdminRootB64 || !rec.passkey) {
    return refuse(404, "no-admin-key-escrow", "this account's cloud recovery holds no copy of the admin key");
  }
  const presented = b.recoveryProof && typeof b.recoveryProof === "object" ? (b.recoveryProof as { token?: unknown }).token : b.recoveryProof;
  const proof = await verifyRecoveryProof(presented, { username: a.u, recordBindingHex: await recoveryRecordBinding(rec.wrappedUmkB64) }, deps.recoveryProofSecret, { now });
  if (!proof.ok) return refuse(401, "recovery-proof-required", "complete the cloud-recovery passkey step, then ask again");

  const existing = await deps.recoveries.get(a.u);
  if (existing) {
    const s = stateOf(existing, now, windowMs);
    if (live(s) && existing.adminRootPubHex === a.root) {
      if (existing.requestPubHex === req.requestPubHex) return ok({ ok: true, started: false, recovery: view(existing, now, windowMs) });
      return refuse(409, "admin-key-recovery-pending", "another recovery of the admin key is already waiting", { recovery: view(existing, now, windowMs) });
    }
    if (existing.blockedKeyHex === req.requestPubHex && (existing.blockedUntil ?? 0) > now) {
      const until = existing.blockedUntil!;
      return refuse(429, "admin-key-recovery-vetoed-recently", "an admin rejected this recovery; try again later", {
        until,
        retryAfterSec: Math.ceil((until - now) / 1000),
      });
    }
  }
  const row: AdminRootRecoveryRecord = {
    username: a.u,
    requestPubHex: req.requestPubHex,
    adminRootPubHex: a.root,
    initiatedAt: now,
    completesAt: now + waitMs,
    endedAt: null,
    endKind: null,
    vetoedByHex: null,
    releasedAt: null,
    blockedKeyHex: existing?.blockedKeyHex ?? null,
    blockedUntil: existing?.blockedUntil ?? null,
  };
  if (!(await deps.recoveries.start(row, existing ? existing.initiatedAt : null))) {
    return conflict("another recovery of the admin key started at the same time");
  }
  await audit(deps, a.u, "admin-key-recovery-started", "A new device asked to recover the admin key", req.requestPubHex, now);
  await notify(deps, a.u, "Admin key recovery", "A new device asked to recover your admin key. If it wasn't you, reject it from an admin device.", "admin-key-recovery-started");
  return ok({ ok: true, started: true, recovery: view(row, now, windowMs) });
}

/** GET /api/users/:u/admin-root-recovery — what an admin device shows to veto, and the asker's wait screen. */
export async function handleGetAdminRootRecovery(deps: AdminRootRecoveryDeps, username: string): Promise<HandlerResponse> {
  const now = (deps.now ?? Date.now)();
  const windowMs = deps.windowMs ?? ADMIN_ROOT_RECOVERY_RELEASE_WINDOW_MS;
  const r = await deps.recoveries.get(username.toLowerCase());
  return ok({ recovery: r ? view(r, now, windowMs) : null });
}

/** POST /api/users/:u/admin-root-recovery/veto — the admin root or an admin device rejects the request. */
export async function handleVetoAdminRootRecovery(deps: AdminRootRecoveryDeps, username: string, body: unknown): Promise<HandlerResponse> {
  const now = (deps.now ?? Date.now)();
  const windowMs = deps.windowMs ?? ADMIN_ROOT_RECOVERY_RELEASE_WINDOW_MS;
  const b = (body ?? {}) as Record<string, unknown>;
  const v = parseAdminRootRecoveryVeto(b.veto);
  if (!v) return malformed("malformed veto");
  if (v.username !== username.toLowerCase()) return forbidden("veto is for another account");
  if (!fresh(now, v.issuedAt)) return refuse(403, "stale", "stale request");
  const a = await account(deps, username);
  if ("error" in a) return a.error!;
  const r = await deps.recoveries.get(a.u);
  if (!r) return notFound("no admin key recovery");
  if (r.requestPubHex !== v.requestPubHex || r.initiatedAt !== v.initiatedAt || r.completesAt !== v.completesAt) {
    return conflict("the veto names a different recovery");
  }
  if (v.vetoerPubHex === r.requestPubHex) return forbidden("the asking device can't veto its own request");
  const isRoot = v.vetoerPubHex === a.root;
  const isGrantAdmin =
    !isRoot &&
    (await authorizeSensitiveComOp(
      { ...(deps.grants ? { grants: deps.grants } : {}), now: () => now },
      { username: a.u, userRec: a.userRec, verifyWith: (pub) => pub === v.vetoerPubHex },
    )).ok;
  if (!isRoot && !isGrantAdmin) return refuse(403, "admin-only", "only an admin device can reject a recovery of the admin key");
  if (!verifyAdminRootRecoveryVeto(v, b.signature)) return forbidden("invalid signature");
  // A veto after the wait still wins until the asker took the key; once it did, the veto can no longer take it back.
  const s = stateOf(r, now, windowMs);
  if (s === "released") return refuse(409, "admin-key-recovery-released", "the device that asked already received the admin key");
  if (!live(s)) return conflict("this recovery already ended");
  if (!(await deps.recoveries.end(a.u, r.initiatedAt, "vetoed", now, v.vetoerPubHex, { keyHex: r.requestPubHex, until: now + ADMIN_ROOT_RECOVERY_VETO_BLOCK_MS }))) {
    return conflict("this recovery already ended");
  }
  await audit(deps, a.u, "admin-key-recovery-vetoed", "An admin rejected the recovery of the admin key", r.requestPubHex, now);
  await notify(deps, a.u, "Admin key recovery rejected", "An admin rejected the recovery of your admin key.", "admin-key-recovery-vetoed");
  return ok({ ok: true, vetoed: true });
}

/** POST /api/users/:u/admin-root-recovery/cancel — the asker stops its own request. */
export async function handleCancelAdminRootRecovery(deps: AdminRootRecoveryDeps, username: string, body: unknown): Promise<HandlerResponse> {
  const now = (deps.now ?? Date.now)();
  const b = (body ?? {}) as Record<string, unknown>;
  const c = parseAdminRootRecoveryCancel(b.cancel);
  if (!c) return malformed("malformed cancel");
  if (c.username !== username.toLowerCase()) return forbidden("cancel is for another account");
  if (!fresh(now, c.issuedAt)) return refuse(403, "stale", "stale request");
  const r = await deps.recoveries.get(c.username);
  if (!r || r.requestPubHex !== c.requestPubHex) return notFound("no such admin key recovery");
  if (!verifyAdminRootRecoveryCancel(c, b.signature)) return forbidden("invalid signature");
  if (r.endedAt !== null) return ok({ ok: true, cancelled: r.endKind === "cancelled" });
  await deps.recoveries.end(c.username, r.initiatedAt, "cancelled", now, null, null);
  await audit(deps, c.username, "admin-key-recovery-cancelled", "The asking device stopped its recovery of the admin key", r.requestPubHex, now);
  return ok({ ok: true, cancelled: true });
}

/** POST /api/users/:u/admin-root-recovery/release — after the wait, the escrowed admin root (ciphertext) to the asker. */
export async function handleReleaseAdminRootRecovery(deps: AdminRootRecoveryDeps, username: string, body: unknown): Promise<HandlerResponse> {
  const now = (deps.now ?? Date.now)();
  const windowMs = deps.windowMs ?? ADMIN_ROOT_RECOVERY_RELEASE_WINDOW_MS;
  const b = (body ?? {}) as Record<string, unknown>;
  const rl = parseAdminRootRecoveryRelease(b.release);
  if (!rl) return malformed("malformed release");
  if (rl.username !== username.toLowerCase()) return forbidden("release is for another account");
  if (!fresh(now, rl.issuedAt)) return refuse(403, "stale", "stale request");
  const a = await account(deps, username);
  if ("error" in a) return a.error!;
  const r = await deps.recoveries.get(a.u);
  if (!r || r.requestPubHex !== rl.requestPubHex || r.initiatedAt !== rl.initiatedAt) return notFound("no such admin key recovery");
  if (!verifyAdminRootRecoveryRelease(rl, b.signature)) return forbidden("invalid signature");
  const s = stateOf(r, now, windowMs);
  if (s === "waiting") return refuse(425, "admin-key-recovery-waiting", "the wait is not over yet", { completesAt: r.completesAt });
  if (s === "vetoed") return refuse(403, "admin-key-recovery-vetoed", "an admin rejected this recovery");
  if (s === "cancelled" || s === "expired") return refuse(410, `admin-key-recovery-${s}`, "this recovery is over; start again");
  // The root rotated meanwhile (an admin still holds it): the escrow on file is for another root.
  if (r.adminRootPubHex !== a.root) return refuse(409, "admin-root-changed", "the admin key changed since this recovery began");
  const rec = await deps.webauthnRecovery.get(a.u);
  if (!rec?.wrappedAdminRootB64) return refuse(404, "no-admin-key-escrow", "this account's cloud recovery holds no copy of the admin key");
  await deps.recoveries.markReleased(a.u, r.initiatedAt, now);
  if (r.releasedAt === null) {
    await audit(deps, a.u, "admin-key-recovery-released", "The escrowed admin key went to the device that asked, after the wait", r.requestPubHex, now);
  }
  return ok({ ok: true, wrappedAdminRoot: rec.wrappedAdminRootB64, adminRootPubHex: a.root });
}
