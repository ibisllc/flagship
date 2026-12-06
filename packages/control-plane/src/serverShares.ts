/**
 * Share this server — the `.com` relay (docs/share-a-server.md §6.2).
 *
 * `.com` stores an opaque share id, a hash of the link's bearer token and
 * ciphertext it cannot open; it never learns who the second account is. The
 * owner's writes are signed with the owner's sensitive key; the second
 * account authenticates with the link token (and, for leaving or registering
 * a device for start-up notices, its per-share key). The box re-verifies
 * every revoke and leave it reads back.
 */
import {
  MAX_SHARE_ACCEPTANCE_HEX,
  coManagerCapFor,
  coManagerCapRefusal,
  coManagerPlanOf,
  parseServerShareLeave,
  parseServerShareList,
  parseServerShareOffer,
  parseServerSharePush,
  parseServerShareRevoke,
  parseServerShareUnlock,
  parseShareInboxRequest,
  parseSignedShareMemberRollover,
  SHARE_ROLLOVER_CHAIN_MAX,
  shareSha256Hex,
  SHARE_UNLOCK_OFF,
  verifyServerShareLeave,
  verifyServerShareList,
  verifyServerShareOffer,
  verifyServerSharePush,
  verifyServerShareRevoke,
  verifyServerShareUnlock,
  verifyShareInboxRequest,
  verifyShareMemberRolloverSignatures,
  rightsPlanOfTier,
} from "@flagship/protocol";
import type {
  DeviceCapabilityGrantStorage,
  ServerShareRecord,
  ServerShareStorage,
  RightsPolicyStorage,
  ServerStorage,
  TierStorage,
  UsernameStorage,
} from "@flagship/storage";
import { effectiveTierOf } from "./meter.js";
import { activeRightsPolicy } from "./rightsPolicy.js";
import { authorizeSensitiveComOp } from "./adminAuthorityGate.js";
import { equalBytes, hexToBytes } from "./hex.js";
import { validateUserLabel } from "./labels.js";
import { conflict, forbidden, gone, malformed, notFound, ok, type HandlerResponseWithHeaders } from "./types.js";
import { sha256 } from "@noble/hashes/sha256";
import { checkWebPushSubscription } from "./pushEndpointGuard.js";

export interface ServerShareDeps {
  shares: ServerShareStorage;
  usernames: UsernameStorage;
  servers: ServerStorage;
  grants?: DeviceCapabilityGrantStorage;
  /** The account's plan, for the co-manager cap on new share links (absent: no cap here; the box still enforces it). */
  tiers?: TierStorage;
  /** The feature-rights policy (`co-manager.shares`); absent: the compiled caps. */
  rights?: RightsPolicyStorage;
  now?: () => number;
  /** Replay window for signed envelopes. Default 5 min. */
  freshnessMs?: number;
}

const HEX32 = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;
const SEALED_HEX = /^([0-9a-f]{2})+$/;
/** Bounds on what `.com` keeps per row; a share carries a few hundred bytes. */
const MAX_SEALED_HEX = 16_384;
const MAX_UNLOCK_HEX = 4_096;
/** An APNs token is 64 hex, FCM's ~160 chars, a Web Push subscription JSON a few hundred. */
const MAX_PROVIDER_TOKEN = 4_096;
/** Devices one share may wake (a person's phone, tablet, browsers). */
export const SHARE_PUSH_CAP = 10;
export const SHARE_INBOX_CAP = 200;
const MAX_ENDS = 200;

type Res = HandlerResponseWithHeaders;

function clock(deps: ServerShareDeps): number {
  return (deps.now ?? (() => Date.now()))();
}

function fresh(deps: ServerShareDeps, issuedAt: number): boolean {
  return Math.abs(clock(deps) - issuedAt) <= (deps.freshnessMs ?? 5 * 60_000);
}

function sig(v: unknown): Uint8Array | null {
  return typeof v === "string" && HEX128.test(v) ? hexToBytes(v) : null;
}

function sealedHex(v: unknown, max: number): string | null {
  return typeof v === "string" && v.length <= max && SEALED_HEX.test(v) ? v : null;
}

/** The token header must hash to the row's `token_hash` (constant-time). */
function tokenMatches(row: ServerShareRecord, token: string | null): boolean {
  if (!token || !HEX64.test(token)) return false;
  return equalBytes(sha256(hexToBytes(token)), hexToBytes(row.tokenHash));
}

function state(row: ServerShareRecord): "offered" | "accepted" | "ended" {
  if (row.endedAt !== null) return "ended";
  return row.acceptHex !== null ? "accepted" : "offered";
}

async function ownerAuthorized(
  deps: ServerShareDeps,
  username: string,
  verifyWith: (pubHex: string) => boolean,
): Promise<Res | null> {
  const userRec = await deps.usernames.get(username);
  if (!userRec) return notFound("username not registered");
  const authz = await authorizeSensitiveComOp(
    { grants: deps.grants, now: deps.now },
    { username, userRec, verifyWith, now: clock(deps) },
  );
  return authz.ok ? null : forbidden("invalid signature");
}

async function liveServerOf(deps: ServerShareDeps, username: string, serverDomain: string): Promise<boolean> {
  const s = await deps.servers.get(serverDomain.toLowerCase());
  return !!s && s.username === username && !s.revokedAt;
}

/**
 * The backstop for the co-manager cap (packages/protocol/src/coManagerCap.ts):
 * the boxes enforce it when a share goes live; here a new link is refused once
 * the account's open links and live shares reach the plan's cap, counted in
 * the same write that stores the link. It counts only this account's own
 * rows, which name a server and an opaque id: nothing about who the shares
 * are with. An account already over its cap keeps every share; only new links
 * wait until it is under.
 */
async function coManagerCapOf(deps: ServerShareDeps, username: string, now: number): Promise<{ cap: number; plan: ReturnType<typeof coManagerPlanOf> } | null | "unavailable"> {
  if (!deps.tiers) return null;
  const tier = await effectiveTierOf(deps.tiers, username, now);
  const plan = coManagerPlanOf(tier);
  // The signed policy's `co-manager.shares` for the account's plan (unlimited: no cap); unreadable: no new link.
  if (deps.rights) {
    const a = await activeRightsPolicy(deps.rights, now).catch(() => null);
    if (!a?.ok) return "unavailable";
    const v = a.active.policy.plans[rightsPlanOfTier(tier)]["co-manager.shares"];
    if (v === "unlimited") return null;
    return { cap: typeof v === "number" ? v : 0, plan };
  }
  const cap = coManagerCapFor(plan);
  return cap === null ? null : { cap, plan };
}

// POST /api/users/:u/server-shares — the owner offers a share.
export async function handleCreateServerShare(deps: ServerShareDeps, username: string, body: unknown): Promise<Res> {
  const u = validateUserLabel(username);
  if (!u.ok) return malformed(u.reason);
  const b = (body ?? {}) as Record<string, unknown>;
  const offer = parseServerShareOffer(b.offer);
  const s = sig(b.signature);
  const offerHex = sealedHex(b.offerHex, MAX_SEALED_HEX);
  const ownerHex = sealedHex(b.ownerHex, MAX_SEALED_HEX);
  if (!offer || !s || !offerHex || !ownerHex) return malformed("malformed share offer");
  if (offer.username !== u.label) return forbidden("offer is for another account");
  if (shareSha256Hex(offerHex) !== offer.offerSha256 || shareSha256Hex(ownerHex) !== offer.ownerSha256) {
    return forbidden("sealed payloads are not the ones that were signed");
  }
  if (!fresh(deps, offer.issuedAt)) return forbidden("stale request");
  const now = clock(deps);
  if (offer.expiresAt <= now || offer.expiresAt > now + 30 * 24 * 3600 * 1000) return malformed("bad expiresAt");
  const denied = await ownerAuthorized(deps, u.label, (pub) => verifyServerShareOffer(offer, s, hexToBytes(pub)));
  if (denied) return denied;
  if (!(await liveServerOf(deps, u.label, offer.serverDomain))) return notFound("no such server on this account");
  const limit = await coManagerCapOf(deps, u.label, now);
  if (limit === "unavailable") return { status: 503, body: { error: "Sharing can't start right now. Try again later.", code: "rights-policy-unavailable" } } as Res;
  const res = await deps.shares.create({
    shareId: offer.shareId,
    ownerUsername: u.label,
    serverDomain: offer.serverDomain.toLowerCase(),
    tokenHash: offer.tokenHash,
    offerHex,
    ownerHex,
    createdAt: now,
    expiresAt: offer.expiresAt,
  }, limit?.cap ?? null);
  if (!res.ok && res.reason === "cap" && limit) {
    return { status: 403, body: coManagerCapRefusal({ count: res.count, cap: limit.cap, plan: limit.plan }) };
  }
  if (!res.ok) return conflict("share id already used");
  return ok({ ok: true, shareId: offer.shareId });
}

// POST /api/users/:u/server-shares/list — every share the owner offered.
export async function handleListServerShares(deps: ServerShareDeps, username: string, body: unknown): Promise<Res> {
  const u = validateUserLabel(username);
  if (!u.ok) return malformed(u.reason);
  const b = (body ?? {}) as Record<string, unknown>;
  const list = parseServerShareList(b.list);
  const s = sig(b.signature);
  if (!list || !s) return malformed("malformed list request");
  if (list.username !== u.label) return forbidden("request is for another account");
  if (!fresh(deps, list.issuedAt)) return forbidden("stale request");
  // A read of ciphertext only the owner's devices can open: any of the
  // account's keys may sign it, so listing never needs the admin root.
  const userRec = await deps.usernames.get(u.label);
  if (!userRec) return notFound("username not registered");
  const keys = [userRec.irkPubHex, userRec.aidPubHex, userRec.adminRootPubHex].filter((k): k is string => typeof k === "string" && HEX64.test(k.toLowerCase()));
  if (!keys.some((k) => verifyServerShareList(list, s, hexToBytes(k.toLowerCase())))) return forbidden("invalid signature");
  const rows = await deps.shares.listForOwner(u.label);
  const shares = await Promise.all(
    rows.map(async (r) => ({
      shareId: r.shareId,
      serverDomain: r.serverDomain,
      state: state(r),
      owner: r.ownerHex,
      acceptance: r.acceptHex,
      acceptedAt: r.acceptedAt,
      endKind: r.endKind,
      endedAt: r.endedAt,
      createdAt: r.createdAt,
      expiresAt: r.expiresAt,
      ...(await unlockOf(deps, r.shareId)),
    })),
  );
  return ok({ shares });
}

/** Whether a boot copy is on file and the member key it is sealed to (the owner's app re-seals it after a key move). */
async function unlockOf(deps: ServerShareDeps, shareId: string): Promise<{ unlock: boolean; unlockMemberPubHex?: string }> {
  const u = await deps.shares.getUnlock(shareId);
  return u ? { unlock: true, unlockMemberPubHex: u.memberPubHex } : { unlock: false };
}

// POST /api/users/:u/server-shares/:id/revoke — the owner ends a share.
export async function handleRevokeServerShare(
  deps: ServerShareDeps,
  username: string,
  shareId: string,
  body: unknown,
): Promise<Res> {
  const u = validateUserLabel(username);
  if (!u.ok) return malformed(u.reason);
  if (!HEX32.test(shareId)) return malformed("bad share id");
  const b = (body ?? {}) as Record<string, unknown>;
  const revoke = parseServerShareRevoke(b.revoke);
  const s = sig(b.signature);
  if (!revoke || !s) return malformed("malformed revoke");
  if (revoke.shareId !== shareId) return forbidden("revoke is for another share");
  if (!fresh(deps, revoke.issuedAt)) return forbidden("stale request");
  const row = await deps.shares.get(shareId);
  if (!row || row.ownerUsername !== u.label) return notFound("no such share");
  if (revoke.serverDomain.toLowerCase() !== row.serverDomain) return forbidden("revoke is for another server");
  const denied = await ownerAuthorized(deps, u.label, (pub) => verifyServerShareRevoke(revoke, s, hexToBytes(pub)));
  if (denied) return denied;
  if (row.endedAt !== null) {
    await deps.shares.deleteUnlock(shareId);
    return ok({ ok: true, alreadyEnded: true });
  }
  await deps.shares.end(shareId, "revoke", JSON.stringify({ revoke, signature: b.signature }), clock(deps));
  return ok({ ok: true });
}

// POST /api/users/:u/server-shares/:id/unlock — put or withdraw the boot copy.
/**
 * Whether `raw` is a chain of member-key moves of this share (docs/account-key-rotation.md "Other owners' servers")
 * from `fromKey` to `toKey`, each signed by its old, new and rollover key. The CA word on each rollover key was checked
 * by the shared box when it took the move; here the chain only links the key a stored copy or token names to the key
 * the share holds now.
 */
export function shareKeyChainLinks(raw: unknown, serverDomain: string, shareId: string, fromKey: string, toKey: string): boolean {
  if (fromKey === toKey) return true;
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > SHARE_ROLLOVER_CHAIN_MAX) return false;
  let at = fromKey;
  for (const item of raw) {
    const r = parseSignedShareMemberRollover(item);
    if (!r || r.rollover.shareId !== shareId || r.rollover.serverDomain !== serverDomain) return false;
    if (r.rollover.oldMemberPubHex !== at) continue;
    if (!verifyShareMemberRolloverSignatures(r).ok) return false;
    at = r.rollover.newMemberPubHex;
    if (at === toKey) return true;
  }
  return false;
}

export async function handleServerShareUnlock(
  deps: ServerShareDeps,
  username: string,
  shareId: string,
  body: unknown,
): Promise<Res> {
  const u = validateUserLabel(username);
  if (!u.ok) return malformed(u.reason);
  if (!HEX32.test(shareId)) return malformed("bad share id");
  const b = (body ?? {}) as Record<string, unknown>;
  const unlock = parseServerShareUnlock(b.unlock);
  const s = sig(b.signature);
  if (!unlock || !s) return malformed("malformed unlock deposit");
  if (unlock.shareId !== shareId) return forbidden("deposit is for another share");
  if (!fresh(deps, unlock.issuedAt)) return forbidden("stale request");
  const row = await deps.shares.get(shareId);
  if (!row || row.ownerUsername !== u.label) return notFound("no such share");
  if (row.endedAt !== null) return gone("share ended");
  if (unlock.serverDomain.toLowerCase() !== row.serverDomain) return forbidden("deposit is for another server");
  let sealed: string | null = null;
  if (unlock.sealedSha256 !== SHARE_UNLOCK_OFF) {
    sealed = sealedHex(b.sealedKey, MAX_UNLOCK_HEX);
    if (!sealed) return malformed("sealedKey required");
    if (shareSha256Hex(sealed) !== unlock.sealedSha256) return forbidden("sealed copy is not the one that was signed");
  }
  const denied = await ownerAuthorized(deps, u.label, (pub) => verifyServerShareUnlock(unlock, s, hexToBytes(pub)));
  if (denied) return denied;
  const prev = await deps.shares.getUnlock(shareId);
  if (prev && prev.issuedAt >= unlock.issuedAt) return conflict("a newer deposit is already on file");
  if (sealed === null) {
    await deps.shares.deleteUnlock(shareId);
    return ok({ ok: true, unlock: false });
  }
  // The co-manager moved to a new member key and the owner sealed the copy again to it: the start-up notices their
  // devices registered under the old key follow, when the owner's app hands the moves that link the two keys.
  const moves =
    prev && prev.memberPubHex !== unlock.memberPubHex && shareKeyChainLinks(b.rollovers, row.serverDomain, shareId, prev.memberPubHex, unlock.memberPubHex)
      ? prev.memberPubHex
      : null;
  await deps.shares.putUnlock({
    shareId,
    serverDomain: row.serverDomain,
    memberPubHex: unlock.memberPubHex,
    sealedKeyHex: sealed,
    depositJson: JSON.stringify(unlock),
    signatureHex: String(b.signature),
    issuedAt: unlock.issuedAt,
  });
  const pushesMoved = moves ? await deps.shares.movePushKey(shareId, moves, unlock.memberPubHex) : 0;
  return ok({ ok: true, unlock: true, ...(moves ? { pushesMoved } : {}) });
}

// GET /api/server-shares/:id — anyone holding the link token.
export async function handleGetServerShare(deps: ServerShareDeps, shareId: string, token: string | null): Promise<Res> {
  if (!HEX32.test(shareId)) return malformed("bad share id");
  const row = await deps.shares.get(shareId);
  if (!row || !tokenMatches(row, token)) return notFound("no such share");
  if (row.acceptHex === null && row.endedAt === null && row.expiresAt <= clock(deps)) return gone("this link has expired");
  return ok({
    shareId: row.shareId,
    serverDomain: row.serverDomain,
    state: state(row),
    offer: row.offerHex,
    acceptance: row.acceptHex,
    endKind: row.endKind,
    expiresAt: row.expiresAt,
    unlock: (await deps.shares.getUnlock(shareId)) !== null,
  });
}

// POST /api/server-shares/:id/accept — first acceptance wins.
export async function handleAcceptServerShare(
  deps: ServerShareDeps,
  shareId: string,
  token: string | null,
  body: unknown,
): Promise<Res> {
  if (!HEX32.test(shareId)) return malformed("bad share id");
  const acceptance = sealedHex((body as Record<string, unknown> | null)?.acceptance, MAX_SHARE_ACCEPTANCE_HEX);
  if (!acceptance) return malformed("acceptance required");
  const row = await deps.shares.get(shareId);
  if (!row || !tokenMatches(row, token)) return notFound("no such share");
  const r = await deps.shares.accept(shareId, acceptance, clock(deps));
  if (r.ok) return ok({ ok: true });
  if (r.reason === "already-accepted") return conflict("this link was already used");
  if (r.reason === "unknown") return notFound("no such share");
  return gone(r.reason === "expired" ? "this link has expired" : "this share has ended");
}

// POST /api/server-shares/:id/leave — the second account ends its share.
export async function handleLeaveServerShare(
  deps: ServerShareDeps,
  shareId: string,
  token: string | null,
  body: unknown,
): Promise<Res> {
  if (!HEX32.test(shareId)) return malformed("bad share id");
  const b = (body ?? {}) as Record<string, unknown>;
  const leave = parseServerShareLeave(b.leave);
  const s = sig(b.signature);
  if (!leave || !s || leave.shareId !== shareId) return malformed("malformed leave");
  if (!fresh(deps, leave.issuedAt)) return forbidden("stale request");
  const row = await deps.shares.get(shareId);
  if (!row || !tokenMatches(row, token)) return notFound("no such share");
  if (leave.serverDomain.toLowerCase() !== row.serverDomain) return forbidden("leave is for another server");
  if (!verifyServerShareLeave(leave, s, hexToBytes(leave.memberPubHex))) return forbidden("invalid signature");
  const copy = await deps.shares.getUnlock(shareId);
  // A copy still sealed to a key the member moved away from: the moves link it to the key that signed the leave.
  if (copy && !shareKeyChainLinks(b.rollovers, row.serverDomain, shareId, copy.memberPubHex, leave.memberPubHex)) {
    return forbidden("not this share's key");
  }
  if (row.endedAt !== null) return ok({ ok: true, alreadyEnded: true });
  await deps.shares.end(shareId, "leave", JSON.stringify({ leave, signature: b.signature }), clock(deps));
  return ok({ ok: true });
}

// POST /api/server-shares/:id/push — the second account registers (or drops)
// one device's push token for start-up notices. Part of the unlock-at-boot
// opt-in: accepted only while the owner's deposit for the same per-share key
// stands, and dropped with it.
export async function handleServerSharePush(
  deps: ServerShareDeps,
  shareId: string,
  token: string | null,
  body: unknown,
): Promise<Res> {
  if (!HEX32.test(shareId)) return malformed("bad share id");
  const b = (body ?? {}) as Record<string, unknown>;
  const push = parseServerSharePush(b.push);
  const s = sig(b.signature);
  if (!push || !s || push.shareId !== shareId) return malformed("malformed push registration");
  if (!fresh(deps, push.issuedAt)) return forbidden("stale request");
  const row = await deps.shares.get(shareId);
  if (!row || !tokenMatches(row, token)) return notFound("no such share");
  if (push.serverDomain.toLowerCase() !== row.serverDomain) return forbidden("registration is for another server");
  if (!verifyServerSharePush(push, s, hexToBytes(push.memberPubHex))) return forbidden("invalid signature");
  if (push.op === "delete") {
    const deleted = await deps.shares.deletePush(shareId, push.tokenSha256);
    return ok({ ok: true, push: false, deleted });
  }
  if (row.endedAt !== null) return gone("this share has ended");
  const copy = await deps.shares.getUnlock(shareId);
  if (!copy || copy.memberPubHex !== push.memberPubHex) {
    return { status: 403, body: { error: "the owner hasn't let this share approve the server's start-up", code: "unlock-not-shared" } };
  }
  const providerToken = typeof b.providerToken === "string" ? b.providerToken : "";
  if (providerToken.length === 0 || providerToken.length > MAX_PROVIDER_TOKEN) return malformed("providerToken required");
  if (shareSha256Hex(providerToken) !== push.tokenSha256) return forbidden("token is not the one that was signed");
  if (push.platform === "webpush" || push.platform === "unifiedpush") {
    const checked = checkWebPushSubscription(providerToken);
    if (!checked.ok) return malformed(`push endpoint refused: ${checked.reason}`);
  }
  const put = await deps.shares.putPush(
    {
      shareId,
      serverDomain: row.serverDomain,
      memberPubHex: push.memberPubHex,
      tokenSha256: push.tokenSha256,
      platform: push.platform,
      providerToken,
      registeredAt: clock(deps),
    },
    SHARE_PUSH_CAP,
  );
  return put ? ok({ ok: true, push: true }) : conflict("too many devices for this share");
}

// GET /api/server/:domain/share-ends?since= — public; the box verifies each.
export async function handleServerShareEnds(deps: ServerShareDeps, serverDomain: string, since: number): Promise<Res> {
  if (!Number.isSafeInteger(since) || since < 0) return malformed("bad since");
  const ends = await deps.shares.endsForServer(serverDomain.toLowerCase(), since, MAX_ENDS);
  const out = [];
  for (const e of ends) {
    try {
      out.push({ shareId: e.shareId, kind: e.kind, endedAt: e.endedAt, ...(JSON.parse(e.endJson) as object) });
    } catch {
      /* a row we can't parse carries nothing the box could verify */
    }
  }
  return ok({ ends: out, now: clock(deps) });
}

// POST /api/share-inbox — the second account's "Shared with me" entries.
export async function handleShareInbox(deps: ServerShareDeps, body: unknown): Promise<Res> {
  const b = (body ?? {}) as Record<string, unknown>;
  const req = parseShareInboxRequest(b.request);
  const s = sig(b.signature);
  if (!req || !s) return malformed("malformed inbox request");
  if (!fresh(deps, req.issuedAt)) return forbidden("stale request");
  if (!verifyShareInboxRequest(req, s, hexToBytes(req.inboxPubHex))) return forbidden("invalid signature");
  if (req.op === "list") {
    const entries = await deps.shares.inboxList(req.inboxPubHex);
    return ok({ entries: entries.map((e) => ({ entryId: e.entryId, ct: e.ctHex, createdAt: e.createdAt })) });
  }
  if (req.op === "delete") {
    return ok({ ok: true, deleted: await deps.shares.inboxDelete(req.inboxPubHex, req.entryId) });
  }
  const ct = sealedHex(b.ct, MAX_SEALED_HEX);
  if (!ct) return malformed("ct required");
  if (shareSha256Hex(ct) !== req.ctSha256) return forbidden("entry is not the one that was signed");
  const put = await deps.shares.inboxPut(
    { inboxId: req.inboxPubHex, entryId: req.entryId, ctHex: ct, createdAt: clock(deps) },
    SHARE_INBOX_CAP,
  );
  return put ? ok({ ok: true }) : conflict("the inbox is full");
}
