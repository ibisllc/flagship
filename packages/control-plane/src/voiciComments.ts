/**
 * voi.ci comments and reposts on `.com` (docs/voici-and-messages.md §15; storage packages/storage/src/voiciComments.ts):
 *
 *   POST /api/voici/comments/send                     {postId, envelope}              a visitor's comment (pending)
 *   GET  /api/voici/comments/<pageId>/<postId>?since=  public                          the accepted stream
 *   POST /api/voici/comments/follow                   B-signed                         Web Push on new comments
 *   GET  /api/voici/pages/<u>/comments/pending        read token                       what an owner device accepts
 *   POST /api/voici/pages/<u>/comments/accept         {items:[{accept, signature}]}    ownerSignPub
 *   POST /api/voici/pages/<u>/comments/delete         {del, signature}                 ownerSignPub
 *   POST /api/voici/pages/<u>/comments/owner          {owner, signature}               ownerSignPub: the owner's own
 *
 * `.com` never publishes a comment on its own: it stores it pending and wakes the owner's devices, which check it
 * themselves and sign an accept. Blocked and banned commenters are answered as if it worked (no oracle).
 */
import {
  canonicalVoiciCommentAccept,
  canonicalVoiciCommentFollow,
  canonicalWebEnvelope,
  checkMessagesKeyAttestation,
  checkVoiciComment,
  checkWebDelegation,
  edVerifyFast,
  isLowerHex,
  parseVoiciChunkPiece,
  parseVoiciCommentAccept,
  parseVoiciOwnerComment,
  canonicalVoiciOwnerComment,
  parseWebDelegation,
  parseWebEnvelope,
  sha256Hex,
  verifyVoiciCommentDelete,
  voiciCommentHash,
  voiciCommentStream,
  voiciIsPhoneChunk,
  VOICI_COMMENT_MAX_BODY_BYTES,
  VOICI_SEND_SKEW_MS,
  WEB_ENVELOPE_MAX_BYTES,
  type VoiciChunk,
  type VoiciPageIndex,
  type WebEnvelope,
} from "@flagship/protocol";
import type { VoiciCommentsStorage, VoiciPostRow, VoiciStorage } from "@flagship/storage";
import { requireAccountRead, ACCOUNT_KEY_HOLDERS_ONLY, ACCOUNT_READ_HEADERS, type AccountReadTokenDeps } from "./accountReadToken.js";
import type { WebPushOutcome } from "./pushBridge.js";
import type { HandlerResponseWithHeaders } from "./types.js";
import { isWebPushEndpoint } from "./voiciAlerts.js";
import { p256VerifyFast, warmCred } from "./voiciMailbox.js";
import { voiciPieceKey, voiciRefusal, type VoiciBucket } from "./voiciPages.js";

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
/** Comments one pseudonym may leave on one post (§15.6). */
export const VOICI_COMMENTS_PER_AUTHOR_HOUR = 20;
export const VOICI_COMMENTS_PER_AUTHOR_DAY = 100;
/** Pending comments one page may hold before an owner device runs. */
export const VOICI_COMMENTS_MAX_PENDING = 1000;
export const VOICI_COMMENTS_PAGE = 100;
export const VOICI_COMMENT_FOLLOWS_PER_STREAM = 500;
export const VOICI_COMMENT_FOLLOWS_PER_BROWSER = 50;
export const VOICI_COMMENT_ALERT_INTERVAL_MS = HOUR;

const noStore = { "cache-control": "private, no-store" };
const ok = (body: unknown): HandlerResponseWithHeaders => ({ status: 200, body, headers: { ...noStore } });
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const nowOf = (d: { now?: () => number }) => (d.now ?? Date.now)();
const CURSOR = /^[0-9]{0,15}$/;

// ── publish: what `.com` keeps of each held chunk ───────────────────────────

export type VoiciPostMeta = Omit<VoiciPostRow, "pageId" | "chunk" | "chunkSha">;

export function voiciPostMeta(chunk: VoiciChunk): VoiciPostMeta[] {
  return chunk.posts.map((p) => {
    const ref = p.quote ?? p.repost ?? null;
    return {
      postId: p.id,
      comments: p.comments === 1,
      refKind: p.quote ? ("quote" as const) : p.repost ? ("repost" as const) : null,
      refPage: ref?.pageId ?? null,
      refPost: ref?.postId ?? null,
    };
  });
}

export interface VoiciPostsPlan {
  pageId: string;
  chunks: { chunk: number; sha256: string; posts: VoiciPostMeta[] }[];
  chunkCount: number;
}

/**
 * Before a publish: the post rows of every held chunk whose hash changed (parsed by the publish, else read from R2
 * here), and the first held post Flagship took down (the publish is then refused `post-taken-down`).
 */
export async function planVoiciPosts(
  deps: { comments: VoiciCommentsStorage; bucket: VoiciBucket },
  index: VoiciPageIndex,
  parsed: ReadonlyMap<string, VoiciChunk>,
): Promise<{ ok: true; plan: VoiciPostsPlan } | { ok: false; postId: string }> {
  const [rows, takenDown] = await Promise.all([deps.comments.listPosts(index.pageId), deps.comments.listPostTakedowns(index.pageId)]);
  const shaOf = new Map<number, string>();
  for (const r of rows) shaOf.set(r.chunk, r.chunkSha);
  const down = new Set(takenDown);
  const chunks: VoiciPostsPlan["chunks"] = [];
  let chunkCount = 0;
  for (const p of index.pieces) {
    if (!p.role.startsWith("chunk-")) continue;
    chunkCount++;
    if (voiciIsPhoneChunk(index, p.role)) continue;
    const n = Number(p.role.slice("chunk-".length));
    let c = parsed.get(p.role);
    if (shaOf.get(n) === p.sha256 && !c) {
      if (down.size && rows.some((r) => r.chunk === n && down.has(r.postId))) return { ok: false, postId: rows.find((r) => r.chunk === n && down.has(r.postId))!.postId };
      continue;
    }
    if (!c) {
      const obj = await deps.bucket.get(voiciPieceKey(index.pageId, p.sha256));
      const bytes = obj ? new Uint8Array(await obj.arrayBuffer()) : null;
      c = bytes && sha256Hex(bytes) === p.sha256 ? (parseVoiciChunkPiece(bytes, n) ?? undefined) : undefined;
      if (!c) continue;
    }
    const posts = voiciPostMeta(c);
    const hit = posts.find((x) => down.has(x.postId));
    if (hit) return { ok: false, postId: hit.postId };
    if (shaOf.get(n) !== p.sha256) chunks.push({ chunk: n, sha256: p.sha256, posts });
  }
  return { ok: true, plan: { pageId: index.pageId, chunks, chunkCount } };
}

export async function applyVoiciPosts(comments: VoiciCommentsStorage, plan: VoiciPostsPlan): Promise<void> {
  for (const c of plan.chunks) await comments.replaceChunkPosts(plan.pageId, c.chunk, c.sha256, c.posts);
  await comments.dropChunksFrom(plan.pageId, plan.chunkCount);
}

// ── send ────────────────────────────────────────────────────────────────────

export interface VoiciCommentsDeps {
  voici: VoiciStorage;
  comments: VoiciCommentsStorage;
  origin: string;
  caKeys: (now: number) => readonly string[];
  isPseudonymBanned?: (pseudonymPub: string) => Promise<boolean>;
  /** The per-IP brake (rateLimit.ts `voici-comment`): a delay in seconds refuses. */
  limitSend?: () => Promise<number | null>;
  /** Content-free push to the page owner's devices (category messages, kind comment). */
  notifyOwner?: (username: string) => Promise<unknown>;
  now?: () => number;
}

const pending = (msgId: string) => ok({ ok: true, status: "pending", msgId });

export async function handleVoiciCommentSend(deps: VoiciCommentsDeps, bodyText: string): Promise<HandlerResponseWithHeaders> {
  const now = nowOf(deps);
  if (new TextEncoder().encode(bodyText).length > WEB_ENVELOPE_MAX_BYTES + 256) return voiciRefusal(413, "too-large");
  let raw: unknown;
  try {
    raw = JSON.parse(bodyText);
  } catch {
    return voiciRefusal(400, "malformed");
  }
  if (!isObj(raw) || !isLowerHex(raw.postId, 16)) return voiciRefusal(400, "malformed");
  const postId = raw.postId;
  const env = parseWebEnvelope(raw.envelope, VOICI_COMMENT_MAX_BODY_BYTES);
  if (!env || env.kind !== "voici-comment" || !isLowerHex(env.audience, 16) || !isLowerHex(env.from, 32)) return voiciRefusal(400, "malformed");
  const pageId = env.audience;
  const [page, post, takenDown, block, banned] = await Promise.all([
    deps.voici.getPageById(pageId),
    deps.comments.getPost(pageId, postId),
    deps.comments.listPostTakedowns(pageId),
    deps.voici.getBlock(pageId, env.from),
    deps.isPseudonymBanned?.(env.from) ?? false,
  ]);
  if (!page || page.removedAt != null || page.takenDownAt != null) return voiciRefusal(404, "not-found");
  if (!post || takenDown.includes(postId)) return voiciRefusal(404, "no-post");
  if (!post.comments) return voiciRefusal(403, "comments-off");
  if (block?.op === "block" || banned) return pending(env.msgId);
  const wait = deps.limitSend ? await deps.limitSend() : null;
  if (wait !== null) return voiciRefusal(429, "rate-limited", { retryAfterSec: wait });
  const [hour, day, waiting] = await Promise.all([
    deps.comments.countByAuthor(pageId, postId, env.from, now - HOUR),
    deps.comments.countByAuthor(pageId, postId, env.from, now - DAY),
    deps.comments.countPending(pageId),
  ]);
  if (hour >= VOICI_COMMENTS_PER_AUTHOR_HOUR || day >= VOICI_COMMENTS_PER_AUTHOR_DAY) return voiciRefusal(429, "rate-limited", { retryAfterSec: 3600 });
  if (waiting >= VOICI_COMMENTS_MAX_PENDING) return voiciRefusal(429, "page-busy");
  await warmCred(env.cred);
  const claimed = isObj(env.cred.delegation) ? env.cred.delegation.delegatePub : undefined;
  let nativeOk = false;
  if (typeof claimed === "string") {
    try {
      nativeOk = await p256VerifyFast(env.sig, canonicalWebEnvelope(env), claimed);
    } catch {
      nativeOk = false;
    }
  }
  const revoked = typeof claimed === "string" ? await deps.voici.isRevoked(claimed, env.from, now) : false;
  const verdict = checkVoiciComment(env, {
    pageId,
    postId,
    origin: deps.origin,
    caKeys: deps.caKeys(now),
    now,
    fresh: true,
    ...(revoked && typeof claimed === "string" ? { revoked: new Set([claimed]) } : {}),
    envelopeSigOk: (_e, delegatePub) => nativeOk && delegatePub === claimed,
  });
  if (!verdict.ok) {
    const status = verdict.code === "malformed" || verdict.code === "wrong-kind" || verdict.code === "too-large" ? 400 : 403;
    return voiciRefusal(status, verdict.code);
  }
  const stored = await deps.comments.insertComment({ pageId, postId, msgId: env.msgId, fromPub: env.from, envelopeJson: JSON.stringify(env), storedAt: now });
  if (!stored) return pending(env.msgId);
  // One wake while comments wait: an owner device that runs takes them all.
  if (waiting === 0 && deps.notifyOwner) await deps.notifyOwner(page.username).catch(() => undefined);
  return pending(env.msgId);
}

// ── read ────────────────────────────────────────────────────────────────────

/** A stored row as a stream item: a visitor's {envelope, accept}, or the owner's own {owner, signature}. */
function streamItem(envelopeJson: string, acceptJson: string): Record<string, unknown> {
  const e = JSON.parse(envelopeJson) as Record<string, unknown>;
  const a = JSON.parse(acceptJson) as Record<string, unknown>;
  return isObj(e.owner) ? { owner: e.owner, signature: a.signature } : { envelope: e, accept: a };
}

/** The accepted stream of one post, oldest first, with "quoted by" and whether it is open or removed. */
export async function handleVoiciCommentsRead(
  deps: Pick<VoiciCommentsDeps, "voici" | "comments">,
  pageId: string,
  postId: string,
  since: string,
): Promise<HandlerResponseWithHeaders> {
  if (!isLowerHex(pageId, 16) || !isLowerHex(postId, 16) || !CURSOR.test(since)) return voiciRefusal(400, "malformed");
  const [page, post, takenDown, quotedBy] = await Promise.all([
    deps.voici.getPageById(pageId),
    deps.comments.getPost(pageId, postId),
    deps.comments.listPostTakedowns(pageId),
    deps.comments.quoteCount(pageId, postId),
  ]);
  if (!page || page.removedAt != null || page.takenDownAt != null) return voiciRefusal(404, "not-found");
  const cache = { "cache-control": "no-cache" };
  if (takenDown.includes(postId)) return { status: 200, body: { items: [], next: since, more: false, open: false, removed: true, quotedBy: 0 }, headers: cache };
  const after = since === "" ? 0 : Number(since);
  const rows = await deps.comments.listAccepted(pageId, postId, after, VOICI_COMMENTS_PAGE + 1);
  const out = rows.slice(0, VOICI_COMMENTS_PAGE);
  const items = out.map((r) => streamItem(r.envelopeJson!, r.acceptJson!));
  return {
    status: 200,
    body: { items, next: out.length ? String(out[out.length - 1]!.id) : since, more: rows.length > VOICI_COMMENTS_PAGE, open: post?.comments ?? false, removed: false, quotedBy },
    headers: cache,
  };
}

// ── the owner's devices ─────────────────────────────────────────────────────

export interface VoiciCommentsOwnerDeps {
  voici: VoiciStorage;
  comments: VoiciCommentsStorage;
  readTokens: AccountReadTokenDeps;
  /** A comment was accepted on `stream`: the follows' Web Push (sent after the answer). */
  accepted?: (username: string, stream: string) => void | Promise<unknown>;
  now?: () => number;
}

/** What waits for an owner device: {items:[{postId, envelope, storedAt}], cursor, more}. */
export async function handleVoiciCommentsPending(deps: VoiciCommentsOwnerDeps, username: string, since: string, authorization: string | null): Promise<HandlerResponseWithHeaders> {
  const u = username.toLowerCase();
  const read = await requireAccountRead(deps.readTokens, u, authorization, ACCOUNT_KEY_HOLDERS_ONLY);
  if (!read.ok) return read.response;
  if (!CURSOR.test(since)) return voiciRefusal(400, "malformed");
  const page = await deps.voici.getPage(u);
  if (!page || page.removedAt != null) return voiciRefusal(404, "not-found");
  const rows = await deps.comments.listPending(page.pageId, since === "" ? 0 : Number(since), VOICI_COMMENTS_PAGE + 1);
  const out = rows.slice(0, VOICI_COMMENTS_PAGE);
  return {
    status: 200,
    body: {
      pageId: page.pageId,
      items: out.map((r) => ({ postId: r.postId, envelope: JSON.parse(r.envelopeJson!), storedAt: r.storedAt })),
      cursor: out.length ? String(out[out.length - 1]!.id) : since,
      more: rows.length > VOICI_COMMENTS_PAGE,
    },
    headers: { ...ACCOUNT_READ_HEADERS },
  };
}

/** Body {items:[{accept, signature}]} (at most 100): each accept by the page's ownerSignPub, for a pending comment. */
export async function handleVoiciCommentsAccept(deps: VoiciCommentsOwnerDeps, username: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = nowOf(deps);
  const u = username.toLowerCase();
  if (!isObj(body) || !Array.isArray(body.items) || body.items.length === 0 || body.items.length > VOICI_COMMENTS_PAGE) return voiciRefusal(400, "malformed");
  const page = await deps.voici.getPage(u);
  if (!page || page.removedAt != null || page.takenDownAt != null) return voiciRefusal(404, "not-found");
  const results: { msgId: string; status: string }[] = [];
  const streams = new Set<string>();
  for (const it of body.items) {
    const a = isObj(it) ? parseVoiciCommentAccept(it.accept) : null;
    const sig = isObj(it) ? it.signature : undefined;
    if (!a || typeof sig !== "string" || a.pageId !== page.pageId) return voiciRefusal(400, "malformed");
    if (!(await edVerifyFast(sig, canonicalVoiciCommentAccept(a), page.ownerSignPub).catch(() => false))) return voiciRefusal(403, "bad-signature");
    const row = await deps.comments.getComment(page.pageId, a.msgId);
    if (!row || row.status !== "pending" || row.postId !== a.postId || row.fromPub !== a.from) {
      results.push({ msgId: a.msgId, status: row?.status ?? "gone" });
      continue;
    }
    if (voiciCommentHash(JSON.parse(row.envelopeJson!) as WebEnvelope) !== a.envHash) return voiciRefusal(403, "bad-signature");
    const done = await deps.comments.acceptComment(page.pageId, a.msgId, JSON.stringify({ ...a, signature: sig }), now);
    results.push({ msgId: a.msgId, status: done ? "accepted" : "gone" });
    if (done) streams.add(voiciCommentStream(page.pageId, a.postId));
  }
  for (const s of streams) {
    const job = deps.accepted?.(u, s);
    if (job) await Promise.resolve(job).catch(() => undefined);
  }
  return ok({ ok: true, results });
}

/** Body {del, signature}: the owner deletes a pending or accepted comment for good. */
export async function handleVoiciCommentDelete(deps: VoiciCommentsOwnerDeps, username: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = nowOf(deps);
  if (!isObj(body)) return voiciRefusal(400, "malformed");
  const page = await deps.voici.getPage(username.toLowerCase());
  if (!page || page.removedAt != null) return voiciRefusal(404, "not-found");
  const d = verifyVoiciCommentDelete(body.del, body.signature, page.ownerSignPub);
  if (!d) return voiciRefusal(403, "bad-signature");
  if (d.pageId !== page.pageId) return voiciRefusal(400, "malformed");
  if (Math.abs(now - d.issuedAt) > VOICI_SEND_SKEW_MS) return voiciRefusal(403, "stale");
  const row = await deps.comments.getComment(page.pageId, d.msgId);
  if (!row || row.postId !== d.postId) return voiciRefusal(404, "not-found");
  await deps.comments.setCommentStatus(page.pageId, d.msgId, "deleted");
  return ok({ ok: true, msgId: d.msgId });
}

/**
 * Body {owner, signature}: the page owner's own comment under one of their posts (§15.2), signed by the page's
 * ownerSignPub and stored accepted (no accept of its own: the signature is the owner's). Same post rules and
 * per-author limits as a visitor's comment; the post's followers get the usual push.
 */
export async function handleVoiciOwnerComment(deps: VoiciCommentsOwnerDeps, username: string, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = nowOf(deps);
  const u = username.toLowerCase();
  if (!isObj(body) || typeof body.signature !== "string") return voiciRefusal(400, "malformed");
  const c = parseVoiciOwnerComment(body.owner);
  if (!c) return voiciRefusal(400, "malformed");
  const page = await deps.voici.getPage(u);
  if (!page || page.removedAt != null || page.takenDownAt != null) return voiciRefusal(404, "not-found");
  if (c.pageId !== page.pageId) return voiciRefusal(400, "malformed");
  if (!(await edVerifyFast(body.signature, canonicalVoiciOwnerComment(c), page.ownerSignPub).catch(() => false))) return voiciRefusal(403, "bad-signature");
  if (Math.abs(now - c.sentAt) > VOICI_SEND_SKEW_MS) return voiciRefusal(403, "stale");
  const [post, takenDown] = await Promise.all([deps.comments.getPost(page.pageId, c.postId), deps.comments.listPostTakedowns(page.pageId)]);
  if (!post || takenDown.includes(c.postId)) return voiciRefusal(404, "no-post");
  if (!post.comments) return voiciRefusal(403, "comments-off");
  const [hour, day] = await Promise.all([
    deps.comments.countByAuthor(page.pageId, c.postId, page.ownerSignPub, now - HOUR),
    deps.comments.countByAuthor(page.pageId, c.postId, page.ownerSignPub, now - DAY),
  ]);
  if (hour >= VOICI_COMMENTS_PER_AUTHOR_HOUR || day >= VOICI_COMMENTS_PER_AUTHOR_DAY) return voiciRefusal(429, "rate-limited", { retryAfterSec: 3600 });
  const stored = await deps.comments.insertAcceptedComment(
    { pageId: page.pageId, postId: c.postId, msgId: c.msgId, fromPub: page.ownerSignPub, envelopeJson: JSON.stringify({ owner: c }), storedAt: now },
    JSON.stringify({ signature: body.signature }),
  );
  if (stored) {
    const job = deps.accepted?.(u, voiciCommentStream(page.pageId, c.postId));
    if (job) await Promise.resolve(job).catch(() => undefined);
  }
  return ok({ ok: true, status: "accepted", msgId: c.msgId });
}

// ── follow ──────────────────────────────────────────────────────────────────

function subscriptionOf(raw: unknown, endpoint: string): string | null {
  if (!isObj(raw) || raw.endpoint !== endpoint || !isObj(raw.keys)) return null;
  const b64u = /^[A-Za-z0-9_-]{16,120}={0,2}$/;
  const { p256dh, auth } = raw.keys;
  if (typeof p256dh !== "string" || typeof auth !== "string" || !b64u.test(p256dh) || !b64u.test(auth)) return null;
  return JSON.stringify({ endpoint, keys: { p256dh, auth } });
}

/**
 * Body {stream, pageId, postId, op, endpoint, issuedAt, sig, cred, subscription?}: B (bound to the pseudonym by the
 * cred's delegation for that page) signs flagship/voici-comment-follow/v1. A blocked or banned pseudonym is answered
 * as if it worked.
 */
export async function handleVoiciCommentFollow(deps: VoiciCommentsDeps, body: unknown): Promise<HandlerResponseWithHeaders> {
  const now = nowOf(deps);
  if (!isObj(body) || !isObj(body.cred) || !isLowerHex(body.pageId, 16) || !isLowerHex(body.postId, 16) || typeof body.issuedAt !== "number" || typeof body.sig !== "string") {
    return voiciRefusal(400, "malformed");
  }
  const { pageId, postId } = body as { pageId: string; postId: string };
  const stream = voiciCommentStream(pageId, postId);
  if (body.stream !== stream || (body.op !== "on" && body.op !== "off")) return voiciRefusal(400, "malformed");
  if (!isWebPushEndpoint(body.endpoint)) return voiciRefusal(400, "bad-endpoint");
  const endpoint = body.endpoint;
  const subscription = body.op === "on" ? subscriptionOf(body.subscription, endpoint) : null;
  if (body.op === "on" && !subscription) return voiciRefusal(400, "bad-endpoint");
  if (Math.abs(now - body.issuedAt) > VOICI_SEND_SKEW_MS) return voiciRefusal(403, "stale");
  const cred = body.cred;
  const d = parseWebDelegation(cred.delegation);
  if (!d || typeof cred.delegationSig !== "string") return voiciRefusal(400, "malformed");
  await warmCred(cred);
  const att = checkMessagesKeyAttestation(cred.attestation, { caKeys: deps.caKeys(now), now, pseudonymPub: d.principalPub });
  if (!att.ok) return voiciRefusal(403, "bad-attestation");
  const del = checkWebDelegation(d, cred.delegationSig, { scope: "voici-messages", origin: deps.origin, audience: pageId, principalPub: d.principalPub, now, notAfter: att.attestation.expiresAt });
  if (!del.ok) return voiciRefusal(403, "bad-delegation");
  const order = { stream, op: body.op as "on" | "off", endpointHash: sha256Hex(endpoint), issuedAt: body.issuedAt };
  if (!(await p256VerifyFast(body.sig, canonicalVoiciCommentFollow(order), d.delegatePub))) return voiciRefusal(403, "bad-signature");
  if (order.op === "off") {
    await deps.comments.deleteFollow(stream, order.endpointHash);
    return ok({ ok: true, follow: "off" });
  }
  const [revoked, page, post, block, banned, mine] = await Promise.all([
    deps.voici.isRevoked(d.delegatePub, d.principalPub, now),
    deps.voici.getPageById(pageId),
    deps.comments.getPost(pageId, postId),
    deps.voici.getBlock(pageId, d.principalPub),
    deps.isPseudonymBanned?.(d.principalPub) ?? false,
    deps.comments.countFollowsOf(d.delegatePub, now),
  ]);
  if (revoked) return voiciRefusal(403, "revoked");
  if (!page || page.takenDownAt != null || page.removedAt != null || !post) return voiciRefusal(404, "not-found");
  if (block?.op === "block" || banned) return ok({ ok: true, follow: "on" });
  if (mine >= VOICI_COMMENT_FOLLOWS_PER_BROWSER) return voiciRefusal(429, "rate-limited", { retryAfterSec: 3600 });
  await deps.comments.putFollow(
    { stream, endpointHash: order.endpointHash, pageId, delegatePub: d.delegatePub, subscription: subscription!, createdAt: now, expiresAt: d.expiresAt },
    VOICI_COMMENT_FOLLOWS_PER_STREAM,
  );
  return ok({ ok: true, follow: "on" });
}

export function voiciCommentAlertPayload(username: string): Uint8Array {
  return new TextEncoder().encode(JSON.stringify({ kind: "voici-comment", u: username }));
}

/** After an accept on `stream`: one content-free push to each follower, at most once an hour per stream. */
export async function sendVoiciCommentAlerts(
  deps: { comments: Pick<VoiciCommentsStorage, "claimFollowPush" | "deleteFollow">; send: (subscription: string, payload: Uint8Array) => Promise<WebPushOutcome>; now?: () => number },
  username: string,
  stream: string,
): Promise<{ sent: number; gone: number; failed: number }> {
  const now = nowOf(deps);
  const out = { sent: 0, gone: 0, failed: 0 };
  const rows = await deps.comments.claimFollowPush(stream, now, now - VOICI_COMMENT_ALERT_INTERVAL_MS);
  const payload = voiciCommentAlertPayload(username);
  await Promise.all(
    rows.map(async (r) => {
      const res = await deps.send(r.subscription, payload).catch(() => "failed" as const);
      out[res]++;
      if (res === "gone") await deps.comments.deleteFollow(stream, r.endpointHash);
    }),
  );
  return out;
}
