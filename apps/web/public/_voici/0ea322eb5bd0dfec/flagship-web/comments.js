// voi.ci comments (docs/voici-and-messages.md §15) from the browser: a signed comment from the visitor's browser key B
// (the same sign-in as Messages, so the visitor is this page's pseudonym), the post's accepted stream checked here
// against the page's owner key before anything is shown, comment reports, and opt-in comment alerts (Web Push bound
// to one post's stream by a B-signed order; the alerts service worker shows a fixed sentence).
//
//   buildVoiciComment(session, {postId, text, msgId?, sentAt?}) -> envelope
//   sendVoiciComment(envelope, postId, {apiBase, fetch?}) -> {ok, status}|{ok:false, code, retryAfterSec?}
//   fetchVoiciComments({apiBase, pageId, postId, ownerSignPub, since?, fetch?})
//        -> {ok, items:[{msgId, from, text, sentAt, owner}], next, more, open, removed, quotedBy}|{ok:false, code}
//   fetchVoiciPageMeta({apiBase, username, fetch?}) -> {removedPosts:Set, comments:boolean, quotedBy:Map, refNames:Map}
//   buildCommentReport({pageId, postId, msgId, reason, note, session?, issuedAt?}) -> body of POST /api/voici/reports
//   enableCommentAlerts({session, postId, apiBase, store, notice, win?, fetch?}) / commentAlertsOn(store, pageId, postId)

import {
  b64Encode,
  canonicalJsonBytes,
  canonicalVoiciCommentFollow,
  canonicalVoiciCommentReport,
  canonicalWebEnvelope,
  checkVoiciCommentText,
  verifyVoiciStreamItem,
  voiciCommentStream,
} from "./proto/lib/voiciProtocol.js";
import { messageCred, randomHex, signP256 } from "./envelope.js";
import { ALERTS_SCOPE, ALERTS_SW_URL, endpointHashOf, replyAlertsSupported } from "./alerts.js";

const NO_CREDS = { credentials: "omit", referrerPolicy: "no-referrer", mode: "cors", cache: "no-store" };
/** The notice the alerts service worker shows for a comment push (separate from the reply notice). */
export const COMMENT_NOTICE_KEY = "voici-alerts:notice:comment";
const followKey = (pageId, postId) => `voici-comments:follow:${pageId}:${postId}`;

async function refusal(res) {
  let code = res.status === 429 ? "rate-limited" : res.status === 404 ? "not-found" : "unavailable";
  let retryAfterSec;
  try {
    const j = await res.json();
    if (typeof j?.code === "string" && /^[a-z0-9-]{1,40}$/.test(j.code)) code = j.code;
    if (Number.isSafeInteger(j?.retryAfterSec)) retryAfterSec = j.retryAfterSec;
  } catch {
    /* the status decides */
  }
  return { ok: false, code, ...(retryAfterSec !== undefined ? { retryAfterSec } : {}) };
}

/** A comment on `postId` of the session's page, signed by B. The text is NFC-normalised; a refused text throws. */
export async function buildVoiciComment(session, o) {
  const text = String(o.text ?? "").normalize("NFC");
  const bad = checkVoiciCommentText(text);
  if (bad) throw Object.assign(new Error(`flagship-web: comment refused (${bad})`), { code: bad });
  const unsigned = {
    v: 1,
    kind: "voici-comment",
    audience: session.pageId,
    conv: voiciCommentStream(session.pageId, o.postId),
    from: session.pseudonymPub,
    msgId: o.msgId ?? randomHex(16),
    seq: 1,
    sentAt: o.sentAt ?? Date.now(),
    bodyB64: b64Encode(canonicalJsonBytes({ v: 1, text })),
    cred: messageCred(session),
    sigAlg: "p256",
  };
  return { ...unsigned, sig: await signP256(session.privateKey, canonicalWebEnvelope(unsigned)) };
}

export async function sendVoiciComment(envelope, postId, o) {
  const f = o.fetch ?? globalThis.fetch.bind(globalThis);
  try {
    const res = await f(`${o.apiBase}/api/voici/comments/send`, {
      ...NO_CREDS,
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ postId, envelope }),
    });
    if (!res.ok) return refusal(res);
    const j = await res.json().catch(() => ({}));
    return { ok: true, status: j?.status ?? "pending" };
  } catch {
    return { ok: false, code: "unreachable" };
  }
}

/** The post's accepted comments, oldest first; an item that doesn't verify under the page's key is left out. */
export async function fetchVoiciComments(o) {
  const f = o.fetch ?? globalThis.fetch.bind(globalThis);
  const since = o.since ?? "";
  let res;
  try {
    res = await f(`${o.apiBase}/api/voici/comments/${o.pageId}/${o.postId}?since=${encodeURIComponent(since)}`, { ...NO_CREDS, method: "GET" });
  } catch {
    return { ok: false, code: "unreachable" };
  }
  if (!res.ok) return refusal(res);
  let j;
  try {
    j = await res.json();
  } catch {
    return { ok: false, code: "malformed" };
  }
  const items = [];
  for (const it of Array.isArray(j?.items) ? j.items : []) {
    // A visitor's comment under the owner's accept, or the owner's own (owner: true), both under the page's key.
    const v = verifyVoiciStreamItem(it, { pageId: o.pageId, postId: o.postId, ownerSignPub: o.ownerSignPub });
    if (v) items.push(v);
  }
  return {
    ok: true,
    items,
    next: typeof j?.next === "string" ? j.next : since,
    more: j?.more === true,
    open: j?.open === true,
    removed: j?.removed === true,
    quotedBy: Number.isSafeInteger(j?.quotedBy) && j.quotedBy > 0 ? j.quotedBy : 0,
  };
}

/**
 * What `.com` says about a page beyond its signed index: posts Flagship took down, whether comments are on, each
 * post's "quoted by" count (Map postId → n), and the current name of each page its reposts and quotes name (Map
 * pageId → username: a pageId is the page's for life, so a reference follows a rename, §15.1).
 */
export async function fetchVoiciPageMeta(o) {
  const f = o.fetch ?? globalThis.fetch.bind(globalThis);
  const HEX32 = /^[0-9a-f]{32}$/;
  const USER = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
  try {
    const res = await f(`${o.apiBase}/api/voici/pages/${o.username}/meta`, { ...NO_CREDS, method: "GET" });
    const j = res.ok ? await res.json() : null;
    const ids = Array.isArray(j?.removedPosts) ? j.removedPosts.filter((x) => typeof x === "string" && HEX32.test(x)) : [];
    const quotedBy = new Map();
    for (const [k, v] of Object.entries(j?.quotedBy && typeof j.quotedBy === "object" ? j.quotedBy : {})) if (HEX32.test(k) && Number.isSafeInteger(v) && v > 0) quotedBy.set(k, v);
    const refNames = new Map();
    for (const [k, v] of Object.entries(j?.refNames && typeof j.refNames === "object" ? j.refNames : {})) if (HEX32.test(k) && typeof v === "string" && USER.test(v)) refNames.set(k, v);
    return { removedPosts: new Set(ids), comments: j?.comments === true, quotedBy, refNames };
  } catch {
    return { removedPosts: new Set(), comments: false, quotedBy: new Map(), refNames: new Map() };
  }
}

/** POST /api/voici/reports for a comment: anonymous, or signed with B when the visitor is signed in to this page. */
export async function buildCommentReport(o) {
  const note = (o.note ?? "").normalize("NFC");
  const r = { kind: "comment", pageId: o.pageId, postId: o.postId, msgId: o.msgId, reason: o.reason, note, issuedAt: o.issuedAt ?? Date.now() };
  const bytes = canonicalVoiciCommentReport(r);
  const s = o.session ?? null;
  const signer = s ? { delegation: s.delegation, delegationSig: s.delegationSig, sig: await signP256(s.privateKey, bytes) } : null;
  return { ...r, signer };
}

function b64UrlBytes(s) {
  const t = String(s).replace(/=+$/, "").replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(t + "=".repeat((4 - (t.length % 4)) % 4));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

/** The body of POST /api/voici/comments/follow (B over flagship/voici-comment-follow/v1). */
export async function buildCommentFollow(session, o) {
  const endpoint = o.op === "on" ? o.subscription?.endpoint : o.endpoint;
  if (typeof endpoint !== "string" || !endpoint.startsWith("https://")) throw new Error("flagship-web: bad push endpoint");
  const stream = voiciCommentStream(session.pageId, o.postId);
  const order = { stream, op: o.op, endpointHash: await endpointHashOf(endpoint), issuedAt: o.issuedAt ?? Date.now() };
  const body = {
    stream,
    pageId: session.pageId,
    postId: o.postId,
    op: o.op,
    endpoint,
    issuedAt: order.issuedAt,
    sig: await signP256(session.privateKey, canonicalVoiciCommentFollow(order)),
    cred: messageCred(session),
  };
  if (o.op === "on") body.subscription = { endpoint, keys: { p256dh: o.subscription.keys?.p256dh, auth: o.subscription.keys?.auth } };
  return body;
}

/** Asks for permission (call from a tap), subscribes through the alerts worker, and binds it to the post's stream. */
export async function enableCommentAlerts(o) {
  const win = o.win ?? globalThis;
  if (!replyAlertsSupported(win)) return { ok: false, code: "unsupported" };
  let perm;
  try {
    perm = await win.Notification.requestPermission();
  } catch {
    return { ok: false, code: "unsupported" };
  }
  if (perm === "denied") return { ok: false, code: "denied" };
  if (perm !== "granted") return { ok: false, code: "dismissed" };
  const f = o.fetch ?? globalThis.fetch.bind(globalThis);
  let key;
  try {
    const res = await f(`${o.apiBase}/api/voici/web/alert-key`, { ...NO_CREDS, method: "GET" });
    const j = res.ok ? await res.json() : null;
    if (typeof j?.key !== "string" || !/^[A-Za-z0-9_-]{80,100}={0,2}$/.test(j.key)) return { ok: false, code: "unavailable" };
    key = b64UrlBytes(j.key);
  } catch {
    return { ok: false, code: "unreachable" };
  }
  let sub;
  try {
    await o.store.put(COMMENT_NOTICE_KEY, { title: String(o.notice.title), body: String(o.notice.body) });
    const reg = await win.navigator.serviceWorker.register(ALERTS_SW_URL, { scope: ALERTS_SCOPE, updateViaCache: "none" });
    const ready = reg.active ? reg : await new Promise((resolve, reject) => {
      const w = reg.installing ?? reg.waiting;
      if (!w) return reject(new Error("no worker"));
      w.addEventListener("statechange", () => (w.state === "activated" ? resolve(reg) : w.state === "redundant" ? reject(new Error("worker failed")) : null));
    });
    sub = (await ready.pushManager.getSubscription()) ?? (await ready.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key }));
  } catch {
    return { ok: false, code: "unsupported" };
  }
  const json = sub.toJSON();
  const body = await buildCommentFollow(o.session, { op: "on", postId: o.postId, subscription: { endpoint: sub.endpoint, keys: json.keys ?? {} } });
  try {
    const res = await f(`${o.apiBase}/api/voici/comments/follow`, { ...NO_CREDS, method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    if (!res.ok) return refusal(res);
  } catch {
    return { ok: false, code: "unreachable" };
  }
  await o.store.put(followKey(o.session.pageId, o.postId), { endpoint: sub.endpoint, at: Date.now() });
  return { ok: true };
}

export async function commentAlertsOn(store, pageId, postId) {
  try {
    return !!(await store.get(followKey(pageId, postId)));
  } catch {
    return false;
  }
}

/** The app link that opens the visitor's Flagship app to repost or quote a post (§15.7); the ref rides the fragment. */
export function repostLink(o) {
  const q = new URLSearchParams({ u: o.username, p: o.pageId, i: o.postId, c: String(o.chunk), h: o.sha256, k: o.kind });
  return `https://${o.apex}/app/voici-repost#${q.toString()}`;
}
