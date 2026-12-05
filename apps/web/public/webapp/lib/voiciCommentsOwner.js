// voi.ci comments and reposts, the owner's side (docs/voici-and-messages.md §15): this device takes the comments `.com`
// holds for the page, checks each itself under the page's rules (the post is on the page with comments on, the author
// isn't blocked, the comment checks at the time it was sent) and signs an accept with the page's owner key, or
// deletes it. No approval queue: every comment the rules let in is accepted. The owner also reads a post's stream,
// deletes a comment and blocks its author; a repost or quote link (`/app/voici-repost#…`) becomes a post.
//
// Exported API: acceptPendingComments, loadPostComments, loadPageMeta, postOwnerComment, deleteComment, blockCommenter,
// parseRepostLink,
// repostPost, ALLOW_COMMENTS_KEY, allowCommentsChoice, rememberAllowComments.

import {
  checkVoiciComment,
  hex,
  isLowerHex,
  signVoiciCommentAccept,
  signVoiciCommentDelete,
  signVoiciOwnerComment,
  checkVoiciCommentText,
  verifyVoiciStreamItem,
} from "./voiciProtocol.js";
import { accountReadFetch } from "./accountRead.js";
import { controlApex } from "./apex.js";
import { getSession } from "./state.js";
import { caKeysNow, ownerKeys, postBlock, voiciWebOrigin } from "./voiciOwner.js";
import { threadSeedSync } from "./sessionRoots.js";

const USERNAME = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
/** The composer's "Allow comments" switch is sticky per device (the last choice; on the first time). */
export const ALLOW_COMMENTS_KEY = "flagship.voici.allowComments";

export function allowCommentsChoice(storage = globalThis.localStorage) {
  try {
    return storage?.getItem(ALLOW_COMMENTS_KEY) !== "0";
  } catch {
    return true;
  }
}

export function rememberAllowComments(on, storage = globalThis.localStorage) {
  try {
    storage?.setItem(ALLOW_COMMENTS_KEY, on ? "1" : "0");
  } catch {
    /* private mode: the choice is not kept */
  }
}

function ctx(deps = {}) {
  const session = deps.session ?? getSession();
  let umk;
  try {
    umk = threadSeedSync(session);
  } catch {
    throw Object.assign(new Error("locked"), { code: "locked" });
  }
  return {
    fetch: deps.fetch ?? ((...a) => globalThis.fetch(...a)),
    readFetch: deps.readFetch ?? accountReadFetch,
    now: deps.now ?? Date.now,
    apex: deps.apex ?? controlApex(),
    username: String(session.username ?? "").toLowerCase(),
    umk: { seed: umk },
  };
}

/** Every post on the page (the device's own verified copy), by id. */
function postsById(page) {
  const m = new Map();
  for (const c of page.chunks ?? []) for (const p of c) m.set(p.id, p);
  return m;
}

/**
 * Takes what waits on `.com` for this page and answers each: accept (signed) or delete. `blocked` is the set of
 * pseudonyms the owner blocked (Messages state and `.com`'s filter). Returns {accepted, deleted}.
 */
export async function acceptPendingComments(page, deps = {}) {
  const c = ctx(deps);
  const keys = ownerKeys(c.umk, page.index.pageId, page.index.inboxEpoch);
  const posts = postsById(page);
  const blocked = deps.blocked ?? new Set();
  const caKeys = deps.caKeys ?? caKeysNow();
  const origin = deps.origin ?? voiciWebOrigin();
  const out = { accepted: 0, deleted: 0 };
  let since = "";
  for (let round = 0; round < 10; round++) {
    const r = await c.readFetch(`${c.apex}/api/voici/pages/${encodeURIComponent(c.username)}/comments/pending?since=${encodeURIComponent(since)}`, { cache: "no-store" }, { username: c.username });
    if (!r.ok) return out;
    const body = await r.json();
    const accepts = [];
    for (const it of Array.isArray(body?.items) ? body.items : []) {
      const postId = it?.postId;
      const env = it?.envelope;
      if (!isLowerHex(postId, 16) || !env) continue;
      const post = posts.get(postId);
      const sentAt = Number(env.sentAt);
      const ok =
        !!post &&
        post.comments === 1 &&
        Number.isSafeInteger(sentAt) &&
        checkVoiciComment(env, { pageId: page.index.pageId, postId, origin, caKeys, now: sentAt, blocked }).ok;
      if (ok) {
        const a = signVoiciCommentAccept(env, postId, c.now(), keys.sign.seed);
        accepts.push({ accept: a.accept, signature: a.signature });
      } else if (isLowerHex(env.msgId, 16)) {
        await deleteComment(page, postId, env.msgId, deps).then(() => out.deleted++, () => undefined);
      }
    }
    if (accepts.length) {
      const res = await c.fetch(`${c.apex}/api/voici/pages/${encodeURIComponent(c.username)}/comments/accept`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ items: accepts }),
      });
      if (res.ok) out.accepted += accepts.length;
    }
    if (!body?.more || typeof body.cursor !== "string") break;
    since = body.cursor;
  }
  return out;
}

/** A post's accepted comments as visitors see them (each checked under the page's key), oldest first. */
export async function loadPostComments(page, postId, deps = {}) {
  const c = ctx(deps);
  const r = await c.fetch(`${c.apex}/api/voici/comments/${page.index.pageId}/${postId}?since=${encodeURIComponent(deps.since ?? "")}`, { cache: "no-store" });
  if (!r.ok) throw Object.assign(new Error("comments"), { code: r.status === 404 ? "not-found" : "failed" });
  const body = await r.json();
  const ownerSignPub = page.index.ownerSignPub;
  const items = [];
  for (const it of Array.isArray(body?.items) ? body.items : []) {
    // A visitor's comment under the page's accept, or the owner's own (owner: true).
    const v = verifyVoiciStreamItem(it, { pageId: page.index.pageId, postId, ownerSignPub });
    if (v) items.push(v);
  }
  return { items, quotedBy: Number.isSafeInteger(body?.quotedBy) ? body.quotedBy : 0, removed: body?.removed === true, next: body?.next ?? "", more: body?.more === true };
}

/**
 * `.com`'s answer beside the page (§15.4, §15.5): each post's "quoted by" count and the current name of each page a
 * repost or quote names (a pageId survives a rename, §15.1). Public; empty maps when it can't be read.
 */
export async function loadPageMeta(username, deps = {}) {
  const f = deps.fetch ?? ((...a) => globalThis.fetch(...a));
  const apex = deps.apex ?? controlApex();
  const quotedBy = new Map();
  const refNames = new Map();
  try {
    const r = await f(`${apex}/api/voici/pages/${encodeURIComponent(username)}/meta`, { cache: "no-store" });
    const j = r.ok ? await r.json() : null;
    for (const [k, v] of Object.entries(j?.quotedBy && typeof j.quotedBy === "object" ? j.quotedBy : {})) if (isLowerHex(k, 16) && Number.isSafeInteger(v) && v > 0) quotedBy.set(k, v);
    for (const [k, v] of Object.entries(j?.refNames && typeof j.refNames === "object" ? j.refNames : {})) if (isLowerHex(k, 16) && typeof v === "string" && USERNAME.test(v)) refNames.set(k, v);
  } catch {
    /* offline: the post list shows the names the posts were written with */
  }
  return { quotedBy, refNames };
}

/**
 * The owner comments under their own post (§15.2 "The owner's comments"), signed with the page's owner key; it shows
 * at once, as the page's name. Throws {code} with the text rule's refusal or `.com`'s code.
 */
export async function postOwnerComment(page, postId, text, deps = {}) {
  const c = ctx(deps);
  text = typeof text === "string" ? text.trim().normalize("NFC") : text;
  const bad = checkVoiciCommentText(text);
  if (bad) throw Object.assign(new Error("comment"), { code: bad });
  const keys = ownerKeys(c.umk, page.index.pageId, page.index.inboxEpoch);
  const owner = { pageId: page.index.pageId, postId, msgId: hex(crypto.getRandomValues(new Uint8Array(16))), text, sentAt: c.now() };
  const r = await c.fetch(`${c.apex}/api/voici/pages/${encodeURIComponent(c.username)}/comments/owner`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ owner, signature: signVoiciOwnerComment(owner, keys.sign.seed) }),
  });
  if (!r.ok) {
    const j = await r.json().catch(() => null);
    throw Object.assign(new Error("comment"), { code: typeof j?.code === "string" ? j.code : "failed" });
  }
  return { msgId: owner.msgId, from: page.index.ownerSignPub, text, sentAt: owner.sentAt, owner: true };
}

export async function deleteComment(page, postId, msgId, deps = {}) {
  const c = ctx(deps);
  const keys = ownerKeys(c.umk, page.index.pageId, page.index.inboxEpoch);
  const del = { pageId: page.index.pageId, postId, msgId, issuedAt: c.now() };
  const r = await c.fetch(`${c.apex}/api/voici/pages/${encodeURIComponent(c.username)}/comments/delete`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ del, signature: signVoiciCommentDelete(del, keys.sign.seed) }),
  });
  if (!r.ok && r.status !== 404) throw Object.assign(new Error("delete"), { code: "failed" });
}

/** Messages' block for the comment's author (the `.com` filter), and that comment goes. */
export async function blockCommenter(page, postId, comment, deps = {}) {
  await postBlock(page, comment.from, "block", deps);
  await deleteComment(page, postId, comment.msgId, deps);
}

/** `…/app/voici-repost#u=&p=&i=&c=&h=&k=` → {kind, ref} or null. */
export function parseRepostLink(raw) {
  let u;
  try {
    u = new URL(raw);
  } catch {
    return null;
  }
  const q = new URLSearchParams(u.hash.replace(/^#/, ""));
  const ref = { u: q.get("u") ?? "", pageId: q.get("p") ?? "", postId: q.get("i") ?? "", chunk: Number(q.get("c")), sha256: q.get("h") ?? "" };
  const kind = q.get("k");
  if ((kind !== "repost" && kind !== "quote") || !USERNAME.test(ref.u) || !isLowerHex(ref.pageId, 16) || !isLowerHex(ref.postId, 16)) return null;
  if (!Number.isSafeInteger(ref.chunk) || ref.chunk < 0 || !isLowerHex(ref.sha256, 32)) return null;
  return { kind, ref };
}

/** The post a repost or quote becomes: a plain repost has no text, links or comments of its own (§15.1). */
export function repostPost({ kind, ref }, { text = "", links = [], allowComments = true, now = Date.now(), id } = {}) {
  const base = { id: id ?? hex(crypto.getRandomValues(new Uint8Array(16))), createdAt: now, editedAt: null };
  if (kind === "repost") return { ...base, text: "", links: [], repost: { ...ref } };
  return { ...base, text, links, ...(allowComments ? { comments: 1 } : {}), quote: { ...ref } };
}
