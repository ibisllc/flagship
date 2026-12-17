// voi.ci comments (docs/voici-and-messages.md §15): the comment stream of a post, the comment envelope and its checks,
// the owner's accept and delete, the follow order and the comment report. Browser twin of
// packages/protocol/src/voiciComments.ts, byte for byte (shared vectors in packages/protocol/test-vectors/voici-comments/,
// replayed by apps/web/tests/voiciComments.test.ts). Import it through lib/voiciProtocol.js.
//
// Exported API: TAG_VOICI_COMMENTS, TAG_VOICI_COMMENT_ACCEPT, TAG_VOICI_COMMENT_DELETE, TAG_VOICI_COMMENT_FOLLOW,
// VOICI_COMMENT_KIND, VOICI_COMMENT_MAX_CHARS, VOICI_COMMENT_MAX_BODY_BYTES, voiciCommentStream, checkVoiciCommentText,
// voiciCommentBodyBytes, parseVoiciCommentBody, checkVoiciComment, voiciCommentHash, canonicalVoiciCommentAccept,
// signVoiciCommentAccept, parseVoiciCommentAccept, verifyVoiciAcceptedComment, TAG_VOICI_OWNER_COMMENT,
// canonicalVoiciOwnerComment, signVoiciOwnerComment, parseVoiciOwnerComment, verifyVoiciOwnerComment,
// verifyVoiciStreamItem, canonicalVoiciCommentDelete,
// signVoiciCommentDelete, verifyVoiciCommentDelete, canonicalVoiciCommentFollow, verifyVoiciCommentFollow,
// canonicalVoiciCommentReport.

import {
  b64Decode,
  canonicalJson,
  canonicalJsonBytes,
  ed25519SignHex,
  ed25519VerifyHex,
  isLowerHex,
  p256VerifyP1363,
  parseWebEnvelope,
  sha256Hex,
  verifyWebEnvelopeSignature,
  WEB_ENVELOPE_MAX_BYTES,
} from "./voiciCore.js";
import {
  canonicalVoiciThreadStatement,
  canonicalWebDelegation,
  checkMessagesKeyAttestation,
  checkWebDelegation,
  parseVoiciThreadStatement,
  parseWebDelegation,
  VOICI_REPORT_REASONS,
  VOICI_SEND_SKEW_MS,
} from "./voiciMessages.js";
import { checkVoiciText } from "./voiciText.js";

export const TAG_VOICI_COMMENTS = "flagship/voici-comments/v1";
export const TAG_VOICI_COMMENT_ACCEPT = "flagship/voici-comment-accept/v1";
export const TAG_VOICI_COMMENT_DELETE = "flagship/voici-comment-delete/v1";
export const TAG_VOICI_COMMENT_FOLLOW = "flagship/voici-comment-follow/v1";
export const TAG_VOICI_OWNER_COMMENT = "flagship/voici-owner-comment/v1";
export const VOICI_COMMENT_KIND = "voici-comment";
export const VOICI_COMMENT_MAX_CHARS = 1000;
export const VOICI_COMMENT_MAX_BODY_BYTES = 4 * 1024;

const enc = (s) => new TextEncoder().encode(s);
const isTime = (n) => typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
const isObj = (v) => !!v && typeof v === "object" && !Array.isArray(v);
function exactKeys(r, keys) {
  if (!isObj(r)) return false;
  const ks = Object.keys(r);
  return ks.length === keys.length && keys.every((k) => k in r);
}
function need(ok, tag) {
  if (!ok) throw new Error(`${tag}: bad field`);
}

export function voiciCommentStream(pageId, postId) {
  need(isLowerHex(pageId, 16) && isLowerHex(postId, 16), TAG_VOICI_COMMENTS);
  return sha256Hex(`${TAG_VOICI_COMMENTS}|${pageId}|${postId}`);
}

/** The message text rules, at most 1,000 code points; null when it passes, else the refusal. */
export function checkVoiciCommentText(text) {
  const r = checkVoiciText("messageText", text);
  if (r) return r;
  return [...text].length > VOICI_COMMENT_MAX_CHARS ? "too-long" : null;
}

export function voiciCommentBodyBytes(text) {
  need(checkVoiciCommentText(text) === null, VOICI_COMMENT_KIND);
  return canonicalJsonBytes({ v: 1, text });
}

export function parseVoiciCommentBody(bodyB64) {
  const bytes = b64Decode(bodyB64);
  if (!bytes || bytes.length > VOICI_COMMENT_MAX_BODY_BYTES) return null;
  let text;
  let v;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    v = JSON.parse(text);
  } catch {
    return null;
  }
  if (!exactKeys(v, ["v", "text"]) || v.v !== 1 || checkVoiciCommentText(v.text) !== null) return null;
  try {
    if (canonicalJson(v) !== text) return null;
  } catch {
    return null;
  }
  return { v: 1, text: v.text };
}

const no = (code) => ({ ok: false, code });

/**
 * ctx = {pageId, postId, origin, caKeys, now, fresh?, blocked?: Set, revoked?: Set, rateLimit?}.
 * {ok:true, envelope, body} | {ok:false, code}.
 */
export function checkVoiciComment(input, ctx) {
  if (typeof input === "string" && enc(input).length > WEB_ENVELOPE_MAX_BYTES) return no("too-large");
  if (typeof input !== "string") {
    try {
      if (enc(JSON.stringify(input)).length > WEB_ENVELOPE_MAX_BYTES) return no("too-large");
    } catch {
      return no("malformed");
    }
  }
  const env = parseWebEnvelope(input, VOICI_COMMENT_MAX_BODY_BYTES);
  if (!env) return no("malformed");
  if (env.kind !== VOICI_COMMENT_KIND || env.sigAlg !== "p256") return no("wrong-kind");
  if (!isLowerHex(env.from, 32) || !isLowerHex(env.conv, 32) || env.seq !== 1) return no("malformed");
  const body = parseVoiciCommentBody(env.bodyB64);
  if (!body) return no("malformed");
  const c = env.cred;
  if (!exactKeys(c, ["attestation", "delegation", "delegationSig", "threadStmt", "threadSig"])) return no("malformed");
  if (env.audience !== ctx.pageId) return no("wrong-audience");
  if (env.conv !== voiciCommentStream(ctx.pageId, ctx.postId)) return no("wrong-conv");
  if (ctx.blocked?.has(env.from)) return no("blocked");
  const delegatePub = isObj(c.delegation) ? c.delegation.delegatePub : undefined;
  if (typeof delegatePub === "string" && ctx.revoked?.has(delegatePub)) return no("revoked");
  const limited = ctx.rateLimit?.(env);
  if (limited) return no(limited);
  const att = checkMessagesKeyAttestation(c.attestation, { caKeys: ctx.caKeys, now: ctx.now, pseudonymPub: env.from });
  if (!att.ok) return no("bad-attestation");
  const del = checkWebDelegation(c.delegation, c.delegationSig, {
    scope: "voici-messages",
    origin: ctx.origin,
    audience: ctx.pageId,
    principalPub: env.from,
    now: ctx.now,
    notAfter: att.attestation.expiresAt,
  });
  if (!del.ok) return no("bad-delegation");
  const ts = parseVoiciThreadStatement(c.threadStmt);
  if (!ts || ts.pageId !== ctx.pageId || ts.pseudonymPub !== env.from || typeof c.threadSig !== "string") return no("bad-thread");
  if (!ed25519VerifyHex(c.threadSig, canonicalVoiciThreadStatement(ts), env.from)) return no("bad-thread");
  if (!verifyWebEnvelopeSignature(env, del.delegation.delegatePub)) return no("bad-signature");
  if (ctx.fresh && Math.abs(env.sentAt - ctx.now) > VOICI_SEND_SKEW_MS) return no("stale");
  return { ok: true, envelope: env, body };
}

export function voiciCommentHash(envelope) {
  return sha256Hex(canonicalJsonBytes(envelope));
}

export function canonicalVoiciCommentAccept(a) {
  need(
    isLowerHex(a.pageId, 16) && isLowerHex(a.postId, 16) && isLowerHex(a.msgId, 16) && isLowerHex(a.from, 32) && isLowerHex(a.envHash, 32) && isTime(a.acceptedAt),
    TAG_VOICI_COMMENT_ACCEPT,
  );
  return enc([TAG_VOICI_COMMENT_ACCEPT, a.pageId, a.postId, a.msgId, a.from, a.envHash, String(a.acceptedAt)].join("|"));
}

export function signVoiciCommentAccept(envelope, postId, acceptedAt, ownerSignSeed) {
  const accept = { pageId: envelope.audience, postId, msgId: envelope.msgId, from: envelope.from, envHash: voiciCommentHash(envelope), acceptedAt };
  return { accept, signature: ed25519SignHex(canonicalVoiciCommentAccept(accept), ownerSignSeed) };
}

export function parseVoiciCommentAccept(v) {
  if (!exactKeys(v, ["pageId", "postId", "msgId", "from", "envHash", "acceptedAt"])) return null;
  try {
    canonicalVoiciCommentAccept(v);
  } catch {
    return null;
  }
  return { pageId: v.pageId, postId: v.postId, msgId: v.msgId, from: v.from, envHash: v.envHash, acceptedAt: v.acceptedAt };
}

/** A stream item {envelope, accept} as a reader checks it (§15.2). want = {pageId, postId, ownerSignPub}. */
export function verifyVoiciAcceptedComment(item, want) {
  if (!exactKeys(item, ["envelope", "accept"]) || !isObj(item.accept)) return { ok: false };
  const { signature, ...rest } = item.accept;
  const accept = parseVoiciCommentAccept(rest);
  if (!accept || typeof signature !== "string") return { ok: false };
  const env = parseWebEnvelope(item.envelope, VOICI_COMMENT_MAX_BODY_BYTES);
  if (!env || env.kind !== VOICI_COMMENT_KIND || env.sigAlg !== "p256" || env.audience !== want.pageId) return { ok: false };
  if (accept.pageId !== want.pageId || accept.postId !== want.postId || accept.msgId !== env.msgId || accept.from !== env.from) return { ok: false };
  if (env.conv !== voiciCommentStream(want.pageId, want.postId) || accept.envHash !== voiciCommentHash(env)) return { ok: false };
  if (!ed25519VerifyHex(signature, canonicalVoiciCommentAccept(accept), want.ownerSignPub)) return { ok: false };
  const body = parseVoiciCommentBody(env.bodyB64);
  const del = isObj(env.cred) ? parseWebDelegation(env.cred.delegation) : null;
  if (!body || !del || del.principalPub !== env.from || del.audience !== want.pageId || typeof env.cred.delegationSig !== "string") return { ok: false };
  if (!ed25519VerifyHex(env.cred.delegationSig, canonicalWebDelegation(del), env.from)) return { ok: false };
  if (!verifyWebEnvelopeSignature(env, del.delegatePub)) return { ok: false };
  return { ok: true, envelope: env, body, accept };
}

/** The page owner's own comment (§15.2): {pageId, postId, msgId, text, sentAt}, Ed25519 by the page's owner key. */
export function canonicalVoiciOwnerComment(c) {
  need(
    isLowerHex(c.pageId, 16) && isLowerHex(c.postId, 16) && isLowerHex(c.msgId, 16) && checkVoiciCommentText(c.text) === null && isTime(c.sentAt),
    TAG_VOICI_OWNER_COMMENT,
  );
  return enc([TAG_VOICI_OWNER_COMMENT, c.pageId, c.postId, c.msgId, sha256Hex(c.text), String(c.sentAt)].join("|"));
}

export function signVoiciOwnerComment(c, ownerSignSeed) {
  return ed25519SignHex(canonicalVoiciOwnerComment(c), ownerSignSeed);
}

export function parseVoiciOwnerComment(v) {
  if (!exactKeys(v, ["pageId", "postId", "msgId", "text", "sentAt"])) return null;
  try {
    canonicalVoiciOwnerComment(v);
  } catch {
    return null;
  }
  return { pageId: v.pageId, postId: v.postId, msgId: v.msgId, text: v.text, sentAt: v.sentAt };
}

/** A stream item {owner, signature}; want = {pageId, postId, ownerSignPub}. */
export function verifyVoiciOwnerComment(item, want) {
  if (!exactKeys(item, ["owner", "signature"]) || typeof item.signature !== "string") return { ok: false };
  const c = parseVoiciOwnerComment(item.owner);
  if (!c || c.pageId !== want.pageId || c.postId !== want.postId) return { ok: false };
  return ed25519VerifyHex(item.signature, canonicalVoiciOwnerComment(c), want.ownerSignPub) ? { ok: true, comment: c } : { ok: false };
}

/** Either kind of stream item as one row {msgId, from, text, sentAt, owner}, or null when it doesn't verify. */
export function verifyVoiciStreamItem(item, want) {
  if (isObj(item) && "owner" in item) {
    const o = verifyVoiciOwnerComment(item, want);
    return o.ok ? { msgId: o.comment.msgId, from: want.ownerSignPub, text: o.comment.text, sentAt: o.comment.sentAt, owner: true } : null;
  }
  const v = verifyVoiciAcceptedComment(item, want);
  return v.ok ? { msgId: v.envelope.msgId, from: v.envelope.from, text: v.body.text, sentAt: v.envelope.sentAt, owner: false } : null;
}

export function canonicalVoiciCommentDelete(d) {
  need(isLowerHex(d.pageId, 16) && isLowerHex(d.postId, 16) && isLowerHex(d.msgId, 16) && isTime(d.issuedAt), TAG_VOICI_COMMENT_DELETE);
  return enc([TAG_VOICI_COMMENT_DELETE, d.pageId, d.postId, d.msgId, String(d.issuedAt)].join("|"));
}

export function signVoiciCommentDelete(d, ownerSignSeed) {
  return ed25519SignHex(canonicalVoiciCommentDelete(d), ownerSignSeed);
}

export function verifyVoiciCommentDelete(d, signature, ownerSignPub) {
  if (!exactKeys(d, ["pageId", "postId", "msgId", "issuedAt"]) || typeof signature !== "string") return null;
  try {
    return ed25519VerifyHex(signature, canonicalVoiciCommentDelete(d), ownerSignPub) ? { pageId: d.pageId, postId: d.postId, msgId: d.msgId, issuedAt: d.issuedAt } : null;
  } catch {
    return null;
  }
}

export function canonicalVoiciCommentFollow(o) {
  need(isLowerHex(o.stream, 32) && (o.op === "on" || o.op === "off") && isLowerHex(o.endpointHash, 32) && isTime(o.issuedAt), TAG_VOICI_COMMENT_FOLLOW);
  return enc([TAG_VOICI_COMMENT_FOLLOW, o.stream, o.op, o.endpointHash, String(o.issuedAt)].join("|"));
}

export function verifyVoiciCommentFollow(o, signature, delegatePub) {
  try {
    return p256VerifyP1363(signature, canonicalVoiciCommentFollow(o), delegatePub);
  } catch {
    return false;
  }
}

export function canonicalVoiciCommentReport(r) {
  need(
    r.kind === "comment" &&
      isLowerHex(r.pageId, 16) &&
      isLowerHex(r.postId, 16) &&
      isLowerHex(r.msgId, 16) &&
      VOICI_REPORT_REASONS.includes(r.reason) &&
      checkVoiciText("reportNote", r.note) === null &&
      isTime(r.issuedAt),
    "flagship/voici-report/v1",
  );
  return enc(["flagship/voici-report/v1", "comment", r.pageId, r.postId, r.msgId, r.reason, sha256Hex(r.note), String(r.issuedAt)].join("|"));
}
