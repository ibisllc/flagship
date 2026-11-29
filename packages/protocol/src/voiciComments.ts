/**
 * voi.ci comments (docs/voici-and-messages.md §15): the comment stream of a post, the comment envelope and its checks,
 * the owner's accept and delete, the comment follow order, and the comment report. Shared vectors:
 * packages/protocol/test-vectors/voici-comments/.
 *
 *   stream   SHA-256 hex of UTF-8 "flagship/voici-comments/v1|<pageId>|<postId>"
 *   comment  web envelope kind "voici-comment", audience pageId, conv = stream, from = the commenter's pseudonym P
 *            for that page, seq 1, sigAlg p256 (the browser key B), cred = the voici-message cred; body =
 *            canonicalJson({v:1, text}), text 1..1000 code points (the message text rules), body ≤ 4 KiB
 *   accept   flagship/voici-comment-accept/v1|<pageId>|<postId>|<msgId>|<from>|<H(canonicalJson(envelope))>|<acceptedAt>
 *            Ed25519 by the page's ownerSignPub
 *   delete   flagship/voici-comment-delete/v1|<pageId>|<postId>|<msgId>|<issuedAt>, Ed25519 by ownerSignPub
 *   owner    flagship/voici-owner-comment/v1|<pageId>|<postId>|<msgId>|<H(UTF-8 text)>|<sentAt>, Ed25519 by ownerSignPub:
 *            the page owner's own comment, item {owner:{pageId, postId, msgId, text, sentAt}, signature}
 *   follow   flagship/voici-comment-follow/v1|<stream>|<on|off>|<endpointHash>|<issuedAt>, P-256 by B
 *   report   flagship/voici-report/v1|comment|<pageId>|<postId>|<msgId>|<reason>|<H(UTF-8 note)>|<issuedAt>,
 *            P-256 by B when signed (signer {delegation, delegationSig, sig}), else anonymous
 */
import { sha256 } from "@noble/hashes/sha256";
import { p256 } from "@noble/curves/nist.js";
import { hex } from "./canonicalBase.js";
import { ed } from "./edSync.js";
import { checkMessagesKeyAttestation } from "./messagesAttestation.js";
import type { Bytes } from "./types.js";
import { canonicalWebDelegation, checkWebDelegation, parseWebDelegation } from "./webDelegation.js";
import {
  b64Decode,
  canonicalJson,
  canonicalJsonBytes,
  ed25519VerifyHex,
  isLowerHex,
  p256VerifyP1363,
  parseWebEnvelope,
  sha256Hex,
  verifyWebEnvelopeSignature,
  WEB_ENVELOPE_MAX_BYTES,
  type WebEnvelope,
} from "./webEnvelope.js";
import {
  canonicalVoiciThreadStatement,
  parseVoiciThreadStatement,
  VOICI_REPORT_REASONS,
  VOICI_SEND_SKEW_MS,
  type VoiciMessageCred,
  type VoiciReportReason,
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

const enc = (s: string): Bytes => new TextEncoder().encode(s);
const isTime = (n: unknown): n is number => typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
function exactKeys(r: unknown, keys: string[]): r is Record<string, unknown> {
  if (!isObj(r)) return false;
  const ks = Object.keys(r);
  return ks.length === keys.length && keys.every((k) => k in r);
}
function need(ok: boolean, tag: string): void {
  if (!ok) throw new Error(`${tag}: bad field`);
}

/** The comment stream of one post: one per (page, post), shared by every plain repost of it. */
export function voiciCommentStream(pageId: string, postId: string): string {
  need(isLowerHex(pageId, 16) && isLowerHex(postId, 16), TAG_VOICI_COMMENTS);
  return hex(sha256(enc(`${TAG_VOICI_COMMENTS}|${pageId}|${postId}`)));
}

export interface VoiciCommentBody {
  v: 1;
  text: string;
}

/** Comment text: the message text rules, at most 1,000 code points. Null when it passes, else the refusal. */
export function checkVoiciCommentText(text: unknown): string | null {
  const r = checkVoiciText("messageText", text);
  if (r) return r;
  return [...(text as string)].length > VOICI_COMMENT_MAX_CHARS ? "too-long" : null;
}

export function voiciCommentBodyBytes(text: string): Bytes {
  need(checkVoiciCommentText(text) === null, VOICI_COMMENT_KIND);
  return canonicalJsonBytes({ v: 1, text });
}

/** The body of a comment envelope: canonical JSON {v:1, text}, ≤ 4 KiB. Null when malformed. */
export function parseVoiciCommentBody(bodyB64: unknown): VoiciCommentBody | null {
  const bytes = b64Decode(bodyB64);
  if (!bytes || bytes.length > VOICI_COMMENT_MAX_BODY_BYTES) return null;
  let v: unknown;
  try {
    v = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return null;
  }
  if (!exactKeys(v, ["v", "text"]) || v.v !== 1 || checkVoiciCommentText(v.text) !== null) return null;
  try {
    if (canonicalJson(v) !== new TextDecoder().decode(bytes)) return null;
  } catch {
    return null;
  }
  return { v: 1, text: v.text as string };
}

export type VoiciCommentRefusal =
  | "too-large"
  | "malformed"
  | "wrong-kind"
  | "wrong-audience"
  | "wrong-conv"
  | "blocked"
  | "revoked"
  | "rate-limited"
  | "bad-attestation"
  | "bad-delegation"
  | "bad-thread"
  | "bad-signature"
  | "stale";

export interface VoiciCommentCheckContext {
  pageId: string;
  postId: string;
  origin: string;
  caKeys: readonly string[];
  /** The time the attestation and delegation must be valid at: `.com` passes its clock, an owner device the comment's sentAt. */
  now: number;
  /** Also refuse a sentAt more than 10 minutes from `now` (`.com`, on send). */
  fresh?: boolean;
  blocked?: ReadonlySet<string>;
  revoked?: ReadonlySet<string>;
  rateLimit?: (env: WebEnvelope) => "rate-limited" | null;
  /** `.com` only: the platform's verdict on B's signature (checked natively beforehand), instead of the pure-JS one. */
  envelopeSigOk?: (env: WebEnvelope, delegatePub: string) => boolean;
}

type Fail = { ok: false; code: VoiciCommentRefusal };
const no = (code: VoiciCommentRefusal): Fail => ({ ok: false, code });

/**
 * A comment, cheapest first: size, outer schema, kind, body, audience, conv, blocked / banned, revoked, rate hook,
 * attestation (CA, key = from), delegation (by P, scope voici-messages, origin, audience, principal = from, within
 * the attestation), thread statement, B's signature, freshness when `fresh`. Whether the post takes comments and
 * msgId uniqueness are the caller's.
 */
export function checkVoiciComment(input: unknown, ctx: VoiciCommentCheckContext): { ok: true; envelope: WebEnvelope; body: VoiciCommentBody } | Fail {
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
  const sigOk = ctx.envelopeSigOk ? ctx.envelopeSigOk(env, del.delegation.delegatePub) : verifyWebEnvelopeSignature(env, del.delegation.delegatePub);
  if (!sigOk) return no("bad-signature");
  if (ctx.fresh && Math.abs(env.sentAt - ctx.now) > VOICI_SEND_SKEW_MS) return no("stale");
  return { ok: true, envelope: env, body };
}

/** SHA-256 hex of the envelope's canonical JSON: what an accept names. */
export function voiciCommentHash(envelope: WebEnvelope): string {
  return sha256Hex(canonicalJsonBytes(envelope));
}

// ── accept ─────────────────────────────────────────────────────────────────

export interface VoiciCommentAccept {
  pageId: string;
  postId: string;
  msgId: string;
  from: string;
  envHash: string;
  acceptedAt: number;
}

export function canonicalVoiciCommentAccept(a: VoiciCommentAccept): Bytes {
  need(
    isLowerHex(a.pageId, 16) && isLowerHex(a.postId, 16) && isLowerHex(a.msgId, 16) && isLowerHex(a.from, 32) && isLowerHex(a.envHash, 32) && isTime(a.acceptedAt),
    TAG_VOICI_COMMENT_ACCEPT,
  );
  return enc([TAG_VOICI_COMMENT_ACCEPT, a.pageId, a.postId, a.msgId, a.from, a.envHash, String(a.acceptedAt)].join("|"));
}

/** The accept for a checked comment of (pageId, postId), signed by the owner messages signing seed. */
export function signVoiciCommentAccept(envelope: WebEnvelope, postId: string, acceptedAt: number, ownerSignSeed: Bytes): { accept: VoiciCommentAccept; signature: string } {
  const accept = { pageId: envelope.audience, postId, msgId: envelope.msgId, from: envelope.from, envHash: voiciCommentHash(envelope), acceptedAt };
  return { accept, signature: hex(ed.sign(canonicalVoiciCommentAccept(accept), ownerSignSeed)) };
}

export function parseVoiciCommentAccept(v: unknown): VoiciCommentAccept | null {
  if (!exactKeys(v, ["pageId", "postId", "msgId", "from", "envHash", "acceptedAt"])) return null;
  const a = v as unknown as VoiciCommentAccept;
  try {
    canonicalVoiciCommentAccept(a);
  } catch {
    return null;
  }
  return { pageId: a.pageId, postId: a.postId, msgId: a.msgId, from: a.from, envHash: a.envHash, acceptedAt: a.acceptedAt };
}

/**
 * What a reader checks of a stream item {envelope, accept:{...accept, signature}} (§15.2 "Reading"): the accept by
 * the page's current ownerSignPub names this envelope for this (page, post); the envelope is a comment on that
 * stream; B's signature verifies under the delegation's key; the delegation verifies under `from` and names this page;
 * the body parses. No time checks (the owner checked them when it accepted).
 */
export function verifyVoiciAcceptedComment(
  item: unknown,
  want: { pageId: string; postId: string; ownerSignPub: string },
): { ok: true; envelope: WebEnvelope; body: VoiciCommentBody; accept: VoiciCommentAccept } | { ok: false } {
  if (!exactKeys(item, ["envelope", "accept"]) || !isObj(item.accept)) return { ok: false };
  const { signature, ...rest } = item.accept as Record<string, unknown>;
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

// ── the owner's own comment ────────────────────────────────────────────────

/**
 * The page owner commenting under their own post (§15.2 "The owner's comments"): no pseudonym, browser key or
 * accept, just the owner key's signature, which a reader checks under the page's ownerSignPub as it checks accepts.
 */
export interface VoiciOwnerComment {
  pageId: string;
  postId: string;
  msgId: string;
  text: string;
  sentAt: number;
}

export function canonicalVoiciOwnerComment(c: VoiciOwnerComment): Bytes {
  need(
    isLowerHex(c.pageId, 16) && isLowerHex(c.postId, 16) && isLowerHex(c.msgId, 16) && checkVoiciCommentText(c.text) === null && isTime(c.sentAt),
    TAG_VOICI_OWNER_COMMENT,
  );
  return enc([TAG_VOICI_OWNER_COMMENT, c.pageId, c.postId, c.msgId, sha256Hex(c.text), String(c.sentAt)].join("|"));
}

export function signVoiciOwnerComment(c: VoiciOwnerComment, ownerSignSeed: Bytes): string {
  return hex(ed.sign(canonicalVoiciOwnerComment(c), ownerSignSeed));
}

export function parseVoiciOwnerComment(v: unknown): VoiciOwnerComment | null {
  if (!exactKeys(v, ["pageId", "postId", "msgId", "text", "sentAt"])) return null;
  const c = v as unknown as VoiciOwnerComment;
  try {
    canonicalVoiciOwnerComment(c);
  } catch {
    return null;
  }
  return { pageId: c.pageId, postId: c.postId, msgId: c.msgId, text: c.text, sentAt: c.sentAt };
}

/** A stream item {owner, signature}: the owner's comment on (pageId, postId), signed by the page's current ownerSignPub. */
export function verifyVoiciOwnerComment(item: unknown, want: { pageId: string; postId: string; ownerSignPub: string }): { ok: true; comment: VoiciOwnerComment } | { ok: false } {
  if (!exactKeys(item, ["owner", "signature"]) || typeof item.signature !== "string") return { ok: false };
  const c = parseVoiciOwnerComment(item.owner);
  if (!c || c.pageId !== want.pageId || c.postId !== want.postId) return { ok: false };
  return ed25519VerifyHex(item.signature, canonicalVoiciOwnerComment(c), want.ownerSignPub) ? { ok: true, comment: c } : { ok: false };
}

/** One row a reader shows, from either kind of stream item; null when it doesn't verify. `owner` marks the page owner's. */
export interface VoiciStreamComment {
  msgId: string;
  from: string;
  text: string;
  sentAt: number;
  owner: boolean;
}

export function verifyVoiciStreamItem(item: unknown, want: { pageId: string; postId: string; ownerSignPub: string }): VoiciStreamComment | null {
  if (isObj(item) && "owner" in item) {
    const o = verifyVoiciOwnerComment(item, want);
    return o.ok ? { msgId: o.comment.msgId, from: want.ownerSignPub, text: o.comment.text, sentAt: o.comment.sentAt, owner: true } : null;
  }
  const v = verifyVoiciAcceptedComment(item, want);
  return v.ok ? { msgId: v.envelope.msgId, from: v.envelope.from, text: v.body.text, sentAt: v.envelope.sentAt, owner: false } : null;
}

// ── delete ─────────────────────────────────────────────────────────────────

export interface VoiciCommentDelete {
  pageId: string;
  postId: string;
  msgId: string;
  issuedAt: number;
}

export function canonicalVoiciCommentDelete(d: VoiciCommentDelete): Bytes {
  need(isLowerHex(d.pageId, 16) && isLowerHex(d.postId, 16) && isLowerHex(d.msgId, 16) && isTime(d.issuedAt), TAG_VOICI_COMMENT_DELETE);
  return enc([TAG_VOICI_COMMENT_DELETE, d.pageId, d.postId, d.msgId, String(d.issuedAt)].join("|"));
}

export function signVoiciCommentDelete(d: VoiciCommentDelete, ownerSignSeed: Bytes): string {
  return hex(ed.sign(canonicalVoiciCommentDelete(d), ownerSignSeed));
}

export function verifyVoiciCommentDelete(d: unknown, signature: unknown, ownerSignPub: string): VoiciCommentDelete | null {
  if (!exactKeys(d, ["pageId", "postId", "msgId", "issuedAt"]) || typeof signature !== "string") return null;
  const x = d as unknown as VoiciCommentDelete;
  try {
    return ed25519VerifyHex(signature, canonicalVoiciCommentDelete(x), ownerSignPub) ? { pageId: x.pageId, postId: x.postId, msgId: x.msgId, issuedAt: x.issuedAt } : null;
  } catch {
    return null;
  }
}

// ── follow ─────────────────────────────────────────────────────────────────

export interface VoiciCommentFollow {
  stream: string;
  op: "on" | "off";
  endpointHash: string;
  issuedAt: number;
}

export function canonicalVoiciCommentFollow(o: VoiciCommentFollow): Bytes {
  need(isLowerHex(o.stream, 32) && (o.op === "on" || o.op === "off") && isLowerHex(o.endpointHash, 32) && isTime(o.issuedAt), TAG_VOICI_COMMENT_FOLLOW);
  return enc([TAG_VOICI_COMMENT_FOLLOW, o.stream, o.op, o.endpointHash, String(o.issuedAt)].join("|"));
}

/** Deterministic P-256 (RFC 6979, low-S): tests; browsers sign with WebCrypto. */
export function signVoiciCommentFollowP256(o: VoiciCommentFollow, privateKey: Bytes): string {
  return hex(p256.sign(canonicalVoiciCommentFollow(o), privateKey, { lowS: true }));
}

export function verifyVoiciCommentFollow(o: VoiciCommentFollow, signature: string, delegatePub: string): boolean {
  try {
    return p256VerifyP1363(signature, canonicalVoiciCommentFollow(o), delegatePub);
  } catch {
    return false;
  }
}

// ── report ─────────────────────────────────────────────────────────────────

export interface VoiciCommentReport {
  kind: "comment";
  pageId: string;
  postId: string;
  msgId: string;
  reason: VoiciReportReason;
  note: string;
  issuedAt: number;
}

export function canonicalVoiciCommentReport(r: VoiciCommentReport): Bytes {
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

export function signVoiciCommentReportP256(r: VoiciCommentReport, privateKey: Bytes): string {
  return hex(p256.sign(canonicalVoiciCommentReport(r), privateKey, { lowS: true }));
}

/** The cred type a comment carries (the voici-message cred). */
export type VoiciCommentCred = VoiciMessageCred;
