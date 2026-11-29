#!/usr/bin/env -S npx tsx
/**
 * Writes the shared vectors for voi.ci comments and reposts (docs/voici-and-messages.md §15) from
 * packages/protocol/src (voiciComments.ts, the post fields in voiciPage.ts):
 *
 *   packages/protocol/test-vectors/voici-comments/vectors.json
 *
 *   npx tsx tools/voici-comments-vectors.ts          write
 *   npx tsx tools/voici-comments-vectors.ts --check  fail when the file is stale
 *
 * The keys are the Messages vectors' (tools/voici-vectors.ts), so a port can reuse its fixtures. Every case carries
 * the expected answer and the generator stops when the TypeScript answer differs. P-256 signatures are RFC 6979 here:
 * ports verify them rather than reproduce them.
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { p256 } from "@noble/curves/nist.js";
import * as P from "../packages/protocol/src/index.js";

const ROOT = resolve(import.meta.dirname, "..");
const OUT = resolve(ROOT, "packages/protocol/test-vectors/voici-comments/vectors.json");

const H = (b: Uint8Array) => Buffer.from(b).toString("hex");
const fill = (n: number, v: number) => new Uint8Array(n).fill(v);
const T0 = 1_800_000_000_000;
const DAY = 86_400_000;
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;
function want<T>(name: string, got: T, expected: T): T {
  if (JSON.stringify(got) !== JSON.stringify(expected)) throw new Error(`${name}: got ${JSON.stringify(got)}, want ${JSON.stringify(expected)}`);
  return got;
}
const code = (r: { ok: boolean; code?: string }) => (r.ok ? "ok" : r.code!);

const ownerUmk = { seed: fill(32, 0x11) };
const visitorUmk = { seed: fill(32, 0x22) };
const caSeed = fill(32, 0x44);
const caPub = H(P.ed.getPublicKey(caSeed));
const abuseSeed = fill(32, 0x55);
const abusePub = P.hybridSealKeygen(abuseSeed).publicKey;
const browserPriv = fill(32, 0x66);
const browserPub = H(p256.getPublicKey(browserPriv, false));
const otherBrowserPriv = fill(32, 0x67);
const VISITOR = "bob";
const PAGE_ID = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
const OTHER_PAGE = "aa".repeat(16);
const POST_ID = "9c".repeat(16);
const OTHER_POST = "9d".repeat(16);
const EPOCH = 1;
const ORIGIN = P.VOICI_WEB_ORIGIN;

const ownerSign = P.deriveVoiciOwnerSignKey(ownerUmk, PAGE_ID, EPOCH);
const OWNER_SIGN_PUB = H(ownerSign.publicKey);
const msecret = P.deriveMessagesSecret(visitorUmk);
const pseud = P.deriveMessagesPseudonymKey(msecret, PAGE_ID);
const thread = P.deriveMessagesThreadKey(msecret, PAGE_ID);
const PPUB = H(pseud.publicKey);
const TPUB = H(thread.publicKey);
const STREAM = P.voiciCommentStream(PAGE_ID, POST_ID);

// ── posts (§15.1) ──────────────────────────────────────────────────────────

const ref = { u: "carol", pageId: OTHER_PAGE, postId: OTHER_POST, chunk: 3, sha256: "ab".repeat(32) };
const basePost = { id: POST_ID, createdAt: T0, editedAt: null, text: "Hello", links: [] };
const postCases = (
  [
    ["plain post", basePost, true],
    ["comments open", { ...basePost, comments: 1 }, true],
    ["comments 0 is refused", { ...basePost, comments: 0 }, false],
    ["comments true is refused", { ...basePost, comments: true }, false],
    ["quote with comments", { ...basePost, comments: 1, quote: ref }, true],
    ["plain repost", { ...basePost, text: "", repost: ref }, true],
    ["repost with text", { ...basePost, repost: ref }, false],
    ["repost with comments", { ...basePost, text: "", comments: 1, repost: ref }, false],
    ["repost with a link", { ...basePost, text: "", links: [{ url: "https://example.com/", card: null }], repost: ref }, false],
    ["repost and quote", { ...basePost, quote: ref, repost: ref }, false],
    ["quote with empty text", { ...basePost, text: "", quote: ref }, false],
    ["ref with an extra key", { ...basePost, quote: { ...ref, x: 1 } }, false],
    ["ref username uppercase", { ...basePost, quote: { ...ref, u: "Carol" } }, false],
    ["ref chunk negative", { ...basePost, quote: { ...ref, chunk: -1 } }, false],
    ["ref short hash", { ...basePost, quote: { ...ref, sha256: "ab" } }, false],
    ["unknown key", { ...basePost, likes: 1 }, false],
  ] as [string, unknown, boolean][]
).map(([name, post, ok]) => {
  const got = P.parseVoiciPost(post);
  want(`post ${name}`, got !== null, ok);
  return { name, post, ok, parsed: got };
});

// ── a comment ──────────────────────────────────────────────────────────────

const attTagPlain = { v: 1 as const, username: VISITOR, accountCreatedAt: T0 - 100 * DAY, issuedAt: T0 - 60_000 };
const abuseTag = P.sealVoiciAbuseTag(abusePub, PPUB, attTagPlain, fill(64, 0x5a));
const att = P.signMessagesKeyAttestation({ pseudonymPub: PPUB, abuseEpoch: 3, issuedAt: T0 - 60_000, expiresAt: T0 - 60_000 + P.MESSAGES_ATTESTATION_TTL_MS }, abuseTag, caSeed);
const delegation: P.WebDelegation = {
  scope: "voici-messages",
  origin: ORIGIN,
  audience: PAGE_ID,
  principalPub: PPUB,
  delegateAlg: "p256",
  delegatePub: browserPub,
  issuedAt: T0 - 60_000,
  expiresAt: T0 + 29 * DAY,
  nonce: "5e".repeat(16),
};
const delegationSig = P.signWebDelegation(delegation, pseud.seed);
const threadStmt = { pageId: PAGE_ID, pseudonymPub: PPUB, threadPub: TPUB, issuedAt: T0 - 60_000 };
const threadSig = P.signVoiciThreadStatement(threadStmt, pseud.seed);
const cred = { attestation: att, delegation, delegationSig, threadStmt, threadSig };
const MSG_ID = "c0".repeat(16);
const TEXT = "Great post, thank you! café";
const bodyB64 = P.b64Encode(P.voiciCommentBodyBytes(TEXT));
const unsigned = { v: 1 as const, kind: "voici-comment", audience: PAGE_ID, conv: STREAM, from: PPUB, msgId: MSG_ID, seq: 1, sentAt: T0, bodyB64, cred };
const comment = P.signWebEnvelopeP256(unsigned, browserPriv);
const T = (m: (e: Record<string, unknown>) => void, signer: Uint8Array | null = browserPriv) => {
  const e = clone(unsigned) as unknown as Record<string, unknown>;
  m(e);
  if (signer) return P.signWebEnvelopeP256(e as never, signer);
  return { ...e, sigAlg: "p256", sig: comment.sig };
};
const b64 = (s: string) => P.b64Encode(new TextEncoder().encode(s));

interface CtxJson {
  pageId: string;
  postId: string;
  origin: string;
  caKeys: string[];
  now: number;
  fresh?: boolean;
  blocked?: string[];
  revoked?: string[];
  rateLimited?: boolean;
}
const ctx: CtxJson = { pageId: PAGE_ID, postId: POST_ID, origin: ORIGIN, caKeys: [caPub], now: T0 + 30_000, fresh: true };
const toCtx = (c: CtxJson): P.VoiciCommentCheckContext => ({
  ...c,
  blocked: c.blocked ? new Set(c.blocked) : undefined,
  revoked: c.revoked ? new Set(c.revoked) : undefined,
  rateLimit: c.rateLimited ? () => "rate-limited" : undefined,
});
const commentChecks = (
  [
    ["valid", comment, ctx, "ok"],
    ["valid, owner device at sentAt", comment, { ...ctx, now: T0, fresh: false }, "ok"],
    ["days later, not fresh", comment, { ...ctx, now: T0 + 2 * DAY, fresh: false }, "ok"],
    ["days later, fresh wanted", comment, { ...ctx, now: T0 + 2 * DAY }, "stale"],
    ["another post", comment, { ...ctx, postId: OTHER_POST }, "wrong-conv"],
    ["another page", comment, { ...ctx, pageId: OTHER_PAGE }, "wrong-audience"],
    ["blocked", comment, { ...ctx, blocked: [PPUB] }, "blocked"],
    ["revoked browser", comment, { ...ctx, revoked: [browserPub] }, "revoked"],
    ["rate limited", comment, { ...ctx, rateLimited: true }, "rate-limited"],
    ["unknown CA", comment, { ...ctx, caKeys: [OWNER_SIGN_PUB] }, "bad-attestation"],
    ["gym origin wanted", comment, { ...ctx, origin: P.VOICI_WEB_ORIGIN_GYM }, "bad-delegation"],
    ["text changed", T((e) => (e.bodyB64 = P.b64Encode(P.voiciCommentBodyBytes("Changed"))), null), ctx, "bad-signature"],
    ["signed by another browser", T(() => {}, otherBrowserPriv), ctx, "bad-signature"],
    ["kind voici-message", T((e) => (e.kind = "voici-message")), ctx, "wrong-kind"],
    ["seq 2", T((e) => (e.seq = 2)), ctx, "malformed"],
    ["empty text", T((e) => (e.bodyB64 = b64('{"text":"","v":1}'))), ctx, "malformed"],
    ["text 1001 chars", T((e) => (e.bodyB64 = b64(P.canonicalJson({ v: 1, text: "a".repeat(1001) })))), ctx, "malformed"],
    ["text 1000 chars", T((e) => (e.bodyB64 = b64(P.canonicalJson({ v: 1, text: "a".repeat(1000) })))), ctx, "ok"],
    ["body not canonical", T((e) => (e.bodyB64 = b64('{"v":1,"text":"Hi"}'))), ctx, "malformed"],
    ["body with replyTo", T((e) => (e.bodyB64 = b64(P.canonicalJson({ v: 1, text: "Hi", replyTo: null })))), ctx, "malformed"],
    ["cred without thread statement", T((e) => delete (e.cred as Record<string, unknown>).threadStmt), ctx, "malformed"],
  ] as [string, unknown, CtxJson, string][]
).map(([name, envelope, c, expected]) => ({ name, envelope, ctx: c, expected: want(`comment ${name}`, code(P.checkVoiciComment(envelope, toCtx(c))), expected) }));

// ── accept, and what a reader checks ───────────────────────────────────────

const ACCEPTED_AT = T0 + 60_000;
const signed = P.signVoiciCommentAccept(comment, POST_ID, ACCEPTED_AT, ownerSign.seed);
const item = { envelope: comment, accept: { ...signed.accept, signature: signed.signature } };
const otherSign = P.deriveVoiciOwnerSignKey(ownerUmk, PAGE_ID, 2);
const I = (m: (i: { envelope: Record<string, unknown>; accept: Record<string, unknown> }) => void) => {
  const i = clone(item) as unknown as { envelope: Record<string, unknown>; accept: Record<string, unknown> };
  m(i);
  return i;
};
const readWant = { pageId: PAGE_ID, postId: POST_ID, ownerSignPub: OWNER_SIGN_PUB };
const readerChecks = (
  [
    ["valid", item, readWant, true],
    ["another post", item, { ...readWant, postId: OTHER_POST }, false],
    ["another owner key", item, { ...readWant, ownerSignPub: H(otherSign.publicKey) }, false],
    ["accept for another envelope hash", I((i) => (i.accept.envHash = "00".repeat(32))), readWant, false],
    ["envelope text swapped", I((i) => (i.envelope.bodyB64 = P.b64Encode(P.voiciCommentBodyBytes("Swapped")))), readWant, false],
    ["accept signed by the pseudonym", I((i) => (i.accept.signature = H(P.ed.sign(P.canonicalVoiciCommentAccept(signed.accept), pseud.seed)))), readWant, false],
    ["delegation signature broken", I((i) => ((i.envelope.cred as Record<string, unknown>).delegationSig = "00".repeat(64))), readWant, false],
    ["extra key", I((i) => ((i as unknown as Record<string, unknown>).x = 1)), readWant, false],
  ] as [string, unknown, typeof readWant, boolean][]
).map(([name, it, w, ok]) => ({ name, item: it, want: w, ok: want(`reader ${name}`, P.verifyVoiciAcceptedComment(it, w).ok, ok) }));

// ── the owner's own comment ────────────────────────────────────────────────

const ownerComment = { pageId: PAGE_ID, postId: POST_ID, msgId: "c2".repeat(16), text: "Thanks, everyone! café", sentAt: T0 + 90_000 };
const ownerSig = P.signVoiciOwnerComment(ownerComment, ownerSign.seed);
const ownerItem = { owner: ownerComment, signature: ownerSig };
const O = (m: (i: { owner: Record<string, unknown>; signature: string } & Record<string, unknown>) => void) => {
  const i = clone(ownerItem) as unknown as { owner: Record<string, unknown>; signature: string } & Record<string, unknown>;
  m(i);
  return i;
};
const ownerChecks = (
  [
    ["valid", ownerItem, readWant, true],
    ["another post", ownerItem, { ...readWant, postId: OTHER_POST }, false],
    ["another owner key", ownerItem, { ...readWant, ownerSignPub: H(otherSign.publicKey) }, false],
    ["text changed", O((i) => (i.owner.text = "Changed")), readWant, false],
    ["signed by the pseudonym", O((i) => (i.signature = P.signVoiciOwnerComment(ownerComment, pseud.seed))), readWant, false],
    ["empty text", O((i) => (i.owner.text = "")), readWant, false],
    ["text 1001 chars", O((i) => (i.owner.text = "a".repeat(1001))), readWant, false],
    ["extra key in owner", O((i) => (i.owner.x = 1)), readWant, false],
    ["extra key", O((i) => (i.x = 1)), readWant, false],
  ] as [string, unknown, typeof readWant, boolean][]
).map(([name, it, w, ok]) => ({ name, item: it, want: w, ok: want(`owner ${name}`, P.verifyVoiciOwnerComment(it, w).ok, ok) }));
want("stream item, owner", P.verifyVoiciStreamItem(ownerItem, readWant)?.owner, true);
want("stream item, visitor", P.verifyVoiciStreamItem(item, readWant)?.owner, false);

// ── delete, follow, report ─────────────────────────────────────────────────

const del = { pageId: PAGE_ID, postId: POST_ID, msgId: MSG_ID, issuedAt: T0 + 120_000 };
const delSig = P.signVoiciCommentDelete(del, ownerSign.seed);
want("delete verifies", P.verifyVoiciCommentDelete(del, delSig, OWNER_SIGN_PUB) !== null, true);
const deleteChecks = (
  [
    ["valid", del, delSig, OWNER_SIGN_PUB, true],
    ["another comment", { ...del, msgId: "c1".repeat(16) }, delSig, OWNER_SIGN_PUB, false],
    ["by the pseudonym", del, P.signVoiciCommentDelete(del, pseud.seed), OWNER_SIGN_PUB, false],
    ["extra key", { ...del, x: 1 }, delSig, OWNER_SIGN_PUB, false],
  ] as [string, unknown, string, string, boolean][]
).map(([name, d, sig, pub, ok]) => ({ name, del: d, signature: sig, ownerSignPub: pub, ok: want(`delete ${name}`, P.verifyVoiciCommentDelete(d, sig, pub) !== null, ok) }));

const endpoint = "https://fcm.googleapis.com/fcm/send/abc123";
const follow = { stream: STREAM, op: "on" as const, endpointHash: P.sha256Hex(endpoint), issuedAt: T0 + 5_000 };
const followSig = P.signVoiciCommentFollowP256(follow, browserPriv);
want("follow verifies", P.verifyVoiciCommentFollow(follow, followSig, browserPub), true);
want("follow off fails", P.verifyVoiciCommentFollow({ ...follow, op: "off" }, followSig, browserPub), false);

const report = { kind: "comment" as const, pageId: PAGE_ID, postId: POST_ID, msgId: MSG_ID, reason: "harassment" as const, note: "Rude.", issuedAt: T0 + 7_000 };
const reportSig = P.signVoiciCommentReportP256(report, browserPriv);

const textCases = (
  [
    ["Hi", null],
    ["", "too-short"],
    ["a".repeat(1000), null],
    ["a".repeat(1001), "too-long"],
    ["😀".repeat(1000), null],
    ["line\nbreak", null],
    ["tab\tx", "control"],
    ["rtl ‮evil", "bidi"],
  ] as [string, string | null][]
).map(([text, expected]) => ({ text, expected: want(`text ${JSON.stringify(text).slice(0, 20)}`, P.checkVoiciCommentText(text), expected) }));

const doc = {
  description:
    "voi.ci comments and reposts vectors (docs/voici-and-messages.md §15), produced by packages/protocol/src. Generated by tools/voici-comments-vectors.ts; do not edit. Keys are the Messages vectors' (test-only). P-256 signatures are RFC 6979 here: ports verify them. posts: parseVoiciPost(post) is non-null iff ok, and equals parsed. commentChecks: checkVoiciComment(envelope, ctx) == expected; ctx.blocked/revoked are sets, rateLimited: true means the rate hook refuses, fresh: true refuses a sentAt more than 10 minutes from now. readerChecks: verifyVoiciAcceptedComment(item, want).ok == ok. ownerComment: the page owner's own comment, canonical bytes signed Ed25519 by ownerSignSeed (deterministic); ownerChecks: verifyVoiciOwnerComment(item, want).ok == ok.",
  t0: T0,
  keys: {
    pageId: PAGE_ID,
    postId: POST_ID,
    ownerSignSeed: H(ownerSign.seed),
    ownerSignPub: OWNER_SIGN_PUB,
    pseudonymPub: PPUB,
    browserPriv: H(browserPriv),
    browserPub,
    caPub,
    origin: ORIGIN,
  },
  constants: { maxChars: P.VOICI_COMMENT_MAX_CHARS, maxBodyBytes: P.VOICI_COMMENT_MAX_BODY_BYTES, kind: P.VOICI_COMMENT_KIND },
  streams: [
    { pageId: PAGE_ID, postId: POST_ID, stream: STREAM },
    { pageId: OTHER_PAGE, postId: OTHER_POST, stream: P.voiciCommentStream(OTHER_PAGE, OTHER_POST) },
  ],
  text: textCases,
  posts: postCases,
  comment: { text: TEXT, bodyB64, envelope: comment, hash: P.voiciCommentHash(comment) },
  commentChecks,
  accept: {
    accept: signed.accept,
    canonical: new TextDecoder().decode(P.canonicalVoiciCommentAccept(signed.accept)),
    signature: signed.signature,
    item,
  },
  readerChecks,
  ownerComment: { comment: ownerComment, canonical: new TextDecoder().decode(P.canonicalVoiciOwnerComment(ownerComment)), signature: ownerSig, item: ownerItem },
  ownerChecks,
  delete: { del, canonical: new TextDecoder().decode(P.canonicalVoiciCommentDelete(del)), signature: delSig },
  deleteChecks,
  follow: { follow, endpoint, canonical: new TextDecoder().decode(P.canonicalVoiciCommentFollow(follow)), signature: followSig },
  report: { report, canonical: new TextDecoder().decode(P.canonicalVoiciCommentReport(report)), signature: reportSig },
};

const text = JSON.stringify(doc, null, 2) + "\n";
if (process.argv.includes("--check")) {
  let cur = "";
  try {
    cur = readFileSync(OUT, "utf8");
  } catch {
    /* missing */
  }
  if (cur !== text) {
    console.error(`${OUT} is stale; run npx tsx tools/voici-comments-vectors.ts`);
    process.exit(1);
  }
  console.log("voici comments vectors up to date");
} else {
  mkdirSync(dirname(OUT), { recursive: true });
  writeFileSync(OUT, text);
  console.log(`wrote ${OUT} (${text.length} bytes)`);
}
