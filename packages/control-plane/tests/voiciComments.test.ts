// voi.ci comments and reposts on `.com` (packages/control-plane/src/voiciComments.ts; docs/voici-and-messages.md §15):
// a publish keeps which posts take comments and what quotes name; a comment waits until an owner device accepts it
// under the page's key; readers check the accept; the owner deletes; a blocked commenter is answered as if it
// worked; a post Flagship took down closes its stream and refuses a publish that still holds it.
import { describe, expect, it } from "vitest";
import { InMemoryStorage, InMemoryVoiciCommentsStorage } from "@flagship/storage";
import {
  b64Encode,
  sha256Hex,
  signVoiciBlock,
  signVoiciCommentAccept,
  signVoiciCommentDelete,
  signVoiciCommentFollowP256,
  signVoiciOwnerComment,
  verifyVoiciStreamItem,
  signWebEnvelopeP256,
  verifyVoiciAcceptedComment,
  voiciCommentBodyBytes,
  voiciCommentStream,
  type VoiciPost,
  type WebEnvelope,
} from "@flagship/protocol";
import {
  handleVoiciBlock,
  handleVoiciCommentDelete,
  handleVoiciCommentFollow,
  handleVoiciCommentSend,
  handleVoiciCommentsAccept,
  handleVoiciCommentsRead,
  handleVoiciOwnerComment,
  handleVoiciGetPage,
  handleVoiciPieceUpload,
  handleVoiciPublish,
  sendVoiciCommentAlerts,
} from "../src/index.js";
import { adminPub, buildPage, caPub, fakeBucket, irkPub, ORIGIN, ownerSign, PAGE_ID, post, uploadHeaders, USER, visitor } from "./support/voiciFixture.js";

const T0 = 1_800_000_000_000;
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

async function world() {
  const storage = new InMemoryStorage();
  await storage.usernames.put({ username: USER, irkPubHex: irkPub, adminRootPubHex: adminPub, claimedAt: 1 });
  let now = T0;
  const comments = new InMemoryVoiciCommentsStorage();
  const bucket = fakeBucket();
  const pagesDeps = { voici: storage.voici, usernames: storage.usernames, bucket, comments, now: () => now };
  const open: VoiciPost = { ...post(1), comments: 1 };
  const closed = post(2);
  const quote: VoiciPost = { ...post(3), quote: { u: "carol", pageId: "aa".repeat(16), postId: "bb".repeat(16), chunk: 0, sha256: "cc".repeat(32) } };
  const publish = async (seq: number, posts: VoiciPost[][]) => {
    const page = buildPage({ seq, issuedAt: now, posts });
    for (const bytes of page.pieces.values()) await handleVoiciPieceUpload(pagesDeps, USER, uploadHeaders(bytes, now), bytes);
    return handleVoiciPublish(pagesDeps, USER, JSON.stringify(page.index));
  };
  expect((await publish(1, [[open, closed, quote]])).status).toBe(200);
  const pushes: string[] = [];
  const deps = {
    voici: storage.voici,
    comments,
    origin: ORIGIN,
    caKeys: () => [caPub],
    notifyOwner: async (u: string) => void pushes.push(u),
    now: () => now,
  };
  const readTokens = {
    secret: undefined,
    usernames: storage.usernames,
    identities: storage.deviceIdentities,
    servers: storage.servers,
    demoUsers: storage.demoUsers,
    nonces: { has: async () => false, put: async () => undefined },
  } as never;
  const follows: string[] = [];
  const owner = {
    voici: storage.voici,
    comments,
    readTokens,
    accepted: (u: string, stream: string) => sendVoiciCommentAlerts({ comments, send: async (s) => (follows.push(s), "sent" as const), now: () => now }, u, stream),
    now: () => now,
  };
  const v = visitor(T0);
  const comment = (text: string, postId = open.id, msgId = "c0".repeat(16), who = v): WebEnvelope =>
    signWebEnvelopeP256(
      { v: 1, kind: "voici-comment", audience: PAGE_ID, conv: voiciCommentStream(PAGE_ID, postId), from: who.pPub, msgId, seq: 1, sentAt: now, bodyB64: b64Encode(voiciCommentBodyBytes(text)), cred: who.cred },
      who.browserPriv,
    );
  const send = (env: WebEnvelope, postId = open.id) => handleVoiciCommentSend(deps, JSON.stringify({ postId, envelope: env }));
  return { storage, comments, deps, owner, v, comment, send, publish, open, closed, quote, pushes, follows, setNow: (t: number) => (now = t), bucket };
}

describe("voi.ci comments on .com", () => {
  it("a publish keeps which posts take comments and what a quote names", async () => {
    const w = await world();
    const rows = await w.comments.listPosts(PAGE_ID);
    expect(rows.map((r) => [r.postId, r.comments, r.refKind])).toEqual([
      [w.open.id, true, null],
      [w.closed.id, false, null],
      [w.quote.id, false, "quote"],
    ]);
    expect(await w.comments.quoteCount("aa".repeat(16), "bb".repeat(16))).toBe(1);
  });

  it("the owner's own comment: stored accepted, never pending, readers verify it under the page key", async () => {
    const w = await world();
    const c = { pageId: PAGE_ID, postId: w.open.id, msgId: "c5".repeat(16), text: "Thanks for reading!", sentAt: T0 };
    const sig = signVoiciOwnerComment(c, ownerSign.seed);
    expect((await handleVoiciOwnerComment(w.owner, USER, { owner: c, signature: sig })).body).toMatchObject({ ok: true, status: "accepted" });
    expect((await w.comments.listPending(PAGE_ID, 0, 10)).length).toBe(0);
    const read = await handleVoiciCommentsRead(w.deps, PAGE_ID, w.open.id, "");
    const items = (read.body as { items: unknown[] }).items;
    expect(items).toEqual([{ owner: c, signature: sig }]);
    expect(verifyVoiciStreamItem(items[0], { pageId: PAGE_ID, postId: w.open.id, ownerSignPub: hex(ownerSign.publicKey) })).toMatchObject({ owner: true, text: c.text });
    // Another key, a closed post, a stale time: refused.
    const other = { ...c, msgId: "c6".repeat(16) };
    expect((await handleVoiciOwnerComment(w.owner, USER, { owner: other, signature: signVoiciOwnerComment(other, w.v.pseud.seed) })).status).toBe(403);
    const shut = { ...c, msgId: "c7".repeat(16), postId: w.closed.id };
    expect((await handleVoiciOwnerComment(w.owner, USER, { owner: shut, signature: signVoiciOwnerComment(shut, ownerSign.seed) })).body).toMatchObject({ code: "comments-off" });
    const old = { ...c, msgId: "c8".repeat(16), sentAt: T0 - 3_600_000 };
    expect((await handleVoiciOwnerComment(w.owner, USER, { owner: old, signature: signVoiciOwnerComment(old, ownerSign.seed) })).body).toMatchObject({ code: "stale" });
    // The owner deletes it like any other.
    const del = { pageId: PAGE_ID, postId: w.open.id, msgId: c.msgId, issuedAt: T0 };
    expect((await handleVoiciCommentDelete(w.owner, USER, { del, signature: signVoiciCommentDelete(del, ownerSign.seed) })).status).toBe(200);
    expect(((await handleVoiciCommentsRead(w.deps, PAGE_ID, w.open.id, "")).body as { items: unknown[] }).items).toEqual([]);
  });

  it("pending until the owner accepts; readers verify the accept; one wake while comments wait", async () => {
    const w = await world();
    const env = w.comment("Nice post!");
    expect((await w.send(env)).body).toMatchObject({ ok: true, status: "pending" });
    expect((await w.send(w.comment("Again", w.open.id, "c1".repeat(16)))).status).toBe(200);
    expect(w.pushes).toEqual([USER]);
    let read = await handleVoiciCommentsRead(w.deps, PAGE_ID, w.open.id, "");
    expect((read.body as { items: unknown[] }).items).toEqual([]);
    const a = signVoiciCommentAccept(env, w.open.id, T0 + 1000, ownerSign.seed);
    const acc = await handleVoiciCommentsAccept(w.owner, USER, { items: [{ accept: a.accept, signature: a.signature }] });
    expect((acc.body as { results: unknown[] }).results).toEqual([{ msgId: env.msgId, status: "accepted" }]);
    read = await handleVoiciCommentsRead(w.deps, PAGE_ID, w.open.id, "");
    const body = read.body as { items: unknown[]; open: boolean; quotedBy: number };
    expect(body.open).toBe(true);
    expect(body.items).toHaveLength(1);
    expect(verifyVoiciAcceptedComment(body.items[0], { pageId: PAGE_ID, postId: w.open.id, ownerSignPub: hex(ownerSign.publicKey) }).ok).toBe(true);
    // An accept by any other key is refused.
    const forged = signVoiciCommentAccept(w.comment("Again", w.open.id, "c1".repeat(16)), w.open.id, T0, w.v.pseud.seed);
    expect((await handleVoiciCommentsAccept(w.owner, USER, { items: [{ accept: forged.accept, signature: forged.signature }] })).status).toBe(403);
  });

  it("refuses closed posts, unknown posts, stale and tampered comments", async () => {
    const w = await world();
    expect((await w.send(w.comment("Hi", w.closed.id), w.closed.id)).body).toMatchObject({ code: "comments-off" });
    expect((await w.send(w.comment("Hi", "ee".repeat(16)), "ee".repeat(16))).body).toMatchObject({ code: "no-post" });
    const env = w.comment("Hi");
    expect((await w.send({ ...env, bodyB64: b64Encode(voiciCommentBodyBytes("Changed")) })).body).toMatchObject({ code: "bad-signature" });
    w.setNow(T0 + 20 * 60_000);
    expect((await w.send(env)).body).toMatchObject({ code: "stale" });
  });

  it("a blocked commenter is answered as if it worked, and nothing is stored", async () => {
    const w = await world();
    const block = { pageId: PAGE_ID, pseudonymPub: w.v.pPub, op: "block" as const, issuedAt: T0 };
    const ownerDeps = { voici: w.storage.voici, readTokens: w.owner.readTokens, directory: {} as never, now: () => T0 };
    expect((await handleVoiciBlock(ownerDeps, USER, { block, signature: signVoiciBlock(block, ownerSign.seed) })).status).toBe(200);
    expect((await w.send(w.comment("Spam"))).body).toMatchObject({ ok: true, status: "pending" });
    expect(await w.comments.countPending(PAGE_ID)).toBe(0);
  });

  it("the owner deletes a comment for good; a replay can't bring it back", async () => {
    const w = await world();
    const env = w.comment("Hi");
    await w.send(env);
    const a = signVoiciCommentAccept(env, w.open.id, T0, ownerSign.seed);
    await handleVoiciCommentsAccept(w.owner, USER, { items: [{ accept: a.accept, signature: a.signature }] });
    const del = { pageId: PAGE_ID, postId: w.open.id, msgId: env.msgId, issuedAt: T0 };
    expect((await handleVoiciCommentDelete(w.owner, USER, { del, signature: signVoiciCommentDelete(del, w.v.pseud.seed) })).status).toBe(403);
    expect((await handleVoiciCommentDelete(w.owner, USER, { del, signature: signVoiciCommentDelete(del, ownerSign.seed) })).status).toBe(200);
    expect(((await handleVoiciCommentsRead(w.deps, PAGE_ID, w.open.id, "")).body as { items: unknown[] }).items).toEqual([]);
    await w.send(env);
    expect(await w.comments.countPending(PAGE_ID)).toBe(0);
  });

  it("follows: B-signed, pushed once an hour on accept", async () => {
    const w = await world();
    const endpoint = "https://fcm.googleapis.com/fcm/send/x1";
    const stream = voiciCommentStream(PAGE_ID, w.open.id);
    const order = { stream, op: "on" as const, endpointHash: sha256Hex(endpoint), issuedAt: T0 };
    const body = {
      stream,
      pageId: PAGE_ID,
      postId: w.open.id,
      op: "on",
      endpoint,
      issuedAt: T0,
      sig: signVoiciCommentFollowP256(order, w.v.browserPriv),
      cred: w.v.cred,
      subscription: { endpoint, keys: { p256dh: "BN" + "A".repeat(85), auth: "AAAAAAAAAAAAAAAAAAAAAA" } },
    };
    expect((await handleVoiciCommentFollow(w.deps, { ...body, sig: signVoiciCommentFollowP256({ ...order, op: "off" }, w.v.browserPriv) })).status).toBe(403);
    expect((await handleVoiciCommentFollow(w.deps, body)).body).toMatchObject({ follow: "on" });
    for (const id of ["c0", "c1"]) {
      const env = w.comment("Hi", w.open.id, id.repeat(16));
      await w.send(env);
      const a = signVoiciCommentAccept(env, w.open.id, T0, ownerSign.seed);
      await handleVoiciCommentsAccept(w.owner, USER, { items: [{ accept: a.accept, signature: a.signature }] });
    }
    expect(w.follows).toHaveLength(1);
  });

  it("a post Flagship took down: stream closed, hidden from the page answer, a publish holding it refused", async () => {
    const w = await world();
    await w.comments.setPostTakedown(PAGE_ID, w.open.id, "illegal", T0);
    expect((await handleVoiciCommentsRead(w.deps, PAGE_ID, w.open.id, "")).body).toMatchObject({ removed: true, items: [] });
    expect((await w.send(w.comment("Hi"))).body).toMatchObject({ code: "no-post" });
    const page = await handleVoiciGetPage({ voici: w.storage.voici, comments: w.comments, commentsOn: true }, USER);
    expect(page.body).toMatchObject({ removedPosts: [w.open.id], comments: true });
    w.setNow(T0 + 1000);
    const refused = await w.publish(2, [[w.open, w.closed]]);
    expect(refused.body).toMatchObject({ code: "post-taken-down", postId: w.open.id });
    expect((await w.publish(2, [[w.closed]])).status).toBe(200);
    expect((await w.comments.listPosts(PAGE_ID)).map((r) => r.postId)).toEqual([w.closed.id]);
  });
});
