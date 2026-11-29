/**
 * voi.ci comments over a real D1-over-sqlite binding (docs/voici-and-messages.md §15): the D1 storage's statements,
 * comment reports (anonymous and B-signed, kept beside the envelope, one open report per comment), the operator's
 * comment and post takedowns, and a ban from a comment report.
 */
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { D1VoiciCommentsStorage, type D1Database } from "@flagship/storage";
import { canonicalVoiciCommentReport, signVoiciCommentReportP256 } from "@flagship/protocol";
import { createSqliteD1 } from "../../../packages/storage/tests/support/sqliteD1.js";
import { FakeDeviceIntegrity } from "../src/deviceIntegrity.js";
import { handleVoiciAbuseRoute } from "../src/voiciAbuseRoutes.js";
import { isPseudonymBanned } from "../src/voiciAbuse.js";

const V = JSON.parse(readFileSync(new URL("../../../packages/protocol/test-vectors/voici-comments/vectors.json", import.meta.url), "utf8"));
const T0: number = V.t0;
const PAGE_ID: string = V.keys.pageId;
const POST_ID: string = V.keys.postId;
const ADMIN = "admin-secret-for-tests";

class FakeBucket {
  readonly objects = new Map<string, string>();
  async get(key: string) {
    const v = this.objects.get(key);
    return v === undefined ? null : { text: async () => v, arrayBuffer: async () => new TextEncoder().encode(v).buffer };
  }
  async put(key: string, v: string) {
    this.objects.set(key, v);
  }
  async delete(keys: string | string[]) {
    for (const k of Array.isArray(keys) ? keys : [keys]) this.objects.delete(k);
  }
  async list() {
    return { objects: [], truncated: false };
  }
}

async function world() {
  const db = createSqliteD1() as unknown as D1Database;
  await db
    .prepare(
      "INSERT INTO voici_pages (username, page_id, seq, issued_at, accepts_messages, inbox_epoch, owner_sign_pub, index_json, published_at) VALUES ('alice', ?1, 7, 1, 1, 1, ?2, '{}', 1)",
    )
    .bind(PAGE_ID, V.keys.ownerSignPub)
    .run();
  const store = new D1VoiciCommentsStorage(db);
  const bucket = new FakeBucket();
  const purged: string[] = [];
  const fetchFn = (async (_url: string, init: RequestInit) => {
    purged.push(...(JSON.parse(String(init.body)) as { files: string[] }).files);
    return Response.json({ success: true });
  }) as unknown as typeof fetch;
  const env = { DB: db, VOICI: bucket, VOICI_ENABLED: "on", FLAGSHIP_ADMIN_SECRET: ADMIN, CLOUDFLARE_PURGE_TOKEN: "t", VOICI_FILES_ZONE_ID: "zone-1" };
  const call = async (method: string, path: string, body?: unknown, headers: Record<string, string> = {}) => {
    const res = await handleVoiciAbuseRoute(
      new Request(`https://flagshipserver.com${path}`, { method, headers: { "content-type": "application/json", ...headers }, ...(body !== undefined ? { body: JSON.stringify(body) } : {}) }),
      env as never,
      undefined,
      { now: () => T0 + 7_000, integrity: new FakeDeviceIntegrity(), fetchFn, abuseKeys: [] },
    );
    const text = await res.text();
    return { status: res.status, body: text ? (JSON.parse(text) as Record<string, any>) : null };
  };
  const admin = (method: string, sub: string, body?: unknown) => call(method, `/api/admin/voici/${sub}`, body, { "x-admin-secret": ADMIN });
  return { db, store, bucket, purged, call, admin };
}

describe("voi.ci comments on D1", () => {
  it("the storage's statements: posts, quotes, comments, follows", async () => {
    const { store, db } = await world();
    await store.replaceChunkPosts(PAGE_ID, 0, "aa".repeat(32), [
      { postId: POST_ID, comments: true, refKind: null, refPage: null, refPost: null },
      { postId: "9e".repeat(16), comments: false, refKind: "quote", refPage: "bb".repeat(16), refPost: "cc".repeat(16) },
    ]);
    await store.replaceChunkPosts(PAGE_ID, 1, "ab".repeat(32), [{ postId: "9e".repeat(16), comments: false, refKind: "quote", refPage: "bb".repeat(16), refPost: "cc".repeat(16) }]);
    expect((await store.listPosts(PAGE_ID)).map((p) => [p.postId, p.chunk])).toEqual([
      [POST_ID, 0],
      ["9e".repeat(16), 1],
    ]);
    expect(await store.quoteCount("bb".repeat(16), "cc".repeat(16))).toBe(1);
    expect(await store.quoteCounts("bb".repeat(16))).toEqual({ ["cc".repeat(16)]: 1 });
    // The quoted page renamed: its pageId is the same, so the quoting page's refNames name it as it is now.
    expect(await store.refPageNames(PAGE_ID)).toEqual({});
    await db
      .prepare(
        "INSERT INTO voici_pages (username, page_id, seq, issued_at, accepts_messages, inbox_epoch, owner_sign_pub, index_json, published_at) VALUES ('carol-new', ?1, 2, 1, 1, 1, ?2, '{}', 1)",
      )
      .bind("bb".repeat(16), V.keys.ownerSignPub)
      .run();
    expect(await store.refPageNames(PAGE_ID)).toEqual({ ["bb".repeat(16)]: "carol-new" });
    await db.prepare("UPDATE voici_pages SET taken_down_at = 5 WHERE page_id = ?1").bind("bb".repeat(16)).run();
    expect(await store.refPageNames(PAGE_ID)).toEqual({});
    await store.setPostTakedown(PAGE_ID, "9e".repeat(16), "spam", T0);
    expect(await store.quoteCount("bb".repeat(16), "cc".repeat(16))).toBe(0);
    await store.dropChunksFrom(PAGE_ID, 1);
    expect((await store.listPosts(PAGE_ID)).map((p) => p.postId)).toEqual([POST_ID]);

    const env = V.comment.envelope;
    expect(await store.insertComment({ pageId: PAGE_ID, postId: POST_ID, msgId: env.msgId, fromPub: env.from, envelopeJson: JSON.stringify(env), storedAt: T0 })).toBe(true);
    expect(await store.insertComment({ pageId: PAGE_ID, postId: POST_ID, msgId: env.msgId, fromPub: env.from, envelopeJson: "{}", storedAt: T0 })).toBe(false);
    expect(await store.countByAuthor(PAGE_ID, POST_ID, env.from, T0 - 1)).toBe(1);
    expect((await store.listPending(PAGE_ID, 0, 10)).map((c) => c.msgId)).toEqual([env.msgId]);
    expect(await store.acceptComment(PAGE_ID, env.msgId, "{}", T0)).toBe(true);
    expect(await store.acceptComment(PAGE_ID, env.msgId, "{}", T0)).toBe(false);
    expect((await store.listAccepted(PAGE_ID, POST_ID, 0, 10)).length).toBe(1);
    expect(await store.setCommentStatus(PAGE_ID, env.msgId, "taken-down")).toBe(true);
    expect(await store.setCommentStatus(PAGE_ID, env.msgId, "accepted")).toBe(true);
    expect(await store.setCommentStatus(PAGE_ID, env.msgId, "deleted")).toBe(true);
    expect((await store.getComment(PAGE_ID, env.msgId))?.envelopeJson).toBeNull();

    const f = { stream: "aa".repeat(32), endpointHash: "bb".repeat(32), pageId: PAGE_ID, delegatePub: V.keys.browserPub, subscription: "{}", createdAt: T0, expiresAt: T0 + 1000 };
    await store.putFollow(f, 500);
    await store.putFollow({ ...f, endpointHash: "cc".repeat(32) }, 500);
    expect(await store.countFollowsOf(V.keys.browserPub, T0)).toBe(2);
    expect(await store.claimFollowPush(f.stream, T0 + 1, T0 - 3_600_000)).toHaveLength(2);
    expect(await store.claimFollowPush(f.stream, T0 + 2, T0 - 3_600_000)).toHaveLength(0);
    expect(await store.deleteExpiredFollows(T0 + 5000, 10)).toBe(2);
  });

  it("comment reports: anonymous or B-signed, one open report per comment, banned from the report", async () => {
    const w = await world();
    const env = V.comment.envelope;
    await w.store.insertComment({ pageId: PAGE_ID, postId: POST_ID, msgId: env.msgId, fromPub: env.from, envelopeJson: JSON.stringify(env), storedAt: T0 });
    const anon = await w.call("POST", "/api/voici/reports", { ...V.report.report, signer: null });
    expect(anon.status).toBe(200);
    expect((await w.call("POST", "/api/voici/reports", { ...V.report.report, signer: null })).body!.reportId).toBe(anon.body!.reportId);
    const cred = env.cred;
    expect(canonicalVoiciCommentReport(V.report.report)).toBeTruthy();
    const badSig = { delegation: cred.delegation, delegationSig: cred.delegationSig, sig: signVoiciCommentReportP256({ ...V.report.report, reason: "spam" }, Buffer.from(V.keys.browserPriv, "hex")) };
    expect((await w.call("POST", "/api/voici/reports", { ...V.report.report, signer: badSig })).body!.code).toBe("bad-signature");
    expect((await w.call("POST", "/api/voici/reports", { ...V.report.report, msgId: "c9".repeat(16), signer: null })).status).toBe(404);
    const list = await w.admin("GET", "reports");
    expect(list.body!.reports).toEqual([expect.objectContaining({ kind: "comment", pageId: PAGE_ID, postId: POST_ID, msgId: env.msgId, abuseEpoch: 3 })]);
    const shown = await w.admin("GET", `reports/${anon.body!.reportId}`);
    expect(shown.body!.report.text).toBe(V.comment.text);
    expect((await w.admin("POST", "ban", { username: "bob", reportId: anon.body!.reportId, reason: "harassment" })).status).toBe(200);
    expect(await isPseudonymBanned(w.db, env.from)).toBe(true);
  });

  it("takedowns: a comment leaves every stream; a post's chunk leaves R2 and the cache", async () => {
    const w = await world();
    const env = V.comment.envelope;
    await w.store.insertComment({ pageId: PAGE_ID, postId: POST_ID, msgId: env.msgId, fromPub: env.from, envelopeJson: JSON.stringify(env), storedAt: T0 });
    await w.store.acceptComment(PAGE_ID, env.msgId, "{}", T0);
    expect((await w.admin("POST", "takedown-comment", { pageId: PAGE_ID, msgId: env.msgId, reason: "harassment" })).status).toBe(200);
    expect(await w.store.listAccepted(PAGE_ID, POST_ID, 0, 10)).toEqual([]);
    expect((await w.admin("POST", "restore-comment", { pageId: PAGE_ID, msgId: env.msgId })).status).toBe(200);
    expect((await w.store.listAccepted(PAGE_ID, POST_ID, 0, 10)).length).toBe(1);

    const sha = "ad".repeat(32);
    await w.store.replaceChunkPosts(PAGE_ID, 0, sha, [{ postId: POST_ID, comments: true, refKind: null, refPage: null, refPost: null }]);
    w.bucket.objects.set(`v1/p/${PAGE_ID}/${sha}`, "chunk");
    const t = await w.admin("POST", "takedown-post", { username: "alice", postId: POST_ID, reason: "illegal" });
    expect(t.body).toMatchObject({ ok: true, chunkRemoved: true, purged: true });
    expect(w.bucket.objects.has(`v1/p/${PAGE_ID}/${sha}`)).toBe(false);
    expect(w.purged).toEqual([`https://files.voi.ci/v1/p/${PAGE_ID}/${sha}`]);
    expect(await w.store.listPostTakedowns(PAGE_ID)).toEqual([POST_ID]);
    expect((await w.admin("POST", "restore-post", { username: "alice", postId: POST_ID })).status).toBe(200);
    expect(await w.store.listPostTakedowns(PAGE_ID)).toEqual([]);
  });
});
