/**
 * voi.ci comments and reposts (docs/voici-and-messages.md §15, migration 0170): the posts `.com` holds (whether each
 * takes comments, what a repost or quote names), the comment streams (pending until an owner device accepts), post
 * takedowns, comment follows per browser key, and comment reports. No account is named anywhere but the page owner's
 * username on a report.
 */
import type { D1Database } from "./d1.js";

export interface VoiciPostRow {
  pageId: string;
  postId: string;
  chunk: number;
  chunkSha: string;
  comments: boolean;
  refKind: "repost" | "quote" | null;
  refPage: string | null;
  refPost: string | null;
}

export type VoiciCommentStatus = "pending" | "accepted" | "deleted" | "taken-down";

export interface VoiciCommentRecord {
  id: number;
  pageId: string;
  postId: string;
  msgId: string;
  fromPub: string;
  envelopeJson: string | null;
  acceptJson: string | null;
  status: VoiciCommentStatus;
  storedAt: number;
  acceptedAt: number | null;
}

export interface VoiciCommentFollowRecord {
  stream: string;
  endpointHash: string;
  pageId: string;
  delegatePub: string;
  subscription: string;
  createdAt: number;
  expiresAt: number;
}

export interface VoiciCommentReportRecord {
  id: string;
  username: string;
  pageId: string;
  postId: string;
  msgId: string;
  pseudonymPub: string;
  reason: string;
  note: string | null;
  envelopeJson: string;
  signed: boolean;
  status: string;
  createdAt: number;
  resolvedAt: number | null;
}

export interface VoiciCommentsStorage {
  /** The rows of every held chunk of a page. */
  listPosts(pageId: string): Promise<VoiciPostRow[]>;
  getPost(pageId: string, postId: string): Promise<VoiciPostRow | null>;
  /** Replaces chunk `chunk`'s rows (a post that moved chunks moves with it). */
  replaceChunkPosts(pageId: string, chunk: number, chunkSha: string, posts: Omit<VoiciPostRow, "pageId" | "chunk" | "chunkSha">[]): Promise<void>;
  /** Drops chunks >= `fromChunk` (the page got shorter). */
  dropChunksFrom(pageId: string, fromChunk: number): Promise<void>;
  /** Live quote posts naming (pageId, postId), on pages neither removed nor taken down. */
  quoteCount(pageId: string, postId: string): Promise<number>;
  /** quoteCount for every post of a page that has a live quote: postId → count (§15.5). */
  quoteCounts(pageId: string): Promise<Record<string, number>>;
  /**
   * The current username of every live page a repost or quote on this page names (§15.1 "After a rename"): pageId →
   * username. A pageId is the page's for life, so a reference follows its original through a rename.
   */
  refPageNames(pageId: string): Promise<Record<string, string>>;
  setPostTakedown(pageId: string, postId: string, reason: string | null, at: number): Promise<void>;
  listPostTakedowns(pageId: string): Promise<string[]>;

  /** A new pending comment; false when (pageId, msgId) exists in any state. */
  insertComment(rec: Omit<VoiciCommentRecord, "id" | "acceptJson" | "status" | "acceptedAt">): Promise<boolean>;
  /** The page owner's own comment (§15.2), accepted as it is stored; false when (pageId, msgId) exists. */
  insertAcceptedComment(rec: Omit<VoiciCommentRecord, "id" | "acceptJson" | "status" | "acceptedAt">, acceptJson: string): Promise<boolean>;
  getComment(pageId: string, msgId: string): Promise<VoiciCommentRecord | null>;
  countPending(pageId: string): Promise<number>;
  /** Comments one author stored on one post since `since` (every state but taken down). */
  countByAuthor(pageId: string, postId: string, fromPub: string, since: number): Promise<number>;
  listPending(pageId: string, sinceId: number, limit: number): Promise<VoiciCommentRecord[]>;
  listAccepted(pageId: string, postId: string, sinceId: number, limit: number): Promise<VoiciCommentRecord[]>;
  /** pending → accepted; false when it isn't pending. */
  acceptComment(pageId: string, msgId: string, acceptJson: string, at: number): Promise<boolean>;
  /** → deleted / taken-down / (restore) accepted|pending; the envelope is dropped on delete only. */
  setCommentStatus(pageId: string, msgId: string, status: VoiciCommentStatus): Promise<boolean>;
  /** Deletes a page's comments, posts, follows and post takedowns (account deletion). */
  deletePage(pageId: string): Promise<void>;

  putFollow(rec: VoiciCommentFollowRecord, maxPerStream: number): Promise<void>;
  deleteFollow(stream: string, endpointHash: string): Promise<void>;
  countFollowsOf(delegatePub: string, now: number): Promise<number>;
  /** Claims the stream's live rows unless any was pushed after `notAfter`. */
  claimFollowPush(stream: string, now: number, notAfter: number): Promise<{ endpointHash: string; subscription: string }[]>;
  deleteExpiredFollows(now: number, limit: number): Promise<number>;

  putReport(rec: VoiciCommentReportRecord): Promise<void>;
  listReports(all: boolean, limit: number): Promise<VoiciCommentReportRecord[]>;
  getReport(id: string): Promise<VoiciCommentReportRecord | null>;
  resolveReport(id: string, status: string, at: number): Promise<boolean>;
}

interface PostRowDb {
  page_id: string;
  post_id: string;
  chunk: number;
  chunk_sha: string;
  comments: number;
  ref_kind: "repost" | "quote" | null;
  ref_page: string | null;
  ref_post: string | null;
}
const postFromRow = (r: PostRowDb): VoiciPostRow => ({
  pageId: r.page_id,
  postId: r.post_id,
  chunk: r.chunk,
  chunkSha: r.chunk_sha,
  comments: r.comments === 1,
  refKind: r.ref_kind ?? null,
  refPage: r.ref_page ?? null,
  refPost: r.ref_post ?? null,
});
interface CommentRowDb {
  id: number;
  page_id: string;
  post_id: string;
  msg_id: string;
  from_pub: string;
  envelope_json: string | null;
  accept_json: string | null;
  status: VoiciCommentStatus;
  stored_at: number;
  accepted_at: number | null;
}
const commentFromRow = (r: CommentRowDb): VoiciCommentRecord => ({
  id: r.id,
  pageId: r.page_id,
  postId: r.post_id,
  msgId: r.msg_id,
  fromPub: r.from_pub,
  envelopeJson: r.envelope_json ?? null,
  acceptJson: r.accept_json ?? null,
  status: r.status,
  storedAt: r.stored_at,
  acceptedAt: r.accepted_at ?? null,
});
interface ReportRowDb {
  id: string;
  username: string;
  page_id: string;
  post_id: string;
  msg_id: string;
  pseudonym_pub: string;
  reason: string;
  note: string | null;
  envelope_json: string;
  signed: number;
  status: string;
  created_at: number;
  resolved_at: number | null;
}
const reportFromRow = (r: ReportRowDb): VoiciCommentReportRecord => ({
  id: r.id,
  username: r.username,
  pageId: r.page_id,
  postId: r.post_id,
  msgId: r.msg_id,
  pseudonymPub: r.pseudonym_pub,
  reason: r.reason,
  note: r.note ?? null,
  envelopeJson: r.envelope_json,
  signed: r.signed === 1,
  status: r.status,
  createdAt: r.created_at,
  resolvedAt: r.resolved_at ?? null,
});
const POST_COLS = "page_id, post_id, chunk, chunk_sha, comments, ref_kind, ref_page, ref_post";
const COMMENT_COLS = "id, page_id, post_id, msg_id, from_pub, envelope_json, accept_json, status, stored_at, accepted_at";
const REPORT_COLS = "id, username, page_id, post_id, msg_id, pseudonym_pub, reason, note, envelope_json, signed, status, created_at, resolved_at";

export class D1VoiciCommentsStorage implements VoiciCommentsStorage {
  constructor(private readonly db: D1Database) {}

  async listPosts(pageId: string) {
    const rs = await this.db.prepare(`SELECT ${POST_COLS} FROM voici_posts WHERE page_id = ?1`).bind(pageId).all<PostRowDb>();
    return (rs.results ?? []).map(postFromRow);
  }

  async getPost(pageId: string, postId: string) {
    const r = await this.db.prepare(`SELECT ${POST_COLS} FROM voici_posts WHERE page_id = ?1 AND post_id = ?2`).bind(pageId, postId).first<PostRowDb>();
    return r ? postFromRow(r) : null;
  }

  async replaceChunkPosts(pageId: string, chunk: number, chunkSha: string, posts: Omit<VoiciPostRow, "pageId" | "chunk" | "chunkSha">[]) {
    const ids = posts.map((p) => p.postId);
    await this.db.batch([
      this.db.prepare("DELETE FROM voici_posts WHERE page_id = ?1 AND chunk = ?2").bind(pageId, chunk),
      ...(ids.length ? [this.db.prepare(`DELETE FROM voici_posts WHERE page_id = ?1 AND post_id IN (${ids.map((_, i) => `?${i + 2}`).join(", ")})`).bind(pageId, ...ids)] : []),
      ...posts.map((p) =>
        this.db
          .prepare(`INSERT INTO voici_posts (${POST_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`)
          .bind(pageId, p.postId, chunk, chunkSha, p.comments ? 1 : 0, p.refKind, p.refPage, p.refPost),
      ),
    ]);
  }

  async dropChunksFrom(pageId: string, fromChunk: number) {
    await this.db.prepare("DELETE FROM voici_posts WHERE page_id = ?1 AND chunk >= ?2").bind(pageId, fromChunk).run();
  }

  async quoteCount(pageId: string, postId: string) {
    const r = await this.db
      .prepare(
        "SELECT COUNT(*) AS n FROM voici_posts q JOIN voici_pages p ON p.page_id = q.page_id " +
          "WHERE q.ref_kind = 'quote' AND q.ref_page = ?1 AND q.ref_post = ?2 AND p.taken_down_at IS NULL AND p.removed_at IS NULL " +
          "AND NOT EXISTS (SELECT 1 FROM voici_post_takedowns t WHERE t.page_id = q.page_id AND t.post_id = q.post_id)",
      )
      .bind(pageId, postId)
      .first<{ n: number }>();
    return r?.n ?? 0;
  }

  async quoteCounts(pageId: string) {
    const rs = await this.db
      .prepare(
        "SELECT q.ref_post AS post_id, COUNT(*) AS n FROM voici_posts q JOIN voici_pages p ON p.page_id = q.page_id " +
          "WHERE q.ref_kind = 'quote' AND q.ref_page = ?1 AND p.taken_down_at IS NULL AND p.removed_at IS NULL " +
          "AND NOT EXISTS (SELECT 1 FROM voici_post_takedowns t WHERE t.page_id = q.page_id AND t.post_id = q.post_id) GROUP BY q.ref_post",
      )
      .bind(pageId)
      .all<{ post_id: string; n: number }>();
    return Object.fromEntries((rs.results ?? []).map((r) => [r.post_id, r.n]));
  }

  async refPageNames(pageId: string) {
    const rs = await this.db
      .prepare(
        "SELECT DISTINCT p.page_id AS page_id, p.username AS username FROM voici_posts q JOIN voici_pages p ON p.page_id = q.ref_page " +
          "WHERE q.page_id = ?1 AND q.ref_page IS NOT NULL AND p.taken_down_at IS NULL AND p.removed_at IS NULL",
      )
      .bind(pageId)
      .all<{ page_id: string; username: string }>();
    return Object.fromEntries((rs.results ?? []).map((r) => [r.page_id, r.username]));
  }

  async setPostTakedown(pageId: string, postId: string, reason: string | null, at: number) {
    if (reason === null) await this.db.prepare("DELETE FROM voici_post_takedowns WHERE page_id = ?1 AND post_id = ?2").bind(pageId, postId).run();
    else
      await this.db
        .prepare("INSERT INTO voici_post_takedowns (page_id, post_id, reason, taken_down_at) VALUES (?1, ?2, ?3, ?4) ON CONFLICT (page_id, post_id) DO UPDATE SET reason = excluded.reason")
        .bind(pageId, postId, reason, at)
        .run();
  }

  async listPostTakedowns(pageId: string) {
    const rs = await this.db.prepare("SELECT post_id FROM voici_post_takedowns WHERE page_id = ?1 ORDER BY post_id").bind(pageId).all<{ post_id: string }>();
    return (rs.results ?? []).map((r) => r.post_id);
  }

  async insertComment(rec: Omit<VoiciCommentRecord, "id" | "acceptJson" | "status" | "acceptedAt">) {
    const res = await this.db
      .prepare("INSERT OR IGNORE INTO voici_comments (page_id, post_id, msg_id, from_pub, envelope_json, status, stored_at) VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6)")
      .bind(rec.pageId, rec.postId, rec.msgId, rec.fromPub, rec.envelopeJson, rec.storedAt)
      .run();
    return (res.meta.changes ?? 0) === 1;
  }

  async insertAcceptedComment(rec: Omit<VoiciCommentRecord, "id" | "acceptJson" | "status" | "acceptedAt">, acceptJson: string) {
    const res = await this.db
      .prepare(
        "INSERT OR IGNORE INTO voici_comments (page_id, post_id, msg_id, from_pub, envelope_json, accept_json, status, stored_at, accepted_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'accepted', ?7, ?7)",
      )
      .bind(rec.pageId, rec.postId, rec.msgId, rec.fromPub, rec.envelopeJson, acceptJson, rec.storedAt)
      .run();
    return (res.meta.changes ?? 0) === 1;
  }

  async getComment(pageId: string, msgId: string) {
    const r = await this.db.prepare(`SELECT ${COMMENT_COLS} FROM voici_comments WHERE page_id = ?1 AND msg_id = ?2`).bind(pageId, msgId).first<CommentRowDb>();
    return r ? commentFromRow(r) : null;
  }

  async countPending(pageId: string) {
    const r = await this.db.prepare("SELECT COUNT(*) AS n FROM voici_comments WHERE page_id = ?1 AND status = 'pending'").bind(pageId).first<{ n: number }>();
    return r?.n ?? 0;
  }

  async countByAuthor(pageId: string, postId: string, fromPub: string, since: number) {
    const r = await this.db
      .prepare("SELECT COUNT(*) AS n FROM voici_comments WHERE page_id = ?1 AND post_id = ?2 AND from_pub = ?3 AND stored_at > ?4 AND status != 'taken-down'")
      .bind(pageId, postId, fromPub, since)
      .first<{ n: number }>();
    return r?.n ?? 0;
  }

  async listPending(pageId: string, sinceId: number, limit: number) {
    const rs = await this.db
      .prepare(`SELECT ${COMMENT_COLS} FROM voici_comments WHERE page_id = ?1 AND status = 'pending' AND id > ?2 ORDER BY id LIMIT ?3`)
      .bind(pageId, sinceId, limit)
      .all<CommentRowDb>();
    return (rs.results ?? []).map(commentFromRow);
  }

  async listAccepted(pageId: string, postId: string, sinceId: number, limit: number) {
    const rs = await this.db
      .prepare(`SELECT ${COMMENT_COLS} FROM voici_comments WHERE page_id = ?1 AND post_id = ?2 AND status = 'accepted' AND id > ?3 ORDER BY id LIMIT ?4`)
      .bind(pageId, postId, sinceId, limit)
      .all<CommentRowDb>();
    return (rs.results ?? []).map(commentFromRow);
  }

  async acceptComment(pageId: string, msgId: string, acceptJson: string, at: number) {
    const res = await this.db
      .prepare("UPDATE voici_comments SET status = 'accepted', accept_json = ?3, accepted_at = ?4 WHERE page_id = ?1 AND msg_id = ?2 AND status = 'pending'")
      .bind(pageId, msgId, acceptJson, at)
      .run();
    return (res.meta.changes ?? 0) === 1;
  }

  async setCommentStatus(pageId: string, msgId: string, status: VoiciCommentStatus) {
    const sql =
      status === "deleted"
        ? "UPDATE voici_comments SET status = 'deleted', envelope_json = NULL, accept_json = NULL WHERE page_id = ?1 AND msg_id = ?2 AND status != 'deleted'"
        : status === "taken-down"
          ? "UPDATE voici_comments SET status = 'taken-down' WHERE page_id = ?1 AND msg_id = ?2 AND status IN ('pending', 'accepted')"
          : "UPDATE voici_comments SET status = CASE WHEN accept_json IS NULL THEN 'pending' ELSE 'accepted' END WHERE page_id = ?1 AND msg_id = ?2 AND status = 'taken-down' AND envelope_json IS NOT NULL";
    const res = await this.db.prepare(sql).bind(pageId, msgId).run();
    return (res.meta.changes ?? 0) === 1;
  }

  async deletePage(pageId: string) {
    await this.db.batch([
      this.db.prepare("DELETE FROM voici_comments WHERE page_id = ?1").bind(pageId),
      this.db.prepare("DELETE FROM voici_posts WHERE page_id = ?1").bind(pageId),
      this.db.prepare("DELETE FROM voici_comment_follows WHERE page_id = ?1").bind(pageId),
      this.db.prepare("DELETE FROM voici_post_takedowns WHERE page_id = ?1").bind(pageId),
    ]);
  }

  async putFollow(rec: VoiciCommentFollowRecord, maxPerStream: number) {
    await this.db.batch([
      this.db
        .prepare(
          "INSERT INTO voici_comment_follows (stream, endpoint_hash, page_id, delegate_pub, subscription, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) " +
            "ON CONFLICT (stream, endpoint_hash) DO UPDATE SET delegate_pub = excluded.delegate_pub, subscription = excluded.subscription, " +
            "created_at = excluded.created_at, expires_at = excluded.expires_at",
        )
        .bind(rec.stream, rec.endpointHash, rec.pageId, rec.delegatePub, rec.subscription, rec.createdAt, rec.expiresAt),
      this.db
        .prepare(
          "DELETE FROM voici_comment_follows WHERE stream = ?1 AND rowid NOT IN (SELECT rowid FROM voici_comment_follows WHERE stream = ?1 ORDER BY created_at DESC, rowid DESC LIMIT ?2)",
        )
        .bind(rec.stream, maxPerStream),
    ]);
  }

  async deleteFollow(stream: string, endpointHash: string) {
    await this.db.prepare("DELETE FROM voici_comment_follows WHERE stream = ?1 AND endpoint_hash = ?2").bind(stream, endpointHash).run();
  }

  async countFollowsOf(delegatePub: string, now: number) {
    const r = await this.db.prepare("SELECT COUNT(*) AS n FROM voici_comment_follows WHERE delegate_pub = ?1 AND expires_at > ?2").bind(delegatePub, now).first<{ n: number }>();
    return r?.n ?? 0;
  }

  async claimFollowPush(stream: string, now: number, notAfter: number) {
    const rs = await this.db
      .prepare(
        "UPDATE voici_comment_follows SET last_pushed_at = ?2 WHERE stream = ?1 AND expires_at > ?2 " +
          "AND (SELECT COUNT(*) FROM voici_comment_follows WHERE stream = ?1 AND last_pushed_at > ?3) = 0 RETURNING endpoint_hash, subscription",
      )
      .bind(stream, now, notAfter)
      .all<{ endpoint_hash: string; subscription: string }>();
    return (rs.results ?? []).map((r) => ({ endpointHash: r.endpoint_hash, subscription: r.subscription }));
  }

  async deleteExpiredFollows(now: number, limit: number) {
    const res = await this.db
      .prepare("DELETE FROM voici_comment_follows WHERE rowid IN (SELECT rowid FROM voici_comment_follows WHERE expires_at <= ?1 LIMIT ?2)")
      .bind(now, limit)
      .run();
    return res.meta.changes ?? 0;
  }

  async putReport(rec: VoiciCommentReportRecord) {
    await this.db
      .prepare(`INSERT INTO voici_comment_reports (${REPORT_COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)`)
      .bind(rec.id, rec.username, rec.pageId, rec.postId, rec.msgId, rec.pseudonymPub, rec.reason, rec.note, rec.envelopeJson, rec.signed ? 1 : 0, rec.status, rec.createdAt, rec.resolvedAt)
      .run();
  }

  async listReports(all: boolean, limit: number) {
    const rs = await this.db
      .prepare(`SELECT ${REPORT_COLS} FROM voici_comment_reports ${all ? "" : "WHERE status = 'open'"} ORDER BY created_at LIMIT ?1`)
      .bind(limit)
      .all<ReportRowDb>();
    return (rs.results ?? []).map(reportFromRow);
  }

  async getReport(id: string) {
    const r = await this.db.prepare(`SELECT ${REPORT_COLS} FROM voici_comment_reports WHERE id = ?1`).bind(id).first<ReportRowDb>();
    return r ? reportFromRow(r) : null;
  }

  async resolveReport(id: string, status: string, at: number) {
    const res = await this.db.prepare("UPDATE voici_comment_reports SET status = ?2, resolved_at = ?3 WHERE id = ?1").bind(id, status, at).run();
    return (res.meta.changes ?? 0) === 1;
  }
}

/** For tests: the same contract in memory. `pageLive` stands in for the voici_pages join of quoteCount. */
export class InMemoryVoiciCommentsStorage implements VoiciCommentsStorage {
  posts: VoiciPostRow[] = [];
  comments: VoiciCommentRecord[] = [];
  takedowns = new Map<string, string>();
  follows: (VoiciCommentFollowRecord & { lastPushedAt: number | null })[] = [];
  reports: VoiciCommentReportRecord[] = [];
  private nextId = 1;
  constructor(
    private readonly pageLive: (pageId: string) => boolean = () => true,
    private readonly pageName: (pageId: string) => string | null = () => null,
  ) {}

  async listPosts(pageId: string) {
    return this.posts.filter((p) => p.pageId === pageId).map((p) => ({ ...p }));
  }
  async getPost(pageId: string, postId: string) {
    const p = this.posts.find((x) => x.pageId === pageId && x.postId === postId);
    return p ? { ...p } : null;
  }
  async replaceChunkPosts(pageId: string, chunk: number, chunkSha: string, posts: Omit<VoiciPostRow, "pageId" | "chunk" | "chunkSha">[]) {
    const ids = new Set(posts.map((p) => p.postId));
    this.posts = this.posts.filter((p) => p.pageId !== pageId || (p.chunk !== chunk && !ids.has(p.postId)));
    for (const p of posts) this.posts.push({ ...p, pageId, chunk, chunkSha });
  }
  async dropChunksFrom(pageId: string, fromChunk: number) {
    this.posts = this.posts.filter((p) => p.pageId !== pageId || p.chunk < fromChunk);
  }
  async quoteCount(pageId: string, postId: string) {
    return this.posts.filter((p) => p.refKind === "quote" && p.refPage === pageId && p.refPost === postId && this.pageLive(p.pageId) && !this.takedowns.has(`${p.pageId}/${p.postId}`)).length;
  }
  async quoteCounts(pageId: string) {
    const out: Record<string, number> = {};
    for (const p of this.posts) {
      if (p.refKind !== "quote" || p.refPage !== pageId || !p.refPost || !this.pageLive(p.pageId) || this.takedowns.has(`${p.pageId}/${p.postId}`)) continue;
      out[p.refPost] = (out[p.refPost] ?? 0) + 1;
    }
    return out;
  }
  async refPageNames(pageId: string) {
    const out: Record<string, string> = {};
    for (const p of this.posts) {
      if (p.pageId !== pageId || !p.refPage || !this.pageLive(p.refPage)) continue;
      const u = this.pageName(p.refPage);
      if (u) out[p.refPage] = u;
    }
    return out;
  }
  async setPostTakedown(pageId: string, postId: string, reason: string | null) {
    if (reason === null) this.takedowns.delete(`${pageId}/${postId}`);
    else this.takedowns.set(`${pageId}/${postId}`, reason);
  }
  async listPostTakedowns(pageId: string) {
    return [...this.takedowns.keys()].filter((k) => k.startsWith(`${pageId}/`)).map((k) => k.slice(pageId.length + 1)).sort();
  }
  async insertComment(rec: Omit<VoiciCommentRecord, "id" | "acceptJson" | "status" | "acceptedAt">) {
    if (this.comments.some((c) => c.pageId === rec.pageId && c.msgId === rec.msgId)) return false;
    this.comments.push({ ...rec, id: this.nextId++, acceptJson: null, status: "pending", acceptedAt: null });
    return true;
  }
  async insertAcceptedComment(rec: Omit<VoiciCommentRecord, "id" | "acceptJson" | "status" | "acceptedAt">, acceptJson: string) {
    if (this.comments.some((c) => c.pageId === rec.pageId && c.msgId === rec.msgId)) return false;
    this.comments.push({ ...rec, id: this.nextId++, acceptJson, status: "accepted", acceptedAt: rec.storedAt });
    return true;
  }
  async getComment(pageId: string, msgId: string) {
    const c = this.comments.find((x) => x.pageId === pageId && x.msgId === msgId);
    return c ? { ...c } : null;
  }
  async countPending(pageId: string) {
    return this.comments.filter((c) => c.pageId === pageId && c.status === "pending").length;
  }
  async countByAuthor(pageId: string, postId: string, fromPub: string, since: number) {
    return this.comments.filter((c) => c.pageId === pageId && c.postId === postId && c.fromPub === fromPub && c.storedAt > since && c.status !== "taken-down").length;
  }
  async listPending(pageId: string, sinceId: number, limit: number) {
    return this.comments.filter((c) => c.pageId === pageId && c.status === "pending" && c.id > sinceId).slice(0, limit).map((c) => ({ ...c }));
  }
  async listAccepted(pageId: string, postId: string, sinceId: number, limit: number) {
    return this.comments.filter((c) => c.pageId === pageId && c.postId === postId && c.status === "accepted" && c.id > sinceId).slice(0, limit).map((c) => ({ ...c }));
  }
  async acceptComment(pageId: string, msgId: string, acceptJson: string, at: number) {
    const c = this.comments.find((x) => x.pageId === pageId && x.msgId === msgId && x.status === "pending");
    if (!c) return false;
    Object.assign(c, { status: "accepted", acceptJson, acceptedAt: at });
    return true;
  }
  async setCommentStatus(pageId: string, msgId: string, status: VoiciCommentStatus) {
    const c = this.comments.find((x) => x.pageId === pageId && x.msgId === msgId);
    if (!c) return false;
    if (status === "deleted") {
      if (c.status === "deleted") return false;
      Object.assign(c, { status, envelopeJson: null, acceptJson: null });
      return true;
    }
    if (status === "taken-down") {
      if (c.status !== "pending" && c.status !== "accepted") return false;
      c.status = status;
      return true;
    }
    if (c.status !== "taken-down" || c.envelopeJson === null) return false;
    c.status = c.acceptJson === null ? "pending" : "accepted";
    return true;
  }
  async deletePage(pageId: string) {
    this.comments = this.comments.filter((c) => c.pageId !== pageId);
    this.posts = this.posts.filter((p) => p.pageId !== pageId);
    this.follows = this.follows.filter((f) => f.pageId !== pageId);
    for (const k of [...this.takedowns.keys()]) if (k.startsWith(`${pageId}/`)) this.takedowns.delete(k);
  }
  async putFollow(rec: VoiciCommentFollowRecord, maxPerStream: number) {
    this.follows = this.follows.filter((f) => !(f.stream === rec.stream && f.endpointHash === rec.endpointHash));
    this.follows.push({ ...rec, lastPushedAt: null });
    const mine = this.follows.filter((f) => f.stream === rec.stream);
    if (mine.length > maxPerStream) {
      const drop = new Set(mine.slice(0, mine.length - maxPerStream));
      this.follows = this.follows.filter((f) => !drop.has(f));
    }
  }
  async deleteFollow(stream: string, endpointHash: string) {
    this.follows = this.follows.filter((f) => !(f.stream === stream && f.endpointHash === endpointHash));
  }
  async countFollowsOf(delegatePub: string, now: number) {
    return this.follows.filter((f) => f.delegatePub === delegatePub && f.expiresAt > now).length;
  }
  async claimFollowPush(stream: string, now: number, notAfter: number) {
    const rows = this.follows.filter((f) => f.stream === stream);
    if (rows.some((f) => (f.lastPushedAt ?? -1) > notAfter)) return [];
    const live = rows.filter((f) => f.expiresAt > now);
    for (const f of live) f.lastPushedAt = now;
    return live.map((f) => ({ endpointHash: f.endpointHash, subscription: f.subscription }));
  }
  async deleteExpiredFollows(now: number, limit: number) {
    const gone = this.follows.filter((f) => f.expiresAt <= now).slice(0, limit);
    this.follows = this.follows.filter((f) => !gone.includes(f));
    return gone.length;
  }
  async putReport(rec: VoiciCommentReportRecord) {
    this.reports.push({ ...rec });
  }
  async listReports(all: boolean, limit: number) {
    return this.reports.filter((r) => all || r.status === "open").slice(0, limit);
  }
  async getReport(id: string) {
    return this.reports.find((r) => r.id === id) ?? null;
  }
  async resolveReport(id: string, status: string, at: number) {
    const r = this.reports.find((x) => x.id === id);
    if (!r) return false;
    Object.assign(r, { status, resolvedAt: at });
    return true;
  }
}
