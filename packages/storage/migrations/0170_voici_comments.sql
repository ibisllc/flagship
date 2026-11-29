-- voi.ci comments and reposts (docs/voici-and-messages.md §15). Re-runnable: CREATE ... IF NOT EXISTS only.

-- Posts `.com` holds (its held chunks), parsed at publish: whether a post takes comments, and the post a repost or
-- quote names ("quoted by"). Replaced per held chunk at each publish; phone-only chunks keep their rows.
CREATE TABLE IF NOT EXISTS voici_posts (
  page_id    TEXT NOT NULL,
  post_id    TEXT NOT NULL,
  chunk      INTEGER NOT NULL,
  chunk_sha  TEXT NOT NULL,
  comments   INTEGER NOT NULL CHECK (comments IN (0, 1)),
  ref_kind   TEXT CHECK (ref_kind IN ('repost', 'quote')),
  ref_page   TEXT,
  ref_post   TEXT,
  PRIMARY KEY (page_id, post_id)
);
CREATE INDEX IF NOT EXISTS idx_voici_posts_chunk ON voici_posts(page_id, chunk);
CREATE INDEX IF NOT EXISTS idx_voici_posts_ref ON voici_posts(ref_page, ref_post) WHERE ref_kind = 'quote';

-- Comments: pending until an owner device accepts (signs) or deletes them. `id` is the stream cursor. A deleted or
-- taken-down comment keeps only its ids (no envelope), so a replay can't bring it back.
CREATE TABLE IF NOT EXISTS voici_comments (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  page_id       TEXT NOT NULL,
  post_id       TEXT NOT NULL,
  msg_id        TEXT NOT NULL,
  from_pub      TEXT NOT NULL,
  envelope_json TEXT,
  accept_json   TEXT,
  status        TEXT NOT NULL CHECK (status IN ('pending', 'accepted', 'deleted', 'taken-down')),
  stored_at     INTEGER NOT NULL,
  accepted_at   INTEGER,
  UNIQUE (page_id, msg_id)
);
CREATE INDEX IF NOT EXISTS idx_voici_comments_stream ON voici_comments(page_id, post_id, status, id);
CREATE INDEX IF NOT EXISTS idx_voici_comments_pending ON voici_comments(page_id, status, id);
CREATE INDEX IF NOT EXISTS idx_voici_comments_author ON voici_comments(page_id, post_id, from_pub, stored_at);

-- Posts Flagship took down (§15.4): never served, their stream closed, publishes holding them refused.
CREATE TABLE IF NOT EXISTS voici_post_takedowns (
  page_id  TEXT NOT NULL,
  post_id  TEXT NOT NULL,
  reason   TEXT NOT NULL,
  taken_down_at INTEGER NOT NULL,
  PRIMARY KEY (page_id, post_id)
);

-- Follows of a post's comments, per browser key (like voici_alerts): Web Push only, never an account.
CREATE TABLE IF NOT EXISTS voici_comment_follows (
  stream         TEXT NOT NULL,
  endpoint_hash  TEXT NOT NULL,
  page_id        TEXT NOT NULL,
  delegate_pub   TEXT NOT NULL,
  subscription   TEXT NOT NULL,
  created_at     INTEGER NOT NULL,
  expires_at     INTEGER NOT NULL,
  last_pushed_at INTEGER,
  PRIMARY KEY (stream, endpoint_hash)
);
CREATE INDEX IF NOT EXISTS idx_voici_comment_follows_delegate ON voici_comment_follows(delegate_pub);
CREATE INDEX IF NOT EXISTS idx_voici_comment_follows_expiry ON voici_comment_follows(expires_at);

-- Comment reports (§15.4), beside voici_reports (whose kind check predates comments). The reporter's address is
-- never stored; the comment's envelope (its attestation carries the abuse tag) is kept for review.
CREATE TABLE IF NOT EXISTS voici_comment_reports (
  id            TEXT PRIMARY KEY,
  username      TEXT NOT NULL,
  page_id       TEXT NOT NULL,
  post_id       TEXT NOT NULL,
  msg_id        TEXT NOT NULL,
  pseudonym_pub TEXT NOT NULL,
  reason        TEXT NOT NULL,
  note          TEXT,
  envelope_json TEXT NOT NULL,
  signed        INTEGER NOT NULL DEFAULT 0,
  status        TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'banned', 'dismissed', 'taken-down')),
  created_at    INTEGER NOT NULL,
  resolved_at   INTEGER
);
CREATE INDEX IF NOT EXISTS idx_voici_comment_reports_status ON voici_comment_reports(status, created_at);
CREATE INDEX IF NOT EXISTS idx_voici_comment_reports_comment ON voici_comment_reports(page_id, msg_id);
