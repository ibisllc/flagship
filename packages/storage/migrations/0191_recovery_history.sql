-- The account authorization-state service, R2 (docs/architecture-v2/pq-suites.md §28.7, §32.2, §32.3; Q01 P04R).
-- `auth_checkpoints` goes: freshness is `.com`'s head receipt (§28.7 R2), nothing signs a checkpoint any more.
-- `recovery_pending.retry` goes with R1's retry rule: a cancel retires the initiator's factors instead (§32.3 R2).
-- `recovery_history`: append-only, every proposal, cancel and decision `.com` kept, for the account's lifetime
--   (never rewritten; account deletion drops it).
-- `recovery_grants_used`: each rp3 factor grant (§32.2 R2) is single use; its row is written in the same transaction
--   as the action it proved, so a second use of the grant fails that whole transaction. Rows past `expires_at` are
--   swept (an expired grant is refused before this table is read).
-- `auth_commit_guard`: always empty, the precondition check of every authorization-state transaction (below).
DROP TABLE IF EXISTS auth_checkpoints;

ALTER TABLE recovery_pending DROP COLUMN retry;

CREATE TABLE IF NOT EXISTS recovery_history (
  seq           INTEGER PRIMARY KEY AUTOINCREMENT,
  account_id    TEXT NOT NULL,
  proposal_hash TEXT NOT NULL,
  kind          TEXT NOT NULL CHECK (kind IN ('proposal', 'cancel', 'decision')),
  entry_json    TEXT NOT NULL,
  at            INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS recovery_history_account ON recovery_history (account_id, seq);

CREATE TABLE IF NOT EXISTS recovery_grants_used (
  grant_id   TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  person_id  TEXT NOT NULL,
  bound_to   TEXT NOT NULL,
  used_at    INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS recovery_grants_used_expiry ON recovery_grants_used (expires_at);

-- One row is written and deleted inside each authorization-state transaction: its insert fails (and so the whole
-- batch rolls back) unless the transaction's preconditions hold (the head it builds on, the recovery it changes).
-- D1 batches are all-or-nothing but have no conditional abort; this is it. Always empty at rest.
CREATE TABLE IF NOT EXISTS auth_commit_guard (
  ok INTEGER NOT NULL CHECK (ok = 1)
);
