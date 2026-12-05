-- The account's authorization state on .com (docs/architecture-v2/pq-suites.md §28, §30.2, §32.3; Q01 P04).
-- `account_ids`: the random 16-byte accountId (§26.2) of each account made on the 0.5 protocol, beside its name
--   (a rename moves `username`, never the id).
-- `auth_state`: every accepted hop, one row per version; the highest version is the head (§28.5).
-- `auth_records`: the credential record store, keyed by recordHash (§28.2).
-- `auth_checkpoints`: the newest verified checkpoint of each credential (§28.7); .com holds no key that signs one.
-- `recovery_pending`: .com's own §32.3 record of a recovery-replace proposal: the one deadline `cancel_by`
--   (hop issuedAt + delay), `.com`'s `effect_at` (cancel_by + 10 min + 5 min), `retry` (within 30 days of a cancelled
--   one: 7-day delay, never cancellable, O-12) and the cancel command it honoured (boxes replay it).
-- `unlock_wraps`: the disk-unlock wraps a box deposits for its unlock credentials (§30.2; deposits arrive in P17).
CREATE TABLE IF NOT EXISTS account_ids (
  account_id TEXT PRIMARY KEY,
  username   TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_state (
  account_id  TEXT NOT NULL,
  version     INTEGER NOT NULL,
  state_hash  TEXT NOT NULL,
  transition  TEXT NOT NULL,
  hop_json    TEXT NOT NULL,
  accepted_at INTEGER NOT NULL,
  PRIMARY KEY (account_id, version)
);

CREATE TABLE IF NOT EXISTS auth_records (
  account_id  TEXT NOT NULL,
  record_hash TEXT NOT NULL,
  record_json TEXT NOT NULL,
  PRIMARY KEY (account_id, record_hash)
);

CREATE TABLE IF NOT EXISTS auth_checkpoints (
  account_id      TEXT NOT NULL,
  cred_id         TEXT NOT NULL,
  version         INTEGER NOT NULL,
  issued_at       INTEGER NOT NULL,
  checkpoint_json TEXT NOT NULL,
  PRIMARY KEY (account_id, cred_id)
);

CREATE TABLE IF NOT EXISTS recovery_pending (
  account_id    TEXT PRIMARY KEY,
  proposal_hash TEXT NOT NULL,
  base_version  INTEGER NOT NULL,
  base_hash     TEXT NOT NULL,
  hop_json      TEXT NOT NULL,
  first_seen_at INTEGER NOT NULL,
  cancel_by     INTEGER NOT NULL,
  effect_at     INTEGER NOT NULL,
  retry         INTEGER NOT NULL DEFAULT 0,
  state         TEXT NOT NULL CHECK (state IN ('pending', 'cancelled', 'effective', 'void')),
  cancel_json   TEXT,
  cancelled_at  INTEGER,
  updated_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS recovery_pending_effect ON recovery_pending (state, effect_at);

CREATE TABLE IF NOT EXISTS unlock_wraps (
  server_id    TEXT NOT NULL,
  cred_id      TEXT NOT NULL,
  account_id   TEXT NOT NULL,
  auth_version INTEGER NOT NULL,
  share_gen    INTEGER NOT NULL,
  wrap_json    TEXT NOT NULL,
  updated_at   INTEGER NOT NULL,
  PRIMARY KEY (server_id, cred_id)
);
CREATE INDEX IF NOT EXISTS unlock_wraps_account ON unlock_wraps (account_id);
