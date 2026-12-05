-- UMK rotation and later secret deliveries (docs/architecture-v2/pq-suites.md §33.1-§33.3 R2; Q01 P27 and the P28
-- follow-ups). Nothing here is authority: every object is signed by a credential of the account and re-verified by the
-- device that opens it against its own chain.
--
-- `umk_rotations`: one staged rotation per account and migration (§33.2 step 1): the `umk-rotate` hop's stateHash, the
-- UMK seals per admin person for the new epoch and the deliveries to every other UMK holder. The hop's commit
-- (`POST …/auth-state`) activates the seals in the same transaction (the active recovery rows take the new seal and
-- epoch) and makes the deliveries visible. Old material goes when the initiator or a holder reports the rotation done.
CREATE TABLE IF NOT EXISTS umk_rotations (
  account_id      TEXT NOT NULL CHECK (length(account_id) = 32),
  migration_id    TEXT NOT NULL CHECK (length(migration_id) = 32),
  from_epoch      INTEGER NOT NULL CHECK (from_epoch >= 1),
  to_epoch        INTEGER NOT NULL,
  state_hash      TEXT NOT NULL CHECK (length(state_hash) = 64),
  compromise      INTEGER NOT NULL CHECK (compromise IN (0, 1)),
  state           TEXT NOT NULL CHECK (state IN ('staged', 'committed', 'done')),
  initiator       TEXT NOT NULL CHECK (length(initiator) = 64),
  seals_json      TEXT NOT NULL,
  deliveries_json TEXT NOT NULL,
  created_at      INTEGER NOT NULL,
  updated_at      INTEGER NOT NULL,
  PRIMARY KEY (account_id, migration_id)
);
CREATE INDEX IF NOT EXISTS umk_rotations_epoch ON umk_rotations (account_id, to_epoch);

-- `grant_deliveries`: a widening's (or a rotation's) sealed secrets for one credential (§33.1 "grant delivery"), kept
-- until that credential leaves the state.
CREATE TABLE IF NOT EXISTS grant_deliveries (
  account_id TEXT NOT NULL CHECK (length(account_id) = 32),
  cred_id    TEXT NOT NULL CHECK (length(cred_id) = 64),
  version    INTEGER NOT NULL CHECK (version >= 2),
  body_json  TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (account_id, cred_id, version)
);
