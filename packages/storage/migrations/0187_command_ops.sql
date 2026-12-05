-- flagship/command/v1 operation-level execute-once on .com (docs/architecture-v2/pq-suites.md §29.4 R2, Q01 P03R).
-- R1's single table (0184) burned nonces and kept op ids only for some ops; R2 reserves the nonce AND the operation
-- before dispatch, in one D1 batch. Clean cutover: nothing in the old table is kept.
DROP TABLE IF EXISTS command_nonces;

-- One row per reserved nonce: the envelope (`command_hash`) and the operation it reserved. Kept until expiresAt + SKEW.
CREATE TABLE command_nonces (
  account_id   TEXT NOT NULL,
  family       TEXT NOT NULL,
  nonce        TEXT NOT NULL,
  command_hash TEXT NOT NULL,
  op_id        TEXT NOT NULL,
  keep_until   INTEGER NOT NULL,
  PRIMARY KEY (account_id, family, nonce)
);
CREATE INDEX command_nonces_keep_until ON command_nonces (keep_until);

-- One row per operation: its binding (account, target, op, payload digest) and state, reserved -> running ->
-- done | failed. A Worker has no start-up, so a 'reserved' row past the running lease reads as failed (not-started)
-- and a 'running' row past it as unknown. `run_id` tells the reservation that inserted the row from a concurrent one.
-- Kept until intentAt + window + 2 * SKEW.
CREATE TABLE command_ops (
  account_id   TEXT NOT NULL,
  family       TEXT NOT NULL,
  op_id        TEXT NOT NULL,
  op_binding   TEXT NOT NULL,
  nonce        TEXT NOT NULL,
  run_id       TEXT NOT NULL,
  state        TEXT NOT NULL,
  reason       TEXT,
  outcome_json TEXT,
  created_at   INTEGER NOT NULL,
  running_at   INTEGER,
  keep_until   INTEGER NOT NULL,
  PRIMARY KEY (account_id, family, op_id)
);
CREATE INDEX command_ops_keep_until ON command_ops (keep_until);
