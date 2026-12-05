-- flagship/command/v1 execute-once on .com (docs/architecture-v2/pq-suites.md §29.4, Q01 P03). One row per burned
-- nonce (`key` = 'n:<nonce>') and one per op id of an op that carries one (`key` = 'o:<opId>'), per account and op
-- family. A row is written as 'running' before the command executes and becomes 'done' or 'failed' with its outcome;
-- `run_id` tells the burn that inserted it from a concurrent identical one. Rows go after `keep_until`.
CREATE TABLE IF NOT EXISTS command_nonces (
  account_id   TEXT NOT NULL,
  family       TEXT NOT NULL,
  key          TEXT NOT NULL,
  nonce        TEXT NOT NULL,
  command_hash TEXT NOT NULL,
  run_id       TEXT NOT NULL,
  state        TEXT NOT NULL,
  outcome_json TEXT,
  started_at   INTEGER NOT NULL,
  keep_until   INTEGER NOT NULL,
  PRIMARY KEY (account_id, family, key)
);
CREATE INDEX IF NOT EXISTS command_nonces_keep_until ON command_nonces (keep_until);
