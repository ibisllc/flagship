-- Durable voucher spending (docs/payments-privacy-and-rails.md "Implementation plan — 0.5", 0.5 runbook §11 B2).
--
-- A personal plan or overage spend commits in ONE D1 batch: the spent nullifiers (under the 0175 supply ceiling),
-- the account's new paid-until (compare-and-set on the row the request read) or its egress top-up, and the operation's
-- result. Any part failing aborts all of it (a guard row that cannot be inserted rolls the batch back), so a spend is
-- never burnt without its credit, and two spends never both extend from the same old end.
--
-- voucher_spend_ops: one row per spend operation, keyed by the wallet's random operation id, holding the reply it got;
-- a retry after a lost reply gets the same reply and spends nothing more. Holds the account and the result only,
-- never a nullifier or a voucher (spends stay unlinkable to purchases); pruned after 7 days in the same batch.
-- rights_revision is the feature-rights policy revision (0176) active when it committed, for audit.
--
-- voucher_spend_guards: always empty; an insert of NULL (a failed condition) aborts the batch.
--
-- tier_subscriptions.last_op: the operation that last wrote the row through a spend, so the compare-and-set can see
-- that the row it read is still the row it writes.
--
-- Re-runnable up to the ALTER TABLE at the end (README.md: apply-once).
CREATE TABLE IF NOT EXISTS voucher_spend_ops (
  op               TEXT PRIMARY KEY,
  username         TEXT NOT NULL,
  for_what         TEXT NOT NULL,
  result           TEXT NOT NULL,
  rights_revision  INTEGER,
  created_at       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_voucher_spend_ops_created ON voucher_spend_ops(created_at);

CREATE TABLE IF NOT EXISTS voucher_spend_guards (
  ok INTEGER NOT NULL CHECK (ok = 1)
);

ALTER TABLE tier_subscriptions ADD COLUMN last_op TEXT;
