-- `.com`'s public transparency inbox (docs/architecture-v2/pq-suites.md §26.7.2, Q01 P46). A holder that sees two
-- receipt-key statements for one account that cannot both be true sends the pair here; `.com` keeps every proof that
-- verifies, once (`id` = SHA-256 over the proof), and serves them to anyone. Rows are never deleted.
CREATE TABLE IF NOT EXISTS equivocation_proofs (
  id          TEXT PRIMARY KEY,
  account_id  TEXT NOT NULL,
  reason      TEXT NOT NULL,
  proof_json  TEXT NOT NULL,
  received_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS equivocation_proofs_account ON equivocation_proofs (account_id, received_at);

-- The receipt-key-signed `cancelled` decision of a recovery `.com` cancelled (§32.3), served with the pending record.
ALTER TABLE recovery_pending ADD COLUMN decision_json TEXT;
