-- Flagship Vault's included-space issue, retry-safe (0.5 runbook §11 B5). The month's claim now records the SHA-256 of
-- the exact blinded batch it was for, so a phone that lost the reply can send the identical batch again and get the
-- same signatures (blind RSA signing is deterministic), while a different second batch for the month is refused. The
-- digest is over blinded values, which no one can link to the unblinded tokens later spent at a vault.
-- Rows from before this migration have '' and match no retry.
--
-- Apply-once (README.md): a single ALTER TABLE ... ADD COLUMN.
ALTER TABLE vault_included_issued ADD COLUMN batch_digest TEXT NOT NULL DEFAULT '';
