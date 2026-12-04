-- Durable org seat and Vault block spends (0.5 runbook §11 B2, the pattern of 0177): an org's paid seats and a
-- vault's paid or included blocks are credited in the same D1 batch as the spent nullifiers and the operation's reply
-- (voucher_spend_ops), compare-and-set on the row the request read. `last_op` names the spend operation that last
-- wrote the row, so the batch can prove its own update landed (two spends computing the same new end can't both
-- pass).
--
-- Apply-once (README.md): bare ALTER TABLE ADD COLUMN.
ALTER TABLE orgs ADD COLUMN last_op TEXT;
ALTER TABLE vaults ADD COLUMN last_op TEXT;
