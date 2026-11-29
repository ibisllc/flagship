-- A rename keeps the owner's signed order (docs/naming-recovery-and-name-change.md §5, "Re-home as built").
--
-- A box moves to `<server>.<new>` only on the owner's own rename order, which it verifies under the authority it pins;
-- `.com` carries the order to the box, so it keeps it with the rename. A device of the account learns the new name
-- from these rows too (`GET /api/accounts/:old/renamed`). Rows from before this migration have no order: a box can't
-- follow them, and a rename was refused while the account had a server, so none needs to.
--
-- apply-once: the ALTERs are last; the CREATE INDEX above them re-runs cleanly.
CREATE INDEX IF NOT EXISTS idx_name_changes_old ON name_changes(old_username, changed_at);
ALTER TABLE name_changes ADD COLUMN request_json TEXT;
ALTER TABLE name_changes ADD COLUMN signature_hex TEXT;
