-- Where a renamed account's server went (docs/naming-recovery-and-name-change.md §5, "Re-home as built").
--
-- A rename moves every server `<server>.<old>.<apex>` to `<server>.<new>.<apex>` in the same batch. A box that was
-- off through the rename still boots with the old name in `/boot/server-domain` (its initramfs runs before the daemon
-- can follow the rename), so the boot routes look a name up here when no server is registered under it. A server row
-- under the name always wins, so a later holder of the old name is never shadowed. `new_domain` moves again with a
-- later rename, so a chain resolves in one read.
CREATE TABLE IF NOT EXISTS server_renames (
  old_domain  TEXT PRIMARY KEY,
  new_domain  TEXT NOT NULL,
  renamed_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_server_renames_new ON server_renames(new_domain);
