-- `.com`'s command lane to the boxes (docs/architecture-v2/pq-suites.md §29.5, q01-plan-v2 P29): signed command v1
-- orders with target `server` or `account` that an app deposits for a box (window D: an update, a decommission, the
-- server order, the account-delete wipe). `.com` checks the signer on its own head before keeping one; the box verifies
-- every command again and runs each operation at most once, so a row is only a delivery, kept until it expires.
-- `server_id` is the target serverId, or '*' for an account-target op (every server of the account reads it).
CREATE TABLE IF NOT EXISTS box_commands (
  account_id   TEXT NOT NULL CHECK (length(account_id) = 32),
  server_id    TEXT NOT NULL CHECK (server_id = '*' OR length(server_id) = 64),
  command_hash TEXT NOT NULL CHECK (length(command_hash) = 64),
  op           TEXT NOT NULL,
  body_json    TEXT NOT NULL,
  issued_at    INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL,
  PRIMARY KEY (account_id, command_hash)
);
CREATE INDEX IF NOT EXISTS box_commands_server ON box_commands (account_id, server_id, expires_at);
CREATE INDEX IF NOT EXISTS box_commands_op ON box_commands (account_id, op, issued_at);
