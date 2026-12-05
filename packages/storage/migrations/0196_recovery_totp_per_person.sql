-- Recovery factors are per admin person (docs/architecture-v2/pq-suites.md §32.1 R2; Q01 P25): each admin person
-- turns their own authenticator code on or off for their own recovery download with a `com.recovery-totp` command.
-- One row per (account, person): `secret_encrypted` is the authenticator secret under FLAGSHIP_TOTP_KEK (NULL while
-- the check is off), `changed_at` the command's issuedAt (a later change must be newer), `command_json` the command.
-- The 0183 per-account rows were set by a since-deleted admin-root order and name no person: they go (clean cutover;
-- an admin who had the check on turns it on again for themselves).
DROP TABLE IF EXISTS recovery_totp;

CREATE TABLE IF NOT EXISTS recovery_totp (
  account_id       TEXT NOT NULL,
  person_id        TEXT NOT NULL,
  secret_encrypted TEXT,
  changed_at       INTEGER NOT NULL,
  command_json     TEXT NOT NULL,
  PRIMARY KEY (account_id, person_id)
);
