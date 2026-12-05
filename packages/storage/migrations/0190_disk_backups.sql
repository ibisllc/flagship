-- The disk-key backup flagship/disk-backup/v3 and its box-signed manifest (docs/architecture-v2/pq-suites.md §31.2,
-- Q01 P23 R2): copies per server and keyslot generation, sealed to the account backup recipient of the authorization
-- state. `.com` keeps the current and the previous generation (a keyslot change deposits generation N+1 while N still
-- opens the disk), never "the newest umkEpoch" alone; within a generation a re-seal for a newer umkEpoch replaces the
-- copy. Routine unlocks never read it. Replaces sealed_luks_keys (§24 deposits and the pre-0.5 X25519 copies) and
-- the account_kem binding (0182), which are no longer read or written; dropping them is an owner decision (a pre-0.5
-- server's copy there is its only owner-held disk-key backup).
CREATE TABLE IF NOT EXISTS disk_backups (
  server_domain TEXT NOT NULL,
  keyslot_gen   INTEGER NOT NULL,
  server_id     TEXT NOT NULL,
  account_id    TEXT NOT NULL,
  umk_epoch     INTEGER NOT NULL,
  wire_json     TEXT NOT NULL,
  manifest_json TEXT NOT NULL,
  stored_at     INTEGER NOT NULL,
  PRIMARY KEY (server_domain, keyslot_gen)
);

-- The newest keyslot generation a box reported (keyd's STK-signed flagship/disk-keyslot/v1 on the heartbeat): the
-- evidence a verifier holds a served copy against (`backup-generation` when the copy is older).
CREATE TABLE IF NOT EXISTS disk_keyslots (
  server_domain TEXT PRIMARY KEY,
  keyslot_gen   INTEGER NOT NULL,
  report_json   TEXT NOT NULL,
  reported_at   INTEGER NOT NULL
);
