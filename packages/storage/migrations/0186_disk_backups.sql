-- The disk-key backup flagship/disk-backup/v3 (docs/architecture-v2/pq-suites.md §31.2, Q01 P23): one copy per
-- server, sealed to the account backup recipient of the authorization state; the newest umkEpoch wins. Routine
-- unlocks never read it. Replaces sealed_luks_keys (§24 deposits and the pre-0.5 X25519 copies) and the
-- account_kem binding (0182), which are no longer read or written; dropping them is an owner decision (a pre-0.5
-- server's copy there is its only owner-held disk-key backup).
CREATE TABLE IF NOT EXISTS disk_backups (
  server_domain TEXT PRIMARY KEY,
  server_id     TEXT NOT NULL,
  account_id    TEXT NOT NULL,
  umk_epoch     INTEGER NOT NULL,
  wire_json     TEXT NOT NULL,
  stored_at     INTEGER NOT NULL
);
