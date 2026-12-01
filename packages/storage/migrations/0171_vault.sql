-- Flagship Vault (docs/plans-and-backup-offer.md §10.4). Every id is derived from the account's UMK on its
-- devices; nothing here names an account or a server.
CREATE TABLE IF NOT EXISTS vaults (
  vault_id TEXT PRIMARY KEY,
  owner_pub TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  paid_blocks INTEGER NOT NULL DEFAULT 0,
  paid_until INTEGER NOT NULL DEFAULT 0,
  included_blocks INTEGER NOT NULL DEFAULT 0,
  included_until INTEGER NOT NULL DEFAULT 0,
  used_bytes INTEGER NOT NULL DEFAULT 0,
  high_water_month TEXT,
  high_water_bytes INTEGER NOT NULL DEFAULT 0,
  lapsed_at INTEGER
);
CREATE INDEX IF NOT EXISTS vaults_lapsed ON vaults (lapsed_at);

CREATE TABLE IF NOT EXISTS vault_writers (
  vault_id TEXT NOT NULL,
  writer_pub TEXT NOT NULL,
  slot TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER,
  PRIMARY KEY (vault_id, writer_pub)
);

CREATE TABLE IF NOT EXISTS vault_objects (
  vault_id TEXT NOT NULL,
  slot TEXT NOT NULL,
  object TEXT NOT NULL,
  bytes INTEGER NOT NULL,
  state TEXT NOT NULL,
  upload_id TEXT,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (vault_id, slot, object)
);
CREATE INDEX IF NOT EXISTS vault_objects_uploading ON vault_objects (state, created_at);

-- One batch of included-space tokens per account and month (the tokens themselves are blind).
CREATE TABLE IF NOT EXISTS vault_included_issued (
  username TEXT NOT NULL,
  month TEXT NOT NULL,
  issued_at INTEGER NOT NULL,
  PRIMARY KEY (username, month)
);
