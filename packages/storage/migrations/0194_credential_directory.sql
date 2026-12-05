-- The account's display name and each credential's own device name in 0.5 (docs/architecture-v2/pq-suites.md §28.1.1,
-- §29.5 `com.profile-write` / `com.device-label`; Q01 P15). Both are sealed on a device under keys from the directory
-- key; `.com` keeps only ciphertext, keyed by the stable accountId (a rename keeps them), and serves them behind the
-- account read token. The legacy `account_profiles` table (keyed by username, signed by the legacy device key) is no
-- longer written.
CREATE TABLE IF NOT EXISTS account_profiles_v3 (
  account_id     TEXT PRIMARY KEY CHECK (length(account_id) = 32),
  revision       INTEGER NOT NULL CHECK (revision > 0),
  key_version    INTEGER NOT NULL CHECK (key_version > 0),
  nonce_hex      TEXT NOT NULL CHECK (length(nonce_hex) = 24),
  ciphertext_hex TEXT NOT NULL,
  signer_cred    TEXT NOT NULL CHECK (length(signer_cred) = 64),
  updated_at     INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS credential_labels (
  account_id TEXT NOT NULL CHECK (length(account_id) = 32),
  cred_id    TEXT NOT NULL CHECK (length(cred_id) = 64),
  label_hex  TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (account_id, cred_id)
);
