-- Cloud recovery record v4, the escrow (docs/architecture-v2/pq-suites.md §32.1; Q01 P12). One row per account
-- made on the 0.5 protocol, keyed by its random accountId (a rename keeps recovery working):
--   `recipient_key_id`  SHA-256(passkey credential id)[0..16], the passkey the blob is sealed to;
--   `passkey_credential_id`, `passkey_cose_hex`, `passkey_alg`  the recovery passkey (RP ID recovery.<apex>), read
--                       from its attestation at setup; its assertion (+ the code check when on) gates the download;
--   `blob`              nonce ‖ AES-256-GCM under the passkey's PRF output (salted by the passphrase), hex;
--   `head_version`, `head_hash`  the head the escrow names (the surface refuses a served chain below it).
-- .com cannot open the blob. Record v3 (`webauthn_recovery_records`) takes no new writes.
CREATE TABLE IF NOT EXISTS recovery_records_v4 (
  account_id            TEXT PRIMARY KEY,
  recipient_key_id      TEXT NOT NULL,
  passkey_credential_id TEXT NOT NULL,
  passkey_cose_hex      TEXT NOT NULL,
  passkey_alg           INTEGER NOT NULL,
  blob                  TEXT NOT NULL,
  head_version          INTEGER NOT NULL,
  head_hash             TEXT NOT NULL,
  created_at            INTEGER NOT NULL,
  updated_at            INTEGER NOT NULL
);
