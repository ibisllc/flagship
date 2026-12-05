-- Cloud recovery records v4, one per admin person, and the UMK seal (docs/architecture-v2/pq-suites.md §32.1 R2;
-- Q01 P12R). Replaces 0186's one-row-per-account `recovery_records_v4`, which never held a production row (0.5 is a
-- clean cutover), so it is dropped here. Re-running this file is safe: the new table is IF NOT EXISTS and the old one
-- is already gone.
--   `person_id`        the admin person the factors belong to (§28.1 `people[]`);
--   `escrow_digest`    SHA-256(blob), what the state's `people[P].recovery.escrowDigest` names;
--   `state`            'staged' beside the hop (or recovery proposal) naming the digest, 'active' once that hop is the
--                      head; activating one drops the person's other rows, retiring the person's factors drops all;
--   `recipient_key_id`, `passkey_*`  the person's recovery passkey (RP ID recovery.<apex>), read from its attestation;
--   `blob`             the record (nonce ‖ AES-256-GCM under the passkey's PRF output, salted by the passphrase), hex;
--   `umk_seal`, `umk_epoch`  `flagship/escrow-umk/v1`: UMK ‖ SRK sealed to the person's escrow KEM key, hex.
-- .com can open neither the blob nor the seal.
DROP TABLE IF EXISTS recovery_records_v4;
CREATE TABLE IF NOT EXISTS recovery_escrow_v4 (
  account_id            TEXT NOT NULL,
  person_id             TEXT NOT NULL,
  escrow_digest         TEXT NOT NULL,
  state                 TEXT NOT NULL CHECK (state IN ('active', 'staged')),
  recipient_key_id      TEXT NOT NULL,
  passkey_credential_id TEXT NOT NULL,
  passkey_cose_hex      TEXT NOT NULL,
  passkey_alg           INTEGER NOT NULL,
  blob                  TEXT NOT NULL,
  umk_seal              TEXT NOT NULL,
  umk_epoch             INTEGER NOT NULL,
  created_at            INTEGER NOT NULL,
  updated_at            INTEGER NOT NULL,
  PRIMARY KEY (account_id, person_id, escrow_digest)
);
CREATE UNIQUE INDEX IF NOT EXISTS recovery_escrow_v4_active ON recovery_escrow_v4 (account_id, person_id) WHERE state = 'active';
