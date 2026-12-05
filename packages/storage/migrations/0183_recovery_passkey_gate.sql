-- Cloud recovery keeps nothing derived from the recovery passphrase (0.5, owner decision 2026-12-04;
-- docs/recovery-passkey-gate.md). The recovery passkey's assertion alone gates the download; the passphrase only
-- selects the PRF salt on the device.
--
-- 1. The admin's optional code check on the download: one row per account. `secret_encrypted` is the authenticator
--    secret under FLAGSHIP_TOTP_KEK (NULL while the check is off), `changed_at` the issuedAt of the admin-signed
--    change that set it (a later change must be newer), `order_json` that signed change.
CREATE TABLE IF NOT EXISTS recovery_totp (
  username         TEXT PRIMARY KEY,
  secret_encrypted TEXT,
  changed_at       INTEGER NOT NULL,
  order_json       TEXT NOT NULL
);

-- 2. A v2 signed claim names the passphrase-derived fetch-token and PRF-salt hashes. Those rows become unsigned
--    (legacy): the wrapped keys and the passkey stay, so recovery keeps working, and the owner's next setup writes
--    a v3 record over them (prior "legacy"). Re-runnable.
UPDATE webauthn_recovery_records
   SET record_digest_hex = NULL, generation = NULL, signed_claim_json = NULL, signature_hex = NULL
 WHERE signed_claim_json IS NOT NULL
   AND (signed_claim_json LIKE '%fetchTokenHashHex%' OR signed_claim_json LIKE '%prfSaltHashHex%');

-- 3. The two hash columns themselves. Apply-once (a re-run stops here with "no such column"; 1 and 2 above
--    have already run again harmlessly).
ALTER TABLE webauthn_recovery_records DROP COLUMN fetch_token_hash;
ALTER TABLE webauthn_recovery_records DROP COLUMN prf_salt_hash;
