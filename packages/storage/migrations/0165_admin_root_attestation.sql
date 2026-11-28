-- The admin root a device pins for account-key changes, vouched for by the account key
-- (docs/account-key-rotation.md "Pinning the admin root later"): an admin device publishes it, and a
-- device that joined before devices pinned the root at join pins it at its next unlock.
-- The signed `flagship/admin-root-attestation/v1` JSON; `.com` serves it only while the account key,
-- the admin root and the key epoch it names are still the account's.
-- Apply-once ALTER (README "Non-idempotent"). Apply before the `.com` deploy that reads it.
ALTER TABLE usernames ADD COLUMN admin_root_attestation_json TEXT;
