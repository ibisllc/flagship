-- Recovering the admin key after the device that held it is lost (docs/account-key-rotation.md "Lost the device that
-- held the admin key"): one row per account for the newest request. `.com` releases the escrowed admin root
-- (webauthn_recovery_records.wrapped_admin_root_b64) to the request key only once `completes_at` passed and nobody
-- vetoed; `blocked_key_hex` is a vetoed request key that may not ask again before `blocked_until`.
-- Idempotent: apply before the `.com` deploy that reads it.
CREATE TABLE IF NOT EXISTS admin_root_recoveries (
  username            TEXT PRIMARY KEY,
  request_pub_hex     TEXT NOT NULL,
  admin_root_pub_hex  TEXT NOT NULL,
  initiated_at        INTEGER NOT NULL,
  completes_at        INTEGER NOT NULL,
  ended_at            INTEGER,
  end_kind            TEXT,
  vetoed_by_hex       TEXT,
  released_at         INTEGER,
  blocked_key_hex     TEXT,
  blocked_until       INTEGER
);
