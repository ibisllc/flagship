-- Boot unlock v3 at `.com` (docs/architecture-v2/pq-suites.md §30.4-§30.9, q01-plan-v2 P18): the parked unlock request, its
-- reply and the unattended-start leases, each stored as the signed wire the box and the apps already verify, with the few
-- columns `.com` needs to find, expire and clean them. `.com` is a mailbox here, never an authority: it checks the signer's
-- permission on its effective head before keeping a reply or a lease, and the box checks everything again from /boot.
--
-- boot_unlock_requests: one row per live request, keyed by the server (the STK hybrid key id) and the request nonce. The
-- request lives until its own expiresAt (at most 6 h, §30.8); a reply, when it comes, stays on the row (the box's claim
-- and use marks are its own) and the row goes 24 h after the request expired.
CREATE TABLE IF NOT EXISTS boot_unlock_requests (
  server_id      TEXT NOT NULL CHECK (length(server_id) = 64),
  nonce          TEXT NOT NULL CHECK (length(nonce) = 64),
  account_id     TEXT NOT NULL CHECK (length(account_id) = 32),
  server_domain  TEXT NOT NULL,
  request_json   TEXT NOT NULL,
  proj_version   INTEGER NOT NULL,
  share_gen      INTEGER NOT NULL,
  posted_at      INTEGER NOT NULL,
  expires_at     INTEGER NOT NULL,
  last_push_at   INTEGER NOT NULL DEFAULT 0,
  reply_json     TEXT,
  reply_signer   TEXT,
  replied_at     INTEGER,
  PRIMARY KEY (server_id, nonce)
);
CREATE INDEX IF NOT EXISTS boot_unlock_requests_account ON boot_unlock_requests (account_id, expires_at);
CREATE INDEX IF NOT EXISTS boot_unlock_requests_expiry ON boot_unlock_requests (expires_at);

-- boot_leases_v4: the lease a credential holding lease:<server> deposited for an unattended start, at most 4 per server
-- (the TPM's slots, §30.9 step 8) and only while the server's unlockMode is "lease" (O-11).
CREATE TABLE IF NOT EXISTS boot_leases_v4 (
  server_id      TEXT NOT NULL CHECK (length(server_id) = 64),
  lease_id       TEXT NOT NULL CHECK (length(lease_id) = 32),
  account_id     TEXT NOT NULL CHECK (length(account_id) = 32),
  cred_id        TEXT NOT NULL CHECK (length(cred_id) = 64),
  auth_version   INTEGER NOT NULL,
  share_gen      INTEGER NOT NULL,
  lease_json     TEXT NOT NULL,
  issued_at      INTEGER NOT NULL,
  expires_at     INTEGER NOT NULL,
  deposited_at   INTEGER NOT NULL,
  PRIMARY KEY (server_id, lease_id)
);
CREATE INDEX IF NOT EXISTS boot_leases_v4_expiry ON boot_leases_v4 (expires_at);
