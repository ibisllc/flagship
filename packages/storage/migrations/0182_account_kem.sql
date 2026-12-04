-- The account's X-Wing receive key (packages/protocol/src/diskDeposit.ts, pq-suites.md §24, 0.5 PQ gate B-12):
-- derived from the account root on every device, vouched for by the account key (IRK) with
-- flagship/account-kem-binding/v1. The installer and the box seal the disk key's copy on .com to it. .com
-- stores the wire only when it verifies under the account's registered IRK; readers verify it again under the
-- IRK they pin. The newest issued_at wins, or any wire for another IRK (an account-key change).
-- Re-runnable.
CREATE TABLE IF NOT EXISTS account_kem (
  username       TEXT PRIMARY KEY,
  irk_pub_hex    TEXT NOT NULL,
  kem_pub_hex    TEXT NOT NULL,
  issued_at      INTEGER NOT NULL,
  wire_json      TEXT NOT NULL,
  stored_at      INTEGER NOT NULL
);
