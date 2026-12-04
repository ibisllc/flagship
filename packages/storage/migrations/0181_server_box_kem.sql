-- The box's X-Wing receive key (packages/protocol/src/boxKem.ts, pq-suites.md §23, 0.5 PQ gate B-11):
-- keyd holds it next to the STK, and the STK's hybrid key vouches for it (flagship/box-kem-binding/v1).
-- .com stores the verified wire only when it verifies under the stored box-stk binding of the STK the
-- server has now, and serves it publicly; phones verify it again before sealing the SWK, the CGK and
-- re-keys to it. The newest issued_at per server wins (or any wire for another STK).
-- Re-runnable.
CREATE TABLE IF NOT EXISTS server_box_kem (
  server_domain  TEXT PRIMARY KEY,
  stk_pub_hex    TEXT NOT NULL,
  kem_pub_hex    TEXT NOT NULL,
  issued_at      INTEGER NOT NULL,
  wire_json      TEXT NOT NULL,
  stored_at      INTEGER NOT NULL
);
