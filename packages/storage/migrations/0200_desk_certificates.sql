-- certificate_orders takes the `desk` class (a helpdesk desk phone's own name, docs/voici-helpdesk.md §2).
-- SQLite can't change a CHECK in place, so the table is rebuilt, as 0133 did. Re-runnable.

CREATE TABLE IF NOT EXISTS certificate_orders_v2 (
  order_id          TEXT PRIMARY KEY CHECK (length(order_id) = 32),
  request_id        TEXT NOT NULL,
  device_pub        TEXT NOT NULL CHECK (length(device_pub) = 64),
  username          TEXT NOT NULL,
  server_domain     TEXT,
  class             TEXT NOT NULL CHECK (class IN ('control', 'apps', 'phone', 'direct', 'desk')),
  reg_gen           INTEGER NOT NULL,
  names             TEXT NOT NULL,
  zone              TEXT NOT NULL,
  csr_b64           TEXT NOT NULL,
  csr_spki_sha256   TEXT NOT NULL,
  order_json        TEXT NOT NULL,
  signature         TEXT NOT NULL,
  status            TEXT NOT NULL CHECK (status IN ('pending', 'issued', 'failed')),
  step              TEXT NOT NULL,
  acme_order_url    TEXT,
  acme_json         TEXT,
  published_at      INTEGER,
  acme_ordered_at   INTEGER,
  chain_pem         TEXT,
  not_before        INTEGER,
  not_after         INTEGER,
  error_code        TEXT,
  error             TEXT,
  lock_until        INTEGER,
  created_at        INTEGER NOT NULL,
  updated_at        INTEGER NOT NULL,
  UNIQUE (device_pub, request_id)
);
INSERT INTO certificate_orders_v2
  SELECT order_id, request_id, device_pub, username, server_domain, class, reg_gen, names, zone, csr_b64, csr_spki_sha256,
         order_json, signature, status, step, acme_order_url, acme_json, published_at, acme_ordered_at, chain_pem,
         not_before, not_after, error_code, error, lock_until, created_at, updated_at
  FROM certificate_orders
  WHERE NOT EXISTS (SELECT 1 FROM certificate_orders_v2);
DROP TABLE IF EXISTS certificate_orders;
ALTER TABLE certificate_orders_v2 RENAME TO certificate_orders;
CREATE INDEX IF NOT EXISTS idx_cert_orders_device ON certificate_orders(device_pub, class, status, created_at);
CREATE INDEX IF NOT EXISTS idx_cert_orders_names ON certificate_orders(names, status, created_at);
CREATE INDEX IF NOT EXISTS idx_cert_orders_zone ON certificate_orders(zone, status, created_at);
CREATE INDEX IF NOT EXISTS idx_cert_orders_ordered ON certificate_orders(acme_ordered_at);
CREATE INDEX IF NOT EXISTS idx_cert_orders_user ON certificate_orders(username, created_at);
CREATE INDEX IF NOT EXISTS idx_cert_orders_pending ON certificate_orders(status, updated_at);
