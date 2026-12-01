-- Community OHTTP relays (docs/outbound-proxy.md "Community relays"): volunteers' relays, their health and
-- placement, banned operator keys, and the latest CA-signed list. No client data: nothing here says who used a relay.
-- Re-runnable.
CREATE TABLE IF NOT EXISTS ohttp_community_relays (
  relay_id TEXT PRIMARY KEY,
  url TEXT NOT NULL UNIQUE,
  operator_key TEXT NOT NULL,
  contact TEXT NOT NULL DEFAULT '',
  policy TEXT NOT NULL,
  registered_at INTEGER NOT NULL,
  state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'active', 'paused', 'banned')),
  last_check_at INTEGER,
  last_check_ok INTEGER,
  last_check_detail TEXT,
  consecutive_failures INTEGER NOT NULL DEFAULT 0,
  healthy_since INTEGER,
  checks_ok INTEGER NOT NULL DEFAULT 0,
  checks_failed INTEGER NOT NULL DEFAULT 0,
  ip_prefix TEXT,
  asn TEXT,
  placed_at INTEGER
);
CREATE INDEX IF NOT EXISTS ohttp_community_relays_operator ON ohttp_community_relays (operator_key);
CREATE INDEX IF NOT EXISTS ohttp_community_relays_check ON ohttp_community_relays (last_check_at);
CREATE TABLE IF NOT EXISTS ohttp_banned_operators (
  operator_key TEXT PRIMARY KEY,
  at INTEGER NOT NULL,
  reason TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS ohttp_community_list (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  body TEXT NOT NULL
);
