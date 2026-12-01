-- The marketplace before it opens (docs/marketplace.md): a listing pins its code bundle (stored in R2 under its
-- SHA-256), a takedown that a republish cannot undo, and reports from anyone.
-- Apply-once ALTERs (README "Non-idempotent"). Apply before the `.com` deploy that reads them.
ALTER TABLE marketplace_listings ADD COLUMN bundle_sha256_hex TEXT;
ALTER TABLE marketplace_listings ADD COLUMN bundle_tree_digest TEXT;
ALTER TABLE marketplace_listings ADD COLUMN bundle_bytes INTEGER;
ALTER TABLE marketplace_listings ADD COLUMN taken_down_at INTEGER;
ALTER TABLE marketplace_listings ADD COLUMN takedown_reason TEXT;

-- One row per report. reporter_hash is a keyed hash of the reporter's network (never the address itself), so
-- reports from one network count once.
CREATE TABLE IF NOT EXISTS marketplace_reports (
  report_id TEXT PRIMARY KEY,
  creator TEXT NOT NULL,
  slug TEXT NOT NULL,
  bundle_sha256_hex TEXT,
  reason TEXT NOT NULL CHECK (reason IN ('malware', 'scam', 'illegal', 'abuse', 'copyright', 'other')),
  note TEXT NOT NULL DEFAULT '',
  reporter_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  resolved_at INTEGER,
  resolution TEXT CHECK (resolution IS NULL OR resolution IN ('dismissed', 'taken-down'))
);
CREATE INDEX IF NOT EXISTS idx_marketplace_reports_open ON marketplace_reports (creator, slug, resolved_at);
CREATE INDEX IF NOT EXISTS idx_marketplace_reports_created ON marketplace_reports (created_at);
