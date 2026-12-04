-- Live sync's write lease, "the crown" (docs/app-sync-and-failover.md §10): one row per account and app, the term
-- `.com` last granted and the server that may write. A new term replaces the row only by compare-and-set on its old
-- values (term, holder, confirmed_at), so two servers asking at once never both get a term. `confirmed_at` is the
-- holder's newest renewal; another server gets a higher term only once it is older than the stale window (90 s).
CREATE TABLE IF NOT EXISTS app_sync_crowns (
  username      TEXT NOT NULL,
  service_id    TEXT NOT NULL,
  term          INTEGER NOT NULL CHECK (term >= 1),
  holder        TEXT NOT NULL,
  granted_at    INTEGER NOT NULL,
  confirmed_at  INTEGER NOT NULL,
  PRIMARY KEY (username, service_id)
);
CREATE INDEX IF NOT EXISTS idx_app_sync_crowns_holder ON app_sync_crowns(holder);
