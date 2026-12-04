-- Configurable feature rights (docs/payments-privacy-and-rails.md "Owner decision — configurable feature rights").
--
-- rights_policies: every published policy, append-only. A publish inserts revision = the newest + 1 only while the
-- newest is still the revision the publisher read (compare-and-set; the primary key makes two racing publishes of the
-- same revision lose to one). The policy active at a time is the highest revision whose activates_at has come;
-- activates_at never goes back below an earlier revision's, so the active revision only climbs. Bringing back an older
-- policy publishes its text again as a new, higher revision (`reactivates` names the one it copied). The rows are the
-- audit: who published (an operator label, never an account), when, why, and the digest of exactly what.
--
-- policy_json is the canonical JSON of @flagship/protocol RightsPolicy; digest is rightsPolicyDigest over it.
-- Revision 1 is the seed: exactly the rights the code enforced on 2026-12-04 (the rights inventory).
--
-- Re-runnable: the CREATE is guarded and the seed only inserts when missing.
CREATE TABLE IF NOT EXISTS rights_policies (
  revision      INTEGER PRIMARY KEY CHECK (revision >= 1),
  policy_json   TEXT NOT NULL,
  digest        TEXT NOT NULL,
  activates_at  INTEGER NOT NULL,
  published_at  INTEGER NOT NULL,
  published_by  TEXT NOT NULL,
  note          TEXT NOT NULL DEFAULT '',
  reactivates   INTEGER
);

INSERT OR IGNORE INTO rights_policies (revision, policy_json, digest, activates_at, published_at, published_by, note)
  VALUES (1, '{"plans":{"business":{"cluster-backup.servers":0,"egress.monthly-bytes-per-seat":107374182400,"org.directory-connectors":true,"sync.apps":"unlimited"},"free":{"access-lists.per-server":false,"ai.monthly-tokens":1000000,"cluster-backup.servers":0,"co-manager.shares":5,"custom-domains.count":0,"egress.monthly-bytes":26843545600,"outbound-proxy":false,"sync.apps":0,"vault.included-blocks":0,"voici.name-claims":10,"voici.names":5},"pro":{"access-lists.per-server":true,"ai.monthly-tokens":5000000,"cluster-backup.servers":3,"co-manager.shares":10,"custom-domains.count":1,"egress.monthly-bytes":268435456000,"outbound-proxy":true,"sync.apps":1,"vault.included-blocks":1,"voici.name-claims":100,"voici.names":25},"pro-max":{"access-lists.per-server":true,"ai.monthly-tokens":20000000,"cluster-backup.servers":"unlimited","co-manager.shares":25,"custom-domains.count":"unlimited","egress.monthly-bytes":536870912000,"outbound-proxy":true,"sync.apps":"unlimited","vault.included-blocks":4,"voici.name-claims":500,"voici.names":100}},"v":1}', 'f50a0e9684db8eaa3bffa2b2163022c6b1f3da4250b403259d4050565b4523e5', 0, 0, 'migration-0176', 'seed: the rights enforced on 2026-12-04');
