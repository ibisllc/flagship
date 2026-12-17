-- The Enterprise plan (docs/voici-helpdesk.md §11): what an org needs for the call suite. Separate from
-- orgs.plan_tier, which seat spending rewrites and whose trial default must not grant it. Only the operator sets it:
-- by an admin call, or by a single-use code sold for cash (only its hash is kept).
--
-- Re-runnable: CREATE ... IF NOT EXISTS.
CREATE TABLE IF NOT EXISTS org_enterprise (
  org_id     TEXT PRIMARY KEY,
  until      INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS enterprise_codes (
  code_hash TEXT PRIMARY KEY,
  days      INTEGER NOT NULL,
  day       TEXT NOT NULL,
  org_id    TEXT
);
