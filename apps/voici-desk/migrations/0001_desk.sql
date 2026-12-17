-- The helpdesk Worker's own D1. No phone number, no hash of one and nothing a caller wrote is ever stored here.

-- Attendance. `counter` and `signed_at` are the phone's; NULL when the queue ended the shift itself.
CREATE TABLE IF NOT EXISTS desk_shifts (
  account     TEXT NOT NULL,
  desk        TEXT NOT NULL,
  rep_id      TEXT NOT NULL,
  dir         TEXT NOT NULL,
  counter     INTEGER,
  signed_at   INTEGER,
  received_at INTEGER NOT NULL,
  ended_by    TEXT,
  UNIQUE (account, desk, counter)
);

-- One row per ring of a desk, and how it went.
CREATE TABLE IF NOT EXISTS desk_calls (
  account     TEXT NOT NULL,
  call_id     TEXT NOT NULL,
  desk        TEXT NOT NULL,
  rung_at     INTEGER NOT NULL,
  outcome     TEXT NOT NULL,
  answered_at INTEGER,
  ended_at    INTEGER
);
CREATE INDEX IF NOT EXISTS desk_calls_by_call ON desk_calls (account, call_id);
