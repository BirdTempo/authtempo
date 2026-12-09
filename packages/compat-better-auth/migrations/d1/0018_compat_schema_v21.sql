-- authtempo compat migration 0018 (plan 14b): core schema version 21.
-- Append-only. Core 21 adds the receipts, the canaries, and the taint of the
-- agent grants. Better Auth has none of them, so ta_agent_receipt and
-- ta_agent_canary are core's own tables in this database, as ta_agent_grant
-- is. So the text is core's DDL of version 21. ta_agent_grant gets seq, not
-- null with the fill 0, so a grant of compat 17 has no receipt. It gets
-- tainted_at and tainted_by, nullable with no default, so a grant of compat
-- 17 is clean. No column of the two new tables has a default. No table here
-- has a foreign key, so a user delete on the Better Auth tables does not
-- reach these rows: the sweep removes them. The text changes no Better Auth
-- row. It names ta_ tables only, so it is the same for every naming and for
-- both variants.
ALTER TABLE ta_agent_grant ADD COLUMN seq INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ta_agent_grant ADD COLUMN tainted_at INTEGER;
ALTER TABLE ta_agent_grant ADD COLUMN tainted_by TEXT;
CREATE TABLE ta_agent_receipt (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  grant_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  root_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  actors TEXT NOT NULL,
  tool TEXT NOT NULL,
  effect TEXT,
  source TEXT,
  units INTEGER NOT NULL,
  details_hash TEXT,
  summary TEXT,
  decision TEXT NOT NULL,
  reason TEXT,
  approval_id TEXT
);
CREATE UNIQUE INDEX ux_ta_agent_receipt__grant_id__seq ON ta_agent_receipt (grant_id, seq);
CREATE INDEX ix_ta_agent_receipt__user_id__id ON ta_agent_receipt (user_id, id);
CREATE INDEX ix_ta_agent_receipt__created_at ON ta_agent_receipt (created_at);
CREATE TABLE ta_agent_canary (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  grant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  value_hash TEXT NOT NULL,
  shape TEXT NOT NULL,
  tripped_at INTEGER
);
CREATE UNIQUE INDEX ux_ta_agent_canary__value_hash ON ta_agent_canary (value_hash);
CREATE INDEX ix_ta_agent_canary__grant_id ON ta_agent_canary (grant_id);
CREATE INDEX ix_ta_agent_canary__user_id ON ta_agent_canary (user_id);
UPDATE ta_meta SET value = '21' WHERE key = 'schema_version';
UPDATE ta_meta SET value = '18' WHERE key = 'compat_better_auth';
