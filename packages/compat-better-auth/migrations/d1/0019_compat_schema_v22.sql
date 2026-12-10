-- authtempo compat migration 0019 (plan 14c): core schema version 22.
-- Append-only. Core 22 adds the approval of one agent action and the owed
-- signal of a trip. Better Auth has no approval, so ta_agent_approval is
-- core's own table in this database, as ta_agent_grant is. So the text is
-- core's DDL of version 22. ta_agent_grant gets trip_due_at and trip_owed,
-- nullable with no default, so a grant of compat 18 owes no trip signal, and
-- an index on trip_due_at for the sweep. ta_agent_approval has the two
-- indexes of ruling A22, on (grant_id, expires_at) and (user_id, expires_at),
-- and no unique key. No column of the new table has a default. No table here
-- has a foreign key, so a user delete on the Better Auth tables does not
-- reach these rows: the sweep removes them. The text changes no Better Auth
-- row. It names ta_ tables only, so it is the same for every naming and for
-- both variants.
ALTER TABLE ta_agent_grant ADD COLUMN trip_due_at INTEGER;
ALTER TABLE ta_agent_grant ADD COLUMN trip_owed TEXT;
CREATE INDEX ix_ta_agent_grant__trip_due_at ON ta_agent_grant (trip_due_at);
CREATE TABLE ta_agent_approval (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  grant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  tool TEXT NOT NULL,
  summary TEXT,
  details_hash TEXT NOT NULL,
  state TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  decided_at INTEGER,
  notify_due_at INTEGER
);
CREATE INDEX ix_ta_agent_approval__grant_id__expires_at ON ta_agent_approval (grant_id, expires_at);
CREATE INDEX ix_ta_agent_approval__user_id__expires_at ON ta_agent_approval (user_id, expires_at);
UPDATE ta_meta SET value = '22' WHERE key = 'schema_version';
UPDATE ta_meta SET value = '19' WHERE key = 'compat_better_auth';
