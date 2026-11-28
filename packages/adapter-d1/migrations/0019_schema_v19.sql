-- authtempo schema version 19 for D1 (SQLite): the agent grants (plan 14a).
-- Append-only: never edit a shipped migration. ta_oauth_token gets grant_id,
-- nullable with no default, and an index on it. So a refresh row of version
-- 18 reads a null grant_id: it is a plain grant, not an agent grant. A new
-- table holds the agent grants. Each grant row has a user_id, so the account
-- delete removes it. No column of the new table has a default: core writes
-- every field. path holds each grant id from the root, each followed by a
-- slash, and its unique key keeps one row for one path. This file changes no
-- row of an existing table. JSON is TEXT, and dates are INTEGER epoch
-- milliseconds. The columns keep the field order of the schema.
ALTER TABLE ta_oauth_token ADD COLUMN grant_id TEXT;
CREATE INDEX ix_ta_oauth_token__grant_id ON ta_oauth_token (grant_id);
CREATE TABLE ta_agent_grant (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  root_id TEXT NOT NULL,
  parent_id TEXT,
  path TEXT NOT NULL,
  depth INTEGER NOT NULL,
  user_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  root_client_id TEXT NOT NULL,
  agent_name TEXT NOT NULL,
  purpose TEXT NOT NULL,
  scopes TEXT NOT NULL,
  resource TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  ended_at INTEGER,
  end_reason TEXT,
  ended_by TEXT,
  dpop_jkt TEXT,
  units_total INTEGER,
  units_left INTEGER,
  per_minute INTEGER,
  children INTEGER NOT NULL
);
CREATE UNIQUE INDEX ux_ta_agent_grant__path ON ta_agent_grant (path);
CREATE INDEX ix_ta_agent_grant__root_id ON ta_agent_grant (root_id);
CREATE INDEX ix_ta_agent_grant__parent_id ON ta_agent_grant (parent_id);
CREATE INDEX ix_ta_agent_grant__user_id__root_client_id__depth__expires_at ON ta_agent_grant (user_id, root_client_id, depth, expires_at);
CREATE INDEX ix_ta_agent_grant__user_id__id ON ta_agent_grant (user_id, id);
CREATE INDEX ix_ta_agent_grant__client_id__user_id ON ta_agent_grant (client_id, user_id);
CREATE INDEX ix_ta_agent_grant__root_client_id ON ta_agent_grant (root_client_id);
CREATE INDEX ix_ta_agent_grant__expires_at ON ta_agent_grant (expires_at);
-- Ruling T17-R1: the time when the user approved the built-in delegate scope.
-- Nullable with no default and no index: a consent row of version 18 reads null.
ALTER TABLE ta_oauth_consent ADD COLUMN delegate_at INTEGER;

UPDATE ta_meta SET value = '19' WHERE key = 'schema_version';
