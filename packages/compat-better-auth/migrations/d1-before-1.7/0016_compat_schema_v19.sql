-- authtempo compat migration 0016 (plan 14a): core schema version 19.
-- Append-only. Core 19 adds the agent grants. Better Auth has no agent
-- grant, so ta_agent_grant is core's own table in this database, as
-- ta_oauth_token is. So the text is the statements of core 0019.
-- ta_oauth_token gets grant_id, nullable with no default, so a refresh row
-- of compat 15 reads null in it. No column of ta_agent_grant has a default.
-- The text changes no row. It names ta_ tables only, so it is the same for
-- every naming and for both variants.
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
ALTER TABLE ta_oauth_consent ADD COLUMN delegate_at INTEGER;
UPDATE ta_meta SET value = '19' WHERE key = 'schema_version';
UPDATE ta_meta SET value = '16' WHERE key = 'compat_better_auth';
