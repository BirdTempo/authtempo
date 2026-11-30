/**
 * authtempo schema version 19 for Postgres: the agent grants (plan 14a).
 * Append-only: never edit a shipped migration. ta_oauth_token gets grant_id,
 * nullable with no default, and an index on it. So a refresh row of version
 * 18 reads a null grant_id: it is a plain grant, not an agent grant. A new
 * table holds the agent grants. Each grant row has a user_id, so the account
 * delete removes it. No column of the new table has a default: core writes
 * every field. path holds each grant id from the root, each followed by a
 * slash, and its unique key keeps one row for one path. This file changes no
 * row of an existing table. ta_oauth_consent gets delegate_at (ruling
 * T17-R1): the time when the user approved the built-in delegate scope,
 * nullable with no default and no index, so a consent row of version 18 reads
 * null. The runner applies the text in one transaction.
 * The columns keep the field order of the schema.
 */
export const name = "0019_schema_v19";
export const sql = `
ALTER TABLE ta_oauth_token ADD COLUMN grant_id text;
CREATE INDEX ix_ta_oauth_token__grant_id ON ta_oauth_token (grant_id);
CREATE TABLE ta_agent_grant (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  root_id text NOT NULL,
  parent_id text,
  path text NOT NULL,
  depth integer NOT NULL,
  user_id text NOT NULL,
  client_id text NOT NULL,
  root_client_id text NOT NULL,
  agent_name text NOT NULL,
  purpose text NOT NULL,
  scopes jsonb NOT NULL,
  resource text NOT NULL,
  expires_at timestamptz NOT NULL,
  ended_at timestamptz,
  end_reason text,
  ended_by text,
  dpop_jkt text,
  units_total integer,
  units_left integer,
  per_minute integer,
  children integer NOT NULL
);
CREATE UNIQUE INDEX ux_ta_agent_grant__path ON ta_agent_grant (path);
CREATE INDEX ix_ta_agent_grant__root_id ON ta_agent_grant (root_id);
CREATE INDEX ix_ta_agent_grant__parent_id ON ta_agent_grant (parent_id);
CREATE INDEX ix_ta_agent_grant__user_id__root_client_id__depth__expires_at ON ta_agent_grant (user_id, root_client_id, depth, expires_at);
CREATE INDEX ix_ta_agent_grant__user_id__id ON ta_agent_grant (user_id, id);
CREATE INDEX ix_ta_agent_grant__client_id__user_id ON ta_agent_grant (client_id, user_id);
CREATE INDEX ix_ta_agent_grant__root_client_id ON ta_agent_grant (root_client_id);
CREATE INDEX ix_ta_agent_grant__expires_at ON ta_agent_grant (expires_at);
ALTER TABLE ta_oauth_consent ADD COLUMN delegate_at timestamptz;

UPDATE ta_meta SET value = '19' WHERE key = 'schema_version';
`;
