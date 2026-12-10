ALTER TABLE ta_agent_grant ADD COLUMN trip_due_at timestamptz;
ALTER TABLE ta_agent_grant ADD COLUMN trip_owed jsonb;
CREATE INDEX ix_ta_agent_grant__trip_due_at ON ta_agent_grant (trip_due_at);
CREATE TABLE ta_agent_approval (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  grant_id text NOT NULL,
  user_id text NOT NULL,
  client_id text NOT NULL,
  tool text NOT NULL,
  summary text,
  details_hash text NOT NULL,
  state text NOT NULL,
  expires_at timestamptz NOT NULL,
  decided_at timestamptz,
  notify_due_at timestamptz
);
CREATE INDEX ix_ta_agent_approval__grant_id__expires_at ON ta_agent_approval (grant_id, expires_at);
CREATE INDEX ix_ta_agent_approval__user_id__expires_at ON ta_agent_approval (user_id, expires_at);
UPDATE ta_meta SET value = '22' WHERE key = 'schema_version';
UPDATE ta_meta SET value = '19' WHERE key = 'compat_better_auth';
