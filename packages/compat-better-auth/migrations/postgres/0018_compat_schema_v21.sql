ALTER TABLE ta_agent_grant ADD COLUMN seq integer NOT NULL DEFAULT 0;
ALTER TABLE ta_agent_grant ADD COLUMN tainted_at timestamptz;
ALTER TABLE ta_agent_grant ADD COLUMN tainted_by text;
CREATE TABLE ta_agent_receipt (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  grant_id text NOT NULL,
  seq integer NOT NULL,
  root_id text NOT NULL,
  user_id text NOT NULL,
  client_id text NOT NULL,
  actors jsonb NOT NULL,
  tool text NOT NULL,
  effect text,
  source text,
  units integer NOT NULL,
  details_hash text,
  summary text,
  decision text NOT NULL,
  reason text,
  approval_id text
);
CREATE UNIQUE INDEX ux_ta_agent_receipt__grant_id__seq ON ta_agent_receipt (grant_id, seq);
CREATE INDEX ix_ta_agent_receipt__user_id__id ON ta_agent_receipt (user_id, id);
CREATE INDEX ix_ta_agent_receipt__created_at ON ta_agent_receipt (created_at);
CREATE TABLE ta_agent_canary (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  grant_id text NOT NULL,
  user_id text NOT NULL,
  value_hash text NOT NULL,
  shape text NOT NULL,
  tripped_at timestamptz
);
CREATE UNIQUE INDEX ux_ta_agent_canary__value_hash ON ta_agent_canary (value_hash);
CREATE INDEX ix_ta_agent_canary__grant_id ON ta_agent_canary (grant_id);
CREATE INDEX ix_ta_agent_canary__user_id ON ta_agent_canary (user_id);
UPDATE ta_meta SET value = '21' WHERE key = 'schema_version';
UPDATE ta_meta SET value = '18' WHERE key = 'compat_better_auth';
