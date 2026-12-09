/**
 * authtempo schema version 21 for Postgres: the receipts, the canaries, and
 * the taint of the agent grants (plan 14b). Append-only: never edit a shipped
 * migration. ta_agent_grant gets seq, tainted_at, and tainted_by. seq is the
 * last receipt number of the grant. It is NOT NULL with the default 0, so a
 * grant of version 20 reads 0: no receipt. The default is a constant, so
 * Postgres 11 and later keep it in the catalog and write no row for the
 * ALTER. The taint columns are nullable with no default: a grant of version
 * 20 reads null, a clean grant. No index on them: each read of them reads the
 * row by id. A new table holds the receipts. The unique key on (grant_id,
 * seq) keeps one row for one number of one grant. Its index on (user_id, id)
 * serves the sweep of a gone user, and its index on created_at the retention
 * sweep. A new table holds the canaries (ruling C14: user_id, no root_id).
 * Core keeps the SHA-256 of a value, never the value. The unique key on
 * value_hash serves the lookup of a failed credential. Its index on grant_id
 * serves the count of a mint and the delete with the grant rows, and its
 * index on user_id the sweep of a gone user. No column of the new tables has
 * a default: core writes every field. This file changes no row of an
 * existing table. The runner applies the text in one transaction. Each ALTER
 * takes an ACCESS EXCLUSIVE lock on ta_agent_grant until the commit, so each
 * grant read and write waits for the file. The new tables are empty, so their
 * indexes take no time. The columns keep the field order of the schema.
 */
export const name = "0021_schema_v21";
export const sql = `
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
`;
