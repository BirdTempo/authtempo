/**
 * authtempo schema version 22 for Postgres: the approval of an agent action, and
 * the owed signal of a canary trip (plan 14c). Append-only: never edit a
 * shipped migration. ta_agent_grant gets trip_due_at and trip_owed (ruling
 * A14). A trip writes them before its action and clears them after its last
 * signal step. Both are nullable with no default: a grant of version 21 reads
 * null, so it owes no signal. With no default, Postgres writes no row for the
 * ALTER. The index on trip_due_at serves the sweep step that reads the owed
 * signals past their due time. A new table holds the approvals. It has no
 * unique key: two asks in a race can make two rows of one action (ruling A23).
 * Each read of live rows has expires_at after now in its where (ruling A22).
 * The index on (grant_id, expires_at) serves the action read and the count of
 * one grant. The index on (user_id, expires_at) serves the tree view and the
 * deletes by user. The read by the id of a retry uses the primary key. No
 * column of the new table has a default: core writes every field. This file
 * changes no row of an existing table. The runner applies the text in one
 * transaction. Each ALTER takes an ACCESS EXCLUSIVE lock on ta_agent_grant
 * until the commit, so each grant read and write waits for the file. The
 * index build reads each grant row one time under that lock. The new table is
 * empty, so its indexes take no time. The columns keep the field order of the
 * schema.
 */
export const name = "0022_schema_v22";
export const sql = `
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
`;
