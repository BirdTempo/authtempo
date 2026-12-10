-- authtempo schema version 22 for D1 (SQLite): the approval of an agent action,
-- and the owed signal of a canary trip (plan 14c). Append-only: never edit a
-- shipped migration. ta_agent_grant gets trip_due_at and trip_owed (ruling A14).
-- A trip writes them before its action and clears them after its last signal
-- step. Both are nullable with no default: a grant of version 21 reads null, so
-- it owes no signal. SQLite reads null for each old row, so the ALTER writes no
-- row. The index on trip_due_at serves the sweep step that reads the owed
-- signals past their due time. Its build reads each grant row one time. A new
-- table holds the approvals. It has no unique key: two asks in a race can make
-- two rows of one action (ruling A23). Each read of live rows has expires_at
-- after now in its where (ruling A22). The index on (grant_id, expires_at)
-- serves the action read and the count of one grant. The index on (user_id,
-- expires_at) serves the tree view and the deletes by user. The read by the id
-- of a retry uses the primary key. Each row has a user_id, so the D1 undo of a
-- user create checks the table. No column of the new table has a default: core
-- writes every field. This file changes no row of an existing table. JSON is
-- TEXT, and dates are INTEGER epoch milliseconds. The columns keep the field
-- order of the schema.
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
