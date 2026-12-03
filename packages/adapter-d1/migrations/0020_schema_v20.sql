-- authtempo schema version 20 for D1 (SQLite): the client label of a session
-- (plan 16a). Append-only: never edit a shipped migration. ta_session gets
-- client. It holds the label of handoff.clients whose redirect received the
-- handoff code. It tells which redirect received the code, not which program
-- holds the session. Only the handoff redeem sets it, once, at the creation
-- of the session. A hook cannot set it. Every other session holds null.
-- The column is nullable with no default and no fill, so a row of version 19
-- reads null. The statement changes no row, so it has no limit of rows. The
-- columns keep the field order of the schema.
ALTER TABLE ta_session ADD COLUMN client TEXT;

UPDATE ta_meta SET value = '20' WHERE key = 'schema_version';
