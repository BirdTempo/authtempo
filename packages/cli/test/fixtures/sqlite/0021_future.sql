-- A fixture of a future schema version 21 on SQLite, for the version gate of
-- authtempo migrate (plan 12g Task 6). Plan 16a moved it from version 20 to 21.
-- On top of 0020: it adds a table, moves the version, and records its name in
-- the runner's table, as a newer adapter-sqlite would. It never ships.
CREATE TABLE ta_future (id TEXT PRIMARY KEY);
UPDATE ta_meta SET value = '21' WHERE key = 'schema_version';
INSERT INTO ta_migrations (name, applied_at) VALUES ('0021_future', 0);
