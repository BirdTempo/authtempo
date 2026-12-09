-- A fixture of a future schema version 22, for the version gate of
-- authtempo migrate (plan 11c; version 22 since plan 14b). On top of 0021: it
-- adds a table, moves the version, and records its name, as a newer
-- adapter-postgres would. It never ships.
CREATE TABLE ta_future (id text PRIMARY KEY);
UPDATE ta_meta SET value = '22' WHERE key = 'schema_version';
INSERT INTO ta_migrations (name) VALUES ('0022_future');
