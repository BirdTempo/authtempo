-- A fixture of a future schema version 20 on D1, for the version gate of
-- authtempo migrate (plan 11c; version 20 since plan 14a). It runs after the
-- nineteen adapter files, as a newer adapter-d1 would. It never ships.
CREATE TABLE ta_future (id TEXT PRIMARY KEY);
UPDATE ta_meta SET value = '20' WHERE key = 'schema_version';
