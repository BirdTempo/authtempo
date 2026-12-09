-- A fixture of a future schema version 22 on D1, for the version gate of
-- authtempo migrate (plan 11c; version 22 since plan 14b). It runs after the
-- twenty-one adapter files, as a newer adapter-d1 would. It never ships.
CREATE TABLE ta_future (id TEXT PRIMARY KEY);
UPDATE ta_meta SET value = '22' WHERE key = 'schema_version';
