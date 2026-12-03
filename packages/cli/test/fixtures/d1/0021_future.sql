-- A fixture of a future schema version 21 on D1, for the version gate of
-- authtempo migrate (plan 11c; version 21 since plan 16a). It runs after the
-- twenty adapter files, as a newer adapter-d1 would. It never ships.
CREATE TABLE ta_future (id TEXT PRIMARY KEY);
UPDATE ta_meta SET value = '21' WHERE key = 'schema_version';
