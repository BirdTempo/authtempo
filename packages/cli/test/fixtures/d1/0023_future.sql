-- A fixture of a future schema version 23 on D1, for the version gate of
-- authtempo migrate (plan 11c; version 23 since plan 14c). It runs after the
-- twenty-two adapter files, as a newer adapter-d1 would. It never ships.
CREATE TABLE ta_future (id TEXT PRIMARY KEY);
UPDATE ta_meta SET value = '23' WHERE key = 'schema_version';
