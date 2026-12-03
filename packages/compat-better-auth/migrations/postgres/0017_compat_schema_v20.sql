ALTER TABLE "session" ADD COLUMN "taClient" text;
UPDATE ta_meta SET value = '20' WHERE key = 'schema_version';
UPDATE ta_meta SET value = '17' WHERE key = 'compat_better_auth';
