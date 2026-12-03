-- authtempo compat migration 0017 (plan 16a): core schema version 20.
-- Append-only. Core 20 adds the client label of a session: the label of
-- handoff.clients whose redirect received the handoff code. Only the handoff
-- redeem sets it. Better Auth's session table gets taClient, nullable with no
-- default and no fill, so a session of compat 16 reads null. The text changes
-- no row. The text of the default naming (camel case), the same for both
-- variants. Another naming: run compatMigration0017Sql("sqlite",
-- resolveNames(options)) for its text.
ALTER TABLE "session" ADD COLUMN "taClient" TEXT;
UPDATE ta_meta SET value = '20' WHERE key = 'schema_version';
UPDATE ta_meta SET value = '17' WHERE key = 'compat_better_auth';
