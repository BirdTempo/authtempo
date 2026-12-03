/**
 * Schema version 20 (plan 16a): the client label of a session. `ta_session`
 * gets `client`. It holds the label of `handoff.clients` whose redirect
 * received the handoff code. It tells which redirect received the code, not
 * which program holds the session. Only the handoff redeem sets it, once, at
 * the creation of the session. A hook cannot set it. Every other session
 * holds null. The column is nullable with no default and no fill, so a row of
 * version 19 reads null. It has no key, so it is TEXT with no width
 * (MYSQL_STRINGS of core has no row for it). The column text is that of
 * schemaDdl(MYSQL) of core on the day of this file (2026-12-03). The column
 * add is INSTANT, so InnoDB does not rebuild the table: test/schema-v20.test.ts
 * reads the row versions to prove it. MySQL 8.0 runs each statement as one
 * atomic statement. The last statement writes the version, so a migration that
 * stops early never reports its version. Append-only: never edit a shipped
 * migration.
 */
export const name = "0008_schema_v20";

export const statements: readonly string[] = [
  "ALTER TABLE `ta_session` ADD COLUMN `client` TEXT",
  "UPDATE `ta_meta` SET `value` = '20' WHERE `key` = 'schema_version'",
];
