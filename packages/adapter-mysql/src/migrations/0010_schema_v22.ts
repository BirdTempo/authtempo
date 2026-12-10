/**
 * Schema version 22 (plan 14c): the approval of an agent action, and the owed
 * signal of a canary trip. `ta_agent_grant` gets `trip_due_at` and
 * `trip_owed` (ruling A14). A trip writes them before its action and clears
 * them after its last signal step. Both are nullable with no default: a grant
 * of version 21 reads null, so it owes no signal. The two column adds are one
 * ALTER with no key, so the step is INSTANT, and InnoDB does not rebuild the
 * table. It adds one row version, not two.
 *
 * The key on `trip_due_at` is a second step (final review M3 of plan 13b). A
 * key has no INSTANT algorithm, so an ALTER with a column and a key runs
 * INPLACE, and InnoDB rebuilds the table for the column. Alone, the key is
 * built INPLACE with no rebuild. test/schema-v22.test.ts reads the row
 * versions of InnoDB to prove that no table was rebuilt. The key serves the
 * sweep step that reads the owed signals past their due time.
 *
 * A new table holds the approvals. It has no unique key: two asks in a race
 * can make two rows of one action (ruling A23). Each read of live rows has
 * `expires_at` after now in its where (ruling A22). The key on (`grant_id`,
 * `expires_at`) serves the action read and the count of one grant. The key on
 * (`user_id`, `expires_at`) serves the tree view and the deletes by user. The
 * read by the id of a retry uses the primary key. Each id is ascii with the
 * width of MYSQL_STRINGS of core, so the widest key is 72 bytes. The other
 * strings are in no key, so they are TEXT. No column of the new table has a
 * default: core writes every field. No step changes a row of an existing
 * table.
 *
 * The column types and the table text are those of schemaDdl(MYSQL) of core
 * on the day of this file (2026-12-10). MySQL 8.0 runs each statement as one
 * atomic statement. The last statement writes the version, so a migration
 * that stops early never reports its version. Append-only: never edit a
 * shipped migration.
 */
export const name = "0010_schema_v22";

export const statements: readonly string[] = [
  "ALTER TABLE `ta_agent_grant` ADD COLUMN `trip_due_at` BIGINT, ADD COLUMN `trip_owed` JSON",
  "ALTER TABLE `ta_agent_grant` ADD KEY `ix_ta_agent_grant__trip_due_at` (`trip_due_at`)",
  "CREATE TABLE `ta_agent_approval` (\n  `id` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,\n  `created_at` BIGINT NOT NULL,\n  `updated_at` BIGINT NOT NULL,\n  `grant_id` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,\n  `user_id` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,\n  `client_id` TEXT NOT NULL,\n  `tool` TEXT NOT NULL,\n  `summary` TEXT,\n  `details_hash` TEXT NOT NULL,\n  `state` TEXT NOT NULL,\n  `expires_at` BIGINT NOT NULL,\n  `decided_at` BIGINT,\n  `notify_due_at` BIGINT,\n  PRIMARY KEY (`id`),\n  KEY `ix_ta_agent_approval__grant_id__expires_at` (`grant_id`, `expires_at`),\n  KEY `ix_ta_agent_approval__user_id__expires_at` (`user_id`, `expires_at`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin",
  "UPDATE `ta_meta` SET `value` = '22' WHERE `key` = 'schema_version'",
];
