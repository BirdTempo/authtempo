/**
 * Schema version 19 (plan 14a): the agent grants. `ta_oauth_token` gets
 * `grant_id`, nullable with no default, and a key on it. So a refresh row of
 * version 18 reads a null `grant_id`: it is a plain grant, not an agent
 * grant. A new table holds the agent grants. Each grant row has a `user_id`,
 * so the account delete removes it. No column of the new table has a
 * default: core writes every field. `path` holds each grant id from the
 * root, each followed by a slash. It is ascii with the width of
 * MYSQL_STRINGS of core (150: 5 parts of 30), so its unique key fits the key
 * limit. No step changes a row of an existing table. The column types and
 * the table text are those of schemaDdl(MYSQL) of core on the day of this
 * file (2026-11-27). MySQL 8.0 runs each statement as one atomic statement.
 * The last statement writes the version, so a migration that stops early
 * never reports its version. Append-only: never edit a shipped migration.
 *
 * The column and the key of `ta_oauth_token` are two statements (final
 * review M3 of plan 13b). A key has no INSTANT algorithm, so an ALTER with a
 * column and a key runs INPLACE, and InnoDB rebuilds the table for the
 * column. Alone, the column add is INSTANT, and the key is then built
 * INPLACE with no rebuild. test/schema-v19.test.ts reads the row versions of
 * InnoDB to prove that no table was rebuilt.
 *
 * `ta_oauth_consent` gets `delegate_at` (ruling T17-R1): the time when the
 * user approved the built-in delegate scope. It is nullable with no default
 * and no key, so its add is INSTANT, and a consent row of version 18 reads
 * null.
 */
export const name = "0007_schema_v19";

export const statements: readonly string[] = [
  "ALTER TABLE `ta_oauth_token` ADD COLUMN `grant_id` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin",
  "ALTER TABLE `ta_oauth_token` ADD KEY `ix_ta_oauth_token__grant_id` (`grant_id`)",
  "CREATE TABLE `ta_agent_grant` (\n  `id` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,\n  `created_at` BIGINT NOT NULL,\n  `updated_at` BIGINT NOT NULL,\n  `root_id` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,\n  `parent_id` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin,\n  `path` VARCHAR(150) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,\n  `depth` INT NOT NULL,\n  `user_id` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,\n  `client_id` VARCHAR(2048) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,\n  `root_client_id` VARCHAR(2048) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,\n  `agent_name` TEXT NOT NULL,\n  `purpose` TEXT NOT NULL,\n  `scopes` JSON NOT NULL,\n  `resource` TEXT NOT NULL,\n  `expires_at` BIGINT NOT NULL,\n  `ended_at` BIGINT,\n  `end_reason` TEXT,\n  `ended_by` TEXT,\n  `dpop_jkt` TEXT,\n  `units_total` INT,\n  `units_left` INT,\n  `per_minute` INT,\n  `children` INT NOT NULL,\n  PRIMARY KEY (`id`),\n  UNIQUE KEY `ux_ta_agent_grant__path` (`path`),\n  KEY `ix_ta_agent_grant__root_id` (`root_id`),\n  KEY `ix_ta_agent_grant__parent_id` (`parent_id`),\n  KEY `ix_ta_agent_grant__user_id__root_client_id__depth__expires_at` (`user_id`, `root_client_id`, `depth`, `expires_at`),\n  KEY `ix_ta_agent_grant__user_id__id` (`user_id`, `id`),\n  KEY `ix_ta_agent_grant__client_id__user_id` (`client_id`, `user_id`),\n  KEY `ix_ta_agent_grant__root_client_id` (`root_client_id`),\n  KEY `ix_ta_agent_grant__expires_at` (`expires_at`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin",
  "ALTER TABLE `ta_oauth_consent` ADD COLUMN `delegate_at` BIGINT",
  "UPDATE `ta_meta` SET `value` = '19' WHERE `key` = 'schema_version'",
];
