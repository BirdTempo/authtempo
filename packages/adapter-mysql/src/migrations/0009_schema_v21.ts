/**
 * Schema version 21 (plan 14b): the receipts, the canaries, and the taint of
 * the agent grants. `ta_agent_grant` gets `seq`, `tainted_at`, and
 * `tainted_by`. `seq` is the last receipt number of the grant. It is NOT
 * NULL with the default 0, so a grant of version 20 reads 0: no receipt. The
 * taint columns are nullable with no default: a grant of version 20 reads
 * null, a clean grant. They have no key: each read of them reads the row by
 * id. The three column adds are one ALTER with no key, so the step is
 * INSTANT, and InnoDB does not rebuild the table. It adds one row version,
 * not three. test/schema-v21.test.ts reads the row versions to prove it.
 *
 * A new table holds the receipts. The unique key on (`grant_id`, `seq`)
 * keeps one row for one number of one grant. Its key on (`user_id`, `id`)
 * serves the sweep of a gone user, and its key on `created_at` the retention
 * sweep. A new table holds the canaries (ruling C14: `user_id`, no
 * `root_id`). Core keeps the SHA-256 of a value, never the value. The unique
 * key on `value_hash` serves the lookup of a failed credential. Its key on
 * `grant_id` serves the count of a mint and the delete with the grant rows,
 * and its key on `user_id` the sweep of a gone user. Each id and the hash are
 * ascii with the widths of MYSQL_STRINGS of core, so the widest key is 128
 * bytes. No column of the new tables has a default: core writes every
 * field. No step changes a row of an existing table.
 *
 * The column types and the table text are those of schemaDdl(MYSQL) of core
 * on the day of this file (2026-12-09). MySQL 8.0 runs each statement as one
 * atomic statement. The last statement writes the version, so a migration
 * that stops early never reports its version. Append-only: never edit a
 * shipped migration.
 */
export const name = "0009_schema_v21";

export const statements: readonly string[] = [
  "ALTER TABLE `ta_agent_grant` ADD COLUMN `seq` INT NOT NULL DEFAULT 0, ADD COLUMN `tainted_at` BIGINT, ADD COLUMN `tainted_by` TEXT",
  "CREATE TABLE `ta_agent_receipt` (\n  `id` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,\n  `created_at` BIGINT NOT NULL,\n  `updated_at` BIGINT NOT NULL,\n  `grant_id` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,\n  `seq` INT NOT NULL,\n  `root_id` TEXT NOT NULL,\n  `user_id` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,\n  `client_id` TEXT NOT NULL,\n  `actors` JSON NOT NULL,\n  `tool` TEXT NOT NULL,\n  `effect` TEXT,\n  `source` TEXT,\n  `units` INT NOT NULL,\n  `details_hash` TEXT,\n  `summary` TEXT,\n  `decision` TEXT NOT NULL,\n  `reason` TEXT,\n  `approval_id` TEXT,\n  PRIMARY KEY (`id`),\n  UNIQUE KEY `ux_ta_agent_receipt__grant_id__seq` (`grant_id`, `seq`),\n  KEY `ix_ta_agent_receipt__user_id__id` (`user_id`, `id`),\n  KEY `ix_ta_agent_receipt__created_at` (`created_at`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin",
  "CREATE TABLE `ta_agent_canary` (\n  `id` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,\n  `created_at` BIGINT NOT NULL,\n  `updated_at` BIGINT NOT NULL,\n  `grant_id` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,\n  `user_id` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,\n  `value_hash` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,\n  `shape` TEXT NOT NULL,\n  `tripped_at` BIGINT,\n  PRIMARY KEY (`id`),\n  UNIQUE KEY `ux_ta_agent_canary__value_hash` (`value_hash`),\n  KEY `ix_ta_agent_canary__grant_id` (`grant_id`),\n  KEY `ix_ta_agent_canary__user_id` (`user_id`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin",
  "UPDATE `ta_meta` SET `value` = '21' WHERE `key` = 'schema_version'",
];
