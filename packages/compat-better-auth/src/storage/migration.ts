import type { PostgresClient } from "@authtempo/adapter-postgres";
import { SQLITE_MIGRATIONS_TABLE_SQL, type SqliteDriver } from "@authtempo/adapter-sqlite";
import { StorageError } from "@authtempo/core";
import {
  assertSchemaValue,
  META_TABLE,
  SCHEMA_VERSION_KEY,
  schemaVersionGate,
} from "@authtempo/core/sql";
import { ISSUERS } from "./mapping.js";
import { type BaseTable, BETTER_AUTH_TABLES, type BetterAuthTable, type Names } from "./names.js";
import { placeholderSql } from "./placeholder.js";

/**
 * The lowest `compat_better_auth` value this code reads. Migration 0002
 * writes 2 and migration 0003 writes 3, so that the Postgres runner applies
 * each once. The mapping of Better Auth's tables does not change in either:
 * 0002 adds no table, and 0003 adds core's own `ta_totp` and
 * `ta_trusted_device` (plan 9f). So the floor stays 1. Core's gate on
 * `schema_version` is the check that needs 0002 and 0003.
 */
export const COMPAT_SCHEMA_VERSION = 1;
export const COMPAT_META_KEY = "compat_better_auth";
export const MIGRATION_NAME = "0001_compat_better_auth";
export const MIGRATION_0002_NAME = "0002_compat_schema_v5";

/**
 * Migration 0002 (plan 8b): core's schema version 5. Core 5 adds the
 * `apiToken` model, which this package does not map (`UNMAPPED_MODELS`), so
 * no table changes. Core's gate compares `schema_version` with
 * SCHEMA_VERSION, so without this file the storage refuses to start. The
 * text is the same for both dialects, both D1 variants, and every naming: it
 * touches ta_meta only. Append-only.
 */
export const COMPAT_MIGRATION_0002_SQL =
  "UPDATE ta_meta SET value = '5' WHERE key = 'schema_version';\nUPDATE ta_meta SET value = '2' WHERE key = 'compat_better_auth';\n";

export const MIGRATION_0003_NAME = "0003_compat_schema_v6";

/**
 * Migration 0003 (plan 9f): core's schema version 6. Core 6 adds the
 * `totp` and `trustedDevice` models. Better Auth has no table that fits
 * them, so this migration creates core's own two tables, with core 0006's
 * names, columns, and indexes, beside the Better Auth tables
 * (`CORE_TABLE_MODELS`). The text is the same for every naming and for both
 * D1 variants: it names `ta_` tables only, in the first schema of the search
 * path, as ta_meta. The two dialects differ in their column types only.
 * Append-only.
 */
export const COMPAT_MIGRATION_0003_SQL: Readonly<Record<"postgres" | "sqlite", string>> = {
  postgres: `CREATE TABLE ta_totp (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  user_id text NOT NULL,
  secret text NOT NULL,
  enabled_at timestamptz,
  last_step bigint NOT NULL,
  backup_codes jsonb NOT NULL
);
CREATE UNIQUE INDEX ux_ta_totp__user_id ON ta_totp (user_id);
CREATE TABLE ta_trusted_device (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  user_id text NOT NULL,
  token_hash text NOT NULL,
  expires_at timestamptz NOT NULL,
  last_seen_at timestamptz NOT NULL
);
CREATE UNIQUE INDEX ux_ta_trusted_device__token_hash ON ta_trusted_device (token_hash);
CREATE INDEX ix_ta_trusted_device__user_id ON ta_trusted_device (user_id);
UPDATE ta_meta SET value = '6' WHERE key = 'schema_version';
UPDATE ta_meta SET value = '3' WHERE key = 'compat_better_auth';
`,
  sqlite: `CREATE TABLE ta_totp (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  user_id TEXT NOT NULL,
  secret TEXT NOT NULL,
  enabled_at INTEGER,
  last_step INTEGER NOT NULL,
  backup_codes TEXT NOT NULL
);
CREATE UNIQUE INDEX ux_ta_totp__user_id ON ta_totp (user_id);
CREATE TABLE ta_trusted_device (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  user_id TEXT NOT NULL,
  token_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX ux_ta_trusted_device__token_hash ON ta_trusted_device (token_hash);
CREATE INDEX ix_ta_trusted_device__user_id ON ta_trusted_device (user_id);
UPDATE ta_meta SET value = '6' WHERE key = 'schema_version';
UPDATE ta_meta SET value = '3' WHERE key = 'compat_better_auth';
`,
};

export const MIGRATION_0004_NAME = "0004_compat_schema_v7";

/**
 * Migration 0004 (plan 9g): core's schema version 7. Core 7 adds the `jwk`,
 * `oauthClient`, `oauthConsent`, and `oauthToken` models. This package maps
 * no Better Auth jwt or OAuth plugin (owner decision of 2026-10-13), and core's
 * minting is off under it, so the tables stay empty until an app moves to
 * core's routes; the migration creates them so that core's version gate and
 * conformance hold. They are core's own tables, with core 0007's names,
 * columns, and indexes, beside the Better Auth tables (`CORE_TABLE_MODELS`).
 * The text is the same for every naming and for both D1 variants. Append-only.
 */
export const COMPAT_MIGRATION_0004_SQL: Readonly<Record<"postgres" | "sqlite", string>> = {
  postgres: `CREATE TABLE ta_jwk (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  public_jwk jsonb NOT NULL,
  private_key text NOT NULL,
  slot text,
  retired_at timestamptz
);
CREATE UNIQUE INDEX ux_ta_jwk__slot ON ta_jwk (slot);
CREATE TABLE ta_oauth_client (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  kind text NOT NULL,
  name text,
  redirect_uris jsonb NOT NULL,
  last_seen_at timestamptz NOT NULL
);
CREATE TABLE ta_oauth_consent (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  user_id text NOT NULL,
  client_id text NOT NULL,
  scopes jsonb NOT NULL
);
CREATE UNIQUE INDEX ux_ta_oauth_consent__client_id__user_id ON ta_oauth_consent (client_id, user_id);
CREATE INDEX ix_ta_oauth_consent__user_id ON ta_oauth_consent (user_id);
CREATE TABLE ta_oauth_token (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  token_hash text NOT NULL,
  family_id text NOT NULL,
  user_id text NOT NULL,
  client_id text NOT NULL,
  scopes jsonb NOT NULL,
  resource text NOT NULL,
  expires_at timestamptz NOT NULL,
  used_at timestamptz
);
CREATE UNIQUE INDEX ux_ta_oauth_token__token_hash ON ta_oauth_token (token_hash);
CREATE INDEX ix_ta_oauth_token__user_id ON ta_oauth_token (user_id);
CREATE INDEX ix_ta_oauth_token__family_id ON ta_oauth_token (family_id);
CREATE INDEX ix_ta_oauth_token__client_id ON ta_oauth_token (client_id);
UPDATE ta_meta SET value = '7' WHERE key = 'schema_version';
UPDATE ta_meta SET value = '4' WHERE key = 'compat_better_auth';
`,
  sqlite: `CREATE TABLE ta_jwk (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  public_jwk TEXT NOT NULL,
  private_key TEXT NOT NULL,
  slot TEXT,
  retired_at INTEGER
);
CREATE UNIQUE INDEX ux_ta_jwk__slot ON ta_jwk (slot);
CREATE TABLE ta_oauth_client (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  kind TEXT NOT NULL,
  name TEXT,
  redirect_uris TEXT NOT NULL,
  last_seen_at INTEGER NOT NULL
);
CREATE TABLE ta_oauth_consent (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  user_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  scopes TEXT NOT NULL
);
CREATE UNIQUE INDEX ux_ta_oauth_consent__client_id__user_id ON ta_oauth_consent (client_id, user_id);
CREATE INDEX ix_ta_oauth_consent__user_id ON ta_oauth_consent (user_id);
CREATE TABLE ta_oauth_token (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  token_hash TEXT NOT NULL,
  family_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  scopes TEXT NOT NULL,
  resource TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER
);
CREATE UNIQUE INDEX ux_ta_oauth_token__token_hash ON ta_oauth_token (token_hash);
CREATE INDEX ix_ta_oauth_token__user_id ON ta_oauth_token (user_id);
CREATE INDEX ix_ta_oauth_token__family_id ON ta_oauth_token (family_id);
CREATE INDEX ix_ta_oauth_token__client_id ON ta_oauth_token (client_id);
UPDATE ta_meta SET value = '7' WHERE key = 'schema_version';
UPDATE ta_meta SET value = '4' WHERE key = 'compat_better_auth';
`,
};

export const MIGRATION_0005_NAME = "0005_compat_schema_v8";

/**
 * Migration 0005 (plan 12c): core's schema version 8. Core 8 adds the
 * `secondFactor` model: the factor apart from its methods. This package
 * keeps the factor in core's own tables (plan 9f), so this migration creates
 * core's `ta_second_factor` beside them, with core 0008's names, columns, and
 * index, and copies each enabled `ta_totp` row into it with the same id: a
 * backup code hash is keyed by the row id, so every stored code stays valid.
 * The text is the same for every naming and for both D1 variants: it names
 * `ta_` tables only. Append-only.
 */
export const COMPAT_MIGRATION_0005_SQL: Readonly<Record<"postgres" | "sqlite", string>> = {
  postgres: `CREATE TABLE ta_second_factor (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  user_id text NOT NULL,
  enabled_at timestamptz NOT NULL,
  methods jsonb NOT NULL,
  backup_codes jsonb NOT NULL,
  backup_codes_version integer NOT NULL
);
CREATE UNIQUE INDEX ux_ta_second_factor__user_id ON ta_second_factor (user_id);
INSERT INTO ta_second_factor (id, created_at, updated_at, user_id, enabled_at, methods, backup_codes, backup_codes_version)
SELECT id, created_at, updated_at, user_id, enabled_at, '["totp"]'::jsonb, backup_codes, 1
FROM ta_totp
WHERE enabled_at IS NOT NULL;
-- A plan 9f setup holds codes of 8 to 12 characters. The person runs the setup again.
DELETE FROM ta_totp WHERE enabled_at IS NULL;
UPDATE ta_meta SET value = '8' WHERE key = 'schema_version';
UPDATE ta_meta SET value = '5' WHERE key = 'compat_better_auth';
`,
  sqlite: `CREATE TABLE ta_second_factor (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  user_id TEXT NOT NULL,
  enabled_at INTEGER NOT NULL,
  methods TEXT NOT NULL,
  backup_codes TEXT NOT NULL,
  backup_codes_version INTEGER NOT NULL
);
CREATE UNIQUE INDEX ux_ta_second_factor__user_id ON ta_second_factor (user_id);
INSERT INTO ta_second_factor (id, created_at, updated_at, user_id, enabled_at, methods, backup_codes, backup_codes_version)
SELECT id, created_at, updated_at, user_id, enabled_at, '["totp"]', backup_codes, 1
FROM ta_totp
WHERE enabled_at IS NOT NULL;
-- A plan 9f setup holds codes of 8 to 12 characters. The person runs the setup again.
DELETE FROM ta_totp WHERE enabled_at IS NULL;
UPDATE ta_meta SET value = '8' WHERE key = 'schema_version';
UPDATE ta_meta SET value = '5' WHERE key = 'compat_better_auth';
`,
};

export const MIGRATION_0006_NAME = "0006_compat_schema_v9";

/**
 * Migration 0006 (plan 12b): core's schema version 9. Core 9 adds the
 * secret version of each sealed value and keyed hash. Core's own tables in
 * this database (`ta_totp`, `ta_second_factor`, `ta_jwk`) get
 * `secret_version`, and Better Auth's `verification` gets
 * `taSecretVersion`, which holds core's field. Every column defaults to 1,
 * the one secret of every value of today. The verification column takes the
 * app's naming, so the text depends on `names`: the D1 files in this package
 * are the text of the default naming, as for 0001. Append-only.
 */
export function compatMigration0006Sql(dialect: "postgres" | "sqlite", n: Names): string {
  const int = dialect === "postgres" ? "integer" : "INTEGER";
  const col = (table: string) =>
    `ALTER TABLE ${table} ADD COLUMN secret_version ${int} NOT NULL DEFAULT 1;`;
  return `${[
    col("ta_totp"),
    col("ta_second_factor"),
    col("ta_jwk"),
    `ALTER TABLE ${n.table("verification")} ADD COLUMN ${n.column("verification", "taSecretVersion")} ${int} NOT NULL DEFAULT 1;`,
    "UPDATE ta_meta SET value = '9' WHERE key = 'schema_version';",
    "UPDATE ta_meta SET value = '6' WHERE key = 'compat_better_auth';",
  ].join("\n")}\n`;
}

export const MIGRATION_0007_NAME = "0007_compat_schema_v10";

/**
 * Migration 0007 (plan 12a): core's schema version 10. Core 10 adds
 * `session.freshAt`, the time a sign-in or a re-authentication last proved
 * the person. Better Auth's `session` gets `taFreshAt`, which holds core's
 * field. It has no default and no fill: a session of today is not fresh, and
 * it re-authenticates once before its first sensitive change. Better Auth
 * ignores the extra column. The column takes the app's naming, so the text
 * depends on `names`: the D1 files in this package are the text of the
 * default naming, as for 0006. Append-only.
 */
export function compatMigration0007Sql(dialect: "postgres" | "sqlite", n: Names): string {
  const date = dialect === "postgres" ? "timestamptz" : "TEXT";
  return `${[
    `ALTER TABLE ${n.table("session")} ADD COLUMN ${n.column("session", "taFreshAt")} ${date};`,
    "UPDATE ta_meta SET value = '10' WHERE key = 'schema_version';",
    "UPDATE ta_meta SET value = '7' WHERE key = 'compat_better_auth';",
  ].join("\n")}\n`;
}

export const MIGRATION_0008_NAME = "0008_compat_schema_v11";

/** The core statements of migration 0008, by dialect: core 0011's text on core's own tables. */
const COMPAT_0008_CORE: Readonly<Record<"postgres" | "sqlite", string>> = {
  postgres: `ALTER TABLE ta_oauth_client ADD COLUMN auth_method text NOT NULL DEFAULT 'none';
ALTER TABLE ta_oauth_client ADD COLUMN secret_hash text;
ALTER TABLE ta_oauth_client ADD COLUMN secret_expires_at timestamptz;
ALTER TABLE ta_oauth_client ADD COLUMN previous_secret_hash text;
ALTER TABLE ta_oauth_client ADD COLUMN previous_secret_until timestamptz;
ALTER TABLE ta_oauth_client ADD COLUMN jwks jsonb;
ALTER TABLE ta_oauth_client ADD COLUMN jwks_uri text;
ALTER TABLE ta_oauth_client ADD COLUMN grant_types jsonb NOT NULL DEFAULT '["authorization_code","refresh_token"]'::jsonb;
ALTER TABLE ta_oauth_client ADD COLUMN credentials_scopes jsonb NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE ta_oauth_client ADD COLUMN introspect boolean NOT NULL DEFAULT false;
ALTER TABLE ta_oauth_client ADD COLUMN post_logout_redirect_uris jsonb NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE ta_oauth_client ADD COLUMN backchannel_logout_uri text;
ALTER TABLE ta_oauth_client ADD COLUMN backchannel_logout_session_required boolean NOT NULL DEFAULT false;
ALTER TABLE ta_oauth_client ADD COLUMN subject_type text NOT NULL DEFAULT 'public';
ALTER TABLE ta_oauth_client ADD COLUMN dpop_bound boolean NOT NULL DEFAULT false;
ALTER TABLE ta_oauth_token ADD COLUMN parent_id text;
ALTER TABLE ta_oauth_token ADD COLUMN dpop_jkt text;
CREATE INDEX ix_ta_oauth_token__parent_id ON ta_oauth_token (parent_id);
CREATE TABLE ta_oauth_device (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  device_code_hash text NOT NULL,
  user_code_hash text NOT NULL,
  secret_version integer NOT NULL,
  client_id text NOT NULL,
  scopes jsonb NOT NULL,
  resource text NOT NULL,
  status text NOT NULL,
  user_id text,
  session_id text,
  interval integer NOT NULL,
  last_polled_at timestamptz,
  dpop_jkt text,
  expires_at timestamptz NOT NULL
);
CREATE UNIQUE INDEX ux_ta_oauth_device__device_code_hash ON ta_oauth_device (device_code_hash);
CREATE UNIQUE INDEX ux_ta_oauth_device__user_code_hash ON ta_oauth_device (user_code_hash);
CREATE INDEX ix_ta_oauth_device__expires_at ON ta_oauth_device (expires_at);
CREATE TABLE ta_oauth_subject (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  user_id text NOT NULL,
  sector text NOT NULL,
  subject text NOT NULL
);
CREATE UNIQUE INDEX ux_ta_oauth_subject__sector__user_id ON ta_oauth_subject (sector, user_id);
CREATE UNIQUE INDEX ux_ta_oauth_subject__subject ON ta_oauth_subject (subject);
CREATE INDEX ix_ta_oauth_subject__user_id ON ta_oauth_subject (user_id);
CREATE TABLE ta_oauth_session_client (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  session_id text NOT NULL,
  client_id text NOT NULL,
  user_id text NOT NULL,
  sid text NOT NULL
);
CREATE UNIQUE INDEX ux_ta_oauth_session_client__session_id__client_id ON ta_oauth_session_client (session_id, client_id);
CREATE INDEX ix_ta_oauth_session_client__user_id ON ta_oauth_session_client (user_id);
CREATE TABLE ta_oauth_logout (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  client_id text NOT NULL,
  user_id text NOT NULL,
  session_id text NOT NULL,
  sid text NOT NULL,
  attempts integer NOT NULL,
  next_attempt_at timestamptz NOT NULL
);
CREATE INDEX ix_ta_oauth_logout__next_attempt_at ON ta_oauth_logout (next_attempt_at);
CREATE INDEX ix_ta_oauth_logout__user_id ON ta_oauth_logout (user_id);`,
  sqlite: `ALTER TABLE ta_oauth_client ADD COLUMN auth_method TEXT NOT NULL DEFAULT 'none';
ALTER TABLE ta_oauth_client ADD COLUMN secret_hash TEXT;
ALTER TABLE ta_oauth_client ADD COLUMN secret_expires_at INTEGER;
ALTER TABLE ta_oauth_client ADD COLUMN previous_secret_hash TEXT;
ALTER TABLE ta_oauth_client ADD COLUMN previous_secret_until INTEGER;
ALTER TABLE ta_oauth_client ADD COLUMN jwks TEXT;
ALTER TABLE ta_oauth_client ADD COLUMN jwks_uri TEXT;
ALTER TABLE ta_oauth_client ADD COLUMN grant_types TEXT NOT NULL DEFAULT '["authorization_code","refresh_token"]';
ALTER TABLE ta_oauth_client ADD COLUMN credentials_scopes TEXT NOT NULL DEFAULT '[]';
ALTER TABLE ta_oauth_client ADD COLUMN introspect INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ta_oauth_client ADD COLUMN post_logout_redirect_uris TEXT NOT NULL DEFAULT '[]';
ALTER TABLE ta_oauth_client ADD COLUMN backchannel_logout_uri TEXT;
ALTER TABLE ta_oauth_client ADD COLUMN backchannel_logout_session_required INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ta_oauth_client ADD COLUMN subject_type TEXT NOT NULL DEFAULT 'public';
ALTER TABLE ta_oauth_client ADD COLUMN dpop_bound INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ta_oauth_token ADD COLUMN parent_id TEXT;
ALTER TABLE ta_oauth_token ADD COLUMN dpop_jkt TEXT;
CREATE INDEX ix_ta_oauth_token__parent_id ON ta_oauth_token (parent_id);
CREATE TABLE ta_oauth_device (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  device_code_hash TEXT NOT NULL,
  user_code_hash TEXT NOT NULL,
  secret_version INTEGER NOT NULL,
  client_id TEXT NOT NULL,
  scopes TEXT NOT NULL,
  resource TEXT NOT NULL,
  status TEXT NOT NULL,
  user_id TEXT,
  session_id TEXT,
  interval INTEGER NOT NULL,
  last_polled_at INTEGER,
  dpop_jkt TEXT,
  expires_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX ux_ta_oauth_device__device_code_hash ON ta_oauth_device (device_code_hash);
CREATE UNIQUE INDEX ux_ta_oauth_device__user_code_hash ON ta_oauth_device (user_code_hash);
CREATE INDEX ix_ta_oauth_device__expires_at ON ta_oauth_device (expires_at);
CREATE TABLE ta_oauth_subject (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  user_id TEXT NOT NULL,
  sector TEXT NOT NULL,
  subject TEXT NOT NULL
);
CREATE UNIQUE INDEX ux_ta_oauth_subject__sector__user_id ON ta_oauth_subject (sector, user_id);
CREATE UNIQUE INDEX ux_ta_oauth_subject__subject ON ta_oauth_subject (subject);
CREATE INDEX ix_ta_oauth_subject__user_id ON ta_oauth_subject (user_id);
CREATE TABLE ta_oauth_session_client (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  session_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  sid TEXT NOT NULL
);
CREATE UNIQUE INDEX ux_ta_oauth_session_client__session_id__client_id ON ta_oauth_session_client (session_id, client_id);
CREATE INDEX ix_ta_oauth_session_client__user_id ON ta_oauth_session_client (user_id);
CREATE TABLE ta_oauth_logout (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  client_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  sid TEXT NOT NULL,
  attempts INTEGER NOT NULL,
  next_attempt_at INTEGER NOT NULL
);
CREATE INDEX ix_ta_oauth_logout__next_attempt_at ON ta_oauth_logout (next_attempt_at);
CREATE INDEX ix_ta_oauth_logout__user_id ON ta_oauth_logout (user_id);`,
};

/**
 * Migration 0008 (plan 12e): core's schema version 11. Core 11 adds client
 * fields on `oauthClient` and two fields on `oauthToken`. It also adds the
 * models `oauthDevice`, `oauthSubject`, `oauthSessionClient`, and
 * `oauthLogout`. Each of these models is core's own table in this database
 * (`CORE_TABLE_MODELS`). So the text is the statements of core 0011, with
 * the same defaults. Each client row of today reads as the public client it
 * was. The text names `ta_` tables only, so it is the same for every naming
 * and for both D1 variants. Append-only.
 */
export function compatMigration0008Sql(dialect: "postgres" | "sqlite"): string {
  return `${[
    COMPAT_0008_CORE[dialect],
    "UPDATE ta_meta SET value = '11' WHERE key = 'schema_version';",
    "UPDATE ta_meta SET value = '8' WHERE key = 'compat_better_auth';",
  ].join("\n")}\n`;
}

export const MIGRATION_0009_NAME = "0009_compat_schema_v12";

/** The core statements of migration 0009, by dialect: core 0012's text for `ta_operator_audit`. */
const COMPAT_0009_CORE: Readonly<Record<"postgres" | "sqlite", string>> = {
  postgres: `CREATE TABLE ta_operator_audit (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  actor_kind text NOT NULL,
  actor_id text NOT NULL,
  action text NOT NULL,
  target_user_id text,
  reason text NOT NULL,
  data jsonb,
  ip text,
  user_agent text
);
CREATE INDEX ix_ta_operator_audit__target_user_id ON ta_operator_audit (target_user_id);
CREATE INDEX ix_ta_operator_audit__actor_id ON ta_operator_audit (actor_id);`,
  sqlite: `CREATE TABLE ta_operator_audit (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  actor_kind TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL,
  target_user_id TEXT,
  reason TEXT NOT NULL,
  data TEXT,
  ip TEXT,
  user_agent TEXT
);
CREATE INDEX ix_ta_operator_audit__target_user_id ON ta_operator_audit (target_user_id);
CREATE INDEX ix_ta_operator_audit__actor_id ON ta_operator_audit (actor_id);`,
};

/**
 * Migration 0009 (plan 12f): core's schema version 12. Core 12 adds the ban
 * fields `bannedAt`, `banReason`, and `banUntil` to `user`, `actorId` to
 * `session`, and the model `operatorAudit`. Better Auth's `user` gets
 * `taBannedAt`, `taBanReason`, and `taBanUntil`, and its `session` gets
 * `taActorId` (deviation 11 of plan 12f). Each column is nullable with no
 * default. `operatorAudit` is core's own table (`CORE_TABLE_MODELS`), with
 * the text of core 0012. The columns take the app's naming, so the text
 * depends on `names`. The D1 files in this package are the text of the
 * default naming, as for 0007.
 *
 * The migration also copies each ban of Better Auth's admin plugin into
 * core's columns (ruling 62 M1). Without the copy, the cutover unbans every
 * banned user, because core never reads `banned`. `taBannedAt` takes the
 * row's `updatedAt`, because Better Auth keeps no ban time. The admin
 * plugin's columns `banned`, `banReason`, and `banExpires` exist only in
 * some apps, and a static D1 file cannot test for a column. So each read
 * of one is a subquery on `user` inside a subquery on a one-row table that
 * has a column of the same name. SQL looks up a name in the nearest query
 * first. So the name reads the user's column when it exists, and else the
 * fallback: not banned, and null. The copy skips each row that has
 * `taBannedAt`, so a second run changes nothing.
 */
export function compatMigration0009Sql(dialect: "postgres" | "sqlite", n: Names): string {
  const pg = dialect === "postgres";
  const date = pg ? "timestamptz" : "TEXT";
  const text = pg ? "text" : "TEXT";
  const add = (table: "user" | "session", field: string, type: string) =>
    `ALTER TABLE ${n.table(table)} ADD COLUMN ${n.column(table, field)} ${type};`;
  // A date as core reads it back: milliseconds on Postgres, the ISO text on SQLite.
  const at = (c: string) => (pg ? `date_trunc('milliseconds', ${c})` : sqliteIsoText(c));
  const id = n.column("user", "id");
  const optional = (field: string, fallback: string, read = (c: string) => c) => {
    const c = n.column("user", field);
    return `(SELECT (SELECT ${read(c)} FROM ${n.table("user")} AS b WHERE b.${id} = u.${id}) FROM (SELECT ${fallback} AS ${c}) AS fallback)`;
  };
  const copyBans = `UPDATE ${n.table("user")} AS u SET ${n.column("user", "taBannedAt")} = ${at(`u.${n.column("user", "updatedAt")}`)}, ${n.column("user", "taBanReason")} = ${optional("banReason", pg ? "NULL::text" : "NULL")}, ${n.column("user", "taBanUntil")} = ${optional("banExpires", pg ? "NULL::timestamptz" : "NULL", at)} WHERE u.${n.column("user", "taBannedAt")} IS NULL AND ${optional("banned", pg ? "false" : "0")} ${pg ? "IS TRUE" : "= 1"};`;
  return `${[
    add("user", "taBannedAt", date),
    add("user", "taBanReason", text),
    add("user", "taBanUntil", date),
    add("session", "taActorId", text),
    copyBans,
    COMPAT_0009_CORE[dialect],
    "UPDATE ta_meta SET value = '12' WHERE key = 'schema_version';",
    "UPDATE ta_meta SET value = '9' WHERE key = 'compat_better_auth';",
  ].join("\n")}\n`;
}

export const MIGRATION_0010_NAME = "0010_compat_schema_v13";

/**
 * The core statements of migration 0010, by dialect (plan 12k Task 12). They
 * create core's `ta_api_token` with every field to version 13, as core 0005
 * and 0013 leave it. They also create core 0013's `ta_organization_token`
 * and `ta_moved_token`, the record of each moved apikey row, with their
 * indexes.
 * This package never had a `ta_api_token` (plan 8b left `apiToken`
 * unmapped), so the migration creates it whole.
 */
const COMPAT_0010_CORE: Readonly<Record<"postgres" | "sqlite", string>> = {
  postgres: `CREATE TABLE ta_api_token (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  user_id text NOT NULL,
  name text NOT NULL,
  token_hash text NOT NULL,
  hint text NOT NULL,
  expires_at timestamptz,
  last_used_at timestamptz,
  organization_id text,
  permissions jsonb,
  metadata jsonb,
  rate_limit_seconds integer,
  rate_limit_max integer,
  remaining integer,
  refill_amount integer,
  refill_seconds integer,
  last_refill_at timestamptz,
  retired_at timestamptz
);
CREATE UNIQUE INDEX ux_ta_api_token__token_hash ON ta_api_token (token_hash);
CREATE INDEX ix_ta_api_token__user_id ON ta_api_token (user_id);
CREATE TABLE ta_organization_token (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  organization_id text NOT NULL,
  created_by_id text NOT NULL,
  name text NOT NULL,
  token_hash text NOT NULL,
  hint text NOT NULL,
  permissions jsonb NOT NULL,
  metadata jsonb,
  expires_at timestamptz,
  last_used_at timestamptz,
  rate_limit_seconds integer,
  rate_limit_max integer,
  remaining integer,
  refill_amount integer,
  refill_seconds integer,
  last_refill_at timestamptz,
  retired_at timestamptz
);
CREATE UNIQUE INDEX ux_ta_organization_token__token_hash ON ta_organization_token (token_hash);
CREATE INDEX ix_ta_organization_token__organization_id ON ta_organization_token (organization_id);
CREATE TABLE ta_moved_token (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  source text NOT NULL,
  source_id text NOT NULL,
  token_id text NOT NULL
);
CREATE UNIQUE INDEX ux_ta_moved_token__source__source_id ON ta_moved_token (source, source_id);`,
  sqlite: `CREATE TABLE ta_api_token (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  user_id TEXT NOT NULL,
  name TEXT NOT NULL,
  token_hash TEXT NOT NULL,
  hint TEXT NOT NULL,
  expires_at INTEGER,
  last_used_at INTEGER,
  organization_id TEXT,
  permissions TEXT,
  metadata TEXT,
  rate_limit_seconds INTEGER,
  rate_limit_max INTEGER,
  remaining INTEGER,
  refill_amount INTEGER,
  refill_seconds INTEGER,
  last_refill_at INTEGER,
  retired_at INTEGER
);
CREATE UNIQUE INDEX ux_ta_api_token__token_hash ON ta_api_token (token_hash);
CREATE INDEX ix_ta_api_token__user_id ON ta_api_token (user_id);
CREATE TABLE ta_organization_token (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  organization_id TEXT NOT NULL,
  created_by_id TEXT NOT NULL,
  name TEXT NOT NULL,
  token_hash TEXT NOT NULL,
  hint TEXT NOT NULL,
  permissions TEXT NOT NULL,
  metadata TEXT,
  expires_at INTEGER,
  last_used_at INTEGER,
  rate_limit_seconds INTEGER,
  rate_limit_max INTEGER,
  remaining INTEGER,
  refill_amount INTEGER,
  refill_seconds INTEGER,
  last_refill_at INTEGER,
  retired_at INTEGER
);
CREATE UNIQUE INDEX ux_ta_organization_token__token_hash ON ta_organization_token (token_hash);
CREATE INDEX ix_ta_organization_token__organization_id ON ta_organization_token (organization_id);
CREATE TABLE ta_moved_token (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  source TEXT NOT NULL,
  source_id TEXT NOT NULL,
  token_id TEXT NOT NULL
);
CREATE UNIQUE INDEX ux_ta_moved_token__source__source_id ON ta_moved_token (source, source_id);`,
};

/**
 * Migration 0010 (plan 12k): core's schema version 13. Core 13 adds
 * `activeTeamId` to `session`, `teamIds` to `invitation`, the scope and quota
 * fields to `apiToken`, and the models `organizationRole`, `team`,
 * `teamMember`, and `organizationToken`. Better Auth's teams option keeps
 * `session.activeTeamId` and `invitation.teamId`. This migration adds the
 * two columns, nullable with no fill. On Postgres it adds each column only
 * when it is absent, so a table of an app with teams keeps its own. A SQLite
 * file is static and cannot test, so the D1 text adds both columns. An app
 * whose tables hold them already runs the file without its first two lines.
 *
 * `organizationRole` stays in place (Task 10): Better Auth's table of its
 * dynamicAccessControl. When it is absent, the migration creates it with
 * Better Auth 1.7.2's own DDL (test/fixtures, generated 2026-10-21). Then it
 * adds `taRank` and the unique key on (organizationId, role) that core's role
 * rule 1 needs. `taRank` is NOT NULL with the default 1, so a row that Better
 * Auth writes later has a rank. The unique index fails on a table with two rows of one name
 * in one organization: the README gives the query that finds them.
 *
 * `team` and `teamMember` stay in place too (Task 11): the tables of Better
 * Auth's teams option. When they are absent, the migration creates them
 * with Better Auth 1.7.2's own DDL (test/fixtures, generated 2026-10-21).
 * Then it adds `teamMember.taOrganizationId`, filled from the team's
 * `organizationId`, and `teamMember.taUpdatedAt`, filled from `createdAt`.
 * It adds core's unique key on (teamId, userId) and its index on
 * (organizationId, userId). Better Auth's own index serves userId. A
 * row that Better Auth writes after the migration has no `ta` value, as for
 * 0001. The unique index fails on a table with two rows of one pair. Better
 * Auth 1.7 writes the key of the pair in the unique membershipKey, so its own
 * rows hold no such pair. A row from before 1.7 has no key, so such rows can
 * exist: the README gives the query that finds them.
 *
 * Better Auth 1.7 added `team.memberCount` and `teamMember.membershipKey`.
 * The team tables of 1.4.21 (dist/plugins/organization/organization.mjs,
 * read 2026-10-21) have neither, and core writes both. So the migration adds
 * `memberCount` (NOT NULL, default 0, deviation 11) and `membershipKey`
 * (nullable, with a unique index) when they are absent. Postgres tests for
 * each column. A SQLite file is static, so the "before-1.7" variant creates
 * absent tables in the 1.4.21 form and then adds the two columns. On 1.7
 * team tables that variant stops with `duplicate column name: memberCount`.
 *
 * `apiToken`, `organizationToken`, and `movedToken` keep core's own tables
 * (Task 12, owner decision 4): the migration creates `ta_api_token`,
 * `ta_organization_token`, and `ta_moved_token` with core's names
 * (`COMPAT_0010_CORE`). Better
 * Auth's `apikey` table stays as it is: no migration writes or drops it.
 * The Better Auth columns take the app's naming, so the text depends on
 * `names`, as for 0009. Append-only once it ships.
 */
export function compatMigration0010Sql(
  dialect: "postgres" | "sqlite",
  n: Names,
  variant: SqliteVariant = "1.7",
): string {
  const pg = dialect === "postgres";
  // Postgres tests for the two columns of Better Auth 1.7, so one text serves every version.
  const before17 = !pg && variant === "before-1.7";
  const add = (table: "session" | "invitation", field: string) =>
    `ALTER TABLE ${n.table(table)} ADD COLUMN ${pg ? "IF NOT EXISTS " : ""}${n.column(table, field)} ${pg ? "text" : "TEXT"};`;
  const R = n.table("organizationRole");
  const C = (field: string) => n.column("organizationRole", field);
  const date = pg ? "timestamptz" : "date";
  // Better Auth's own index names: its generator joins the table and the field.
  const index = (table: "organizationRole" | "team" | "teamMember", field: string) =>
    `CREATE INDEX IF NOT EXISTS "${n.rawTable(table)}_${n.rawColumn(table, field)}_idx" ON ${n.table(table)} (${n.column(table, field)});`;
  const baIndex = (field: string) => index("organizationRole", field);
  const T = n.table("team");
  const t = (field: string) => n.column("team", field);
  const M = n.table("teamMember");
  const m = (field: string) => n.column("teamMember", field);
  const membershipKeyIndex = "ux_team_member__membership_key";
  const ref = (table: "organization" | "team" | "user") =>
    `references ${n.table(table)} (${n.column(table, "id")}) on delete cascade`;
  return `${[
    add("session", "activeTeamId"),
    add("invitation", "teamId"),
    `CREATE TABLE IF NOT EXISTS ${R} (${C("id")} text not null primary key, ${C("organizationId")} text not null references ${n.table("organization")} (${n.column("organization", "id")}) on delete cascade, ${C("role")} text not null, ${C("permission")} text not null, ${C("createdAt")} ${date}${pg ? " default CURRENT_TIMESTAMP" : ""} not null, ${C("updatedAt")} ${date});`,
    baIndex("organizationId"),
    baIndex("role"),
    `ALTER TABLE ${R} ADD COLUMN ${pg ? "IF NOT EXISTS " : ""}${C("taRank")} ${pg ? "integer" : "INTEGER"} NOT NULL DEFAULT 1;`,
    `CREATE UNIQUE INDEX ${pg ? "IF NOT EXISTS " : ""}ux_organization_role__organization_id__role ON ${R} (${C("organizationId")}, ${C("role")});`,
    `CREATE TABLE IF NOT EXISTS ${T} (${t("id")} text not null primary key, ${t("name")} text not null, ${before17 ? "" : `${t("memberCount")} integer not null, `}${t("organizationId")} text not null ${ref("organization")}, ${t("createdAt")} ${date} not null, ${t("updatedAt")} ${date});`,
    `CREATE TABLE IF NOT EXISTS ${M} (${m("id")} text not null primary key, ${m("teamId")} text not null ${ref("team")}, ${m("userId")} text not null ${ref("user")}, ${before17 ? "" : `${m("membershipKey")} text unique, `}${m("createdAt")} ${date});`,
    index("team", "organizationId"),
    index("teamMember", "teamId"),
    index("teamMember", "userId"),
    ...(pg
      ? [
          `ALTER TABLE ${T} ADD COLUMN IF NOT EXISTS ${t("memberCount")} integer NOT NULL DEFAULT 0;`,
          // The unique index goes with the column only: a 1.7 table has Better Auth's own unique key.
          "DO $$ BEGIN",
          `  IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = ${n.pgSchema ? `'${n.pgSchema}'` : "current_schema()"} AND table_name = '${n.rawTable("teamMember")}' AND column_name = '${n.rawColumn("teamMember", "membershipKey")}') THEN`,
          `    ALTER TABLE ${M} ADD COLUMN ${m("membershipKey")} text;`,
          `    CREATE UNIQUE INDEX ${membershipKeyIndex} ON ${M} (${m("membershipKey")});`,
          "  END IF;",
          "END $$;",
        ]
      : before17
        ? [
            `ALTER TABLE ${T} ADD COLUMN ${t("memberCount")} INTEGER NOT NULL DEFAULT 0;`,
            `ALTER TABLE ${M} ADD COLUMN ${m("membershipKey")} TEXT;`,
            `CREATE UNIQUE INDEX ${membershipKeyIndex} ON ${M} (${m("membershipKey")});`,
          ]
        : []),
    `ALTER TABLE ${M} ADD COLUMN ${pg ? "IF NOT EXISTS " : ""}${m("taOrganizationId")} ${pg ? "text" : "TEXT"};`,
    `ALTER TABLE ${M} ADD COLUMN ${pg ? "IF NOT EXISTS " : ""}${m("taUpdatedAt")} ${pg ? "timestamptz" : "TEXT"};`,
    `UPDATE ${M} SET ${m("taOrganizationId")} = (SELECT ${t("organizationId")} FROM ${T} WHERE ${T}.${t("id")} = ${M}.${m("teamId")}) WHERE ${m("taOrganizationId")} IS NULL;`,
    `UPDATE ${M} SET ${m("taUpdatedAt")} = ${pg ? `date_trunc('milliseconds', ${m("createdAt")})` : sqliteIsoText(m("createdAt"))} WHERE ${m("taUpdatedAt")} IS NULL;`,
    `CREATE UNIQUE INDEX ${pg ? "IF NOT EXISTS " : ""}ux_team_member__team_id__user_id ON ${M} (${m("teamId")}, ${m("userId")});`,
    `CREATE INDEX ${pg ? "IF NOT EXISTS " : ""}ix_team_member__ta_organization_id__user_id ON ${M} (${m("taOrganizationId")}, ${m("userId")});`,
    COMPAT_0010_CORE[dialect],
    "UPDATE ta_meta SET value = '13' WHERE key = 'schema_version';",
    "UPDATE ta_meta SET value = '10' WHERE key = 'compat_better_auth';",
  ].join("\n")}\n`;
}

/** Postgres: now, cut to the millisecond precision that core reads back. */
const MS_NOW = "date_trunc('milliseconds', now())";

/** The core columns with no Better Auth column. `from` fills existing rows. */
const ADDED: readonly {
  table: BetterAuthTable;
  field: string;
  type: "date" | "text";
  from?: string;
}[] = [
  { table: "account", field: "taLinkedAt", type: "date", from: "createdAt" },
  { table: "session", field: "taLastSeenAt", type: "date", from: "updatedAt" },
  { table: "verification", field: "taPurpose", type: "text" },
  { table: "verification", field: "taValueHash", type: "text" },
  { table: "verification", field: "taConsumedAt", type: "date" },
  { table: "verification", field: "taData", type: "text" },
  { table: "passkey", field: "taUpdatedAt", type: "date", from: "createdAt" },
  { table: "organization", field: "taUpdatedAt", type: "date", from: "createdAt" },
  { table: "member", field: "taUpdatedAt", type: "date", from: "createdAt" },
  { table: "invitation", field: "taTokenHash", type: "text" },
  { table: "invitation", field: "taAcceptedAt", type: "date" },
  { table: "invitation", field: "taUpdatedAt", type: "date", from: "createdAt" },
];

/** The added dates that migration 0001 fills from a Better Auth column. The SQLite statements read `from` when the added column is null. */
export const FILLED_DATES = ADDED.filter(
  (a): a is (typeof ADDED)[number] & { from: string } => a.from !== undefined,
);

/** SQLite: a date as the ISO millisecond text core writes (toISOString), from either SQLite text form. */
export const sqliteIsoText = (col: string) => `strftime('%Y-%m-%dT%H:%M:%fZ', ${col})`;

/**
 * The Better Auth date columns that core reads, per table. On SQLite each
 * must hold date text. A Drizzle schema with integer timestamps stores
 * numbers, which sort before every text and do not read as a date.
 */
const BETTER_AUTH_DATES: Readonly<Record<BaseTable, readonly string[]>> = {
  user: ["createdAt", "updatedAt"],
  session: ["expiresAt", "createdAt", "updatedAt"],
  account: ["createdAt", "updatedAt"],
  verification: ["expiresAt", "createdAt", "updatedAt"],
  organization: ["createdAt"],
  member: ["createdAt"],
  invitation: ["expiresAt", "createdAt"],
  passkey: ["createdAt"],
};

/** The name of the CHECK that refuses a date that is not text. SQLite and D1 put it in the error text. */
export const SQLITE_DATE_CHECK = "tempo_auth_compat_every_better_auth_date_must_be_text";

/** The keys core's conformance suite needs and Better Auth lacks, plus core's two lookup indexes. (issuer, accountId) is separate: see SqliteVariant. */
const INDEXES: readonly {
  name: string;
  table: BetterAuthTable;
  fields: string[];
  unique: boolean;
}[] = [
  {
    name: "ix_session__active_organization_id",
    table: "session",
    fields: ["activeOrganizationId"],
    unique: false,
  },
  {
    name: "ux_verification__ta_value_hash",
    table: "verification",
    fields: ["taValueHash"],
    unique: true,
  },
  {
    name: "ix_verification__ta_purpose__identifier",
    table: "verification",
    fields: ["taPurpose", "identifier"],
    unique: false,
  },
  { name: "ux_passkey__credential_id", table: "passkey", fields: ["credentialID"], unique: true },
  {
    name: "ux_member__organization_id__user_id",
    table: "member",
    fields: ["organizationId", "userId"],
    unique: true,
  },
  {
    name: "ux_invitation__ta_token_hash",
    table: "invitation",
    fields: ["taTokenHash"],
    unique: true,
  },
  {
    name: "ix_invitation__organization_id__email",
    table: "invitation",
    fields: ["organizationId", "email"],
    unique: false,
  },
];

/**
 * `account.issuer` is on both dialects (spec 16.2): Better Auth 1.7 tables
 * have it, and a table from before 1.7 (consumer-i) gets it, filled from
 * `providerId`, and core's unique index on (issuer, accountId). Postgres
 * tests for the column and the index at run time. A SQLite file is static
 * and cannot test, so the D1 file comes in two variants: "1.7" fills only,
 * because a 1.7 table has the column and Better Auth's own unique index;
 * "before-1.7" adds the column and the index too.
 */
export type SqliteVariant = "1.7" | "before-1.7";

/**
 * Migration 0001: authtempo on the Better Auth tables. Append-only:
 * never change the text a shipped name produces. The two added tables are
 * ta_limit (core schema version 3's shape) and ta_meta, last, so a failed
 * run leaves no version row. schema_version is the literal '4', the core
 * version when 0001 shipped; migration 0002 moves it to 5. It is not read
 * from SCHEMA_VERSION, because a shipped migration never changes. `variant`
 * applies to SQLite only.
 */
export function compatMigrationSql(
  dialect: "postgres" | "sqlite",
  n: Names,
  variant: SqliteVariant = "1.7",
): string {
  const T = (t: BetterAuthTable) => n.table(t);
  const C = (t: BetterAuthTable, f: string) => n.column(t, f);
  const pg = dialect === "postgres";
  const date = pg ? "timestamptz" : "TEXT";
  const issuer = C("account", "issuer");
  const providerId = C("account", "providerId");
  // The named issuers come from ISSUERS, the table issuerFor reads (one
  // source). Any other provider id is 'local:oauth:' || providerId, which
  // equals issuerFor's encodeURIComponent form for every id of letters,
  // digits, and - _ . ! ~ * ' ( ). Rows that already have an issuer keep it.
  const cases = Object.entries(ISSUERS)
    .map(([id, value]) => `WHEN '${id}' THEN '${value}'`)
    .join(" ");
  const fillIssuer = `UPDATE ${T("account")} SET ${issuer} = CASE ${providerId} ${cases} ELSE 'local:oauth:' || ${providerId} END WHERE ${issuer} IS NULL;`;
  const issuerIndex = `CREATE UNIQUE INDEX ux_account__issuer__account_id ON ${T("account")} (${issuer}, ${C("account", "accountId")});`;
  const lines: string[] = [];
  if (pg) {
    const schemaExpr = n.pgSchema ? `'${n.pgSchema}'` : "current_schema()";
    const list = BETTER_AUTH_TABLES.map((t) => `'${n.rawTable(t)}'`).join(", ");
    lines.push(
      "DO $$ BEGIN",
      `  IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = ${schemaExpr} AND table_name IN (${list}) AND data_type = 'timestamp without time zone') THEN`,
      "    RAISE EXCEPTION 'authtempo compat: every Better Auth date column must be timestamptz';",
      "  END IF;",
      "END $$;",
      "CREATE TABLE ta_limit (key text PRIMARY KEY, window_start bigint NOT NULL, count bigint NOT NULL, expires_at bigint NOT NULL);",
      `ALTER TABLE ${T("account")} ADD COLUMN IF NOT EXISTS ${issuer} text;`,
      fillIssuer,
      // Better Auth 1.7 has its own unique index on (issuer, accountId), under
      // its own name (account_issuer_accountId_uidx). A second equal index
      // costs one more index write per account insert. So look for any
      // valid, unique, non-partial index on exactly these two columns, by
      // any name. The names sort in byte order on both sides: COLLATE "C"
      // in SQL, and JavaScript's sort() in code-unit order.
      "DO $$ BEGIN",
      `  IF NOT EXISTS (SELECT 1 FROM pg_index i JOIN pg_class t ON t.oid = i.indrelid JOIN pg_namespace s ON s.oid = t.relnamespace WHERE s.nspname = ${schemaExpr} AND t.relname = '${n.rawTable("account")}' AND i.indisunique AND i.indisvalid AND i.indpred IS NULL AND i.indnatts = 2 AND (SELECT array_agg(a.attname::text ORDER BY a.attname::text COLLATE "C") FROM pg_attribute a WHERE a.attrelid = t.oid AND a.attnum = ANY (i.indkey)) = ARRAY[${[
        n.rawColumn("account", "issuer"),
        n.rawColumn("account", "accountId"),
      ]
        .sort()
        .map((c) => `'${c}'`)
        .join(", ")}]) THEN`,
      `    ${issuerIndex}`,
      "  END IF;",
      "END $$;",
      `UPDATE ${T("passkey")} SET ${C("passkey", "createdAt")} = ${MS_NOW} WHERE ${C("passkey", "createdAt")} IS NULL;`,
    );
  } else {
    // A static file cannot raise an error, so a CHECK refuses the run: the
    // INSERT writes 0 when any Better Auth date is not text that SQLite reads
    // as a date. D1 refuses TEMP tables (SQLITE_AUTH, probed 2026-10-10), so
    // the check table is a plain one that the next statement drops.
    // One EXISTS per table, joined with OR: D1 refuses a compound SELECT
    // (UNION ALL) of this many terms ("too many terms", run 2026-10-10).
    const notDate = BETTER_AUTH_TABLES.map((t) => {
      const bad = BETTER_AUTH_DATES[t]
        .map((f) => C(t, f))
        .map((c) => `(${c} IS NOT NULL AND (typeof(${c}) <> 'text' OR julianday(${c}) IS NULL))`)
        .join(" OR ");
      return `EXISTS (SELECT 1 FROM ${T(t)} WHERE ${bad})`;
    }).join(" OR ");
    // The statements that fail on the wrong variant (issuer) come before the
    // first CREATE TABLE, and the CREATE TABLE ta_limit that fails on a second
    // run comes after only idempotent fills. So a runner that does not roll
    // back a failed file (a plain `d1 execute --file`) is left with no change.
    lines.push(
      `CREATE TABLE IF NOT EXISTS ta_date_check (ok INTEGER CONSTRAINT ${SQLITE_DATE_CHECK} CHECK (ok = 1));`,
      `INSERT INTO ta_date_check (ok) SELECT NOT (${notDate});`,
      "DROP TABLE ta_date_check;",
      ...(variant === "before-1.7"
        ? [`ALTER TABLE ${T("account")} ADD COLUMN ${issuer} TEXT;`]
        : []),
      fillIssuer,
      ...(variant === "before-1.7" ? [issuerIndex] : []),
      `UPDATE ${T("passkey")} SET ${C("passkey", "createdAt")} = ${sqliteIsoText("'now'")} WHERE ${C("passkey", "createdAt")} IS NULL;`,
      "CREATE TABLE ta_limit (key TEXT PRIMARY KEY NOT NULL, window_start INTEGER NOT NULL, count INTEGER NOT NULL, expires_at INTEGER NOT NULL);",
    );
  }
  lines.push("CREATE INDEX ix_ta_limit__expires_at ON ta_limit (expires_at);");
  for (const a of ADDED) {
    // Postgres: a column filled from a Better Auth column also gets a
    // default, so a row that another writer adds after the migration (an old
    // replica during the deploy, the app's own SQL) has a value. Without it
    // core reads null in a field that is not nullable and throws
    // schema_mismatch on that row. The value is cut to milliseconds, the
    // precision core reads back (to_char ... MS): a guard that compares a
    // read value with `eq` (ownerWrite on organization.updatedAt) then
    // matches. SQLite's ALTER TABLE takes no expression default: its fill
    // writes the ISO millisecond text core writes, from either SQLite date
    // form, and the SQLite statements read the `from` column when the added
    // one is null (statements.ts, `value`).
    const def = pg && a.from ? ` DEFAULT ${MS_NOW}` : "";
    lines.push(
      `ALTER TABLE ${T(a.table)} ADD COLUMN ${C(a.table, a.field)} ${a.type === "date" ? date : pg ? "text" : "TEXT"}${def};`,
    );
    if (a.from) {
      const from = C(a.table, a.from);
      lines.push(
        `UPDATE ${T(a.table)} SET ${C(a.table, a.field)} = ${pg ? `date_trunc('milliseconds', ${from})` : sqliteIsoText(from)};`,
      );
    }
  }
  for (const i of INDEXES) {
    lines.push(
      `CREATE ${i.unique ? "UNIQUE " : ""}INDEX ${i.name} ON ${T(i.table)} (${i.fields.map((f) => C(i.table, f)).join(", ")});`,
    );
  }
  lines.push(
    pg
      ? "CREATE TABLE ta_meta (key text PRIMARY KEY, value text NOT NULL);"
      : "CREATE TABLE ta_meta (key TEXT PRIMARY KEY NOT NULL, value TEXT NOT NULL);",
    "INSERT INTO ta_meta (key, value) VALUES ('schema_version', '4'), ('compat_better_auth', '1');",
  );
  return `${lines.join("\n")}\n`;
}

export const MIGRATION_0011_NAME = "0011_compat_schema_v14";

/** The core statements of migration 0011, by dialect: core 0014's text for the six SSO and SCIM tables. */
const COMPAT_0011_CORE: Readonly<Record<"postgres" | "sqlite", string>> = {
  postgres: `CREATE TABLE ta_sso_connection (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  organization_id text NOT NULL,
  kind text NOT NULL,
  label text NOT NULL,
  enabled boolean NOT NULL,
  jit boolean NOT NULL,
  default_role text NOT NULL,
  config jsonb NOT NULL,
  client_secret text,
  secret_version integer NOT NULL,
  mfa jsonb,
  scim_roles jsonb
);
CREATE INDEX ix_ta_sso_connection__organization_id ON ta_sso_connection (organization_id);
CREATE TABLE ta_sso_domain (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  organization_id text NOT NULL,
  domain text NOT NULL,
  challenge text NOT NULL,
  claimed_domain text,
  connection_id text,
  enforce boolean NOT NULL,
  include_subdomains boolean NOT NULL,
  verified_at timestamptz,
  checked_at timestamptz,
  failures integer NOT NULL,
  first_failure_at timestamptz,
  expires_at timestamptz
);
CREATE UNIQUE INDEX ux_ta_sso_domain__organization_id__domain ON ta_sso_domain (organization_id, domain);
CREATE UNIQUE INDEX ux_ta_sso_domain__claimed_domain ON ta_sso_domain (claimed_domain);
CREATE INDEX ix_ta_sso_domain__connection_id ON ta_sso_domain (connection_id);
CREATE TABLE ta_scim_token (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  organization_id text NOT NULL,
  name text NOT NULL,
  token_hash text NOT NULL,
  hint text NOT NULL,
  scopes jsonb NOT NULL,
  expires_at timestamptz,
  last_used_at timestamptz
);
CREATE UNIQUE INDEX ux_ta_scim_token__token_hash ON ta_scim_token (token_hash);
CREATE INDEX ix_ta_scim_token__organization_id ON ta_scim_token (organization_id);
CREATE TABLE ta_scim_user (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  organization_id text NOT NULL,
  user_id text NOT NULL,
  user_name text NOT NULL,
  user_name_key text NOT NULL,
  external_id text,
  active boolean NOT NULL,
  display_name text,
  data jsonb NOT NULL,
  version integer NOT NULL
);
CREATE UNIQUE INDEX ux_ta_scim_user__organization_id__user_id ON ta_scim_user (organization_id, user_id);
CREATE UNIQUE INDEX ux_ta_scim_user__organization_id__user_name_key ON ta_scim_user (organization_id, user_name_key);
CREATE INDEX ix_ta_scim_user__organization_id__external_id ON ta_scim_user (organization_id, external_id);
CREATE TABLE ta_scim_group (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  organization_id text NOT NULL,
  display_name text NOT NULL,
  display_name_key text NOT NULL,
  external_id text,
  team_id text,
  version integer NOT NULL
);
CREATE UNIQUE INDEX ux_ta_scim_group__organization_id__display_name_key ON ta_scim_group (organization_id, display_name_key);
CREATE INDEX ix_ta_scim_group__organization_id__external_id ON ta_scim_group (organization_id, external_id);
CREATE TABLE ta_scim_group_member (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  group_id text NOT NULL,
  scim_user_id text NOT NULL
);
CREATE UNIQUE INDEX ux_ta_scim_group_member__group_id__scim_user_id ON ta_scim_group_member (group_id, scim_user_id);
CREATE INDEX ix_ta_scim_group_member__scim_user_id ON ta_scim_group_member (scim_user_id);`,
  sqlite: `CREATE TABLE ta_sso_connection (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  organization_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  label TEXT NOT NULL,
  enabled INTEGER NOT NULL,
  jit INTEGER NOT NULL,
  default_role TEXT NOT NULL,
  config TEXT NOT NULL,
  client_secret TEXT,
  secret_version INTEGER NOT NULL,
  mfa TEXT,
  scim_roles TEXT
);
CREATE INDEX ix_ta_sso_connection__organization_id ON ta_sso_connection (organization_id);
CREATE TABLE ta_sso_domain (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  organization_id TEXT NOT NULL,
  domain TEXT NOT NULL,
  challenge TEXT NOT NULL,
  claimed_domain TEXT,
  connection_id TEXT,
  enforce INTEGER NOT NULL,
  include_subdomains INTEGER NOT NULL,
  verified_at INTEGER,
  checked_at INTEGER,
  failures INTEGER NOT NULL,
  first_failure_at INTEGER,
  expires_at INTEGER
);
CREATE UNIQUE INDEX ux_ta_sso_domain__organization_id__domain ON ta_sso_domain (organization_id, domain);
CREATE UNIQUE INDEX ux_ta_sso_domain__claimed_domain ON ta_sso_domain (claimed_domain);
CREATE INDEX ix_ta_sso_domain__connection_id ON ta_sso_domain (connection_id);
CREATE TABLE ta_scim_token (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  organization_id TEXT NOT NULL,
  name TEXT NOT NULL,
  token_hash TEXT NOT NULL,
  hint TEXT NOT NULL,
  scopes TEXT NOT NULL,
  expires_at INTEGER,
  last_used_at INTEGER
);
CREATE UNIQUE INDEX ux_ta_scim_token__token_hash ON ta_scim_token (token_hash);
CREATE INDEX ix_ta_scim_token__organization_id ON ta_scim_token (organization_id);
CREATE TABLE ta_scim_user (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  organization_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  user_name TEXT NOT NULL,
  user_name_key TEXT NOT NULL,
  external_id TEXT,
  active INTEGER NOT NULL,
  display_name TEXT,
  data TEXT NOT NULL,
  version INTEGER NOT NULL
);
CREATE UNIQUE INDEX ux_ta_scim_user__organization_id__user_id ON ta_scim_user (organization_id, user_id);
CREATE UNIQUE INDEX ux_ta_scim_user__organization_id__user_name_key ON ta_scim_user (organization_id, user_name_key);
CREATE INDEX ix_ta_scim_user__organization_id__external_id ON ta_scim_user (organization_id, external_id);
CREATE TABLE ta_scim_group (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  organization_id TEXT NOT NULL,
  display_name TEXT NOT NULL,
  display_name_key TEXT NOT NULL,
  external_id TEXT,
  team_id TEXT,
  version INTEGER NOT NULL
);
CREATE UNIQUE INDEX ux_ta_scim_group__organization_id__display_name_key ON ta_scim_group (organization_id, display_name_key);
CREATE INDEX ix_ta_scim_group__organization_id__external_id ON ta_scim_group (organization_id, external_id);
CREATE TABLE ta_scim_group_member (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  group_id TEXT NOT NULL,
  scim_user_id TEXT NOT NULL
);
CREATE UNIQUE INDEX ux_ta_scim_group_member__group_id__scim_user_id ON ta_scim_group_member (group_id, scim_user_id);
CREATE INDEX ix_ta_scim_group_member__scim_user_id ON ta_scim_group_member (scim_user_id);`,
};

/**
 * Migration 0011 (plan 12d): core's schema version 14. Core 14 adds the
 * models `ssoConnection`, `ssoDomain`, `scimToken`, `scimUser`,
 * `scimGroup`, and `scimGroupMember`. Each is core's own table in this
 * database (`CORE_TABLE_MODELS`), so the text is the statements of core
 * 0014. Better Auth's `ssoProvider` table and the tables of its SCIM plugin
 * stay as they are: no migration reads, writes, or drops them. The text
 * names `ta_` tables only, so it is the same for every naming and for both
 * D1 variants. Append-only.
 */
export function compatMigration0011Sql(dialect: "postgres" | "sqlite"): string {
  return `${[
    COMPAT_0011_CORE[dialect],
    "UPDATE ta_meta SET value = '14' WHERE key = 'schema_version';",
    "UPDATE ta_meta SET value = '11' WHERE key = 'compat_better_auth';",
  ].join("\n")}\n`;
}

export const MIGRATION_0012_NAME = "0012_compat_schema_v15";

/**
 * Migration 0012 (plan 12i): core's schema version 15. Core 15 makes the
 * address nullable and adds `username`, `displayUsername`, `phone`, and
 * `isAnonymous` to `user`, and `discoverable`, `prf`, and `largeBlob` to
 * `passkey`. Better Auth's `user` keeps the columns of its username, phone
 * number, and anonymous plugins: `username`, `displayUsername`,
 * `phoneNumber`, `phoneNumberVerified`, and `isAnonymous`. This migration
 * adds each one. On Postgres it adds a column only when it is absent, so the
 * table of an app with the plugin keeps its own. A SQLite file is static and
 * cannot test, so the D1 text adds every column, as 0010 does. An app whose
 * table holds them already runs the file without those lines.
 *
 * `isAnonymous` defaults to false, and the fill sets false in each row that
 * holds null: core reads it as NOT NULL. The unique keys on `username` and
 * `phoneNumber` give core's rule; a NULL never conflicts. The index on
 * `isAnonymous` and `createdAt` serves the anonymous step of core's sweep
 * (ruling 25 H1 of plan 12i, 2026-10-24). It was added before the file
 * left the lane: no database outside the tests ran it. Better Auth's own
 * `user.email` stays NOT NULL: the storage writes Better Auth's
 * placeholder address for a null (`placeholder`, plan 12i Task 16).
 * Better Auth's `passkey` gets `taDiscoverable`, `taPrf`, and `taLargeBlob`;
 * the last two are NOT NULL with the default false, so a row that Better
 * Auth writes reads false. Core's own `ta_oauth_session_client` and
 * `ta_oauth_logout` get the nullable `issuer` of plan 12i Task 18. The
 * columns take the app's naming, so the text depends on `names`. The D1
 * files in this package are the text of the default naming. Append-only
 * once it ships.
 */
export function compatMigration0012Sql(dialect: "postgres" | "sqlite", n: Names): string {
  const pg = dialect === "postgres";
  const absent = pg ? "IF NOT EXISTS " : "";
  const text = pg ? "text" : "TEXT";
  const bool = pg ? "boolean" : "INTEGER";
  const no = pg ? "false" : "0";
  const U = n.table("user");
  const u = (field: string) => n.column("user", field);
  const P = n.table("passkey");
  const p = (field: string) => n.column("passkey", field);
  return `${[
    `ALTER TABLE ${U} ADD COLUMN ${absent}${u("username")} ${text};`,
    `ALTER TABLE ${U} ADD COLUMN ${absent}${u("displayUsername")} ${text};`,
    `ALTER TABLE ${U} ADD COLUMN ${absent}${u("phoneNumber")} ${text};`,
    `ALTER TABLE ${U} ADD COLUMN ${absent}${u("phoneNumberVerified")} ${bool};`,
    `ALTER TABLE ${U} ADD COLUMN ${absent}${u("isAnonymous")} ${bool} DEFAULT ${no};`,
    `UPDATE ${U} SET ${u("isAnonymous")} = ${no} WHERE ${u("isAnonymous")} IS NULL;`,
    `CREATE UNIQUE INDEX ${absent}ux_user__username ON ${U} (${u("username")});`,
    `CREATE UNIQUE INDEX ${absent}ux_user__phone_number ON ${U} (${u("phoneNumber")});`,
    `CREATE INDEX ${absent}ix_user__is_anonymous__created_at ON ${U} (${u("isAnonymous")}, ${u("createdAt")});`,
    `ALTER TABLE ${P} ADD COLUMN ${p("taDiscoverable")} ${bool};`,
    `ALTER TABLE ${P} ADD COLUMN ${p("taPrf")} ${bool} NOT NULL DEFAULT ${no};`,
    `ALTER TABLE ${P} ADD COLUMN ${p("taLargeBlob")} ${bool} NOT NULL DEFAULT ${no};`,
    `ALTER TABLE ta_oauth_session_client ADD COLUMN issuer ${text};`,
    `ALTER TABLE ta_oauth_logout ADD COLUMN issuer ${text};`,
    "UPDATE ta_meta SET value = '15' WHERE key = 'schema_version';",
    "UPDATE ta_meta SET value = '12' WHERE key = 'compat_better_auth';",
  ].join("\n")}\n`;
}

export const MIGRATION_0013_NAME = "0013_compat_schema_v16";

/**
 * Migration 0013 (plan 12p): core's schema version 16. Core 16 adds
 * `session.proved`. It is true when the session came after the proof of
 * its address. It is also true when the user has no address and is not
 * anonymous. Only the confirm of a change of address changes it later, to
 * true on the session it keeps. Better Auth's `session` gets `taProved`,
 * which holds core's field. It is NOT NULL with the default false, so a
 * row that Better Auth writes reads false. Then the fill sets true on each
 * session whose user has a verified address, as core 0016 does. The join
 * reads Better Auth's `user` through the app's naming, as 0009 does for
 * the bans. A session of a user with no address, or with an unverified
 * address, keeps false. A user with no address signs in again for verified
 * powers. A user with an unverified address proves it first.
 *
 * Better Auth's `user.email` is NOT NULL, and the storage reads each
 * placeholder address as no address (placeholder.ts). So the fill skips a
 * user on a placeholder domain, with the SQL test of the read, `placeholderSql`. The
 * `temp-` form needs the domain of the anonymous plugin, and a static file
 * cannot know it. Core writes that form only for a user with no address,
 * and core never verifies such a user (`createUserIn`). The columns take
 * the app's naming, so the text depends on `names`. The D1 files in this
 * package are the text of the default naming. Append-only once it ships.
 */
export function compatMigration0013Sql(dialect: "postgres" | "sqlite", n: Names): string {
  const pg = dialect === "postgres";
  const S = n.table("session");
  const proved = n.column("session", "taProved");
  const U = n.table("user");
  const u = (field: string) => n.column("user", field);
  const verified = pg ? `${u("emailVerified")} IS TRUE` : `${u("emailVerified")} = 1`;
  const placeholder = placeholderSql(u("email"), null, u("id"));
  return `${[
    `ALTER TABLE ${S} ADD COLUMN ${proved} ${pg ? "boolean" : "INTEGER"} NOT NULL DEFAULT ${pg ? "false" : "0"};`,
    `UPDATE ${S} SET ${proved} = ${pg ? "true" : "1"} WHERE ${n.column("session", "userId")} IN (SELECT ${u("id")} FROM ${U} WHERE ${verified} AND ${u("email")} IS NOT NULL AND NOT ${placeholder});`,
    "UPDATE ta_meta SET value = '16' WHERE key = 'schema_version';",
    "UPDATE ta_meta SET value = '13' WHERE key = 'compat_better_auth';",
  ].join("\n")}\n`;
}

export const MIGRATION_0014_NAME = "0014_compat_schema_v17";

/** The core statements of migration 0014, by dialect: core 0017's text for the setup tables and columns. */
const COMPAT_0014_CORE: Readonly<Record<"postgres" | "sqlite", string>> = {
  postgres: `ALTER TABLE ta_sso_connection ADD COLUMN draft boolean NOT NULL DEFAULT false;
ALTER TABLE ta_sso_connection ADD COLUMN version integer NOT NULL DEFAULT 1;
ALTER TABLE ta_sso_connection ADD COLUMN setup_link_id text;
ALTER TABLE ta_sso_domain ADD COLUMN setup_link_id text;
ALTER TABLE ta_scim_token ADD COLUMN pending boolean NOT NULL DEFAULT false;
ALTER TABLE ta_scim_token ADD COLUMN setup_link_id text;
CREATE TABLE ta_sso_setup_link (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  organization_id text NOT NULL,
  token_hash text NOT NULL,
  hint text NOT NULL,
  steps jsonb NOT NULL,
  kinds jsonb NOT NULL,
  note text NOT NULL,
  created_by text NOT NULL,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  ended_at timestamptz,
  opened_at timestamptz,
  ready_at timestamptz
);
CREATE UNIQUE INDEX ux_ta_sso_setup_link__token_hash ON ta_sso_setup_link (token_hash);
CREATE INDEX ix_ta_sso_setup_link__organization_id ON ta_sso_setup_link (organization_id);
CREATE TABLE ta_sso_test_run (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  organization_id text NOT NULL,
  connection_id text NOT NULL,
  link_id text,
  outcome text NOT NULL,
  step text,
  attribute_names jsonb NOT NULL,
  domain_claimed boolean NOT NULL,
  draft_version integer NOT NULL
);
CREATE INDEX ix_ta_sso_test_run__connection_id ON ta_sso_test_run (connection_id);
CREATE TABLE ta_sso_setup_session (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  link_id text NOT NULL,
  organization_id text NOT NULL,
  token_hash text NOT NULL,
  last_seen_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  ended_at timestamptz
);
CREATE UNIQUE INDEX ux_ta_sso_setup_session__token_hash ON ta_sso_setup_session (token_hash);
CREATE INDEX ix_ta_sso_setup_session__link_id ON ta_sso_setup_session (link_id);`,
  sqlite: `ALTER TABLE ta_sso_connection ADD COLUMN draft INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ta_sso_connection ADD COLUMN version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE ta_sso_connection ADD COLUMN setup_link_id TEXT;
ALTER TABLE ta_sso_domain ADD COLUMN setup_link_id TEXT;
ALTER TABLE ta_scim_token ADD COLUMN pending INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ta_scim_token ADD COLUMN setup_link_id TEXT;
CREATE TABLE ta_sso_setup_link (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  organization_id TEXT NOT NULL,
  token_hash TEXT NOT NULL,
  hint TEXT NOT NULL,
  steps TEXT NOT NULL,
  kinds TEXT NOT NULL,
  note TEXT NOT NULL,
  created_by TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  ended_at INTEGER,
  opened_at INTEGER,
  ready_at INTEGER
);
CREATE UNIQUE INDEX ux_ta_sso_setup_link__token_hash ON ta_sso_setup_link (token_hash);
CREATE INDEX ix_ta_sso_setup_link__organization_id ON ta_sso_setup_link (organization_id);
CREATE TABLE ta_sso_test_run (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  organization_id TEXT NOT NULL,
  connection_id TEXT NOT NULL,
  link_id TEXT,
  outcome TEXT NOT NULL,
  step TEXT,
  attribute_names TEXT NOT NULL,
  domain_claimed INTEGER NOT NULL,
  draft_version INTEGER NOT NULL
);
CREATE INDEX ix_ta_sso_test_run__connection_id ON ta_sso_test_run (connection_id);
CREATE TABLE ta_sso_setup_session (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  link_id TEXT NOT NULL,
  organization_id TEXT NOT NULL,
  token_hash TEXT NOT NULL,
  last_seen_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  ended_at INTEGER
);
CREATE UNIQUE INDEX ux_ta_sso_setup_session__token_hash ON ta_sso_setup_session (token_hash);
CREATE INDEX ix_ta_sso_setup_session__link_id ON ta_sso_setup_session (link_id);`,
};

/**
 * Migration 0014 (plan 13a): core's schema version 17, the enterprise
 * setup. Core 17 adds the models `ssoSetupLink`, `ssoTestRun`, and
 * `ssoSetupSession`, and the fields `draft`, `version`, and `setupLinkId` of
 * `ssoConnection`, `setupLinkId` of `ssoDomain`, and `pending` and
 * `setupLinkId` of `scimToken`. Each is core's own table in this database
 * (`CORE_TABLE_MODELS`), so the text is the statements of core 0017, as 0011
 * holds core 0014. The defaults give a row of compat 13 no draft, version 1,
 * and not pending. The text names `ta_` tables only, so it is the same for
 * every naming and for both D1 variants. Append-only.
 */
export function compatMigration0014Sql(dialect: "postgres" | "sqlite"): string {
  return `${[
    COMPAT_0014_CORE[dialect],
    "UPDATE ta_meta SET value = '17' WHERE key = 'schema_version';",
    "UPDATE ta_meta SET value = '14' WHERE key = 'compat_better_auth';",
  ].join("\n")}\n`;
}

export const MIGRATION_0015_NAME = "0015_compat_schema_v18";

/** The core statements of migration 0015, by dialect: core 0018's text for the audit and expiry columns. */
const COMPAT_0015_CORE: Readonly<Record<"postgres" | "sqlite", string>> = {
  postgres: `ALTER TABLE ta_operator_audit ADD COLUMN organization_id text;
ALTER TABLE ta_sso_connection ADD COLUMN certificate_ends_at timestamptz;
ALTER TABLE ta_sso_connection ADD COLUMN expiry_stage integer;
ALTER TABLE ta_sso_connection ADD COLUMN expiry_notice_at timestamptz;
ALTER TABLE ta_sso_connection ADD COLUMN last_success_at timestamptz;
ALTER TABLE ta_sso_connection ADD COLUMN last_failure_at timestamptz;
ALTER TABLE ta_sso_connection ADD COLUMN last_failure_step text;
ALTER TABLE ta_scim_token ADD COLUMN expiry_stage integer;
ALTER TABLE ta_scim_token ADD COLUMN expiry_notice_at timestamptz;
ALTER TABLE ta_sso_setup_link ADD COLUMN expiry_stage integer;
ALTER TABLE ta_sso_setup_link ADD COLUMN expiry_notice_at timestamptz;
CREATE INDEX ix_ta_operator_audit__organization_id__id ON ta_operator_audit (organization_id, id);
CREATE INDEX ix_ta_sso_connection__expiry_notice_at ON ta_sso_connection (expiry_notice_at);
CREATE INDEX ix_ta_scim_token__expiry_notice_at ON ta_scim_token (expiry_notice_at);
CREATE INDEX ix_ta_sso_setup_link__expiry_notice_at ON ta_sso_setup_link (expiry_notice_at);`,
  sqlite: `ALTER TABLE ta_operator_audit ADD COLUMN organization_id TEXT;
ALTER TABLE ta_sso_connection ADD COLUMN certificate_ends_at INTEGER;
ALTER TABLE ta_sso_connection ADD COLUMN expiry_stage INTEGER;
ALTER TABLE ta_sso_connection ADD COLUMN expiry_notice_at INTEGER;
ALTER TABLE ta_sso_connection ADD COLUMN last_success_at INTEGER;
ALTER TABLE ta_sso_connection ADD COLUMN last_failure_at INTEGER;
ALTER TABLE ta_sso_connection ADD COLUMN last_failure_step TEXT;
ALTER TABLE ta_scim_token ADD COLUMN expiry_stage INTEGER;
ALTER TABLE ta_scim_token ADD COLUMN expiry_notice_at INTEGER;
ALTER TABLE ta_sso_setup_link ADD COLUMN expiry_stage INTEGER;
ALTER TABLE ta_sso_setup_link ADD COLUMN expiry_notice_at INTEGER;
CREATE INDEX ix_ta_operator_audit__organization_id__id ON ta_operator_audit (organization_id, id);
CREATE INDEX ix_ta_sso_connection__expiry_notice_at ON ta_sso_connection (expiry_notice_at);
CREATE INDEX ix_ta_scim_token__expiry_notice_at ON ta_scim_token (expiry_notice_at);
CREATE INDEX ix_ta_sso_setup_link__expiry_notice_at ON ta_sso_setup_link (expiry_notice_at);`,
};

/**
 * Migration 0015 (plan 13b): core's schema version 18, the organization
 * audit and the expiry notices. Core 18 adds no model. It adds
 * `organizationId` to `operatorAudit`, the expiry and health fields to
 * `ssoConnection`, and `expiryStage` and `expiryNoticeAt` to `scimToken` and
 * `ssoSetupLink`. Each is core's own table in this database
 * (`CORE_TABLE_MODELS`), so the text is the statements of core 0018, as 0014
 * holds core 0017. Each new column is nullable with no default, and the text
 * changes no row: an audit row is append-only. The text names `ta_` tables
 * only, so it is the same for every naming and for both D1 variants.
 * Append-only.
 */
export function compatMigration0015Sql(dialect: "postgres" | "sqlite"): string {
  return `${[
    COMPAT_0015_CORE[dialect],
    "UPDATE ta_meta SET value = '18' WHERE key = 'schema_version';",
    "UPDATE ta_meta SET value = '15' WHERE key = 'compat_better_auth';",
  ].join("\n")}\n`;
}

export const MIGRATION_0016_NAME = "0016_compat_schema_v19";

/** The core statements of migration 0016, by dialect: core 0019's text for the agent grants. */
const COMPAT_0016_CORE: Readonly<Record<"postgres" | "sqlite", string>> = {
  postgres: `ALTER TABLE ta_oauth_token ADD COLUMN grant_id text;
CREATE INDEX ix_ta_oauth_token__grant_id ON ta_oauth_token (grant_id);
CREATE TABLE ta_agent_grant (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  root_id text NOT NULL,
  parent_id text,
  path text NOT NULL,
  depth integer NOT NULL,
  user_id text NOT NULL,
  client_id text NOT NULL,
  root_client_id text NOT NULL,
  agent_name text NOT NULL,
  purpose text NOT NULL,
  scopes jsonb NOT NULL,
  resource text NOT NULL,
  expires_at timestamptz NOT NULL,
  ended_at timestamptz,
  end_reason text,
  ended_by text,
  dpop_jkt text,
  units_total integer,
  units_left integer,
  per_minute integer,
  children integer NOT NULL
);
CREATE UNIQUE INDEX ux_ta_agent_grant__path ON ta_agent_grant (path);
CREATE INDEX ix_ta_agent_grant__root_id ON ta_agent_grant (root_id);
CREATE INDEX ix_ta_agent_grant__parent_id ON ta_agent_grant (parent_id);
CREATE INDEX ix_ta_agent_grant__user_id__root_client_id__depth__expires_at ON ta_agent_grant (user_id, root_client_id, depth, expires_at);
CREATE INDEX ix_ta_agent_grant__user_id__id ON ta_agent_grant (user_id, id);
CREATE INDEX ix_ta_agent_grant__client_id__user_id ON ta_agent_grant (client_id, user_id);
CREATE INDEX ix_ta_agent_grant__root_client_id ON ta_agent_grant (root_client_id);
CREATE INDEX ix_ta_agent_grant__expires_at ON ta_agent_grant (expires_at);
ALTER TABLE ta_oauth_consent ADD COLUMN delegate_at timestamptz;`,
  sqlite: `ALTER TABLE ta_oauth_token ADD COLUMN grant_id TEXT;
CREATE INDEX ix_ta_oauth_token__grant_id ON ta_oauth_token (grant_id);
CREATE TABLE ta_agent_grant (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  root_id TEXT NOT NULL,
  parent_id TEXT,
  path TEXT NOT NULL,
  depth INTEGER NOT NULL,
  user_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  root_client_id TEXT NOT NULL,
  agent_name TEXT NOT NULL,
  purpose TEXT NOT NULL,
  scopes TEXT NOT NULL,
  resource TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  ended_at INTEGER,
  end_reason TEXT,
  ended_by TEXT,
  dpop_jkt TEXT,
  units_total INTEGER,
  units_left INTEGER,
  per_minute INTEGER,
  children INTEGER NOT NULL
);
CREATE UNIQUE INDEX ux_ta_agent_grant__path ON ta_agent_grant (path);
CREATE INDEX ix_ta_agent_grant__root_id ON ta_agent_grant (root_id);
CREATE INDEX ix_ta_agent_grant__parent_id ON ta_agent_grant (parent_id);
CREATE INDEX ix_ta_agent_grant__user_id__root_client_id__depth__expires_at ON ta_agent_grant (user_id, root_client_id, depth, expires_at);
CREATE INDEX ix_ta_agent_grant__user_id__id ON ta_agent_grant (user_id, id);
CREATE INDEX ix_ta_agent_grant__client_id__user_id ON ta_agent_grant (client_id, user_id);
CREATE INDEX ix_ta_agent_grant__root_client_id ON ta_agent_grant (root_client_id);
CREATE INDEX ix_ta_agent_grant__expires_at ON ta_agent_grant (expires_at);
ALTER TABLE ta_oauth_consent ADD COLUMN delegate_at INTEGER;`,
};

/**
 * Migration 0016 (plan 14a): core's schema version 19, the agent grants.
 * Core 19 adds the model `agentGrant` and the field `grantId` of
 * `oauthToken`. Better Auth has no agent grant, so `agentGrant` is core's own
 * table in this database (`CORE_TABLE_MODELS`), as `oauthToken` is. So the
 * text is the statements of core 0019, as 0015 holds core 0018. `grant_id` is
 * nullable with no default, so a refresh row of compat 15 reads a null
 * `grantId`. `ta_oauth_consent` is core's own table too, and it gets
 * `delegate_at` (ruling T17-R1), nullable with no default, so a consent row
 * of compat 15 reads a null `delegateAt`. No column of `ta_agent_grant` has
 * a default. The text changes
 * no row, and it names `ta_` tables only, so it is the same for every naming
 * and for both D1 variants. Append-only.
 */
export function compatMigration0016Sql(dialect: "postgres" | "sqlite"): string {
  return `${[
    COMPAT_0016_CORE[dialect],
    "UPDATE ta_meta SET value = '19' WHERE key = 'schema_version';",
    "UPDATE ta_meta SET value = '16' WHERE key = 'compat_better_auth';",
  ].join("\n")}\n`;
}

export const MIGRATION_0017_NAME = "0017_compat_schema_v20";

/**
 * Migration 0017 (plan 16a): core's schema version 20. Core 20 adds
 * `session.client`, the label of `handoff.clients` whose redirect received
 * the handoff code. Only the handoff redeem sets it. Better Auth's `session`
 * gets `taClient`, which holds core's field. It is nullable with no default
 * and no fill, so a session of compat 16 and a row that Better Auth writes
 * read null. Better Auth ignores the extra column. The column takes the app's
 * naming, so the text depends on `names`, as for 0007. The D1 files in this
 * package are the text of the default naming. Append-only.
 */
export function compatMigration0017Sql(dialect: "postgres" | "sqlite", n: Names): string {
  return `${[
    `ALTER TABLE ${n.table("session")} ADD COLUMN ${n.column("session", "taClient")} ${dialect === "postgres" ? "text" : "TEXT"};`,
    "UPDATE ta_meta SET value = '20' WHERE key = 'schema_version';",
    "UPDATE ta_meta SET value = '17' WHERE key = 'compat_better_auth';",
  ].join("\n")}\n`;
}

export const MIGRATION_0018_NAME = "0018_compat_schema_v21";

/** The core statements of migration 0018, by dialect: core's DDL of version 21 for the receipts, canaries, and taint. */
const COMPAT_0018_CORE: Readonly<Record<"postgres" | "sqlite", string>> = {
  postgres: `ALTER TABLE ta_agent_grant ADD COLUMN seq integer NOT NULL DEFAULT 0;
ALTER TABLE ta_agent_grant ADD COLUMN tainted_at timestamptz;
ALTER TABLE ta_agent_grant ADD COLUMN tainted_by text;
CREATE TABLE ta_agent_receipt (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  grant_id text NOT NULL,
  seq integer NOT NULL,
  root_id text NOT NULL,
  user_id text NOT NULL,
  client_id text NOT NULL,
  actors jsonb NOT NULL,
  tool text NOT NULL,
  effect text,
  source text,
  units integer NOT NULL,
  details_hash text,
  summary text,
  decision text NOT NULL,
  reason text,
  approval_id text
);
CREATE UNIQUE INDEX ux_ta_agent_receipt__grant_id__seq ON ta_agent_receipt (grant_id, seq);
CREATE INDEX ix_ta_agent_receipt__user_id__id ON ta_agent_receipt (user_id, id);
CREATE INDEX ix_ta_agent_receipt__created_at ON ta_agent_receipt (created_at);
CREATE TABLE ta_agent_canary (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  grant_id text NOT NULL,
  user_id text NOT NULL,
  value_hash text NOT NULL,
  shape text NOT NULL,
  tripped_at timestamptz
);
CREATE UNIQUE INDEX ux_ta_agent_canary__value_hash ON ta_agent_canary (value_hash);
CREATE INDEX ix_ta_agent_canary__grant_id ON ta_agent_canary (grant_id);
CREATE INDEX ix_ta_agent_canary__user_id ON ta_agent_canary (user_id);`,
  sqlite: `ALTER TABLE ta_agent_grant ADD COLUMN seq INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ta_agent_grant ADD COLUMN tainted_at INTEGER;
ALTER TABLE ta_agent_grant ADD COLUMN tainted_by TEXT;
CREATE TABLE ta_agent_receipt (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  grant_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  root_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  actors TEXT NOT NULL,
  tool TEXT NOT NULL,
  effect TEXT,
  source TEXT,
  units INTEGER NOT NULL,
  details_hash TEXT,
  summary TEXT,
  decision TEXT NOT NULL,
  reason TEXT,
  approval_id TEXT
);
CREATE UNIQUE INDEX ux_ta_agent_receipt__grant_id__seq ON ta_agent_receipt (grant_id, seq);
CREATE INDEX ix_ta_agent_receipt__user_id__id ON ta_agent_receipt (user_id, id);
CREATE INDEX ix_ta_agent_receipt__created_at ON ta_agent_receipt (created_at);
CREATE TABLE ta_agent_canary (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  grant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  value_hash TEXT NOT NULL,
  shape TEXT NOT NULL,
  tripped_at INTEGER
);
CREATE UNIQUE INDEX ux_ta_agent_canary__value_hash ON ta_agent_canary (value_hash);
CREATE INDEX ix_ta_agent_canary__grant_id ON ta_agent_canary (grant_id);
CREATE INDEX ix_ta_agent_canary__user_id ON ta_agent_canary (user_id);`,
};

/**
 * Migration 0018 (plan 14b): core's schema version 21, the receipts, the
 * canaries, and the taint of the agent grants. Core 21 adds `seq`,
 * `taintedAt`, and `taintedBy` to `agentGrant`, and the models
 * `agentReceipt` and `agentCanary`. Better Auth has none of them, so each is
 * core's own table in this database (`CORE_TABLE_MODELS`), as `agentGrant`
 * is. So the text is core's DDL of version 21. `seq` is not null with the
 * fill 0: a grant of compat 17 has no receipt. `tainted_at` and `tainted_by`
 * are nullable with no default: a grant of compat 17 is clean. No column of
 * the two new tables has a default, and no table here has a foreign key. So a
 * user delete on the Better Auth tables does not reach these rows: the
 * account delete keeps them, and the sweep removes them (rulings C2 and C14).
 * The text changes no Better Auth row, and it names `ta_` tables only, so it
 * is the same for every naming and for both D1 variants. Append-only.
 */
export function compatMigration0018Sql(dialect: "postgres" | "sqlite"): string {
  return `${[
    COMPAT_0018_CORE[dialect],
    "UPDATE ta_meta SET value = '21' WHERE key = 'schema_version';",
    "UPDATE ta_meta SET value = '18' WHERE key = 'compat_better_auth';",
  ].join("\n")}\n`;
}

export const MIGRATION_0019_NAME = "0019_compat_schema_v22";

/** The core statements of migration 0019, by dialect: core's DDL of version 22 for the approvals and the owed trip signal. */
const COMPAT_0019_CORE: Readonly<Record<"postgres" | "sqlite", string>> = {
  postgres: `ALTER TABLE ta_agent_grant ADD COLUMN trip_due_at timestamptz;
ALTER TABLE ta_agent_grant ADD COLUMN trip_owed jsonb;
CREATE INDEX ix_ta_agent_grant__trip_due_at ON ta_agent_grant (trip_due_at);
CREATE TABLE ta_agent_approval (
  id text PRIMARY KEY,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  grant_id text NOT NULL,
  user_id text NOT NULL,
  client_id text NOT NULL,
  tool text NOT NULL,
  summary text,
  details_hash text NOT NULL,
  state text NOT NULL,
  expires_at timestamptz NOT NULL,
  decided_at timestamptz,
  notify_due_at timestamptz
);
CREATE INDEX ix_ta_agent_approval__grant_id__expires_at ON ta_agent_approval (grant_id, expires_at);
CREATE INDEX ix_ta_agent_approval__user_id__expires_at ON ta_agent_approval (user_id, expires_at);`,
  sqlite: `ALTER TABLE ta_agent_grant ADD COLUMN trip_due_at INTEGER;
ALTER TABLE ta_agent_grant ADD COLUMN trip_owed TEXT;
CREATE INDEX ix_ta_agent_grant__trip_due_at ON ta_agent_grant (trip_due_at);
CREATE TABLE ta_agent_approval (
  id TEXT PRIMARY KEY NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  grant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  client_id TEXT NOT NULL,
  tool TEXT NOT NULL,
  summary TEXT,
  details_hash TEXT NOT NULL,
  state TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  decided_at INTEGER,
  notify_due_at INTEGER
);
CREATE INDEX ix_ta_agent_approval__grant_id__expires_at ON ta_agent_approval (grant_id, expires_at);
CREATE INDEX ix_ta_agent_approval__user_id__expires_at ON ta_agent_approval (user_id, expires_at);`,
};

/**
 * Migration 0019 (plan 14c): core's schema version 22, the approval of one
 * agent action and the owed signal of a trip. Core 22 adds `tripDueAt` and
 * `tripOwed` to `agentGrant` with an index on `tripDueAt`, and the model
 * `agentApproval`. Better Auth has no approval, so `ta_agent_approval` is
 * core's own table in this database (`CORE_TABLE_MODELS`), as
 * `ta_agent_grant` is. So the text is core's DDL of version 22. The two
 * columns are nullable with no default: a grant of compat 18 owes no trip
 * signal. The approval table has the two indexes of ruling A22, on
 * (`grant_id`, `expires_at`) and on (`user_id`, `expires_at`), and no unique
 * key: two asks in a race can make two rows of one action (ruling A23). No
 * column has a default, and no table here has a foreign key. So a user delete
 * on the Better Auth tables does not reach these rows: the account delete
 * keeps them, and the sweep removes them (ruling A18). The text changes no
 * Better Auth row, and it names `ta_` tables only, so it is the same for
 * every naming and for both D1 variants. Append-only.
 */
export function compatMigration0019Sql(dialect: "postgres" | "sqlite"): string {
  return `${[
    COMPAT_0019_CORE[dialect],
    "UPDATE ta_meta SET value = '22' WHERE key = 'schema_version';",
    "UPDATE ta_meta SET value = '19' WHERE key = 'compat_better_auth';",
  ].join("\n")}\n`;
}

/**
 * The names of the compat migrations, in order (plan 11c). Each name is the
 * file name, without `.sql`, under `migrations/d1/` and
 * `migrations/d1-before-1.7/`, and the name that the Postgres runner below
 * reports. The CLI reads this list; a test of the CLI holds it to the files.
 */
export const COMPAT_MIGRATION_NAMES: readonly string[] = [
  MIGRATION_NAME,
  MIGRATION_0002_NAME,
  MIGRATION_0003_NAME,
  MIGRATION_0004_NAME,
  MIGRATION_0005_NAME,
  MIGRATION_0006_NAME,
  MIGRATION_0007_NAME,
  MIGRATION_0008_NAME,
  MIGRATION_0009_NAME,
  MIGRATION_0010_NAME,
  MIGRATION_0011_NAME,
  MIGRATION_0012_NAME,
  MIGRATION_0013_NAME,
  MIGRATION_0014_NAME,
  MIGRATION_0015_NAME,
  MIGRATION_0016_NAME,
  MIGRATION_0017_NAME,
  MIGRATION_0018_NAME,
  MIGRATION_0019_NAME,
];

/**
 * The Postgres text of each compat migration, in the order of
 * COMPAT_MIGRATION_NAMES (review of plan 11c, m13). The runner takes its
 * names from that list, so the CLI, the D1 files, and the runner cannot
 * drift apart. A length that differs stops the module at load.
 */
const POSTGRES_TEXTS: readonly ((names: Names) => string)[] = [
  (names) => compatMigrationSql("postgres", names),
  () => COMPAT_MIGRATION_0002_SQL,
  () => COMPAT_MIGRATION_0003_SQL.postgres,
  () => COMPAT_MIGRATION_0004_SQL.postgres,
  () => COMPAT_MIGRATION_0005_SQL.postgres,
  (names) => compatMigration0006Sql("postgres", names),
  (names) => compatMigration0007Sql("postgres", names),
  () => compatMigration0008Sql("postgres"),
  (names) => compatMigration0009Sql("postgres", names),
  (names) => compatMigration0010Sql("postgres", names),
  () => compatMigration0011Sql("postgres"),
  (names) => compatMigration0012Sql("postgres", names),
  (names) => compatMigration0013Sql("postgres", names),
  () => compatMigration0014Sql("postgres"),
  () => compatMigration0015Sql("postgres"),
  () => compatMigration0016Sql("postgres"),
  (names) => compatMigration0017Sql("postgres", names),
  () => compatMigration0018Sql("postgres"),
  () => compatMigration0019Sql("postgres"),
];
if (POSTGRES_TEXTS.length !== COMPAT_MIGRATION_NAMES.length)
  throw new Error(
    `the compat runner has ${POSTGRES_TEXTS.length} texts for ${COMPAT_MIGRATION_NAMES.length} names in COMPAT_MIGRATION_NAMES`,
  );

/**
 * The steps of the compat runner on Postgres, in order: the version that
 * each writes, its name, and its text for these names. The test fixtures
 * run the same list without the lock (ruling 53 of plan 12k). A test
 * applies the first ones alone to make a store from before a version
 * (plan 12h Task 8).
 */
export function compatPostgresSteps(
  names: Names,
): { version: number; name: string; text: string }[] {
  // Migration n writes compat_better_auth = n, so the version is the place in the list.
  return COMPAT_MIGRATION_NAMES.map((name, i) => ({
    version: i + 1,
    name,
    text: (POSTGRES_TEXTS[i] as (names: Names) => string)(names),
  }));
}

/**
 * The SQLite text of each compat migration, in the order of
 * COMPAT_MIGRATION_NAMES (plan 12g). Each one holds the statements of the
 * shipped D1 file of its name and variant. 0001 and 0010 differ by variant,
 * the others do not. A length that differs stops the module at load.
 */
const SQLITE_TEXTS: readonly ((names: Names, variant: SqliteVariant) => string)[] = [
  (names, variant) => compatMigrationSql("sqlite", names, variant),
  () => COMPAT_MIGRATION_0002_SQL,
  () => COMPAT_MIGRATION_0003_SQL.sqlite,
  () => COMPAT_MIGRATION_0004_SQL.sqlite,
  () => COMPAT_MIGRATION_0005_SQL.sqlite,
  (names) => compatMigration0006Sql("sqlite", names),
  (names) => compatMigration0007Sql("sqlite", names),
  () => compatMigration0008Sql("sqlite"),
  (names) => compatMigration0009Sql("sqlite", names),
  (names, variant) => compatMigration0010Sql("sqlite", names, variant),
  // Plan 12d: core's schema version 14, the same text for both variants.
  () => compatMigration0011Sql("sqlite"),
  // Plan 12i: core's schema version 15, the same text for both variants.
  (names) => compatMigration0012Sql("sqlite", names),
  // Plan 12p: core's schema version 16, the same text for both variants.
  (names) => compatMigration0013Sql("sqlite", names),
  // Plan 13a: core's schema version 17, the same text for both variants.
  () => compatMigration0014Sql("sqlite"),
  // Plan 13b: core's schema version 18, the same text for both variants.
  () => compatMigration0015Sql("sqlite"),
  // Plan 14a: core's schema version 19, the same text for both variants.
  () => compatMigration0016Sql("sqlite"),
  // Plan 16a: core's schema version 20, the same text for both variants.
  (names) => compatMigration0017Sql("sqlite", names),
  // Plan 14b: core's schema version 21, the same text for both variants.
  () => compatMigration0018Sql("sqlite"),
  // Plan 14c: core's schema version 22, the same text for both variants.
  () => compatMigration0019Sql("sqlite"),
];
if (SQLITE_TEXTS.length !== COMPAT_MIGRATION_NAMES.length)
  throw new Error(
    `the compat runner has ${SQLITE_TEXTS.length} SQLite texts for ${COMPAT_MIGRATION_NAMES.length} names in COMPAT_MIGRATION_NAMES`,
  );

/** The steps of the compat runner on SQLite, in order, as compatPostgresSteps (plan 12g). */
export function compatSqliteSteps(
  names: Names,
  variant: SqliteVariant = "1.7",
): { version: number; name: string; text: string }[] {
  // Migration n writes compat_better_auth = n, so the version is the place in the list.
  return COMPAT_MIGRATION_NAMES.map((name, i) => ({
    version: i + 1,
    name,
    text: (SQLITE_TEXTS[i] as (names: Names, variant: SqliteVariant) => string)(names, variant),
  }));
}

/** What the SQLite runner calls on a SqliteDriver of `@authtempo/adapter-sqlite` (plan 12g). */
export type SqliteMigrationDriver = Pick<SqliteDriver, "db" | "migrateStep">;

const SQLITE_RECORD = "INSERT INTO ta_migrations (name, applied_at) VALUES (?, ?)";

/**
 * Applies the compat migrations that the SQLite database does not hold yet,
 * each with its record in one write transaction (plan 12g). The compat
 * version stays in ta_meta, the rule of Postgres and D1, and the gate reads
 * it. ta_migrations is the record of the SQLite runner only. With it, two
 * runners at once apply each migration once. The second runner waits for the
 * write lock and then finds the name (plan 12g). A step also counts as done when ta_meta
 * holds its version or a later one. The D1 flow and other tools write the
 * version and no record. The check of the version runs inside the write
 * transaction too, so a step that another runner applied meanwhile is skipped.
 */
export async function applyBetterAuthCompatSqliteMigrations(
  driver: SqliteMigrationDriver,
  names: Names,
  variant: SqliteVariant = "1.7",
): Promise<string[]> {
  // The record table of the core runner, from its one source (plan 12g fix wave).
  await driver.db.prepare(SQLITE_MIGRATIONS_TABLE_SQL).run();
  const applied: string[] = [];
  for (const m of compatSqliteSteps(names, variant)) {
    // ta_meta exists from migration 0001 on. Before it, only the record can say done.
    const meta = await driver.db
      .prepare("SELECT 1 AS n FROM sqlite_master WHERE type = 'table' AND name = ?")
      .bind(META_TABLE)
      .first("n");
    const done =
      meta === null
        ? { sql: "SELECT 1 FROM ta_migrations WHERE name = ?", params: [m.name] }
        : {
            sql: `SELECT 1 FROM ta_migrations WHERE name = ? UNION ALL SELECT 1 FROM ${META_TABLE} WHERE key = ? AND CAST(value AS INTEGER) >= ?`,
            params: [m.name, COMPAT_META_KEY, m.version],
          };
    const record = { sql: SQLITE_RECORD, params: [m.name, Date.now()] };
    if (await driver.migrateStep(done, m.text, record)) applied.push(m.name);
  }
  return applied;
}

/** One fixed advisory lock key for every compat migration run. */
const LOCK = "SELECT pg_advisory_xact_lock(hashtext('tempo_auth_compat_migrations'))";

/**
 * Applies the compat migrations the database does not hold yet, each in its
 * own transaction under one advisory lock, so two replicas that deploy at
 * once run each migration once. The applied version is the
 * `compat_better_auth` row of ta_meta: no third table.
 */
export async function applyBetterAuthCompatMigrations(
  sql: PostgresClient,
  names: Names,
): Promise<string[]> {
  const applied: string[] = [];
  for (const m of compatPostgresSteps(names)) {
    const ran = await sql.begin(async (tx) => {
      await tx.unsafe(LOCK);
      const reg = await tx.unsafe<{ t: string | null }>("SELECT to_regclass('ta_meta')::text AS t");
      let current = 0;
      if (reg[0]?.t) {
        const rows = await tx.unsafe<{ value: string }>(
          `SELECT value FROM ${META_TABLE} WHERE key = $1`,
          [COMPAT_META_KEY],
        );
        current = Number(rows[0]?.value ?? "0");
      }
      if (current >= m.version) return false;
      await tx.unsafe(m.text);
      return true;
    });
    if (ran) applied.push(m.name);
  }
  return applied;
}

/** The check of one stored mapping version: an older, missing, or non-integer value throws schema_mismatch. */
function assertCompatValue(value: string | null): void {
  const found = value === null ? Number.NaN : Number(value);
  if (!Number.isInteger(found) || found < COMPAT_SCHEMA_VERSION) {
    throw new StorageError("schema_mismatch", "meta", [`${COMPAT_META_KEY}:${value ?? "none"}`]);
  }
}

/** Core's schema version gate, then the mapping version. A failed check is not kept. */
export function compatVersionGate(
  readSchema: () => Promise<string | null>,
  readCompat: () => Promise<string | null>,
): () => Promise<void> {
  const core = schemaVersionGate(readSchema);
  let checked: Promise<void> | null = null;
  return () => {
    checked ??= (async () => {
      try {
        await core();
        assertCompatValue(await Promise.resolve().then(readCompat));
      } catch (e) {
        checked = null;
        throw e;
      }
    })();
    return checked;
  };
}

/**
 * The two version checks of the gate above with no cache, each call: the
 * `ping` of the storage (plan 12h Task 8). It never sets the gate.
 */
export function compatVersionCheck(
  readSchema: () => Promise<string | null>,
  readCompat: () => Promise<string | null>,
): () => Promise<void> {
  return async () => {
    assertSchemaValue(await readSchema());
    assertCompatValue(await readCompat());
  };
}

/** One read of a meta row on Postgres. Only an undefined table (42P01) reads as "no version"; any other error passes through. */
async function postgresMetaValue(sql: PostgresClient, key: string): Promise<string | null> {
  try {
    const rows = await sql.unsafe<{ value: string }>(
      `SELECT value FROM ${META_TABLE} WHERE key = $1`,
      [key],
    );
    return rows[0]?.value ?? null;
  } catch (e) {
    if ((e as { code?: unknown } | null)?.code === "42P01") return null;
    throw e;
  }
}

/** The ready check on Postgres: core's version, then the mapping version. */
export function postgresCompatReady(sql: PostgresClient): () => Promise<void> {
  return compatVersionGate(
    () => postgresMetaValue(sql, SCHEMA_VERSION_KEY),
    () => postgresMetaValue(sql, COMPAT_META_KEY),
  );
}

/** The `ping` on Postgres (plan 12h Task 8): the same reads with no cache. */
export function postgresCompatPing(sql: PostgresClient): () => Promise<void> {
  return compatVersionCheck(
    () => postgresMetaValue(sql, SCHEMA_VERSION_KEY),
    () => postgresMetaValue(sql, COMPAT_META_KEY),
  );
}

interface D1Readable {
  prepare(query: string): {
    bind(...values: unknown[]): { first(column: string): Promise<unknown> };
    all(): Promise<{ results: Record<string, unknown>[] }>;
  };
}

/**
 * The reads of the D1 checks. `count` runs once for each query. Only "no
 * such table" reads as "no version"; any other D1 error passes through.
 */
function d1Reads(db: unknown, names: Names, count: () => void) {
  const d1 = db as D1Readable;
  const read = async (key: string) => {
    count();
    try {
      const v = await d1
        .prepare(`SELECT value FROM ${META_TABLE} WHERE key = ?`)
        .bind(key)
        .first("value");
      return typeof v === "string" ? v : null;
    } catch (e) {
      if (e instanceof Error && e.message.includes("no such table")) return null;
      throw e;
    }
  };
  // SQLite matches names without case, so the compare does too.
  const want = [names.rawColumn("account", "issuer"), names.rawColumn("account", "accountId")]
    .map((c) => c.toLowerCase())
    .sort()
    .join(",");
  const quote = (s: string) => `"${s.replaceAll('"', '""')}"`;
  const hasIssuerKey = async () => {
    count();
    const list = await d1.prepare(`PRAGMA index_list(${quote(names.rawTable("account"))})`).all();
    for (const i of list.results) {
      if (i.unique !== 1 || i.partial !== 0) continue;
      count();
      const cols = await d1.prepare(`PRAGMA index_info(${quote(String(i.name))})`).all();
      const got = cols.results
        .map((c) => String(c.name).toLowerCase())
        .sort()
        .join(",");
      if (got === want) return true;
    }
    return false;
  };
  return { read, hasIssuerKey };
}

/** The refusal of a D1 account table with no unique index on (issuer, accountId). */
function noIssuerKey(names: Names): StorageError {
  const e = new StorageError("schema_mismatch", "identity", ["provider", "subject"]);
  e.message = `${e.message}: no unique index on ${names.rawTable("account")} (${names.rawColumn("account", "issuer")}, ${names.rawColumn("account", "accountId")})`;
  return e;
}

/**
 * The 1.7 file adds no (issuer, accountId) index: it trusts Better Auth's
 * own. So the check also needs a unique, non-partial index on exactly these
 * two columns, by any name. Without it two OAuth callbacks for one subject
 * both insert, and two users own one identity. The check runs once per
 * storage; a failed check is not kept. Each query counts in `sent`, the
 * count of `statementsSent` of the storage. It counts in the
 * `readyStatements` of the storage too (ruling 37 of plan 12f). The check
 * sends 2 version reads, the index list, and one read per unique index.
 */
export function d1CompatReady(
  db: unknown,
  names: Names,
  sent: { statements: number; ready?: number } = { statements: 0 },
): () => Promise<void> {
  const { read, hasIssuerKey } = d1Reads(db, names, () => {
    sent.statements++;
    if (sent.ready !== undefined) sent.ready++;
  });
  const version = compatVersionGate(
    () => read(SCHEMA_VERSION_KEY),
    () => read(COMPAT_META_KEY),
  );
  let checked: Promise<void> | null = null;
  return () => {
    checked ??= (async () => {
      try {
        await version();
        if (!(await hasIssuerKey())) throw noIssuerKey(names);
      } catch (e) {
        checked = null;
        throw e;
      }
    })();
    return checked;
  };
}

/**
 * The `ping` of the D1 storage (plan 12h Task 8): the checks of
 * `d1CompatReady` with no cache, each call. It never sets that gate. Its
 * queries count in `statementsSent` only, not in `readyStatements`.
 */
export function d1CompatPing(
  db: unknown,
  names: Names,
  sent: { statements: number } = { statements: 0 },
): () => Promise<void> {
  const { read, hasIssuerKey } = d1Reads(db, names, () => {
    sent.statements++;
  });
  const version = compatVersionCheck(
    () => read(SCHEMA_VERSION_KEY),
    () => read(COMPAT_META_KEY),
  );
  return async () => {
    await version();
    if (!(await hasIssuerKey())) throw noIssuerKey(names);
  };
}
