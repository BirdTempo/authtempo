import { DatabaseSync } from "node:sqlite";
import { MIGRATIONS } from "@authtempo/adapter-postgres";
import { columnType, schemaDdl } from "@authtempo/core/ddl";
import { columnsOf, POSTGRES, SQLITE, TABLES } from "@authtempo/core/sql";
import { describe, expect, it } from "vitest";
import core0011D1 from "../../adapter-d1/migrations/0011_schema_v11.sql?raw";
import core0012D1 from "../../adapter-d1/migrations/0012_schema_v12.sql?raw";
import core0014D1 from "../../adapter-d1/migrations/0014_schema_v14.sql?raw";
import core0017D1 from "../../adapter-d1/migrations/0017_schema_v17.sql?raw";
import core0018D1 from "../../adapter-d1/migrations/0018_schema_v18.sql?raw";
import core0019D1 from "../../adapter-d1/migrations/0019_schema_v19.sql?raw";
import core0021D1 from "../../adapter-d1/migrations/0021_schema_v21.sql?raw";
import core0022D1 from "../../adapter-d1/migrations/0022_schema_v22.sql?raw";
import shipped from "../migrations/d1/0001_compat_better_auth.sql?raw";
import shipped0002 from "../migrations/d1/0002_compat_schema_v5.sql?raw";
import shipped0003 from "../migrations/d1/0003_compat_schema_v6.sql?raw";
import shipped0004 from "../migrations/d1/0004_compat_schema_v7.sql?raw";
import shipped0005 from "../migrations/d1/0005_compat_schema_v8.sql?raw";
import shipped0006 from "../migrations/d1/0006_compat_schema_v9.sql?raw";
import shipped0007 from "../migrations/d1/0007_compat_schema_v10.sql?raw";
import shipped0008 from "../migrations/d1/0008_compat_schema_v11.sql?raw";
import shipped0009 from "../migrations/d1/0009_compat_schema_v12.sql?raw";
import shipped0010 from "../migrations/d1/0010_compat_schema_v13.sql?raw";
import shipped0011 from "../migrations/d1/0011_compat_schema_v14.sql?raw";
import shipped0012 from "../migrations/d1/0012_compat_schema_v15.sql?raw";
import shipped0013 from "../migrations/d1/0013_compat_schema_v16.sql?raw";
import shipped0014 from "../migrations/d1/0014_compat_schema_v17.sql?raw";
import shipped0015 from "../migrations/d1/0015_compat_schema_v18.sql?raw";
import shipped0016 from "../migrations/d1/0016_compat_schema_v19.sql?raw";
import shipped0017 from "../migrations/d1/0017_compat_schema_v20.sql?raw";
import shipped0018 from "../migrations/d1/0018_compat_schema_v21.sql?raw";
import shipped0019 from "../migrations/d1/0019_compat_schema_v22.sql?raw";
import shippedBefore17 from "../migrations/d1-before-1.7/0001_compat_better_auth.sql?raw";
import shipped0002Before17 from "../migrations/d1-before-1.7/0002_compat_schema_v5.sql?raw";
import shipped0003Before17 from "../migrations/d1-before-1.7/0003_compat_schema_v6.sql?raw";
import shipped0004Before17 from "../migrations/d1-before-1.7/0004_compat_schema_v7.sql?raw";
import shipped0005Before17 from "../migrations/d1-before-1.7/0005_compat_schema_v8.sql?raw";
import shipped0006Before17 from "../migrations/d1-before-1.7/0006_compat_schema_v9.sql?raw";
import shipped0007Before17 from "../migrations/d1-before-1.7/0007_compat_schema_v10.sql?raw";
import shipped0008Before17 from "../migrations/d1-before-1.7/0008_compat_schema_v11.sql?raw";
import shipped0009Before17 from "../migrations/d1-before-1.7/0009_compat_schema_v12.sql?raw";
import shipped0010Before17 from "../migrations/d1-before-1.7/0010_compat_schema_v13.sql?raw";
import shipped0011Before17 from "../migrations/d1-before-1.7/0011_compat_schema_v14.sql?raw";
import shipped0012Before17 from "../migrations/d1-before-1.7/0012_compat_schema_v15.sql?raw";
import shipped0013Before17 from "../migrations/d1-before-1.7/0013_compat_schema_v16.sql?raw";
import shipped0014Before17 from "../migrations/d1-before-1.7/0014_compat_schema_v17.sql?raw";
import shipped0015Before17 from "../migrations/d1-before-1.7/0015_compat_schema_v18.sql?raw";
import shipped0016Before17 from "../migrations/d1-before-1.7/0016_compat_schema_v19.sql?raw";
import shipped0017Before17 from "../migrations/d1-before-1.7/0017_compat_schema_v20.sql?raw";
import shipped0018Before17 from "../migrations/d1-before-1.7/0018_compat_schema_v21.sql?raw";
import shipped0019Before17 from "../migrations/d1-before-1.7/0019_compat_schema_v22.sql?raw";
import {
  COMPAT_MIGRATION_0002_SQL,
  COMPAT_MIGRATION_0003_SQL,
  COMPAT_MIGRATION_0004_SQL,
  COMPAT_MIGRATION_0005_SQL,
  COMPAT_MIGRATION_NAMES,
  compatMigration0006Sql,
  compatMigration0007Sql,
  compatMigration0008Sql,
  compatMigration0009Sql,
  compatMigration0010Sql,
  compatMigration0011Sql,
  compatMigration0012Sql,
  compatMigration0013Sql,
  compatMigration0014Sql,
  compatMigration0015Sql,
  compatMigration0016Sql,
  compatMigration0017Sql,
  compatMigration0018Sql,
  compatMigration0019Sql,
  compatMigrationSql,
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
} from "../src/storage/migration.js";
import { resolveNames } from "../src/storage/names.js";
import { compatStatements } from "../src/storage/statements.js";
import { before17 } from "./d1/sql.js";
import { BETTER_AUTH_SQLITE } from "./fixtures.js";

/** Better Auth 1.7.2's SQLite schema, in node:sqlite with foreign keys on. */
function sqlite(schema: string): DatabaseSync {
  const db = new DatabaseSync(":memory:");
  db.exec("PRAGMA foreign_keys = ON;");
  db.exec(schema);
  return db;
}

/**
 * The columns of a model before schema version 9. Migration 0006 (plan 12b)
 * adds secret_version last to ta_totp, ta_second_factor, and ta_jwk, so a
 * test of an earlier migration holds the table to the columns it had then.
 */
const columnsBefore9 = (model: Parameters<typeof columnsOf>[0]) =>
  columnsBefore11(model).filter((c) => c !== "secret_version");

/**
 * The columns of a model before schema version 11. Migration 0008 (plan 12e)
 * adds its columns last to ta_oauth_client and ta_oauth_token.
 */
const ADDED_IN_11: ReadonlySet<string> = new Set([
  "auth_method",
  "secret_hash",
  "secret_expires_at",
  "previous_secret_hash",
  "previous_secret_until",
  "jwks",
  "jwks_uri",
  "grant_types",
  "credentials_scopes",
  "introspect",
  "post_logout_redirect_uris",
  "backchannel_logout_uri",
  "backchannel_logout_session_required",
  "subject_type",
  "dpop_bound",
  "parent_id",
  "dpop_jkt",
]);
const columnsBefore11 = (model: Parameters<typeof columnsOf>[0]) =>
  model === "oauthClient" || model === "oauthToken"
    ? columnsBefore19(model).filter((c) => !ADDED_IN_11.has(c))
    : columnsBefore19(model);

/**
 * The columns of a model before schema version 17. Migration 0014 (plan 13a)
 * adds draft, version, pending, and setup_link_id last to three SSO tables.
 */
const ADDED_IN_17: ReadonlySet<string> = new Set(["draft", "version", "pending", "setup_link_id"]);
const columnsBefore17 = (model: Parameters<typeof columnsOf>[0]) =>
  model === "ssoConnection" || model === "ssoDomain" || model === "scimToken"
    ? columnsBefore18(model).filter((c) => !ADDED_IN_17.has(c))
    : columnsBefore18(model);

/**
 * The columns of a model before schema version 18. Migration 0015 (plan 13b)
 * adds its columns last to four tables.
 */
const ADDED_IN_18: Readonly<Partial<Record<Parameters<typeof columnsOf>[0], readonly string[]>>> = {
  operatorAudit: ["organization_id"],
  ssoConnection: [
    "certificate_ends_at",
    "expiry_stage",
    "expiry_notice_at",
    "last_success_at",
    "last_failure_at",
    "last_failure_step",
  ],
  scimToken: ["expiry_stage", "expiry_notice_at"],
  ssoSetupLink: ["expiry_stage", "expiry_notice_at"],
};
const columnsBefore18 = (model: Parameters<typeof columnsOf>[0]) =>
  columnsBefore19(model).filter((c) => !(ADDED_IN_18[model] ?? []).includes(c));

/**
 * The columns of a model before schema version 19. Migration 0016 (plan 14a)
 * adds grant_id last to ta_oauth_token, and delegate_at last to
 * ta_oauth_consent (ruling T17-R1).
 */
const ADDED_IN_19: Readonly<Partial<Record<Parameters<typeof columnsOf>[0], readonly string[]>>> = {
  oauthToken: ["grant_id"],
  oauthConsent: ["delegate_at"],
};
const columnsBefore19 = (model: Parameters<typeof columnsOf>[0]) =>
  columnsBefore21(model).filter((c) => !(ADDED_IN_19[model] ?? []).includes(c));

/**
 * The columns of a model before schema version 21. Migration 0018 (plan 14b)
 * adds seq, tainted_at, and tainted_by last to ta_agent_grant.
 */
const ADDED_IN_21: Readonly<Partial<Record<Parameters<typeof columnsOf>[0], readonly string[]>>> = {
  agentGrant: ["seq", "tainted_at", "tainted_by"],
};
const columnsBefore21 = (model: Parameters<typeof columnsOf>[0]) =>
  columnsBefore22(model).filter((c) => !(ADDED_IN_21[model] ?? []).includes(c));

/**
 * The columns of a model before schema version 22. Migration 0019 (plan 14c)
 * adds trip_due_at and trip_owed last to ta_agent_grant.
 */
const ADDED_IN_22: Readonly<Partial<Record<Parameters<typeof columnsOf>[0], readonly string[]>>> = {
  agentGrant: ["trip_due_at", "trip_owed"],
};
const columnsBefore22 = (model: Parameters<typeof columnsOf>[0]) =>
  columnsOf(model).filter((c) => !(ADDED_IN_22[model] ?? []).includes(c));

/** The ta tables in the database, by name. */
const taTables = (db: DatabaseSync) =>
  (
    db
      .prepare(
        `SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'ta\\_%' ESCAPE '\\' ORDER BY name`,
      )
      .all() as { name: string }[]
  ).map((r) => r.name);

/** The unique indexes on account over exactly issuer and accountId, by name. */
function issuerIndexes(db: DatabaseSync): string[] {
  const list = db.prepare(`PRAGMA index_list("account")`).all() as {
    name: string;
    unique: number;
  }[];
  return list
    .filter((i) => i.unique === 1)
    .filter((i) => {
      const cols = (db.prepare(`PRAGMA index_info("${i.name}")`).all() as { name: string }[])
        .map((c) => c.name)
        .sort();
      return cols.join(",") === "accountId,issuer";
    })
    .map((i) => i.name);
}

const SEED = `INSERT INTO "user" ("id","name","email","emailVerified","createdAt","updatedAt") VALUES ('u','U','u@example.com',1,'2026-09-01T00:00:00.000Z','2026-09-01T00:00:00.000Z');`;
const account = (id: string, accountId: string, providerId: string, issuer?: string) =>
  `INSERT INTO "account" ("id",${issuer ? '"issuer",' : ""}"accountId","providerId","userId","createdAt","updatedAt") VALUES ('${id}',${issuer ? `'${issuer}',` : ""}'${accountId}','${providerId}','u','2026-09-01T00:00:00.000Z','2026-09-01T00:00:00.000Z');`;

const normalize = (text: string) =>
  text
    .split("\n")
    .filter((l) => !l.trimStart().startsWith("--"))
    .join(" ")
    .replace(/\s+/g, " ")
    .trim();

describe("migration 0001", () => {
  it("ships both D1 files as the generator's text for the default names (one source)", () => {
    expect(normalize(shipped)).toBe(normalize(compatMigrationSql("sqlite", resolveNames())));
    expect(normalize(shippedBefore17)).toBe(
      normalize(compatMigrationSql("sqlite", resolveNames(), "before-1.7")),
    );
  });

  it("runs the 1.7 file on Better Auth 1.7 tables and makes no second issuer index", () => {
    const db = sqlite(BETTER_AUTH_SQLITE);
    db.exec(SEED + account("a1", "u", "credential", "local:credential"));
    db.exec(shipped);
    expect(issuerIndexes(db)).toEqual(["account_issuer_accountId_uidx"]);
    expect(db.prepare(`SELECT value FROM ta_meta WHERE key = 'compat_better_auth'`).get()).toEqual({
      value: "1",
    });
  });

  it("runs the before-1.7 file on tables with no issuer: adds, fills, and keys it", () => {
    const db = sqlite(before17(BETTER_AUTH_SQLITE));
    db.exec(SEED + account("a1", "u", "credential") + account("a2", "g-sub", "google"));
    db.exec(shippedBefore17);
    expect(db.prepare(`SELECT "id", "issuer" FROM "account" ORDER BY "id"`).all()).toEqual([
      { id: "a1", issuer: "local:credential" },
      { id: "a2", issuer: "https://accounts.google.com" },
    ]);
    expect(issuerIndexes(db)).toEqual(["ux_account__issuer__account_id"]);
    expect(() => db.exec(account("a3", "g-sub", "google", "https://accounts.google.com"))).toThrow(
      /UNIQUE constraint failed/,
    );
  });

  it("creates no table other than ta_limit and ta_meta, on both dialects", () => {
    for (const dialect of ["sqlite", "postgres"] as const) {
      // A table the same text drops again (the SQLite date check) is not kept.
      const text = compatMigrationSql(dialect, resolveNames());
      const dropped = new Set([...text.matchAll(/DROP TABLE (\w+)/g)].map((m) => m[1]));
      const created = [...text.matchAll(/CREATE TABLE (?:IF NOT EXISTS )?(\w+)/g)]
        .map((m) => m[1])
        .filter((t) => !dropped.has(t));
      expect({ dialect, created: created.sort() }).toEqual({
        dialect,
        created: ["ta_limit", "ta_meta"],
      });
    }
  });

  it("writes the version rows last, so a failed run leaves no version", () => {
    const lines = compatMigrationSql("sqlite", resolveNames()).trim().split("\n");
    expect(lines.at(-1)).toBe(
      "INSERT INTO ta_meta (key, value) VALUES ('schema_version', '4'), ('compat_better_auth', '1');",
    );
  });

  it("refuses the 1.7 file on tables from before 1.7 with 'no such column: issuer' and keeps no ta table (M-1)", () => {
    const db = sqlite(before17(BETTER_AUTH_SQLITE));
    db.exec(SEED + account("a1", "u", "credential"));
    expect(() => db.exec(shipped)).toThrow(/no such column: issuer/);
    expect(taTables(db)).toEqual([]);
  });

  it("refuses the before-1.7 file on 1.7 tables with 'duplicate column name: issuer' and keeps no ta table (M-1)", () => {
    const db = sqlite(BETTER_AUTH_SQLITE);
    db.exec(SEED + account("a1", "u", "credential", "local:credential"));
    expect(() => db.exec(shippedBefore17)).toThrow(/duplicate column name: issuer/);
    expect(taTables(db)).toEqual([]);
  });

  it("refuses a second run with 'table ta_limit already exists' and changes nothing (M-1)", () => {
    const db = sqlite(BETTER_AUTH_SQLITE);
    db.exec(SEED + account("a1", "u", "credential", "local:credential"));
    db.exec(shipped);
    const before = db.prepare(`SELECT * FROM "account"`).all();
    expect(() => db.exec(shipped)).toThrow(/table ta_limit already exists/);
    expect(taTables(db)).toEqual(["ta_limit", "ta_meta"]);
    expect(db.prepare(`SELECT * FROM "account"`).all()).toEqual(before);
  });

  it("refuses an integer Better Auth date before it adds a ta table (I-3)", () => {
    for (const [schema, file] of [
      [BETTER_AUTH_SQLITE, shipped],
      [before17(BETTER_AUTH_SQLITE), shippedBefore17],
    ] as const) {
      const db = sqlite(schema);
      // A Drizzle schema with integer({ mode: "timestamp_ms" }) stores a number.
      db.exec(
        `INSERT INTO "user" ("id","name","email","emailVerified","createdAt","updatedAt") VALUES ('u','U','u@example.com',1,1757240000000,'2026-09-01T00:00:00.000Z');`,
      );
      expect(() => db.exec(file)).toThrow(
        /CHECK constraint failed: tempo_auth_compat_every_better_auth_date_must_be_text/,
      );
      // node:sqlite exec does not roll back: only the empty check table is left.
      expect(taTables(db)).toEqual(["ta_date_check"]);
    }
  });

  it("fills the added dates as ISO millisecond text, also from SQLite's 'YYYY-MM-DD HH:MM:SS' form", () => {
    const db = sqlite(BETTER_AUTH_SQLITE);
    db.exec(`${SEED}
      INSERT INTO "organization" ("id","name","slug","createdAt") VALUES ('o1','O','o','2026-09-07 10:11:12');
      INSERT INTO "session" ("id","expiresAt","token","createdAt","updatedAt","userId") VALUES ('s1','2026-12-01T00:00:00.000Z','t','2026-09-05 00:00:00','2026-09-06T01:02:03.456Z','u');`);
    db.exec(shipped);
    expect(db.prepare(`SELECT "taUpdatedAt" AS v FROM "organization"`).get()).toEqual({
      v: "2026-09-07T10:11:12.000Z",
    });
    expect(db.prepare(`SELECT "taLastSeenAt" AS v FROM "session"`).get()).toEqual({
      v: "2026-09-06T01:02:03.456Z",
    });
    expect(db.prepare(`SELECT "taUpdatedAt" AS v FROM "member"`).all()).toEqual([]);
  });
});

describe("migration 0002 (plan 8b)", () => {
  it("ships both D1 files as the one constant's text", () => {
    expect(normalize(shipped0002)).toBe(normalize(COMPAT_MIGRATION_0002_SQL));
    expect(normalize(shipped0002Before17)).toBe(normalize(COMPAT_MIGRATION_0002_SQL));
  });

  it("moves the stored versions after 0001 on Better Auth 1.7 tables", () => {
    const db = sqlite(BETTER_AUTH_SQLITE);
    db.exec(shipped);
    db.exec(shipped0002);
    expect(db.prepare("SELECT key, value FROM ta_meta ORDER BY key").all()).toEqual([
      { key: "compat_better_auth", value: "2" },
      { key: "schema_version", value: "5" },
    ]);
  });
});

describe("migration 0003 (plan 9f)", () => {
  it("ships both D1 files as the one constant's SQLite text", () => {
    expect(normalize(shipped0003)).toBe(normalize(COMPAT_MIGRATION_0003_SQL.sqlite));
    expect(normalize(shipped0003Before17)).toBe(normalize(COMPAT_MIGRATION_0003_SQL.sqlite));
  });

  it("creates core's two tables with core's columns in order, and moves the versions to 6 and 3", () => {
    const db = sqlite(BETTER_AUTH_SQLITE);
    db.exec(shipped);
    db.exec(shipped0002);
    db.exec(shipped0003);
    expect(taTables(db)).toEqual(["ta_limit", "ta_meta", "ta_totp", "ta_trusted_device"]);
    for (const model of ["totp", "trustedDevice"] as const) {
      const cols = (
        db.prepare(`PRAGMA table_info(${TABLES[model]})`).all() as { name: string }[]
      ).map((c) => c.name);
      expect({ model, cols }).toEqual({ model, cols: columnsBefore9(model) });
    }
    expect(db.prepare("SELECT key, value FROM ta_meta ORDER BY key").all()).toEqual([
      { key: "compat_better_auth", value: "3" },
      { key: "schema_version", value: "6" },
    ]);
  });
});

describe("migration 0004 (plan 9g)", () => {
  it("ships both D1 files as the one constant's SQLite text", () => {
    expect(normalize(shipped0004)).toBe(normalize(COMPAT_MIGRATION_0004_SQL.sqlite));
    expect(normalize(shipped0004Before17)).toBe(normalize(COMPAT_MIGRATION_0004_SQL.sqlite));
  });

  it("creates core's four tables with core's columns in order, and moves the versions to 7 and 4", () => {
    const db = sqlite(BETTER_AUTH_SQLITE);
    db.exec(shipped);
    db.exec(shipped0002);
    db.exec(shipped0003);
    db.exec(shipped0004);
    expect(taTables(db)).toEqual([
      "ta_jwk",
      "ta_limit",
      "ta_meta",
      "ta_oauth_client",
      "ta_oauth_consent",
      "ta_oauth_token",
      "ta_totp",
      "ta_trusted_device",
    ]);
    for (const model of ["jwk", "oauthClient", "oauthConsent", "oauthToken"] as const) {
      const cols = (
        db.prepare(`PRAGMA table_info(${TABLES[model]})`).all() as { name: string }[]
      ).map((c) => c.name);
      expect({ model, cols }).toEqual({ model, cols: columnsBefore9(model) });
    }
    expect(db.prepare("SELECT key, value FROM ta_meta ORDER BY key").all()).toEqual([
      { key: "compat_better_auth", value: "4" },
      { key: "schema_version", value: "7" },
    ]);
  });
});

describe("migration 0005 (plan 12c)", () => {
  it("ships both D1 files as the one constant's SQLite text", () => {
    expect(normalize(shipped0005)).toBe(normalize(COMPAT_MIGRATION_0005_SQL.sqlite));
    expect(normalize(shipped0005Before17)).toBe(normalize(COMPAT_MIGRATION_0005_SQL.sqlite));
    // No file holds the Postgres text, so this line holds it to the totp cleanup.
    expect(COMPAT_MIGRATION_0005_SQL.postgres).toContain(
      "DELETE FROM ta_totp WHERE enabled_at IS NULL;",
    );
  });

  it("creates core's table with core's columns, copies the enabled totp rows, and moves the versions to 8 and 5", () => {
    const db = sqlite(BETTER_AUTH_SQLITE);
    db.exec(shipped);
    db.exec(shipped0002);
    db.exec(shipped0003);
    db.exec(shipped0004);
    db.exec(
      `INSERT INTO ta_totp (id, created_at, updated_at, user_id, secret, enabled_at, last_step, backup_codes)
       VALUES ('f1', 1, 2, 'u1', 'sealed', 3, 5, '["h1"]'), ('f2', 1, 2, 'u2', 'sealed', NULL, 0, '["h2"]')`,
    );
    db.exec(shipped0005);
    // The unconfirmed setup f2 holds codes of plan 9f: 0005 deletes it.
    expect(db.prepare("SELECT id FROM ta_totp").all()).toEqual([{ id: "f1" }]);
    expect(taTables(db)).toContain("ta_second_factor");
    const cols = (
      db.prepare(`PRAGMA table_info(${TABLES.secondFactor})`).all() as { name: string }[]
    ).map((c) => c.name);
    expect(cols).toEqual(columnsBefore9("secondFactor"));
    expect(db.prepare("SELECT * FROM ta_second_factor").all()).toEqual([
      {
        id: "f1",
        created_at: 1,
        updated_at: 2,
        user_id: "u1",
        enabled_at: 3,
        methods: '["totp"]',
        backup_codes: '["h1"]',
        backup_codes_version: 1,
      },
    ]);
    expect(db.prepare("SELECT key, value FROM ta_meta ORDER BY key").all()).toEqual([
      { key: "compat_better_auth", value: "5" },
      { key: "schema_version", value: "8" },
    ]);
  });
});

describe("migration 0006 (plan 12b)", () => {
  it("ships both D1 files as the default naming's SQLite text", () => {
    const text = compatMigration0006Sql("sqlite", resolveNames());
    expect(normalize(shipped0006)).toBe(normalize(text));
    expect(normalize(shipped0006Before17)).toBe(normalize(text));
  });

  it("adds secret_version to core's three tables and taSecretVersion to verification, default 1, and moves the versions to 9 and 6", () => {
    const db = sqlite(BETTER_AUTH_SQLITE);
    for (const file of [shipped, shipped0002, shipped0003, shipped0004, shipped0005]) db.exec(file);
    db.exec(
      `INSERT INTO "verification" ("id","identifier","value","expiresAt","createdAt","updatedAt") VALUES ('v','i','h','2026-10-14T00:00:00.000Z','2026-10-14T00:00:00.000Z','2026-10-14T00:00:00.000Z');`,
    );
    db.exec(shipped0006);
    for (const model of ["totp", "secondFactor", "jwk"] as const) {
      const cols = (
        db.prepare(`PRAGMA table_info(${TABLES[model]})`).all() as { name: string }[]
      ).map((c) => c.name);
      expect({ model, cols }).toEqual({ model, cols: columnsOf(model) });
    }
    expect(db.prepare(`SELECT "taSecretVersion" AS v FROM "verification"`).all()).toEqual([
      { v: 1 },
    ]);
    expect(db.prepare("SELECT key, value FROM ta_meta ORDER BY key").all()).toEqual([
      { key: "compat_better_auth", value: "6" },
      { key: "schema_version", value: "9" },
    ]);
  });
});

describe("migration 0007 (plan 12a)", () => {
  it("ships both D1 files as the default naming's SQLite text", () => {
    const text = compatMigration0007Sql("sqlite", resolveNames());
    expect(normalize(shipped0007)).toBe(normalize(text));
    expect(normalize(shipped0007Before17)).toBe(normalize(text));
  });

  it("adds taFreshAt to session with no fill, and moves the versions to 10 and 7", () => {
    const db = sqlite(BETTER_AUTH_SQLITE);
    // A session of Better Auth from before the files: a fill of 0007 would reach it.
    db.exec(
      `INSERT INTO "user" (id, name, email, emailVerified, createdAt, updatedAt) VALUES ('u1', 'Ada', 'ada@example.com', 1, '2026-10-01T00:00:00.000Z', '2026-10-01T00:00:00.000Z')`,
    );
    db.exec(
      `INSERT INTO "session" (id, expiresAt, token, createdAt, updatedAt, userId) VALUES ('s1', '2026-11-01T00:00:00.000Z', 't1', '2026-10-01T00:00:00.000Z', '2026-10-01T00:00:00.000Z', 'u1')`,
    );
    for (const text of [
      shipped,
      shipped0002,
      shipped0003,
      shipped0004,
      shipped0005,
      shipped0006,
      shipped0007,
    ])
      db.exec(text);
    const cols = db.prepare(`PRAGMA table_info("session")`).all() as {
      name: string;
      notnull: number;
      dflt_value: unknown;
    }[];
    expect(cols.find((c) => c.name === "taFreshAt")).toMatchObject({
      notnull: 0,
      dflt_value: null,
    });
    expect(db.prepare(`SELECT "taFreshAt" AS f FROM "session" WHERE id = 's1'`).get()).toEqual({
      f: null,
    });
    expect(db.prepare("SELECT key, value FROM ta_meta ORDER BY key").all()).toEqual([
      { key: "compat_better_auth", value: "7" },
      { key: "schema_version", value: "10" },
    ]);
  });
});

describe("migration 0008 (plan 12e)", () => {
  it("ships both D1 files as the SQLite text of compatMigration0008Sql", () => {
    const text = compatMigration0008Sql("sqlite");
    expect(normalize(shipped0008)).toBe(normalize(text));
    expect(normalize(shipped0008Before17)).toBe(normalize(text));
  });

  it("is the runner's step after 0007, and the step writes '8'", () => {
    const names = [...COMPAT_MIGRATION_NAMES];
    expect(names.indexOf(MIGRATION_0008_NAME)).toBe(names.indexOf(MIGRATION_0007_NAME) + 1);
    expect(MIGRATION_0008_NAME).toBe("0008_compat_schema_v11");
    for (const dialect of ["postgres", "sqlite"] as const)
      expect(compatMigration0008Sql(dialect)).toContain(
        "UPDATE ta_meta SET value = '8' WHERE key = 'compat_better_auth';",
      );
  });

  it("adds core's version 11 columns and tables with their defaults, and moves the versions to 11 and 8", () => {
    const db = sqlite(BETTER_AUTH_SQLITE);
    for (const text of [
      shipped,
      shipped0002,
      shipped0003,
      shipped0004,
      shipped0005,
      shipped0006,
      shipped0007,
    ])
      db.exec(text);
    // A client and a token of version 10, before the file: 0008 must give them the defaults.
    db.exec(
      `INSERT INTO ta_oauth_client (id, created_at, updated_at, kind, name, redirect_uris, last_seen_at) VALUES ('cl_10', 1, 1, 'registered', NULL, '["https://app.example.com/cb"]', 1)`,
    );
    db.exec(
      `INSERT INTO ta_oauth_token (id, created_at, updated_at, token_hash, family_id, user_id, client_id, scopes, resource, expires_at, used_at) VALUES ('t10', 1, 1, 'h10', 'f10', 'u10', 'cl_10', '["offline_access"]', 'https://api.example.com/mcp', 2, NULL)`,
    );
    db.exec(shipped0008);
    for (const model of [
      "oauthClient",
      "oauthToken",
      "oauthDevice",
      "oauthSubject",
      "oauthSessionClient",
      "oauthLogout",
    ] as const) {
      const cols = (
        db.prepare(`PRAGMA table_info(${TABLES[model]})`).all() as { name: string }[]
      ).map((c) => c.name);
      // Migration 0012 adds the issuer of the two logout tables (plan 12i Task 18), and 0016
      // adds the grant id of the refresh token (plan 14a).
      const later = model === "oauthSessionClient" || model === "oauthLogout" ? ["issuer"] : [];
      expect({ model, cols }).toEqual({
        model,
        cols: columnsBefore19(model).filter((c) => !later.includes(c)),
      });
    }
    expect(
      db
        .prepare(
          "SELECT auth_method, secret_hash, grant_types, credentials_scopes, introspect, post_logout_redirect_uris, backchannel_logout_session_required, subject_type, dpop_bound FROM ta_oauth_client",
        )
        .all(),
    ).toEqual([
      {
        auth_method: "none",
        secret_hash: null,
        grant_types: '["authorization_code","refresh_token"]',
        credentials_scopes: "[]",
        introspect: 0,
        post_logout_redirect_uris: "[]",
        backchannel_logout_session_required: 0,
        subject_type: "public",
        dpop_bound: 0,
      },
    ]);
    expect(db.prepare("SELECT parent_id, dpop_jkt FROM ta_oauth_token").all()).toEqual([
      { parent_id: null, dpop_jkt: null },
    ]);
    expect(db.prepare("SELECT key, value FROM ta_meta ORDER BY key").all()).toEqual([
      { key: "compat_better_auth", value: "8" },
      { key: "schema_version", value: "11" },
    ]);
  });
});

describe("migration 0008 and core 0011 (plan 12e)", () => {
  /** The statements of a text, without comments, blank space, and the ta_meta version writes. */
  const statementsOf = (text: string) =>
    normalize(text)
      .split(";")
      .map((st) => st.trim())
      .filter((st) => st !== "" && !st.startsWith("UPDATE ta_meta"));

  it("holds core 0011's statements on Postgres and on D1, each with its defaults", () => {
    const pg = MIGRATIONS.find((m) => m.name === "0011_schema_v11");
    expect(pg).toBeDefined();
    expect(statementsOf(compatMigration0008Sql("postgres"))).toEqual(statementsOf(pg?.sql ?? ""));
    expect(statementsOf(compatMigration0008Sql("sqlite"))).toEqual(statementsOf(core0011D1));
  });
});

describe("migration 0009 (plan 12f)", () => {
  it("ships both D1 files as the default naming's SQLite text", () => {
    const text = compatMigration0009Sql("sqlite", resolveNames());
    expect(normalize(shipped0009)).toBe(normalize(text));
    expect(normalize(shipped0009Before17)).toBe(normalize(text));
  });

  it("is the runner's step after 0008, and the step writes '9'", () => {
    const names = [...COMPAT_MIGRATION_NAMES];
    expect(names.indexOf(MIGRATION_0009_NAME)).toBe(names.indexOf(MIGRATION_0008_NAME) + 1);
    expect(MIGRATION_0009_NAME).toBe("0009_compat_schema_v12");
    for (const dialect of ["postgres", "sqlite"] as const)
      expect(compatMigration0009Sql(dialect, resolveNames())).toContain(
        "UPDATE ta_meta SET value = '9' WHERE key = 'compat_better_auth';",
      );
  });

  it("adds the ban and actor columns with no fill and the audit table, and moves the versions to 12 and 9", () => {
    const db = sqlite(BETTER_AUTH_SQLITE);
    // A user and a session of Better Auth from before the files: a fill of 0009 would reach them.
    db.exec(
      `INSERT INTO "user" (id, name, email, emailVerified, createdAt, updatedAt) VALUES ('u1', 'Ada', 'ada@example.com', 1, '2026-10-01T00:00:00.000Z', '2026-10-01T00:00:00.000Z')`,
    );
    db.exec(
      `INSERT INTO "session" (id, expiresAt, token, createdAt, updatedAt, userId) VALUES ('s1', '2026-11-01T00:00:00.000Z', 't1', '2026-10-01T00:00:00.000Z', '2026-10-01T00:00:00.000Z', 'u1')`,
    );
    for (const text of [
      shipped,
      shipped0002,
      shipped0003,
      shipped0004,
      shipped0005,
      shipped0006,
      shipped0007,
      shipped0008,
      shipped0009,
    ])
      db.exec(text);
    const nullable = (table: string, names: readonly string[]) =>
      (
        db.prepare(`PRAGMA table_info("${table}")`).all() as {
          name: string;
          type: string;
          notnull: number;
          dflt_value: unknown;
        }[]
      )
        .filter((c) => names.includes(c.name))
        .map(({ name, type, notnull, dflt_value }) => ({ name, type, notnull, dflt_value }));
    expect(nullable("user", ["taBannedAt", "taBanReason", "taBanUntil"])).toEqual([
      { name: "taBannedAt", type: "TEXT", notnull: 0, dflt_value: null },
      { name: "taBanReason", type: "TEXT", notnull: 0, dflt_value: null },
      { name: "taBanUntil", type: "TEXT", notnull: 0, dflt_value: null },
    ]);
    expect(nullable("session", ["taActorId"])).toEqual([
      { name: "taActorId", type: "TEXT", notnull: 0, dflt_value: null },
    ]);
    expect(
      db
        .prepare(`SELECT "taBannedAt" AS a, "taBanReason" AS r, "taBanUntil" AS u FROM "user"`)
        .all(),
    ).toEqual([{ a: null, r: null, u: null }]);
    expect(db.prepare(`SELECT "taActorId" AS a FROM "session"`).all()).toEqual([{ a: null }]);
    const cols = (
      db.prepare("PRAGMA table_info(ta_operator_audit)").all() as { name: string }[]
    ).map((c) => c.name);
    expect(cols).toEqual(columnsBefore18("operatorAudit"));
    const indexes = (db.prepare("PRAGMA index_list(ta_operator_audit)").all() as { name: string }[])
      .map((i) => i.name)
      // The primary key's own index has a name of SQLite.
      .filter((name) => !name.startsWith("sqlite_autoindex_"));
    expect(indexes.sort()).toEqual([
      "ix_ta_operator_audit__actor_id",
      "ix_ta_operator_audit__target_user_id",
    ]);
    expect(db.prepare("SELECT key, value FROM ta_meta ORDER BY key").all()).toEqual([
      { key: "compat_better_auth", value: "9" },
      { key: "schema_version", value: "12" },
    ]);
  });

  it("holds core 0012's statements of ta_operator_audit on Postgres and on D1", () => {
    /** The statements of a text that name ta_operator_audit, without comments and blank space. */
    const auditOf = (text: string) =>
      normalize(text)
        .split(";")
        .map((st) => st.trim())
        .filter((st) => st.includes("ta_operator_audit"));
    const pg = MIGRATIONS.find((m) => m.name === "0012_schema_v12");
    expect(pg).toBeDefined();
    expect(auditOf(compatMigration0009Sql("postgres", resolveNames()))).toEqual(
      auditOf(pg?.sql ?? ""),
    );
    expect(auditOf(compatMigration0009Sql("sqlite", resolveNames()))).toEqual(auditOf(core0012D1));
    expect(auditOf(core0012D1)).toHaveLength(3);
  });
});

describe("migration 0010 (plan 12k)", () => {
  it("ships both D1 files as the default naming's SQLite text of their variant", () => {
    expect(normalize(shipped0010)).toBe(
      normalize(compatMigration0010Sql("sqlite", resolveNames())),
    );
    expect(normalize(shipped0010Before17)).toBe(
      normalize(compatMigration0010Sql("sqlite", resolveNames(), "before-1.7")),
    );
    // Ruling 41: only the before-1.7 file adds the two team columns of Better Auth 1.7.
    expect(shipped0010Before17).toContain(
      `ALTER TABLE "team" ADD COLUMN "memberCount" INTEGER NOT NULL DEFAULT 0;`,
    );
    expect(shipped0010Before17).toContain(
      `ALTER TABLE "teamMember" ADD COLUMN "membershipKey" TEXT;`,
    );
    expect(shipped0010).not.toContain(`ADD COLUMN "memberCount"`);
  });

  it("is the runner's step after 0009, and the step writes '10'", () => {
    const names = [...COMPAT_MIGRATION_NAMES];
    expect(names.indexOf(MIGRATION_0010_NAME)).toBe(names.indexOf(MIGRATION_0009_NAME) + 1);
    expect(MIGRATION_0010_NAME).toBe("0010_compat_schema_v13");
    for (const dialect of ["postgres", "sqlite"] as const)
      expect(compatMigration0010Sql(dialect, resolveNames())).toContain(
        "UPDATE ta_meta SET value = '10' WHERE key = 'compat_better_auth';",
      );
  });

  it("adds activeTeamId and teamId with no fill, and moves the versions to 13 and 10", () => {
    const db = sqlite(BETTER_AUTH_SQLITE);
    // A session and an invitation of Better Auth from before the files: a fill of 0010 would reach them.
    db.exec(
      `INSERT INTO "user" (id, name, email, emailVerified, createdAt, updatedAt) VALUES ('u1', 'Ada', 'ada@example.com', 1, '2026-10-01T00:00:00.000Z', '2026-10-01T00:00:00.000Z')`,
    );
    db.exec(
      `INSERT INTO "session" (id, expiresAt, token, createdAt, updatedAt, userId) VALUES ('s1', '2026-11-01T00:00:00.000Z', 't1', '2026-10-01T00:00:00.000Z', '2026-10-01T00:00:00.000Z', 'u1')`,
    );
    for (const text of [
      shipped,
      shipped0002,
      shipped0003,
      shipped0004,
      shipped0005,
      shipped0006,
      shipped0007,
      shipped0008,
      shipped0009,
      shipped0010,
    ])
      db.exec(text);
    const columns = (table: string) =>
      (
        db.prepare(`PRAGMA table_info("${table}")`).all() as {
          name: string;
          type: string;
          notnull: number;
          dflt_value: unknown;
        }[]
      ).map(({ name, type, notnull, dflt_value }) => ({ name, type, notnull, dflt_value }));
    expect(columns("session").at(-1)).toEqual({
      name: "activeTeamId",
      type: "TEXT",
      notnull: 0,
      dflt_value: null,
    });
    expect(columns("invitation").at(-1)).toEqual({
      name: "teamId",
      type: "TEXT",
      notnull: 0,
      dflt_value: null,
    });
    expect(db.prepare(`SELECT "activeTeamId" AS t FROM "session"`).all()).toEqual([{ t: null }]);
    expect(db.prepare("SELECT key, value FROM ta_meta ORDER BY key").all()).toEqual([
      { key: "compat_better_auth", value: "10" },
      { key: "schema_version", value: "13" },
    ]);
  });

  it("moves an app with the teams columns to 13 and 10 with its own 0010, the shipped file without its two ADD COLUMN lines", () => {
    const db = sqlite(BETTER_AUTH_SQLITE);
    // Better Auth's teams option adds these two columns before the compat files run.
    db.exec(`ALTER TABLE "session" ADD COLUMN "activeTeamId" TEXT`);
    db.exec(`ALTER TABLE "invitation" ADD COLUMN "teamId" TEXT`);
    db.exec(
      `INSERT INTO "user" (id, name, email, emailVerified, createdAt, updatedAt) VALUES ('u1', 'Ada', 'ada@example.com', 1, '2026-10-01T00:00:00.000Z', '2026-10-01T00:00:00.000Z')`,
    );
    db.exec(
      `INSERT INTO "session" (id, expiresAt, token, createdAt, updatedAt, userId, activeTeamId) VALUES ('s1', '2026-11-01T00:00:00.000Z', 't1', '2026-10-01T00:00:00.000Z', '2026-10-01T00:00:00.000Z', 'u1', 'team-1')`,
    );
    // The app's own 0010, as the compat README tells it to write (plan 12k Task 10).
    // It is the shipped file without the two lines that add the teams columns.
    const teamsLines = [
      `ALTER TABLE "session" ADD COLUMN "activeTeamId" TEXT;`,
      `ALTER TABLE "invitation" ADD COLUMN "teamId" TEXT;`,
    ];
    const own0010 = shipped0010
      .split("\n")
      .filter((l) => !teamsLines.includes(l))
      .join("\n");
    expect(shipped0010.split("\n").length - own0010.split("\n").length).toBe(2);
    for (const text of [
      shipped,
      shipped0002,
      shipped0003,
      shipped0004,
      shipped0005,
      shipped0006,
      shipped0007,
      shipped0008,
      shipped0009,
      own0010,
    ])
      db.exec(text);
    expect(db.prepare(`SELECT "activeTeamId" AS t FROM "session"`).all()).toEqual([
      { t: "team-1" },
    ]);
    // The own file keeps the organizationRole statements of Task 10.
    expect(
      (db.prepare(`PRAGMA table_info("organizationRole")`).all() as { name: string }[]).at(-1)
        ?.name,
    ).toBe("taRank");
    expect(db.prepare("SELECT key, value FROM ta_meta ORDER BY key").all()).toEqual([
      { key: "compat_better_auth", value: "10" },
      { key: "schema_version", value: "13" },
    ]);
  });

  it("creates core's two token tables and the record of moved keys on D1 (Task 12)", () => {
    const db = sqlite(BETTER_AUTH_SQLITE);
    for (const text of [
      shipped,
      shipped0002,
      shipped0003,
      shipped0004,
      shipped0005,
      shipped0006,
      shipped0007,
      shipped0008,
      shipped0009,
      shipped0010,
    ])
      db.exec(text);
    for (const [model, table, indexes] of [
      ["apiToken", "ta_api_token", ["ix_ta_api_token__user_id", "ux_ta_api_token__token_hash"]],
      [
        "organizationToken",
        "ta_organization_token",
        ["ix_ta_organization_token__organization_id", "ux_ta_organization_token__token_hash"],
      ],
      ["movedToken", "ta_moved_token", ["ux_ta_moved_token__source__source_id"]],
    ] as const) {
      const cols = (db.prepare(`PRAGMA table_info(${table})`).all() as { name: string }[]).map(
        (c) => c.name,
      );
      expect({ model, cols }).toEqual({ model, cols: columnsOf(model) });
      const found = (db.prepare(`PRAGMA index_list(${table})`).all() as { name: string }[])
        .map((i) => i.name)
        .filter((name) => !name.startsWith("sqlite_autoindex_"))
        .sort();
      expect({ model, found }).toEqual({ model, found: [...indexes] });
    }
  });

  it("adds each column on Postgres only when it is absent", () => {
    const text = compatMigration0010Sql("postgres", resolveNames());
    expect(text).toContain(`ALTER TABLE "session" ADD COLUMN IF NOT EXISTS "activeTeamId" text;`);
    expect(text).toContain(`ALTER TABLE "invitation" ADD COLUMN IF NOT EXISTS "teamId" text;`);
  });
});

describe("migration 0011 (plan 12d)", () => {
  const SIX = [
    "ssoConnection",
    "ssoDomain",
    "scimToken",
    "scimUser",
    "scimGroup",
    "scimGroupMember",
  ] as const;
  /** The statements of a text, without comments, blank space, and the ta_meta version writes. */
  const statementsOf = (text: string) =>
    normalize(text)
      .split(";")
      .map((st) => st.trim())
      .filter((st) => st !== "" && !st.startsWith("UPDATE ta_meta"));

  it("ships both D1 files as the SQLite text of compatMigration0011Sql", () => {
    const text = compatMigration0011Sql("sqlite");
    expect(normalize(shipped0011)).toBe(normalize(text));
    expect(normalize(shipped0011Before17)).toBe(normalize(text));
  });

  it("is the runner's step after 0010, and the step writes '11'", () => {
    const names = [...COMPAT_MIGRATION_NAMES];
    expect(names.indexOf(MIGRATION_0011_NAME)).toBe(names.indexOf(MIGRATION_0010_NAME) + 1);
    expect(MIGRATION_0011_NAME).toBe("0011_compat_schema_v14");
    for (const dialect of ["postgres", "sqlite"] as const) {
      expect(compatMigration0011Sql(dialect)).toContain(
        "UPDATE ta_meta SET value = '11' WHERE key = 'compat_better_auth';",
      );
      expect(compatMigration0011Sql(dialect)).toContain(
        "UPDATE ta_meta SET value = '14' WHERE key = 'schema_version';",
      );
    }
  });

  it("holds core 0014's statements on Postgres and on D1", () => {
    const pg = MIGRATIONS.find((m) => m.name === "0014_schema_v14");
    expect(pg).toBeDefined();
    expect(statementsOf(compatMigration0011Sql("postgres"))).toEqual(statementsOf(pg?.sql ?? ""));
    expect(statementsOf(compatMigration0011Sql("sqlite"))).toEqual(statementsOf(core0014D1));
  });

  it("creates core's six tables with their columns and keys, and moves the versions to 14 and 11", () => {
    const db = sqlite(BETTER_AUTH_SQLITE);
    for (const text of [
      shipped,
      shipped0002,
      shipped0003,
      shipped0004,
      shipped0005,
      shipped0006,
      shipped0007,
      shipped0008,
      shipped0009,
      shipped0010,
      shipped0011,
    ])
      db.exec(text);
    const indexes: Record<(typeof SIX)[number], string[]> = {
      ssoConnection: ["ix_ta_sso_connection__organization_id"],
      ssoDomain: [
        "ix_ta_sso_domain__connection_id",
        "ux_ta_sso_domain__claimed_domain",
        "ux_ta_sso_domain__organization_id__domain",
      ],
      scimToken: ["ix_ta_scim_token__organization_id", "ux_ta_scim_token__token_hash"],
      scimUser: [
        "ix_ta_scim_user__organization_id__external_id",
        "ux_ta_scim_user__organization_id__user_id",
        "ux_ta_scim_user__organization_id__user_name_key",
      ],
      scimGroup: [
        "ix_ta_scim_group__organization_id__external_id",
        "ux_ta_scim_group__organization_id__display_name_key",
      ],
      scimGroupMember: [
        "ix_ta_scim_group_member__scim_user_id",
        "ux_ta_scim_group_member__group_id__scim_user_id",
      ],
    };
    for (const model of SIX) {
      const cols = (
        db.prepare(`PRAGMA table_info(${TABLES[model]})`).all() as { name: string }[]
      ).map((c) => c.name);
      expect({ model, cols }).toEqual({ model, cols: columnsBefore17(model) });
      const found = (db.prepare(`PRAGMA index_list(${TABLES[model]})`).all() as { name: string }[])
        .map((i) => i.name)
        .filter((name) => !name.startsWith("sqlite_autoindex_"))
        .sort();
      expect({ model, found }).toEqual({ model, found: indexes[model] });
    }
    expect(db.prepare("SELECT key, value FROM ta_meta ORDER BY key").all()).toEqual([
      { key: "compat_better_auth", value: "11" },
      { key: "schema_version", value: "14" },
    ]);
  });
});

describe("migration 0012 (plan 12i)", () => {
  it("ships both D1 files as the default naming's SQLite text", () => {
    const text = compatMigration0012Sql("sqlite", resolveNames());
    expect(normalize(shipped0012)).toBe(normalize(text));
    expect(normalize(shipped0012Before17)).toBe(normalize(text));
  });

  it("is the runner's step after 0011, and the step writes '12' and '15'", () => {
    const names = [...COMPAT_MIGRATION_NAMES];
    expect(names.indexOf(MIGRATION_0012_NAME)).toBe(names.indexOf(MIGRATION_0011_NAME) + 1);
    expect(MIGRATION_0012_NAME).toBe("0012_compat_schema_v15");
    for (const dialect of ["postgres", "sqlite"] as const) {
      const text = compatMigration0012Sql(dialect, resolveNames());
      expect(text).toContain("UPDATE ta_meta SET value = '12' WHERE key = 'compat_better_auth';");
      expect(text).toContain("UPDATE ta_meta SET value = '15' WHERE key = 'schema_version';");
    }
    // Postgres adds a plugin column and its unique key only when the table lacks them.
    const pg = compatMigration0012Sql("postgres", resolveNames());
    expect(pg).toContain('ALTER TABLE "user" ADD COLUMN IF NOT EXISTS "username" text;');
    expect(pg).toContain(
      'CREATE UNIQUE INDEX IF NOT EXISTS ux_user__phone_number ON "user" ("phoneNumber");',
    );
    expect(pg).toContain(
      'CREATE INDEX IF NOT EXISTS ix_user__is_anonymous__created_at ON "user" ("isAnonymous", "createdAt");',
    );
  });

  it("adds Better Auth's plugin columns and core's passkey flags, and keeps each row", () => {
    const db = sqlite(BETTER_AUTH_SQLITE);
    for (const text of [
      shipped,
      shipped0002,
      shipped0003,
      shipped0004,
      shipped0005,
      shipped0006,
      shipped0007,
      shipped0008,
      shipped0009,
      shipped0010,
      shipped0011,
    ])
      db.exec(text);
    // A user and a passkey as Better Auth wrote them before the migration.
    db.exec(
      `INSERT INTO "user" ("id","name","email","emailVerified","image","createdAt","updatedAt") VALUES ('u1','Ann','ann@example.com',1,NULL,'2026-09-01T00:00:00.000Z','2026-09-01T00:00:00.000Z')`,
    );
    db.exec(
      `INSERT INTO "passkey" ("id","name","publicKey","userId","credentialID","counter","deviceType","backedUp","transports","createdAt") VALUES ('p1',NULL,'AQ==','u1','c1',0,'singleDevice',0,NULL,'2026-09-01T00:00:00.000Z')`,
    );
    db.exec(shipped0012);
    type Column = { name: string; type: string; notnull: number; dflt_value: string | null };
    const columns = (table: string) =>
      (db.prepare(`PRAGMA table_info("${table}")`).all() as Column[]).map(
        ({ name, type, notnull, dflt_value }) => ({ name, type, notnull, dflt_value }),
      );
    expect(columns("user").slice(-5)).toEqual([
      { name: "username", type: "TEXT", notnull: 0, dflt_value: null },
      { name: "displayUsername", type: "TEXT", notnull: 0, dflt_value: null },
      { name: "phoneNumber", type: "TEXT", notnull: 0, dflt_value: null },
      { name: "phoneNumberVerified", type: "INTEGER", notnull: 0, dflt_value: null },
      { name: "isAnonymous", type: "INTEGER", notnull: 0, dflt_value: "0" },
    ]);
    expect(columns("passkey").slice(-3)).toEqual([
      { name: "taDiscoverable", type: "INTEGER", notnull: 0, dflt_value: null },
      { name: "taPrf", type: "INTEGER", notnull: 1, dflt_value: "0" },
      { name: "taLargeBlob", type: "INTEGER", notnull: 1, dflt_value: "0" },
    ]);
    // The issuer of a back-channel link and of its logout (plan 12i Task 18).
    for (const table of ["ta_oauth_session_client", "ta_oauth_logout"])
      expect(columns(table).at(-1)).toEqual({
        name: "issuer",
        type: "TEXT",
        notnull: 0,
        dflt_value: null,
      });
    expect(db.prepare(`SELECT "isAnonymous", "username" FROM "user"`).all()).toEqual([
      { isAnonymous: 0, username: null },
    ]);
    expect(db.prepare(`SELECT "taPrf", "taLargeBlob" FROM "passkey"`).all()).toEqual([
      { taPrf: 0, taLargeBlob: 0 },
    ]);
    // The unique keys of the username and the phone; a NULL never conflicts.
    db.exec(
      `INSERT INTO "user" ("id","name","email","emailVerified","image","createdAt","updatedAt","username","phoneNumber") VALUES ('u2','Bo','bo@example.com',1,NULL,'2026-09-01T00:00:00.000Z','2026-09-01T00:00:00.000Z','bo','+14155550100')`,
    );
    expect(() =>
      db.exec(
        `INSERT INTO "user" ("id","name","email","emailVerified","image","createdAt","updatedAt","username") VALUES ('u3','Cy','cy@example.com',1,NULL,'2026-09-01T00:00:00.000Z','2026-09-01T00:00:00.000Z','bo')`,
      ),
    ).toThrow(/UNIQUE constraint failed/);
    expect(() =>
      db.exec(
        `INSERT INTO "user" ("id","name","email","emailVerified","image","createdAt","updatedAt","phoneNumber") VALUES ('u4','Di','di@example.com',1,NULL,'2026-09-01T00:00:00.000Z','2026-09-01T00:00:00.000Z','+14155550100')`,
      ),
    ).toThrow(/UNIQUE constraint failed/);
    // The read of the anonymous step of core's sweep (ruling 25 H1 of plan 12i).
    expect(
      db
        .prepare(`SELECT sql FROM sqlite_master WHERE name = 'ix_user__is_anonymous__created_at'`)
        .all(),
    ).toEqual([
      {
        sql: 'CREATE INDEX ix_user__is_anonymous__created_at ON "user" ("isAnonymous", "createdAt")',
      },
    ]);
    // The read of the anonymous step: no IS NULL term for a notNull key.
    const read = compatStatements("sqlite", resolveNames()).select(
      "user",
      [
        { field: "isAnonymous", op: "eq", value: true },
        { field: "createdAt", op: "lt", value: new Date("2026-10-01T00:00:00.000Z") },
      ],
      {
        sort: [
          { field: "createdAt", dir: "asc", notNull: true },
          { field: "id", dir: "asc", notNull: true },
        ],
        limit: 50,
      },
    );
    const plan = db
      .prepare(`EXPLAIN QUERY PLAN ${read?.sql}`)
      .all(...((read?.params ?? []) as never[]))
      .map((r) => (r as { detail: string }).detail)
      .join("; ");
    // The index gives the createdAt order, so a page reads about its own rows. A sort by
    // "createdAt" IS NULL first would sort every match (ruling 27 of plan 12i).
    expect(read?.sql).toContain('ORDER BY "createdAt" ASC, "id" ASC');
    expect(plan).toContain("USING INDEX ix_user__is_anonymous__created_at");
    expect(plan).not.toContain("TEMP B-TREE FOR ORDER BY");
    expect(db.prepare("SELECT key, value FROM ta_meta ORDER BY key").all()).toEqual([
      { key: "compat_better_auth", value: "12" },
      { key: "schema_version", value: "15" },
    ]);
  });
});

describe("migration 0013 (plan 12p)", () => {
  it("ships both D1 files as the default naming's SQLite text", () => {
    const text = compatMigration0013Sql("sqlite", resolveNames());
    expect(normalize(shipped0013)).toBe(normalize(text));
    expect(normalize(shipped0013Before17)).toBe(normalize(text));
  });

  it("is the runner's step after 0012, and the step writes '13' and '16'", () => {
    const names = [...COMPAT_MIGRATION_NAMES];
    expect(names.indexOf(MIGRATION_0013_NAME)).toBe(names.indexOf(MIGRATION_0012_NAME) + 1);
    expect(MIGRATION_0013_NAME).toBe("0013_compat_schema_v16");
    for (const dialect of ["postgres", "sqlite"] as const) {
      const text = compatMigration0013Sql(dialect, resolveNames());
      expect(text).toContain("UPDATE ta_meta SET value = '13' WHERE key = 'compat_better_auth';");
      expect(text).toContain("UPDATE ta_meta SET value = '16' WHERE key = 'schema_version';");
    }
    // The fill joins the user table through the app's naming (0009's rule).
    const snake = compatMigration0013Sql(
      "postgres",
      resolveNames({ casing: "snake", tables: { user: "users", session: "sessions" } }),
    );
    expect(snake).toContain(
      'ALTER TABLE "sessions" ADD COLUMN "ta_proved" boolean NOT NULL DEFAULT false;',
    );
    expect(snake).toContain(
      'UPDATE "sessions" SET "ta_proved" = true WHERE "user_id" IN (SELECT "id" FROM "users" WHERE "email_verified" IS TRUE AND "email" IS NOT NULL AND NOT ',
    );
  });

  it("adds taProved and fills it from the user of each session, and the mapping reads it", () => {
    const db = sqlite(BETTER_AUTH_SQLITE);
    for (const text of [
      shipped,
      shipped0002,
      shipped0003,
      shipped0004,
      shipped0005,
      shipped0006,
      shipped0007,
      shipped0008,
      shipped0009,
      shipped0010,
      shipped0011,
      shipped0012,
    ])
      db.exec(text);
    // The users and sessions of a store at compat 12, as core 15 writes them through the mapping.
    // A verified user with an address, a claimant with an unverified address, and an
    // anonymous user. Its address is Better Auth's placeholder, so core reads no address.
    const user = (id: string, email: string, verified: 0 | 1) =>
      db.exec(
        `INSERT INTO "user" ("id","name","email","emailVerified","image","createdAt","updatedAt","isAnonymous") VALUES ('${id}','','${email}',${verified},NULL,'2026-10-01T00:00:00.000Z','2026-10-01T00:00:00.000Z',0)`,
      );
    user("uv", "uv@example.com", 1);
    user("uu", "uu@example.com", 0);
    user("ua", "ua@anonymous.placeholder.invalid", 0);
    // A Better Auth row that holds a placeholder and the verified flag. The storage reads
    // its address as none, so the fill must not trust the flag.
    user("ut", "ut@tiktok.placeholder.invalid", 1);
    for (const [id, userId] of [
      ["sv", "uv"],
      ["sv2", "uv"],
      ["su", "uu"],
      ["sa", "ua"],
      ["st", "ut"],
    ])
      db.exec(
        `INSERT INTO "session" ("id","expiresAt","token","createdAt","updatedAt","ipAddress","userAgent","userId","activeOrganizationId","taLastSeenAt","taFreshAt","taActorId","activeTeamId") VALUES ('${id}','2100-01-01T00:00:00.000Z','h-${id}','2026-10-01T00:00:00.000Z','2026-10-01T00:00:00.000Z',NULL,NULL,'${userId}',NULL,'2026-10-01T00:00:00.000Z','2026-10-01T00:00:00.000Z',NULL,NULL)`,
      );
    db.exec(shipped0013);
    type Column = { name: string; type: string; notnull: number; dflt_value: string | null };
    const last = (db.prepare(`PRAGMA table_info("session")`).all() as Column[]).at(-1);
    expect(last).toMatchObject({
      name: "taProved",
      type: "INTEGER",
      notnull: 1,
      dflt_value: "0",
    });
    expect(db.prepare(`SELECT "id", "taProved" FROM "session" ORDER BY "id"`).all()).toEqual([
      { id: "sa", taProved: 0 },
      { id: "st", taProved: 0 },
      { id: "su", taProved: 0 },
      { id: "sv", taProved: 1 },
      { id: "sv2", taProved: 1 },
    ]);
    expect(db.prepare("SELECT key, value FROM ta_meta ORDER BY key").all()).toEqual([
      { key: "compat_better_auth", value: "13" },
      { key: "schema_version", value: "16" },
    ]);
    // The mapping reads each column of the current version: apply the later files first
    // (0017 of plan 16a adds taClient).
    for (const text of [shipped0014, shipped0015, shipped0016, shipped0017]) db.exec(text);
    // Core's field reads the column through the mapping.
    const read = compatStatements("sqlite", resolveNames()).select(
      "session",
      [{ field: "proved", op: "eq", value: true }],
      { sort: [{ field: "id", dir: "asc", notNull: true }] },
    );
    expect(read?.sql).toContain('"taProved"');
    expect(
      db
        .prepare(read?.sql ?? "")
        .all(...((read?.params ?? []) as never[]))
        .map((r) => (r as { id: string }).id),
    ).toEqual(["sv", "sv2"]);
    // A session that Better Auth writes after the fill names no taProved: the default gives false.
    db.exec(
      `INSERT INTO "session" ("id","expiresAt","token","createdAt","updatedAt","userId") VALUES ('sb','2100-01-01T00:00:00.000Z','h-sb','2026-10-02T00:00:00.000Z','2026-10-02T00:00:00.000Z','uv')`,
    );
    expect(db.prepare(`SELECT "taProved" FROM "session" WHERE "id" = 'sb'`).all()).toEqual([
      { taProved: 0 },
    ]);
  });
});

describe("migration 0014 (plan 13a)", () => {
  /** The statements of a text, without comments, blank space, and the ta_meta version writes. */
  const statementsOf = (text: string) =>
    normalize(text)
      .split(";")
      .map((st) => st.trim())
      .filter((st) => st !== "" && !st.startsWith("UPDATE ta_meta"));

  it("ships both D1 files as the SQLite text of compatMigration0014Sql", () => {
    const text = compatMigration0014Sql("sqlite");
    expect(normalize(shipped0014)).toBe(normalize(text));
    expect(normalize(shipped0014Before17)).toBe(normalize(text));
  });

  it("is the runner's step after 0013, and the step writes '14' and '17'", () => {
    const names = [...COMPAT_MIGRATION_NAMES];
    expect(names.indexOf(MIGRATION_0014_NAME)).toBe(names.indexOf(MIGRATION_0013_NAME) + 1);
    expect(MIGRATION_0014_NAME).toBe("0014_compat_schema_v17");
    for (const dialect of ["postgres", "sqlite"] as const) {
      const text = compatMigration0014Sql(dialect);
      expect(text).toContain("UPDATE ta_meta SET value = '14' WHERE key = 'compat_better_auth';");
      expect(text).toContain("UPDATE ta_meta SET value = '17' WHERE key = 'schema_version';");
    }
  });

  it("holds core 0017's statements on Postgres and on D1", () => {
    const pg = MIGRATIONS.find((m) => m.name === "0017_schema_v17");
    expect(pg).toBeDefined();
    expect(statementsOf(compatMigration0014Sql("postgres"))).toEqual(statementsOf(pg?.sql ?? ""));
    expect(statementsOf(compatMigration0014Sql("sqlite"))).toEqual(statementsOf(core0017D1));
  });

  it("adds the setup columns and tables, and a connection of compat 13 reads as no draft at version 1", () => {
    const db = sqlite(BETTER_AUTH_SQLITE);
    for (const text of [
      shipped,
      shipped0002,
      shipped0003,
      shipped0004,
      shipped0005,
      shipped0006,
      shipped0007,
      shipped0008,
      shipped0009,
      shipped0010,
      shipped0011,
      shipped0012,
      shipped0013,
    ])
      db.exec(text);
    // A connection, a domain, and a token as core 16 writes them.
    db.exec(
      `INSERT INTO ta_sso_connection (id, created_at, updated_at, organization_id, kind, label, enabled, jit, default_role, config, client_secret, secret_version, mfa, scim_roles) VALUES ('c16', 1, 2, 'o1', 'oidc', 'Okta', 1, 1, 'member', '{}', 'sealed', 3, NULL, NULL)`,
    );
    db.exec(
      `INSERT INTO ta_scim_token (id, created_at, updated_at, organization_id, name, token_hash, hint, scopes, expires_at, last_used_at) VALUES ('t16', 1, 1, 'o1', 'Okta', 'h-t16', 'abcd', '["users"]', NULL, NULL)`,
    );
    db.exec(shipped0014);
    for (const model of [
      "ssoConnection",
      "ssoDomain",
      "scimToken",
      "ssoSetupLink",
      "ssoTestRun",
      "ssoSetupSession",
    ] as const) {
      const cols = (
        db.prepare(`PRAGMA table_info(${TABLES[model]})`).all() as { name: string }[]
      ).map((c) => c.name);
      expect({ model, cols }).toEqual({ model, cols: columnsBefore18(model) });
    }
    expect(
      db
        .prepare(`SELECT draft, version, setup_link_id FROM ta_sso_connection WHERE id = 'c16'`)
        .all(),
    ).toEqual([{ draft: 0, version: 1, setup_link_id: null }]);
    expect(
      db.prepare(`SELECT pending, setup_link_id FROM ta_scim_token WHERE id = 't16'`).all(),
    ).toEqual([{ pending: 0, setup_link_id: null }]);
    const indexes = (table: string) =>
      (db.prepare(`PRAGMA index_list(${table})`).all() as { name: string }[])
        .map((i) => i.name)
        .filter((name) => !name.startsWith("sqlite_autoindex_"))
        .sort();
    expect(indexes(TABLES.ssoSetupLink)).toEqual([
      "ix_ta_sso_setup_link__organization_id",
      "ux_ta_sso_setup_link__token_hash",
    ]);
    expect(indexes(TABLES.ssoTestRun)).toEqual(["ix_ta_sso_test_run__connection_id"]);
    expect(indexes(TABLES.ssoSetupSession)).toEqual([
      "ix_ta_sso_setup_session__link_id",
      "ux_ta_sso_setup_session__token_hash",
    ]);
    expect(db.prepare("SELECT key, value FROM ta_meta ORDER BY key").all()).toEqual([
      { key: "compat_better_auth", value: "14" },
      { key: "schema_version", value: "17" },
    ]);
  });
});

describe("migration 0015 (plan 13b)", () => {
  /** The statements of a text, without comments, blank space, and the ta_meta version writes. */
  const statementsOf = (text: string) =>
    normalize(text)
      .split(";")
      .map((st) => st.trim())
      .filter((st) => st !== "" && !st.startsWith("UPDATE ta_meta"));

  it("ships both D1 files as the SQLite text of compatMigration0015Sql", () => {
    const text = compatMigration0015Sql("sqlite");
    expect(normalize(shipped0015)).toBe(normalize(text));
    expect(normalize(shipped0015Before17)).toBe(normalize(text));
  });

  it("is the runner's step after 0014, and the step writes '15' and '18'", () => {
    const names = [...COMPAT_MIGRATION_NAMES];
    expect(names.indexOf(MIGRATION_0015_NAME)).toBe(names.indexOf(MIGRATION_0014_NAME) + 1);
    expect(MIGRATION_0015_NAME).toBe("0015_compat_schema_v18");
    for (const dialect of ["postgres", "sqlite"] as const) {
      const text = compatMigration0015Sql(dialect);
      expect(text).toContain("UPDATE ta_meta SET value = '15' WHERE key = 'compat_better_auth';");
      expect(text).toContain("UPDATE ta_meta SET value = '18' WHERE key = 'schema_version';");
    }
  });

  it("holds core 0018's statements on Postgres and on D1, and changes no audit row", () => {
    const pg = MIGRATIONS.find((m) => m.name === "0018_schema_v18");
    expect(pg).toBeDefined();
    expect(statementsOf(compatMigration0015Sql("postgres"))).toEqual(statementsOf(pg?.sql ?? ""));
    expect(statementsOf(compatMigration0015Sql("sqlite"))).toEqual(statementsOf(core0018D1));
    for (const dialect of ["postgres", "sqlite"] as const)
      expect(compatMigration0015Sql(dialect)).not.toMatch(/UPDATE\s+ta_operator_audit/i);
  });

  it("adds the audit, expiry, and status columns on a store of compat 14, keeps each old value, and changes no Better Auth table", () => {
    const db = sqlite(BETTER_AUTH_SQLITE);
    for (const text of [
      shipped,
      shipped0002,
      shipped0003,
      shipped0004,
      shipped0005,
      shipped0006,
      shipped0007,
      shipped0008,
      shipped0009,
      shipped0010,
      shipped0011,
      shipped0012,
      shipped0013,
      shipped0014,
    ])
      db.exec(text);
    // An audit row, a connection, a token, and a link as core 17 writes them.
    db.exec(
      `INSERT INTO ta_operator_audit (id, created_at, updated_at, actor_kind, actor_id, action, target_user_id, reason, data, ip, user_agent) VALUES ('a17', 1, 1, 'operator', 'op', 'sso_enforce_off', NULL, 'r', '{"organizationId":"o1"}', NULL, NULL)`,
    );
    db.exec(
      `INSERT INTO ta_sso_connection (id, created_at, updated_at, organization_id, kind, label, enabled, jit, default_role, config, client_secret, secret_version, mfa, scim_roles, draft, version, setup_link_id) VALUES ('c17', 1, 2, 'o1', 'saml', 'Okta', 1, 1, 'member', '{}', NULL, 1, NULL, NULL, 0, 4, 'l17')`,
    );
    db.exec(
      `INSERT INTO ta_scim_token (id, created_at, updated_at, organization_id, name, token_hash, hint, scopes, expires_at, last_used_at, pending, setup_link_id) VALUES ('t17', 1, 1, 'o1', 'Okta', 'h-t17', 'abcd', '["users"]', 9, 5, 0, NULL)`,
    );
    db.exec(
      `INSERT INTO ta_sso_setup_link (id, created_at, updated_at, organization_id, token_hash, hint, steps, kinds, note, created_by, expires_at, revoked_at, ended_at, opened_at, ready_at) VALUES ('l17', 1, 1, 'o1', 'h-l17', 'wxyz', '["saml"]', '["saml"]', 'IT', 'u1', 7, NULL, NULL, NULL, NULL)`,
    );
    /** The SQL of each table and index that is not a ta_ table, by name. */
    const betterAuth = () =>
      db
        .prepare(
          `SELECT type, name, sql FROM sqlite_master WHERE tbl_name NOT LIKE 'ta\\_%' ESCAPE '\\' ORDER BY type, name`,
        )
        .all();
    const before = betterAuth();
    expect(before.length).toBeGreaterThan(0);
    const rowsOf = (table: string, id: string) =>
      db.prepare(`SELECT * FROM ${table} WHERE id = ?`).get(id) as Record<string, unknown>;
    const old = {
      audit: rowsOf("ta_operator_audit", "a17"),
      connection: rowsOf("ta_sso_connection", "c17"),
      token: rowsOf("ta_scim_token", "t17"),
      link: rowsOf("ta_sso_setup_link", "l17"),
    };
    db.exec(shipped0015);
    for (const model of ["operatorAudit", "ssoConnection", "scimToken", "ssoSetupLink"] as const) {
      const cols = (
        db.prepare(`PRAGMA table_info(${TABLES[model]})`).all() as { name: string }[]
      ).map((c) => c.name);
      expect({ model, cols }).toEqual({ model, cols: columnsOf(model) });
    }
    expect(rowsOf("ta_operator_audit", "a17")).toEqual({ ...old.audit, organization_id: null });
    expect(rowsOf("ta_sso_connection", "c17")).toEqual({
      ...old.connection,
      certificate_ends_at: null,
      expiry_stage: null,
      expiry_notice_at: null,
      last_success_at: null,
      last_failure_at: null,
      last_failure_step: null,
    });
    expect(rowsOf("ta_scim_token", "t17")).toEqual({
      ...old.token,
      expiry_stage: null,
      expiry_notice_at: null,
    });
    expect(rowsOf("ta_sso_setup_link", "l17")).toEqual({
      ...old.link,
      expiry_stage: null,
      expiry_notice_at: null,
    });
    const indexInfo = (name: string) =>
      (db.prepare(`PRAGMA index_info(${name})`).all() as { name: string }[]).map((c) => c.name);
    expect(indexInfo("ix_ta_operator_audit__organization_id__id")).toEqual([
      "organization_id",
      "id",
    ]);
    for (const table of ["ta_sso_connection", "ta_scim_token", "ta_sso_setup_link"])
      expect(indexInfo(`ix_${table}__expiry_notice_at`)).toEqual(["expiry_notice_at"]);
    expect(betterAuth()).toEqual(before);
    expect(db.prepare("SELECT key, value FROM ta_meta ORDER BY key").all()).toEqual([
      { key: "compat_better_auth", value: "15" },
      { key: "schema_version", value: "18" },
    ]);
  });
});

describe("migration 0016 (plan 14a)", () => {
  /** The statements of a text, without comments, blank space, and the ta_meta version writes. */
  const statementsOf = (text: string) =>
    normalize(text)
      .split(";")
      .map((st) => st.trim())
      .filter((st) => st !== "" && !st.startsWith("UPDATE ta_meta"));

  it("ships both D1 files as the SQLite text of compatMigration0016Sql", () => {
    const text = compatMigration0016Sql("sqlite");
    expect(normalize(shipped0016)).toBe(normalize(text));
    expect(normalize(shipped0016Before17)).toBe(normalize(text));
  });

  it("is the runner's step after 0015, and the step writes '16' and '19'", () => {
    const names = [...COMPAT_MIGRATION_NAMES];
    expect(names.indexOf(MIGRATION_0016_NAME)).toBe(names.indexOf(MIGRATION_0015_NAME) + 1);
    expect(MIGRATION_0016_NAME).toBe("0016_compat_schema_v19");
    for (const dialect of ["postgres", "sqlite"] as const) {
      const text = compatMigration0016Sql(dialect);
      expect(text).toContain("UPDATE ta_meta SET value = '16' WHERE key = 'compat_better_auth';");
      expect(text).toContain("UPDATE ta_meta SET value = '19' WHERE key = 'schema_version';");
    }
  });

  it("holds core 0019's statements on Postgres and on D1", () => {
    const pg = MIGRATIONS.find((m) => m.name === "0019_schema_v19");
    expect(pg).toBeDefined();
    expect(statementsOf(compatMigration0016Sql("postgres"))).toEqual(statementsOf(pg?.sql ?? ""));
    expect(statementsOf(compatMigration0016Sql("sqlite"))).toEqual(statementsOf(core0019D1));
  });

  it("adds ta_agent_grant and grant_id on a store of compat 15, keeps each refresh row, and changes no Better Auth table", () => {
    const db = sqlite(BETTER_AUTH_SQLITE);
    for (const text of [
      shipped,
      shipped0002,
      shipped0003,
      shipped0004,
      shipped0005,
      shipped0006,
      shipped0007,
      shipped0008,
      shipped0009,
      shipped0010,
      shipped0011,
      shipped0012,
      shipped0013,
      shipped0014,
      shipped0015,
    ])
      db.exec(text);
    // A refresh row as core 18 writes it.
    db.exec(
      `INSERT INTO ta_oauth_token (id, created_at, updated_at, token_hash, family_id, user_id, client_id, scopes, resource, expires_at, used_at, parent_id, dpop_jkt) VALUES ('r18', 1, 2, 'h-r18', 'f18', 'u1', 'cl_x', '["offline_access"]', 'https://api.example.com/mcp', 9, NULL, NULL, 'jkt')`,
    );
    /** The SQL of each table and index that is not a ta_ table, by name. */
    const betterAuth = () =>
      db
        .prepare(
          `SELECT type, name, sql FROM sqlite_master WHERE tbl_name NOT LIKE 'ta\\_%' ESCAPE '\\' ORDER BY type, name`,
        )
        .all();
    const before = betterAuth();
    expect(before.length).toBeGreaterThan(0);
    const token = () =>
      db.prepare("SELECT * FROM ta_oauth_token WHERE id = 'r18'").get() as Record<string, unknown>;
    const old = token();
    // A consent row as core 18 writes it (ruling T17-R1: 0016 adds delegate_at to its table).
    db.exec(
      `INSERT INTO ta_oauth_consent (id, created_at, updated_at, user_id, client_id, scopes) VALUES ('k18', 1, 2, 'u1', 'cl_x', '["openid","delegate"]')`,
    );
    const consent = () =>
      db.prepare("SELECT * FROM ta_oauth_consent WHERE id = 'k18'").get() as Record<
        string,
        unknown
      >;
    const oldConsent = consent();
    db.exec(shipped0016);
    expect(consent()).toEqual({ ...oldConsent, delegate_at: null });
    expect(
      (db.prepare("PRAGMA table_info(ta_oauth_consent)").all() as { name: string }[]).at(-1)?.name,
    ).toBe("delegate_at");
    for (const model of ["oauthToken", "oauthConsent", "agentGrant"] as const) {
      const cols = (
        db.prepare(`PRAGMA table_info(${TABLES[model]})`).all() as { name: string }[]
      ).map((c) => c.name);
      // Migration 0018 (plan 14b) adds three columns last to ta_agent_grant.
      expect({ model, cols }).toEqual({ model, cols: columnsBefore21(model) });
    }
    // No column of ta_agent_grant has a default.
    expect(
      (db.prepare("PRAGMA table_info(ta_agent_grant)").all() as { dflt_value: unknown }[]).filter(
        (c) => c.dflt_value !== null,
      ),
    ).toEqual([]);
    expect(token()).toEqual({ ...old, grant_id: null });
    const indexes = (table: string) =>
      (db.prepare(`PRAGMA index_list(${table})`).all() as { name: string; unique: number }[])
        .filter((i) => !i.name.startsWith("sqlite_"))
        .map((i) => {
          const cols = (db.prepare(`PRAGMA index_info(${i.name})`).all() as { name: string }[]).map(
            (c) => c.name,
          );
          return `${i.name}${i.unique ? " unique" : ""} (${cols.join(", ")})`;
        })
        .sort();
    expect(indexes("ta_agent_grant")).toEqual([
      "ix_ta_agent_grant__client_id__user_id (client_id, user_id)",
      "ix_ta_agent_grant__expires_at (expires_at)",
      "ix_ta_agent_grant__parent_id (parent_id)",
      "ix_ta_agent_grant__root_client_id (root_client_id)",
      "ix_ta_agent_grant__root_id (root_id)",
      "ix_ta_agent_grant__user_id__id (user_id, id)",
      "ix_ta_agent_grant__user_id__root_client_id__depth__expires_at (user_id, root_client_id, depth, expires_at)",
      "ux_ta_agent_grant__path unique (path)",
    ]);
    expect(indexes("ta_oauth_token")).toContain("ix_ta_oauth_token__grant_id (grant_id)");
    expect(betterAuth()).toEqual(before);
    expect(db.prepare("SELECT key, value FROM ta_meta ORDER BY key").all()).toEqual([
      { key: "compat_better_auth", value: "16" },
      { key: "schema_version", value: "19" },
    ]);
  });
});

describe("migration 0017 (plan 16a)", () => {
  it("ships both D1 files as the default naming's SQLite text", () => {
    const text = compatMigration0017Sql("sqlite", resolveNames());
    expect(normalize(shipped0017)).toBe(normalize(text));
    expect(normalize(shipped0017Before17)).toBe(normalize(text));
  });

  it("is the runner's step after 0016, and the step writes '17' and '20' in the app's naming", () => {
    const names = [...COMPAT_MIGRATION_NAMES];
    expect(names.indexOf(MIGRATION_0017_NAME)).toBe(names.indexOf(MIGRATION_0016_NAME) + 1);
    expect(MIGRATION_0017_NAME).toBe("0017_compat_schema_v20");
    for (const dialect of ["postgres", "sqlite"] as const) {
      const text = compatMigration0017Sql(dialect, resolveNames());
      expect(text).toContain("UPDATE ta_meta SET value = '17' WHERE key = 'compat_better_auth';");
      expect(text).toContain("UPDATE ta_meta SET value = '20' WHERE key = 'schema_version';");
    }
    const snake = compatMigration0017Sql(
      "postgres",
      resolveNames({ casing: "snake", tables: { session: "sessions" } }),
    );
    expect(snake).toContain('ALTER TABLE "sessions" ADD COLUMN "ta_client" text;');
  });

  it("adds taClient on a store of compat 16, and a session of compat 16 reads client null through the mapping", () => {
    const db = sqlite(BETTER_AUTH_SQLITE);
    for (const text of [
      shipped,
      shipped0002,
      shipped0003,
      shipped0004,
      shipped0005,
      shipped0006,
      shipped0007,
      shipped0008,
      shipped0009,
      shipped0010,
      shipped0011,
      shipped0012,
      shipped0013,
      shipped0014,
      shipped0015,
      shipped0016,
    ])
      db.exec(text);
    // A user and a session of a store at compat 16, as core 19 writes them through the mapping.
    db.exec(
      `INSERT INTO "user" ("id","name","email","emailVerified","image","createdAt","updatedAt","isAnonymous") VALUES ('u16','','u16@example.com',1,NULL,'2026-10-01T00:00:00.000Z','2026-10-01T00:00:00.000Z',0)`,
    );
    db.exec(
      `INSERT INTO "session" ("id","expiresAt","token","createdAt","updatedAt","ipAddress","userAgent","userId","activeOrganizationId","taLastSeenAt","taFreshAt","taActorId","activeTeamId","taProved") VALUES ('s16','2100-01-01T00:00:00.000Z','h-s16','2026-10-01T00:00:00.000Z','2026-10-01T00:00:00.000Z',NULL,NULL,'u16',NULL,'2026-10-01T00:00:00.000Z','2026-10-01T00:00:00.000Z',NULL,NULL,1)`,
    );
    db.exec(shipped0017);
    type Column = { name: string; type: string; notnull: number; dflt_value: string | null };
    expect((db.prepare(`PRAGMA table_info("session")`).all() as Column[]).at(-1)).toMatchObject({
      name: "taClient",
      type: "TEXT",
      notnull: 0,
      dflt_value: null,
    });
    // Core's field reads the column through the mapping.
    const read = compatStatements("sqlite", resolveNames()).select(
      "session",
      [{ field: "id", op: "eq", value: "s16" }],
      {},
    );
    expect(read?.sql).toContain('"taClient" AS "client"');
    expect(
      db
        .prepare(read?.sql ?? "")
        .all(...((read?.params ?? []) as never[]))
        .map((r) => (r as { id: string; client: unknown }).client),
    ).toEqual([null]);
    expect(db.prepare("SELECT key, value FROM ta_meta ORDER BY key").all()).toEqual([
      { key: "compat_better_auth", value: "17" },
      { key: "schema_version", value: "20" },
    ]);
  });
});

describe("migration 0018 (plan 14b)", () => {
  /** The statements of a text, without comments, blank space, and the ta_meta version writes. */
  const statementsOf = (text: string) =>
    normalize(text)
      .split(";")
      .map((st) => st.trim())
      .filter((st) => st !== "" && !st.startsWith("UPDATE ta_meta"));
  /** The Postgres date type as the shipped migrations write it. */
  const shortDates = (text: string) => text.replaceAll("timestamp with time zone", "timestamptz");
  /** Core's DDL of one table, from core's schema: its CREATE TABLE, then its keys and indexes. */
  const coreTable = (d: typeof SQLITE, table: string) =>
    schemaDdl(d)
      .filter(
        (st) =>
          st.startsWith(`CREATE TABLE ${table} (`) ||
          new RegExp(`^CREATE (UNIQUE )?INDEX \\S+ ON ${table} \\(`).test(st),
      )
      .map((st) => shortDates(normalize(st)));

  it("ships both D1 files as the SQLite text of compatMigration0018Sql", () => {
    const text = compatMigration0018Sql("sqlite");
    expect(normalize(shipped0018)).toBe(normalize(text));
    expect(normalize(shipped0018Before17)).toBe(normalize(text));
  });

  it("is the runner's step after 0017, and the step writes '18' and '21'", () => {
    const names = [...COMPAT_MIGRATION_NAMES];
    expect(names.indexOf(MIGRATION_0018_NAME)).toBe(names.indexOf(MIGRATION_0017_NAME) + 1);
    expect(MIGRATION_0018_NAME).toBe("0018_compat_schema_v21");
    for (const dialect of ["postgres", "sqlite"] as const) {
      const text = compatMigration0018Sql(dialect);
      expect(text).toContain("UPDATE ta_meta SET value = '18' WHERE key = 'compat_better_auth';");
      expect(text).toContain("UPDATE ta_meta SET value = '21' WHERE key = 'schema_version';");
    }
  });

  it("holds core's DDL of version 21 on Postgres and on D1: three columns of ta_agent_grant, ta_agent_receipt, and ta_agent_canary", () => {
    for (const [dialect, d] of [
      ["postgres", POSTGRES],
      ["sqlite", SQLITE],
    ] as const) {
      const type = (field: string) => shortDates(columnType(d, "agentGrant", field));
      expect({ dialect, statements: statementsOf(compatMigration0018Sql(dialect)) }).toEqual({
        dialect,
        statements: [
          // The fill: each grant row of compat 17 reads seq 0, as core 21 writes for a new grant.
          `ALTER TABLE ta_agent_grant ADD COLUMN seq ${type("seq")} NOT NULL DEFAULT 0`,
          `ALTER TABLE ta_agent_grant ADD COLUMN tainted_at ${type("taintedAt")}`,
          `ALTER TABLE ta_agent_grant ADD COLUMN tainted_by ${type("taintedBy")}`,
          ...coreTable(d, "ta_agent_receipt"),
          ...coreTable(d, "ta_agent_canary"),
        ],
      });
    }
  });

  it("holds core 0021's statements on Postgres and on D1", () => {
    const pg = MIGRATIONS.find((m) => m.name === "0021_schema_v21");
    expect(pg).toBeDefined();
    expect(statementsOf(compatMigration0018Sql("postgres"))).toEqual(statementsOf(pg?.sql ?? ""));
    expect(statementsOf(compatMigration0018Sql("sqlite"))).toEqual(statementsOf(core0021D1));
  });

  /** The two D1 chains of the package: the files of Better Auth 1.7, and the files of tables from before 1.7. */
  const CHAINS = [
    {
      title: "d1",
      tables: BETTER_AUTH_SQLITE,
      files: [
        shipped,
        shipped0002,
        shipped0003,
        shipped0004,
        shipped0005,
        shipped0006,
        shipped0007,
        shipped0008,
        shipped0009,
        shipped0010,
        shipped0011,
        shipped0012,
        shipped0013,
        shipped0014,
        shipped0015,
        shipped0016,
        shipped0017,
      ],
      file: shipped0018,
    },
    {
      title: "d1-before-1.7",
      tables: before17(BETTER_AUTH_SQLITE),
      files: [
        shippedBefore17,
        shipped0002Before17,
        shipped0003Before17,
        shipped0004Before17,
        shipped0005Before17,
        shipped0006Before17,
        shipped0007Before17,
        shipped0008Before17,
        shipped0009Before17,
        shipped0010Before17,
        shipped0011Before17,
        shipped0012Before17,
        shipped0013Before17,
        shipped0014Before17,
        shipped0015Before17,
        shipped0016Before17,
        shipped0017Before17,
      ],
      file: shipped0018Before17,
    },
  ];

  for (const chain of CHAINS)
    it(`moves a store of compat 17 with one agent grant to version 21 on ${chain.title}: the grant has seq 0, and both tables exist`, () => {
      const db = sqlite(chain.tables);
      for (const text of chain.files) db.exec(text);
      const meta = () => db.prepare("SELECT key, value FROM ta_meta ORDER BY key").all();
      expect(meta()).toEqual([
        { key: "compat_better_auth", value: "17" },
        { key: "schema_version", value: "20" },
      ]);
      // A root grant as core 20 writes it.
      db.exec(
        `INSERT INTO ta_agent_grant (id, created_at, updated_at, root_id, parent_id, path, depth, user_id, client_id, root_client_id, agent_name, purpose, scopes, resource, expires_at, ended_at, end_reason, ended_by, dpop_jkt, units_total, units_left, per_minute, children) VALUES ('ag_20', 1, 2, 'ag_20', NULL, 'ag_20/', 1, 'u1', 'cl_x', 'cl_x', 'Mail agent', 'Sort the mail', '["mail:read"]', 'https://api.example.com/mcp', 9, NULL, NULL, NULL, 'jkt', 100, 40, 10, 0)`,
      );
      const grant = () =>
        db.prepare("SELECT * FROM ta_agent_grant WHERE id = 'ag_20'").get() as Record<
          string,
          unknown
        >;
      const old = grant();
      /** The SQL of each table and index that is not a ta_ table, by name. */
      const betterAuth = () =>
        db
          .prepare(
            `SELECT type, name, sql FROM sqlite_master WHERE tbl_name NOT LIKE 'ta\\_%' ESCAPE '\\' ORDER BY type, name`,
          )
          .all();
      const before = betterAuth();
      expect(before.length).toBeGreaterThan(0);
      db.exec(chain.file);
      expect(grant()).toEqual({ ...old, seq: 0, tainted_at: null, tainted_by: null });
      for (const model of ["agentGrant", "agentReceipt", "agentCanary"] as const) {
        const cols = (
          db.prepare(`PRAGMA table_info(${TABLES[model]})`).all() as { name: string }[]
        ).map((c) => c.name);
        // Migration 0019 (plan 14c) adds two columns last to ta_agent_grant.
        expect({ model, cols }).toEqual({ model, cols: columnsBefore22(model) });
      }
      const indexes = (table: string) =>
        (db.prepare(`PRAGMA index_list(${table})`).all() as { name: string; unique: number }[])
          .filter((i) => !i.name.startsWith("sqlite_"))
          .map((i) => {
            const cols = (
              db.prepare(`PRAGMA index_info(${i.name})`).all() as { name: string }[]
            ).map((c) => c.name);
            return `${i.name}${i.unique ? " unique" : ""} (${cols.join(", ")})`;
          })
          .sort();
      expect(indexes("ta_agent_receipt")).toEqual([
        "ix_ta_agent_receipt__created_at (created_at)",
        "ix_ta_agent_receipt__user_id__id (user_id, id)",
        "ux_ta_agent_receipt__grant_id__seq unique (grant_id, seq)",
      ]);
      expect(indexes("ta_agent_canary")).toEqual([
        "ix_ta_agent_canary__grant_id (grant_id)",
        "ix_ta_agent_canary__user_id (user_id)",
        "ux_ta_agent_canary__value_hash unique (value_hash)",
      ]);
      // No foreign key: a user delete on the Better Auth tables does not cascade to these rows.
      for (const table of ["ta_agent_grant", "ta_agent_receipt", "ta_agent_canary"])
        expect({ table, keys: db.prepare(`PRAGMA foreign_key_list(${table})`).all() }).toEqual({
          table,
          keys: [],
        });
      expect(betterAuth()).toEqual(before);
      expect(meta()).toEqual([
        { key: "compat_better_auth", value: "18" },
        { key: "schema_version", value: "21" },
      ]);
    });
});

describe("migration 0019 (plan 14c)", () => {
  /** The statements of a text, without comments, blank space, and the ta_meta version writes. */
  const statementsOf = (text: string) =>
    normalize(text)
      .split(";")
      .map((st) => st.trim())
      .filter((st) => st !== "" && !st.startsWith("UPDATE ta_meta"));
  /** The Postgres date type as the shipped migrations write it. */
  const shortDates = (text: string) => text.replaceAll("timestamp with time zone", "timestamptz");
  /** Core's DDL of one table, from core's schema: its CREATE TABLE, then its keys and indexes. */
  const coreTable = (d: typeof SQLITE, table: string) =>
    schemaDdl(d)
      .filter(
        (st) =>
          st.startsWith(`CREATE TABLE ${table} (`) ||
          new RegExp(`^CREATE (UNIQUE )?INDEX \\S+ ON ${table} \\(`).test(st),
      )
      .map((st) => shortDates(normalize(st)));
  /** Core's index of one table on exactly these columns. */
  const coreIndex = (d: typeof SQLITE, table: string, columns: string) =>
    schemaDdl(d)
      .filter((st) => new RegExp(`^CREATE INDEX \\S+ ON ${table} \\(${columns}\\)$`).test(st))
      .map((st) => normalize(st));

  it("ships both D1 files as the SQLite text of compatMigration0019Sql", () => {
    const text = compatMigration0019Sql("sqlite");
    expect(normalize(shipped0019)).toBe(normalize(text));
    expect(normalize(shipped0019Before17)).toBe(normalize(text));
  });

  it("is the runner's step after 0018, and the step writes '19' and '22'", () => {
    const names = [...COMPAT_MIGRATION_NAMES];
    expect(names.indexOf(MIGRATION_0019_NAME)).toBe(names.indexOf(MIGRATION_0018_NAME) + 1);
    expect(MIGRATION_0019_NAME).toBe("0019_compat_schema_v22");
    for (const dialect of ["postgres", "sqlite"] as const) {
      const text = compatMigration0019Sql(dialect);
      expect(text).toContain("UPDATE ta_meta SET value = '19' WHERE key = 'compat_better_auth';");
      expect(text).toContain("UPDATE ta_meta SET value = '22' WHERE key = 'schema_version';");
    }
  });

  it("holds core's DDL of version 22 on Postgres and on D1: two columns and one index of ta_agent_grant, and ta_agent_approval with its two indexes (ruling A22)", () => {
    for (const [dialect, d] of [
      ["postgres", POSTGRES],
      ["sqlite", SQLITE],
    ] as const) {
      const type = (field: string) => shortDates(columnType(d, "agentGrant", field));
      const grantIndex = coreIndex(d, "ta_agent_grant", "trip_due_at");
      expect(grantIndex).toHaveLength(1);
      const approval = coreTable(d, "ta_agent_approval");
      // The table, then the two indexes of ruling A22, and no other index.
      expect(approval.slice(1)).toEqual([
        "CREATE INDEX ix_ta_agent_approval__grant_id__expires_at ON ta_agent_approval (grant_id, expires_at)",
        "CREATE INDEX ix_ta_agent_approval__user_id__expires_at ON ta_agent_approval (user_id, expires_at)",
      ]);
      expect({ dialect, statements: statementsOf(compatMigration0019Sql(dialect)) }).toEqual({
        dialect,
        statements: [
          // Nullable with no default: a grant of compat 18 owes no trip signal.
          `ALTER TABLE ta_agent_grant ADD COLUMN trip_due_at ${type("tripDueAt")}`,
          `ALTER TABLE ta_agent_grant ADD COLUMN trip_owed ${type("tripOwed")}`,
          ...grantIndex,
          ...approval,
        ],
      });
    }
  });

  it("holds core 0022's statements on Postgres and on D1", () => {
    const pg = MIGRATIONS.find((m) => m.name === "0022_schema_v22");
    expect(pg).toBeDefined();
    expect(statementsOf(compatMigration0019Sql("postgres"))).toEqual(statementsOf(pg?.sql ?? ""));
    expect(statementsOf(compatMigration0019Sql("sqlite"))).toEqual(statementsOf(core0022D1));
  });

  /** The two D1 chains of the package: the files of Better Auth 1.7, and the files of tables from before 1.7. */
  const CHAINS = [
    {
      title: "d1",
      tables: BETTER_AUTH_SQLITE,
      files: [
        shipped,
        shipped0002,
        shipped0003,
        shipped0004,
        shipped0005,
        shipped0006,
        shipped0007,
        shipped0008,
        shipped0009,
        shipped0010,
        shipped0011,
        shipped0012,
        shipped0013,
        shipped0014,
        shipped0015,
        shipped0016,
        shipped0017,
        shipped0018,
      ],
      file: shipped0019,
    },
    {
      title: "d1-before-1.7",
      tables: before17(BETTER_AUTH_SQLITE),
      files: [
        shippedBefore17,
        shipped0002Before17,
        shipped0003Before17,
        shipped0004Before17,
        shipped0005Before17,
        shipped0006Before17,
        shipped0007Before17,
        shipped0008Before17,
        shipped0009Before17,
        shipped0010Before17,
        shipped0011Before17,
        shipped0012Before17,
        shipped0013Before17,
        shipped0014Before17,
        shipped0015Before17,
        shipped0016Before17,
        shipped0017Before17,
        shipped0018Before17,
      ],
      file: shipped0019Before17,
    },
  ];

  for (const chain of CHAINS)
    it(`moves a store of compat 18 with one agent grant to version 22 on ${chain.title}: the grant keeps each value, and the approval table has the indexes of ruling A22`, () => {
      const db = sqlite(chain.tables);
      for (const text of chain.files) db.exec(text);
      const meta = () => db.prepare("SELECT key, value FROM ta_meta ORDER BY key").all();
      expect(meta()).toEqual([
        { key: "compat_better_auth", value: "18" },
        { key: "schema_version", value: "21" },
      ]);
      // A tainted root grant with two receipts, as core 21 writes it.
      db.exec(
        `INSERT INTO ta_agent_grant (id, created_at, updated_at, root_id, parent_id, path, depth, user_id, client_id, root_client_id, agent_name, purpose, scopes, resource, expires_at, ended_at, end_reason, ended_by, dpop_jkt, units_total, units_left, per_minute, children, seq, tainted_at, tainted_by) VALUES ('ag_21', 1, 2, 'ag_21', NULL, 'ag_21/', 1, 'u1', 'cl_x', 'cl_x', 'Mail agent', 'Sort the mail', '["mail:read"]', 'https://api.example.com/mcp', 9, NULL, NULL, NULL, 'jkt', 100, 40, 10, 0, 2, 5, 'canary')`,
      );
      const grant = () =>
        db.prepare("SELECT * FROM ta_agent_grant WHERE id = 'ag_21'").get() as Record<
          string,
          unknown
        >;
      const old = grant();
      /** The SQL of each table and index that is not a ta_ table, by name. */
      const betterAuth = () =>
        db
          .prepare(
            `SELECT type, name, sql FROM sqlite_master WHERE tbl_name NOT LIKE 'ta\\_%' ESCAPE '\\' ORDER BY type, name`,
          )
          .all();
      const before = betterAuth();
      expect(before.length).toBeGreaterThan(0);
      db.exec(chain.file);
      expect(grant()).toEqual({ ...old, trip_due_at: null, trip_owed: null });
      for (const model of ["agentGrant", "agentApproval"] as const) {
        const cols = (
          db.prepare(`PRAGMA table_info(${TABLES[model]})`).all() as { name: string }[]
        ).map((c) => c.name);
        expect({ model, cols }).toEqual({ model, cols: columnsOf(model) });
      }
      // No column of 0019 has a default.
      expect(
        (
          db.prepare("PRAGMA table_info(ta_agent_approval)").all() as { dflt_value: unknown }[]
        ).filter((c) => c.dflt_value !== null),
      ).toEqual([]);
      const indexes = (table: string) =>
        (db.prepare(`PRAGMA index_list(${table})`).all() as { name: string; unique: number }[])
          .filter((i) => !i.name.startsWith("sqlite_"))
          .map((i) => {
            const cols = (
              db.prepare(`PRAGMA index_info(${i.name})`).all() as { name: string }[]
            ).map((c) => c.name);
            return `${i.name}${i.unique ? " unique" : ""} (${cols.join(", ")})`;
          })
          .sort();
      expect(indexes("ta_agent_approval")).toEqual([
        "ix_ta_agent_approval__grant_id__expires_at (grant_id, expires_at)",
        "ix_ta_agent_approval__user_id__expires_at (user_id, expires_at)",
      ]);
      expect(indexes("ta_agent_grant")).toContain("ix_ta_agent_grant__trip_due_at (trip_due_at)");
      expect(indexes("ta_agent_grant")).toHaveLength(9);
      // No foreign key: a user delete on the Better Auth tables does not cascade to these rows.
      for (const table of ["ta_agent_grant", "ta_agent_approval"])
        expect({ table, keys: db.prepare(`PRAGMA foreign_key_list(${table})`).all() }).toEqual({
          table,
          keys: [],
        });
      expect(betterAuth()).toEqual(before);
      expect(meta()).toEqual([
        { key: "compat_better_auth", value: "19" },
        { key: "schema_version", value: "22" },
      ]);
    });
});
