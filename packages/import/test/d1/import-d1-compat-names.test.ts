import { applyD1Migrations, env } from "cloudflare:test";
import {
  betterAuthSchemaStorage,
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
  resolveNames,
} from "@authtempo/compat-better-auth";
import { expect, it } from "vitest";
import betterAuthSqlite from "../../../compat-better-auth/test/fixtures/better-auth-1.7.2.sqlite.sql?raw";
import { runImport } from "../../worker/src/run.js";
import identities from "../fixtures/supabase-identities.csv?raw";
import users from "../fixtures/supabase-users.csv?raw";

/**
 * `TARGET=compat` serves Better Auth's default table and column names only
 * (I-2 of the plan 9b2 final review). An app with custom names has no Worker
 * path yet. This file pins that the Worker refuses such a table set before
 * any write, so it never writes the wrong columns.
 *
 * The tables are the SQLite counterpart of the compat package's recorded
 * consumer-i fixture (`consumer-i-snake.postgres.sql`): Better Auth's own
 * SQLite schema with snake_case columns, the default table names, and no
 * `account.issuer` (tables from before 1.7). It is the rule of `renamed` and
 * `before17` in `packages/compat-better-auth/test/d1/sql.ts`; every Better
 * Auth table name is one lower-case word, so snake_case leaves the table
 * names as they are. The compat migration for these names follows, as the
 * compat package's own snake test applies it.
 */
const snake = (name: string) => name.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`);
const schema = betterAuthSqlite
  .replace('"issuer" text not null, ', "")
  .replace(/create unique index "account_issuer_accountId_uidx"[^;]*;/, "")
  .replace(/"(\w+)"/g, (_, name: string) => `"${snake(name)}"`);
const statements = (text: string) =>
  text
    .split("\n")
    .filter((l) => !l.trimStart().startsWith("--"))
    .join("\n")
    .split(";")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);

await env.DB.batch(statements(schema).map((s) => env.DB.prepare(s)));
await env.DB.batch(
  statements(
    betterAuthSchemaStorage({ dialect: "d1", db: env.DB, casing: "snake" }).migrationSql(
      "before-1.7",
    ),
  ).map((s) => env.DB.prepare(s)),
);
// 0002 to 0005 are the same text for every naming.
await applyD1Migrations(
  env.DB,
  env.COMPAT_MIGRATIONS.filter((m) => /^000[2-5]/.test(m.name)),
);
// 0006 names the verification table and its column, so its text takes the naming (plan 12b).
await env.DB.batch(
  statements(compatMigration0006Sql("sqlite", resolveNames({ casing: "snake" }))).map((s) =>
    env.DB.prepare(s),
  ),
);
// 0007 names the session table and its column, so its text takes the naming too (plan 12a).
await env.DB.batch(
  statements(compatMigration0007Sql("sqlite", resolveNames({ casing: "snake" }))).map((s) =>
    env.DB.prepare(s),
  ),
);
// 0008 names ta_ tables only, so its text is the same for every naming (plan 12e).
await env.DB.batch(statements(compatMigration0008Sql("sqlite")).map((s) => env.DB.prepare(s)));
// 0009 names the user and session tables and their columns, so its text takes the naming (plan 12f).
await env.DB.batch(
  statements(compatMigration0009Sql("sqlite", resolveNames({ casing: "snake" }))).map((s) =>
    env.DB.prepare(s),
  ),
);
// 0010 names the session and invitation tables and their columns, so its text takes the naming (plan 12k).
await env.DB.batch(
  statements(compatMigration0010Sql("sqlite", resolveNames({ casing: "snake" }))).map((s) =>
    env.DB.prepare(s),
  ),
);
// 0011 names ta_ tables only, so its text is the same for every naming (plan 12d).
await env.DB.batch(statements(compatMigration0011Sql("sqlite")).map((s) => env.DB.prepare(s)));
// 0012 names the user and passkey tables and their columns, so its text takes the naming (plan 12i).
await env.DB.batch(
  statements(compatMigration0012Sql("sqlite", resolveNames({ casing: "snake" }))).map((s) =>
    env.DB.prepare(s),
  ),
);
// 0013 names the session and user tables and their columns, so its text takes the naming (plan 12p).
await env.DB.batch(
  statements(compatMigration0013Sql("sqlite", resolveNames({ casing: "snake" }))).map((s) =>
    env.DB.prepare(s),
  ),
);
// 0014 names ta_ tables only, so its text is the same for every naming (plan 13a).
await env.DB.batch(statements(compatMigration0014Sql("sqlite")).map((s) => env.DB.prepare(s)));
// 0015 names ta_ tables only, so its text is the same for every naming (plan 13b).
await env.DB.batch(statements(compatMigration0015Sql("sqlite")).map((s) => env.DB.prepare(s)));
// 0016 names ta_ tables only, so its text is the same for every naming (plan 14a).
await env.DB.batch(statements(compatMigration0016Sql("sqlite")).map((s) => env.DB.prepare(s)));
// 0017 names the session table and its column, so its text takes the naming (plan 16a).
await env.DB.batch(
  statements(compatMigration0017Sql("sqlite", resolveNames({ casing: "snake" }))).map((s) =>
    env.DB.prepare(s),
  ),
);
// 0018 names ta_ tables only, so its text is the same for every naming (plan 14b).
await env.DB.batch(statements(compatMigration0018Sql("sqlite")).map((s) => env.DB.prepare(s)));
// 0019 names ta_ tables only, so its text is the same for every naming (plan 14c).
await env.DB.batch(statements(compatMigration0019Sql("sqlite")).map((s) => env.DB.prepare(s)));

const count = async (table: string) =>
  (await env.DB.prepare(`SELECT count(*) AS n FROM "${table}"`).first<number>("n")) ?? -1;

it("holds the snake_case tables with their compat migration", async () => {
  const cols = await env.DB.prepare(
    `SELECT name FROM pragma_table_info('account') ORDER BY cid`,
  ).all<{ name: string }>();
  expect(cols.results.map((c) => c.name)).toEqual(
    expect.arrayContaining(["account_id", "provider_id", "issuer"]),
  );
  // The compat package with the app's own naming accepts these tables.
  const own = betterAuthSchemaStorage({ dialect: "d1", db: env.DB, casing: "snake" }).storage;
  expect(await own.findOne("user", [{ field: "email", op: "eq", value: "ada@example.com" }])).toBe(
    null,
  );
});

it("refuses a custom-named table set with schema_mismatch before any write (TARGET=compat)", async () => {
  await expect(
    runImport(
      env.DB,
      {
        bundle: { provider: "supabase", files: { users, identities } },
        options: { formats: ["bcrypt"] },
      },
      "compat",
    ),
  ).rejects.toMatchObject({ code: "schema_mismatch" });
  expect([await count("user"), await count("account")]).toEqual([0, 0]);
});
