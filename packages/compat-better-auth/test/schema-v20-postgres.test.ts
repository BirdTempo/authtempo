import { expect, it } from "vitest";
import { betterAuthSchemaStorage } from "../src/storage/index.js";
import { compatPostgresSteps } from "../src/storage/migration.js";
import { BETTER_AUTH_PG, CONSUMER_I_PG } from "./fixtures.js";
import { freshBetterAuthSchema } from "./pg.js";

// Compat migration 0017 on Postgres (plan 16a). Better Auth's session table
// gets taClient, nullable with no default and no fill. Core's field client
// reads it through the mapping, so a session of compat 16 reads null.

const CASES = [
  { title: "camelCase", tables: BETTER_AUTH_PG, casing: "camel" as const },
  { title: "snake_case", tables: CONSUMER_I_PG, casing: "snake" as const },
];

for (const { title, tables, casing } of CASES) {
  it(`adds taClient to Better Auth's session on a store of compat 16 on Postgres, ${title} (plan 16a)`, async () => {
    const pg = await freshBetterAuthSchema(tables);
    try {
      const s = betterAuthSchemaStorage({ dialect: "postgres", sql: pg.sql, casing });
      const n = s.names;
      // The steps before 0017: a store of compat 16.
      const steps = compatPostgresSteps(n);
      const i0017 = steps.findIndex((step) => step.name === "0017_compat_schema_v20");
      expect(i0017).toBe(16);
      for (const step of steps.slice(0, i0017)) await pg.sql.begin((tx) => tx.unsafe(step.text));
      // A user and a session as Better Auth writes them.
      const u = (f: string) => n.column("user", f);
      await pg.sql.unsafe(
        `INSERT INTO ${n.table("user")} (${u("id")}, ${u("name")}, ${u("email")}, ${u("emailVerified")}, ${u("createdAt")}, ${u("updatedAt")}) VALUES ('u16', '', 'u16@example.com', true, now(), now())`,
      );
      const c = (f: string) => n.column("session", f);
      await pg.sql.unsafe(
        `INSERT INTO ${n.table("session")} (${c("id")}, ${c("expiresAt")}, ${c("token")}, ${c("createdAt")}, ${c("updatedAt")}, ${c("userId")}) VALUES ('s16', '2100-01-01T00:00:00Z', 'h-s16', now(), now(), 'u16')`,
      );
      // The runner applies 0017, then 0018 of plan 14b and 0019 of plan 14c, which name ta_ tables
      // only.
      expect(await s.migrate()).toEqual([
        "0017_compat_schema_v20",
        "0018_compat_schema_v21",
        "0019_compat_schema_v22",
      ]);
      const meta = await pg.sql.unsafe<{ key: string; value: string }[]>(
        "SELECT key, value FROM ta_meta ORDER BY key",
      );
      expect([...meta]).toEqual([
        { key: "compat_better_auth", value: "19" },
        { key: "schema_version", value: "22" },
      ]);
      const column = await pg.sql.unsafe<
        { is_nullable: string; data_type: string; column_default: string | null }[]
      >(
        "SELECT is_nullable, data_type, column_default FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2",
        [n.rawTable("session"), n.rawColumn("session", "taClient")],
      );
      expect([...column]).toEqual([
        { is_nullable: "YES", data_type: "text", column_default: null },
      ]);
      // Core's field reads the column through the mapping.
      expect(
        await s.storage.findOne("session", [{ field: "id", op: "eq", value: "s16" }]),
      ).toMatchObject({ userId: "u16", tokenHash: "h-s16", client: null });
    } finally {
      await pg.close();
    }
  });
}
