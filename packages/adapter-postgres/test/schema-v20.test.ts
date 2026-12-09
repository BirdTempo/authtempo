import { shapeDifferences, withoutDefaults } from "@authtempo/core/shape-conformance";
import type { Sql } from "postgres";
import { describe, expect, it } from "vitest";
import { createPostgresAdapter, expectedPostgresShape, readPostgresShape } from "../src/index.js";
import { MIGRATIONS } from "../src/migrations.js";
import { freshDatabase, freshSchema } from "./db.js";

type Column = {
  column_name: string;
  is_nullable: string;
  data_type: string;
  column_default: string | null;
};

/** The client column: text, nullable, with no default. */
const CLIENT: Column = {
  column_name: "client",
  is_nullable: "YES",
  data_type: "text",
  column_default: null,
};

const columnsOf = async (a: Sql, table: string): Promise<Column[]> => [
  ...(await a.unsafe<Column[]>(
    "SELECT column_name, is_nullable, data_type, column_default FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 ORDER BY ordinal_position",
    [table],
  )),
];

const versionOf = async (a: Sql) =>
  (await a.unsafe<{ value: string }[]>("SELECT value FROM ta_meta WHERE key = 'schema_version'"))[0]
    ?.value;

/** A user row as a writer of version 19 writes it. */
const USER_OF_VERSION_19 = `INSERT INTO ta_user (id, created_at, updated_at, email, email_verified, name, image, banned_at, ban_reason, ban_until, username, display_username, phone, is_anonymous) VALUES ('u19', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', 'u19@example.com', true, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, false)`;

/** A session row as a writer of version 19 writes it: only the version 19 columns. */
const SESSION_OF_VERSION_19 = `INSERT INTO ta_session (id, created_at, updated_at, user_id, token_hash, expires_at, last_seen_at, ip, user_agent, active_organization_id, fresh_at, actor_id, active_team_id, proved) VALUES ('s19', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', 'u19', 'h-s19', '2100-01-01T00:00:00Z', '2026-01-03T00:00:00Z', NULL, NULL, NULL, '2026-01-01T00:00:00Z', NULL, NULL, true)`;

describe("schema version 20 on Postgres (plan 16a)", () => {
  it("adds client to ta_session as its last column on a fresh database", async () => {
    const { a, close } = await freshSchema();
    try {
      for (const m of MIGRATIONS) await a.unsafe(m.sql);
      // The later files move the version on (0021 since plan 14b), so read what 0020 writes.
      expect(MIGRATIONS.find((m) => m.name === "0020_schema_v20")?.sql).toContain(
        "UPDATE ta_meta SET value = '20' WHERE key = 'schema_version'",
      );
      expect((await columnsOf(a, "ta_session")).at(-1)).toEqual(CLIENT);
    } finally {
      await close();
    }
  });

  it("refuses a version 19 database, then migrates it to 20, and the old session reads client null", async () => {
    const { a, close } = await freshSchema();
    try {
      const i0020 = MIGRATIONS.findIndex((m) => m.name === "0020_schema_v20");
      expect(i0020).toBe(19);
      for (const m of MIGRATIONS.slice(0, i0020)) await a.unsafe(m.sql);
      expect(await versionOf(a)).toBe("19");
      const db = createPostgresAdapter(a);
      // The first adapter call on a database of version 19 throws schema_mismatch.
      await expect(db.findMany("session", [])).rejects.toMatchObject({
        name: "StorageError",
        code: "schema_mismatch",
        fields: ["19"],
      });
      await a.unsafe(USER_OF_VERSION_19);
      await a.unsafe(SESSION_OF_VERSION_19);
      await a.unsafe(MIGRATIONS[i0020]?.sql ?? "");
      expect(await versionOf(a)).toBe("20");
      expect((await columnsOf(a, "ta_session")).at(-1)).toEqual(CLIENT);
      // The gate asks for the current version, so the later files go on first (0021 since plan 14b).
      for (const m of MIGRATIONS.slice(i0020 + 1)) await a.unsafe(m.sql);
      // No fill: the row of version 19 reads null. A new adapter reads the version again.
      expect(
        await createPostgresAdapter(a).findOne("session", [
          { field: "id", op: "eq", value: "s19" },
        ]),
      ).toEqual({
        id: "s19",
        createdAt: new Date("2026-01-01T00:00:00Z"),
        updatedAt: new Date("2026-01-02T00:00:00Z"),
        userId: "u19",
        tokenHash: "h-s19",
        expiresAt: new Date("2100-01-01T00:00:00Z"),
        lastSeenAt: new Date("2026-01-03T00:00:00Z"),
        ip: null,
        userAgent: null,
        activeOrganizationId: null,
        freshAt: new Date("2026-01-01T00:00:00Z"),
        actorId: null,
        activeTeamId: null,
        proved: true,
        client: null,
      });
    } finally {
      await close();
    }
  });

  it("changes no row of an existing table in the 0020 text", () => {
    // The file adds a column. Only the version row changes.
    const m0020 = MIGRATIONS.find((m) => m.name === "0020_schema_v20");
    expect(m0020?.sql.trim()).toBe(
      "ALTER TABLE ta_session ADD COLUMN client text;\n\nUPDATE ta_meta SET value = '20' WHERE key = 'schema_version';",
    );
  });

  it("builds the shape that core's schema object gives, with client in ta_session", async () => {
    const expected = expectedPostgresShape();
    expect(expected.find((t) => t.name === "ta_session")?.columns.at(-1)).toEqual({
      name: "client",
      type: "text",
      notNull: false,
    });
    const db = await freshDatabase();
    try {
      const live = withoutDefaults(await readPostgresShape(db.sql));
      expect(shapeDifferences(live, expected, "the shipped files", "the schema")).toEqual([]);
    } finally {
      await db.close();
    }
  });
});
