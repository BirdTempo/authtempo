import { applyD1Migrations, env } from "cloudflare:test";
import { shapeDifferences, withoutDefaults } from "@authtempo/core/shape-conformance";
import { describe, expect, it } from "vitest";
import { createD1Adapter, D1_SHAPE_SQL, expectedD1Shape, parseD1Shape } from "../src/index.js";

type Column = { name: string; type: string; notnull: number; dflt_value: unknown };

async function columns(db: D1Database, table: string): Promise<Column[]> {
  return (await db.prepare(`PRAGMA table_info(${table})`).all<Column>()).results.map(
    ({ name, type, notnull, dflt_value }) => ({ name, type, notnull, dflt_value }),
  );
}

const version = (db: D1Database) =>
  db.prepare("SELECT value FROM ta_meta WHERE key = 'schema_version'").first("value");

/** The client column: TEXT, nullable, with no default. */
const CLIENT: Column = { name: "client", type: "TEXT", notnull: 0, dflt_value: null };

/** A user row as a Worker of version 19 writes it. */
const USER_OF_VERSION_19 =
  "INSERT INTO ta_user (id, created_at, updated_at, email, email_verified, name, image, banned_at, ban_reason, ban_until, username, display_username, phone, is_anonymous) VALUES ('u19', 1, 2, 'u19@example.com', 1, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 0)";

/** A session row as a Worker of version 19 writes it: only the version 19 columns. */
const SESSION_OF_VERSION_19 =
  "INSERT INTO ta_session (id, created_at, updated_at, user_id, token_hash, expires_at, last_seen_at, ip, user_agent, active_organization_id, fresh_at, actor_id, active_team_id, proved) VALUES ('s19', 1, 2, 'u19', 'h-s19', 4102444800000, 3, NULL, NULL, NULL, 1, NULL, NULL, 1)";

describe("schema version 20 on D1 (plan 16a)", () => {
  it("adds client to ta_session as its last column on a fresh database", async () => {
    // test/setup.ts applies every shipped file to env.DB. The 0020 file writes version 20
    // (plan 14b moves the version on to 21).
    const m0020 = env.TEST_MIGRATIONS.find((m) => m.name.startsWith("0020_"));
    expect(
      m0020?.queries.some((q) =>
        q.includes("UPDATE ta_meta SET value = '20' WHERE key = 'schema_version'"),
      ),
    ).toBe(true);
    expect((await columns(env.DB, "ta_session")).at(-1)).toEqual(CLIENT);
  });

  it("refuses a version 19 database, then migrates it to 20, and the old session reads client null", async () => {
    // The rows go in between the files, as a Worker of version 19 writes them.
    const i0020 = env.TEST_MIGRATIONS.findIndex((m) => m.name.startsWith("0020_"));
    expect(i0020).toBe(19);
    await applyD1Migrations(env.STAGED, env.TEST_MIGRATIONS.slice(0, i0020));
    expect(await version(env.STAGED)).toBe("19");
    // The first adapter call on a database of version 19 throws schema_mismatch.
    await expect(createD1Adapter(env.STAGED).findMany("session", [])).rejects.toMatchObject({
      name: "StorageError",
      code: "schema_mismatch",
      fields: ["19"],
    });
    await env.STAGED.batch([
      env.STAGED.prepare(USER_OF_VERSION_19),
      env.STAGED.prepare(SESSION_OF_VERSION_19),
    ]);
    await applyD1Migrations(env.STAGED, env.TEST_MIGRATIONS.slice(0, i0020 + 1));
    expect(await version(env.STAGED)).toBe("20");
    expect((await columns(env.STAGED, "ta_session")).at(-1)).toEqual(CLIENT);
    // The gate asks for the current version, so the later files go on first (0021 since plan 14b).
    await applyD1Migrations(env.STAGED, env.TEST_MIGRATIONS);
    // No fill: the row of version 19 reads null.
    const db = createD1Adapter(env.STAGED);
    expect(await db.findOne("session", [{ field: "id", op: "eq", value: "s19" }])).toEqual({
      id: "s19",
      createdAt: new Date(1),
      updatedAt: new Date(2),
      userId: "u19",
      tokenHash: "h-s19",
      expiresAt: new Date(4102444800000),
      lastSeenAt: new Date(3),
      ip: null,
      userAgent: null,
      activeOrganizationId: null,
      freshAt: new Date(1),
      actorId: null,
      activeTeamId: null,
      proved: true,
      client: null,
    });
  });

  it("changes no row of an existing table in the 0020 text", () => {
    // The file adds a column. Only the version row changes.
    const m0020 = env.TEST_MIGRATIONS.find((m) => m.name.startsWith("0020_"));
    // Each query without the comment lines of the file header.
    const statements = (m0020?.queries ?? []).map((q) =>
      q
        .split("\n")
        .filter((line) => !line.startsWith("--"))
        .join("\n")
        .trim(),
    );
    expect(statements).toEqual([
      "ALTER TABLE ta_session ADD COLUMN client TEXT",
      "UPDATE ta_meta SET value = '20' WHERE key = 'schema_version'",
    ]);
  });

  it("builds the shape that core's schema object gives, with client in ta_session", async () => {
    const expected = expectedD1Shape();
    expect(expected.find((t) => t.name === "ta_session")?.columns.at(-1)).toEqual({
      name: "client",
      type: "TEXT",
      notNull: false,
    });
    const live = parseD1Shape(
      (await env.DB.prepare(D1_SHAPE_SQL.columns).all()).results,
      (await env.DB.prepare(D1_SHAPE_SQL.indexes).all()).results,
    );
    expect(
      shapeDifferences(withoutDefaults(live), expected, "the shipped files", "the schema"),
    ).toEqual([]);
  });
});
