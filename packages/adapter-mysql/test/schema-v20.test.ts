import { shapeDifferences, withoutDefaults } from "@authtempo/core/shape-conformance";
import type { Pool, RowDataPacket } from "mysql2/promise";
import { afterEach, describe, expect, it } from "vitest";
import { createMysqlAdapter, expectedMysqlShape, readMysqlShape } from "../src/index.js";
import {
  applyMysqlMigrations,
  applyMysqlMigrationsWith,
  MYSQL_MIGRATIONS,
} from "../src/migrations.js";
import { freshDatabase, MYSQL_SERVERS, type MysqlDatabase } from "./db.js";

let db: MysqlDatabase | null = null;
afterEach(async () => {
  await db?.close();
  db = null;
});

/** One column as information_schema gives it: name, nullable, default, type, and character set. */
type Column = [string, string, string | null, string, string | null];

/** The client column: TEXT of utf8mb4, nullable, with no default. It has no key, so it has no width. */
const CLIENT: Column = ["client", "YES", null, "text", "utf8mb4"];

async function columnsOf(pool: Pool, table: string): Promise<Column[]> {
  const [rows] = await pool.query<RowDataPacket[]>(
    "SELECT COLUMN_NAME AS c, IS_NULLABLE AS n, COLUMN_DEFAULT AS d, COLUMN_TYPE AS t, CHARACTER_SET_NAME AS s FROM information_schema.columns WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION",
    [table],
  );
  return rows.map((r) => [r.c, r.n, r.d, r.t, r.s]);
}

async function versionOf(pool: Pool): Promise<string | undefined> {
  const [rows] = await pool.query<RowDataPacket[]>(
    "SELECT `value` FROM `ta_meta` WHERE `key` = 'schema_version'",
  );
  return rows[0]?.value as string | undefined;
}

/** The row versions of the instant column adds of a table: 0 after a rebuild. */
async function rowVersionsOf(pool: Pool, table: string): Promise<number> {
  const [rows] = await pool.query<RowDataPacket[]>(
    "SELECT TOTAL_ROW_VERSIONS AS v FROM information_schema.INNODB_TABLES WHERE NAME = CONCAT(DATABASE(), '/', ?)",
    [table],
  );
  return Number(rows[0]?.v);
}

const M0008 = MYSQL_MIGRATIONS.find((m) => m.name === "0008_schema_v20");

/** A user row as a writer of version 19 writes it. */
const USER_OF_VERSION_19 =
  "INSERT INTO ta_user (id, created_at, updated_at, email, email_verified, name, image, banned_at, ban_reason, ban_until, username, display_username, phone, is_anonymous) VALUES ('u19', 1, 2, 'u19@example.com', 1, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 0)";

/** A session row as a writer of version 19 writes it: only the version 19 columns. */
const SESSION_OF_VERSION_19 =
  "INSERT INTO ta_session (id, created_at, updated_at, user_id, token_hash, expires_at, last_seen_at, ip, user_agent, active_organization_id, fresh_at, actor_id, active_team_id, proved) VALUES ('s19', 1, 2, 'u19', 'h-s19', 4102444800000, 3, NULL, NULL, NULL, 1, NULL, NULL, 1)";

describe("the 0008 text of schema version 20 (plan 16a)", () => {
  it("adds the column and writes the version, and changes no row of an existing table", () => {
    expect(M0008?.statements).toEqual([
      "ALTER TABLE `ta_session` ADD COLUMN `client` TEXT",
      "UPDATE `ta_meta` SET `value` = '20' WHERE `key` = 'schema_version'",
    ]);
  });
});

for (const server of MYSQL_SERVERS) {
  describe(`schema version 20 on MySQL ${server.version} (plan 16a)`, () => {
    it("adds client to ta_session as its last column on a fresh database", async () => {
      db = await freshDatabase(server);
      // The later files move the version on (0009 since plan 14b), so read what 0008 writes.
      expect(M0008?.statements.at(-1)).toBe(
        "UPDATE `ta_meta` SET `value` = '20' WHERE `key` = 'schema_version'",
      );
      expect((await columnsOf(db.pool, "ta_session")).at(-1)).toEqual(CLIENT);
    });

    it("refuses a version 19 database, then migrates it to 20, and the old session reads client null", async () => {
      const d = await freshDatabase(server, { migrate: false });
      db = d;
      const [first] = M0008?.statements ?? [];
      // The runner stops before the first step of 0008: the database is at version 19.
      const stopped = await applyMysqlMigrationsWith(d.pool, async (conn, sql) => {
        if (sql === first) throw new Error("stop before 0008");
        await conn.query(sql);
      }).catch((e: unknown) => e);
      expect(stopped).toMatchObject({ message: "stop before 0008" });
      expect(await versionOf(d.pool)).toBe("19");
      // The first adapter call on a database of version 19 throws schema_mismatch.
      await expect(createMysqlAdapter(d.pool).findMany("session", [])).rejects.toMatchObject({
        name: "StorageError",
        code: "schema_mismatch",
        fields: ["19"],
      });
      await d.pool.query(USER_OF_VERSION_19);
      await d.pool.query(SESSION_OF_VERSION_19);
      const before = await rowVersionsOf(d.pool, "ta_session");
      // The runner applies 0008 and the later files (0009 since plan 14b, 0010 since plan 14c).
      // 0009 and 0010 do not change ta_session.
      expect(await applyMysqlMigrations(d.pool)).toEqual([
        "0008_schema_v20",
        "0009_schema_v21",
        "0010_schema_v22",
      ]);
      expect(await versionOf(d.pool)).toBe("22");
      expect((await columnsOf(d.pool, "ta_session")).at(-1)).toEqual(CLIENT);
      // The column add is INSTANT: one row version more. A rebuild sets the count to 0.
      expect(await rowVersionsOf(d.pool, "ta_session")).toBe(before + 1);
      // No fill: the row of version 19 reads null. A new adapter reads the version again.
      expect(
        await createMysqlAdapter(d.pool).findOne("session", [
          { field: "id", op: "eq", value: "s19" },
        ]),
      ).toEqual({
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

    it("builds the shape that core's schema object gives, with client in ta_session", async () => {
      const expected = expectedMysqlShape();
      // A TEXT column takes the binary collation of the table.
      expect(expected.find((t) => t.name === "ta_session")?.columns.at(-1)).toEqual({
        name: "client",
        type: "text utf8mb4_0900_bin",
        notNull: false,
      });
      db = await freshDatabase(server);
      const live = withoutDefaults(await readMysqlShape(db.pool));
      expect(shapeDifferences(live, expected, "the shipped files", "the schema")).toEqual([]);
    });
  });
}
