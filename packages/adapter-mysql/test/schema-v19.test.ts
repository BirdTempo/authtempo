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

const col = (name: string, type: string, nullable: boolean, charset: string | null = null) =>
  [name, nullable ? "YES" : "NO", null, type, charset] as Column;

/**
 * The columns of ta_agent_grant in the field order of the schema. No column has a default. Each
 * id and the path are ascii with the widths of MYSQL_STRINGS of core: path is 150 (5 parts of 30).
 */
const AGENT_GRANT_COLUMNS: Column[] = [
  col("id", "varchar(64)", false, "ascii"),
  col("created_at", "bigint", false),
  col("updated_at", "bigint", false),
  col("root_id", "varchar(64)", false, "ascii"),
  col("parent_id", "varchar(64)", true, "ascii"),
  col("path", "varchar(150)", false, "ascii"),
  col("depth", "int", false),
  col("user_id", "varchar(64)", false, "ascii"),
  col("client_id", "varchar(2048)", false, "ascii"),
  col("root_client_id", "varchar(2048)", false, "ascii"),
  col("agent_name", "text", false, "utf8mb4"),
  col("purpose", "text", false, "utf8mb4"),
  col("scopes", "json", false),
  col("resource", "text", false, "utf8mb4"),
  col("expires_at", "bigint", false),
  col("ended_at", "bigint", true),
  col("end_reason", "text", true, "utf8mb4"),
  col("ended_by", "text", true, "utf8mb4"),
  col("dpop_jkt", "text", true, "utf8mb4"),
  col("units_total", "int", true),
  col("units_left", "int", true),
  col("per_minute", "int", true),
  col("children", "int", false),
];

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

const M0007 = MYSQL_MIGRATIONS.find((m) => m.name === "0007_schema_v19");

/** A refresh row as a writer of version 18 writes it: only the version 18 columns. */
const REFRESH_OF_VERSION_18 =
  "INSERT INTO ta_oauth_token (id, created_at, updated_at, token_hash, family_id, user_id, client_id, scopes, resource, expires_at, used_at, parent_id, dpop_jkt) VALUES ('r18', 1, 2, 'h-r18', 'f18', 'u1', 'c1', '[\"openid\",\"offline_access\"]', 'https://api.example.com', 5000, NULL, 'r17', 'jkt-r18')";

/** A consent row as a writer of version 18 writes it, with a scope of the app named delegate. */
const CONSENT_OF_VERSION_18 =
  "INSERT INTO ta_oauth_consent (id, created_at, updated_at, user_id, client_id, scopes) VALUES ('k18', 1, 2, 'u1', 'c1', '[\"openid\",\"delegate\"]')";

describe("the 0007 text of schema version 19 (plan 14a)", () => {
  it("adds the column and the key of ta_oauth_token in separate statements", () => {
    // Final review M3 of plan 13b: an ALTER with a column and a key rebuilds the table. Alone,
    // the column add is INSTANT, and the key is built in place with no rebuild.
    const both = (M0007?.statements ?? []).filter(
      (s) => s.includes("ADD COLUMN") && s.includes("ADD KEY"),
    );
    expect(both).toEqual([]);
    expect(M0007?.statements.filter((s) => s.includes("ADD KEY"))).toHaveLength(1);
  });

  it("changes no row of an existing table", () => {
    // The file adds a column, a key, and a table. Only the version row changes.
    expect(M0007?.statements.some((s) => s.includes("CREATE TABLE `ta_agent_grant`"))).toBe(true);
    const writes = (M0007?.statements ?? []).filter((s) =>
      /\b(UPDATE|DELETE\s+FROM|INSERT\s+INTO)\s+`?(?!ta_meta\b)\w+/i.test(s),
    );
    expect(writes).toEqual([]);
  });
});

for (const server of MYSQL_SERVERS) {
  describe(`schema version 19 on MySQL ${server.version} (plan 14a)`, () => {
    it("makes ta_agent_grant with the unique key on path and the seven keys on a fresh database", async () => {
      db = await freshDatabase(server);
      // The later files move the version on (0008 since plan 16a), so read what 0007 writes.
      expect(M0007?.statements.at(-1)).toBe(
        "UPDATE `ta_meta` SET `value` = '19' WHERE `key` = 'schema_version'",
      );
      // Plan 14b adds seq, tainted_at, and tainted_by after children. Plan 14c adds trip_due_at
      // and trip_owed after them, and the key on trip_due_at.
      expect((await columnsOf(db.pool, "ta_agent_grant")).slice(0, -5)).toEqual(
        AGENT_GRANT_COLUMNS,
      );
      expect((await columnsOf(db.pool, "ta_oauth_token")).slice(-1)).toEqual([
        col("grant_id", "varchar(64)", true, "ascii"),
      ]);
      // Ruling T17-R1: the time of the delegate consent, nullable, with no default and no key.
      expect((await columnsOf(db.pool, "ta_oauth_consent")).slice(-1)).toEqual([
        col("delegate_at", "bigint", true),
      ]);
      const [consentKeys] = await db.pool.query<RowDataPacket[]>(
        "SELECT DISTINCT INDEX_NAME AS i FROM information_schema.statistics WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'ta_oauth_consent' ORDER BY INDEX_NAME",
      );
      expect(consentKeys.map((r) => r.i)).toEqual([
        "ix_ta_oauth_consent__user_id",
        "PRIMARY",
        "ux_ta_oauth_consent__client_id__user_id",
      ]);
      const [keys] = await db.pool.query<RowDataPacket[]>(
        "SELECT INDEX_NAME AS i, MIN(NON_UNIQUE) AS u, GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX) AS c FROM information_schema.statistics WHERE TABLE_SCHEMA = DATABASE() AND (TABLE_NAME = 'ta_agent_grant' OR INDEX_NAME = 'ix_ta_oauth_token__grant_id') AND INDEX_NAME <> 'ix_ta_agent_grant__trip_due_at' GROUP BY INDEX_NAME ORDER BY INDEX_NAME",
      );
      expect(keys.map((r) => `${r.i} ${Number(r.u) === 0 ? "unique " : ""}(${r.c})`)).toEqual([
        "ix_ta_agent_grant__client_id__user_id (client_id,user_id)",
        "ix_ta_agent_grant__expires_at (expires_at)",
        "ix_ta_agent_grant__parent_id (parent_id)",
        "ix_ta_agent_grant__root_client_id (root_client_id)",
        "ix_ta_agent_grant__root_id (root_id)",
        "ix_ta_agent_grant__user_id__id (user_id,id)",
        "ix_ta_agent_grant__user_id__root_client_id__depth__expires_at (user_id,root_client_id,depth,expires_at)",
        "ix_ta_oauth_token__grant_id (grant_id)",
        "PRIMARY unique (id)",
        "ux_ta_agent_grant__path unique (path)",
      ]);
    });

    it("migrates a version 18 database to 19, keeps each refresh row, and reads grant_id as null", async () => {
      const d = await freshDatabase(server, { migrate: false });
      db = d;
      const [first] = M0007?.statements ?? [];
      // The runner stops before the first step of 0007: the database is at version 18.
      const stopped = await applyMysqlMigrationsWith(d.pool, async (conn, sql) => {
        if (sql === first) throw new Error("stop before 0007");
        await conn.query(sql);
      }).catch((e: unknown) => e);
      expect(stopped).toMatchObject({ message: "stop before 0007" });
      expect(await versionOf(d.pool)).toBe("18");
      await d.pool.query(REFRESH_OF_VERSION_18);
      await d.pool.query(CONSENT_OF_VERSION_18);
      const before = await rowVersionsOf(d.pool, "ta_oauth_token");
      const consentBefore = await rowVersionsOf(d.pool, "ta_oauth_consent");
      // The runner applies 0007 and the later files (0008 since plan 16a, 0009 since plan 14b,
      // 0010 since plan 14c). 0008 changes ta_session only. 0009 and 0010 add columns and a key
      // to ta_agent_grant, which is empty here.
      expect(await applyMysqlMigrations(d.pool)).toEqual([
        "0007_schema_v19",
        "0008_schema_v20",
        "0009_schema_v21",
        "0010_schema_v22",
      ]);
      expect(await versionOf(d.pool)).toBe("22");
      // The column add of 0007 is INSTANT, so ta_oauth_token gets one row version more. A
      // rebuild sets the count to 0. The key step after it keeps the count.
      expect(await rowVersionsOf(d.pool, "ta_oauth_token")).toBe(before + 1);
      // The column add of ta_oauth_consent is INSTANT too: one row version more, no rebuild.
      expect(await rowVersionsOf(d.pool, "ta_oauth_consent")).toBe(consentBefore + 1);
      const adapter = createMysqlAdapter(d.pool);
      expect(
        await adapter.findOne("oauthToken", [{ field: "id", op: "eq", value: "r18" }]),
      ).toEqual({
        id: "r18",
        createdAt: new Date(1),
        updatedAt: new Date(2),
        tokenHash: "h-r18",
        familyId: "f18",
        userId: "u1",
        clientId: "c1",
        scopes: ["openid", "offline_access"],
        resource: "https://api.example.com",
        expiresAt: new Date(5000),
        usedAt: null,
        parentId: "r17",
        dpopJkt: "jkt-r18",
        grantId: null,
      });
      expect(
        await adapter.findOne("oauthConsent", [{ field: "id", op: "eq", value: "k18" }]),
      ).toEqual({
        id: "k18",
        createdAt: new Date(1),
        updatedAt: new Date(2),
        userId: "u1",
        clientId: "c1",
        scopes: ["openid", "delegate"],
        delegateAt: null,
      });
      expect(await adapter.findMany("agentGrant", [], { limit: 10 })).toEqual([]);
    });

    it("builds the shape that core's schema object gives, as authtempo check --schema reads it", async () => {
      db = await freshDatabase(server);
      const live = withoutDefaults(await readMysqlShape(db.pool));
      expect(
        shapeDifferences(live, expectedMysqlShape(), "the shipped files", "the schema"),
      ).toEqual([]);
    });
  });
}
