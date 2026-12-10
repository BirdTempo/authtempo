import { type AgentReceiptRow, schema } from "@authtempo/core";
import { MYSQL_KEY_LIMIT_BYTES, mysqlKeyBytes } from "@authtempo/core/ddl";
import { shapeDifferences, withoutDefaults } from "@authtempo/core/shape-conformance";
import { MYSQL } from "@authtempo/core/sql";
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

const col = (
  name: string,
  type: string,
  nullable: boolean,
  charset: string | null = null,
  dflt: string | null = null,
) => [name, nullable ? "YES" : "NO", dflt, type, charset] as Column;

/**
 * The three columns that 0009 adds to ta_agent_grant, after children. seq is NOT NULL with the
 * default 0, so a grant of version 20 reads 0. The taint columns are nullable with no default.
 */
const GRANT_ADDED: Column[] = [
  col("seq", "int", false, null, "0"),
  col("tainted_at", "bigint", true),
  col("tainted_by", "text", true, "utf8mb4"),
];

/**
 * The columns of ta_agent_receipt in the field order of the schema. No column has a default.
 * grant_id and user_id are ascii ids of 64, so the keys on them are narrow.
 */
const RECEIPT_COLUMNS: Column[] = [
  col("id", "varchar(64)", false, "ascii"),
  col("created_at", "bigint", false),
  col("updated_at", "bigint", false),
  col("grant_id", "varchar(64)", false, "ascii"),
  col("seq", "int", false),
  col("root_id", "text", false, "utf8mb4"),
  col("user_id", "varchar(64)", false, "ascii"),
  col("client_id", "text", false, "utf8mb4"),
  col("actors", "json", false),
  col("tool", "text", false, "utf8mb4"),
  col("effect", "text", true, "utf8mb4"),
  col("source", "text", true, "utf8mb4"),
  col("units", "int", false),
  col("details_hash", "text", true, "utf8mb4"),
  col("summary", "text", true, "utf8mb4"),
  col("decision", "text", false, "utf8mb4"),
  col("reason", "text", true, "utf8mb4"),
  col("approval_id", "text", true, "utf8mb4"),
];

/** The columns of ta_agent_canary (ruling C14: userId, no rootId). No column has a default. */
const CANARY_COLUMNS: Column[] = [
  col("id", "varchar(64)", false, "ascii"),
  col("created_at", "bigint", false),
  col("updated_at", "bigint", false),
  col("grant_id", "varchar(64)", false, "ascii"),
  col("user_id", "varchar(64)", false, "ascii"),
  col("value_hash", "varchar(64)", false, "ascii"),
  col("shape", "text", false, "utf8mb4"),
  col("tripped_at", "bigint", true),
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

const M0009 = MYSQL_MIGRATIONS.find((m) => m.name === "0009_schema_v21");

/** A grant row as a writer of version 20 writes it: only the version 20 columns. */
const GRANT_OF_VERSION_20 =
  "INSERT INTO ta_agent_grant (id, created_at, updated_at, root_id, parent_id, path, depth, user_id, client_id, root_client_id, agent_name, purpose, scopes, resource, expires_at, ended_at, end_reason, ended_by, dpop_jkt, units_total, units_left, per_minute, children) VALUES ('ag_20', 1, 2, 'ag_20', NULL, 'ag_20/', 1, 'u20', 'c20', 'c20', 'sorter', 'sort mail', '[\"read\"]', 'https://api.example.com/mcp', 4102444800000, NULL, NULL, NULL, 'jkt-20', 10, 7, 5, 1)";

/** A refresh row of the grant as a writer of version 20 writes it. */
const REFRESH_OF_VERSION_20 =
  "INSERT INTO ta_oauth_token (id, created_at, updated_at, token_hash, family_id, user_id, client_id, scopes, resource, expires_at, used_at, parent_id, dpop_jkt, grant_id) VALUES ('r20', 1, 2, 'h-r20', 'f20', 'u20', 'c20', '[\"read\",\"offline_access\"]', 'https://api.example.com/mcp', 5000, NULL, NULL, 'jkt-20', 'ag_20')";

/** A receipt of the grant ag_20 with the number `seq`. */
const receipt = (id: string, seq: number): AgentReceiptRow => ({
  id,
  grantId: "ag_20",
  seq,
  rootId: "ag_20",
  userId: "u20",
  clientId: "c20",
  actors: ["sorter"],
  tool: "send_mail",
  effect: "write",
  source: "trusted",
  units: 1,
  detailsHash: null,
  summary: null,
  decision: "allow",
  reason: null,
  approvalId: null,
  createdAt: new Date(1),
  updatedAt: new Date(1),
});

describe("the 0009 text of schema version 21 (plan 14b)", () => {
  it("adds the three grant columns in one INSTANT step, makes the two tables, and writes the version", () => {
    expect(M0009?.statements[0]).toBe(
      "ALTER TABLE `ta_agent_grant` ADD COLUMN `seq` INT NOT NULL DEFAULT 0, ADD COLUMN `tainted_at` BIGINT, ADD COLUMN `tainted_by` TEXT",
    );
    expect(M0009?.statements.map((s) => s.split(" (")[0])).toEqual([
      "ALTER TABLE `ta_agent_grant` ADD COLUMN `seq` INT NOT NULL DEFAULT 0, ADD COLUMN `tainted_at` BIGINT, ADD COLUMN `tainted_by` TEXT",
      "CREATE TABLE `ta_agent_receipt`",
      "CREATE TABLE `ta_agent_canary`",
      "UPDATE `ta_meta` SET `value` = '21' WHERE `key` = 'schema_version'",
    ]);
  });

  it("changes no row of an existing table and adds no key to an existing table", () => {
    const writes = (M0009?.statements ?? []).filter((s) =>
      /\b(UPDATE|DELETE\s+FROM|INSERT\s+INTO)\s+`?(?!ta_meta\b)\w+/i.test(s),
    );
    expect(writes).toEqual([]);
    // A key has no INSTANT algorithm: an ALTER with a key rebuilds ta_agent_grant.
    expect(M0009?.statements.filter((s) => s.startsWith("ALTER") && s.includes("KEY"))).toEqual([]);
  });
});

/** The bytes of each key of core's schema for the two new models, as `<index name>`. */
const SCHEMA_KEY_BYTES = (["agentReceipt", "agentCanary"] as const).flatMap((model) => {
  const table = model === "agentReceipt" ? "ta_agent_receipt" : "ta_agent_canary";
  const snake = (f: string) => f.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`);
  const name = (prefix: string, fields: readonly string[]) =>
    `${prefix}_${table}__${fields.map(snake).join("__")}`;
  return [
    ...(schema[model].unique ?? []).map((f) => [name("ux", f), mysqlKeyBytes(MYSQL, model, f)]),
    ...(schema[model].indexes ?? []).map((f) => [name("ix", f), mysqlKeyBytes(MYSQL, model, f)]),
  ] as [string, number][];
});

/** The bytes of each key of the live table: the octets of a string column, 4 of an INT, 8 of a BIGINT. */
async function liveKeyBytes(pool: Pool, tables: string[]): Promise<[string, number][]> {
  const [rows] = await pool.query<RowDataPacket[]>(
    "SELECT s.INDEX_NAME AS i, SUM(CASE c.DATA_TYPE WHEN 'int' THEN 4 WHEN 'bigint' THEN 8 ELSE c.CHARACTER_OCTET_LENGTH END) AS b FROM information_schema.statistics s JOIN information_schema.columns c ON c.TABLE_SCHEMA = s.TABLE_SCHEMA AND c.TABLE_NAME = s.TABLE_NAME AND c.COLUMN_NAME = s.COLUMN_NAME WHERE s.TABLE_SCHEMA = DATABASE() AND s.TABLE_NAME IN (?) AND s.INDEX_NAME <> 'PRIMARY' GROUP BY s.TABLE_NAME, s.INDEX_NAME",
    [tables],
  );
  return rows.map((r) => [String(r.i), Number(r.b)]);
}

for (const server of MYSQL_SERVERS) {
  describe(`schema version 21 on MySQL ${server.version} (plan 14b)`, () => {
    it("makes both tables with their unique key and keys, and ta_agent_grant has 26 columns, on a fresh database", async () => {
      db = await freshDatabase(server);
      // The later files move the version on (0010 since plan 14c), so read what 0009 writes.
      expect(M0009?.statements.at(-1)).toBe(
        "UPDATE `ta_meta` SET `value` = '21' WHERE `key` = 'schema_version'",
      );
      // Plan 14c adds trip_due_at and trip_owed after tainted_by.
      const grant = (await columnsOf(db.pool, "ta_agent_grant")).slice(0, -2);
      expect(grant).toHaveLength(26);
      expect(grant.slice(-3)).toEqual(GRANT_ADDED);
      expect(await columnsOf(db.pool, "ta_agent_receipt")).toEqual(RECEIPT_COLUMNS);
      expect(await columnsOf(db.pool, "ta_agent_canary")).toEqual(CANARY_COLUMNS);
      const [keys] = await db.pool.query<RowDataPacket[]>(
        "SELECT TABLE_NAME AS t, INDEX_NAME AS i, MIN(NON_UNIQUE) AS u, GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX) AS c FROM information_schema.statistics WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN ('ta_agent_receipt', 'ta_agent_canary') GROUP BY TABLE_NAME, INDEX_NAME ORDER BY TABLE_NAME, INDEX_NAME",
      );
      expect(
        keys.map((r) => `${r.t} ${r.i} ${Number(r.u) === 0 ? "unique " : ""}(${r.c})`),
      ).toEqual([
        "ta_agent_canary ix_ta_agent_canary__grant_id (grant_id)",
        "ta_agent_canary ix_ta_agent_canary__user_id (user_id)",
        "ta_agent_canary PRIMARY unique (id)",
        "ta_agent_canary ux_ta_agent_canary__value_hash unique (value_hash)",
        "ta_agent_receipt ix_ta_agent_receipt__created_at (created_at)",
        "ta_agent_receipt ix_ta_agent_receipt__user_id__id (user_id,id)",
        "ta_agent_receipt PRIMARY unique (id)",
        "ta_agent_receipt ux_ta_agent_receipt__grant_id__seq unique (grant_id,seq)",
      ]);
      // MySQL keeps 64 bytes of a name, and Postgres 63.
      for (const r of keys) expect(new TextEncoder().encode(r.i).length).toBeLessThanOrEqual(63);
    });

    it("makes each key of the two tables with the width of core's schema, under MYSQL_KEY_LIMIT_BYTES", async () => {
      db = await freshDatabase(server);
      const live = await liveKeyBytes(db.pool, ["ta_agent_receipt", "ta_agent_canary"]);
      // An ascii id of 64 is 64 bytes, an INT 4, and a BIGINT date 8.
      expect(Object.fromEntries(live)).toEqual({
        ux_ta_agent_receipt__grant_id__seq: 68,
        ix_ta_agent_receipt__user_id__id: 128,
        ix_ta_agent_receipt__created_at: 8,
        ux_ta_agent_canary__value_hash: 64,
        ix_ta_agent_canary__grant_id: 64,
        ix_ta_agent_canary__user_id: 64,
      });
      expect(Object.fromEntries(live)).toEqual(Object.fromEntries(SCHEMA_KEY_BYTES));
      for (const [, bytes] of live) expect(bytes).toBeLessThanOrEqual(MYSQL_KEY_LIMIT_BYTES);
    });

    it("refuses a version 20 database, then migrates it to 21, and the old grant keeps each value with seq 0 and no taint", async () => {
      const d = await freshDatabase(server, { migrate: false });
      db = d;
      const [first] = M0009?.statements ?? [];
      // The runner stops before the first step of 0009: the database is at version 20.
      const stopped = await applyMysqlMigrationsWith(d.pool, async (conn, sql) => {
        if (sql === first) throw new Error("stop before 0009");
        await conn.query(sql);
      }).catch((e: unknown) => e);
      expect(stopped).toMatchObject({ message: "stop before 0009" });
      expect(await versionOf(d.pool)).toBe("20");
      // The first adapter call on a database of version 20 throws schema_mismatch.
      await expect(createMysqlAdapter(d.pool).findMany("agentGrant", [])).rejects.toMatchObject({
        name: "StorageError",
        code: "schema_mismatch",
        fields: ["20"],
      });
      await d.pool.query(GRANT_OF_VERSION_20);
      await d.pool.query(REFRESH_OF_VERSION_20);
      const before = await rowVersionsOf(d.pool, "ta_agent_grant");
      // The runner applies 0009 and the later files (0010 since plan 14c).
      expect(await applyMysqlMigrations(d.pool)).toEqual(["0009_schema_v21", "0010_schema_v22"]);
      expect(await versionOf(d.pool)).toBe("22");
      // The three column adds are one INSTANT step: one row version more. 0010 adds its two
      // columns in one more INSTANT step, and its key step keeps the count. A rebuild sets 0.
      expect(await rowVersionsOf(d.pool, "ta_agent_grant")).toBe(before + 2);
      // A new adapter reads the version again.
      const adapter = createMysqlAdapter(d.pool);
      expect(
        await adapter.findOne("agentGrant", [{ field: "id", op: "eq", value: "ag_20" }]),
      ).toEqual({
        id: "ag_20",
        createdAt: new Date(1),
        updatedAt: new Date(2),
        rootId: "ag_20",
        parentId: null,
        path: "ag_20/",
        depth: 1,
        userId: "u20",
        clientId: "c20",
        rootClientId: "c20",
        agentName: "sorter",
        purpose: "sort mail",
        scopes: ["read"],
        resource: "https://api.example.com/mcp",
        expiresAt: new Date(4102444800000),
        endedAt: null,
        endReason: null,
        endedBy: null,
        dpopJkt: "jkt-20",
        unitsTotal: 10,
        unitsLeft: 7,
        perMinute: 5,
        children: 1,
        seq: 0,
        taintedAt: null,
        taintedBy: null,
        tripDueAt: null,
        tripOwed: null,
      });
      expect(
        await adapter.findOne("oauthToken", [{ field: "id", op: "eq", value: "r20" }]),
      ).toEqual({
        id: "r20",
        createdAt: new Date(1),
        updatedAt: new Date(2),
        tokenHash: "h-r20",
        familyId: "f20",
        userId: "u20",
        clientId: "c20",
        scopes: ["read", "offline_access"],
        resource: "https://api.example.com/mcp",
        expiresAt: new Date(5000),
        usedAt: null,
        parentId: null,
        dpopJkt: "jkt-20",
        grantId: "ag_20",
      });
      expect(await adapter.findMany("agentReceipt", [], { limit: 10 })).toEqual([]);
      expect(await adapter.findMany("agentCanary", [], { limit: 10 })).toEqual([]);
    });

    it("answers unique_violation for a second receipt with the same grant_id and seq", async () => {
      db = await freshDatabase(server);
      const adapter = createMysqlAdapter(db.pool);
      await adapter.create("agentReceipt", receipt("ar_1", 1));
      const twin = await adapter
        .create("agentReceipt", receipt("ar_2", 1))
        .catch((e: unknown) => e);
      expect(twin).toMatchObject({
        name: "StorageError",
        code: "unique_violation",
        model: "agentReceipt",
        fields: ["grantId", "seq"],
      });
      // The next number of the same grant goes in.
      await adapter.create("agentReceipt", receipt("ar_3", 2));
      const rows = await adapter.findMany("agentReceipt", [], { limit: 10 });
      expect(rows.map((r) => [r.id, r.seq]).sort()).toEqual([
        ["ar_1", 1],
        ["ar_3", 2],
      ]);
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
