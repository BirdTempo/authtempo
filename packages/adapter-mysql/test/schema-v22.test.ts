import { schema } from "@authtempo/core";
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
 * The two columns that 0010 adds to ta_agent_grant, after tainted_by (ruling A14). Both are
 * nullable with no default, so a grant of version 21 owes no trip signal.
 */
const GRANT_ADDED: Column[] = [col("trip_due_at", "bigint", true), col("trip_owed", "json", true)];

/**
 * The columns of ta_agent_approval in the field order of the schema. No column has a default.
 * id, grant_id, and user_id are ascii ids of 64, so the keys on them are narrow. The other
 * strings are in no key, so they take the TEXT of core's DDL.
 */
const APPROVAL_COLUMNS: Column[] = [
  col("id", "varchar(64)", false, "ascii"),
  col("created_at", "bigint", false),
  col("updated_at", "bigint", false),
  col("grant_id", "varchar(64)", false, "ascii"),
  col("user_id", "varchar(64)", false, "ascii"),
  col("client_id", "text", false, "utf8mb4"),
  col("tool", "text", false, "utf8mb4"),
  col("summary", "text", true, "utf8mb4"),
  col("details_hash", "text", false, "utf8mb4"),
  col("state", "text", false, "utf8mb4"),
  col("expires_at", "bigint", false),
  col("decided_at", "bigint", true),
  col("notify_due_at", "bigint", true),
];

async function columnsOf(pool: Pool, table: string): Promise<Column[]> {
  const [rows] = await pool.query<RowDataPacket[]>(
    "SELECT COLUMN_NAME AS c, IS_NULLABLE AS n, COLUMN_DEFAULT AS d, COLUMN_TYPE AS t, CHARACTER_SET_NAME AS s FROM information_schema.columns WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION",
    [table],
  );
  return rows.map((r) => [r.c, r.n, r.d, r.t, r.s]);
}

/** The keys of `tables` as `<table> <key> [unique ](<columns>)`, in table and key order. */
async function keysOf(pool: Pool, tables: string[]): Promise<string[]> {
  const [keys] = await pool.query<RowDataPacket[]>(
    "SELECT TABLE_NAME AS t, INDEX_NAME AS i, MIN(NON_UNIQUE) AS u, GROUP_CONCAT(COLUMN_NAME ORDER BY SEQ_IN_INDEX) AS c FROM information_schema.statistics WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN (?) GROUP BY TABLE_NAME, INDEX_NAME ORDER BY TABLE_NAME, INDEX_NAME",
    [tables],
  );
  return keys.map((r) => `${r.t} ${r.i} ${Number(r.u) === 0 ? "unique " : ""}(${r.c})`);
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

const M0010 = MYSQL_MIGRATIONS.find((m) => m.name === "0010_schema_v22");

/** A grant row as a writer of version 21 writes it: only the version 21 columns. */
const GRANT_OF_VERSION_21 =
  "INSERT INTO ta_agent_grant (id, created_at, updated_at, root_id, parent_id, path, depth, user_id, client_id, root_client_id, agent_name, purpose, scopes, resource, expires_at, ended_at, end_reason, ended_by, dpop_jkt, units_total, units_left, per_minute, children, seq, tainted_at, tainted_by) VALUES ('ag_21', 1, 2, 'ag_21', NULL, 'ag_21/', 1, 'u21', 'c21', 'c21', 'sorter', 'sort mail', '[\"read\"]', 'https://api.example.com/mcp', 4102444800000, NULL, NULL, NULL, 'jkt-21', 10, 7, 5, 1, 1, 3, 'read_mail')";

/** A receipt of the grant as a writer of version 21 writes it. */
const RECEIPT_OF_VERSION_21 =
  "INSERT INTO ta_agent_receipt (id, created_at, updated_at, grant_id, seq, root_id, user_id, client_id, actors, tool, effect, source, units, details_hash, summary, decision, reason, approval_id) VALUES ('ar_21', 3, 3, 'ag_21', 1, 'ag_21', 'u21', 'c21', '[\"sorter\"]', 'read_mail', 'read', 'untrusted', 1, NULL, NULL, 'allow', NULL, NULL)";

/** A canary of the grant as a writer of version 21 writes it. */
const CANARY_OF_VERSION_21 =
  "INSERT INTO ta_agent_canary (id, created_at, updated_at, grant_id, user_id, value_hash, shape, tripped_at) VALUES ('ac_21', 1, 1, 'ag_21', 'u21', 'h-ac21', 'api-token', NULL)";

describe("the 0010 text of schema version 22 (plan 14c)", () => {
  it("adds the two grant columns in one INSTANT step, then their key, makes the table, and writes the version", () => {
    expect(M0010?.statements.map((s) => s.split(" (")[0])).toEqual([
      "ALTER TABLE `ta_agent_grant` ADD COLUMN `trip_due_at` BIGINT, ADD COLUMN `trip_owed` JSON",
      "ALTER TABLE `ta_agent_grant` ADD KEY `ix_ta_agent_grant__trip_due_at`",
      "CREATE TABLE `ta_agent_approval`",
      "UPDATE `ta_meta` SET `value` = '22' WHERE `key` = 'schema_version'",
    ]);
    expect(M0010?.statements[1]).toBe(
      "ALTER TABLE `ta_agent_grant` ADD KEY `ix_ta_agent_grant__trip_due_at` (`trip_due_at`)",
    );
  });

  it("changes no row of an existing table, and adds no column and key in one ALTER", () => {
    const writes = (M0010?.statements ?? []).filter((s) =>
      /\b(UPDATE|DELETE\s+FROM|INSERT\s+INTO)\s+`?(?!ta_meta\b)\w+/i.test(s),
    );
    expect(writes).toEqual([]);
    // A key has no INSTANT algorithm: an ALTER with a column and a key rebuilds the table.
    expect(
      (M0010?.statements ?? []).filter(
        (s) => s.startsWith("ALTER") && s.includes("ADD COLUMN") && s.includes("KEY"),
      ),
    ).toEqual([]);
  });
});

/** The bytes of each key of core's schema for the new model and the new grant key. */
const SCHEMA_KEY_BYTES: [string, number][] = [
  ...(schema.agentApproval.indexes ?? []).map(
    (f) =>
      [
        `ix_ta_agent_approval__${f.map((x) => x.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`)).join("__")}`,
        mysqlKeyBytes(MYSQL, "agentApproval", f),
      ] as [string, number],
  ),
  ["ix_ta_agent_grant__trip_due_at", mysqlKeyBytes(MYSQL, "agentGrant", ["tripDueAt"])],
];

/** The bytes of each key of the live table: the octets of a string column, 4 of an INT, 8 of a BIGINT. */
async function liveKeyBytes(pool: Pool, keys: string[]): Promise<[string, number][]> {
  const [rows] = await pool.query<RowDataPacket[]>(
    "SELECT s.INDEX_NAME AS i, SUM(CASE c.DATA_TYPE WHEN 'int' THEN 4 WHEN 'bigint' THEN 8 ELSE c.CHARACTER_OCTET_LENGTH END) AS b FROM information_schema.statistics s JOIN information_schema.columns c ON c.TABLE_SCHEMA = s.TABLE_SCHEMA AND c.TABLE_NAME = s.TABLE_NAME AND c.COLUMN_NAME = s.COLUMN_NAME WHERE s.TABLE_SCHEMA = DATABASE() AND s.INDEX_NAME IN (?) GROUP BY s.TABLE_NAME, s.INDEX_NAME",
    [keys],
  );
  return rows.map((r) => [String(r.i), Number(r.b)]);
}

for (const server of MYSQL_SERVERS) {
  describe(`schema version 22 on MySQL ${server.version} (plan 14c)`, () => {
    it("makes ta_agent_approval with its 2 keys, and ta_agent_grant has 28 columns and 8 keys, on a fresh database", async () => {
      db = await freshDatabase(server);
      expect(await versionOf(db.pool)).toBe("22");
      const grant = await columnsOf(db.pool, "ta_agent_grant");
      expect(grant).toHaveLength(28);
      expect(grant.slice(-2)).toEqual(GRANT_ADDED);
      expect(await columnsOf(db.pool, "ta_agent_approval")).toEqual(APPROVAL_COLUMNS);
      // Ruling A22: the two keys of ta_agent_approval, and no other. No unique key (A23).
      expect(await keysOf(db.pool, ["ta_agent_approval"])).toEqual([
        "ta_agent_approval ix_ta_agent_approval__grant_id__expires_at (grant_id,expires_at)",
        "ta_agent_approval ix_ta_agent_approval__user_id__expires_at (user_id,expires_at)",
        "ta_agent_approval PRIMARY unique (id)",
      ]);
      // The primary key, the unique key on path, the 7 keys of version 21, and trip_due_at.
      expect(await keysOf(db.pool, ["ta_agent_grant"])).toEqual([
        "ta_agent_grant ix_ta_agent_grant__client_id__user_id (client_id,user_id)",
        "ta_agent_grant ix_ta_agent_grant__expires_at (expires_at)",
        "ta_agent_grant ix_ta_agent_grant__parent_id (parent_id)",
        "ta_agent_grant ix_ta_agent_grant__root_client_id (root_client_id)",
        "ta_agent_grant ix_ta_agent_grant__root_id (root_id)",
        "ta_agent_grant ix_ta_agent_grant__trip_due_at (trip_due_at)",
        "ta_agent_grant ix_ta_agent_grant__user_id__id (user_id,id)",
        "ta_agent_grant ix_ta_agent_grant__user_id__root_client_id__depth__expires_at (user_id,root_client_id,depth,expires_at)",
        "ta_agent_grant PRIMARY unique (id)",
        "ta_agent_grant ux_ta_agent_grant__path unique (path)",
      ]);
      // MySQL keeps 64 bytes of a name, and Postgres 63.
      for (const k of await keysOf(db.pool, ["ta_agent_approval", "ta_agent_grant"]))
        expect(new TextEncoder().encode(k.split(" ")[1] ?? "").length).toBeLessThanOrEqual(63);
    });

    it("makes each new key with the width of core's schema, under MYSQL_KEY_LIMIT_BYTES", async () => {
      db = await freshDatabase(server);
      const live = await liveKeyBytes(
        db.pool,
        SCHEMA_KEY_BYTES.map(([name]) => name),
      );
      // An ascii id of 64 is 64 bytes, and a BIGINT date 8.
      expect(Object.fromEntries(live)).toEqual({
        ix_ta_agent_approval__grant_id__expires_at: 72,
        ix_ta_agent_approval__user_id__expires_at: 72,
        ix_ta_agent_grant__trip_due_at: 8,
      });
      expect(Object.fromEntries(live)).toEqual(Object.fromEntries(SCHEMA_KEY_BYTES));
      for (const [, bytes] of live) expect(bytes).toBeLessThanOrEqual(MYSQL_KEY_LIMIT_BYTES);
    });

    it("refuses a version 21 database, then migrates it to 22, and the old rows keep each value with no owed trip", async () => {
      const d = await freshDatabase(server, { migrate: false });
      db = d;
      const [first] = M0010?.statements ?? [];
      // The runner stops before the first step of 0010: the database is at version 21.
      const stopped = await applyMysqlMigrationsWith(d.pool, async (conn, sql) => {
        if (sql === first) throw new Error("stop before 0010");
        await conn.query(sql);
      }).catch((e: unknown) => e);
      expect(stopped).toMatchObject({ message: "stop before 0010" });
      expect(await versionOf(d.pool)).toBe("21");
      // The first adapter call on a database of version 21 throws schema_mismatch.
      await expect(createMysqlAdapter(d.pool).findMany("agentGrant", [])).rejects.toMatchObject({
        name: "StorageError",
        code: "schema_mismatch",
        fields: ["21"],
      });
      await d.pool.query(GRANT_OF_VERSION_21);
      await d.pool.query(RECEIPT_OF_VERSION_21);
      await d.pool.query(CANARY_OF_VERSION_21);
      const before = await rowVersionsOf(d.pool, "ta_agent_grant");
      expect(await applyMysqlMigrations(d.pool)).toEqual(["0010_schema_v22"]);
      expect(await versionOf(d.pool)).toBe("22");
      // The two column adds are one INSTANT step: one row version more. The key step after it
      // runs INPLACE with no rebuild, so it keeps the count. A rebuild sets 0.
      expect(await rowVersionsOf(d.pool, "ta_agent_grant")).toBe(before + 1);
      // A new adapter reads the version again.
      const adapter = createMysqlAdapter(d.pool);
      expect(
        await adapter.findOne("agentGrant", [{ field: "id", op: "eq", value: "ag_21" }]),
      ).toEqual({
        id: "ag_21",
        createdAt: new Date(1),
        updatedAt: new Date(2),
        rootId: "ag_21",
        parentId: null,
        path: "ag_21/",
        depth: 1,
        userId: "u21",
        clientId: "c21",
        rootClientId: "c21",
        agentName: "sorter",
        purpose: "sort mail",
        scopes: ["read"],
        resource: "https://api.example.com/mcp",
        expiresAt: new Date(4102444800000),
        endedAt: null,
        endReason: null,
        endedBy: null,
        dpopJkt: "jkt-21",
        unitsTotal: 10,
        unitsLeft: 7,
        perMinute: 5,
        children: 1,
        seq: 1,
        taintedAt: new Date(3),
        taintedBy: "read_mail",
        tripDueAt: null,
        tripOwed: null,
      });
      expect(
        await adapter.findOne("agentReceipt", [{ field: "id", op: "eq", value: "ar_21" }]),
      ).toEqual({
        id: "ar_21",
        createdAt: new Date(3),
        updatedAt: new Date(3),
        grantId: "ag_21",
        seq: 1,
        rootId: "ag_21",
        userId: "u21",
        clientId: "c21",
        actors: ["sorter"],
        tool: "read_mail",
        effect: "read",
        source: "untrusted",
        units: 1,
        detailsHash: null,
        summary: null,
        decision: "allow",
        reason: null,
        approvalId: null,
      });
      expect(
        await adapter.findOne("agentCanary", [{ field: "id", op: "eq", value: "ac_21" }]),
      ).toEqual({
        id: "ac_21",
        createdAt: new Date(1),
        updatedAt: new Date(1),
        grantId: "ag_21",
        userId: "u21",
        valueHash: "h-ac21",
        shape: "api-token",
        trippedAt: null,
      });
      expect(await adapter.findMany("agentApproval", [], { limit: 10 })).toEqual([]);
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
