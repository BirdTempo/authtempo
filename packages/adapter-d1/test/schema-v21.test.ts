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

/** The indexes of `table` as `name (columns)`, in name order, with `unique` for a unique one. */
async function indexes(db: D1Database, table: string): Promise<string[]> {
  const list = (
    await db.prepare(`PRAGMA index_list(${table})`).all<{ name: string; unique: number }>()
  ).results
    .filter((r) => !r.name.startsWith("sqlite_"))
    .sort((a, b) => a.name.localeCompare(b.name));
  const out: string[] = [];
  for (const { name, unique } of list) {
    const cols = (await db.prepare(`PRAGMA index_info(${name})`).all<{ name: string }>()).results;
    out.push(`${name} ${unique ? "unique " : ""}(${cols.map((c) => c.name).join(", ")})`);
  }
  return out;
}

const version = (db: D1Database) =>
  db.prepare("SELECT value FROM ta_meta WHERE key = 'schema_version'").first("value");

const col = (name: string, type: string, notnull: 0 | 1, dflt_value: unknown = null): Column => ({
  name,
  type,
  notnull,
  dflt_value,
});

/**
 * The three columns that 0021 adds to ta_agent_grant, after children. seq is NOT NULL with the
 * default 0, so a grant of version 20 reads 0. The taint columns are nullable with no default.
 */
const GRANT_ADDED: Column[] = [
  col("seq", "INTEGER", 1, "0"),
  col("tainted_at", "INTEGER", 0),
  col("tainted_by", "TEXT", 0),
];

/** The columns of ta_agent_receipt in the field order of the schema. No column has a default. */
const RECEIPT_COLUMNS: Column[] = [
  col("id", "TEXT", 1),
  col("created_at", "INTEGER", 1),
  col("updated_at", "INTEGER", 1),
  col("grant_id", "TEXT", 1),
  col("seq", "INTEGER", 1),
  col("root_id", "TEXT", 1),
  col("user_id", "TEXT", 1),
  col("client_id", "TEXT", 1),
  col("actors", "TEXT", 1),
  col("tool", "TEXT", 1),
  col("effect", "TEXT", 0),
  col("source", "TEXT", 0),
  col("units", "INTEGER", 1),
  col("details_hash", "TEXT", 0),
  col("summary", "TEXT", 0),
  col("decision", "TEXT", 1),
  col("reason", "TEXT", 0),
  col("approval_id", "TEXT", 0),
];

/** The columns of ta_agent_canary (ruling C14: userId, no rootId). No column has a default. */
const CANARY_COLUMNS: Column[] = [
  col("id", "TEXT", 1),
  col("created_at", "INTEGER", 1),
  col("updated_at", "INTEGER", 1),
  col("grant_id", "TEXT", 1),
  col("user_id", "TEXT", 1),
  col("value_hash", "TEXT", 1),
  col("shape", "TEXT", 1),
  col("tripped_at", "INTEGER", 0),
];

/** The unique key and the indexes of each new table, with the names of core's DDL. */
const RECEIPT_INDEXES = [
  "ix_ta_agent_receipt__created_at (created_at)",
  "ix_ta_agent_receipt__user_id__id (user_id, id)",
  "ux_ta_agent_receipt__grant_id__seq unique (grant_id, seq)",
];
const CANARY_INDEXES = [
  "ix_ta_agent_canary__grant_id (grant_id)",
  "ix_ta_agent_canary__user_id (user_id)",
  "ux_ta_agent_canary__value_hash unique (value_hash)",
];

/** A grant row as a Worker of version 20 writes it: only the version 20 columns. */
const GRANT_OF_VERSION_20 =
  "INSERT INTO ta_agent_grant (id, created_at, updated_at, root_id, parent_id, path, depth, user_id, client_id, root_client_id, agent_name, purpose, scopes, resource, expires_at, ended_at, end_reason, ended_by, dpop_jkt, units_total, units_left, per_minute, children) VALUES ('ag_20', 1, 2, 'ag_20', NULL, 'ag_20/', 1, 'u20', 'c20', 'c20', 'sorter', 'sort mail', '[\"read\"]', 'https://api.example.com/mcp', 4102444800000, NULL, NULL, NULL, 'jkt-20', 10, 7, 5, 1)";

/** A refresh row of the grant as a Worker of version 20 writes it. */
const REFRESH_OF_VERSION_20 =
  "INSERT INTO ta_oauth_token (id, created_at, updated_at, token_hash, family_id, user_id, client_id, scopes, resource, expires_at, used_at, parent_id, dpop_jkt, grant_id) VALUES ('r20', 1, 2, 'h-r20', 'f20', 'u20', 'c20', '[\"read\",\"offline_access\"]', 'https://api.example.com/mcp', 5000, NULL, NULL, 'jkt-20', 'ag_20')";

describe("schema version 21 on D1 (plan 14b)", () => {
  it("makes both tables with their unique key and indexes, and ta_agent_grant has 26 columns, on a fresh database", async () => {
    // test/setup.ts applies every shipped file to env.DB. The 0021 file writes version 21
    // (plan 14c moves the version on to 22).
    const m0021 = env.TEST_MIGRATIONS.find((m) => m.name.startsWith("0021_"));
    expect(
      m0021?.queries.some((q) =>
        q.includes("UPDATE ta_meta SET value = '21' WHERE key = 'schema_version'"),
      ),
    ).toBe(true);
    // Plan 14c adds trip_due_at and trip_owed after tainted_by.
    const grant = (await columns(env.DB, "ta_agent_grant")).slice(0, -2);
    expect(grant).toHaveLength(26);
    expect(grant.slice(-3)).toEqual(GRANT_ADDED);
    expect(await columns(env.DB, "ta_agent_receipt")).toEqual(RECEIPT_COLUMNS);
    expect(await columns(env.DB, "ta_agent_canary")).toEqual(CANARY_COLUMNS);
    expect(await indexes(env.DB, "ta_agent_receipt")).toEqual(RECEIPT_INDEXES);
    expect(await indexes(env.DB, "ta_agent_canary")).toEqual(CANARY_INDEXES);
    // 0021 adds no index to ta_agent_grant: each read of the new fields reads the row by id.
    // 0022 adds the index on trip_due_at (plan 14c).
    expect(
      (await indexes(env.DB, "ta_agent_grant")).filter((i) => !i.includes("trip_due_at")).length,
    ).toBe(8);
    // Postgres keeps 63 bytes of a name, and MySQL 64.
    for (const name of [...RECEIPT_INDEXES, ...CANARY_INDEXES].map((i) => i.split(" ")[0] ?? ""))
      expect(new TextEncoder().encode(name).length).toBeLessThanOrEqual(63);
  });

  it("refuses a version 20 database, then migrates it to 21, and the old grant keeps each value with seq 0 and no taint", async () => {
    // The rows go in between the files, as a Worker of version 20 writes them.
    const i0021 = env.TEST_MIGRATIONS.findIndex((m) => m.name.startsWith("0021_"));
    expect(i0021).toBe(20);
    await applyD1Migrations(env.STAGED, env.TEST_MIGRATIONS.slice(0, i0021));
    expect(await version(env.STAGED)).toBe("20");
    // The first adapter call on a database of version 20 throws schema_mismatch.
    await expect(createD1Adapter(env.STAGED).findMany("agentGrant", [])).rejects.toMatchObject({
      name: "StorageError",
      code: "schema_mismatch",
      fields: ["20"],
    });
    await env.STAGED.batch([
      env.STAGED.prepare(GRANT_OF_VERSION_20),
      env.STAGED.prepare(REFRESH_OF_VERSION_20),
    ]);
    await applyD1Migrations(env.STAGED, env.TEST_MIGRATIONS.slice(0, i0021 + 1));
    expect(await version(env.STAGED)).toBe("21");
    // The gate asks for the current version, so the later files go on first (0022 since plan 14c).
    await applyD1Migrations(env.STAGED, env.TEST_MIGRATIONS);
    const db = createD1Adapter(env.STAGED);
    expect(await db.findOne("agentGrant", [{ field: "id", op: "eq", value: "ag_20" }])).toEqual({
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
    expect(await db.findOne("oauthToken", [{ field: "id", op: "eq", value: "r20" }])).toEqual({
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
    expect(await db.findMany("agentReceipt", [], { limit: 10 })).toEqual([]);
    expect(await db.findMany("agentCanary", [], { limit: 10 })).toEqual([]);
  });

  it("changes no row of an existing table in the 0021 text", () => {
    // The file adds three columns, two tables, and their indexes. Only the version row changes.
    // SQLite reads the default of seq for each old row: the ALTER writes no row.
    const m0021 = env.TEST_MIGRATIONS.find((m) => m.name.startsWith("0021_"));
    // Each query without the comment lines of the file header.
    const statements = (m0021?.queries ?? []).map((q) =>
      q
        .split("\n")
        .filter((line) => !line.startsWith("--"))
        .join("\n")
        .trim(),
    );
    expect(statements.slice(0, 3)).toEqual([
      "ALTER TABLE ta_agent_grant ADD COLUMN seq INTEGER NOT NULL DEFAULT 0",
      "ALTER TABLE ta_agent_grant ADD COLUMN tainted_at INTEGER",
      "ALTER TABLE ta_agent_grant ADD COLUMN tainted_by TEXT",
    ]);
    expect(statements.slice(3).map((s) => s.split(" (")[0])).toEqual([
      "CREATE TABLE ta_agent_receipt",
      "CREATE UNIQUE INDEX ux_ta_agent_receipt__grant_id__seq ON ta_agent_receipt",
      "CREATE INDEX ix_ta_agent_receipt__user_id__id ON ta_agent_receipt",
      "CREATE INDEX ix_ta_agent_receipt__created_at ON ta_agent_receipt",
      "CREATE TABLE ta_agent_canary",
      "CREATE UNIQUE INDEX ux_ta_agent_canary__value_hash ON ta_agent_canary",
      "CREATE INDEX ix_ta_agent_canary__grant_id ON ta_agent_canary",
      "CREATE INDEX ix_ta_agent_canary__user_id ON ta_agent_canary",
      "UPDATE ta_meta SET value = '21' WHERE key = 'schema_version'",
    ]);
  });

  it("builds the shape that core's schema object gives, as authtempo check --schema reads it", async () => {
    const expected = expectedD1Shape();
    expect(expected.map((t) => t.name)).toEqual(
      expect.arrayContaining(["ta_agent_receipt", "ta_agent_canary"]),
    );
    const live = parseD1Shape(
      (await env.DB.prepare(D1_SHAPE_SQL.columns).all()).results,
      (await env.DB.prepare(D1_SHAPE_SQL.indexes).all()).results,
    );
    expect(
      shapeDifferences(withoutDefaults(live), expected, "the shipped files", "the schema"),
    ).toEqual([]);
  });
});
