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
 * The two columns that 0022 adds to ta_agent_grant, after tainted_by (ruling A14). Both are
 * nullable with no default, so a grant of version 21 owes no trip signal.
 */
const GRANT_ADDED: Column[] = [col("trip_due_at", "INTEGER", 0), col("trip_owed", "TEXT", 0)];

/** The columns of ta_agent_approval in the field order of the schema. No column has a default. */
const APPROVAL_COLUMNS: Column[] = [
  col("id", "TEXT", 1),
  col("created_at", "INTEGER", 1),
  col("updated_at", "INTEGER", 1),
  col("grant_id", "TEXT", 1),
  col("user_id", "TEXT", 1),
  col("client_id", "TEXT", 1),
  col("tool", "TEXT", 1),
  col("summary", "TEXT", 0),
  col("details_hash", "TEXT", 1),
  col("state", "TEXT", 1),
  col("expires_at", "INTEGER", 1),
  col("decided_at", "INTEGER", 0),
  col("notify_due_at", "INTEGER", 0),
];

/** Ruling A22: the two indexes of ta_agent_approval, and no other. No unique key (ruling A23). */
const APPROVAL_INDEXES = [
  "ix_ta_agent_approval__grant_id__expires_at (grant_id, expires_at)",
  "ix_ta_agent_approval__user_id__expires_at (user_id, expires_at)",
];

/** The unique key and the 8 indexes of ta_agent_grant: the 7 of version 21, then trip_due_at. */
const GRANT_INDEXES = [
  "ix_ta_agent_grant__client_id__user_id (client_id, user_id)",
  "ix_ta_agent_grant__expires_at (expires_at)",
  "ix_ta_agent_grant__parent_id (parent_id)",
  "ix_ta_agent_grant__root_client_id (root_client_id)",
  "ix_ta_agent_grant__root_id (root_id)",
  "ix_ta_agent_grant__trip_due_at (trip_due_at)",
  "ix_ta_agent_grant__user_id__id (user_id, id)",
  "ix_ta_agent_grant__user_id__root_client_id__depth__expires_at (user_id, root_client_id, depth, expires_at)",
  "ux_ta_agent_grant__path unique (path)",
];

/** A grant row as a Worker of version 21 writes it: only the version 21 columns. */
const GRANT_OF_VERSION_21 =
  "INSERT INTO ta_agent_grant (id, created_at, updated_at, root_id, parent_id, path, depth, user_id, client_id, root_client_id, agent_name, purpose, scopes, resource, expires_at, ended_at, end_reason, ended_by, dpop_jkt, units_total, units_left, per_minute, children, seq, tainted_at, tainted_by) VALUES ('ag_21', 1, 2, 'ag_21', NULL, 'ag_21/', 1, 'u21', 'c21', 'c21', 'sorter', 'sort mail', '[\"read\"]', 'https://api.example.com/mcp', 4102444800000, NULL, NULL, NULL, 'jkt-21', 10, 7, 5, 1, 1, 3, 'read_mail')";

/** A receipt of the grant as a Worker of version 21 writes it. */
const RECEIPT_OF_VERSION_21 =
  "INSERT INTO ta_agent_receipt (id, created_at, updated_at, grant_id, seq, root_id, user_id, client_id, actors, tool, effect, source, units, details_hash, summary, decision, reason, approval_id) VALUES ('ar_21', 3, 3, 'ag_21', 1, 'ag_21', 'u21', 'c21', '[\"sorter\"]', 'read_mail', 'read', 'untrusted', 1, NULL, NULL, 'allow', NULL, NULL)";

/** A canary of the grant as a Worker of version 21 writes it. */
const CANARY_OF_VERSION_21 =
  "INSERT INTO ta_agent_canary (id, created_at, updated_at, grant_id, user_id, value_hash, shape, tripped_at) VALUES ('ac_21', 1, 1, 'ag_21', 'u21', 'h-ac21', 'api-token', NULL)";

describe("schema version 22 on D1 (plan 14c)", () => {
  it("makes ta_agent_approval with its 2 indexes, and ta_agent_grant has 28 columns and 8 indexes, on a fresh database", async () => {
    // test/setup.ts applies every shipped file to env.DB.
    expect(await version(env.DB)).toBe("22");
    const grant = await columns(env.DB, "ta_agent_grant");
    expect(grant).toHaveLength(28);
    expect(grant.slice(-2)).toEqual(GRANT_ADDED);
    expect(await indexes(env.DB, "ta_agent_grant")).toEqual(GRANT_INDEXES);
    expect(await columns(env.DB, "ta_agent_approval")).toEqual(APPROVAL_COLUMNS);
    expect(await indexes(env.DB, "ta_agent_approval")).toEqual(APPROVAL_INDEXES);
    // Postgres keeps 63 bytes of a name, and MySQL 64.
    for (const name of [...APPROVAL_INDEXES, ...GRANT_INDEXES].map((i) => i.split(" ")[0] ?? ""))
      expect(new TextEncoder().encode(name).length).toBeLessThanOrEqual(63);
  });

  it("refuses a version 21 database, then migrates it to 22, and the old rows keep each value with no owed trip", async () => {
    // The rows go in between the files, as a Worker of version 21 writes them.
    const i0022 = env.TEST_MIGRATIONS.findIndex((m) => m.name.startsWith("0022_"));
    expect(i0022).toBe(21);
    await applyD1Migrations(env.STAGED, env.TEST_MIGRATIONS.slice(0, i0022));
    expect(await version(env.STAGED)).toBe("21");
    // The first adapter call on a database of version 21 throws schema_mismatch.
    await expect(createD1Adapter(env.STAGED).findMany("agentGrant", [])).rejects.toMatchObject({
      name: "StorageError",
      code: "schema_mismatch",
      fields: ["21"],
    });
    await env.STAGED.batch([
      env.STAGED.prepare(GRANT_OF_VERSION_21),
      env.STAGED.prepare(RECEIPT_OF_VERSION_21),
      env.STAGED.prepare(CANARY_OF_VERSION_21),
    ]);
    await applyD1Migrations(env.STAGED, env.TEST_MIGRATIONS.slice(0, i0022 + 1));
    expect(await version(env.STAGED)).toBe("22");
    const db = createD1Adapter(env.STAGED);
    expect(await db.findOne("agentGrant", [{ field: "id", op: "eq", value: "ag_21" }])).toEqual({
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
    expect(await db.findOne("agentReceipt", [{ field: "id", op: "eq", value: "ar_21" }])).toEqual({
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
    expect(await db.findOne("agentCanary", [{ field: "id", op: "eq", value: "ac_21" }])).toEqual({
      id: "ac_21",
      createdAt: new Date(1),
      updatedAt: new Date(1),
      grantId: "ag_21",
      userId: "u21",
      valueHash: "h-ac21",
      shape: "api-token",
      trippedAt: null,
    });
    expect(await db.findMany("agentApproval", [], { limit: 10 })).toEqual([]);
  });

  it("changes no row of an existing table in the 0022 text", () => {
    // The file adds two columns, one index, one table, and its indexes. Only the version row
    // changes. SQLite reads null for each old row: the ALTER writes no row.
    const m0022 = env.TEST_MIGRATIONS.find((m) => m.name.startsWith("0022_"));
    // Each query without the comment lines of the file header, with the white space made single.
    const statements = (m0022?.queries ?? []).map((q) =>
      q
        .split("\n")
        .filter((line) => !line.startsWith("--"))
        .join("\n")
        .replace(/\s+/g, " ")
        .trim(),
    );
    expect(statements).toEqual([
      "ALTER TABLE ta_agent_grant ADD COLUMN trip_due_at INTEGER",
      "ALTER TABLE ta_agent_grant ADD COLUMN trip_owed TEXT",
      "CREATE INDEX ix_ta_agent_grant__trip_due_at ON ta_agent_grant (trip_due_at)",
      "CREATE TABLE ta_agent_approval ( id TEXT PRIMARY KEY NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, grant_id TEXT NOT NULL, user_id TEXT NOT NULL, client_id TEXT NOT NULL, tool TEXT NOT NULL, summary TEXT, details_hash TEXT NOT NULL, state TEXT NOT NULL, expires_at INTEGER NOT NULL, decided_at INTEGER, notify_due_at INTEGER )",
      "CREATE INDEX ix_ta_agent_approval__grant_id__expires_at ON ta_agent_approval (grant_id, expires_at)",
      "CREATE INDEX ix_ta_agent_approval__user_id__expires_at ON ta_agent_approval (user_id, expires_at)",
      "UPDATE ta_meta SET value = '22' WHERE key = 'schema_version'",
    ]);
  });

  it("starts the 0022 file with the comment block of the file header", () => {
    const m0022 = env.TEST_MIGRATIONS.find((m) => m.name.startsWith("0022_"));
    const first = (m0022?.queries[0] ?? "").split("\n");
    expect(first[0]).toMatch(/^-- authtempo schema version 22 for D1 \(SQLite\): /);
    expect(first.findIndex((line) => !line.startsWith("--"))).toBeGreaterThan(5);
  });

  it("builds the shape that core's schema object gives, as authtempo check --schema reads it", async () => {
    const expected = expectedD1Shape();
    expect(expected.map((t) => t.name)).toEqual(expect.arrayContaining(["ta_agent_approval"]));
    const live = parseD1Shape(
      (await env.DB.prepare(D1_SHAPE_SQL.columns).all()).results,
      (await env.DB.prepare(D1_SHAPE_SQL.indexes).all()).results,
    );
    expect(
      shapeDifferences(withoutDefaults(live), expected, "the shipped files", "the schema"),
    ).toEqual([]);
  });
});
