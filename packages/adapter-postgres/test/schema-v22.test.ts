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

const AT = "timestamp with time zone";

const col = (
  column_name: string,
  data_type: string,
  nullable: boolean,
  column_default: string | null = null,
): Column => ({
  column_name,
  is_nullable: nullable ? "YES" : "NO",
  data_type,
  column_default,
});

/**
 * The two columns that 0022 adds to ta_agent_grant, after tainted_by (ruling A14). Both are
 * nullable with no default, so a grant of version 21 owes no trip signal.
 */
const GRANT_ADDED: Column[] = [col("trip_due_at", AT, true), col("trip_owed", "jsonb", true)];

/** The columns of ta_agent_approval in the field order of the schema. No column has a default. */
const APPROVAL_COLUMNS: Column[] = [
  col("id", "text", false),
  col("created_at", AT, false),
  col("updated_at", AT, false),
  col("grant_id", "text", false),
  col("user_id", "text", false),
  col("client_id", "text", false),
  col("tool", "text", false),
  col("summary", "text", true),
  col("details_hash", "text", false),
  col("state", "text", false),
  col("expires_at", AT, false),
  col("decided_at", AT, true),
  col("notify_due_at", AT, true),
];

const columnsOf = async (a: Sql, table: string): Promise<Column[]> => [
  ...(await a.unsafe<Column[]>(
    "SELECT column_name, is_nullable, data_type, column_default FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 ORDER BY ordinal_position",
    [table],
  )),
];

/** The indexes of `tables` as `name [UNIQUE ]method (columns)`, in name order. */
const indexesOf = async (a: Sql, tables: string[]): Promise<string[]> =>
  (
    await a.unsafe<{ indexname: string; indexdef: string }[]>(
      "SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = current_schema() AND tablename = ANY($1) ORDER BY indexname",
      [tables],
    )
  ).map((r) => `${r.indexname} ${r.indexdef.replace(/^CREATE (UNIQUE )?INDEX .* USING /, "$1")}`);

const versionOf = async (a: Sql) =>
  (await a.unsafe<{ value: string }[]>("SELECT value FROM ta_meta WHERE key = 'schema_version'"))[0]
    ?.value;

/** A grant row as a writer of version 21 writes it: only the version 21 columns. */
const GRANT_OF_VERSION_21 = `INSERT INTO ta_agent_grant (id, created_at, updated_at, root_id, parent_id, path, depth, user_id, client_id, root_client_id, agent_name, purpose, scopes, resource, expires_at, ended_at, end_reason, ended_by, dpop_jkt, units_total, units_left, per_minute, children, seq, tainted_at, tainted_by) VALUES ('ag_21', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', 'ag_21', NULL, 'ag_21/', 1, 'u21', 'c21', 'c21', 'sorter', 'sort mail', '["read"]', 'https://api.example.com/mcp', '2100-01-01T00:00:00Z', NULL, NULL, NULL, 'jkt-21', 10, 7, 5, 1, 1, '2026-01-03T00:00:00Z', 'read_mail')`;

/** A receipt of the grant as a writer of version 21 writes it. */
const RECEIPT_OF_VERSION_21 = `INSERT INTO ta_agent_receipt (id, created_at, updated_at, grant_id, seq, root_id, user_id, client_id, actors, tool, effect, source, units, details_hash, summary, decision, reason, approval_id) VALUES ('ar_21', '2026-01-03T00:00:00Z', '2026-01-03T00:00:00Z', 'ag_21', 1, 'ag_21', 'u21', 'c21', '["sorter"]', 'read_mail', 'read', 'untrusted', 1, NULL, NULL, 'allow', NULL, NULL)`;

/** A canary of the grant as a writer of version 21 writes it. */
const CANARY_OF_VERSION_21 = `INSERT INTO ta_agent_canary (id, created_at, updated_at, grant_id, user_id, value_hash, shape, tripped_at) VALUES ('ac_21', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 'ag_21', 'u21', 'h-ac21', 'api-token', NULL)`;

describe("schema version 22 on Postgres (plan 14c)", () => {
  it("makes ta_agent_approval with its 2 indexes, and ta_agent_grant has 28 columns and 8 indexes, on a fresh database", async () => {
    const { a, close } = await freshSchema();
    try {
      for (const m of MIGRATIONS) await a.unsafe(m.sql);
      expect(await versionOf(a)).toBe("22");
      const grant = await columnsOf(a, "ta_agent_grant");
      expect(grant).toHaveLength(28);
      expect(grant.slice(-2)).toEqual(GRANT_ADDED);
      expect(await columnsOf(a, "ta_agent_approval")).toEqual(APPROVAL_COLUMNS);
      // Ruling A22: the two indexes of ta_agent_approval, and no other. No unique key (A23).
      expect(await indexesOf(a, ["ta_agent_approval"])).toEqual([
        "ix_ta_agent_approval__grant_id__expires_at btree (grant_id, expires_at)",
        "ix_ta_agent_approval__user_id__expires_at btree (user_id, expires_at)",
        "ta_agent_approval_pkey UNIQUE btree (id)",
      ]);
      // The primary key, the unique key on path, the 7 indexes of version 21, and trip_due_at.
      expect(await indexesOf(a, ["ta_agent_grant"])).toEqual([
        "ix_ta_agent_grant__client_id__user_id btree (client_id, user_id)",
        "ix_ta_agent_grant__expires_at btree (expires_at)",
        "ix_ta_agent_grant__parent_id btree (parent_id)",
        "ix_ta_agent_grant__root_client_id btree (root_client_id)",
        "ix_ta_agent_grant__root_id btree (root_id)",
        "ix_ta_agent_grant__trip_due_at btree (trip_due_at)",
        "ix_ta_agent_grant__user_id__id btree (user_id, id)",
        "ix_ta_agent_grant__user_id__root_client_id__depth__expires_at btree (user_id, root_client_id, depth, expires_at)",
        "ta_agent_grant_pkey UNIQUE btree (id)",
        "ux_ta_agent_grant__path UNIQUE btree (path)",
      ]);
      // Postgres cuts a live name to 63 bytes, so a live name is never longer. Check the names
      // in the text of 0022: a longer name would be cut, and the live name would differ from MySQL.
      const sourceNames = [
        ...(MIGRATIONS.find((m) => m.name === "0022_schema_v22")?.sql ?? "").matchAll(
          /CREATE (?:UNIQUE )?(?:INDEX|TABLE) (\w+)/g,
        ),
      ].map((x) => x[1] ?? "");
      expect(sourceNames).toHaveLength(4);
      for (const n of sourceNames)
        expect(new TextEncoder().encode(n).length).toBeLessThanOrEqual(63);
    } finally {
      await close();
    }
  });

  it("refuses a version 21 database, then migrates it to 22, and the old rows keep each value with no owed trip", async () => {
    const { a, close } = await freshSchema();
    try {
      const i0022 = MIGRATIONS.findIndex((m) => m.name === "0022_schema_v22");
      expect(i0022).toBe(21);
      for (const m of MIGRATIONS.slice(0, i0022)) await a.unsafe(m.sql);
      expect(await versionOf(a)).toBe("21");
      // The first adapter call on a database of version 21 throws schema_mismatch.
      await expect(createPostgresAdapter(a).findMany("agentGrant", [])).rejects.toMatchObject({
        name: "StorageError",
        code: "schema_mismatch",
        fields: ["21"],
      });
      await a.unsafe(GRANT_OF_VERSION_21);
      await a.unsafe(RECEIPT_OF_VERSION_21);
      await a.unsafe(CANARY_OF_VERSION_21);
      await a.unsafe(MIGRATIONS[i0022]?.sql ?? "");
      expect(await versionOf(a)).toBe("22");
      // A new adapter reads the version again.
      const db = createPostgresAdapter(a);
      expect(await db.findOne("agentGrant", [{ field: "id", op: "eq", value: "ag_21" }])).toEqual({
        id: "ag_21",
        createdAt: new Date("2026-01-01T00:00:00Z"),
        updatedAt: new Date("2026-01-02T00:00:00Z"),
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
        expiresAt: new Date("2100-01-01T00:00:00Z"),
        endedAt: null,
        endReason: null,
        endedBy: null,
        dpopJkt: "jkt-21",
        unitsTotal: 10,
        unitsLeft: 7,
        perMinute: 5,
        children: 1,
        seq: 1,
        taintedAt: new Date("2026-01-03T00:00:00Z"),
        taintedBy: "read_mail",
        tripDueAt: null,
        tripOwed: null,
      });
      expect(await db.findOne("agentReceipt", [{ field: "id", op: "eq", value: "ar_21" }])).toEqual(
        {
          id: "ar_21",
          createdAt: new Date("2026-01-03T00:00:00Z"),
          updatedAt: new Date("2026-01-03T00:00:00Z"),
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
        },
      );
      expect(await db.findOne("agentCanary", [{ field: "id", op: "eq", value: "ac_21" }])).toEqual({
        id: "ac_21",
        createdAt: new Date("2026-01-01T00:00:00Z"),
        updatedAt: new Date("2026-01-01T00:00:00Z"),
        grantId: "ag_21",
        userId: "u21",
        valueHash: "h-ac21",
        shape: "api-token",
        trippedAt: null,
      });
      expect(await db.findMany("agentApproval", [], { limit: 10 })).toEqual([]);
    } finally {
      await close();
    }
  });

  it("changes no row of an existing table in the 0022 text", () => {
    // The file adds two columns, one index, one table, and its indexes. Only the version row
    // changes. The new columns have no default, so Postgres writes no row for the ALTER.
    const m0022 = MIGRATIONS.find((m) => m.name === "0022_schema_v22");
    // Pin each statement, with the white space made single. A statement that is added, removed,
    // or changed (a default, a quoted name, MERGE, TRUNCATE) fails here.
    const statements = (m0022?.sql ?? "")
      .split(";")
      .map((s) => s.replace(/\s+/g, " ").trim())
      .filter((s) => s !== "");
    expect(statements).toEqual([
      "ALTER TABLE ta_agent_grant ADD COLUMN trip_due_at timestamptz",
      "ALTER TABLE ta_agent_grant ADD COLUMN trip_owed jsonb",
      "CREATE INDEX ix_ta_agent_grant__trip_due_at ON ta_agent_grant (trip_due_at)",
      "CREATE TABLE ta_agent_approval ( id text PRIMARY KEY, created_at timestamptz NOT NULL, updated_at timestamptz NOT NULL, grant_id text NOT NULL, user_id text NOT NULL, client_id text NOT NULL, tool text NOT NULL, summary text, details_hash text NOT NULL, state text NOT NULL, expires_at timestamptz NOT NULL, decided_at timestamptz, notify_due_at timestamptz )",
      "CREATE INDEX ix_ta_agent_approval__grant_id__expires_at ON ta_agent_approval (grant_id, expires_at)",
      "CREATE INDEX ix_ta_agent_approval__user_id__expires_at ON ta_agent_approval (user_id, expires_at)",
      "UPDATE ta_meta SET value = '22' WHERE key = 'schema_version'",
    ]);
  });

  it("builds the shape that core's schema object gives, as authtempo check --schema reads it", async () => {
    const db = await freshDatabase();
    try {
      const live = withoutDefaults(await readPostgresShape(db.sql));
      expect(
        shapeDifferences(live, expectedPostgresShape(), "the shipped files", "the schema"),
      ).toEqual([]);
    } finally {
      await db.close();
    }
  });
});
