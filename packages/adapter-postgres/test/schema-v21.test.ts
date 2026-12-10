import type { AgentReceiptRow } from "@authtempo/core";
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
 * The three columns that 0021 adds to ta_agent_grant, after children. seq is NOT NULL with the
 * default 0, so a grant of version 20 reads 0. The taint columns are nullable with no default.
 */
const GRANT_ADDED: Column[] = [
  col("seq", "integer", false, "0"),
  col("tainted_at", AT, true),
  col("tainted_by", "text", true),
];

/** The columns of ta_agent_receipt in the field order of the schema. No column has a default. */
const RECEIPT_COLUMNS: Column[] = [
  col("id", "text", false),
  col("created_at", AT, false),
  col("updated_at", AT, false),
  col("grant_id", "text", false),
  col("seq", "integer", false),
  col("root_id", "text", false),
  col("user_id", "text", false),
  col("client_id", "text", false),
  col("actors", "jsonb", false),
  col("tool", "text", false),
  col("effect", "text", true),
  col("source", "text", true),
  col("units", "integer", false),
  col("details_hash", "text", true),
  col("summary", "text", true),
  col("decision", "text", false),
  col("reason", "text", true),
  col("approval_id", "text", true),
];

/** The columns of ta_agent_canary (ruling C14: userId, no rootId). No column has a default. */
const CANARY_COLUMNS: Column[] = [
  col("id", "text", false),
  col("created_at", AT, false),
  col("updated_at", AT, false),
  col("grant_id", "text", false),
  col("user_id", "text", false),
  col("value_hash", "text", false),
  col("shape", "text", false),
  col("tripped_at", AT, true),
];

const columnsOf = async (a: Sql, table: string): Promise<Column[]> => [
  ...(await a.unsafe<Column[]>(
    "SELECT column_name, is_nullable, data_type, column_default FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 ORDER BY ordinal_position",
    [table],
  )),
];

const versionOf = async (a: Sql) =>
  (await a.unsafe<{ value: string }[]>("SELECT value FROM ta_meta WHERE key = 'schema_version'"))[0]
    ?.value;

/** A grant row as a writer of version 20 writes it: only the version 20 columns. */
const GRANT_OF_VERSION_20 = `INSERT INTO ta_agent_grant (id, created_at, updated_at, root_id, parent_id, path, depth, user_id, client_id, root_client_id, agent_name, purpose, scopes, resource, expires_at, ended_at, end_reason, ended_by, dpop_jkt, units_total, units_left, per_minute, children) VALUES ('ag_20', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', 'ag_20', NULL, 'ag_20/', 1, 'u20', 'c20', 'c20', 'sorter', 'sort mail', '["read"]', 'https://api.example.com/mcp', '2100-01-01T00:00:00Z', NULL, NULL, NULL, 'jkt-20', 10, 7, 5, 1)`;

/** A refresh row of the grant as a writer of version 20 writes it. */
const REFRESH_OF_VERSION_20 = `INSERT INTO ta_oauth_token (id, created_at, updated_at, token_hash, family_id, user_id, client_id, scopes, resource, expires_at, used_at, parent_id, dpop_jkt, grant_id) VALUES ('r20', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', 'h-r20', 'f20', 'u20', 'c20', '["read","offline_access"]', 'https://api.example.com/mcp', '2026-03-01T00:00:00Z', NULL, NULL, 'jkt-20', 'ag_20')`;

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
  createdAt: new Date("2026-01-01T00:00:00Z"),
  updatedAt: new Date("2026-01-01T00:00:00Z"),
});

describe("schema version 21 on Postgres (plan 14b)", () => {
  it("makes both tables with their unique key and indexes, and ta_agent_grant has 26 columns, on a fresh database", async () => {
    const { a, close } = await freshSchema();
    try {
      for (const m of MIGRATIONS) await a.unsafe(m.sql);
      // The later files move the version on (0022 since plan 14c), so read what 0021 writes.
      expect(MIGRATIONS.find((m) => m.name === "0021_schema_v21")?.sql).toContain(
        "UPDATE ta_meta SET value = '21' WHERE key = 'schema_version'",
      );
      // Plan 14c adds trip_due_at and trip_owed after tainted_by.
      const grant = (await columnsOf(a, "ta_agent_grant")).slice(0, -2);
      expect(grant).toHaveLength(26);
      expect(grant.slice(-3)).toEqual(GRANT_ADDED);
      expect(await columnsOf(a, "ta_agent_receipt")).toEqual(RECEIPT_COLUMNS);
      expect(await columnsOf(a, "ta_agent_canary")).toEqual(CANARY_COLUMNS);
      const indexes = await a.unsafe<{ indexname: string; indexdef: string }[]>(
        "SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = current_schema() AND tablename IN ('ta_agent_receipt', 'ta_agent_canary') ORDER BY indexname",
      );
      expect(
        indexes.map(
          (r) => `${r.indexname} ${r.indexdef.replace(/^CREATE (UNIQUE )?INDEX .* USING /, "$1")}`,
        ),
      ).toEqual([
        "ix_ta_agent_canary__grant_id btree (grant_id)",
        "ix_ta_agent_canary__user_id btree (user_id)",
        "ix_ta_agent_receipt__created_at btree (created_at)",
        "ix_ta_agent_receipt__user_id__id btree (user_id, id)",
        "ta_agent_canary_pkey UNIQUE btree (id)",
        "ta_agent_receipt_pkey UNIQUE btree (id)",
        "ux_ta_agent_canary__value_hash UNIQUE btree (value_hash)",
        "ux_ta_agent_receipt__grant_id__seq UNIQUE btree (grant_id, seq)",
      ]);
      // Postgres cuts a live name to 63 bytes, so a live name is never longer. Check the names
      // in the text of 0021: a longer name would be cut, and the live name would differ from MySQL.
      const sourceNames = [
        ...(MIGRATIONS.find((m) => m.name === "0021_schema_v21")?.sql ?? "").matchAll(
          /CREATE (?:UNIQUE )?(?:INDEX|TABLE) (\w+)/g,
        ),
      ].map((x) => x[1] ?? "");
      expect(sourceNames).toHaveLength(8);
      for (const n of sourceNames)
        expect(new TextEncoder().encode(n).length).toBeLessThanOrEqual(63);
      // 0021 adds no index to ta_agent_grant: each read of the new fields reads the row by id.
      // 0022 adds the index on trip_due_at (plan 14c).
      const grantIndexes = await a.unsafe<{ n: number }[]>(
        "SELECT COUNT(*)::int AS n FROM pg_indexes WHERE schemaname = current_schema() AND tablename = 'ta_agent_grant' AND indexname <> 'ix_ta_agent_grant__trip_due_at'",
      );
      expect(grantIndexes[0]?.n).toBe(9);
    } finally {
      await close();
    }
  });

  it("refuses a version 20 database, then migrates it to 21, and the old grant keeps each value with seq 0 and no taint", async () => {
    const { a, close } = await freshSchema();
    try {
      const i0021 = MIGRATIONS.findIndex((m) => m.name === "0021_schema_v21");
      expect(i0021).toBe(20);
      for (const m of MIGRATIONS.slice(0, i0021)) await a.unsafe(m.sql);
      expect(await versionOf(a)).toBe("20");
      // The first adapter call on a database of version 20 throws schema_mismatch.
      await expect(createPostgresAdapter(a).findMany("agentGrant", [])).rejects.toMatchObject({
        name: "StorageError",
        code: "schema_mismatch",
        fields: ["20"],
      });
      await a.unsafe(GRANT_OF_VERSION_20);
      await a.unsafe(REFRESH_OF_VERSION_20);
      await a.unsafe(MIGRATIONS[i0021]?.sql ?? "");
      expect(await versionOf(a)).toBe("21");
      // The gate asks for the current version, so the later files go on first (0022 since plan 14c).
      for (const m of MIGRATIONS.slice(i0021 + 1)) await a.unsafe(m.sql);
      // A new adapter reads the version again.
      const db = createPostgresAdapter(a);
      expect(await db.findOne("agentGrant", [{ field: "id", op: "eq", value: "ag_20" }])).toEqual({
        id: "ag_20",
        createdAt: new Date("2026-01-01T00:00:00Z"),
        updatedAt: new Date("2026-01-02T00:00:00Z"),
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
        expiresAt: new Date("2100-01-01T00:00:00Z"),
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
        createdAt: new Date("2026-01-01T00:00:00Z"),
        updatedAt: new Date("2026-01-02T00:00:00Z"),
        tokenHash: "h-r20",
        familyId: "f20",
        userId: "u20",
        clientId: "c20",
        scopes: ["read", "offline_access"],
        resource: "https://api.example.com/mcp",
        expiresAt: new Date("2026-03-01T00:00:00Z"),
        usedAt: null,
        parentId: null,
        dpopJkt: "jkt-20",
        grantId: "ag_20",
      });
      expect(await db.findMany("agentReceipt", [], { limit: 10 })).toEqual([]);
      expect(await db.findMany("agentCanary", [], { limit: 10 })).toEqual([]);
    } finally {
      await close();
    }
  });

  it("changes no row of an existing table in the 0021 text", () => {
    // The file adds three columns, two tables, and their indexes. Only the version row changes.
    // The default of seq is a constant, so Postgres 11 and later write no row for the ALTER.
    const m0021 = MIGRATIONS.find((m) => m.name === "0021_schema_v21");
    // Pin each statement, with the white space made single. A statement that is added, removed,
    // or changed (a default, a quoted name, MERGE, TRUNCATE) fails here.
    const statements = (m0021?.sql ?? "")
      .split(";")
      .map((s) => s.replace(/\s+/g, " ").trim())
      .filter((s) => s !== "");
    expect(statements).toEqual([
      "ALTER TABLE ta_agent_grant ADD COLUMN seq integer NOT NULL DEFAULT 0",
      "ALTER TABLE ta_agent_grant ADD COLUMN tainted_at timestamptz",
      "ALTER TABLE ta_agent_grant ADD COLUMN tainted_by text",
      "CREATE TABLE ta_agent_receipt ( id text PRIMARY KEY, created_at timestamptz NOT NULL, updated_at timestamptz NOT NULL, grant_id text NOT NULL, seq integer NOT NULL, root_id text NOT NULL, user_id text NOT NULL, client_id text NOT NULL, actors jsonb NOT NULL, tool text NOT NULL, effect text, source text, units integer NOT NULL, details_hash text, summary text, decision text NOT NULL, reason text, approval_id text )",
      "CREATE UNIQUE INDEX ux_ta_agent_receipt__grant_id__seq ON ta_agent_receipt (grant_id, seq)",
      "CREATE INDEX ix_ta_agent_receipt__user_id__id ON ta_agent_receipt (user_id, id)",
      "CREATE INDEX ix_ta_agent_receipt__created_at ON ta_agent_receipt (created_at)",
      "CREATE TABLE ta_agent_canary ( id text PRIMARY KEY, created_at timestamptz NOT NULL, updated_at timestamptz NOT NULL, grant_id text NOT NULL, user_id text NOT NULL, value_hash text NOT NULL, shape text NOT NULL, tripped_at timestamptz )",
      "CREATE UNIQUE INDEX ux_ta_agent_canary__value_hash ON ta_agent_canary (value_hash)",
      "CREATE INDEX ix_ta_agent_canary__grant_id ON ta_agent_canary (grant_id)",
      "CREATE INDEX ix_ta_agent_canary__user_id ON ta_agent_canary (user_id)",
      "UPDATE ta_meta SET value = '21' WHERE key = 'schema_version'",
    ]);
  });

  it("answers unique_violation for a second receipt with the same grant_id and seq", async () => {
    const db = await freshDatabase();
    try {
      const store = createPostgresAdapter(db.sql);
      await store.create("agentReceipt", receipt("ar_1", 1));
      const twin = await store.create("agentReceipt", receipt("ar_2", 1)).catch((e: unknown) => e);
      expect(twin).toMatchObject({
        name: "StorageError",
        code: "unique_violation",
        model: "agentReceipt",
        fields: ["grantId", "seq"],
      });
      // The next number of the same grant goes in.
      await store.create("agentReceipt", receipt("ar_3", 2));
      expect(
        (await store.findMany("agentReceipt", [], { limit: 10 })).map((r) => [r.id, r.seq]),
      ).toEqual(
        expect.arrayContaining([
          ["ar_1", 1],
          ["ar_3", 2],
        ]),
      );
      expect(await store.findMany("agentReceipt", [], { limit: 10 })).toHaveLength(2);
    } finally {
      await db.close();
    }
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
