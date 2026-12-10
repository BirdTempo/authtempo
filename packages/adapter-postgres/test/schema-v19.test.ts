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

const col = (column_name: string, data_type: string, nullable: boolean): Column => ({
  column_name,
  is_nullable: nullable ? "YES" : "NO",
  data_type,
  column_default: null,
});

/** The columns of ta_agent_grant in the field order of the schema. No column has a default. */
const AGENT_GRANT_COLUMNS: Column[] = [
  col("id", "text", false),
  col("created_at", AT, false),
  col("updated_at", AT, false),
  col("root_id", "text", false),
  col("parent_id", "text", true),
  col("path", "text", false),
  col("depth", "integer", false),
  col("user_id", "text", false),
  col("client_id", "text", false),
  col("root_client_id", "text", false),
  col("agent_name", "text", false),
  col("purpose", "text", false),
  col("scopes", "jsonb", false),
  col("resource", "text", false),
  col("expires_at", AT, false),
  col("ended_at", AT, true),
  col("end_reason", "text", true),
  col("ended_by", "text", true),
  col("dpop_jkt", "text", true),
  col("units_total", "integer", true),
  col("units_left", "integer", true),
  col("per_minute", "integer", true),
  col("children", "integer", false),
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

/** A refresh row as a writer of version 18 writes it: only the version 18 columns. */
const REFRESH_OF_VERSION_18 = `INSERT INTO ta_oauth_token (id, created_at, updated_at, token_hash, family_id, user_id, client_id, scopes, resource, expires_at, used_at, parent_id, dpop_jkt) VALUES ('r18', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', 'h-r18', 'f18', 'u1', 'c1', '["openid","offline_access"]', 'https://api.example.com', '2026-03-01T00:00:00Z', NULL, 'r17', 'jkt-r18')`;

/** A consent row as a writer of version 18 writes it, with a scope of the app named delegate. */
const CONSENT_OF_VERSION_18 = `INSERT INTO ta_oauth_consent (id, created_at, updated_at, user_id, client_id, scopes) VALUES ('k18', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', 'u1', 'c1', '["openid","delegate"]')`;

describe("schema version 19 on Postgres (plan 14a)", () => {
  it("makes ta_agent_grant with the unique key on path and the seven indexes on a fresh database", async () => {
    const { a, close } = await freshSchema();
    try {
      for (const m of MIGRATIONS) await a.unsafe(m.sql);
      // The later files move the version on (0020 since plan 16a), so read what 0019 writes.
      expect(MIGRATIONS.find((m) => m.name === "0019_schema_v19")?.sql).toContain(
        "UPDATE ta_meta SET value = '19' WHERE key = 'schema_version'",
      );
      // Plan 14b adds seq, tainted_at, and tainted_by after children. Plan 14c adds trip_due_at
      // and trip_owed after them, and the index on trip_due_at.
      expect((await columnsOf(a, "ta_agent_grant")).slice(0, -5)).toEqual(AGENT_GRANT_COLUMNS);
      expect((await columnsOf(a, "ta_oauth_token")).slice(-1)).toEqual([
        col("grant_id", "text", true),
      ]);
      // Ruling T17-R1: the time of the delegate consent, nullable, with no default and no index.
      expect((await columnsOf(a, "ta_oauth_consent")).slice(-1)).toEqual([
        col("delegate_at", AT, true),
      ]);
      expect(
        (
          await a.unsafe<{ indexname: string }[]>(
            "SELECT indexname FROM pg_indexes WHERE schemaname = current_schema() AND tablename = 'ta_oauth_consent' ORDER BY indexname",
          )
        ).map((r) => r.indexname),
      ).toEqual([
        "ix_ta_oauth_consent__user_id",
        "ta_oauth_consent_pkey",
        "ux_ta_oauth_consent__client_id__user_id",
      ]);
      const indexes = await a.unsafe<{ indexname: string; indexdef: string }[]>(
        "SELECT indexname, indexdef FROM pg_indexes WHERE schemaname = current_schema() AND (tablename = 'ta_agent_grant' OR indexname = 'ix_ta_oauth_token__grant_id') AND indexname <> 'ix_ta_agent_grant__trip_due_at' ORDER BY indexname",
      );
      expect(
        indexes.map(
          (r) => `${r.indexname} ${r.indexdef.replace(/^CREATE (UNIQUE )?INDEX .* USING /, "$1")}`,
        ),
      ).toEqual([
        "ix_ta_agent_grant__client_id__user_id btree (client_id, user_id)",
        "ix_ta_agent_grant__expires_at btree (expires_at)",
        "ix_ta_agent_grant__parent_id btree (parent_id)",
        "ix_ta_agent_grant__root_client_id btree (root_client_id)",
        "ix_ta_agent_grant__root_id btree (root_id)",
        "ix_ta_agent_grant__user_id__id btree (user_id, id)",
        "ix_ta_agent_grant__user_id__root_client_id__depth__expires_at btree (user_id, root_client_id, depth, expires_at)",
        "ix_ta_oauth_token__grant_id btree (grant_id)",
        "ta_agent_grant_pkey UNIQUE btree (id)",
        "ux_ta_agent_grant__path UNIQUE btree (path)",
      ]);
    } finally {
      await close();
    }
  });

  it("migrates a version 18 database to 19, keeps each refresh row, and reads grant_id as null", async () => {
    const { a, close } = await freshSchema();
    try {
      const i0019 = MIGRATIONS.findIndex((m) => m.name === "0019_schema_v19");
      expect(i0019).toBe(18);
      for (const m of MIGRATIONS.slice(0, i0019)) await a.unsafe(m.sql);
      expect(await versionOf(a)).toBe("18");
      await a.unsafe(REFRESH_OF_VERSION_18);
      await a.unsafe(CONSENT_OF_VERSION_18);
      await a.unsafe(MIGRATIONS[i0019]?.sql ?? "");
      expect(await versionOf(a)).toBe("19");
      // The gate asks for the current version, so the later files go on first (0020 since plan 16a,
      // 0021 since plan 14b).
      for (const m of MIGRATIONS.slice(i0019 + 1)) await a.unsafe(m.sql);
      const db = createPostgresAdapter(a);
      expect(await db.findOne("oauthToken", [{ field: "id", op: "eq", value: "r18" }])).toEqual({
        id: "r18",
        createdAt: new Date("2026-01-01T00:00:00Z"),
        updatedAt: new Date("2026-01-02T00:00:00Z"),
        tokenHash: "h-r18",
        familyId: "f18",
        userId: "u1",
        clientId: "c1",
        scopes: ["openid", "offline_access"],
        resource: "https://api.example.com",
        expiresAt: new Date("2026-03-01T00:00:00Z"),
        usedAt: null,
        parentId: "r17",
        dpopJkt: "jkt-r18",
        grantId: null,
      });
      expect(await db.findOne("oauthConsent", [{ field: "id", op: "eq", value: "k18" }])).toEqual({
        id: "k18",
        createdAt: new Date("2026-01-01T00:00:00Z"),
        updatedAt: new Date("2026-01-02T00:00:00Z"),
        userId: "u1",
        clientId: "c1",
        scopes: ["openid", "delegate"],
        delegateAt: null,
      });
      expect(await db.findMany("agentGrant", [], { limit: 10 })).toEqual([]);
    } finally {
      await close();
    }
  });

  it("changes no row of an existing table in the 0019 text", () => {
    // The file adds a column, an index, and a table. Only the version row changes.
    const m0019 = MIGRATIONS.find((m) => m.name === "0019_schema_v19");
    expect(m0019?.sql).toMatch(/ta_agent_grant/);
    expect(m0019?.sql).not.toMatch(/\b(UPDATE|DELETE\s+FROM|INSERT\s+INTO)\s+(?!ta_meta\b)\w+/i);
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
