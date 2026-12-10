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

/** The indexes of `table` as `name (columns)`, in name order. */
async function indexes(db: D1Database, table: string): Promise<string[]> {
  const list = (await db.prepare(`PRAGMA index_list(${table})`).all<{ name: string }>()).results
    .map((r) => r.name)
    .filter((n) => !n.startsWith("sqlite_"))
    .sort();
  const out: string[] = [];
  for (const name of list) {
    const cols = (await db.prepare(`PRAGMA index_info(${name})`).all<{ name: string }>()).results;
    out.push(`${name} (${cols.map((c) => c.name).join(", ")})`);
  }
  return out;
}

const version = (db: D1Database) =>
  db.prepare("SELECT value FROM ta_meta WHERE key = 'schema_version'").first("value");

const col = (name: string, type: string, notnull: 0 | 1): Column => ({
  name,
  type,
  notnull,
  dflt_value: null,
});

/** The columns of ta_agent_grant in the field order of the schema. No column has a default. */
const AGENT_GRANT_COLUMNS: Column[] = [
  col("id", "TEXT", 1),
  col("created_at", "INTEGER", 1),
  col("updated_at", "INTEGER", 1),
  col("root_id", "TEXT", 1),
  col("parent_id", "TEXT", 0),
  col("path", "TEXT", 1),
  col("depth", "INTEGER", 1),
  col("user_id", "TEXT", 1),
  col("client_id", "TEXT", 1),
  col("root_client_id", "TEXT", 1),
  col("agent_name", "TEXT", 1),
  col("purpose", "TEXT", 1),
  col("scopes", "TEXT", 1),
  col("resource", "TEXT", 1),
  col("expires_at", "INTEGER", 1),
  col("ended_at", "INTEGER", 0),
  col("end_reason", "TEXT", 0),
  col("ended_by", "TEXT", 0),
  col("dpop_jkt", "TEXT", 0),
  col("units_total", "INTEGER", 0),
  col("units_left", "INTEGER", 0),
  col("per_minute", "INTEGER", 0),
  col("children", "INTEGER", 1),
];

/** The unique key on path and the seven indexes, with the names of core's DDL. */
const AGENT_GRANT_INDEXES = [
  "ix_ta_agent_grant__client_id__user_id (client_id, user_id)",
  "ix_ta_agent_grant__expires_at (expires_at)",
  "ix_ta_agent_grant__parent_id (parent_id)",
  "ix_ta_agent_grant__root_client_id (root_client_id)",
  "ix_ta_agent_grant__root_id (root_id)",
  "ix_ta_agent_grant__user_id__id (user_id, id)",
  "ix_ta_agent_grant__user_id__root_client_id__depth__expires_at (user_id, root_client_id, depth, expires_at)",
  "ux_ta_agent_grant__path (path)",
];

/** A refresh row as a Worker of version 18 writes it: only the version 18 columns. */
const REFRESH_OF_VERSION_18 =
  "INSERT INTO ta_oauth_token (id, created_at, updated_at, token_hash, family_id, user_id, client_id, scopes, resource, expires_at, used_at, parent_id, dpop_jkt) VALUES ('r18', 1, 2, 'h-r18', 'f18', 'u1', 'c1', '[\"openid\",\"offline_access\"]', 'https://api.example.com', 5000, NULL, 'r17', 'jkt-r18')";

/** A consent row as a Worker of version 18 writes it, with a scope of the app named delegate. */
const CONSENT_OF_VERSION_18 =
  "INSERT INTO ta_oauth_consent (id, created_at, updated_at, user_id, client_id, scopes) VALUES ('k18', 1, 2, 'u1', 'c1', '[\"openid\",\"delegate\"]')";

describe("schema version 19 on D1 (plan 14a)", () => {
  it("makes ta_agent_grant with the unique key on path and the seven indexes on a fresh database", async () => {
    // test/setup.ts applies every shipped file to env.DB. The 0019 file writes version 19
    // (plan 16a moves the version on to 20).
    const m0019 = env.TEST_MIGRATIONS.find((m) => m.name.startsWith("0019_"));
    expect(
      m0019?.queries.some((q) =>
        q.includes("UPDATE ta_meta SET value = '19' WHERE key = 'schema_version'"),
      ),
    ).toBe(true);
    // Plan 14b adds seq, tainted_at, and tainted_by after children. Plan 14c adds trip_due_at
    // and trip_owed after them, and the index on trip_due_at.
    expect((await columns(env.DB, "ta_agent_grant")).slice(0, -5)).toEqual(AGENT_GRANT_COLUMNS);
    expect(
      (await indexes(env.DB, "ta_agent_grant")).filter((i) => !i.includes("trip_due_at")),
    ).toEqual(AGENT_GRANT_INDEXES);
    expect((await columns(env.DB, "ta_oauth_token")).slice(-1)).toEqual([
      col("grant_id", "TEXT", 0),
    ]);
    expect(await indexes(env.DB, "ta_oauth_token")).toContain(
      "ix_ta_oauth_token__grant_id (grant_id)",
    );
    // Ruling T17-R1: the time of the delegate consent, nullable, with no default and no index.
    expect((await columns(env.DB, "ta_oauth_consent")).slice(-1)).toEqual([
      col("delegate_at", "INTEGER", 0),
    ]);
    expect(await indexes(env.DB, "ta_oauth_consent")).toEqual([
      "ix_ta_oauth_consent__user_id (user_id)",
      "ux_ta_oauth_consent__client_id__user_id (client_id, user_id)",
    ]);
  });

  it("migrates a version 18 database to 19, keeps each refresh row, and reads grant_id as null", async () => {
    // The row goes in between the files, as a Worker of version 18 writes it.
    const i0019 = env.TEST_MIGRATIONS.findIndex((m) => m.name.startsWith("0019_"));
    expect(i0019).toBe(18);
    await applyD1Migrations(env.STAGED, env.TEST_MIGRATIONS.slice(0, i0019));
    expect(await version(env.STAGED)).toBe("18");
    await env.STAGED.prepare(REFRESH_OF_VERSION_18).run();
    await env.STAGED.prepare(CONSENT_OF_VERSION_18).run();
    await applyD1Migrations(env.STAGED, env.TEST_MIGRATIONS.slice(0, i0019 + 1));
    expect(await version(env.STAGED)).toBe("19");
    // The gate asks for the current version, so the later files go on first (0020 since plan 16a,
    // 0021 since plan 14b).
    await applyD1Migrations(env.STAGED, env.TEST_MIGRATIONS);
    const db = createD1Adapter(env.STAGED);
    expect(await db.findOne("oauthToken", [{ field: "id", op: "eq", value: "r18" }])).toEqual({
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
    expect(await db.findOne("oauthConsent", [{ field: "id", op: "eq", value: "k18" }])).toEqual({
      id: "k18",
      createdAt: new Date(1),
      updatedAt: new Date(2),
      userId: "u1",
      clientId: "c1",
      scopes: ["openid", "delegate"],
      delegateAt: null,
    });
    expect(await db.findMany("agentGrant", [], { limit: 10 })).toEqual([]);
  });

  it("changes no row of an existing table in the 0019 text", () => {
    // The file adds a column, an index, and a table. Only the version row changes.
    const m0019 = env.TEST_MIGRATIONS.find((m) => m.name.startsWith("0019_"));
    expect(m0019?.queries.length).toBeGreaterThan(0);
    const writes = (m0019?.queries ?? []).filter((q) =>
      /\b(UPDATE|DELETE\s+FROM|INSERT\s+INTO)\s+(?!ta_meta\b)\w+/i.test(q),
    );
    expect(writes).toEqual([]);
  });

  it("builds the shape that core's schema object gives, as authtempo check --schema reads it", async () => {
    const live = parseD1Shape(
      (await env.DB.prepare(D1_SHAPE_SQL.columns).all()).results,
      (await env.DB.prepare(D1_SHAPE_SQL.indexes).all()).results,
    );
    expect(
      shapeDifferences(withoutDefaults(live), expectedD1Shape(), "the shipped files", "the schema"),
    ).toEqual([]);
  });
});
