import { createAuth, SCHEMA_VERSION } from "@authtempo/core";
import { expect, it } from "vitest";
import { betterAuthSchemaStorage } from "../src/storage/index.js";
import { compatPostgresSteps } from "../src/storage/migration.js";
import { BETTER_AUTH_PG } from "./fixtures.js";
import { freshBetterAuthSchema } from "./pg.js";

// Compat migration 0019 on Postgres (plan 14c). It holds core's DDL of
// version 22: ta_agent_grant gets trip_due_at and trip_owed and the index on
// trip_due_at, and the table ta_agent_approval comes new with the two indexes
// of ruling A22. Each is core's own table in a compat database, so no Better
// Auth table changes. A grant of compat 18 keeps its values and owes no trip
// signal.
it("moves a store of compat 18 with one agent grant to version 22 on Postgres: the grant keeps each value, the approval table has the indexes of ruling A22, and no Better Auth table changes (plan 14c)", async () => {
  const pg = await freshBetterAuthSchema(BETTER_AUTH_PG);
  try {
    const s = betterAuthSchemaStorage({ dialect: "postgres", sql: pg.sql });
    // The steps before 0019: a store of compat 18.
    const steps = compatPostgresSteps(s.names);
    const i0019 = steps.findIndex((step) => step.name === "0019_compat_schema_v22");
    expect(i0019).toBe(18);
    for (const step of steps.slice(0, i0019)) await pg.sql.begin((tx) => tx.unsafe(step.text));
    // A tainted root grant with two receipts, as core 21 writes it.
    await pg.sql.unsafe(
      `INSERT INTO ta_agent_grant (id, created_at, updated_at, root_id, parent_id, path, depth, user_id, client_id, root_client_id, agent_name, purpose, scopes, resource, expires_at, ended_at, end_reason, ended_by, dpop_jkt, units_total, units_left, per_minute, children, seq, tainted_at, tainted_by) VALUES ('ag_21', '2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z', 'ag_21', NULL, 'ag_21/', 1, 'u1', 'cl_x', 'cl_x', 'Mail agent', 'Sort the mail', '["mail:read"]', 'https://api.example.com/mcp', '2026-12-31T00:00:00Z', NULL, NULL, NULL, 'jkt', 100, 40, 10, 0, 2, '2026-12-03T00:00:00Z', 'canary')`,
    );
    /** The columns of each table that is not a ta_ table. */
    const betterAuth = () =>
      pg.sql.unsafe<{ t: string; c: string; d: string; n: string }[]>(
        "SELECT table_name AS t, column_name AS c, data_type AS d, is_nullable AS n FROM information_schema.columns WHERE table_schema = current_schema() AND table_name NOT LIKE 'ta\\_%' ORDER BY table_name, ordinal_position",
      );
    const before = [...(await betterAuth())];
    expect(before.length).toBeGreaterThan(0);
    // Core at schema 22 refuses the store at compat 18 (schema 21) before the migration: each
    // call of core's storage answers schema_mismatch, so no code of version 22 reads a row of
    // version 21 (plan 14c Task 16, hand-off 3).
    expect(SCHEMA_VERSION).toBe(22);
    expect([
      ...(await pg.sql.unsafe<{ key: string; value: string }[]>(
        "SELECT key, value FROM ta_meta ORDER BY key",
      )),
    ]).toEqual([
      { key: "compat_better_auth", value: "18" },
      { key: "schema_version", value: "21" },
    ]);
    const auth = createAuth({
      baseURL: "https://api.example.com",
      secret: "0123456789abcdef0123456789abcdef",
      trustedOrigins: [],
      storage: s.storage,
      limiter: { allow: async () => true },
      mail: { send: async () => {} },
      oauth: {
        resources: ["https://api.example.com/mcp"],
        registration: { cimd: false, dynamic: false },
      },
    });
    const refused = { code: "schema_mismatch" };
    await expect(
      s.storage.findOne("agentGrant", [{ field: "id", op: "eq", value: "ag_21" }]),
    ).rejects.toMatchObject(refused);
    // The tree view of core reads the agent grants of the user: the first read is refused.
    await expect(auth.api.oauth?.grants({ userId: "u1" })).rejects.toMatchObject(refused);
    expect(await s.migrate()).toEqual(["0019_compat_schema_v22"]);
    expect([...(await betterAuth())]).toEqual(before);
    const meta = await pg.sql.unsafe<{ key: string; value: string }[]>(
      "SELECT key, value FROM ta_meta ORDER BY key",
    );
    expect([...meta]).toEqual([
      { key: "compat_better_auth", value: "19" },
      { key: "schema_version", value: "22" },
    ]);
    expect(
      await s.storage.findOne("agentGrant", [{ field: "id", op: "eq", value: "ag_21" }]),
    ).toEqual({
      id: "ag_21",
      createdAt: new Date("2026-12-01T00:00:00Z"),
      updatedAt: new Date("2026-12-02T00:00:00Z"),
      rootId: "ag_21",
      parentId: null,
      path: "ag_21/",
      depth: 1,
      userId: "u1",
      clientId: "cl_x",
      rootClientId: "cl_x",
      agentName: "Mail agent",
      purpose: "Sort the mail",
      scopes: ["mail:read"],
      resource: "https://api.example.com/mcp",
      expiresAt: new Date("2026-12-31T00:00:00Z"),
      endedAt: null,
      endReason: null,
      endedBy: null,
      dpopJkt: "jkt",
      unitsTotal: 100,
      unitsLeft: 40,
      perMinute: 10,
      children: 0,
      seq: 2,
      taintedAt: new Date("2026-12-03T00:00:00Z"),
      taintedBy: "canary",
      tripDueAt: null,
      tripOwed: null,
    });
    // The table exists and is empty.
    expect(await s.storage.findMany("agentApproval", [])).toEqual([]);
    /** The index definitions of one table, without its primary key. */
    const indexes = async (table: string) =>
      [
        ...(await pg.sql.unsafe<{ d: string }[]>(
          "SELECT indexdef AS d FROM pg_indexes WHERE schemaname = current_schema() AND tablename = $1 AND indexname <> $2 ORDER BY indexname",
          [table, `${table}_pkey`],
        )),
      ].map((r) => r.d.replace(/ ON \S+ USING btree /, " ON "));
    expect(await indexes("ta_agent_approval")).toEqual([
      "CREATE INDEX ix_ta_agent_approval__grant_id__expires_at ON (grant_id, expires_at)",
      "CREATE INDEX ix_ta_agent_approval__user_id__expires_at ON (user_id, expires_at)",
    ]);
    expect(await indexes("ta_agent_grant")).toContain(
      "CREATE INDEX ix_ta_agent_grant__trip_due_at ON (trip_due_at)",
    );
    expect(await indexes("ta_agent_grant")).toHaveLength(9);
    // No column of 0019 has a default.
    const defaults = await pg.sql.unsafe<{ c: string }[]>(
      "SELECT column_name AS c FROM information_schema.columns WHERE table_schema = current_schema() AND ((table_name = 'ta_agent_grant' AND column_name IN ('trip_due_at', 'trip_owed')) OR table_name = 'ta_agent_approval') AND column_default IS NOT NULL",
    );
    expect([...defaults]).toEqual([]);
    // No foreign key: a user delete on the Better Auth tables does not cascade to these rows.
    const keys = await pg.sql.unsafe<{ t: string }[]>(
      "SELECT table_name AS t FROM information_schema.table_constraints WHERE table_schema = current_schema() AND constraint_type = 'FOREIGN KEY' AND table_name IN ('ta_agent_grant', 'ta_agent_approval')",
    );
    expect([...keys]).toEqual([]);
  } finally {
    await pg.close();
  }
});
