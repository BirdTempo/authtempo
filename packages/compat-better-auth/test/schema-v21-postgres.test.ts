import { expect, it } from "vitest";
import { betterAuthSchemaStorage } from "../src/storage/index.js";
import { compatPostgresSteps } from "../src/storage/migration.js";
import { BETTER_AUTH_PG } from "./fixtures.js";
import { freshBetterAuthSchema } from "./pg.js";

// Compat migration 0018 on Postgres (plan 14b). It holds core's DDL of
// version 21: ta_agent_grant gets seq, tainted_at, and tainted_by, and the
// tables ta_agent_receipt and ta_agent_canary come new. Each is core's own
// table in a compat database, so no Better Auth table changes. A grant of
// compat 17 keeps its values, reads seq 0, and reads no taint.
it("moves a store of compat 17 with one agent grant to version 21 on Postgres: the grant has seq 0, both tables exist, and no Better Auth table changes (plan 14b)", async () => {
  const pg = await freshBetterAuthSchema(BETTER_AUTH_PG);
  try {
    const s = betterAuthSchemaStorage({ dialect: "postgres", sql: pg.sql });
    // The steps before 0018: a store of compat 17.
    const steps = compatPostgresSteps(s.names);
    const i0018 = steps.findIndex((step) => step.name === "0018_compat_schema_v21");
    expect(i0018).toBe(17);
    for (const step of steps.slice(0, i0018)) await pg.sql.begin((tx) => tx.unsafe(step.text));
    // A root grant as core 20 writes it.
    await pg.sql.unsafe(
      `INSERT INTO ta_agent_grant (id, created_at, updated_at, root_id, parent_id, path, depth, user_id, client_id, root_client_id, agent_name, purpose, scopes, resource, expires_at, ended_at, end_reason, ended_by, dpop_jkt, units_total, units_left, per_minute, children) VALUES ('ag_20', '2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z', 'ag_20', NULL, 'ag_20/', 1, 'u1', 'cl_x', 'cl_x', 'Mail agent', 'Sort the mail', '["mail:read"]', 'https://api.example.com/mcp', '2026-12-31T00:00:00Z', NULL, NULL, NULL, 'jkt', 100, 40, 10, 0)`,
    );
    /** The columns of each table that is not a ta_ table. */
    const betterAuth = () =>
      pg.sql.unsafe<{ t: string; c: string; d: string; n: string }[]>(
        "SELECT table_name AS t, column_name AS c, data_type AS d, is_nullable AS n FROM information_schema.columns WHERE table_schema = current_schema() AND table_name NOT LIKE 'ta\\_%' ORDER BY table_name, ordinal_position",
      );
    const before = [...(await betterAuth())];
    expect(before.length).toBeGreaterThan(0);
    // The runner applies 0018, then 0019 of plan 14c, which names ta_ tables only.
    expect(await s.migrate()).toEqual(["0018_compat_schema_v21", "0019_compat_schema_v22"]);
    expect([...(await betterAuth())]).toEqual(before);
    const meta = await pg.sql.unsafe<{ key: string; value: string }[]>(
      "SELECT key, value FROM ta_meta ORDER BY key",
    );
    expect([...meta]).toEqual([
      { key: "compat_better_auth", value: "19" },
      { key: "schema_version", value: "22" },
    ]);
    expect(
      await s.storage.findOne("agentGrant", [{ field: "id", op: "eq", value: "ag_20" }]),
    ).toEqual({
      id: "ag_20",
      createdAt: new Date("2026-12-01T00:00:00Z"),
      updatedAt: new Date("2026-12-02T00:00:00Z"),
      rootId: "ag_20",
      parentId: null,
      path: "ag_20/",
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
      seq: 0,
      taintedAt: null,
      taintedBy: null,
      // 0019 (plan 14c): a grant of compat 17 owes no trip signal.
      tripDueAt: null,
      tripOwed: null,
    });
    // Both tables exist and are empty.
    expect(await s.storage.findMany("agentReceipt", [])).toEqual([]);
    expect(await s.storage.findMany("agentCanary", [])).toEqual([]);
    // No foreign key: a user delete on the Better Auth tables does not cascade to these rows.
    const keys = await pg.sql.unsafe<{ t: string }[]>(
      "SELECT table_name AS t FROM information_schema.table_constraints WHERE table_schema = current_schema() AND constraint_type = 'FOREIGN KEY' AND table_name IN ('ta_agent_grant', 'ta_agent_receipt', 'ta_agent_canary')",
    );
    expect([...keys]).toEqual([]);
  } finally {
    await pg.close();
  }
});
