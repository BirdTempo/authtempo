import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { createD1Adapter } from "../src/index.js";

// The index of ta_agent_grant on root_client_id alone (plan 14a Task 1b, ruling T10-R2). The
// client delete, a fixed end of the grants of a client, and the idle client sweep read by
// root_client_id with no user_id. The index on (user_id, root_client_id) cannot serve that
// read, so without this index each read scans the table. The file holds no user delete pin.

/** A view of `db` that keeps the SQL and the values of each statement that runs. */
function capturing(db: D1Database) {
  const seen: { sql: string; values: unknown[] }[] = [];
  const wrap = (s: D1PreparedStatement, sql: string, values: unknown[]): D1PreparedStatement =>
    new Proxy(s, {
      get(target, key) {
        if (key === "bind")
          return (...next: unknown[]) => wrap(target.bind(...next), sql, [...values, ...next]);
        if (key === "run" || key === "all" || key === "first" || key === "raw")
          return (...args: unknown[]) => {
            seen.push({ sql, values });
            return (target[key] as (...a: unknown[]) => unknown).apply(target, args);
          };
        const value = Reflect.get(target, key);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
  const view = new Proxy(db, {
    get(target, key) {
      if (key === "prepare") return (sql: string) => wrap(target.prepare(sql), sql, []);
      const value = Reflect.get(target, key);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  return { db: view as D1Database, seen };
}

describe("the index of ta_agent_grant on root_client_id (plan 14a)", () => {
  it("a read by root_client_id alone uses the index on root_client_id", async () => {
    const { db, seen } = capturing(env.DB);
    await createD1Adapter(db).findMany(
      "agentGrant",
      [{ field: "rootClientId", op: "eq", value: "cl_root" }],
      { limit: 10 },
    );
    const read = seen.find((s) => /\bFROM ta_agent_grant\b/.test(s.sql));
    if (read === undefined) throw new Error("no read of ta_agent_grant");
    expect(read.sql).toMatch(/WHERE root_client_id = \?/);
    const plan = await env.DB.prepare(`EXPLAIN QUERY PLAN ${read.sql}`)
      .bind(...read.values)
      .all<{ detail: string }>();
    expect(plan.results.map((r) => r.detail).join("; ")).toMatch(
      /SEARCH ta_agent_grant USING INDEX ix_ta_agent_grant__root_client_id \(root_client_id=\?\)/,
    );
  });

  it("the update of the fixed end of a client (rootClientId eq, endedAt eq null) uses the index (CR25)", async () => {
    // The `where` of `endTreesOfClient` in core (plan 14a Task 10, rulings T10-R1 and T10-R6).
    const { db, seen } = capturing(env.DB);
    const at = new Date("2026-11-27T10:00:00.000Z");
    await createD1Adapter(db).update(
      "agentGrant",
      [
        { field: "rootClientId", op: "eq", value: "cl_root" },
        { field: "endedAt", op: "eq", value: null },
      ],
      { endedAt: at, endReason: "operator", endedBy: null, updatedAt: at },
    );
    const write = seen.find((s) => /^UPDATE ta_agent_grant\b/.test(s.sql));
    if (write === undefined) throw new Error("no update of ta_agent_grant");
    expect(write.sql).toMatch(/WHERE root_client_id = \?/);
    const plan = await env.DB.prepare(`EXPLAIN QUERY PLAN ${write.sql}`)
      .bind(...write.values)
      .all<{ detail: string }>();
    expect(plan.results.map((r) => r.detail).join("; ")).toMatch(
      /SEARCH ta_agent_grant USING INDEX ix_ta_agent_grant__root_client_id \(root_client_id=\?\)/,
    );
  });
});
