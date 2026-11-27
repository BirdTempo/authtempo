import { env } from "cloudflare:test";
import type { FindManyOptions } from "@authtempo/core";
import { describe, expect, it } from "vitest";
import { createD1Adapter } from "../src/index.js";

// The index of ta_agent_grant on root_client_id alone (plan 14a Task 1b, ruling T10-R2). The
// client delete, a fixed end of the grants of a client, and the idle client sweep read by
// root_client_id with no user_id. The index on (user_id, root_client_id) cannot serve that
// read, so without this index each read scans the table. Task 1c (rulings T15-R4 and T11-R2)
// adds the query plans of the two indexes that start with user_id. The file holds no user
// delete pin: its user delete row reads a plan, not a statement count.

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

/** The plan text of the first read of ta_agent_grant that `read` sends through the adapter. */
async function planOf(read: (db: D1Database) => Promise<unknown>): Promise<string> {
  const { db, seen } = capturing(env.DB);
  await read(db);
  const first = seen.find((s) => /\bFROM ta_agent_grant\b/.test(s.sql));
  if (first === undefined) throw new Error("no read of ta_agent_grant");
  const plan = await env.DB.prepare(`EXPLAIN QUERY PLAN ${first.sql}`)
    .bind(...first.values)
    .all<{ detail: string }>();
  return plan.results.map((r) => r.detail).join("; ");
}

const USER_INDEX = "ix_ta_agent_grant__user_id__root_client_id__depth__expires_at";

describe("the index of ta_agent_grant on the live roots of a user (plan 14a, ruling T15-R4)", () => {
  it("the live root count of agent-delegate.ts searches the index with each of its four columns", async () => {
    // The where and the limit of liveRoots: AGENT_ROOTS_MAX (100) plus one. endedAt is a filter
    // after the index, so the read takes the roots that are not expired.
    const plan = await planOf((db) =>
      createD1Adapter(db).findMany(
        "agentGrant",
        [
          { field: "userId", op: "eq", value: "u1" },
          { field: "rootClientId", op: "eq", value: "cl_root" },
          { field: "depth", op: "eq", value: 1 },
          { field: "endedAt", op: "eq", value: null },
          { field: "expiresAt", op: "gt", value: new Date(1000) },
        ],
        { limit: 101 },
      ),
    );
    expect(plan).toBe(
      `SEARCH ta_agent_grant USING INDEX ${USER_INDEX} (user_id=? AND root_client_id=? AND depth=? AND expires_at>?)`,
    );
  });

  it("a read by user_id searches an index on user_id; with root_client_id, it searches that index", async () => {
    // With no order, either index of user_id serves the read. Since ruling T11-R2 the planner
    // takes the index on user_id and id.
    expect(
      await planOf((db) =>
        createD1Adapter(db).findMany("agentGrant", [{ field: "userId", op: "eq", value: "u1" }], {
          limit: 10,
        }),
      ),
    ).toMatch(
      /^SEARCH ta_agent_grant USING INDEX ix_ta_agent_grant__user_id__(id|root_client_id__depth__expires_at) \(user_id=\?\)$/,
    );
    expect(
      await planOf((db) =>
        createD1Adapter(db).findMany(
          "agentGrant",
          [
            { field: "userId", op: "eq", value: "u1" },
            { field: "rootClientId", op: "eq", value: "cl_root" },
          ],
          { limit: 10 },
        ),
      ),
    ).toBe(`SEARCH ta_agent_grant USING INDEX ${USER_INDEX} (user_id=? AND root_client_id=?)`);
  });
});

/** The SQL and the plan text of the first read of ta_agent_grant that `read` sends. */
async function sqlAndPlanOf(read: (db: D1Database) => Promise<unknown>) {
  const { db, seen } = capturing(env.DB);
  await read(db);
  const first = seen.find((s) => /\bta_agent_grant\b/.test(s.sql));
  if (first === undefined) throw new Error("no statement of ta_agent_grant");
  const plan = await env.DB.prepare(`EXPLAIN QUERY PLAN ${first.sql}`)
    .bind(...first.values)
    .all<{ detail: string }>();
  return { sql: first.sql, plan: plan.results.map((r) => r.detail).join("; ") };
}

const NEWEST: FindManyOptions<"agentGrant"> = {
  sort: [{ field: "id", dir: "desc", notNull: true }],
  limit: 201,
};

describe("the index of ta_agent_grant on user_id and id (plan 14a, ruling T11-R2)", () => {
  it("the tree view read of a user, newest id first, searches the index with no sort step", async () => {
    // The form of GET /oauth/grants (plan 14a Task 11): 201 rows, by id descending.
    const r = await sqlAndPlanOf((db) =>
      createD1Adapter(db).findMany(
        "agentGrant",
        [{ field: "userId", op: "eq", value: "u1" }],
        NEWEST,
      ),
    );
    expect(r.sql).toMatch(/WHERE user_id = \? ORDER BY id DESC LIMIT \?$/);
    expect(r.plan).toBe(
      "SEARCH ta_agent_grant USING INDEX ix_ta_agent_grant__user_id__id (user_id=?)",
    );
  });

  it("the tree view read with root_client_id IN two clients searches the same index with no sort step", async () => {
    const r = await sqlAndPlanOf((db) =>
      createD1Adapter(db).findMany(
        "agentGrant",
        [
          { field: "userId", op: "eq", value: "u1" },
          { field: "rootClientId", op: "in", value: ["cl_a", "cl_b"] },
        ],
        NEWEST,
      ),
    );
    expect(r.sql).toMatch(/WHERE user_id = \? AND root_client_id IN \(\?, \?\) ORDER BY id DESC/);
    expect(r.plan).toBe(
      "SEARCH ta_agent_grant USING INDEX ix_ta_agent_grant__user_id__id (user_id=?)",
    );
  });

  it("the delete of the rows of a user (the user delete) searches an index on user_id", async () => {
    const r = await sqlAndPlanOf((db) =>
      createD1Adapter(db).delete("agentGrant", [{ field: "userId", op: "eq", value: "u1" }]),
    );
    expect(r.sql).toMatch(/^DELETE FROM ta_agent_grant WHERE user_id = \?/);
    expect(r.plan).toMatch(
      /^SEARCH ta_agent_grant USING (COVERING )?INDEX ix_ta_agent_grant__user_id__\w+ \(user_id=\?\)$/,
    );
  });
});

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
