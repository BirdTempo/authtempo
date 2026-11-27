import { env } from "cloudflare:test";
import { createAuth } from "@authtempo/core";
import { TABLES } from "@authtempo/core/sql";
import { beforeEach, describe, expect, it } from "vitest";
import { createD1Adapter } from "../src/index.js";

// The queries of the agent grant step of the sweep on D1 (plan 14a Task 13, finding M3 of the
// review). D1 Free allows 50 queries per invocation (D1 limits page updated 21 April 2026,
// read 2026-11-27). The core guard trusts `AGENT_SWEEP_CALLS` (3). This file pins the step:
// 1 query while no grant is old, 3 with a page of old grants and refresh rows. The view
// refuses query 51, as D1 Free does. The file holds no user delete pin.

const BASE = "https://api.example.com";
const RAW = Symbol("raw");
const DAY = 86_400_000;
const NOW = new Date("2026-11-27T00:00:00.000Z");

/** A view of `db` that counts each statement and keeps its SQL. Query 51 throws. */
function counting(db: D1Database) {
  const count = { queries: 0, sql: [] as string[] };
  const tick = (sql: string[]) => {
    if (count.queries + sql.length > 50)
      throw new Error("Too many API requests by single worker invocation.");
    count.queries += sql.length;
    count.sql.push(...sql);
  };
  const wrap = (s: D1PreparedStatement, sql: string): D1PreparedStatement =>
    new Proxy(s, {
      get(target, key) {
        if (key === RAW) return target;
        if (key === "bind") return (...values: unknown[]) => wrap(target.bind(...values), sql);
        if (key === "run" || key === "all" || key === "first" || key === "raw")
          return (...args: unknown[]) => {
            tick([sql]);
            return (target[key] as (...a: unknown[]) => unknown).apply(target, args);
          };
        const value = Reflect.get(target, key);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
  const counted = new Proxy(db, {
    get(target, key) {
      if (key === "prepare") return (sql: string) => wrap(target.prepare(sql), sql);
      if (key === "batch")
        return (statements: D1PreparedStatement[]) => {
          tick(statements.map(() => "(batch)"));
          return target.batch(
            statements.map((s) => (s as unknown as Record<symbol, D1PreparedStatement>)[RAW] ?? s),
          );
        };
      const value = Reflect.get(target, key);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  return { db: counted as D1Database, count };
}

function engine(db: D1Database, agents: boolean) {
  return createAuth({
    baseURL: BASE,
    secret: "0123456789abcdef0123456789abcdef",
    trustedOrigins: [],
    storage: createD1Adapter(db),
    clock: { now: () => NOW },
    limiter: { allow: async () => true },
    mail: { send: async () => {} },
    oauth: { resources: [`${BASE}/mcp`], scopes: { read: "Read" }, registration: { cimd: false } },
    ...(agents ? {} : { agents: false }),
  });
}

/** One sweep in its own invocation: its queries, the SQL of the step, and its counts. */
async function sweep(agents: boolean) {
  const { db, count } = counting(env.DB);
  const swept = await engine(db, agents).api.sweepExpired();
  const step = count.sql.filter((s) => /ta_agent_grant|grant_id IN/.test(s));
  return { queries: count.queries, step, swept };
}

/** A root and its child that expired 31 days ago, the child with a refresh row. */
async function seedTree(id: string) {
  const store = createD1Adapter(env.DB);
  const expiresAt = new Date(NOW.getTime() - 31 * DAY);
  const base = {
    userId: "u1",
    clientId: "cl_C",
    rootClientId: "cl_C",
    agentName: "sorter",
    purpose: "sort mail",
    scopes: ["read"],
    resource: `${BASE}/mcp`,
    expiresAt,
    endedAt: null,
    endReason: null,
    endedBy: null,
    dpopJkt: null,
    unitsTotal: null,
    unitsLeft: null,
    perMinute: null,
    createdAt: new Date(expiresAt.getTime() - DAY),
    updatedAt: new Date(expiresAt.getTime() - DAY),
  };
  await store.create("agentGrant", {
    ...base,
    id,
    rootId: id,
    parentId: null,
    path: `${id}/`,
    depth: 1,
    children: 1,
  });
  await store.create("agentGrant", {
    ...base,
    id: `${id}_c`,
    rootId: id,
    parentId: id,
    path: `${id}/${id}_c/`,
    depth: 2,
    children: 0,
  });
  await store.create("oauthToken", {
    id: `rt_${id}`,
    tokenHash: `r-${id}`,
    familyId: `f-${id}`,
    userId: "u1",
    clientId: "cl_C",
    scopes: ["offline_access"],
    resource: `${BASE}/mcp`,
    expiresAt,
    usedAt: null,
    parentId: null,
    dpopJkt: null,
    grantId: `${id}_c`,
    createdAt: base.createdAt,
    updatedAt: base.createdAt,
  });
}

/** The queries of each sweep, the live held rows after it, and the clients it deleted, for the idle client of 80 held subtrees. */
const MEASURED_HELD: [number, number, number][] = [
  [23, 80, 0],
  [19, 80, 0],
];

async function rows(table: string): Promise<number> {
  const r = await env.DB.prepare(`SELECT count(*) AS n FROM ${table}`).first<{ n: number }>();
  return r?.n ?? 0;
}

describe("the agent grant step of the sweep on D1 (plan 14a Task 13)", () => {
  beforeEach(async () => {
    await env.DB.batch(Object.values(TABLES).map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
  });

  it("an idle step sends 1 query, the read by expiresAt; agents off sends none", async () => {
    const off = await sweep(false);
    const on = await sweep(true);
    expect(off.step).toEqual([]);
    expect(on.step).toHaveLength(1);
    expect(on.step[0]).toMatch(
      /FROM ta_agent_grant WHERE expires_at < \? ORDER BY expires_at ASC, depth DESC LIMIT \?$/,
    );
    expect(on.queries - off.queries).toBe(1);
    expect(on.swept).toMatchObject({ agentGrants: 0, agentGrantsLeft: false });
  });

  it("a page of old grants with refresh rows sends 3 queries: the read and the two deletes", async () => {
    for (const id of ["ag_a", "ag_b", "ag_c"]) await seedTree(id);
    expect(await rows("ta_agent_grant")).toBe(6);
    const on = await sweep(true);
    expect(on.step).toHaveLength(3);
    expect(on.step[1]).toMatch(/^DELETE FROM ta_oauth_token WHERE grant_id IN /);
    expect(on.step[2]).toMatch(/^DELETE FROM ta_agent_grant WHERE id IN /);
    expect(on.swept).toMatchObject({ agentGrants: 6, agentGrantsLeft: false });
    expect(on.queries).toBeLessThanOrEqual(50);
    expect(await rows("ta_agent_grant")).toBe(0);
    expect(await rows("ta_oauth_token")).toBe(0);
    // The same sweep with the grants gone: the difference is the work of a full step.
    const idle = await sweep(true);
    expect(on.queries - idle.queries).toBe(2);
  });

  it("T10-R6: a whole sweep with an idle client that holds 80 subtrees stays inside 50 queries, and keeps the client when its end does not fit", async () => {
    // Plan 14a Task 10 (ruling T10-R6, review M-N1). The worst case of the idle client step:
    // a client with live held rows. The client step of a whole sweep gets 50 - 24 = 26 calls
    // (the shares of the links and the outbox), and the steps before it take 19. So after its
    // reads no room for the end is left: the step keeps the client (1 update), and no grant
    // changes. After 90 days its grants have run out, and the plain delete takes it.
    const made = await engine(env.DB, true).api.oauth?.clients.create({
      name: "Idle agent",
      authMethod: "none",
      redirectUris: ["https://client.example.com/cb"],
    });
    if (!made?.ok) throw new Error("the client create failed");
    const id = made.value.client.id;
    const store = createD1Adapter(env.DB);
    // A client of the register route: the sweep keeps each client of kind `api`.
    await store.update("oauthClient", [{ field: "id", op: "eq", value: id }], {
      kind: "registered",
      lastSeenAt: new Date(NOW.getTime() - 91 * DAY),
    });
    const grant = (gid: string, parent: string | null, clientId: string) =>
      store.create("agentGrant", {
        id: gid,
        rootId: parent ?? gid,
        parentId: parent,
        path: parent === null ? `${gid}/` : `${parent}/${gid}/`,
        depth: parent === null ? 1 : 2,
        userId: "u1",
        clientId,
        rootClientId: "cl_D",
        agentName: "sorter",
        purpose: "sort mail",
        scopes: ["read"],
        resource: `${BASE}/mcp`,
        expiresAt: new Date(NOW.getTime() + DAY),
        endedAt: null,
        endReason: null,
        endedBy: null,
        dpopJkt: null,
        unitsTotal: null,
        unitsLeft: null,
        perMinute: null,
        children: 0,
        createdAt: NOW,
        updatedAt: NOW,
      });
    await grant("ag_D", null, "cl_D");
    for (let i = 0; i < 80; i++) await grant(`ag_H${String(i).padStart(3, "0")}`, "ag_D", id);
    const live = async () =>
      (
        await env.DB.prepare(
          "SELECT count(*) AS n FROM ta_agent_grant WHERE client_id = ? AND ended_at IS NULL",
        )
          .bind(id)
          .first<{ n: number }>()
      )?.n ?? 0;
    const sweeps: [number, number, number][] = [];
    for (let i = 0; i < 2; i++) {
      const s = await sweep(true);
      sweeps.push([s.queries, await live(), s.swept.oauthClients]);
    }
    for (const [queries] of sweeps) expect(queries).toBeLessThanOrEqual(50);
    // Measured 2026-11-27 on the binding: the queries, the live held rows, and the clients
    // deleted. The first sweep sends 3 reads for the client (the grant read by clientId finds a
    // row, so the read by rootClientId does not run) and the keep; the second finds no idle client.
    expect(sweeps).toEqual(MEASURED_HELD);
    const [row] = await store.findMany("oauthClient", [{ field: "id", op: "eq", value: id }]);
    expect(row?.lastSeenAt).toEqual(NOW);
  });

  it("the read uses the index on expires_at, and a temp B-tree for the depth tie", async () => {
    // Plan 14a Task 15 (parked minor P5). The plan of the binding, read 2026-11-28: the index
    // gives the rows in `expires_at` order. SQLite sorts the rows of each `expires_at` value by
    // `depth` in a temp B-tree. Past the page limit it reads only the rest of the last group.
    const on = await sweep(true);
    const [read] = on.step;
    if (read === undefined) throw new Error("no read");
    const plan = await env.DB.prepare(`EXPLAIN QUERY PLAN ${read}`)
      .bind(NOW.getTime(), 100)
      .all<{ detail: string }>();
    expect(plan.results.map((r) => r.detail)).toEqual([
      "SEARCH ta_agent_grant USING INDEX ix_ta_agent_grant__expires_at (expires_at<?)",
      "USE TEMP B-TREE FOR LAST TERM OF ORDER BY",
    ]);
  });
});
