import { env } from "cloudflare:test";
import { createAuth } from "@authtempo/core";
import { TABLES } from "@authtempo/core/sql";
import { beforeEach, describe, expect, it } from "vitest";
import { createD1Adapter } from "../src/index.js";
import { countingD1 } from "./d1-counter.js";

// The queries of the agent grant step of the sweep on D1 (plan 14a Task 13, finding M3 of the
// review). D1 Free allows 50 queries per invocation (D1 limits page updated 21 April 2026,
// read 2026-11-27). The core guard trusts `AGENT_SWEEP_CALLS` (3). This file pins the step:
// 1 query while no grant is old, 3 with a page of old grants and refresh rows. The view
// refuses query 51, as D1 Free does. The file holds no user delete pin. Ruling O-R7 (measured
// 2026-11-29): the step of the agent grants of deleted users sends 2 queries while idle and 6 at
// the most, as `GONE_USER_CALLS` of core trusts.

const BASE = "https://api.example.com";
const DAY = 86_400_000;
const NOW = new Date("2026-11-27T00:00:00.000Z");

/** A view of `db` that counts each statement and keeps its SQL. Query 51 throws. */
const counting = (db: D1Database) => countingD1(db, 50);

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

/**
 * One sweep in its own invocation: its queries, the SQL of the step of old grants, the SQL of
 * the step of the gone users (ruling O-R7), and its counts.
 */
async function sweep(agents: boolean) {
  const { db, count } = counting(env.DB);
  const swept = await engine(db, agents).api.sweepExpired();
  const step = count.sql.filter((s) =>
    /ta_agent_grant WHERE expires_at|grant_id IN|ta_agent_grant WHERE id IN/.test(s),
  );
  const gone = count.sql.filter((s) =>
    /ta_verification WHERE id = |user_id > |ta_user WHERE id IN|user_id IN|INTO ta_verification|UPDATE ta_verification/.test(
      s,
    ),
  );
  return { queries: count.queries, step, gone, swept };
}

/** The user row `id`, as a sign-up writes it. */
async function seedUser(id: string) {
  const store = createD1Adapter(env.DB);
  if (await store.findOne("user", [{ field: "id", op: "eq", value: id }])) return;
  await store.create("user", {
    id,
    email: `${id}@example.com`,
    emailVerified: true,
    name: null,
    image: null,
    bannedAt: null,
    banReason: null,
    banUntil: null,
    username: null,
    displayUsername: null,
    phone: null,
    isAnonymous: false,
    createdAt: NOW,
    updatedAt: NOW,
  });
}

/**
 * A root and its child that expired 31 days ago, the child with a refresh row. The user `u1`
 * stands: the step of the gone users takes the rows of a deleted user first (ruling O-R7).
 */
async function seedTree(id: string) {
  await seedUser("u1");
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
    seq: 0,
    taintedAt: null,
    taintedBy: null,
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
// Measured again 2026-11-28 on a state that the product can reach: 4 roots of a real client,
// 20 held children each, true counters (final review I-T2). The counts did not change.
// Measured again 2026-11-28 with the user row and the consent of the user for D (review N6):
// the counts did not change.
// Measured again 2026-11-29 with the step of the gone users (ruling O-R7): 23 to 26 and 19 to
// 22. The step reads the cursor, a page of the 84 grant rows, and the one user row; the user
// stands, so it deletes nothing, and the page is not full, so it writes no cursor.
const MEASURED_HELD: [number, number, number][] = [
  [26, 80, 0],
  [22, 80, 0],
];

/** The queries, the queries of the step, the count, and the flag of each sweep of the gone users case. */
// Ruling I1A-R1 (2026-11-29): the page is 1000 rows, was 100. The calls do not change.
const MEASURED_GONE: [number, number, number, boolean][] = [
  [25, 6, 1000, true],
  [25, 6, 1, false],
  [21, 2, 0, false],
];

/**
 * The JSON bytes of a page of 1000 rows with the longest texts, and the rows that D1 read.
 * Measured 2026-11-29 on the binding: 792 001 bytes and 1000 rows read.
 * Measured again 2026-12-09 at schema version 21 (plan 14b Task 2): 836 001 bytes. Each row
 * has 44 bytes more: seq 0, tainted_at null, and tainted_by null. The rows are clean.
 */
const MEASURED_PAGE = [836_001, 1000];

/**
 * A live grant row of the user `userId`, whose user row an account delete took. With `long`, the
 * agent name and the purpose have their most characters (80 and 200), for the result size.
 */
async function goneGrant(id: string, userId: string, long = false) {
  await createD1Adapter(env.DB).create("agentGrant", {
    id,
    rootId: id,
    parentId: null,
    path: `${id}/`,
    depth: 1,
    userId,
    clientId: "cl_C",
    rootClientId: "cl_C",
    agentName: long ? "n".repeat(80) : "sorter",
    purpose: long ? "p".repeat(200) : "sort mail",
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
    seq: 0,
    taintedAt: null,
    taintedBy: null,
    createdAt: NOW,
    updatedAt: NOW,
  });
}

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
    expect(on.step.length - idle.step.length).toBe(2);
    // Measured 2026-11-29 (ruling O-R7): 3, was 2. The step of the gone users reads the user
    // row of the grants too; the user stands, so it deletes nothing.
    expect(on.queries - idle.queries).toBe(3);
  });

  it("T10-R6: a whole sweep with an idle client that holds 80 subtrees stays inside 50 queries, and keeps the client when its end does not fit", async () => {
    // Plan 14a Task 10 (ruling T10-R6, review M-N1). The worst case of the idle client step:
    // a client with live held rows. The client step of a whole sweep gets 50 - 24 = 26 calls
    // (the shares of the links and the outbox), and the steps before it take 19. So after its
    // reads no room for the end is left: the step keeps the client (1 update), and no grant
    // changes. After 90 days its grants have run out, and the plain delete takes it.
    const create = async (name: string) => {
      const made = await engine(env.DB, true).api.oauth?.clients.create({
        name,
        authMethod: "none",
        redirectUris: ["https://client.example.com/cb"],
      });
      if (!made?.ok) throw new Error("the client create failed");
      return made.value.client.id;
    };
    const id = await create("Idle agent");
    // The root client D is a real client row that a request saw now (final review I-T2).
    const rootClient = await create("Files app");
    const store = createD1Adapter(env.DB);
    // The user of the roots, and the consent of the user for D that each root of D needs
    // (review N6).
    await store.create("user", {
      id: "u1",
      email: "ada@example.com",
      emailVerified: true,
      name: null,
      image: null,
      bannedAt: null,
      banReason: null,
      banUntil: null,
      username: null,
      displayUsername: null,
      phone: null,
      isAnonymous: false,
      createdAt: NOW,
      updatedAt: NOW,
    });
    await store.create("oauthConsent", {
      id: "consent-d",
      userId: "u1",
      clientId: rootClient,
      // A grant for another client needs `delegate` with its date (`holderOf`, review R2-M2).
      scopes: ["read", "delegate"],
      delegateAt: NOW,
      createdAt: NOW,
      updatedAt: NOW,
    });
    // A client of the register route: the sweep keeps each client of kind `api`.
    await store.update("oauthClient", [{ field: "id", op: "eq", value: id }], {
      kind: "registered",
      lastSeenAt: new Date(NOW.getTime() - 91 * DAY),
    });
    const grant = (gid: string, parent: string | null, clientId: string, children = 0) =>
      store.create("agentGrant", {
        id: gid,
        rootId: parent ?? gid,
        parentId: parent,
        path: parent === null ? `${gid}/` : `${parent}/${gid}/`,
        depth: parent === null ? 1 : 2,
        userId: "u1",
        clientId,
        rootClientId: rootClient,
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
        children,
        seq: 0,
        taintedAt: null,
        taintedBy: null,
        createdAt: NOW,
        updatedAt: NOW,
      });
    // 4 roots of D, each with the cap of 20 children, all held by the idle client, with true
    // counters (final review I-T2).
    for (let r = 0; r < 4; r++) {
      await grant(`ag_D${r}`, null, rootClient, 20);
      for (let i = 0; i < 20; i++)
        await grant(`ag_H${r}${String(i).padStart(2, "0")}`, `ag_D${r}`, id);
    }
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

  it("O-R7: an idle step of the gone users sends 2 queries, the cursor read and the page read, with agents on or off", async () => {
    const off = await sweep(false);
    const on = await sweep(true);
    expect(off.gone).toEqual(on.gone);
    expect(on.gone).toHaveLength(2);
    expect(on.gone[0]).toMatch(/FROM ta_verification WHERE id = \?/);
    expect(on.gone[1]).toMatch(
      /FROM ta_agent_grant WHERE user_id > \? ORDER BY user_id ASC, id ASC LIMIT \?$/,
    );
    expect(on.swept).toMatchObject({ goneUserGrants: 0, goneUserGrantsLeft: false });
  });

  // The core guard trusts `GONE_USER_CALLS` (6, engine/sweep.ts), which core does not export.
  it("O-R7: a full page of gone users sends 6 queries, and the next sweeps take the rest", async () => {
    // 1001 users that an account delete took, each with one grant row, and one refresh row that
    // a delegation wrote after the delete. No user row stands, and no cursor row exists yet. A
    // page is 1000 rows (`GONE_USER_PAGE`, ruling I1A-R1). Each user id has 64 characters, the
    // MySQL width, so the ids of a page make one list. Each row has the longest agent name and
    // purpose.
    const userOf = (i: number) => `ug${String(i).padStart(4, "0")}`.padEnd(64, "x");
    for (let i = 0; i <= 1000; i++)
      await goneGrant(`ag_g${String(i).padStart(4, "0")}`, userOf(i), true);
    // The result of one page, read as the step reads it: its JSON bytes and its rows read.
    const page = await env.DB.prepare(
      "SELECT * FROM ta_agent_grant WHERE user_id > ? ORDER BY user_id ASC, id ASC LIMIT ?",
    )
      .bind("", 1000)
      .all();
    expect([JSON.stringify(page.results).length, page.meta.rows_read]).toEqual(MEASURED_PAGE);
    await createD1Adapter(env.DB).create("oauthToken", {
      id: "rt_g000",
      tokenHash: "r-g000",
      familyId: "f-g000",
      userId: userOf(0),
      clientId: "cl_C",
      scopes: ["offline_access"],
      resource: `${BASE}/mcp`,
      expiresAt: new Date(NOW.getTime() + DAY),
      usedAt: null,
      parentId: null,
      dpopJkt: null,
      grantId: "ag_g0000",
      createdAt: NOW,
      updatedAt: NOW,
    });
    const runs: [number, number, number, boolean][] = [];
    for (let i = 0; i < 3; i++) {
      const s = await sweep(true);
      runs.push([s.queries, s.gone.length, s.swept.goneUserGrants, s.swept.goneUserGrantsLeft]);
      expect(s.queries).toBeLessThanOrEqual(50);
    }
    // Measured 2026-11-29 on the binding: the first sweep reads a full page, deletes it, and
    // creates the cursor (6); the second takes the last row and moves the cursor back to the
    // start (6); the third is idle (2).
    expect(runs).toEqual(MEASURED_GONE);
    expect(await rows("ta_agent_grant")).toBe(0);
    expect(await rows("ta_oauth_token")).toBe(0);
  });

  it("O-R7: the page read of the gone users uses the index on user_id and id, with no sort step", async () => {
    const on = await sweep(true);
    const read = on.gone[1];
    if (read === undefined) throw new Error("no read");
    const plan = await env.DB.prepare(`EXPLAIN QUERY PLAN ${read}`)
      .bind("", 100)
      .all<{ detail: string }>();
    expect(plan.results.map((r) => r.detail)).toEqual([
      "SEARCH ta_agent_grant USING INDEX ix_ta_agent_grant__user_id__id (user_id>?)",
    ]);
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
