import { env } from "cloudflare:test";
import { createAuth } from "@authtempo/core";
import { TABLES } from "@authtempo/core/sql";
import { beforeEach, describe, expect, it } from "vitest";
import { createD1Adapter, createD1Limiter } from "../src/index.js";

// The queries of GET /oauth/grants on the D1 binding (plan 14a Task 11, ruling T11-R1).
// D1 Free allows 50 queries per invocation (D1 limits page updated 21 April 2026, read
// 2026-11-27). One request is one invocation. The limiter is the D1 limiter on the same
// view, so its queries count too. The view refuses query 51, as D1 Free does. The route
// makes one read of the agent grant rows of the user for any count of consents. So its
// count does not grow with the consents: before the ruling, one read for each consent
// stopped the route at 45 consents with agents on.

const BASE = "https://api.example.com";
const APP_ORIGIN = "https://app.example.com";
const BUDGET = 50;
const RAW = Symbol("raw");
const NOW = new Date("2026-11-28T00:00:00.000Z");

/**
 * The queries of one request of the route, measured on the binding 2026-11-28. Each row is
 * [consents, agents on, agents off]. "45+" has 45 consents and a tree of 2 grant rows.
 * With a consent: the session reads (3), the consents, the live refresh rows, the one grant
 * read (agents on only), and the names (1 chunk). With none: the session and the consents.
 * The agents-off engine answers its first request, the "0" row, with 1 more query than later:
 * `SELECT value FROM ta_meta WHERE key = ?`, the schema check of a new adapter, one time for
 * each adapter (measured 2026-11-28 with a SQL log; a new agents-on engine pays it too). The
 * agents-on engine paid it at the sign-in. An app that makes the adapter in each request pays
 * it in each request. "45+6": 6 holders with no consent make 51 ids, so the names read takes 2
 * chunks of 50: 1 more query, with agents on only. Each 50 more holder ids add 1 more.
 * The same count with agents on at an old core: 51 at 45 consents, query 51 refused (500).
 */
const MEASURED: [string, number, number][] = [
  ["0", 4, 5],
  ["1", 7, 6],
  ["5", 7, 6],
  ["45", 7, 6],
  ["45+", 7, 6],
  ["45+6", 8, 6],
];

/** A view of `db` that counts each statement, and each statement of a batch. Query `BUDGET + 1` throws. */
function counting(db: D1Database) {
  const count = { queries: 0 };
  const tick = (n: number) => {
    if (count.queries + n > BUDGET)
      throw new Error("Too many API requests by single worker invocation.");
    count.queries += n;
  };
  const wrap = (s: D1PreparedStatement): D1PreparedStatement =>
    new Proxy(s, {
      get(target, key) {
        if (key === RAW) return target;
        if (key === "bind") return (...values: unknown[]) => wrap(target.bind(...values));
        if (key === "run" || key === "all" || key === "first" || key === "raw")
          return (...args: unknown[]) => {
            tick(1);
            return (target[key] as (...a: unknown[]) => unknown).apply(target, args);
          };
        const value = Reflect.get(target, key);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
  const counted = new Proxy(db, {
    get(target, key) {
      if (key === "prepare") return (sql: string) => wrap(target.prepare(sql));
      if (key === "batch")
        return (statements: D1PreparedStatement[]) => {
          tick(statements.length);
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

/** The engine on a counting view of the binding, with the D1 limiter on the same view. */
function make(agents: boolean) {
  const { db, count } = counting(env.DB);
  const mail: { to: string; text: string }[] = [];
  const auth = createAuth({
    baseURL: BASE,
    secret: "0123456789abcdef0123456789abcdef",
    trustedOrigins: [APP_ORIGIN],
    storage: createD1Adapter(db),
    limiter: createD1Limiter(db),
    clock: { now: () => NOW },
    mail: { send: async (m) => void mail.push({ to: m.to, text: m.text }) },
    oauth: { resources: [`${BASE}/mcp`], scopes: { read: "Read" }, registration: { cimd: false } },
    ...(agents ? {} : { agents: false as const }),
  });
  return { auth, count, mail };
}

/** A verified user with a session: the sign-in of a real magic link. */
async function signedIn(w: ReturnType<typeof make>): Promise<{ token: string; userId: string }> {
  await w.auth.handle(
    new Request(`${BASE}/auth/magic-link/request`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: APP_ORIGIN },
      body: JSON.stringify({ email: "ada@example.com" }),
    }),
  );
  const text = w.mail.at(-1)?.text ?? "";
  const token = decodeURIComponent(/token=([A-Za-z0-9_%-]+)/.exec(text)?.[1] ?? "");
  const r = await w.auth.api.verifyMagicLink({ token, ip: null, userAgent: null });
  if (!r.ok || !("token" in r.value)) throw new Error("no session");
  return { token: r.value.token, userId: r.value.user.id };
}

const store = () => createD1Adapter(env.DB);

/** A client and the consent of the user for it, as the consent step writes them. */
async function consent(userId: string, i: number): Promise<string> {
  const id = await client(i);
  await store().create("oauthConsent", {
    id: `consent-${i}`,
    userId,
    clientId: id,
    scopes: ["read"],
    delegateAt: null,
    createdAt: new Date(NOW.getTime() - i * 1000),
    updatedAt: NOW,
  });
  return id;
}

/** A client row of the register route. */
async function client(i: number): Promise<string> {
  const id = `cl_${String(i).padStart(43, "0")}`;
  await store().create("oauthClient", {
    id,
    kind: "api",
    name: `App ${i}`,
    redirectUris: ["https://client.example.com/cb"],
    lastSeenAt: NOW,
    createdAt: NOW,
    updatedAt: NOW,
    authMethod: "none",
    secretHash: null,
    secretExpiresAt: null,
    previousSecretHash: null,
    previousSecretUntil: null,
    jwks: null,
    jwksUri: null,
    grantTypes: ["authorization_code", "refresh_token"],
    credentialsScopes: [],
    introspect: false,
    postLogoutRedirectUris: [],
    backchannelLogoutUri: null,
    backchannelLogoutSessionRequired: false,
    subjectType: "public",
    dpopBound: false,
  });
  return id;
}

/**
 * A root grant of `clientId` and its child, with the fields of a delegation. With `holder`,
 * one root that `holder` holds under the consent of `clientId` (Task 7), of the id `ag_<k>`.
 */
async function tree(userId: string, clientId: string, holder?: { id: string; k: number }) {
  const row = (id: string, parentId: string | null, depth: number) =>
    store().create("agentGrant", {
      id,
      rootId: parentId === null ? id : "ag_0000000000AAAAAAAAAAAAAAAA",
      parentId,
      path: parentId === null ? `${id}/` : `ag_0000000000AAAAAAAAAAAAAAAA/${id}/`,
      depth,
      userId,
      clientId: holder?.id ?? clientId,
      rootClientId: clientId,
      agentName: "sorter",
      purpose: "sort mail",
      scopes: ["read"],
      resource: `${BASE}/mcp`,
      expiresAt: new Date(NOW.getTime() + 3_600_000),
      endedAt: null,
      endReason: null,
      endedBy: null,
      dpopJkt: null,
      unitsTotal: null,
      unitsLeft: null,
      perMinute: null,
      children: parentId === null ? 1 : 0,
      createdAt: NOW,
      updatedAt: NOW,
    });
  if (holder) return row(`ag_0000000001${String(holder.k).padStart(16, "0")}`, null, 1);
  await row("ag_0000000000AAAAAAAAAAAAAAAA", null, 1);
  await row("ag_0000000000BBBBBBBBBBBBBBBB", "ag_0000000000AAAAAAAAAAAAAAAA", 2);
}

/** The queries of one GET /oauth/grants of the session, from a count of zero, and its answer. */
async function measure(w: ReturnType<typeof make>, token: string) {
  w.count.queries = 0;
  const res = await w.auth.handle(
    new Request(`${BASE}/auth/oauth/grants`, {
      headers: { cookie: `__Host-tempo_session=${token}` },
    }),
  );
  const body = (await res.json()) as { grants: { agents: unknown[] }[] };
  return { status: res.status, grants: body.grants, queries: w.count.queries };
}

beforeEach(async () => {
  await env.DB.batch(Object.values(TABLES).map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
  await env.DB.prepare("DELETE FROM ta_limit").run();
});

describe("GET /oauth/grants on D1 (plan 14a Task 11, ruling T11-R1)", () => {
  it("costs the same queries for 1, 5, and 45 consents, each at or under 50", async () => {
    const on = make(true);
    const off = make(false);
    const { token, userId } = await signedIn(on);
    const rows: [string, number, number][] = [];
    const step = async (label: string, consents: number, nodes: number) => {
      const a = await measure(on, token);
      const b = await measure(off, token);
      expect([a.status, b.status], label).toEqual([200, 200]);
      expect(a.grants, label).toHaveLength(consents);
      expect(a.grants.flatMap((g) => g.agents).length, label).toBe(nodes);
      rows.push([label, a.queries, b.queries]);
    };
    await step("0", 0, 0);
    let first = "";
    for (let i = 0; i < 45; i++) {
      const id = await consent(userId, i);
      if (i === 0) first = id;
      if (i === 0) await step("1", 1, 0);
      if (i === 4) await step("5", 5, 0);
    }
    await step("45", 45, 0);
    await tree(userId, first);
    await step("45+", 45, 1);
    // Review M3: 6 roots under the first consent, each held by a client with no consent of the
    // user (Task 7). The names read then takes 45 + 6 = 51 ids: 2 chunks of 50.
    for (let k = 0; k < 6; k++) await tree(userId, first, { id: await client(100 + k), k });
    await step("45+6", 45, 7);
    for (const [, queries] of rows) expect(queries).toBeLessThanOrEqual(BUDGET);
    expect(rows).toEqual(MEASURED);
  });

  it("review M6: the tree read searches the index on user_id and id, with no temp B-tree for the order, for 1 and for 3 consent ids", async () => {
    // The SQL and the values of the read come from the adapter, as the engine sends them.
    const plans: string[] = [];
    for (const n of [1, 3]) {
      await env.DB.batch(Object.values(TABLES).map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
      for (let i = 0; i < n; i++) await consent("u1", i);
      const { db, seen } = capturing(env.DB);
      const auth = createAuth({
        baseURL: BASE,
        secret: "0123456789abcdef0123456789abcdef",
        trustedOrigins: [APP_ORIGIN],
        storage: createD1Adapter(db),
        clock: { now: () => NOW },
        mail: { send: async () => {} },
        oauth: {
          resources: [`${BASE}/mcp`],
          scopes: { read: "Read" },
          registration: { cimd: false },
        },
      });
      const listed = await auth.api.oauth?.grants({ userId: "u1" });
      expect(listed?.ok && listed.value).toHaveLength(n);
      const reads = seen.filter((s) => /\bFROM ta_agent_grant\b/.test(s.sql));
      expect(reads).toHaveLength(1);
      const [read] = reads;
      if (read === undefined) throw new Error("no tree read");
      const plan = await env.DB.prepare(`EXPLAIN QUERY PLAN ${read.sql}`)
        .bind(...read.values)
        .all<{ detail: string }>();
      plans.push(plan.results.map((r) => r.detail).join("; "));
    }
    for (const plan of plans) {
      expect(plan).toContain("USING INDEX ix_ta_agent_grant__user_id__id");
      expect(plan).not.toContain("USE TEMP B-TREE FOR ORDER BY");
    }
    // Measured 2026-11-28 on the binding, with the index of 7f2b1a5cb.
    const SEARCH = "SEARCH ta_agent_grant USING INDEX ix_ta_agent_grant__user_id__id (user_id=?)";
    expect(plans).toEqual([SEARCH, SEARCH]);
  });
});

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
