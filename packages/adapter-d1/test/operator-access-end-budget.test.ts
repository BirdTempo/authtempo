import { env } from "cloudflare:test";
import {
  type AuthConfig,
  createAuth,
  createPbkdf2PasswordHash,
  type MailMessage,
} from "@authtempo/core";
import { TABLES } from "@authtempo/core/sql";
import { beforeEach, describe, expect, it } from "vitest";
import { createD1Adapter, createD1Limiter } from "../src/index.js";

// The ban and the revoke of the platform role on real D1 (rulings 44 and 45
// of plan 12f). D1 Free allows 50 queries per invocation (D1 limits page
// updated 21 April 2026, read 2026-10-21). This test counts each statement
// that reaches the D1 binding through `auth.handle`, the D1 limiter on the
// same view, so the route, the act, and the steps after the commit all count.
// Each sweep is one invocation too, and counts the same way.

const BASE = "https://api.example.com";
const APP = { kind: "app", name: "support-tool" } as const;
const SECRET = "operator-support-0123456789abcdef-0123";
const REASON = "Abuse case 4711";

/** The key that gives the statement of the binding under a counting view. */
const RAW = Symbol("raw");

/** A view of `db` that counts each statement it runs, and each statement of a batch. */
function counting(db: D1Database) {
  const count = { queries: 0 };
  const wrapStatement = (s: D1PreparedStatement): D1PreparedStatement =>
    new Proxy(s, {
      get(target, key) {
        if (key === RAW) return target;
        if (key === "bind") return (...values: unknown[]) => wrapStatement(target.bind(...values));
        if (key === "run" || key === "all" || key === "first" || key === "raw")
          return (...args: unknown[]) => {
            count.queries++;
            return (target[key] as (...a: unknown[]) => unknown).apply(target, args);
          };
        const value = Reflect.get(target, key);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
  const counted = new Proxy(db, {
    get(target, key) {
      if (key === "prepare") return (sql: string) => wrapStatement(target.prepare(sql));
      if (key === "batch")
        return (statements: D1PreparedStatement[]) => {
          count.queries += statements.length;
          return target.batch(
            statements.map((s) => (s as unknown as Record<symbol, D1PreparedStatement>)[RAW] ?? s),
          );
        };
      const value = Reflect.get(target, key);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  return { db: counted, count };
}

let current = new Date("2026-10-21T00:00:00.000Z");
const clock = { now: () => current };

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** The session ends that the hook saw, across all invocations of one test. */
const endings: { id: string; reason: string }[] = [];

/**
 * The engine on `db`, with a `session.afterEnd` hook, the user tools, one
 * operator secret, and a slide of 6 hours. Each call makes a new adapter:
 * one invocation.
 */
async function engine(
  db: D1Database,
  sent: MailMessage[],
  limiter?: AuthConfig["limiter"],
  extra: Partial<AuthConfig> = {},
) {
  const storage = createD1Adapter(db);
  const input: AuthConfig = {
    baseURL: BASE,
    secret: "0123456789abcdef0123456789abcdef",
    trustedOrigins: [],
    storage,
    clock,
    limiter: limiter ?? { allow: async () => true },
    mail: {
      send: async (m) => {
        sent.push(m);
      },
    },
    password: { hash: createPbkdf2PasswordHash({ iterations: 1000 }), uniformSignUp: false },
    session: { slidingRefreshDays: 0.25 },
    organizations: {
      platformRole: "operator",
      platformOrganization: "platform-co",
      ranks: { viewer: 1, member: 2, admin: 3, owner: 4, operator: 5 },
    },
    operator: {
      secrets: [
        { name: "support", secretHash: await sha256Hex(SECRET), scopes: ["users", "sessions"] },
      ],
      users: true,
    },
    hooks: {
      session: {
        afterEnd: ({ session, reason }) => {
          endings.push({ id: session.id, reason });
        },
      },
    },
    ...extra,
  };
  return { auth: createAuth(input), storage };
}

type Auth = Awaited<ReturnType<typeof engine>>["auth"];

/** `count` sign-ins of one address by a magic link: the user id, the token of the last session, and each token. */
async function signIns(auth: Auth, sent: MailMessage[], email: string, count: number) {
  let userId = "";
  let last = "";
  const tokens: string[] = [];
  for (let i = 0; i < count; i++) {
    await auth.api.requestMagicLink({ email, ip: null });
    const text = sent.filter((m) => m.to === email).at(-1)?.text ?? "";
    const token = decodeURIComponent(/token=([A-Za-z0-9_%-]+)/.exec(text)?.[1] ?? "");
    const r = await auth.api.verifyMagicLink({ token, ip: null, userAgent: null });
    if (!r.ok || !("token" in r.value)) throw new Error("no session");
    const s = await auth.api.getSession(r.value.token);
    if (!s) throw new Error("no session");
    userId = s.user.id;
    last = r.value.token;
    tokens.push(last);
  }
  return { userId, token: last, tokens };
}

/**
 * A platform operator through the flows: `createAdmin`, a magic link
 * sign-in, the first password, and the email method of the second factor.
 * Answers the token of a fresh session.
 */
async function platformOperator(auth: Auth, sent: MailMessage[], email = "op@example.com") {
  const made = await auth.api.operator.createAdmin({
    actor: APP,
    email,
    reason: "First operator",
    ip: null,
    userAgent: null,
  });
  if (!made.ok) throw new Error(made.code);
  const { token } = await signIns(auth, sent, email, 1);
  const session = await auth.api.getSession(token);
  if (!session) throw new Error("no session");
  const changed = await auth.api.password?.change({
    session,
    newPassword: "correct horse battery",
  });
  if (!changed?.ok) throw new Error("no password");
  const res = await auth.handle(
    new Request(`${BASE}/auth/second-factor/email/enable`, {
      method: "POST",
      headers: { "content-type": "application/json", cookie: `__Host-tempo_session=${token}` },
      body: JSON.stringify({ password: "correct horse battery" }),
    }),
  );
  if (res.status !== 200) throw new Error(`enable answered ${res.status}`);
  return token;
}

/** The token of the first of `tokens` whose session row still exists. */
async function leftToken(tokens: string[]): Promise<string> {
  for (const token of tokens) {
    const row = await env.DB.prepare("SELECT id FROM ta_session WHERE token_hash = ?")
      .bind(await sha256Hex(token))
      .first();
    if (row) return token;
  }
  throw new Error("no left session");
}

/** One route call as one invocation on a counting view: the status, the body, and the queries. */
async function invoke(
  sent: MailMessage[],
  path: string,
  headers: Record<string, string>,
  body: unknown,
  extra: Partial<AuthConfig> = {},
) {
  const { db, count } = counting(env.DB);
  const { auth } = await engine(db, sent, createD1Limiter(db, clock), extra);
  const res = await auth.handle(
    new Request(`${BASE}/auth${path}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "cf-connecting-ip": "203.0.113.9",
        ...headers,
      },
      body: JSON.stringify(body),
    }),
  );
  return {
    status: res.status,
    body: (await res.json()) as Record<string, unknown>,
    queries: count.queries,
  };
}

/** Sweeps, one invocation each, until no pending-end row stays: the queries of each sweep. */
async function sweepAll(sent: MailMessage[], extra: Partial<AuthConfig> = {}) {
  const queries: number[] = [];
  for (;;) {
    const left = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM ta_verification WHERE purpose = 'session-end'",
    ).first<{ n: number }>();
    if (!left?.n) return queries;
    if (queries.length >= 20) throw new Error("the sweep makes no progress");
    const { db, count } = counting(env.DB);
    const { auth } = await engine(db, sent, createD1Limiter(db, clock), extra);
    await auth.api.sweepExpired();
    queries.push(count.queries);
  }
}

async function sessionsOf(userId: string): Promise<number> {
  const row = await env.DB.prepare("SELECT COUNT(*) AS n FROM ta_session WHERE user_id = ?")
    .bind(userId)
    .first<{ n: number }>();
  return row?.n ?? 0;
}

async function auditOf(userId: string): Promise<string[]> {
  const rows = await env.DB.prepare(
    "SELECT action FROM ta_operator_audit WHERE target_user_id = ? ORDER BY id",
  )
    .bind(userId)
    .all<{ action: string }>();
  return rows.results.map((r) => r.action);
}

/**
 * The counts of the first run on the binding, 2026-10-21: the queries of the
 * act, the sessions it ended, and the queries of each sweep. Each query count
 * is 50 or below. The user actor reads the session, the user, the refresh,
 * and the guard before the act, so its act ends fewer sessions.
 *
 * The counts changed on 2026-10-21 with plan 12f Task 11. The revoke holds
 * the user row first (ruling 42), 3 calls, so its act ends 3 sessions
 * fewer. A user actor through the route pays one more session read, the
 * impersonation step of the router, so its act ends 1 session fewer.
 */
// The sweeps count 1 more query since plan 12k (the runs of 2026-10-21 at the rebase): the
// delete of the organization tokens. The acts do not change.
// Since ruling 50 of plan 12d (run of 2026-10-22), the session read of a user actor keeps 1
// more call for the pending-end read of `revokedFor`, so its act ends 1 session fewer.
// Since the rebase of plan 12d Task 10 onto Task 8 (run of 2026-10-22), it keeps 1 more call
// for the session-cap read of a due refresh with sso.saml on, so its act ends 1 session fewer.
// Since ruling 78 of plan 12d (run of 2026-10-24), the session read of the handler takes the row
// of the router, so a user actor sends 1 query fewer. Its reserve keeps the call, so the page
// ends the same sessions.
// Since decision 15 of plan 12n (run of 2026-11-03), the act of a user actor reads the platform
// role again after the ban fields. That read costs 2 queries. So its act ends 2 sessions fewer,
// and the sweep ends them.
// Plan 14a Task 10 (ruling T10-R5, run of 2026-11-27): these runs have no `oauth`, and each act
// keeps 3 queries for the end of the agent trees also there. So each act ends 3 sessions fewer,
// and the sweep ends them.
// Plan 14a, ruling O-R7 (run of 2026-11-29 on the binding, load 6 to 8 on 18 CPUs): the step of
// the agent grants of deleted users sends 2 idle queries in each sweep with room for its 6 calls.
// A sweep of 48 has no room. The acts do not change.
// Plan 14b Task 9 (run of 2026-12-09): the step of the receipts of deleted users sends 2 idle
// queries in each sweep with room for its 5 calls. A sweep of 48 has no room. The acts do not
// change.
const BAN_COUNTS: Record<string, [number, number, number[]]> = {
  "secret 45": [50, 28, [43]],
  "user 45": [47, 15, [48, 29]],
  "secret 60": [50, 28, [48, 31]],
  "user 60": [47, 15, [48, 44]],
};
// The revoke ends 3 sessions fewer in the act since ruling 16 of plan 12k: it deletes the team
// rows of the member row it deletes, and so the sweep and a retry end more. The retry of a
// user ends 1 session fewer since the rebase of plan 12d Task 10 onto Task 8 (run of 2026-10-22).
// The retry of a user sends 1 query fewer since ruling 78 of plan 12d (run of 2026-10-24): the
// handler takes the session row of the router.
// Plan 14a Task 10 (ruling T10-R5, run of 2026-11-27): the end of the agent trees runs with no
// `oauth` too, 3 queries in each call. So the revoke and each retry end 3 sessions fewer, and
// the sweep ends them.
// Plan 14a, ruling O-R7 (run of 2026-11-29): the step of the agent grants of deleted users sends
// 2 idle queries in each sweep with room for its 6 calls. The acts and the retries do not change.
// Plan 14b Task 9 (run of 2026-12-09): the step of the receipts of deleted users sends 2 idle
// queries in each sweep with room for its 5 calls. The acts and the retries do not change.
const REVOKE_COUNTS: Record<string, [number, number, number, number, number[]]> = {
  "secret 45": [50, 50, 18, 25, [30]],
  "user 45": [50, 47, 18, 14, [41]],
  "secret 60": [50, 50, 18, 25, [45]],
  "user 60": [50, 47, 18, 14, [48, 29]],
};

const asSecret = { authorization: `Operator ${SECRET}` };
const asUser = (token: string) => ({ cookie: `__Host-tempo_session=${token}`, origin: BASE });

describe("the ban and the revoke on D1 (rulings 44 and 45 of plan 12f)", () => {
  it("gives a session from before a re-grant no operator power, and a new session acts (ruling 50)", async () => {
    const sent: MailMessage[] = [];
    // The magic link opens a session with no second factor here, so the target signs in 60 times after its factor.
    const { auth: setup } = await engine(env.DB, sent, undefined, {
      totp: { gate: { magicLink: false } },
    });
    await platformOperator(setup, sent);
    await platformOperator(setup, sent, "bob@example.com");
    const bob = await signIns(setup, sent, "bob@example.com", 60);
    const list = (token: string) =>
      setup.handle(
        new Request(`${BASE}/auth/operator/users`, {
          headers: { cookie: `__Host-tempo_session=${token}` },
        }),
      );
    expect((await list(bob.token)).status).toBe(200);
    const revoked = await invoke(sent, "/operator/users/platform-role", asSecret, {
      userId: bob.userId,
      grant: false,
      reason: REASON,
    });
    expect(revoked.status).toBe(200);
    const left = await leftToken(bob.tokens);
    // The re-grant before the sweep: the left session keeps no power from it.
    current = new Date(current.getTime() + 1);
    const granted = await setup.api.operator.platformRole.grant({
      actor: APP,
      userId: bob.userId,
      reason: REASON,
      ip: null,
      userAgent: null,
    });
    if (!granted.ok) throw new Error(granted.code);
    const old = await list(left);
    expect([old.status, await old.json()]).toEqual([403, { error: "operator_required" }]);
    // A sign-in after the re-grant acts. It comes past the skew bound of the revoke
    // (ACCESS_END_SKEW_MS of core, 5 s): the sweep ends a sign-in inside it (ruling 58 of plan 12d).
    current = new Date(current.getTime() + 5_001);
    const fresh = await signIns(setup, sent, "bob@example.com", 1);
    expect((await list(fresh.token)).status).toBe(200);
    // The sweep still ends the left sessions, and keeps the new one.
    await sweepAll(sent);
    expect(await sessionsOf(bob.userId)).toBe(1);
  });

  beforeEach(async () => {
    await env.DB.batch(Object.values(TABLES).map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
    endings.length = 0;
  });

  it("keeps the left impersonation sessions of a revoked operator refused after a re-grant before the sweep", async () => {
    const sent: MailMessage[] = [];
    const on = {
      operator: {
        secrets: [
          { name: "support", secretHash: await sha256Hex(SECRET), scopes: ["users", "sessions"] },
        ],
        users: true,
        impersonation: {},
      },
    } satisfies Partial<AuthConfig>;
    const { auth: setup } = await engine(env.DB, sent, undefined, on);
    await platformOperator(setup, sent);
    const bobToken = await platformOperator(setup, sent, "bob@example.com");
    const { userId: target } = await signIns(setup, sent, "ada@example.com", 1);
    const bob = await setup.api.getSession(bobToken);
    if (!bob) throw new Error("the session ended");
    const tokens: string[] = [];
    for (let i = 0; i < 60; i++) {
      const r = await setup.api.operator.impersonate({
        operator: bob,
        userId: target,
        reason: `Ticket ${i}`,
        ip: null,
        userAgent: null,
      });
      if (!r.ok) throw new Error(r.code);
      tokens.push(r.value.token);
    }
    const revoked = await invoke(
      sent,
      "/operator/users/platform-role",
      asSecret,
      { userId: bob.user.id, grant: false, reason: REASON },
      on,
    );
    expect(revoked.status).toBe(200);
    expect(revoked.queries).toBeLessThanOrEqual(50);
    const impersonations = async () =>
      (
        await env.DB.prepare(
          "SELECT COUNT(*) AS n FROM ta_session WHERE actor_id IS NOT NULL",
        ).first<{ n: number }>()
      )?.n ?? 0;
    // The act ends a page; the rows that do not fit stay for the sweep (ruling 52).
    const leftBefore = await impersonations();
    expect(leftBefore).toBeGreaterThan(0);
    // The re-grant before the sweep: a left row keeps no power from it (ruling 50).
    current = new Date(current.getTime() + 1);
    const granted = await setup.api.operator.platformRole.grant({
      actor: APP,
      userId: bob.user.id,
      reason: REASON,
      ip: null,
      userAgent: null,
    });
    if (!granted.ok) throw new Error(granted.code);
    const left = await leftToken(tokens);
    expect(await setup.api.getSession(left)).toBeNull();
    // The door ends the row it refuses, with its stop row; the others stay for the sweep.
    expect(await impersonations()).toBe(leftBefore - 1);
    await sweepAll(sent, on);
    expect(await impersonations()).toBe(0);
    const stops = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM ta_operator_audit WHERE action = 'impersonation_stop'",
    ).first<{ n: number }>();
    expect(stops?.n).toBe(60);
  });

  it("ends the left impersonation sessions of a banned target in the sweep, each with its stop row", async () => {
    const sent: MailMessage[] = [];
    const on = {
      operator: {
        secrets: [
          { name: "support", secretHash: await sha256Hex(SECRET), scopes: ["users", "sessions"] },
        ],
        users: true,
        impersonation: {},
      },
    } satisfies Partial<AuthConfig>;
    const { auth: setup } = await engine(env.DB, sent, undefined, on);
    const token = await platformOperator(setup, sent);
    const { userId } = await signIns(setup, sent, "ada@example.com", 45);
    // A core id is a ULID: a second later, the impersonation sessions sort after the 45.
    current = new Date(current.getTime() + 1000);
    const operator = await setup.api.getSession(token);
    if (!operator) throw new Error("the session ended");
    for (let i = 0; i < 3; i++) {
      const r = await setup.api.operator.impersonate({
        operator,
        userId,
        reason: `Ticket ${i}`,
        ip: null,
        userAgent: null,
      });
      if (!r.ok) throw new Error(r.code);
    }
    endings.length = 0;
    const r = await invoke(sent, "/operator/users/ban", asSecret, { userId, reason: REASON }, on);
    expect(r.status).toBe(200);
    const inAct = endings.length;
    const sweeps = await sweepAll(sent, on);
    expect(await sessionsOf(userId)).toBe(0);
    const stops = await env.DB.prepare(
      "SELECT data FROM ta_operator_audit WHERE action = 'impersonation_stop' ORDER BY id",
    ).all<{ data: string }>();
    // The act ends the first page; the 3 impersonation sessions end in the sweep.
    expect(stops.results.map((s) => JSON.parse(s.data).cause)).toEqual(["ban", "ban", "ban"]);
    // The run of 2026-10-21: with the tool on, the act reads the audit table for
    // the user's own impersonations, so it ends 30, not 31. The sweep ends 15
    // sessions and writes 3 stop rows in 43 queries, inside SWEEP_CALL_BUDGET. It was 42
    // before the delete of the organization tokens (plan 12k). Plan 14a Task 10 (ruling T10-R5,
    // run of 2026-11-27): this run has no `oauth`, and the act keeps 3 queries for the end of the
    // agent trees also there, so it ends 27 and the sweep sends 46.
    expect([r.queries, inAct, sweeps]).toEqual([50, 27, [46]]);
    expect(Math.max(r.queries, ...sweeps)).toBeLessThanOrEqual(50);
  });

  it("bans an operator with 40 impersonation sessions in 50 queries, and the sweep ends the rest with stop rows", async () => {
    const sent: MailMessage[] = [];
    const on = {
      operator: {
        secrets: [
          { name: "support", secretHash: await sha256Hex(SECRET), scopes: ["users", "sessions"] },
        ],
        users: true,
        impersonation: {},
      },
    } satisfies Partial<AuthConfig>;
    const { auth: setup } = await engine(env.DB, sent, undefined, on);
    const token = await platformOperator(setup, sent);
    const { userId: target } = await signIns(setup, sent, "ada@example.com", 1);
    const operator = await setup.api.getSession(token);
    if (!operator) throw new Error("the session ended");
    for (let i = 0; i < 40; i++) {
      const r = await setup.api.operator.impersonate({
        operator,
        userId: target,
        reason: `Ticket ${i}`,
        ip: null,
        userAgent: null,
      });
      if (!r.ok) throw new Error(r.code);
    }
    endings.length = 0;
    const r = await invoke(
      sent,
      "/operator/users/ban",
      asSecret,
      { userId: operator.user.id, reason: REASON },
      on,
    );
    expect(r.status).toBe(200);
    const inAct = endings.length;
    const sweeps = await sweepAll(sent, on);
    const left = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM ta_session WHERE actor_id IS NOT NULL",
    ).first<{ n: number }>();
    expect(left?.n).toBe(0);
    const stops = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM ta_operator_audit WHERE action = 'impersonation_stop'",
    ).first<{ n: number }>();
    expect(stops?.n).toBe(40);
    // The run of 2026-10-21: the act ends a page of the impersonation sessions, each
    // with its stop row. With the operator's own sessions, it ends 12 in 46 queries. It keeps
    // calls for the own page. Three sweeps end the rest, at 47 queries or fewer each. A sweep
    // page holds one session fewer since the delete of the organization tokens (plan 12k).
    // Plan 14a Task 10 (ruling T10-R5, run of 2026-11-27): the end of the agent trees runs with
    // no `oauth` too, so the act sends 47 and ends 11, and the last sweep sends 30.
    // Plan 14a, ruling O-R7 (run of 2026-11-29): the step of the agent grants of deleted users
    // sends 2 idle queries in the last sweep: 32. A sweep of 47 has no room for its 6 calls.
    // Plan 14b Task 9 (run of 2026-12-09): the step of the receipts of deleted users sends 2
    // idle queries in the last sweep: 34.
    expect([r.queries, inAct, sweeps]).toEqual([47, 11, [47, 47, 34]]);
    expect(Math.max(r.queries, ...sweeps)).toBeLessThanOrEqual(50);
  });

  for (const sessions of [45, 60])
    for (const actor of ["secret", "user"] as const)
      it(`a ${actor} bans a user with ${sessions} sessions and a hook in 50 queries or fewer, and the sweep ends the rest`, async () => {
        const sent: MailMessage[] = [];
        const { auth: setup } = await engine(env.DB, sent);
        const token = await platformOperator(setup, sent);
        const { userId } = await signIns(setup, sent, "ada@example.com", sessions);
        // Past the slide of 6 hours, inside the 1440 fresh minutes: the worst case of the session read.
        current = new Date(current.getTime() + 7 * 60 * 60 * 1000);
        endings.length = 0;
        const r = await invoke(
          sent,
          "/operator/users/ban",
          actor === "secret" ? asSecret : asUser(token),
          {
            userId,
            reason: REASON,
          },
        );
        // No rollback_failed and no throw after the commit: a 200 with the audit row.
        expect([r.status, Object.keys(r.body)], JSON.stringify(r.body)).toEqual([200, ["auditId"]]);
        expect(await auditOf(userId)).toEqual(["ban"]);
        const inAct = endings.length;
        const sweeps = await sweepAll(sent);
        expect(await sessionsOf(userId)).toBe(0);
        expect(endings.map((e) => e.reason)).toEqual(Array(sessions).fill("banned"));
        expect(new Set(endings.map((e) => e.id)).size).toBe(sessions);
        expect([r.queries, inAct, sweeps]).toEqual(BAN_COUNTS[`${actor} ${sessions}`]);
        expect(Math.max(r.queries, ...sweeps)).toBeLessThanOrEqual(50);
      });

  for (const sessions of [45, 60])
    for (const actor of ["secret", "user"] as const)
      it(`a secret revokes an operator with ${sessions} sessions in 50 queries or fewer, a ${actor} retries, and the sweep ends the rest`, async () => {
        const sent: MailMessage[] = [];
        const { auth: setup } = await engine(env.DB, sent);
        const token = await platformOperator(setup, sent);
        const { userId } = await signIns(setup, sent, "bob@example.com", sessions);
        const granted = await setup.api.operator.platformRole.grant({
          actor: APP,
          userId,
          reason: REASON,
          ip: null,
          userAgent: null,
        });
        if (!granted.ok) throw new Error(granted.code);
        current = new Date(current.getTime() + 7 * 60 * 60 * 1000);
        endings.length = 0;
        const body = { userId, grant: false, reason: REASON };
        const first = await invoke(sent, "/operator/users/platform-role", asSecret, body);
        expect([first.status, Object.keys(first.body)], JSON.stringify(first.body)).toEqual([
          200,
          ["auditId"],
        ]);
        const inAct = endings.length;
        // The role is gone, so a user actor may act on the user now (ruling 45).
        const retry = await invoke(
          sent,
          "/operator/users/platform-role",
          actor === "secret" ? asSecret : asUser(token),
          body,
        );
        expect([retry.status, Object.keys(retry.body)], JSON.stringify(retry.body)).toEqual([
          200,
          ["auditId"],
        ]);
        const inRetry = endings.length - inAct;
        expect(await auditOf(userId)).toEqual([
          "platform_role_grant",
          "platform_role_revoke",
          "platform_role_revoke",
        ]);
        const sweeps = await sweepAll(sent);
        expect(await sessionsOf(userId)).toBe(0);
        expect(endings.map((e) => e.reason)).toEqual(Array(sessions).fill("operator"));
        expect([first.queries, retry.queries, inAct, inRetry, sweeps]).toEqual(
          REVOKE_COUNTS[`${actor} ${sessions}`],
        );
        expect(Math.max(first.queries, retry.queries, ...sweeps)).toBeLessThanOrEqual(50);
      });
});

const APP_ORIGIN = "https://app.example.com";
const REDIRECT = "https://client.example.com/callback";

/** The OAuth provider, so a user can hold refresh families (ruling 55 of plan 12d). */
const OAUTH: Partial<AuthConfig> = {
  trustedOrigins: [APP_ORIGIN],
  oauth: {
    resources: [`${BASE}/mcp`],
    scopes: { "mcp:read": "Read" },
    registration: { cimd: false, dynamic: true },
  },
};

const base64Url = (bytes: ArrayBuffer) =>
  btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");

const tokenRequest = (body: Record<string, string>) =>
  new Request(`${BASE}/auth/oauth/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(body).toString(),
  });

/** `n` refresh families of the session of `token` through the code flow: the client and each refresh token. */
async function families(auth: Auth, token: string, n: number) {
  const reg = await auth.handle(
    new Request(`${BASE}/auth/oauth/register`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: APP_ORIGIN },
      body: JSON.stringify({ redirect_uris: [REDIRECT] }),
    }),
  );
  if (reg.status !== 201) throw new Error(`register answered ${reg.status}`);
  const clientId = ((await reg.json()) as { client_id: string }).client_id;
  const cookie = `__Host-tempo_session=${token}`;
  const out: string[] = [];
  for (let i = 0; i < n; i++) {
    const verifier = base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer);
    const challenge = base64Url(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)),
    );
    const query = new URLSearchParams({
      response_type: "code",
      client_id: clientId,
      redirect_uri: REDIRECT,
      code_challenge: challenge,
      code_challenge_method: "S256",
      scope: "mcp:read offline_access",
      resource: `${BASE}/mcp`,
      state: "st-1",
    });
    const page = await auth.handle(
      new Request(`${BASE}/auth/oauth/authorize?${query}`, { headers: { cookie } }),
    );
    let location = page.headers.get("location");
    if (page.status === 200) {
      const id = /name="request_id" value="(oq_[A-Za-z0-9_-]{43})"/.exec(await page.text())?.[1];
      const done = await auth.handle(
        new Request(`${BASE}/auth/oauth/authorize`, {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded", origin: BASE, cookie },
          body: new URLSearchParams({ request_id: id ?? "", decision: "allow" }).toString(),
        }),
      );
      location = done.headers.get("location");
    }
    const code = new URL(location ?? "").searchParams.get("code");
    if (!code) throw new Error("no code");
    const res = await auth.handle(
      tokenRequest({
        grant_type: "authorization_code",
        code,
        code_verifier: verifier,
        client_id: clientId,
        redirect_uri: REDIRECT,
        resource: `${BASE}/mcp`,
      }),
    );
    if (res.status !== 200) throw new Error(`token answered ${res.status}`);
    out.push(((await res.json()) as { refresh_token: string }).refresh_token);
  }
  return { clientId, tokens: out };
}

/** The end marks of the refresh families: one per family that ended. */
async function familyMarks(): Promise<number> {
  const row = await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM ta_verification WHERE purpose = 'oauth-family-end'",
  ).first<{ n: number }>();
  return row?.n ?? 0;
}

/**
 * The counts of a secret ban of a user with 45 sessions, a hook, and k OAuth
 * refresh families, on the binding, 2026-10-22: the queries of the act, the
 * sessions it ended, the families it ended with their marks, and the queries
 * of each sweep (ruling 55 of plan 12d).
 *
 * Plan 14a Task 13 fix round 1 (run of 2026-11-27, 20:20, load 6.5): the agent grant step
 * reads by `expiresAt`, 1 query in an idle sweep. It starts only while its 3 queries fit, so a
 * sweep of 48 queries or more sends none. Then: 0: [50, 31, 0, [37]], 7: [50, 17, 7, [48, 24]],
 * 20: [50, 1, 15, [48, 49]].
 *
 * Plan 14a Task 10 (run of 2026-11-27): the end of the agent trees takes 3 queries of the
 * act, 2 in the transaction (the undo read and the update) and 1 after the commit. So the
 * page ends 3 sessions fewer, or 2 families fewer, and the sweep does the rest.
 *
 * Plan 14a, ruling O-R7 (run of 2026-11-29): the step of the agent grants of deleted users sends
 * 2 idle queries in each sweep with room for its 6 calls. A sweep of 48 or 50 has no room.
 *
 * Plan 14b Task 9 (run of 2026-12-09 on the binding): these runs have `oauth` on, so `agents`
 * is on. Each sweep with room sends 2 idle queries of the step of the receipts of deleted users
 * and 1 idle query of the step of old receipts. The steps of the gone users and of old grants
 * need 8 and 4 calls now, so a sweep near 50 runs fewer of them. Each sweep stays at or under 50.
 *
 * Plan 14c Task 9 (run of 2026-12-10 on the binding): the step of the owed trip signals sends 1
 * idle query, only while its 17 calls fit and leave the 7 of the gone users. So only the last
 * sweep of 7 and of 20 families sends it: 32 to 33, and 29 to 30. The other sweeps have no room.
 * After the rebase on plan 14c Task 10 (`GONE_USER_CALLS` 8, run of 2026-12-10): the step starts
 * only while the steps before it use 25 calls or fewer. The last sweep of 7 families uses 26, so
 * it does not start (`agentTripSignalsLeft` true): 33 back to 32. The last sweep of 20 families
 * uses 24, so it still sends its read: 30.
 * Ruling A48 (lane FC of the final fix wave, run of 2026-12-10 15:17 UTC+8 on D1 (Miniflare), base
 * 2648a523c with the change of this commit, Apple M5 Max, 18 cores, load 19.60): the step comes
 * after the two erase steps and reserves no call for them. The last sweep of 7 families uses 26
 * before the agent steps, and 30 after the idle erase steps: 30 + 17 <= 50, so it sends its read
 * again: 32 to 33. The other sweeps do not change.
 */
const BAN_FAMILY_COUNTS: Record<number, [number, number, number, number[]]> = {
  0: [50, 28, 0, [45]],
  7: [50, 14, 7, [49, 33]],
  20: [50, 2, 13, [49, 50, 30]],
};

describe("the OAuth families of a ban on D1 (ruling 55 of plan 12d)", () => {
  beforeEach(async () => {
    await env.DB.batch(Object.values(TABLES).map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
    endings.length = 0;
  });

  for (const k of [0, 7, 20])
    it(`bans a user with 45 sessions and ${k} families in 50 queries, and refuses each family at once`, async () => {
      const sent: MailMessage[] = [];
      const { auth: setup } = await engine(env.DB, sent, undefined, OAUTH);
      const { userId, tokens: signed } = await signIns(setup, sent, "ada@example.com", 45);
      const { clientId, tokens } = await families(setup, signed[0] ?? "", k);
      endings.length = 0;
      const r = await invoke(
        sent,
        "/operator/users/ban",
        asSecret,
        { userId, reason: REASON },
        OAUTH,
      );
      expect([r.status, Object.keys(r.body)], JSON.stringify(r.body)).toEqual([200, ["auditId"]]);
      const inAct = endings.length;
      const marked = await familyMarks();
      // Each family is refused at once, before any sweep.
      const statuses: number[] = [];
      for (const t of tokens)
        statuses.push(
          (
            await setup.handle(
              tokenRequest({ grant_type: "refresh_token", refresh_token: t, client_id: clientId }),
            )
          ).status,
        );
      expect(statuses).toEqual(Array(k).fill(400));
      const sweeps = await sweepAll(sent, OAUTH);
      expect(await sessionsOf(userId)).toBe(0);
      expect(await familyMarks()).toBe(k);
      expect([r.queries, inAct, marked, sweeps]).toEqual(BAN_FAMILY_COUNTS[k]);
      expect(Math.max(r.queries, ...sweeps)).toBeLessThanOrEqual(50);
    });
});

/**
 * The counts of two grants of the platform role on the binding on 2026-11-03
 * (decision 15 of plan 12n). Each grant goes to a user with no member row,
 * with `membersPerOrganization` at 2. The first grant fits, and the second
 * meets the limit. Each locks the organization after its user hold and
 * before its count. The lock is an update, a batch of 2 queries. The undo of
 * the refused grant restores the row, 1 more query. With no lock, the counts
 * were [13, 11] and [21, 18].
 */
const LIMITED_GRANT_COUNTS: Record<string, [number, number]> = {
  secret: [15, 14],
  user: [23, 21],
};

describe("the grant of the platform role at the member limit on D1 (decision 15 of plan 12n)", () => {
  beforeEach(async () => {
    await env.DB.batch(Object.values(TABLES).map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
    endings.length = 0;
  });

  for (const actor of ["secret", "user"] as const)
    it(`a ${actor} grants the platform role up to the member limit in 50 queries or fewer`, async () => {
      const sent: MailMessage[] = [];
      const { auth: setup } = await engine(env.DB, sent);
      const token = await platformOperator(setup, sent);
      const { userId: ada } = await signIns(setup, sent, "ada@example.com", 3);
      const { userId: bea } = await signIns(setup, sent, "bea@example.com", 3);
      // Past the slide of 6 hours, inside the 1440 fresh minutes: the worst case of the session read.
      current = new Date(current.getTime() + 7 * 60 * 60 * 1000);
      // The platform organization holds the operator, so the limit leaves room for one member.
      const limited = {
        organizations: {
          platformRole: "operator",
          platformOrganization: "platform-co",
          ranks: { viewer: 1, member: 2, admin: 3, owner: 4, operator: 5 },
          limits: { membersPerOrganization: 2 },
        },
      } satisfies Partial<AuthConfig>;
      const headers = actor === "secret" ? asSecret : asUser(token);
      const grant = (userId: string) =>
        invoke(
          sent,
          "/operator/users/platform-role",
          headers,
          { userId, grant: true, reason: REASON },
          limited,
        );
      const first = await grant(ada);
      expect(first.status, JSON.stringify(first.body)).toBe(200);
      const second = await grant(bea);
      expect([second.status, second.body]).toEqual([409, { error: "member_limit" }]);
      expect(await auditOf(ada)).toEqual(["platform_role_grant"]);
      expect(await auditOf(bea)).toEqual([]);
      expect([first.queries, second.queries]).toEqual(LIMITED_GRANT_COUNTS[actor]);
      expect(Math.max(first.queries, second.queries)).toBeLessThanOrEqual(50);
    });
});
