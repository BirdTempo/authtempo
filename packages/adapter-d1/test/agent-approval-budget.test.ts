import { env } from "cloudflare:test";
import { createPbkdf2PasswordHash } from "@authtempo/core";
import { TABLES } from "@authtempo/core/sql";
import { SoftAuthenticator } from "@authtempo/core/testing";
import { beforeEach, describe, expect, it } from "vitest";
import {
  BASE,
  type Client,
  type Count,
  clientOf,
  clientPost,
  clock,
  delegation,
  type Engine,
  engineOn,
  FULL,
  formPost,
  gidOf,
  grantOf,
  type Hooks,
  IP,
  ISSUER,
  invocation,
  listOf,
  mail,
  type Options,
  REDIRECT,
  RESOURCE,
  raw,
  START,
  signIn,
  type Tokens,
  tokens,
  userToken,
} from "./agent-grants-world.js";

// The approval of one agent action on a real D1 binding (plan 14c Task 12): the rows of the case
// table that no task pinned before. The count rule of agent-receipts-budget.test.ts holds: each
// count is one invocation (a new engine and a cold adapter), the D1 limiter on the same binding,
// each statement of a batch counted, and each call of the notify port one more subrequest (the
// port of an app on Workers sends one `fetch`).
//
// No row of this file counts an ask that writes an approval row. The worst asks are the rows
// MEASURED_APPROVAL.wait (2 approval reads, 47 subrequests) and waitOneRead (1 read, 49) of
// agent-receipts-budget.test.ts, with a rival on each receipt try. Review of Task 12, "Cannot
// verify": one more read after the limiter in `askApproval` makes waitOneRead send 50 there
// (2026-12-10 14:10 UTC+8, base 455235233 with the change of this commit, load 6.79), and no pin
// of this file fails.
//
// The limits, read 2026-12-10 13:16 (UTC+8) with curl. The Cloudflare page "D1 limits" (last
// updated 2026-11-30): "Queries per Worker invocation" 50 on Free and 1000 on Paid, one
// `db.batch()` one query; the SQL statement length 100 000 bytes; 100 bound parameters per query;
// the query duration 30 s (also the whole batch); the query result 50 MB (from 2026-11-04); a
// row 2 MB; and "a single query that attempts to modify hundreds of thousands of rows or
// hundreds of MBs of data at once will exceed execution limits". The page "Workers limits" (last
// updated 2026-11-25): "Subrequests per invocation" 50 on Free and 10 000 on Paid; a D1 query is
// a subrequest; CPU time 10 ms on Free; memory 128 MB for each isolate.

beforeEach(async () => {
  await env.DB.batch(
    [...Object.values(TABLES), "ta_limit"].map((t) => env.DB.prepare(`DELETE FROM ${t}`)),
  );
  clock.set(START);
});

const subrequests = (c: Count) => c.queries + c.fetches.length;

/** The form of a write that asks for the approval of one action, the action `k`. */
const askForm = (k: number) => ({
  effect: "write",
  approval: "always",
  details: JSON.stringify({ path: `${k}.txt` }),
});

const useForm = (rs: Client, token: string, fields: Record<string, string> = {}) =>
  clientPost(rs, "/oauth/agents/use", { token, tool: "search", effect: "read", ...fields });

/** A chain of `depth` grants from the user token, each a delegation of C: the tokens, root first. */
async function chain(
  w: { setup: Engine; c: Client; u: Tokens },
  depth: number,
  extra: (d: number) => Record<string, string> = () => ({}),
): Promise<Tokens[]> {
  const out: Tokens[] = [];
  let subject = w.u.access_token;
  for (let d = 1; d <= depth; d++) {
    const t = await tokens(await w.setup.handle(await delegation(w.c, subject, extra(d))));
    out.push(t);
    subject = t.access_token;
  }
  return out;
}

/**
 * The worst world of agent-receipts-budget.test.ts (rulings T9-R2 of plan 14a and C38 of plan
 * 14b): I is a `private_key_jwt` resource server by `jwks_uri` (1 fetch on a cold isolate), last
 * seen a day ago; C is a pairwise client; the grant is at depth 5 with units and perMinute.
 */
async function worstWorld(
  opts: Options,
  afterSignIn?: (setup: Engine, cookie: string) => Promise<void>,
) {
  const all: Options = { maxDepth: 5, ...opts };
  const setup = engineOn(env.DB, all);
  const rs = await clientOf(
    setup,
    {
      name: "Key server",
      authMethod: "private_key_jwt",
      grantTypes: ["client_credentials"],
      credentialsScopes: ["read"],
      introspect: true,
    },
    true,
  );
  const c = await clientOf(setup, {
    name: "Pairwise app",
    authMethod: "client_secret_basic",
    redirectUris: [REDIRECT],
    grantTypes: FULL,
    subjectType: "pairwise",
  });
  const cookie = await signIn(setup);
  await afterSignIn?.(setup, cookie);
  const u = await userToken(setup, c, cookie);
  const tree = await chain({ setup, c, u }, 5, (d) => ({
    budget: JSON.stringify({ units: 10_000 - d, per_minute: 1000 }),
  }));
  const token = tree[4]?.access_token ?? "";
  const gid = gidOf(token);
  const userId = (await grantOf(gid)).userId;
  /** One ask of the action `k`, not counted: its `approval_id`. */
  const ask = async (k: number) => {
    const res = await setup.handle(await useForm(rs, token, askForm(k)));
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.decision).toBe("wait");
    return String(body.approval_id);
  };
  const decide = async (approvalId: string, decision: "allow" | "deny") => {
    const r = await setup.api.oauth?.decideApproval?.({ userId, approvalId, decision });
    expect(r?.ok).toBe(true);
  };
  return { setup, rs, token, gid, cookie, userId, ask, decide, opts: all };
}

/** The approval rows of grant `gid`, read with no count. */
const approvalsOf = (gid: string) =>
  raw().findMany("agentApproval", [{ field: "grantId", op: "eq", value: gid }]);

/** The head of each use of the worst world: the 11 statements of plan 14b to the grant read. */
const HEAD = [
  "INSERT ta_limit",
  "SELECT ta_meta",
  "SELECT ta_oauth_client",
  "UPDATE ta_oauth_client",
  "INSERT ta_verification",
  "INSERT ta_limit",
  "SELECT ta_jwk",
  "SELECT ta_oauth_client",
  "SELECT ta_oauth_subject",
  "SELECT ta_user",
  "SELECT ta_agent_grant",
];
const APPROVAL = "SELECT ta_agent_approval";

/**
 * The pins of the use rows. The first run had each pin at 0 and failed; the counts below are that
 * run's: 2026-12-10 13:18 (UTC+8) on Miniflare before the landing of this commit, base
 * da4973c0a with the change of plan 14c Task 12, Apple M5 Max, 18 cores, one-minute load 16.36 at
 * the start of the run (a count of statements does not depend on the load). Each has the
 * `jwks_uri` fetch of the worst world.
 */
const MEASURED_ROWS = {
  // The live read holds the named row, so no read by id; then the lease (one update of
  // `notifyDueAt`), the limiter `agents-approval:user`, the user read, the port, and the clear.
  renotice: {
    queries: 16,
    fetches: 1,
    port: 1,
    subrequests: 18,
    list: [
      ...HEAD,
      APPROVAL,
      "UPDATE ta_agent_approval",
      "INSERT ta_limit",
      "SELECT ta_user",
      "UPDATE ta_agent_approval",
    ],
  },
  // The live read, the limiter `agents-deny:grant`, `actorsOf`, and the receipt at its first try.
  denied: {
    queries: 17,
    fetches: 1,
    port: 0,
    subrequests: 18,
    list: [
      ...HEAD,
      APPROVAL,
      "INSERT ta_limit",
      "SELECT ta_agent_grant",
      "? (batch)",
      "? (batch)",
      "INSERT ta_agent_receipt",
    ],
  },
  // Past A11 (1): the count of the live read refuses; no limiter call, no insert, no receipt.
  pendingMax: { queries: 12, fetches: 1, port: 0, subrequests: 13, list: [...HEAD, APPROVAL] },
  // Past A11 (2): the limiter `agents-approval:grant` refuses; no insert, no receipt.
  asksMax: {
    queries: 13,
    fetches: 1,
    port: 0,
    subrequests: 14,
    list: [...HEAD, APPROVAL, "INSERT ta_limit"],
  },
};

describe("the use rows of an approval on D1 (plan 14c Task 12)", () => {
  it("renotice, denied, and bounded (A11 (1) and (2)): the subrequests of one use, each at or under 49", async () => {
    const out: Record<string, unknown> = {};
    const port = { calls: 0, fail: false };
    const opts: Options = {
      agents: {
        approval: {
          notify: {
            send: async () => {
              port.calls += 1;
              if (port.fail) throw new Error("the notice did not go");
            },
          },
        },
      },
    };
    /** One counted use of the action `k` in the world `w`, with the port calls of that use. */
    const counted = async (w: Awaited<ReturnType<typeof worstWorld>>, fields: object) => {
      port.calls = 0;
      const req = await useForm(w.rs, w.token, fields as Record<string, string>);
      const r = await invocation((auth) => auth.handle(req), w.opts);
      const body = (await r.value.json()) as Record<string, unknown>;
      return {
        body,
        row: {
          queries: r.count.queries,
          fetches: r.count.fetches.length,
          port: port.calls,
          subrequests: subrequests(r.count) + port.calls,
          list: listOf(r.count),
        },
      };
    };
    // Renotice: the port threw at the ask, so `notifyDueAt` stays. 30 s later a poll takes the
    // lease and calls the port again (the state table "set, at or before now").
    {
      const w = await worstWorld(opts);
      port.fail = true;
      const id = await w.ask(0);
      port.fail = false;
      expect((await approvalsOf(w.gid))[0]?.notifyDueAt).not.toBeNull();
      clock.set(new Date(START.getTime() + 30_000));
      const r = await counted(w, { ...askForm(0), approval_id: id });
      expect(r.body).toMatchObject({ decision: "wait", approval_id: id });
      expect((await approvalsOf(w.gid))[0]?.notifyDueAt).toBeNull();
      out.renotice = r.row;
    }
    // Denied: the user denied the row, so the use denies `approval_denied` with its receipt.
    {
      const w = await worstWorld(opts);
      const id = await w.ask(0);
      await w.decide(id, "deny");
      const r = await counted(w, { ...askForm(0), approval_id: id });
      expect(r.body).toEqual({ decision: "deny", reason: "approval_denied" });
      const receipts = await raw().findMany("agentReceipt", [
        { field: "grantId", op: "eq", value: w.gid },
      ]);
      expect(receipts.map((x) => [x.decision, x.reason])).toContainEqual([
        "deny",
        "approval_denied",
      ]);
      out.denied = r.row;
    }
    // Bounded (1): 3 pending rows of the grant (AGENT_APPROVALS_PENDING_MAX), and a 4th action.
    {
      const w = await worstWorld(opts);
      for (let k = 0; k < 3; k++) await w.ask(k);
      const r = await counted(w, askForm(3));
      expect(r.body).toEqual({ decision: "deny", reason: "rate_limited" });
      expect(await approvalsOf(w.gid)).toHaveLength(3);
      out.pendingMax = r.row;
    }
    // Bounded (2): 6 asks in 10 minutes (AGENT_APPROVAL_ASKS), each decided, so no row is
    // pending, and a 7th action.
    {
      const w = await worstWorld(opts);
      for (let k = 0; k < 6; k++) await w.decide(await w.ask(k), "deny");
      const r = await counted(w, askForm(6));
      expect(r.body).toEqual({ decision: "deny", reason: "rate_limited" });
      expect(await approvalsOf(w.gid)).toHaveLength(6);
      out.asksMax = r.row;
    }
    for (const [name, v] of Object.entries(out))
      console.log(`MEASURED approvalRow ${name} ${JSON.stringify(v)}`);
    for (const v of Object.values(out))
      expect((v as { subrequests: number }).subrequests).toBeLessThanOrEqual(49);
    for (const name of ["pendingMax", "asksMax"])
      expect((out[name] as { list: string[] }).list).not.toContain("INSERT ta_agent_approval");
    expect(out).toEqual(MEASURED_ROWS);
  });
});

/**
 * The pins of the live read and the tree view (rulings A22 and A12), in the conditions of
 * MEASURED_ROWS; the first run had the pin at 0 and failed. The live read reads the 3 live rows
 * only: the range `expires_at > ?` of the index `[grant_id, expires_at]`. The tree view sends 9
 * queries (Task 7 pinned 8 and 9 with fewer rows) and shows the 100 rows.
 *
 * The approval read of the view (final fix wave of plan 14c, item 30): it orders by
 * `expires_at` desc, the order of the index `[user_id, expires_at]`, so its plan has no temp
 * B-tree and the LIMIT of 101 bounds the rows read. It reads 100 rows for the 100 live rows.
 * Before, it ordered by `id`: the sort of a temp B-tree came before the LIMIT, and the read read
 * 200 rows, 2 for each live row of the user. Measured 2026-12-10 15:16 (UTC+8) on Miniflare,
 * base 2648a523c with the change of this commit, Apple M5 Max, 18 cores, one-minute load 19.10
 * (a count of rows does not depend on the load); the first run had the pin at 0 and failed.
 *
 * Plan 14c Task 12b (ruling A40): the day of asks no longer leaves 864 old rows. Each ask deletes
 * the dead rows of its grant, so the old rows are those of the last window only (`rows`). The
 * live read skips dead rows by its range in each case (Task 12 measured it with 864 of them).
 */
const MEASURED_READS = {
  // Plan 14c Task 12b (ruling A40): the rows of the grant after the day, before and after the 3
  // new asks: [rows, rows past expiresAt]. Before A40 the grant held 867 rows, 864 of them dead.
  // Task 12b measured them 2026-12-10 13:53 (UTC+8) on Miniflare before the landing of this
  // commit, one-minute load 11.80; the first run had the pin at 0 and failed. Measured again
  // 2026-12-10 14:11 (UTC+8), base 455235233 with the change of this commit, Apple M5 Max, 18
  // cores, one-minute load 7.15: the same.
  rows: { stopped: [6, 6], afterAsks: [3, 0] },
  live: {
    rowsRead: 3,
    plan: [
      "SEARCH ta_agent_approval USING INDEX ix_ta_agent_approval__grant_id__expires_at (grant_id=? AND expires_at>?)",
    ],
  },
  view: {
    queries: 9,
    shown: 100,
    // Item 30: 200 before the change, with the plan row "USE TEMP B-TREE FOR ORDER BY".
    rowsRead: 100,
    plan: [
      "SEARCH ta_agent_approval USING INDEX ix_ta_agent_approval__user_id__expires_at (user_id=? AND expires_at>?)",
    ],
  },
};

/** The roots of the user in the scene past the cap of the tree view, each with 3 pending rows. */
const VIEW_ROOTS = 50;

/**
 * The tree view past AGENT_APPROVALS_VIEW_MAX (review M1 of plan 14c Task 12): 150 live pending
 * rows of one user. Measured 2026-12-10 14:09 (UTC+8) on Miniflare, base 455235233 with the change
 * of this commit, Apple M5 Max, 18 cores, one-minute load 9.92; the first run had the pin at 0
 * and failed. The view still sends 9 queries and shows 100 rows, and `approvalsTruncated` is
 * true. Then the approval read read 300 rows: 2 for each of the 150 live rows, so the rows read
 * grew with the live rows of the user.
 *
 * Final fix wave of plan 14c, item 30: the read orders by the index, so its plan has no temp
 * B-tree, and it reads 101 rows, the LIMIT, for 150 live rows. The rows read no longer grow with
 * the live rows of the user. Measured 2026-12-10 15:16 (UTC+8) on Miniflare, base 2648a523c with
 * the change of this commit, Apple M5 Max, 18 cores, one-minute load 19.10; the first run had the
 * pin at 0 and failed.
 */
const MEASURED_VIEW_PAST_CAP = {
  live: 150,
  queries: 9,
  shown: 100,
  // Item 30: 300 before the change.
  rowsRead: 101,
  plan: [
    "SEARCH ta_agent_approval USING INDEX ix_ta_agent_approval__user_id__expires_at (user_id=? AND expires_at>?)",
  ],
  truncated: [true],
};

describe("the live read and the tree view with a day of old approvals on D1 (plan 14c Task 12, ruling A22)", () => {
  it("one grant after a day of asks at the cap, then 3 live rows; a user with 100 pending rows: the rows of the grant, the rows read, and the query plans", async () => {
    // A grant of 48 hours, so a day of asks fits its life. Each row of the day comes from the
    // product: 6 asks of new actions in each 10 minutes (AGENT_APPROVAL_ASKS), the first 3 denied
    // by the user so the next 3 pass AGENT_APPROVALS_PENDING_MAX. The test clock moves 601 s for
    // each window, past the `ttlMinutes` (10) of each row and the 600 s of the limiter. The
    // agent token lives at most 15 minutes, so each window starts with a refresh.
    const opts: Options = { agents: { maxLifeHours: 48 } };
    const setup = engineOn(env.DB, opts);
    const c = await clientOf(setup, {
      name: "Mail app",
      authMethod: "client_secret_basic",
      redirectUris: [REDIRECT],
      grantTypes: FULL,
    });
    const rs = await clientOf(setup, {
      name: "Mail server",
      authMethod: "client_secret_basic",
      grantTypes: ["client_credentials"],
      credentialsScopes: ["read"],
      introspect: true,
    });
    const cookie = await signIn(setup);
    let u = await userToken(setup, c, cookie);
    let g = await tokens(await setup.handle(await delegation(c, u.access_token)));
    const gid = gidOf(g.access_token);
    const userId = (await grantOf(gid)).userId;
    const refresh = async (t: Tokens) =>
      tokens(
        await setup.handle(
          await clientPost(c, "/oauth/token", {
            grant_type: "refresh_token",
            refresh_token: t.refresh_token ?? "",
            resource: RESOURCE,
          }),
        ),
      );
    const ask = async (token: string, k: number) => {
      const res = await setup.handle(await useForm(rs, token, askForm(k)));
      const body = (await res.json()) as Record<string, unknown>;
      expect(body.decision).toBe("wait");
      return String(body.approval_id);
    };
    const deny = async (approvalId: string) => {
      const r = await setup.api.oauth?.decideApproval?.({ userId, approvalId, decision: "deny" });
      expect(r?.ok).toBe(true);
    };
    const WINDOWS = 144;
    let k = 0;
    for (let n = 0; n < WINDOWS; n++) {
      clock.set(new Date(START.getTime() + n * 601_000));
      if (n > 0) g = await refresh(g);
      const first = [await ask(g.access_token, k++), await ask(g.access_token, k++)];
      first.push(await ask(g.access_token, k++));
      for (const id of first) await deny(id);
      for (let i = 0; i < 3; i++) await ask(g.access_token, k++);
    }
    const at = new Date(START.getTime() + WINDOWS * 601_000);
    clock.set(at);
    // Ruling A40: each ask deleted the dead rows of the windows before it. So the grant that
    // stopped asking after the day holds only the 6 rows of its last window, each dead now.
    const stopped = await approvalsOf(gid);
    g = await refresh(g);
    const live = [k, k + 1, k + 2];
    for (const a of live) await ask(g.access_token, a);
    const rows = await approvalsOf(gid);
    const dead = (list: { expiresAt: Date }[]) => list.filter((r) => r.expiresAt <= at).length;
    // The live read of one poll of a live action: the statement of `liveApproval`.
    const poll = await useForm(rs, g.access_token, askForm(live[0] ?? 0));
    const polled = await invocation((auth) => auth.handle(poll), opts);
    expect(((await polled.value.json()) as { decision: string }).decision).toBe("wait");
    const liveRead = polled.count.reads.find((r) =>
      /FROM ta_agent_approval WHERE grant_id = \? AND expires_at > \?/.test(r.sql),
    );
    if (liveRead === undefined) throw new Error("no live read");
    const planOf = async (read: { sql: string; values: unknown[] }) =>
      (
        await env.DB.prepare(`EXPLAIN QUERY PLAN ${read.sql}`)
          .bind(...read.values)
          .all<{ detail: string }>()
      ).results.map((r) => r.detail);
    // The tree view: 97 pending rows of 33 more roots, so the user holds 100 live pending rows.
    u = await refresh(u);
    for (let r = 0; r < 33; r++) {
      const t = await tokens(await setup.handle(await delegation(c, u.access_token)));
      for (let i = 0; i < (r < 32 ? 3 : 1); i++) await ask(t.access_token, 10_000 + r * 3 + i);
    }
    const view = await invocation(
      (auth) => auth.handle(new Request(`${ISSUER}/oauth/grants`, { headers: { cookie } })),
      opts,
    );
    expect(view.value.status).toBe(200);
    const body = (await view.value.json()) as {
      grants: { agents: { approvals?: unknown[] }[] }[];
    };
    const shown = body.grants.flatMap((x) => x.agents).flatMap((a) => a.approvals ?? []);
    const viewRead = view.count.reads.find((r) =>
      /FROM ta_agent_approval WHERE user_id = \?/.test(r.sql),
    );
    if (viewRead === undefined) throw new Error("no view read");
    const out = {
      rows: {
        stopped: [stopped.length, dead(stopped)],
        afterAsks: [rows.length, dead(rows)],
      },
      live: { rowsRead: liveRead.rows, plan: await planOf(liveRead) },
      view: {
        queries: view.count.queries,
        shown: shown.length,
        rowsRead: viewRead.rows,
        plan: await planOf(viewRead),
      },
    };
    console.log(`MEASURED reads ${JSON.stringify(out)}`);
    expect(out.view.queries).toBeLessThanOrEqual(50);
    expect(out).toEqual(MEASURED_READS);
  }, 600_000);

  it("the tree view of a user with more live pending rows than AGENT_APPROVALS_VIEW_MAX: the read uses the index order with no temp B-tree, reads the LIMIT of rows only, and approvalsTruncated is true", async () => {
    // Review M1 of Task 12 found a read that sorted by id with a temp B-tree, so it read each
    // live row of the user before its LIMIT; item 30 of the final fix wave orders it by the
    // index. The product makes each row: 50 roots of one user, each with 3 pending asks
    // (AGENT_APPROVALS_PENDING_MAX), inside the window of each grant.
    const setup = engineOn(env.DB, {});
    const c = await clientOf(setup, {
      name: "Mail app",
      authMethod: "client_secret_basic",
      redirectUris: [REDIRECT],
      grantTypes: FULL,
    });
    const rs = await clientOf(setup, {
      name: "Mail server",
      authMethod: "client_secret_basic",
      grantTypes: ["client_credentials"],
      credentialsScopes: ["read"],
      introspect: true,
    });
    const cookie = await signIn(setup);
    const u = await userToken(setup, c, cookie);
    let k = 0;
    for (let r = 0; r < VIEW_ROOTS; r++) {
      const t = await tokens(await setup.handle(await delegation(c, u.access_token)));
      for (let i = 0; i < 3; i++) {
        const res = await setup.handle(await useForm(rs, t.access_token, askForm(k++)));
        expect(((await res.json()) as Record<string, unknown>).decision).toBe("wait");
      }
    }
    const view = await invocation(
      (auth) => auth.handle(new Request(`${ISSUER}/oauth/grants`, { headers: { cookie } })),
      {},
    );
    expect(view.value.status).toBe(200);
    const body = (await view.value.json()) as {
      grants: { approvalsTruncated: boolean; agents: { approvals?: unknown[] }[] }[];
    };
    const shown = body.grants.flatMap((x) => x.agents).flatMap((a) => a.approvals ?? []);
    const viewRead = view.count.reads.find((r) =>
      /FROM ta_agent_approval WHERE user_id = \?/.test(r.sql),
    );
    if (viewRead === undefined) throw new Error("no view read");
    const plan = (
      await env.DB.prepare(`EXPLAIN QUERY PLAN ${viewRead.sql}`)
        .bind(...viewRead.values)
        .all<{ detail: string }>()
    ).results.map((r) => r.detail);
    const out = {
      live: k,
      queries: view.count.queries,
      shown: shown.length,
      rowsRead: viewRead.rows,
      plan,
      truncated: body.grants.map((x) => x.approvalsTruncated),
    };
    console.log(`MEASURED viewPastCap ${JSON.stringify(out)}`);
    expect(out.queries).toBeLessThanOrEqual(50);
    expect(out).toEqual(MEASURED_VIEW_PAST_CAP);
  }, 600_000);

  /**
   * Plan 14c Task 12b (ruling A40): the most rows that one grant can hold at one time through the
   * product, with the shared D1 limiter. The window of `agents-approval:grant` starts at its first
   * call, and a row ends `ttlMinutes` (10) after its ask. One ask at t, 5 asks at t + 599 s (the
   * window is full), then 6 asks at t + 600 s (a new window): the ask at t + 600 s deleted the row
   * of t, which ended then. So 11 rows, 2 x AGENT_APPROVAL_ASKS.max - 1, live at one time, and all
   * dead from t + 1200 s on (the 6 rows of t + 600 s end then). A grant that stops asking keeps
   * these rows until its grant row goes: agent-sweep-budget.test.ts deletes that many for each
   * grant of a page. The user denies each
   * row, so AGENT_APPROVALS_PENDING_MAX does not refuse an ask. Task 12b measured 11 and 11 on
   * 2026-12-10 before the landing of this commit. Measured again 2026-12-10 14:11 (UTC+8) on
   * Miniflare, base 455235233 with the change of this commit, Apple M5 Max, 18 cores, one-minute
   * load 7.15: 11 and 11.
   */
  it("the most rows of one grant through the product: 2 x AGENT_APPROVAL_ASKS.max - 1 = 11 at one time", async () => {
    const setup = engineOn(env.DB, {});
    const c = await clientOf(setup, {
      name: "Mail app",
      authMethod: "client_secret_basic",
      redirectUris: [REDIRECT],
      grantTypes: FULL,
    });
    const rs = await clientOf(setup, {
      name: "Mail server",
      authMethod: "client_secret_basic",
      grantTypes: ["client_credentials"],
      credentialsScopes: ["read"],
      introspect: true,
    });
    const u = await userToken(setup, c, await signIn(setup));
    let g = await tokens(await setup.handle(await delegation(c, u.access_token)));
    const gid = gidOf(g.access_token);
    const userId = (await grantOf(gid)).userId;
    // The agent token lives at most 15 minutes, so each time step starts with a refresh.
    const refresh = async () => {
      g = await tokens(
        await setup.handle(
          await clientPost(c, "/oauth/token", {
            grant_type: "refresh_token",
            refresh_token: g.refresh_token ?? "",
            resource: RESOURCE,
          }),
        ),
      );
    };
    let k = 0;
    const askDeny = async () => {
      const res = await setup.handle(await useForm(rs, g.access_token, askForm(k++)));
      const body = (await res.json()) as Record<string, unknown>;
      expect(body.decision).toBe("wait");
      const approvalId = String(body.approval_id);
      const r = await setup.api.oauth?.decideApproval?.({ userId, approvalId, decision: "deny" });
      expect(r?.ok).toBe(true);
    };
    const most = { rows: 0 };
    const count = async () => {
      most.rows = Math.max(most.rows, (await approvalsOf(gid)).length);
    };
    await askDeny();
    clock.set(new Date(START.getTime() + 599_000));
    await refresh();
    for (let i = 0; i < 5; i++) await askDeny();
    // The window of the limiter is full: a 7th ask in it is refused, with no row.
    const refused = await setup.handle(await useForm(rs, g.access_token, askForm(k++)));
    expect(((await refused.json()) as Record<string, unknown>).reason).toBe("rate_limited");
    clock.set(new Date(START.getTime() + 600_000));
    await refresh();
    for (let i = 0; i < 6; i++) {
      await askDeny();
      await count();
    }
    const rows = await approvalsOf(gid);
    const end = new Date(START.getTime() + 1_199_000);
    console.log(`MEASURED mostRows ${JSON.stringify({ most: most.rows, rows: rows.length })}`);
    expect([most.rows, rows.length]).toEqual([11, 11]);
    expect(rows.every((r) => r.expiresAt.getTime() <= end.getTime() + 1000)).toBe(true);
  });
});

/** The RP of the passkey proof: the page of core runs at `baseURL`. */
const RP = { rpID: "api.example.com", rpName: "Example", origins: [BASE] };
const MINUTE_MS = 60_000;

/** A base64url text with its last byte changed: a bad signature. */
function lastByteFlipped(text: string): string {
  const b64 = text.replaceAll("-", "+").replaceAll("_", "/");
  const bytes = Uint8Array.from(atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4)), (c) =>
    c.charCodeAt(0),
  );
  bytes[bytes.length - 1] = (bytes[bytes.length - 1] ?? 0) ^ 0xff;
  return btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
}

/**
 * The worst world of this file in the mode `presence`, with the cookie of U and, in mode
 * `"passkey"`, one passkey of U from the registration of core with a `SoftAuthenticator`.
 * Mode `"passkey"` sets `passkeyAgeMinutes: 0`, because the world uses the passkey at once. The
 * age rule reads no row (it tests the passkey row that the proof reads), so the counts are the
 * counts of an old passkey under the default age.
 *
 * With `aged` (extension of plan 14d, Task 13), mode `"passkey"` keeps the default age (1440):
 * the sign-in and the registration run 1441 minutes before START, and the rest of the world at
 * START. So the passkey is old enough by the clock, not by a config of 0.
 */
async function presenceWorld(presence: "none" | "fresh" | "passkey", aged = false) {
  const opts: Options = {
    passkey: RP,
    agents: {
      approval: {
        presence,
        ...(presence === "passkey" && !aged ? { passkeyAgeMinutes: 0 } : {}),
      },
    },
  };
  const soft = await SoftAuthenticator.create({ rpID: RP.rpID, origin: BASE });
  const register = async (setup: Engine, cookie: string) => {
    const session = await setup.api.getSession(cookie.split("=")[1] ?? "");
    if (!session) throw new Error("no session");
    const options = await setup.api.passkeyRegistrationOptions({ session });
    if (!options.ok) throw new Error(options.code);
    const stored = await setup.api.verifyPasskeyRegistration({
      session,
      response: await soft.register(
        options.value.challenge,
        new TextEncoder().encode(session.user.id),
      ),
    });
    if (!stored.ok) throw new Error(stored.code);
  };
  if (presence === "passkey" && aged) {
    clock.set(new Date(START.getTime() - 1441 * MINUTE_MS));
    const w = await worstWorld(opts, async (setup, cookie) => {
      await register(setup, cookie);
      clock.set(START);
    });
    return { ...w, soft };
  }
  const w = await worstWorld(opts);
  if (presence === "passkey") await register(w.setup, w.cookie);
  return { ...w, soft };
}
type PresenceWorld = Awaited<ReturnType<typeof presenceWorld>>;

/** The GET of the approve page of `id` with the cookie of U. */
const pageGet = (w: PresenceWorld, id: string) =>
  new Request(`${ISSUER}/oauth/approve?id=${encodeURIComponent(id)}`, {
    headers: { cookie: w.cookie, "cf-connecting-ip": IP },
  });

/** The POST of the approve form with the cookie of U and Origin `baseURL`. */
const pagePost = (w: PresenceWorld, fields: Record<string, string>) =>
  formPost("/oauth/approve", fields, { cookie: w.cookie, origin: BASE });

/** The POST of the options route for `id`, as the page script sends it. */
const optionsPost = (w: PresenceWorld, id: string) =>
  new Request(`${ISSUER}/oauth/approve/passkey/options`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin: BASE,
      "cf-connecting-ip": IP,
      cookie: w.cookie,
    },
    body: JSON.stringify({ id }),
  });

/** The assertion of U for the approval `id`, from the options route of the setup engine (not counted). */
async function assertionFor(w: PresenceWorld, id: string) {
  const res = await w.setup.handle(optionsPost(w, id));
  expect(res.status).toBe(200);
  const options = (await res.json()) as { challenge: string };
  return w.soft.authenticate(options.challenge);
}

/**
 * The session read of the request (`resolveSession`): the schema check of the cold adapter, the
 * session, its user, and the read of the pending-end rows of the user (`revokedFor`). That read
 * runs because the session began at the time of the last write of the user (the test clock
 * stands still, so the magic link writes both at one time); a session that began after that
 * write skips it. So the counts are the worst case of this read. A sliding
 * refresh of the session adds one update; no call below is at the refresh point.
 */
const SESSION_HEAD = [
  "SELECT ta_meta",
  "SELECT ta_session",
  "SELECT ta_user",
  "SELECT ta_verification",
];
/** `approvalView`: the approval, its grant, and the client. */
const VIEW = ["SELECT ta_agent_approval", "SELECT ta_agent_grant", "SELECT ta_oauth_client"];
/** The POST: the count of the approve page (`approveLimited`), then `decidable`. */
const DECIDE = ["INSERT ta_limit", "SELECT ta_agent_approval", "SELECT ta_agent_grant"];
/** `proveApprovalPasskey`: the limiter `passkey-verify:ip`, the spend, and the passkey read. */
const PROOF = [
  "INSERT ta_limit",
  "SELECT ta_verification",
  "UPDATE ta_verification",
  "SELECT ta_passkey",
];

/**
 * The pins of the decide path of plan 14d (review focus 7, the D1 limit of 14c: each at or under
 * 49). Each is one invocation: a new engine and a cold adapter, the D1 limiter on the same
 * binding, each statement of a batch counted, and each `fetch` of the engine. The world is the
 * worst world of this file (the grant at depth 5); the decide path reads one grant row at any
 * depth. The first run had each pin at 0 and failed; the counts below are that run's: 2026-12-10
 * 22:36 (UTC+8) on Miniflare, base 07853d667 with the change of the first commit of Task 5,
 * Apple M5 Max, 18 cores, one-minute load 7.79 at the start of the run (a count of statements
 * does not depend on the load). That commit now stands on the base 9256853c4. The review ran the
 * file again on 2026-12-10 22:50 (UTC+8), base 9256853c4, with a new core build, load 3.78 to
 * 4.35: the same ten counts. No call sends a `fetch`, so each count is the D1 statements.
 */
const MEASURED_DECIDE = {
  // The page of 0.7.0: the session, the approval, the grant, and the client.
  getNone: { subrequests: 7, list: [...SESSION_HEAD, ...VIEW] },
  // Mode fresh reads no row more: the window comes from the session row.
  getFresh: { subrequests: 7, list: [...SESSION_HEAD, ...VIEW] },
  // Mode passkey: one read of the passkeys of U (`approvalPasskeyState`).
  getPasskey: { subrequests: 8, list: [...SESSION_HEAD, ...VIEW, "SELECT ta_passkey"] },
  // The count of the approve page, `decidable`, and the update.
  allowNone: { subrequests: 8, list: [...SESSION_HEAD, ...DECIDE, "UPDATE ta_agent_approval"] },
  allowFresh: { subrequests: 8, list: [...SESSION_HEAD, ...DECIDE, "UPDATE ta_agent_approval"] },
  // The 7 calls of Task 1 (with the limiter `passkey-verify:ip` of ruling P11).
  allowPasskey: {
    subrequests: 13,
    list: [...SESSION_HEAD, ...DECIDE, ...PROOF, "UPDATE ta_passkey", "UPDATE ta_agent_approval"],
  },
  // A deny reads no proof (ruling P2).
  denyPasskey: { subrequests: 8, list: [...SESSION_HEAD, ...DECIDE, "UPDATE ta_agent_approval"] },
  // The count of the approve page, `approvalView`, the limiter `passkey-options:ip`, the
  // passkeys of U, and the challenge row.
  options: {
    subrequests: 11,
    list: [
      ...SESSION_HEAD,
      "INSERT ta_limit",
      ...VIEW,
      "INSERT ta_limit",
      "SELECT ta_passkey",
      "INSERT ta_verification",
    ],
  },
  // A bad signature: the limiter, the spend, and the passkey read run; no update follows.
  allowPasskeyFailed: { subrequests: 11, list: [...SESSION_HEAD, ...DECIDE, ...PROOF] },
  // The window refuses after `decidable`, with no read more.
  allowFreshStale: { subrequests: 7, list: [...SESSION_HEAD, ...DECIDE] },
};

describe("the decide path of an approval with a proof of presence on D1 (plan 14d Task 5)", () => {
  it("the GET of the page and the POST allow in each mode, the deny and the options of mode passkey, a failed passkey proof, and a stale session of mode fresh: the subrequests of one invocation, each at or under 49", async () => {
    const out: Record<
      string,
      { queries: number; fetches: number; subrequests: number; list: string[] }
    > = {};
    /** One counted request on a cold engine of the options of `w`: its answer and its row. */
    const counted = async (w: PresenceWorld, name: string, req: Request) => {
      const r = await invocation((auth) => auth.handle(req), w.opts);
      out[name] = {
        queries: r.count.queries,
        fetches: r.count.fetches.length,
        subrequests: subrequests(r.count),
        list: listOf(r.count),
      };
      return { status: r.value.status, text: await r.value.text() };
    };
    const stateOf = async (id: string) =>
      (await raw().findOne("agentApproval", [{ field: "id", op: "eq", value: id }]))?.state;
    // Mode none.
    {
      const w = await presenceWorld("none");
      const id = await w.ask(0);
      expect((await counted(w, "getNone", pageGet(w, id))).status).toBe(200);
      expect((await counted(w, "allowNone", pagePost(w, { id, decision: "allow" }))).status).toBe(
        200,
      );
      expect(await stateOf(id)).toBe("approved");
    }
    // Mode fresh: the sign-in of U is fresh at START; 6 minutes later it is stale.
    {
      const w = await presenceWorld("fresh");
      const [a, b] = [await w.ask(0), await w.ask(1)];
      const page = await counted(w, "getFresh", pageGet(w, a));
      expect(page.status).toBe(200);
      expect(page.text).toContain('value="allow"');
      expect(
        (await counted(w, "allowFresh", pagePost(w, { id: a, decision: "allow" }))).status,
      ).toBe(200);
      expect(await stateOf(a)).toBe("approved");
      clock.set(new Date(START.getTime() + 6 * MINUTE_MS));
      expect(
        (await counted(w, "allowFreshStale", pagePost(w, { id: b, decision: "allow" }))).status,
      ).toBe(403);
      expect(await stateOf(b)).toBe("pending");
    }
    // Mode passkey.
    {
      const w = await presenceWorld("passkey");
      const [a, b, c] = [await w.ask(0), await w.ask(1), await w.ask(2)];
      const page = await counted(w, "getPasskey", pageGet(w, a));
      expect(page.status).toBe(200);
      expect(page.text).toContain("<script nonce=");
      const options = await counted(w, "options", optionsPost(w, a));
      expect(options.status).toBe(200);
      const passkey = await w.soft.authenticate(
        (JSON.parse(options.text) as { challenge: string }).challenge,
      );
      const allow = { id: a, passkey: JSON.stringify(passkey), decision: "allow" };
      expect((await counted(w, "allowPasskey", pagePost(w, allow))).status).toBe(200);
      expect(await stateOf(a)).toBe("approved");
      const deny = { id: b, passkey: "", decision: "deny" };
      expect((await counted(w, "denyPasskey", pagePost(w, deny))).status).toBe(200);
      expect(await stateOf(b)).toBe("denied");
      // The worst failure: the limiter, the spend, and the passkey read run; the signature fails.
      const good = await assertionFor(w, c);
      const bad = {
        ...good,
        response: { ...good.response, signature: lastByteFlipped(good.response.signature) },
      };
      const failed = { id: c, passkey: JSON.stringify(bad), decision: "allow" };
      expect((await counted(w, "allowPasskeyFailed", pagePost(w, failed))).status).toBe(403);
      expect(await stateOf(c)).toBe("pending");
    }
    for (const [name, v] of Object.entries(out))
      console.log(`MEASURED decide ${name} ${JSON.stringify(v)}`);
    for (const [name, v] of Object.entries(out))
      expect(v.subrequests, name).toBeLessThanOrEqual(49);
    expect(Object.values(out).every((v) => v.fetches === 0)).toBe(true);
    expect(
      Object.fromEntries(
        Object.entries(out).map(([k, v]) => [k, { subrequests: v.subrequests, list: v.list }]),
      ),
    ).toEqual(MEASURED_DECIDE);
  });
});

/** The options of the passkey change rows: mode passkey at the default age; each mail is one fetch. */
const CHANGE: Options = {
  passkey: RP,
  agents: { approval: { presence: "passkey" } },
  mailFetch: true,
};
/** The same with the password and the second factor, so the passkey method can be on. */
const FACTOR: Options = {
  ...CHANGE,
  config: {
    password: {
      hash: createPbkdf2PasswordHash({ iterations: 1000 }),
      uniformSignUp: false,
      requireVerified: false,
    },
    totp: {},
  },
};
const PASSWORD = "correct horse battery";
const DAY_MS = 1440 * MINUTE_MS;
const REQUIRED = { status: 403, body: { error: "passkey_proof_required" } };
const DELETED = { status: 200, body: { ok: true } };

/** A JSON POST of `path` with `cookie` (none for null), Origin `baseURL`, and the IP. */
const jsonPost = (cookie: string | null, path: string, body: unknown) =>
  new Request(`${ISSUER}${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin: BASE,
      "cf-connecting-ip": IP,
      ...(cookie === null ? {} : { cookie }),
    },
    body: JSON.stringify(body),
  });

/** The `name=value` part of the set-cookie line of `name`. */
const cookieOf = (res: Response, name: string) =>
  res.headers
    .getSetCookie()
    .find((line) => line.startsWith(`${name}=`))
    ?.split(";")[0] ?? "";

let passwordUsers = 0;

/** A user with a password and a verified address: a sign-up, its verify link, and a sign-in. */
async function passwordUser(setup: Engine): Promise<string> {
  const email = `p${++passwordUsers}@example.com`;
  const up = await setup.handle(jsonPost(null, "/password/sign-up", { email, password: PASSWORD }));
  expect(up.status).toBe(200);
  // The browser of the sign-up holds the sign-up proof, so the verify keeps the password.
  const token = decodeURIComponent(/token=([A-Za-z0-9_%-]+)/.exec(mail.at(-1) ?? "")?.[1] ?? "");
  const verified = await setup.handle(
    jsonPost(cookieOf(up, "__Host-tempo_signup"), "/password/verify", { token }),
  );
  expect(verified.status).toBe(200);
  const res = await setup.handle(
    jsonPost(null, "/password/sign-in", { email, password: PASSWORD }),
  );
  expect(res.status).toBe(200);
  return cookieOf(res, "__Host-tempo_session");
}

/**
 * One user with the session `cookie`. `register` adds a passkey through the in-process api, the
 * support path that applies no rule B (ruling P33). `proof` is the field of rule B: an assertion
 * over `POST /reauth/passkey/options`, sent by the setup engine (not counted).
 */
async function changeWorld(opts: Options, user: (setup: Engine) => Promise<string> = signIn) {
  const setup = engineOn(env.DB, opts);
  const cookie = await user(setup);
  const token = cookie.split("=")[1] ?? "";
  const sessionNow = async () => {
    const session = await setup.api.getSession(token);
    if (!session) throw new Error("no session");
    return session;
  };
  const userId = (await sessionNow()).user.id;
  const register = async () => {
    const session = await sessionNow();
    const soft = await SoftAuthenticator.create({ rpID: RP.rpID, origin: BASE });
    const options = await setup.api.passkeyRegistrationOptions({ session });
    if (!options.ok) throw new Error(options.code);
    const stored = await setup.api.verifyPasskeyRegistration({
      session,
      response: await soft.register(options.value.challenge, new TextEncoder().encode(userId)),
    });
    if (!stored.ok) throw new Error(stored.code);
    return { soft, id: stored.value.id };
  };
  const proof = async (soft: SoftAuthenticator) => {
    const res = await setup.handle(jsonPost(cookie, "/reauth/passkey/options", {}));
    expect(res.status).toBe(200);
    return soft.authenticate(((await res.json()) as { challenge: string }).challenge);
  };
  return { setup, cookie, userId, register, proof, opts };
}
type ChangeWorld = Awaited<ReturnType<typeof changeWorld>>;

/**
 * The pins of the two passkey changes of rule B (extension of plan 14d, contract a3d 11.4 item
 * 6: each at or under 49), in the count rule of MEASURED_DECIDE: one invocation each, a new
 * engine and a cold adapter, the D1 limiter on the same binding, each statement of a batch
 * counted, and each `fetch` (the mail port sends each mail by one `fetch`). The first run had
 * each pin at 0 and failed; the counts below are that run's: 2026-12-11 00:32 (UTC+8) on
 * Miniflare, base 962da19f8 with the change of this commit (tests only), a core build newer than
 * each file of `packages/core/src`, Apple M5 Max, 18 cores, one-minute load 4.53 at the start of
 * the run (a count of statements does not depend on the load).
 *
 * The session read is SESSION_HEAD. Rule B: one read of the passkeys of U; with a field, the
 * limiter `passkey-verify:ip`, the spend of the `reauth` challenge, the passkey read, and the
 * counter update (outside a transaction, one statement each).
 */
const RULE_B = ["SELECT ta_passkey"];
const PROVED = [
  ...RULE_B,
  "INSERT ta_limit",
  "SELECT ta_verification",
  "UPDATE ta_verification",
  "SELECT ta_passkey",
  "UPDATE ta_passkey",
];
/** One compare-and-set of the guard inside the transaction: the undo read and the update, one batch. */
const HOLD = ["? (batch)", "? (batch)"];
const MEASURED_PASSKEY_CHANGE = {
  // No field: rule B reads the passkeys, finds one, and answers 403. No limiter count.
  registerNoField: { subrequests: 5, list: [...SESSION_HEAD, ...RULE_B] },
  // The proof, then the options of 0.7.0: the passkeys (`excludeCredentials`) and the challenge.
  registerProof: {
    subrequests: 12,
    list: [...SESSION_HEAD, ...PROVED, "SELECT ta_passkey", "INSERT ta_verification"],
  },
  deleteNoField: { subrequests: 5, list: [...SESSION_HEAD, ...RULE_B] },
  // The proof, then `deletePasskey` with no factor row: the guard (`guardedRemove`), the factor
  // read, the delete, the factor read again, `waysIn` (the passkeys and the identities; the
  // password feature is off), and the notice by one `fetch`.
  deleteProof: {
    subrequests: 19,
    list: [
      ...SESSION_HEAD,
      ...PROVED,
      "SELECT ta_user",
      ...HOLD,
      "SELECT ta_second_factor",
      "DELETE ta_passkey",
      "SELECT ta_second_factor",
      "SELECT ta_passkey",
      "SELECT ta_identity",
    ],
  },
  // Ruling P34: the options had no proof, so after the spend the verify reads the passkeys of U
  // (none then), writes the row, and sends the notice `passkey_added` by one `fetch`.
  verifyRead: {
    subrequests: 9,
    list: [
      ...SESSION_HEAD,
      "SELECT ta_verification",
      "UPDATE ta_verification",
      "SELECT ta_passkey",
      "INSERT ta_passkey",
    ],
  },
  // The worst delete with a proof: the slide of the session (`UPDATE ta_session`); 4 lost rounds
  // of the guard, each a hold that matches no row and a read of the user again; the 5th hold;
  // the factor hold of the passkey method; the read of the passkeys left; `waysIn` with the
  // password; the notice by one `fetch`. With `sso.saml` on, the slide reads one cap row more
  // (sessions.ts), by reading; not measured here.
  deleteProofWorst: {
    subrequests: 36,
    list: [
      ...SESSION_HEAD,
      "UPDATE ta_session",
      ...PROVED,
      "SELECT ta_user",
      ...[1, 2, 3, 4].flatMap(() => [...HOLD, "SELECT ta_user"]),
      ...HOLD,
      "SELECT ta_second_factor",
      ...HOLD,
      "DELETE ta_passkey",
      "SELECT ta_second_factor",
      "SELECT ta_passkey",
      "SELECT ta_password",
      "SELECT ta_passkey",
      "SELECT ta_identity",
    ],
  },
};

describe("the two passkey changes of rule B on D1 (extension of plan 14d, Task 13)", () => {
  it("register options and delete, each with no field and with a good proof; the verify with the read of ruling P34; the worst delete; and the GET and the allow of mode passkey at the default age: the subrequests of one invocation, each at or under 49", async () => {
    const out: Record<
      string,
      { queries: number; fetches: number; subrequests: number; list: string[] }
    > = {};
    /** One counted request on a cold engine of the options of `w`: its answer. */
    const counted = async (w: { opts: Options }, name: string, req: Request, hooks: Hooks = {}) => {
      const r = await invocation((auth) => auth.handle(req), w.opts, hooks);
      out[name] = {
        queries: r.count.queries,
        fetches: r.count.fetches.length,
        subrequests: subrequests(r.count),
        list: listOf(r.count),
      };
      const text = await r.value.text();
      return { status: r.value.status, text };
    };
    const answerOf = (a: { status: number; text: string }) => ({
      status: a.status,
      body: JSON.parse(a.text) as unknown,
    });

    // Rule A at the default age: the GET and the allow of mode passkey with a passkey 1441
    // minutes old. They send the statements of MEASURED_DECIDE, which runs at age 0.
    {
      const w = await presenceWorld("passkey", true);
      const created = await raw().findMany("passkey", [
        { field: "userId", op: "eq", value: w.userId },
      ]);
      expect(created.map((p) => p.createdAt)).toEqual([
        new Date(START.getTime() - 1441 * MINUTE_MS),
      ]);
      const id = await w.ask(0);
      const page = await counted(w, "getPasskeyAged", pageGet(w, id));
      expect(page.status).toBe(200);
      expect(page.text).toContain("<script nonce=");
      const passkey = await assertionFor(w, id);
      const allow = { id, passkey: JSON.stringify(passkey), decision: "allow" };
      expect((await counted(w, "allowPasskeyAged", pagePost(w, allow))).status).toBe(200);
    }

    // Register options and delete: U with P1 and P2.
    {
      const w = await changeWorld(CHANGE);
      const p1 = await w.register();
      const p2 = await w.register();
      const options = (body: unknown) => jsonPost(w.cookie, "/passkey/register/options", body);
      const del = (body: unknown) => jsonPost(w.cookie, "/passkeys/delete", body);
      expect(answerOf(await counted(w, "registerNoField", options({})))).toEqual(REQUIRED);
      const proved = await counted(
        w,
        "registerProof",
        options({ passkey: await w.proof(p1.soft) }),
      );
      expect(proved.status).toBe(200);
      expect(answerOf(await counted(w, "deleteNoField", del({ id: p2.id })))).toEqual(REQUIRED);
      expect(
        answerOf(
          await counted(w, "deleteProof", del({ id: p2.id, passkey: await w.proof(p1.soft) })),
        ),
      ).toEqual(DELETED);
    }

    // The verify of ruling P34: U had no passkey at the options, so the verify reads the
    // passkeys of U once more, then writes the row and sends the notice.
    {
      const w = await changeWorld(CHANGE);
      const res = await w.setup.handle(jsonPost(w.cookie, "/passkey/register/options", {}));
      expect(res.status).toBe(200);
      const { challenge } = (await res.json()) as { challenge: string };
      const soft = await SoftAuthenticator.create({ rpID: RP.rpID, origin: BASE });
      const response = await soft.register(challenge, new TextEncoder().encode(w.userId));
      const verified = await counted(
        w,
        "verifyRead",
        jsonPost(w.cookie, "/passkey/register/verify", { response }),
      );
      expect(verified.status).toBe(200);
    }

    // The worst delete with a good proof: the session slides at this request (7 days after
    // the sign-in, fresh by a passkey re-authentication 3 minutes before); the passkey method
    // of the second factor is on, so the delete holds the factor row and reads the passkeys
    // left; a rival write of the user row before each of the first 4 compare-and-sets of the
    // guard (ROUNDS is 5, so a 5th lost round answers `conflict`); the notice `passkey_removed`
    // by one `fetch`.
    {
      const w: ChangeWorld = await changeWorld(FACTOR, passwordUser);
      const p1 = await w.register();
      const signInOptions = await w.setup.handle(
        jsonPost(null, "/passkey/authenticate/options", {}),
      );
      const { challenge } = (await signInOptions.json()) as { challenge: string };
      const enabled = await w.setup.handle(
        jsonPost(w.cookie, "/second-factor/passkey/enable", {
          password: PASSWORD,
          response: await p1.soft.authenticate(challenge),
        }),
      );
      expect(enabled.status).toBe(200);
      const p2 = await w.register();
      clock.set(new Date(START.getTime() + 7 * DAY_MS - 3 * MINUTE_MS));
      const reauth = await w.setup.handle(
        jsonPost(w.cookie, "/reauth", { passkey: await w.proof(p1.soft) }),
      );
      expect(reauth.status).toBe(200);
      clock.set(new Date(START.getTime() + 7 * DAY_MS - 2 * MINUTE_MS));
      const passkey = await w.proof(p1.soft);
      clock.set(new Date(START.getTime() + 7 * DAY_MS));
      let lost = 0;
      const rival: Hooks = {
        beforeUpdate: async (model) => {
          if (model !== "user" || lost >= 4) return;
          lost += 1;
          const where = [{ field: "id" as const, op: "eq" as const, value: w.userId }];
          const row = await raw().findOne("user", where);
          if (!row) throw new Error("no user");
          await raw().update("user", where, { updatedAt: new Date(row.updatedAt.getTime() + 1) });
        },
      };
      expect(
        answerOf(
          await counted(
            w,
            "deleteProofWorst",
            jsonPost(w.cookie, "/passkeys/delete", { id: p2.id, passkey }),
            rival,
          ),
        ),
      ).toEqual(DELETED);
      expect(lost).toBe(4);
    }

    for (const [name, v] of Object.entries(out))
      console.log(`MEASURED passkeyChange ${name} ${JSON.stringify(v)}`);
    for (const [name, v] of Object.entries(out))
      expect(v.subrequests, name).toBeLessThanOrEqual(49);
    const pinned = (names: string[]) =>
      Object.fromEntries(
        names.map((k) => [k, { subrequests: out[k]?.subrequests, list: out[k]?.list }]),
      );
    expect(pinned(["getPasskeyAged", "allowPasskeyAged"])).toEqual({
      getPasskeyAged: MEASURED_DECIDE.getPasskey,
      allowPasskeyAged: MEASURED_DECIDE.allowPasskey,
    });
    expect(pinned(Object.keys(MEASURED_PASSKEY_CHANGE))).toEqual(MEASURED_PASSKEY_CHANGE);
  });
});
