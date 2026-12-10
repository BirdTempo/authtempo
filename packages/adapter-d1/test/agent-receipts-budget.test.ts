import { env } from "cloudflare:test";
import { TABLES } from "@authtempo/core/sql";
import { beforeEach, describe, expect, it } from "vitest";
import { failedCredentials, READERS, type Reader, type Sent } from "./agent-failed-credential.js";
import {
  atResource,
  type Client,
  type Count,
  clientOf,
  clientPost,
  clock,
  delegation,
  type Engine,
  engineOn,
  esKey,
  FULL,
  gidOf,
  grantOf,
  type Hooks,
  ISSUER,
  invocation,
  listOf,
  MAIL_API,
  type Options,
  REDIRECT,
  raw,
  START,
  signIn,
  TOKEN_URL,
  type Tokens,
  tokens,
  userToken,
} from "./agent-grants-world.js";

// The receipts, the taint, and the canaries of plan 14b on a real D1 binding (Task 12).
//
// The limits, read 2026-12-09 with curl. The Cloudflare page "D1 limits" (last updated
// 2026-11-30) gives "Queries per Worker invocation" as 1000 on Workers Paid and 50 on Free, and
// says that one `db.batch()` counts as one query against that limit. The page "Workers limits"
// (last updated 2026-11-25) gives "Subrequests per invocation" as 50 on Workers Free and 10,000
// on Workers Paid, and names a D1 query and a `fetch` each a subrequest. So one invocation
// counts its D1 queries, its D1 limiter upserts, and its `fetch` calls on one limit of 50
// (rulings T15-R1 and T15-R2 of plan 14a). The view of agent-grants-world.ts counts each
// statement of a batch, so it never counts less than D1 does.
//
// Each count is of one invocation: a new engine and a new adapter. So each count holds the
// schema check of a cold adapter (`SELECT ta_meta`). The D1 limiter runs on the same binding,
// so each `limit` call is one upsert (`INSERT ta_limit`). A D1 update inside a transaction sends
// 2 statements in one batch, the undo read and the update; the view shows the batch as
// `(batch) (batch)`.
//
// Measured 2026-12-09 on Miniflare, head 16cd88421 with the files of this task, Apple M5 Max,
// 18 cores. The one-minute load of each run is in the comment of its pin. Measured again in the
// fix round after the review: 2026-12-09 18:22 (UTC+8), head 70bac441a with the files of the
// round (rulings C42 and C44 in the code), the same machine, one-minute load 13.30. Each pin of
// this file holds at that head; a pin that moved names the round beside it.
//
// MEASURED_ON_D1_FH (ruling A53 (1), lane FH of the final fix wave): measured 2026-12-10 16:12
// (UTC+8) on Miniflare, base 907bdc9f8 with the change of this commit, Apple M5 Max, 18 cores,
// one-minute load 3.00. The run with 9 tries before the change gave each old pin (4 red); the
// run with 8 gave each new pin.

const SCHEMA = "SELECT ta_meta";
const LIMIT = "INSERT ta_limit";
const GRANT = "SELECT ta_agent_grant";
const UPDATE = "UPDATE ta_agent_grant";
const RECEIPT = "INSERT ta_agent_receipt";
const CANARY = "SELECT ta_agent_canary";
const USER = "SELECT ta_user";
/** The two statements of one update in a D1 transaction: the undo read and the update, one batch. */
const TX_UPDATE = ["? (batch)", "? (batch)"];
/** A won try of a write with a receipt: the update of `seq` in a transaction, then the insert. */
const WON = [...TX_UPDATE, RECEIPT];
/** A lost try with a receipt: the update in a transaction, then the read again. */
const LOST = (n: number) => Array.from({ length: n }, () => [...TX_UPDATE, GRANT]).flat();
/** A lost try with no receipt: the update, then the read again. */
const READ_LOST = (n: number) => Array.from({ length: n }, () => [UPDATE, GRANT]).flat();

/** The head of a use route call by `client_secret_basic` (plan 14a, MEASURED_ROUTE). */
const ROUTE_HEAD = [
  LIMIT,
  SCHEMA,
  "SELECT ta_oauth_client",
  LIMIT,
  "SELECT ta_jwk",
  "SELECT ta_oauth_client",
  USER,
  GRANT,
];

/** The head of each worst call: the 13 subrequests of plan 14a with the fetch, less the rate limit. */
const WORST_HEAD = [
  LIMIT,
  SCHEMA,
  "SELECT ta_oauth_client",
  "UPDATE ta_oauth_client",
  "INSERT ta_verification",
  LIMIT,
  "SELECT ta_jwk",
  "SELECT ta_oauth_client",
  "SELECT ta_oauth_subject",
  USER,
  GRANT,
];

/**
 * The lists of a decoy trip of a grant: the action, its second run, the receipt. Ruling C45 of
 * plan 14b: the action has no transaction, so it sends 1 statement, not the 2 of `TX_UPDATE`
 * (measured 2026-12-09 19:03 (UTC+8), head 7fc445c22 with the change of lane FA, one-minute
 * load 15.10).
 */
const DECOY_END = [UPDATE, UPDATE, GRANT, ...WON];
/**
 * Ruling A49 (final fix wave, lane FG): each run of the action of "read-only" is two updates, the
 * clean rows and then the rows that a use tainted, so a decoy trip with "read-only" sends 2 more.
 */
const DECOY_READ_ONLY = [UPDATE, UPDATE, UPDATE, UPDATE, GRANT, ...WON];
/** The mark of a canary, with no transaction (ruling C45). */
const MARK = "UPDATE ta_agent_canary";
/**
 * Plan 14c, ruling A14: a trip that owes its signal writes `tripDueAt` and `tripOwed` on its grant
 * row before the action, and clears them after its last signal step. Each is one update with no
 * transaction, so 1 statement (measured 2026-12-10 13:09 (UTC+8) before the landing of this
 * commit, base da4973c0a with the change of plan 14c Task 12, Apple M5 Max, 18 cores, one-minute
 * load 7.80).
 */
const OWE = UPDATE;
const CLEAR = UPDATE;

/**
 * The pins, measured 2026-12-09 17:13 (UTC+8) on Miniflare, head 16cd88421 with the files of
 * this task, Apple M5 Max, 18 cores, one-minute load 9.58 at the start of the run. Each first
 * run had each pin at 0 and failed; the counts below are that run's.
 */
const MEASURED = {
  /** The use rows of the plan, by `client_secret_basic`, a root grant. */
  route: {
    // The count of eb66ffca8 (plan 14a, MEASURED_ROUTE.none): no new call.
    read: { queries: 8, fetches: [], list: ROUTE_HEAD },
    // +3: the update of `seq` in a transaction (2) and the insert of the receipt.
    readAll: { queries: 11, fetches: [], list: [...ROUTE_HEAD, ...WON] },
    // The rate limit, then the spend, the number, and the receipt in one transaction.
    writeBudget: { queries: 12, fetches: [], list: [...ROUTE_HEAD, LIMIT, ...WON] },
    // The count of eb66ffca8: no budget and no receipt send no update.
    writeOff: { queries: 8, fetches: [], list: ROUTE_HEAD },
    // +1: the update that sets the taint (ruling P-R6).
    untrusted: { queries: 9, fetches: [], list: [...ROUTE_HEAD, UPDATE] },
    // +4: the limiter `agents-deny:grant`, then `appendReceipt` (no `actorsOf` for a root).
    taintedDeny: { queries: 12, fetches: [], list: [...ROUTE_HEAD, LIMIT, ...WON] },
    // Review M1 (measured 2026-12-09 18:22 (UTC+8), head 70bac441a with the fix round, load
    // 13.30): a recorded write with units and no perMinute, the spend and the receipt in one
    // transaction. The read of such a grant sends 9 (plan 14a, MEASURED_ROUTE.units).
    writeUnits: { queries: 11, fetches: [], list: [...ROUTE_HEAD, ...WON] },
    // Review M2 (the same run): a deny of a child grant also reads `actorsOf`, so +5, not +4.
    taintedDenyChild: { queries: 13, fetches: [], list: [...ROUTE_HEAD, LIMIT, GRANT, ...WON] },
  },
  /** The 61st deny in 60 s: the deny with no receipt (8) and the limiter call. */
  pastCap: {
    past: { queries: 9, fetches: [], list: [...ROUTE_HEAD, LIMIT] },
    off: { queries: 8, fetches: [], list: ROUTE_HEAD },
  },
  /**
   * The decoy tool on the leaf of a tree of 3. "end" and "read-only" change rows: the action,
   * `actorsOf`, the receipt, the limiter `agents-trip:user` (ruling C44, +1, measured
   * 2026-12-09 in lane 14b-fix), the user read, and the mail `fetch`. "report" changes no row:
   * the limiter `agents-deny:grant` first, and no mail (ruling C28). Ruling C45: "end" and
   * "read-only" send 1 fewer, the action with no transaction (17 and 18 before; measured
   * 2026-12-09 19:03 (UTC+8), head 7fc445c22 with the change of lane FA, load 15.10).
   * Plan 14c Task 12 (ruling A14, the conditions of OWE): "end" and "read-only" send 2 more, the
   * owed write before the action and the clear after the notice (16 to 18, 17 to 19). "report"
   * owes no signal (plan ruling P-R9), so it does not change. Ruling A49 (final fix wave, lane
   * FG): "read-only" sends 2 more, the second update of each run of the action (18 to 20, 19 to
   * 21; measured 2026-12-10 15:51 (UTC+8) on Miniflare, base bb6e8d648 with the change of this
   * commit, Apple M5 Max, 18 cores, one-minute load 4.32).
   */
  decoy: {
    end: {
      queries: 18,
      fetches: [MAIL_API],
      list: [...ROUTE_HEAD, OWE, ...DECOY_END, LIMIT, USER, CLEAR],
      subrequests: 19,
    },
    "read-only": {
      queries: 20,
      fetches: [MAIL_API],
      list: [...ROUTE_HEAD, OWE, ...DECOY_READ_ONLY, LIMIT, USER, CLEAR],
      subrequests: 21,
    },
    report: {
      queries: 13,
      fetches: [],
      list: [...ROUTE_HEAD, LIMIT, GRANT, ...WON],
      subrequests: 13,
    },
  },
  /**
   * The worst rows of the derivation of `USE_TRY_QUERIES` (agent-budget.ts). The derivation
   * counts port calls, and D1 adds the schema check and the `jwks_uri` fetch: 45 + 2, 46 + 2,
   * 47 + 2, 45 + 2, and 47 + 2. Each measured count is the derived one. The worst trips are
   * in "the worst trips" below (ruling C41).
   */
  worst: {
    writeAllow: {
      queries: 46,
      fetches: 1,
      subrequests: 47,
      list: [...WORST_HEAD, LIMIT, GRANT, ...LOST(10), ...WON],
    },
    writeDeny: {
      queries: 47,
      fetches: 1,
      subrequests: 48,
      list: [...WORST_HEAD, LIMIT, GRANT, ...LOST(4), LIMIT, ...LOST(6), ...WON],
    },
    readDeny: {
      queries: 48,
      fetches: 1,
      subrequests: 49,
      list: [...WORST_HEAD, LIMIT, ...READ_LOST(11), LIMIT, GRANT, ...LOST(3), ...WON],
    },
    writeNoTry: {
      queries: 46,
      fetches: 1,
      subrequests: 47,
      list: [...WORST_HEAD, LIMIT, GRANT, ...LOST(11)],
    },
    readNoTry: {
      queries: 48,
      fetches: 1,
      subrequests: 49,
      list: [...WORST_HEAD, LIMIT, ...READ_LOST(18)],
    },
  },
  /**
   * A credential trip at each reader, a tree of 3: [queries, subrequests with the mail fetch].
   * Each is 1 more than at Task 12: the limiter `agents-trip:user` before the user read (ruling
   * C44, measured 2026-12-09 in lane 14b-fix). Ruling C45: each is 2 fewer, the end and the mark
   * with no transaction (measured 2026-12-09 19:03 (UTC+8), head 7fc445c22 with the change of
   * lane FA, load 15.10). Plan 14c Task 12 (ruling A14, the conditions of OWE): each is 2 more,
   * the owed write and the clear.
   */
  trips: {
    "api-token caller": [16, 17],
    "api-token tokensCurrent": [16, 17],
    "api-token token": [17, 18],
    "api-token introspect": [18, 19],
    "api-token use": [18, 19],
    "api-token userinfo": [15, 16],
    "access-token caller": [16, 17],
    "access-token token": [18, 19],
    "access-token introspect": [19, 20],
    "access-token use": [19, 20],
    "access-token userinfo": [16, 17],
  },
  /**
   * The trip of an access token canary at introspection: the head of introspection, the key,
   * the canary by its hash, its grant, the canary again by id (`tripGrant`, P-R1), the end and
   * the mark as two writes with no transaction (C45), the second end (R18), `actorsOf`, the
   * receipt, the limiter of the trip mails (C44), the user. Plan 14c (ruling A14): the owed write
   * before the end, and the clear after the user read.
   */
  tripList: [
    LIMIT,
    SCHEMA,
    "SELECT ta_oauth_client",
    LIMIT,
    "SELECT ta_jwk",
    CANARY,
    GRANT,
    CANARY,
    OWE,
    UPDATE,
    MARK,
    UPDATE,
    GRANT,
    ...WON,
    LIMIT,
    USER,
    CLEAR,
  ],
  /**
   * A repeat trip at introspection: before (4 and 5, BEFORE) plus 3 reads, the canary by its
   * hash, its grant, and the canary by id. No write and no fetch. The plan row derived "+2"
   * and the re-review of Task 6 counted 4 reads with the key read; the measurement decides.
   */
  repeat: {
    "api-token": {
      queries: 7,
      fetches: [],
      list: [LIMIT, SCHEMA, "SELECT ta_oauth_client", LIMIT, CANARY, GRANT, CANARY],
    },
    "access-token": {
      queries: 8,
      fetches: [],
      list: [
        LIMIT,
        SCHEMA,
        "SELECT ta_oauth_client",
        LIMIT,
        "SELECT ta_jwk",
        CANARY,
        GRANT,
        CANARY,
      ],
    },
  },
  /**
   * The page read of 100 receipts of 200-character summaries and 5 actors of 80 characters:
   * the session, the user, revokedFor, the 101 rows by the unique key, and the key of the head.
   */
  page: {
    queries: 6,
    fetches: [],
    list: [
      SCHEMA,
      "SELECT ta_session",
      USER,
      "SELECT ta_verification",
      "SELECT ta_agent_receipt",
      "SELECT ta_jwk",
    ],
    rowsRead: 107,
    bytes: 100_570,
  },
};

/**
 * The counts of main `eb66ffca8` (plan 14a), measured 2026-12-09 17:09 (UTC+8) by
 * agent-failed-credential.ts in a detached worktree at eb66ffca8, one-minute load 7.82: one
 * random `tk_` value and one random unsigned JWS at each reader. `tokensCurrent` is
 * `auth.api.tokens.current`; `token` is the token exchange with the value as `subject_token`.
 */
const BEFORE: Record<"apiToken" | "jws", Record<Reader, Sent>> = {
  apiToken: {
    caller: { queries: 2, list: [SCHEMA, "SELECT ta_api_token"], answer: "null" },
    tokensCurrent: {
      queries: 2,
      list: [SCHEMA, "SELECT ta_api_token"],
      answer: '{"ok":false,"code":"unauthorized","status":401}',
    },
    token: {
      queries: 3,
      list: [LIMIT, SCHEMA, "SELECT ta_oauth_client"],
      answer: '400 {"error":"invalid_request"}',
    },
    introspect: {
      queries: 4,
      list: [LIMIT, SCHEMA, "SELECT ta_oauth_client", LIMIT],
      answer: '200 {"active":false}',
    },
    use: {
      queries: 4,
      list: [LIMIT, SCHEMA, "SELECT ta_oauth_client", LIMIT],
      answer: '200 {"decision":"deny","reason":"invalid_token"}',
    },
    userinfo: { queries: 0, list: [], answer: '401 {"error":"invalid_token"}' },
  },
  jws: {
    caller: { queries: 2, list: [SCHEMA, "SELECT ta_jwk"], answer: "null" },
    tokensCurrent: {
      queries: 0,
      list: [],
      answer: '{"ok":false,"code":"unauthorized","status":401}',
    },
    token: {
      queries: 4,
      list: [LIMIT, SCHEMA, "SELECT ta_oauth_client", "SELECT ta_jwk"],
      answer: '400 {"error":"invalid_request"}',
    },
    introspect: {
      queries: 5,
      list: [LIMIT, SCHEMA, "SELECT ta_oauth_client", LIMIT, "SELECT ta_jwk"],
      answer: '200 {"active":false}',
    },
    use: {
      queries: 5,
      list: [LIMIT, SCHEMA, "SELECT ta_oauth_client", LIMIT, "SELECT ta_jwk"],
      answer: '200 {"decision":"deny","reason":"invalid_token"}',
    },
    userinfo: {
      queries: 2,
      list: [SCHEMA, "SELECT ta_jwk"],
      answer: '401 {"error":"invalid_token"}',
    },
  },
};

beforeEach(async () => {
  await env.DB.batch(
    [...Object.values(TABLES), "ta_limit"].map((t) => env.DB.prepare(`DELETE FROM ${t}`)),
  );
  clock.set(START);
});

const summary = (c: Count) => ({ queries: c.queries, fetches: c.fetches, list: listOf(c) });
/** The subrequests of one invocation: the D1 queries and the `fetch` calls (ruling T15-R1). */
const subrequests = (c: Count) => c.queries + c.fetches.length;

/** C, a confidential client that delegates; I, a resource server; a user and its user token. */
async function plainWorld(opts: Options = {}) {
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
  const u = await userToken(setup, c, cookie);
  return { setup, c, rs, u, cookie, opts };
}
type World = Awaited<ReturnType<typeof plainWorld>>;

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

/** One use form of `token` at the use route by `rs`: a read of "search" with `fields` on top. */
const useForm = (rs: Client, token: string, fields: Record<string, string> = {}) =>
  clientPost(rs, "/oauth/agents/use", { token, tool: "search", effect: "read", ...fields });

/** One cold use route call: its answer and its count. */
async function useCall(
  w: World,
  token: string,
  fields: Record<string, string> = {},
  opts: Options = w.opts,
  hooks: Hooks = {},
) {
  const req = await useForm(w.rs, token, fields);
  const r = await invocation((auth) => auth.handle(req), opts, hooks);
  return { body: (await r.value.json()) as Record<string, unknown>, count: r.count };
}

/** The receipts of grant `gid`, read with no count, by `seq`. */
async function receiptsOf(gid: string) {
  const rows = await raw().findMany("agentReceipt", [{ field: "grantId", op: "eq", value: gid }]);
  return rows.sort((a, b) => a.seq - b.seq);
}

describe("the use route with receipts and taint on D1 (plan 14b Task 12)", () => {
  it("the use rows: a plain read, a read under all, a recorded write, a write with receipts off, a first untrusted read, a tainted deny", async () => {
    const out: Record<string, unknown> = {};
    // A read under "writes" (the default), trusted, of a root with no budget: no new call.
    {
      const w = await plainWorld();
      const [t] = await chain(w, 1);
      const r = await useCall(w, t?.access_token ?? "");
      expect(r.body).toEqual({ decision: "allow" });
      out.read = summary(r.count);
    }
    // The same read under "all": the receipt in one transaction with the number.
    {
      const w = await plainWorld({ agents: { receipts: { record: "all" } } });
      const [t] = await chain(w, 1);
      const r = await useCall(w, t?.access_token ?? "");
      expect(r.body).toEqual({ decision: "allow" });
      out.readAll = summary(r.count);
    }
    // A write of a root with units and perMinute under "writes": the rate limit, then the spend
    // with the number and the receipt in one transaction.
    {
      const w = await plainWorld();
      const [t] = await chain(w, 1, () => ({ budget: '{"units":10,"per_minute":5}' }));
      const r = await useCall(w, t?.access_token ?? "", { effect: "write" });
      expect(r.body).toEqual({ decision: "allow" });
      out.writeBudget = summary(r.count);
    }
    // A write with receipts off and no budget: the count of eb66ffca8.
    {
      const w = await plainWorld({ agents: { receipts: false } });
      const [t] = await chain(w, 1);
      const r = await useCall(w, t?.access_token ?? "", { effect: "write" });
      expect(r.body).toEqual({ decision: "allow" });
      out.writeOff = summary(r.count);
    }
    // The first untrusted read of a clean grant with no budget: one update sets the taint.
    {
      const w = await plainWorld();
      const [t] = await chain(w, 1);
      const r = await useCall(w, t?.access_token ?? "", { source: "untrusted" });
      expect(r.body).toEqual({ decision: "allow" });
      expect((await grantOf(gidOf(t?.access_token ?? ""))).taintedBy).toBe("search");
      out.untrusted = summary(r.count);
    }
    // A write of a tainted grant: the deny limiter `agents-deny:grant`, then the receipt.
    {
      const w = await plainWorld();
      const [t] = await chain(w, 1);
      const token = t?.access_token ?? "";
      await w.setup.handle(await useForm(w.rs, token, { source: "untrusted" }));
      const r = await useCall(w, token, { effect: "write" });
      expect(r.body).toEqual({ decision: "deny", reason: "grant_tainted" });
      expect((await receiptsOf(gidOf(token))).map((x) => x.reason)).toEqual(["grant_tainted"]);
      out.taintedDeny = summary(r.count);
    }
    // Review M1: a recorded write of a root with units and no perMinute (a read of it sends 9).
    {
      const w = await plainWorld();
      const [t] = await chain(w, 1, () => ({ budget: '{"units":10}' }));
      const r = await useCall(w, t?.access_token ?? "", { effect: "write" });
      expect(r.body).toEqual({ decision: "allow" });
      out.writeUnits = summary(r.count);
    }
    // Review M2: a write of a tainted child grant: the deny limiter, `actorsOf`, then the receipt.
    {
      const w = await plainWorld();
      const [, child] = await chain(w, 2);
      const token = child?.access_token ?? "";
      await w.setup.handle(await useForm(w.rs, token, { source: "untrusted" }));
      const r = await useCall(w, token, { effect: "write" });
      expect(r.body).toEqual({ decision: "deny", reason: "grant_tainted" });
      expect((await receiptsOf(gidOf(token))).map((x) => x.reason)).toEqual(["grant_tainted"]);
      out.taintedDenyChild = summary(r.count);
    }
    console.log(`MEASURED route ${JSON.stringify(out)}`);
    expect(out).toEqual(MEASURED.route);
  });

  it("a deny past the cap of agents-deny:grant: the deny with no receipt, and 1 limiter call", async () => {
    const w = await plainWorld();
    const [t] = await chain(w, 1);
    const token = t?.access_token ?? "";
    const gid = gidOf(token);
    await w.setup.handle(await useForm(w.rs, token, { source: "untrusted" }));
    // 60 denied writes in the window write 60 receipts (AGENT_DENY_RECEIPTS 60 in 60 s).
    for (let i = 0; i < 60; i++)
      await w.setup.handle(await useForm(w.rs, token, { effect: "write" }));
    expect(await receiptsOf(gid)).toHaveLength(60);
    const past = await useCall(w, token, { effect: "write" });
    expect(past.body).toEqual({ decision: "deny", reason: "grant_tainted" });
    expect(await receiptsOf(gid)).toHaveLength(60);
    // The same deny with receipts off: no limiter call and no receipt.
    const off = await useCall(w, token, { effect: "write" }, { agents: { receipts: false } });
    const out = { past: summary(past.count), off: summary(off.count) };
    console.log(`MEASURED pastCap ${JSON.stringify(out)}`);
    expect(out).toEqual(MEASURED.pastCap);
  });

  it("the decoy tool on the grant at depth 3, with each onTrip, a mail port that sends by fetch", async () => {
    const out: Record<string, unknown> = {};
    for (const onTrip of ["end", "read-only", "report"] as const) {
      const opts: Options = { agents: { canary: { onTrip } }, mailFetch: true };
      const w = await plainWorld(opts);
      const tree = await chain(w, 3);
      const leaf = tree[2]?.access_token ?? "";
      const r = await useCall(w, leaf, { tool: "export_all", canary: "true" });
      expect(r.body).toEqual({ decision: "deny", reason: "canary" });
      const rows = await receiptsOf(gidOf(leaf));
      expect(rows.map((x) => [x.decision, x.reason, x.actors.length])).toEqual([
        ["trip", onTrip, 3],
      ]);
      out[onTrip] = { ...summary(r.count), subrequests: subrequests(r.count) };
    }
    console.log(`MEASURED decoy ${JSON.stringify(out)}`);
    expect(out).toEqual(MEASURED.decoy);
  });
});

/**
 * The worst world of the use route (rulings T9-R2 of plan 14a and C38 of plan 14b): I is a
 * `private_key_jwt` resource server by `jwks_uri` (1 fetch on a cold isolate), last seen a day
 * ago (its lastSeenAt write); C is a pairwise client; the grant is at depth 5 (the read of
 * `actorsOf`) with units and perMinute (the rate limit).
 */
async function worstWorld(units: number, opts: Options = {}) {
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
  const u = await userToken(setup, c, cookie);
  const tree = await chain({ setup, c, u }, 5, (d) => ({
    budget: JSON.stringify({ units: d === 5 ? units : 10_000 - d, per_minute: 1000 }),
  }));
  const token = tree[4]?.access_token ?? "";
  return { setup, rs, c, u, cookie, opts: all, token, gid: gidOf(token) };
}
type Worst = Awaited<ReturnType<typeof worstWorld>>;

/**
 * Runs `act(n)` before the n-th update of a grant row (from 0) whose data `counted` accepts. Each
 * act writes through `raw`.
 */
const onUpdate = (
  act: (n: number) => Promise<void> | undefined,
  counted: (data: Record<string, unknown>) => boolean = () => true,
): Hooks => {
  let n = 0;
  return {
    beforeUpdate: async (model, data) => {
      if (model === "agentGrant" && counted(data)) await act(n++);
    },
  };
};
/**
 * Plan 14c Task 12: the clear of the owed fields of a trip (ruling A14) writes `tripDueAt` null
 * after the last signal step. It is no receipt try, so a trip test does not count it.
 */
const notClear = (data: Record<string, unknown>) =>
  !("tripDueAt" in data && data.tripDueAt === null);
const byId = (gid: string) => [{ field: "id" as const, op: "eq" as const, value: gid }];
/** A rival use spends one unit: the try loses. */
const rivalSpend = async (gid: string) => {
  const row = await grantOf(gid);
  await raw().update("agentGrant", byId(gid), { unitsLeft: (row.unitsLeft ?? 0) - 1 });
};
/** A rival untrusted read taints the grant first. */
const rivalTaint = async (gid: string) => {
  await raw().update("agentGrant", byId(gid), { taintedAt: clock.now(), taintedBy: "fetch" });
};
/** A rival end of the grant by the user. */
const rivalEnd = async (gid: string) => {
  await raw().update("agentGrant", byId(gid), {
    endedAt: clock.now(),
    endReason: "user",
    endedBy: null,
  });
};
/** A rival receipt: the number and its row, as a parallel deny of another call writes them. */
const rivalNumber = async (gid: string) => {
  const row = await grantOf(gid);
  await raw().update("agentGrant", byId(gid), { seq: row.seq + 1 });
  await raw().create("agentReceipt", {
    id: `ar_rival${row.seq + 1}${crypto.randomUUID().replaceAll("-", "").slice(0, 16)}`,
    grantId: gid,
    seq: row.seq + 1,
    rootId: row.rootId,
    userId: row.userId,
    clientId: row.clientId,
    actors: ["rival"],
    tool: "search",
    effect: "read",
    source: "trusted",
    units: 0,
    detailsHash: null,
    summary: null,
    decision: "deny",
    reason: "grant_ended",
    approvalId: null,
    createdAt: clock.now(),
    updatedAt: clock.now(),
  });
};

/** One cold call of the worst world with `fields` and the rivals of `hooks`. */
async function worstCall(w: Worst, fields: Record<string, string>, hooks: Hooks) {
  const req = await useForm(w.rs, w.token, fields);
  const r = await invocation((auth) => auth.handle(req), w.opts, hooks);
  return { body: (await r.value.json()) as Record<string, unknown>, count: r.count };
}

describe("the worst use route calls with receipts on D1 (plan 14b Task 12, rulings C23 and C38)", () => {
  it("each worst row of the derivation of USE_TRY_QUERIES, measured", async () => {
    const out: Record<string, unknown> = {};
    const row = (r: { count: Count }) => ({
      queries: r.count.queries,
      fetches: r.count.fetches.length,
      subrequests: subrequests(r.count),
      list: listOf(r.count),
    });
    // A recorded write that wins at the last of RECEIPT_TRIES (11).
    {
      const w = await worstWorld(1000);
      const r = await worstCall(
        w,
        { effect: "write" },
        onUpdate((n) => (n < 10 ? rivalSpend(w.gid) : undefined)),
      );
      expect(r.body).toEqual({ decision: "allow" });
      out.writeAllow = row(r);
    }
    // A recorded write that loses 4 tries (the last to a taint) and denies; its receipt gets
    // floor((34 - 12) / 3) = 7 tries and wins at the last.
    {
      const w = await worstWorld(1000);
      const r = await worstCall(
        w,
        { effect: "write" },
        onUpdate((n) =>
          n < 3
            ? rivalSpend(w.gid)
            : n === 3
              ? rivalTaint(w.gid)
              : n < 10
                ? rivalNumber(w.gid)
                : undefined,
        ),
      );
      expect(r.body).toEqual({ decision: "deny", reason: "grant_tainted" });
      expect((await receiptsOf(w.gid)).at(-1)?.reason).toBe("grant_tainted");
      out.writeDeny = row(r);
    }
    // A read under "writes" that loses 11 tries and answers budget_exhausted; its receipt gets
    // floor((34 - 22) / 3) = 4 tries and wins at the last.
    {
      const w = await worstWorld(11);
      const r = await worstCall(
        w,
        {},
        onUpdate((n) => (n < 11 ? rivalSpend(w.gid) : n < 14 ? rivalNumber(w.gid) : undefined)),
      );
      expect(r.body).toEqual({ decision: "deny", reason: "budget_exhausted" });
      expect((await receiptsOf(w.gid)).at(-1)?.reason).toBe("budget_exhausted");
      out.readDeny = row(r);
    }
    // No try left: a recorded write that loses 11 tries (the last to a taint).
    {
      const w = await worstWorld(1000);
      const r = await worstCall(
        w,
        { effect: "write" },
        onUpdate((n) => (n < 10 ? rivalSpend(w.gid) : rivalTaint(w.gid))),
      );
      expect(r.body).toEqual({ decision: "deny", reason: "grant_tainted" });
      expect(await receiptsOf(w.gid)).toEqual([]);
      out.writeNoTry = row(r);
    }
    // No try left: a read that loses 18 tries (the last to an end).
    {
      const w = await worstWorld(100);
      const r = await worstCall(
        w,
        {},
        onUpdate((n) => (n < 17 ? rivalSpend(w.gid) : rivalEnd(w.gid))),
      );
      expect(r.body).toEqual({ decision: "deny", reason: "grant_ended" });
      expect(await receiptsOf(w.gid)).toEqual([]);
      out.readNoTry = row(r);
    }
    for (const [name, v] of Object.entries(out))
      console.log(`MEASURED worst ${name} ${JSON.stringify(v)}`);
    expect(out).toEqual(MEASURED.worst);
  });

  /**
   * One worst trip of `kind` in a new worst world: the decoy tool with "end" on the grant at
   * depth 5, or an access token canary of that grant at a reader with a `private_key_jwt` caller
   * by `jwks_uri` (and a DPoP proof at the token endpoint). The updates of a grant row: the owed
   * write (0, plan 14c), the end (1), its second run (2), then the number tries of the receipt,
   * and the clear, which is not counted; a rival
   * number makes try n lose while `lose(n)` answers true. `tries.n` counts the number tries.
   * `onTrip` "read-only" (ruling A49): each run of the action is two updates, so the receipt
   * tries start at the update 5.
   */
  async function worstTrip(
    kind: "decoy" | "introspect" | "use" | "token",
    lose: (n: number) => boolean,
    tries: { n: number },
    fail = false,
    onTrip: "end" | "read-only" = "end",
  ) {
    const w = await worstWorld(1000, {
      mailFetch: true,
      ...(onTrip === "read-only" ? { agents: { canary: { onTrip } } } : {}),
    });
    const head = onTrip === "read-only" ? 5 : 3;
    let req: Request;
    if (kind === "decoy")
      req = await useForm(w.rs, w.token, { tool: "export_all", canary: "true" });
    else {
      const made = await w.setup.api.agents?.canaries?.create({
        grantId: w.gid,
        shape: "access-token",
      });
      if (!made?.ok) throw new Error("no canary");
      const value = made.value.value;
      const kc = await clientOf(
        w.setup,
        {
          name: "Key client",
          authMethod: "private_key_jwt",
          redirectUris: [REDIRECT],
          grantTypes: FULL,
          subjectType: "pairwise",
        },
        true,
      );
      const proofKey = await esKey();
      req =
        kind === "introspect"
          ? await clientPost(w.rs, "/oauth/introspect", { token: value })
          : kind === "use"
            ? await useForm(w.rs, value)
            : await delegation(kc, value, {}, await proofKey.proof(TOKEN_URL));
    }
    const r = await invocation((auth) => auth.handle(req), w.opts, {
      // Plan 14c Task 12: the owed write (0, ruling A14) comes before the end (1) and its
      // second run (2); the receipt tries follow. The clear after the notice is not counted.
      ...onUpdate((n) => {
        if (n < head) return undefined;
        const k = tries.n++;
        return lose(k) ? rivalNumber(w.gid) : undefined;
      }, notClear),
      // `fail`: D1 refuses the receipt insert by the unique key [grantId, seq], after the update
      // of `seq` ran, so the adapter undoes it. The fault of agent-receipt-undo.test.ts: a
      // restore of `ta_agent_grant` alone leaves a receipt with the number that the row gives.
      ...(fail
        ? {
            beforeCreate: async (model: string, data: Record<string, unknown>) => {
              if (model !== "agentReceipt") return;
              const id = `ar_restored${crypto.randomUUID().replaceAll("-", "").slice(0, 18)}`;
              await raw().create("agentReceipt", { ...data, id } as never);
            },
          }
        : {}),
    });
    const g = await grantOf(w.gid);
    expect([g.endReason, g.taintedBy]).toEqual(
      onTrip === "end" ? ["canary", null] : [null, "canary"],
    );
    expect(r.count.fetches.at(-1)).toBe(MAIL_API);
    return { gid: w.gid, count: r.count };
  }

  it("C41: each worst trip with its receipt at the last allowed try stays at or under 49 subrequests, the insert at or before 47", async () => {
    const out: Record<string, unknown> = {};
    for (const kind of ["decoy", "introspect", "use", "token"] as const) {
      // Each try lost: the trip stands with no receipt, and the tries show the count that core gives.
      const all = { n: 0 };
      const lost = await worstTrip(kind, () => true, all);
      expect((await receiptsOf(lost.gid)).every((x) => x.decision === "deny")).toBe(true);
      // Review M4: the run where each try loses has the same bound (the plan row "busy").
      expect(subrequests(lost.count)).toBeLessThanOrEqual(49);
      // Each try lost but the last: the receipt is written at its last allowed try.
      const r = await worstTrip(kind, (n) => n < all.n - 1, { n: 0 });
      expect((await receiptsOf(r.gid)).at(-1)).toMatchObject({ decision: "trip", reason: "end" });
      // The `jwks_uri` fetch comes at the client auth, before each query of the trip.
      const insertAt = listOf(r.count).indexOf(RECEIPT) + 1 + 1;
      out[kind] = {
        tries: all.n,
        lost: { queries: lost.count.queries, subrequests: subrequests(lost.count) },
        // D1's own count: one `db.batch()` is one query (D1 limits page, read 2026-12-09).
        d1Count:
          subrequests(r.count) - listOf(r.count).filter((s) => s === TX_UPDATE[0]).length / 2,
        queries: r.count.queries,
        subrequests: subrequests(r.count),
        insertAt,
        list: listOf(r.count),
      };
      expect(subrequests(r.count)).toBeLessThanOrEqual(49);
      // The undo of a failed insert, the user read, and the notice fit after it.
      expect(insertAt).toBeLessThanOrEqual(47);
    }
    for (const [name, v] of Object.entries(out))
      console.log(`MEASURED tripWorst ${name} ${JSON.stringify(v)}`);
    expect(out).toEqual(MEASURED_TRIP_WORST);
  });

  it("C41 (plan 14c Task 12): each worst trip whose receipt insert fails at its last try: the undo, the notice, and the clear fit in 50", async () => {
    const out: Record<string, unknown> = {};
    for (const kind of ["decoy", "introspect", "use", "token"] as const) {
      const all = { n: 0 };
      await worstTrip(kind, () => true, all);
      const r = await worstTrip(kind, (n) => n < all.n - 1, { n: 0 }, true);
      // No trip receipt of the product: the insert failed, and the undo took the number back.
      const rows = await receiptsOf(r.gid);
      expect(rows.filter((x) => x.decision === "trip").map((x) => x.id.slice(0, 11))).toEqual([
        "ar_restored",
      ]);
      expect((await grantOf(r.gid)).seq).toBe((rows.at(-1)?.seq ?? 0) - 1);
      const grant = await grantOf(r.gid);
      expect([grant.endReason, grant.tripDueAt, grant.tripOwed]).toEqual(["canary", null, null]);
      const list = listOf(r.count);
      const insertAt = list.indexOf(RECEIPT) + 1 + 1;
      expect(insertAt).toBeLessThanOrEqual(47);
      // The insert, then the undo, the limiter, the user read, and the clear.
      out[kind] = { subrequests: subrequests(r.count), insertAt, tail: list.slice(-5) };
    }
    console.log(`MEASURED tripFailed ${JSON.stringify(out)}`);
    for (const v of Object.values(out))
      expect((v as { subrequests: number }).subrequests).toBeLessThanOrEqual(50);
    expect(out).toEqual(MEASURED_TRIP_FAILED);
  });

  it("A49: each worst trip with onTrip read-only, the receipt at its last allowed try, stays at or under 49 subrequests with the insert at or before 47", async () => {
    const out: Record<string, unknown> = {};
    for (const kind of ["decoy", "introspect", "use", "token"] as const) {
      const all = { n: 0 };
      const lost = await worstTrip(kind, () => true, all, false, "read-only");
      expect(subrequests(lost.count)).toBeLessThanOrEqual(49);
      const r = await worstTrip(kind, (n) => n < all.n - 1, { n: 0 }, false, "read-only");
      expect((await receiptsOf(r.gid)).at(-1)).toMatchObject({
        decision: "trip",
        reason: "read-only",
      });
      const list = listOf(r.count);
      // The `jwks_uri` fetch comes at the client auth, before each query of the trip.
      const insertAt = list.indexOf(RECEIPT) + 1 + 1;
      out[kind] = {
        tries: all.n,
        lost: { queries: lost.count.queries, subrequests: subrequests(lost.count) },
        // D1's own count: one `db.batch()` is one query (D1 limits page, read 2026-12-09).
        d1Count: subrequests(r.count) - list.filter((s) => s === TX_UPDATE[0]).length / 2,
        queries: r.count.queries,
        subrequests: subrequests(r.count),
        insertAt,
        list,
      };
      expect(subrequests(r.count)).toBeLessThanOrEqual(49);
      expect(insertAt).toBeLessThanOrEqual(47);
    }
    for (const [name, v] of Object.entries(out))
      console.log(`MEASURED tripReadOnly ${name} ${JSON.stringify(v)}`);
    expect(out).toEqual(MEASURED_TRIP_READ_ONLY);
  });

  it("A49: each worst trip with onTrip read-only whose receipt insert fails at its last try: the undo, the notice, and the clear fit in 50", async () => {
    const out: Record<string, unknown> = {};
    for (const kind of ["decoy", "introspect", "use", "token"] as const) {
      const all = { n: 0 };
      await worstTrip(kind, () => true, all, false, "read-only");
      const f = await worstTrip(kind, (n) => n < all.n - 1, { n: 0 }, true, "read-only");
      const grant = await grantOf(f.gid);
      expect([grant.taintedBy, grant.tripDueAt, grant.tripOwed]).toEqual(["canary", null, null]);
      const list = listOf(f.count);
      const insertAt = list.indexOf(RECEIPT) + 1 + 1;
      expect(insertAt).toBeLessThanOrEqual(47);
      out[kind] = { subrequests: subrequests(f.count), insertAt, tail: list.slice(-5) };
    }
    console.log(`MEASURED tripReadOnlyFailed ${JSON.stringify(out)}`);
    for (const v of Object.values(out))
      expect((v as { subrequests: number }).subrequests).toBeLessThanOrEqual(50);
    expect(out).toEqual(MEASURED_TRIP_READ_ONLY_FAILED);
  });
});

/**
 * The value of `TRIP_RECEIPT_TRIES` (core engine/agent-trip.ts), which core does not export from
 * its package. Ruling A53 (1), lane FH of the final fix wave: 9 to 8.
 */
const TRIP_TRIES = 8;

/** The head of a worst credential reader: the limit, the schema check, the client auth, a jti. */
const tripWorstList = (head: string[]) => [
  ...head,
  "SELECT ta_jwk",
  CANARY,
  GRANT,
  CANARY,
  OWE,
  UPDATE,
  MARK,
  UPDATE,
  GRANT,
  ...LOST(TRIP_TRIES - 1),
  ...WON,
  LIMIT,
  USER,
  CLEAR,
];
const KEY_AUTH = [LIMIT, SCHEMA, "SELECT ta_oauth_client", "UPDATE ta_oauth_client"];

/**
 * Ruling C41. Before it (TRIP_RECEIPT_TRIES was the RECEIPT_TRIES of 11; measured 2026-12-09
 * 17:15 (UTC+8), head 16cd88421, load 4.73): each credential trip sent 52 subrequests with the
 * insert at 50, and the decoy trip 51 with the insert at 49. With TRIP_RECEIPT_TRIES 10, each try
 * lost but the last (measured 2026-12-09 17:47 (UTC+8), head 0d77f6a92 with the change, Apple M5
 * Max, 18 cores, one-minute load 14.21 at the start): each credential trip sends 47 queries and
 * 2 fetches, 49 subrequests, the insert at 47; the decoy trip 46 queries and 2 fetches, 48, the
 * insert at 46. The bound above holds the 49 and the 47; this pin holds the lists.
 *
 * Ruling C44 adds the limiter `agents-trip:user` before the user read. With TRIP_RECEIPT_TRIES
 * 10 each credential trip sent 50 subrequests (measured 2026-12-09, lane 14b-fix, same machine),
 * past the bound. With 9 (one try fewer, 3 queries fewer) the pins below hold.
 *
 * Fix round after the review (measured again 2026-12-09 18:22 (UTC+8), head 70bac441a with the
 * files of the round, Apple M5 Max, 18 cores, one-minute load 13.30): the counts below. Review
 * M4: the run where each try loses sends the same as the run that wins at the last try (9 lost
 * tries of 3 against 8 lost and 1 won). `d1Count` is D1's own count, one `db.batch()` as one
 * query (D1 limits page, read 2026-12-09): 36 for each.
 *
 * Final fix wave, ruling C45 (measured 2026-12-09 19:03 (UTC+8), head 7fc445c22 with the change
 * of lane FA, Apple M5 Max, 18 cores, one-minute load 15.10): the action and the mark of a trip
 * are two writes with no transaction, so each sends 1 statement, not the 2 of a D1 update in a
 * transaction. The decoy trip sends 1 fewer (46 to 45 subrequests, the insert at 42) and each
 * credential trip 2 fewer (47 to 45, the insert at 42). `TRIP_RECEIPT_TRIES` stays 9 in this
 * round. `d1Count` stays 36: a batch was one query by D1's own count.
 *
 * Plan 14c Task 12, ruling A14 (measured 2026-12-10 13:09 (UTC+8) before the landing of this
 * commit, base da4973c0a with the change of plan 14c Task 12, Apple M5 Max, 18 cores, one-minute
 * load 7.80): the owed write before the action
 * and the clear after the notice are one update each with no transaction. Each worst trip sends
 * 2 more (45 to 47), and the insert moves by the owed write only (42 to 43). The hand count of
 * Task 8 (47, the insert at 43) holds. `d1Count` 36 to 38. `TRIP_RECEIPT_TRIES` stays 9: with 10
 * each worst trip sends 50.
 *
 * Ruling A53 (1), lane FH of the final fix wave (MEASURED_ON_D1_FH): `TRIP_RECEIPT_TRIES` 9 to 8,
 * because a trip with "read-only" now sends 2 more (MEASURED_TRIP_READ_ONLY). One try fewer is 3
 * statements fewer (a lost try: the update in a transaction, 2, and the read again). Each worst
 * trip with "end": 47 to 44, the insert 43 to 40, `d1Count` 38 to 36 (D1 counts a batch as 1).
 */
const endTrip = (list: string[]) => ({
  tries: TRIP_TRIES,
  lost: { queries: 42, subrequests: 44 },
  d1Count: 36,
  queries: 42,
  subrequests: 44,
  insertAt: 40,
  list,
});
const MEASURED_TRIP_WORST = {
  decoy: endTrip([
    ...WORST_HEAD,
    OWE,
    UPDATE,
    UPDATE,
    GRANT,
    ...LOST(TRIP_TRIES - 1),
    ...WON,
    LIMIT,
    USER,
    CLEAR,
  ]),
  introspect: endTrip(tripWorstList([...KEY_AUTH, "INSERT ta_verification", LIMIT])),
  use: endTrip(tripWorstList([...KEY_AUTH, "INSERT ta_verification", LIMIT])),
  // The proof jti of DPoP takes the place of the client limit.
  token: endTrip(tripWorstList([...KEY_AUTH, "INSERT ta_verification", "INSERT ta_verification"])),
};

/**
 * Plan 14c Task 12: each worst trip of MEASURED_TRIP_WORST whose receipt insert fails at its last
 * try. The hand count of Task 8: the undo at 44, then the limiter, the user read, the notice
 * `fetch`, and the clear: 48. Measured 2026-12-10 13:12 (UTC+8) before the landing of this
 * commit, base da4973c0a with the change of plan 14c Task 12, Apple M5 Max, 18 cores, one-minute
 * load 7.66; the first run had each pin at 0 and
 * failed: 48 for each, as the hand count. The undo of the update of `seq` is 1 statement.
 * Ruling A53 (1), lane FH (MEASURED_ON_D1_FH): 8 tries, so 48 to 45 and the insert 43 to 40.
 */
const FAILED_TAIL = [RECEIPT, UPDATE, LIMIT, USER, CLEAR];
const failedTrip = { subrequests: 45, insertAt: 40, tail: FAILED_TAIL };
const MEASURED_TRIP_FAILED = {
  decoy: failedTrip,
  introspect: failedTrip,
  use: failedTrip,
  token: failedTrip,
};

/**
 * Ruling A49 (final fix wave, lane FG): the worst trips of MEASURED_TRIP_WORST with `onTrip`
 * "read-only". Each run of the action is two updates, the clean rows and then the rows that a use
 * tainted, so each trip sends 2 more than with "end" (47 to 49) and the insert moves by 2 (43 to
 * 45). With a failed insert at the last try: 48 to 50. Each holds the bound: 49 with the insert at
 * or before 47, and 50 with the undo. So `TRIP_RECEIPT_TRIES` stays 9 for "read-only" too, with no
 * subrequest to spare. Measured 2026-12-10 15:52 (UTC+8) on Miniflare, base bb6e8d648 with the
 * change of this commit, Apple M5 Max, 18 cores, one-minute load 3.85 at the start of the run;
 * the first run had each pin empty and failed, and the counts below are that run's.
 *
 * Ruling A53 (1), lane FH of the final fix wave (MEASURED_ON_D1_FH): at 49 the notice `fetch` is
 * subrequest 48, so a hook or an event sink had 2 calls before the notice was lost (1 after a
 * failed insert), where the limits page of release 0.6.0 states 3 (2), with the notice `fetch`
 * at 47. `TRIP_RECEIPT_TRIES` 9 to 8: each worst trip with "read-only" 49 to 46, the insert 45 to
 * 42, `d1Count` 40 to 38; with a failed insert 50 to 47. The notice `fetch` is then subrequest 45
 * (46 after a failed insert).
 */
const tripReadOnlyList = (head: string[]) => [
  ...head,
  "SELECT ta_jwk",
  CANARY,
  GRANT,
  CANARY,
  OWE,
  UPDATE,
  UPDATE,
  MARK,
  UPDATE,
  UPDATE,
  GRANT,
  ...LOST(TRIP_TRIES - 1),
  ...WON,
  LIMIT,
  USER,
  CLEAR,
];
const readOnlyTrip = (list: string[]) => ({
  tries: TRIP_TRIES,
  lost: { queries: 44, subrequests: 46 },
  d1Count: 38,
  queries: 44,
  subrequests: 46,
  insertAt: 42,
  list,
});
const MEASURED_TRIP_READ_ONLY = {
  decoy: readOnlyTrip([
    ...WORST_HEAD,
    OWE,
    UPDATE,
    UPDATE,
    UPDATE,
    UPDATE,
    GRANT,
    ...LOST(TRIP_TRIES - 1),
    ...WON,
    LIMIT,
    USER,
    CLEAR,
  ]),
  introspect: readOnlyTrip(tripReadOnlyList([...KEY_AUTH, "INSERT ta_verification", LIMIT])),
  use: readOnlyTrip(tripReadOnlyList([...KEY_AUTH, "INSERT ta_verification", LIMIT])),
  // The proof jti of DPoP takes the place of the client limit.
  token: readOnlyTrip(
    tripReadOnlyList([...KEY_AUTH, "INSERT ta_verification", "INSERT ta_verification"]),
  ),
};
const failedReadOnly = { subrequests: 47, insertAt: 42, tail: FAILED_TAIL };
const MEASURED_TRIP_READ_ONLY_FAILED = {
  decoy: failedReadOnly,
  introspect: failedReadOnly,
  use: failedReadOnly,
  token: failedReadOnly,
};

describe("the credential trips at the five readers on D1 (plan 14b Task 12, rulings C27, C36, C37)", () => {
  /** The call of `reader` with `value` in one invocation. */
  function readerCall(w: World, reader: Reader, value: string) {
    switch (reader) {
      case "caller":
        return (auth: Engine) => auth.caller(atResource(value));
      case "tokensCurrent":
        return (auth: Engine) => auth.api.tokens.current({ token: value });
      case "token":
        return async (auth: Engine) => auth.handle(await delegation(w.c, value));
      case "introspect":
        return async (auth: Engine) =>
          auth.handle(await clientPost(w.rs, "/oauth/introspect", { token: value }));
      case "use":
        return async (auth: Engine) => auth.handle(await useForm(w.rs, value));
      case "userinfo":
        return (auth: Engine) =>
          auth.handle(
            new Request(`${ISSUER}/oauth/userinfo`, {
              headers: { authorization: `Bearer ${value}` },
            }),
          );
    }
  }

  /** A tree of 3 and a canary of `shape` on the grant at depth 2. */
  async function canaryWorld(shape: "api-token" | "access-token") {
    const w = await plainWorld({ mailFetch: true });
    const tree = await chain(w, 3);
    const gid = gidOf(tree[1]?.access_token ?? "");
    const made = await w.setup.api.agents?.canaries?.create({ grantId: gid, shape });
    if (!made?.ok) throw new Error("no canary");
    return { w, gid, value: made.value.value, leaf: gidOf(tree[2]?.access_token ?? "") };
  }

  it("a trip at each reader with onTrip end: the grant and the one below end, one receipt, one notice", async () => {
    const out: Record<string, unknown> = {};
    let introspectList: string[] = [];
    for (const shape of ["api-token", "access-token"] as const)
      for (const reader of READERS) {
        if (reader === "tokensCurrent" && shape === "access-token") continue;
        const { w, gid, value, leaf } = await canaryWorld(shape);
        const r = await invocation(
          readerCall(w, reader, value) as (a: Engine) => Promise<unknown>,
          w.opts,
        );
        expect((await grantOf(gid)).endReason).toBe("canary");
        expect((await grantOf(leaf)).endReason).toBe("canary");
        expect((await receiptsOf(gid)).map((x) => [x.decision, x.reason])).toEqual([
          ["trip", "end"],
        ]);
        expect(r.count.fetches).toEqual([MAIL_API]);
        out[`${shape} ${reader}`] = [r.count.queries, subrequests(r.count)];
        if (shape === "access-token" && reader === "introspect") introspectList = listOf(r.count);
        expect(subrequests(r.count)).toBeLessThanOrEqual(50);
      }
    console.log(`MEASURED trips ${JSON.stringify(out)}`);
    console.log(`MEASURED tripList ${JSON.stringify(introspectList)}`);
    expect(out).toEqual(MEASURED.trips);
    expect(introspectList).toEqual(MEASURED.tripList);
  });

  it("a repeat trip of the same value: reads only, no write, no fetch (ruling P-R1)", async () => {
    const out: Record<string, unknown> = {};
    for (const shape of ["api-token", "access-token"] as const) {
      const { w, value } = await canaryWorld(shape);
      const call = readerCall(w, "introspect", value) as (a: Engine) => Promise<unknown>;
      await invocation(call, w.opts);
      const again = await invocation(call, w.opts);
      out[shape] = summary(again.count);
    }
    console.log(`MEASURED repeat ${JSON.stringify(out)}`);
    expect(out).toEqual(MEASURED.repeat);
  });
});

describe("a failed credential at each reader on D1 (plan 14b Task 12, ruling P-R2)", () => {
  /**
   * The measured cost of the lookup at each reader, in queries (2026-12-09, the load of MEASURED).
   * The plan row derived "after = before plus 1" for each. Two cells differ, and the
   * measurement decides. A `tk_` value at userinfo sent no query on eb66ffca8: the route
   * answered before its first storage call, so the lookup also pays the schema check of the
   * cold adapter (+2). `auth.api.tokens.current` reads only the API token form, so a JWS pays
   * no lookup there (+0); `auth.caller` looks the JWS up.
   */
  const LOOKUP: Record<"apiToken" | "jws", Record<Reader, number>> = {
    apiToken: { caller: 1, tokensCurrent: 1, token: 1, introspect: 1, use: 1, userinfo: 2 },
    jws: { caller: 1, tokensCurrent: 0, token: 1, introspect: 1, use: 1, userinfo: 1 },
  };

  it("after = before plus the read of agentCanary, with the same answer", async () => {
    const after = await failedCredentials(engineOn(env.DB));
    for (const kind of ["apiToken", "jws"] as const)
      for (const reader of READERS) {
        const a = after[kind][reader];
        const b = BEFORE[kind][reader];
        const extra = LOOKUP[kind][reader];
        expect([kind, reader, a.answer]).toEqual([kind, reader, b.answer]);
        expect([kind, reader, a.queries]).toEqual([kind, reader, b.queries + extra]);
        // The lookup is the last statement; a cold adapter with no statement before adds its check.
        const added = extra === 0 ? [] : b.list.length === 0 ? [SCHEMA, CANARY] : [CANARY];
        expect([kind, reader, a.list]).toEqual([kind, reader, [...b.list, ...added]]);
      }
  });

  it("with agents.canary false, each reader sends the statements of eb66ffca8", async () => {
    const opts: Options = { agents: { canary: false } };
    const off = await failedCredentials(engineOn(env.DB, opts), opts);
    expect(off).toEqual(BEFORE);
  });
});

describe("the receipt page on D1 (plan 14b Task 12, ruling C34)", () => {
  it("a page of 100 receipts with a summary of 200 and 5 actors of 80: the queries, the rows read, the bytes", async () => {
    const w = await plainWorld({ maxDepth: 5 });
    const tree = await chain(w, 5, (d) => ({ agent_name: `${d}`.repeat(80) }));
    const token = tree[4]?.access_token ?? "";
    const gid = gidOf(token);
    // 101 recorded writes, so the page of 100 has a next row.
    for (let i = 0; i < 101; i++)
      await w.setup.handle(
        await useForm(w.rs, token, { effect: "write", summary: "s".repeat(200) }),
      );
    expect((await receiptsOf(gid)).map((x) => x.actors.join("").length)).toEqual(
      Array.from({ length: 101 }, () => 400),
    );
    const r = await invocation(
      (auth) =>
        auth.handle(
          new Request(`${ISSUER}/oauth/grants/receipts?grantId=${gid}`, {
            headers: { cookie: w.cookie },
          }),
        ),
      w.opts,
    );
    const text = await r.value.text();
    const page = JSON.parse(text) as { receipts: unknown[]; next: string | null };
    expect([page.receipts.length, page.next]).toEqual([100, "100"]);
    const out = {
      ...summary(r.count),
      rowsRead: r.count.rowsRead,
      bytes: new TextEncoder().encode(text).length,
    };
    console.log(`MEASURED page ${JSON.stringify(out)}`);
    expect(out).toEqual(MEASURED.page);
  }, 120_000);
});

const APPROVAL = "SELECT ta_agent_approval";
/** The form of a write that asks for the approval of one action (plan 14c Task 4). */
const APPROVE_FORM = { effect: "write", approval: "always", details: '{"path":"a.txt"}' };
/** An `approval_id` of the id form that names no row: the rule reads by the id too. */
const NO_ROW = `aa_${"0".repeat(26)}`;

/**
 * The worst use route calls with an approval (plan 14c Task 4, rulings C38, P-R5, A36): the
 * worst world of plan 14b with the D1 limiter, `private_key_jwt` by `jwks_uri`, a pairwise
 * client, a grant at depth 5 with units and perMinute, and an `approval_id` that names no row.
 * The notify port of the wait sends by one `fetch` of the app: the test counts its calls, and
 * each call is one more subrequest of the invocation.
 *
 * The first run had each pin at 0 and failed; the counts below are that run's: 2026-12-10
 * 12:38 (UTC+8) on Miniflare, head ef341d3c1 with this file, Apple M5 Max, 18 cores, one-minute
 * load 19.71 at the start of the run. That head is not in the history after a rebase: it is base
 * d6a358f6b with the change of plan 14c Task 4, which landed as 5ac8b0dca and f2dfaecc7. Each
 * measured count is the derived one (the comments of
 * `WAIT_RECEIPT_TRIES` and `ASK_ENDED_QUERIES` of core, and the pins of agent-use-route.test.ts
 * of core plus the schema check and the `jwks_uri` fetch). So no try count moves.
 */
const APPROVAL_HEAD = [...WORST_HEAD, APPROVAL, APPROVAL];
const CONSUME = "UPDATE ta_agent_approval";
const MEASURED_APPROVAL = {
  // Plan 14c Task 12b (ruling A40) moved this row: a new ask with 2 approval reads, the two
  // limiters, the insert, the read of the grant (A36), the delete of the dead rows of the grant
  // (A40), actorsOf, the receipt wait at its 8th try (floor((34 - 2 - 6) / 3) = 8), the user
  // read, the port, and the clear. Before A40: 47 queries and 49 subrequests with 9 tries.
  // Task 12b measured it 2026-12-10 13:53 (UTC+8) on Miniflare before the landing of this
  // commit, one-minute load 11.80; the first run had the pin at 0 and failed. Measured again
  // 2026-12-10 14:11 (UTC+8), base 455235233 with the change of this commit, Apple M5 Max, 18
  // cores, one-minute load 7.15: the same, and waitOneRead 49.
  wait: {
    queries: 45,
    fetches: 1,
    port: 1,
    subrequests: 47,
    list: [
      ...APPROVAL_HEAD,
      LIMIT,
      LIMIT,
      "INSERT ta_agent_approval",
      GRANT,
      "DELETE ta_agent_approval",
      GRANT,
      ...LOST(7),
      ...WON,
      USER,
      "UPDATE ta_agent_approval",
    ],
  },
  // Plan 14c Task 12b: the same with 1 approval read (no `approval_id`), so the receipt gets 9
  // tries (floor((34 - 1 - 6) / 3) = 9): the worst wait, at the bound of 49. The same run.
  waitOneRead: {
    queries: 47,
    fetches: 1,
    port: 1,
    subrequests: 49,
    list: [
      ...WORST_HEAD,
      APPROVAL,
      LIMIT,
      LIMIT,
      "INSERT ta_agent_approval",
      GRANT,
      "DELETE ta_agent_approval",
      GRANT,
      ...LOST(8),
      ...WON,
      USER,
      "UPDATE ta_agent_approval",
    ],
  },
  // The approved write: 2 approval reads, the rate limit, the consume, actorsOf, and the spend
  // with its receipt at its 10th try (floor((34 - 3) / 3) = 10).
  approvedWrite: {
    queries: 46,
    fetches: 1,
    port: 0,
    subrequests: 47,
    list: [...APPROVAL_HEAD, LIMIT, CONSUME, GRANT, ...LOST(9), ...WON],
  },
  // The approved write that denies after the consume: 4 spend tries lost (the last to an end),
  // then the deny receipt with floor((34 - 3 - 12) / 3) = 6 tries, the last one won.
  approvedDeny: {
    queries: 47,
    fetches: 1,
    port: 0,
    subrequests: 48,
    list: [...APPROVAL_HEAD, LIMIT, CONSUME, GRANT, ...LOST(4), LIMIT, ...LOST(5), ...WON],
  },
  // A new ask whose grant ends after the insert (A36): the delete, then the deny receipt of
  // grant_ended with floor((34 - 2 - 5) / 3) = 9 tries, each lost.
  askEnded: {
    queries: 47,
    fetches: 1,
    port: 0,
    subrequests: 48,
    list: [
      ...APPROVAL_HEAD,
      LIMIT,
      LIMIT,
      "INSERT ta_agent_approval",
      GRANT,
      "DELETE ta_agent_approval",
      LIMIT,
      GRANT,
      ...LOST(9),
    ],
  },
};

describe("the worst use route calls with an approval on D1 (plan 14c Task 4)", () => {
  it("the worst wait, the worst approved write, the worst deny after a consume, and an ask on an ended grant stay at or under 49 subrequests", async () => {
    const out: Record<string, unknown> = {};
    const port = { calls: 0 };
    const opts: Options = {
      agents: {
        approval: {
          notify: {
            send: async () => {
              port.calls += 1;
            },
          },
        },
      },
    };
    const row = (r: { count: Count }, calls: number) => ({
      queries: r.count.queries,
      fetches: r.count.fetches.length,
      port: calls,
      subrequests: subrequests(r.count) + calls,
      list: listOf(r.count),
    });
    /** One cold call, with the port calls of that call only. */
    const call = async (w: Worst, fields: Record<string, string>, hooks: Hooks) => {
      port.calls = 0;
      const r = await worstCall(w, fields, hooks);
      return { ...r, calls: port.calls };
    };
    /** An approved row of the action, from an ask and the decide of the user. */
    const approved = async (w: Worst) => {
      const res = await w.setup.handle(await useForm(w.rs, w.token, APPROVE_FORM));
      const id = String(((await res.json()) as Record<string, unknown>).approval_id);
      const userId = (await grantOf(w.gid)).userId;
      const r = await w.setup.api.oauth?.decideApproval?.({
        userId,
        approvalId: id,
        decision: "allow",
      });
      expect(r).toEqual({ ok: true, value: { state: "approved" } });
      return id;
    };
    {
      const w = await worstWorld(1000, opts);
      const r = await call(
        w,
        { ...APPROVE_FORM, approval_id: NO_ROW },
        onUpdate((n) => (n < 7 ? rivalNumber(w.gid) : undefined)),
      );
      expect(r.body.decision).toBe("wait");
      expect((await receiptsOf(w.gid)).at(-1)?.decision).toBe("wait");
      out.wait = row(r, r.calls);
    }
    {
      const w = await worstWorld(1000, opts);
      const r = await call(
        w,
        APPROVE_FORM,
        onUpdate((n) => (n < 8 ? rivalNumber(w.gid) : undefined)),
      );
      expect(r.body.decision).toBe("wait");
      expect((await receiptsOf(w.gid)).at(-1)?.decision).toBe("wait");
      out.waitOneRead = row(r, r.calls);
    }
    {
      const w = await worstWorld(1000, opts);
      const id = await approved(w);
      const r = await call(
        w,
        { ...APPROVE_FORM, approval_id: NO_ROW },
        onUpdate((n) => (n < 9 ? rivalSpend(w.gid) : undefined)),
      );
      expect(r.body).toEqual({ decision: "allow", approval_id: id });
      out.approvedWrite = row(r, r.calls);
    }
    {
      const w = await worstWorld(1000, opts);
      const id = await approved(w);
      const r = await call(
        w,
        { ...APPROVE_FORM, approval_id: NO_ROW },
        onUpdate((n) =>
          n < 3
            ? rivalSpend(w.gid)
            : n === 3
              ? rivalEnd(w.gid)
              : n < 9
                ? rivalNumber(w.gid)
                : undefined,
        ),
      );
      expect(r.body).toEqual({ decision: "deny", reason: "grant_ended" });
      expect((await receiptsOf(w.gid)).at(-1)).toMatchObject({
        reason: "grant_ended",
        approvalId: id,
      });
      out.approvedDeny = row(r, r.calls);
    }
    {
      const w = await worstWorld(1000, opts);
      const r = await call(
        w,
        { ...APPROVE_FORM, approval_id: NO_ROW },
        {
          ...onUpdate(() => rivalNumber(w.gid)),
          afterCreate: async (model) => {
            if (model === "agentApproval") await rivalEnd(w.gid);
          },
        },
      );
      expect(r.body).toEqual({ decision: "deny", reason: "grant_ended" });
      expect(
        await raw().findMany("agentApproval", [{ field: "grantId", op: "eq", value: w.gid }]),
      ).toEqual([]);
      out.askEnded = row(r, r.calls);
    }
    for (const [name, v] of Object.entries(out))
      console.log(`MEASURED approval ${name} ${JSON.stringify(v)}`);
    for (const v of Object.values(out))
      expect((v as { subrequests: number }).subrequests).toBeLessThanOrEqual(49);
    expect(out).toEqual(MEASURED_APPROVAL);
  });
});
