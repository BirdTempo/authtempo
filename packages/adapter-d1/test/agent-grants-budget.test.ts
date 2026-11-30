import { env } from "cloudflare:test";
import { TABLES } from "@authtempo/core/sql";
import { beforeEach, describe, expect, it } from "vitest";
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
  formPost,
  gidOf,
  grantOf,
  invocation,
  listOf,
  type Options,
  OTHER_REDIRECT,
  REDIRECT,
  raw,
  rivals,
  START,
  signIn,
  TOKEN_URL,
  tokens,
  usePost,
  userToken,
} from "./agent-grants-world.js";

// The statements of the use check and of the delegation on a real D1 binding (plan 14a Task 15).
//
// The limits, read 2026-11-28. The Cloudflare page "D1 limits" (last updated 2026-11-20) gives
// "Queries per Worker invocation" as 1000 on Workers Paid and 50 on Free. It also says that one
// `db.batch()` counts as one query against that limit. The page "Workers limits" (last updated
// 2026-11-25) gives 50 subrequests for each request on Workers Free and 10,000 on Workers Paid.
// It names a D1 query and a `fetch` each a subrequest. So the plan holds each call to 50
// subrequests: the D1 queries and the fetches (rulings T15-R1 and T15-R2, agent-budget.ts). The
// bound counts the queries of core; a hook or a sink of the app on the same binding adds its
// own. The view of world.ts counts each statement of a batch, so it never counts less than D1
// does. No path here sends a batch.
//
// Each count is of one invocation: a new engine and a new adapter. So each count holds the
// schema version check of the adapter (`SELECT ta_meta`), one for each adapter. The D1 limiter
// runs on the same binding, so each `limit` call is one upsert (`INSERT ta_limit`). The core pins
// count the storage port calls on the memory adapter; on these paths D1 sends one statement
// for each port call, and these two statements come on top. Measured 2026-11-28 on Miniflare.

const SCHEMA = "SELECT ta_meta";
const LIMIT = "INSERT ta_limit";
const GRANT = "SELECT ta_agent_grant";
const SPEND = "UPDATE ta_agent_grant";
/** `n` lost tries of a spend or a reserve: the update that changes no row, and the read again. */
const lostTries = (n: number) => Array.from({ length: n }, () => [SPEND, GRANT]).flat();

/** The client auth by Basic, and the token resolve of a plain client: the key, the client, the user. */
const BASIC_AUTH = ["SELECT ta_oauth_client"];
const RESOLVE = ["SELECT ta_jwk", "SELECT ta_oauth_client", "SELECT ta_user"];

// Plan 14a, ruling O-R7 (measured 2026-11-29 on Miniflare): the use of a caller reads the user
// row after the grant, because the account delete keeps the grant rows for the sweep. Each
// count is 1 more: 2 to 3, 3 to 4, and 4 to 5. The route reads the user in its resolve already.
const USER = "SELECT ta_user";
const MEASURED_USE = {
  none: { queries: 3, list: [SCHEMA, GRANT, USER] },
  units: { queries: 4, list: [SCHEMA, GRANT, USER, SPEND] },
  // The rule `rate` asks the limiter for `agents-rate:grant` before the spend.
  rate: { queries: 5, list: [SCHEMA, GRANT, USER, LIMIT, SPEND] },
};

/**
 * The use route: `agents-use:ip`, the schema check, the client auth, `agents-use:client`, the
 * resolve with its one grant read, then the rules. The rows are of D1's meta. The first call
 * makes the limit rows; the later calls update them.
 */
const ROUTE_HEAD = [LIMIT, SCHEMA, ...BASIC_AUTH, LIMIT, ...RESOLVE, GRANT];
const MEASURED_ROUTE = {
  none: { queries: 8, list: ROUTE_HEAD, rowsRead: 8, rowsWritten: 6 },
  units: { queries: 9, list: [...ROUTE_HEAD, SPEND], rowsRead: 11, rowsWritten: 5 },
  rate: { queries: 10, list: [...ROUTE_HEAD, LIMIT, SPEND], rowsRead: 12, rowsWritten: 8 },
};

/** A failed client auth at the use route: the IP limit, the schema check, and the client read. */
const MEASURED_FAILED_AUTH = { queries: 3, list: [LIMIT, SCHEMA, ...BASIC_AUTH] };

/**
 * The worst use route call (ruling T15-R2). The core pin (agent-use-route.test.ts) is
 * 11 + 2 * BUDGET_TRIES = 47 calls with the 3 limits. D1 adds the schema check of a cold
 * adapter: 48 queries. The `jwks_uri` of the resource server adds 1 fetch on a cold isolate:
 * 49 subrequests. A win at the last try: 47 queries and 1 fetch, 48.
 */
const MEASURED_WORST_USE = {
  lost: {
    queries: 48,
    fetches: 1,
    list: [
      LIMIT,
      SCHEMA,
      // private_key_jwt: the client, its lastSeenAt write, the jti of the assertion.
      "SELECT ta_oauth_client",
      "UPDATE ta_oauth_client",
      "INSERT ta_verification",
      LIMIT,
      // The resolve of a pairwise client: the key, the client, its subject, the user, the grant.
      "SELECT ta_jwk",
      "SELECT ta_oauth_client",
      "SELECT ta_oauth_subject",
      "SELECT ta_user",
      GRANT,
      LIMIT,
      ...lostTries(18),
    ],
  },
  won: [47, 1],
};

/** The core lists ROOT_CALLS and CHILD_CALLS (agent-delegate.test.ts), after `oauth-token:ip` and the schema check. */
const MEASURED_DELEGATION = {
  root: {
    queries: 18,
    list: [
      LIMIT,
      SCHEMA,
      ...BASIC_AUTH,
      "SELECT ta_jwk",
      "SELECT ta_user",
      // revokedFor, the consent, the plain refresh family, the live roots.
      "SELECT ta_verification",
      "SELECT ta_oauth_consent",
      "SELECT ta_oauth_token",
      GRANT,
      "INSERT ta_agent_grant",
      "SELECT ta_jwk",
      "INSERT ta_oauth_token",
      // The checks after the insert: the roots, the consent, the client, the user, revokedFor, the family.
      GRANT,
      "SELECT ta_oauth_consent",
      "SELECT ta_oauth_client",
      "SELECT ta_user",
      "SELECT ta_verification",
      "SELECT ta_oauth_token",
    ],
  },
  child: {
    queries: 13,
    list: [
      LIMIT,
      SCHEMA,
      ...BASIC_AUTH,
      "SELECT ta_jwk",
      "SELECT ta_user",
      // The parent, read by the resolve; revokedFor; the refresh family of the root.
      GRANT,
      "SELECT ta_verification",
      "SELECT ta_oauth_token",
      // One reserve try that wins, the insert, the tokens, and the parent again.
      SPEND,
      "INSERT ta_agent_grant",
      "SELECT ta_jwk",
      "INSERT ta_oauth_token",
      GRANT,
    ],
  },
};

/** The head of each worst delegation: the limit, the schema check, the client auth, the proof jti, the resolve. */
const WORST_HEAD = [
  LIMIT,
  SCHEMA,
  "SELECT ta_oauth_client",
  "UPDATE ta_oauth_client",
  "INSERT ta_verification",
  "INSERT ta_verification",
  "SELECT ta_jwk",
  "SELECT ta_oauth_subject",
  "SELECT ta_user",
  GRANT,
  "SELECT ta_verification",
];

/**
 * The core pin is 33 calls (RESERVE_TRIES 9); D1 adds the limit and the schema check: 35. The
 * worst combination of agent-budget.ts adds 9 more for the same client (a key rotation that
 * loses two races, and a fetch): 44. The cases of another client below hold them on D1.
 */
const MEASURED_WORST_SAME = {
  queries: 35,
  list: [
    ...WORST_HEAD,
    "SELECT ta_oauth_token",
    ...lostTries(8),
    SPEND,
    "INSERT ta_agent_grant",
    "SELECT ta_jwk",
    "INSERT ta_oauth_token",
    // The parent again (ended), the end of the own row, the delete of its refresh rows.
    GRANT,
    SPEND,
    "DELETE ta_oauth_token",
  ],
};

/** The worst list to another client with `keys`, the key queries of the one signature. */
const otherList = (keys: string[]) => [
  ...WORST_HEAD,
  // The client B, the consent of the user and C, the refresh family, the pairwise subject of B:
  // the read, the create that meets the row of a parallel first write, and the read of it
  // (oauth-subject.ts `subjectFor`, ruling T15-R6).
  "SELECT ta_oauth_client",
  "SELECT ta_oauth_consent",
  "SELECT ta_oauth_token",
  "SELECT ta_oauth_subject",
  "INSERT ta_oauth_subject",
  "SELECT ta_oauth_subject",
  ...lostTries(8),
  SPEND,
  "INSERT ta_agent_grant",
  ...keys,
  "INSERT ta_oauth_token",
  // The parent again, B again (gone), the delete of the own refresh rows and row.
  GRANT,
  "SELECT ta_oauth_client",
  "DELETE ta_oauth_token",
  "DELETE ta_agent_grant",
];

/** The signing key (jwt.ts): S is due, its retire, the empty slot, the new key that meets W, the read of W. */
const RACE = ["SELECT ta_jwk", "UPDATE ta_jwk", "SELECT ta_jwk", "INSERT ta_jwk", "SELECT ta_jwk"];

/**
 * The worst cases of the bound (rulings T15-R2, T15-R5, and T15-R6). The core pin is 38 calls
 * (agent-delegate-other.test.ts). D1 adds the limit `oauth-token:ip` and the schema check of a
 * cold adapter, and the lost race on the subject of B adds 1 read. The `jwks_uri` of the caller
 * adds 1 fetch on a cold isolate. The due key rotation loses its race to W. W of an older
 * secret version reseals: 6 key queries, 46 queries and 1 fetch. W of a newer version does not
 * open: it retires, the slot reads empty, and the new key loses a second race to W2 of an
 * isolate of this version. One read takes W2: 9 key queries, 49 queries and 1 fetch: 50.
 */
const MEASURED_WORST_OTHER = {
  reseal: { queries: 46, fetches: 1, list: otherList([...RACE, "UPDATE ta_jwk"]) },
  unopened: {
    queries: 49,
    fetches: 1,
    list: otherList([...RACE, "UPDATE ta_jwk", "SELECT ta_jwk", "INSERT ta_jwk", "SELECT ta_jwk"]),
  },
};

/**
 * AGENT_ROOTS_MAX 100, in a table of live roots only: the queries and the rows read. The root
 * at 99 live roots reads the roots two times, and the refusal past the cap one time. The two
 * later calls send no revokedFor read: their user token starts after the last change of the
 * user row (operator/guards.ts). Measured again 2026-11-28 on the index of 7f2b1a5cb: the
 * first root reads 19 rows, 1 more than on the old index. MEASURED_FULL_TABLE holds the bound.
 */
const MEASURED_ROOTS = {
  first: [18, 19],
  at99: [16, 212],
  past: [8, 108],
};

/**
 * The rows that D1 read (`meta.rows_read`) in a full table of one user and one root client, on
 * the index `[userId, rootClientId, depth, expiresAt]` of 7f2b1a5cb, measured 2026-11-28 on
 * Miniflare. Each entry is the rows of the whole invocation, then the rows of each live root
 * count. The table holds 99 live roots with 396 children and 200 expired roots, and in `ended`
 * also 200 roots that the user ended before their expiry. The count reads no child and no
 * expired root: 100 and 101 rows at 99 live roots, 101 past the cap. The ended roots that are
 * not expired are in the index range, so the refusal then reads 301. So a count reads the
 * roots that are not expired, live or ended, and 1 row more; the rows have no other bound.
 */
const MEASURED_FULL_TABLE = {
  live: { at99: [217, [100, 101]], past: [110, [101]] },
  ended: [310, [301]],
};

/** Measured on 18908a197 (main at the start of plan 14a) by this test in a detached worktree: the same. */
const MEASURED_PLAIN = {
  caller: { queries: 4, list: [SCHEMA, ...RESOLVE] },
  introspect: {
    queries: 8,
    list: [LIMIT, SCHEMA, ...BASIC_AUTH, LIMIT, ...RESOLVE, "SELECT ta_oauth_consent"],
  },
};

beforeEach(async () => {
  await env.DB.batch(
    [...Object.values(TABLES), "ta_limit"].map((t) => env.DB.prepare(`DELETE FROM ${t}`)),
  );
  clock.set(START);
});

const summary = (c: Count) => ({ queries: c.queries, list: listOf(c) });

/** C, a confidential client that delegates, and a user token of C. */
async function delegatorWorld(opts: Options = {}) {
  const setup = engineOn(env.DB, opts);
  const c = await clientOf(setup, {
    name: "Mail app",
    authMethod: "client_secret_basic",
    redirectUris: [REDIRECT],
    grantTypes: FULL,
  });
  const u = await userToken(setup, c, await signIn(setup));
  return { setup, c, u };
}

/** I, a resource server that may introspect, by `client_secret_basic`. */
const resourceServer = (setup: Engine) =>
  clientOf(setup, {
    name: "Mail server",
    authMethod: "client_secret_basic",
    grantTypes: ["client_credentials"],
    credentialsScopes: ["read"],
    introspect: true,
  });

const budgets = {
  none: null,
  units: { units: 10 },
  rate: { units: 10, per_minute: 2 },
} as const;

/** A root grant of `c` from `subject` with `budget`: its agent token. */
async function rootOf(
  setup: Engine,
  c: Client,
  subject: string,
  budget: { units: number; per_minute?: number } | null,
) {
  return tokens(
    await setup.handle(
      await delegation(c, subject, budget ? { budget: JSON.stringify(budget) } : {}),
    ),
  );
}

describe("the use check on D1 (plan 14a Task 15)", () => {
  it("one useGrant in process for a grant with no budget, with units, and with perMinute", async () => {
    const { setup, c, u } = await delegatorWorld();
    const out: Record<string, unknown> = {};
    for (const [name, budget] of Object.entries(budgets)) {
      const t = await rootOf(setup, c, u.access_token, budget);
      const caller = await setup.caller(atResource(t.access_token));
      if (caller === null) throw new Error("no caller");
      const r = await invocation(
        (auth) =>
          auth.api.agents?.use({ caller, tool: "search", effect: "read" }) ?? Promise.reject(),
      );
      expect(r.value).toEqual({ ok: true, value: { decision: "allow" } });
      out[name] = summary(r.count);
      expect(r.count.queries).toBeLessThanOrEqual(50);
    }
    expect(out).toEqual(MEASURED_USE);
  });

  it("one call of the use route for a grant with no budget, with units, and with perMinute", async () => {
    const { setup, c, u } = await delegatorWorld();
    const rs = await resourceServer(setup);
    const out: Record<string, unknown> = {};
    for (const [name, budget] of Object.entries(budgets)) {
      const t = await rootOf(setup, c, u.access_token, budget);
      const req = await usePost(rs, t.access_token);
      const r = await invocation((auth) => auth.handle(req));
      expect(await r.value.json()).toEqual({ decision: "allow" });
      out[name] = {
        ...summary(r.count),
        rowsRead: r.count.rowsRead,
        rowsWritten: r.count.rowsWritten,
      };
      expect(r.count.queries).toBeLessThanOrEqual(50);
    }
    expect(out).toEqual(MEASURED_ROUTE);
  });

  it("a use route call with a wrong client secret: what agents-use:ip pays for one failed auth", async () => {
    const { setup, c, u } = await delegatorWorld();
    const rs = await resourceServer(setup);
    const t = await rootOf(setup, c, u.access_token, budgets.units);
    const wrong = `Basic ${btoa(`${rs.id}:${"x".repeat(43)}`)}`;
    const req = formPost(
      "/oauth/agents/use",
      { token: t.access_token, tool: "search", effect: "read" },
      { authorization: wrong },
    );
    const r = await invocation((auth) => auth.handle(req));
    expect(r.value.status).toBe(401);
    expect(summary(r.count)).toEqual(MEASURED_FAILED_AUTH);
  });

  it("the worst use route call: the D1 limiter, private_key_jwt by jwks_uri, pairwise, perMinute, each spend try lost", async () => {
    const setup = engineOn(env.DB);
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
    const u = await userToken(setup, c, await signIn(setup));
    const t = await rootOf(setup, c, u.access_token, { units: 1000, per_minute: 1000 });
    const gid = gidOf(t.access_token);
    // BUDGET_TRIES is 18 (agent-budget.ts, ruling T15-R2): all 18 lost, then 17 lost and a win.
    // Each invocation is cold: a new adapter, and no key set of the jwks_uri in the isolate.
    const lost = await invocation(
      async (auth) => auth.handle(await usePost(rs, t.access_token)),
      {},
      rivals(gid, () => true),
    );
    expect(await lost.value.json()).toEqual({ decision: "deny", reason: "rate_limited" });
    const won = await invocation(
      async (auth) => auth.handle(await usePost(rs, t.access_token)),
      {},
      rivals(gid, (n) => n < 17),
    );
    expect(await won.value.json()).toEqual({ decision: "allow" });
    expect({
      lost: { ...summary(lost.count), fetches: lost.count.fetches.length },
      won: [won.count.queries, won.count.fetches.length],
    }).toEqual(MEASURED_WORST_USE);
    // A D1 query and a fetch count on one subrequest limit (agent-budget.ts).
    expect(lost.count.queries + lost.count.fetches.length).toBeLessThanOrEqual(50);
  });
});

describe("the delegation on D1 (plan 14a Task 15)", () => {
  it("one delegation for a root and for a child with a budget", async () => {
    const { c, u } = await delegatorWorld();
    const root = await invocation(async (auth) =>
      auth.handle(await delegation(c, u.access_token, { budget: '{"units":10}' })),
    );
    const rt = await tokens(root.value);
    const child = await invocation(async (auth) =>
      auth.handle(await delegation(c, rt.access_token, { budget: '{"units":5}' })),
    );
    await tokens(child.value);
    expect({ root: summary(root.count), child: summary(child.count) }).toEqual(MEASURED_DELEGATION);
  });

  /** The key client of the worst cost, its user token of `scope`, and its DPoP proof key. */
  async function keyClientWorld(scope: string, viaUri = false) {
    const opts = { maxDepth: 5 };
    const setup = engineOn(env.DB, opts);
    const kc = await clientOf(
      setup,
      {
        name: "Key client",
        authMethod: "private_key_jwt",
        redirectUris: [REDIRECT],
        grantTypes: FULL,
        subjectType: "pairwise",
      },
      viaUri,
    );
    const cookie = await signIn(setup);
    const u = await userToken(setup, kc, cookie, scope);
    return { opts, setup, kc, u, cookie, scope, proofKey: await esKey() };
  }

  it("the worst child delegation of the same client: DPoP, private_key_jwt, pairwise, depth 5, 8 lost tries, a parent end after the insert", async () => {
    const { opts, setup, kc, u, proofKey } = await keyClientWorld("read write offline_access");
    let child = await tokens(
      await setup.handle(await delegation(kc, u.access_token, { budget: '{"units":1000}' })),
    );
    for (let depth = 2; depth < 5; depth++)
      child = await tokens(
        await setup.handle(
          await delegation(kc, child.access_token, { budget: `{"units":${1000 - depth * 100}}` }),
        ),
      );
    const parentId = gidOf(child.access_token);
    expect((await grantOf(parentId)).depth).toBe(4);
    const req = await delegation(
      kc,
      child.access_token,
      { budget: '{"units":1}' },
      await proofKey.proof(TOKEN_URL),
    );
    // RESERVE_TRIES is 9 (agent-budget.ts, ruling T15-R6): 8 lost tries, then a win. The
    // invocation has a new adapter, so it is cold: its list holds the schema check.
    const r = await invocation((auth) => auth.handle(req), opts, {
      ...rivals(parentId, (n) => n < 8),
      afterCreate: async (model) => {
        if (model !== "agentGrant") return;
        await raw().update("agentGrant", [{ field: "id", op: "eq", value: parentId }], {
          endedAt: clock.now(),
          endReason: "user",
          endedBy: "u",
        });
      },
    });
    expect([r.value.status, await r.value.json()]).toEqual([400, { error: "invalid_request" }]);
    expect(summary(r.count)).toEqual(MEASURED_WORST_SAME);
    expect(r.count.queries).toBeLessThanOrEqual(50);
  });

  it.each(["reseal", "unopened"] as const)(
    "the worst child delegation to another client: the same by jwks_uri, a pairwise target B whose subject write loses its race, a delete of B after the insert, and a due key rotation that loses its race to a key W (%s)",
    async (winner) => {
      const { opts, setup, kc, u, cookie, scope, proofKey } = await keyClientWorld(
        "read write delegate offline_access",
        true,
      );
      const b = await clientOf(setup, {
        name: "Public app",
        authMethod: "none",
        redirectUris: [OTHER_REDIRECT],
        grantTypes: FULL,
        subjectType: "pairwise",
      });
      const k = await esKey();
      const step = async (subject: string, budget: string, extra: Record<string, string> = {}) =>
        delegation(
          kc,
          subject,
          { budget, scope: "read delegate", ...extra },
          await proofKey.proof(TOKEN_URL),
        );
      let child = await tokens(await setup.handle(await step(u.access_token, '{"units":1000}')));
      for (let depth = 2; depth < 5; depth++)
        child = await tokens(
          await setup.handle(await step(child.access_token, `{"units":${1000 - depth * 100}}`)),
        );
      const parentId = gidOf(child.access_token);
      expect((await grantOf(parentId)).depth).toBe(4);
      // The key state of a due rotation that loses its race (jwt.ts `signingKey`). S signs the
      // tree; W is a second key, sealed under secret version 1, as another isolate writes it.
      const store = raw();
      const slot = [{ field: "slot", op: "eq", value: "signing" }] as const;
      const s = await store.findOne("jwk", [...slot]);
      if (!s) throw new Error("no signing key");
      await store.update("jwk", [{ field: "id", op: "eq", value: s.id }], { slot: null });
      await userToken(setup, kc, cookie, scope);
      const w = await store.findOne("jwk", [...slot]);
      if (!w || w.id === s.id) throw new Error("no second key");
      await store.delete("jwk", [{ field: "id", op: "eq", value: w.id }]);
      // W2, sealed under the current version 2, as an isolate of this version writes it.
      await userToken(engineOn(env.DB, { ...opts, switched: true }), kc, cookie, scope);
      const w2 = await store.findOne("jwk", [...slot]);
      if (!w2 || w2.id === s.id || w2.secretVersion !== 2) throw new Error("no key of version 2");
      await store.delete("jwk", [{ field: "id", op: "eq", value: w2.id }]);
      // S is back in the slot, and 31 days old for a rotation of 30 days.
      await store.update("jwk", [{ field: "id", op: "eq", value: s.id }], {
        slot: "signing",
        createdAt: new Date(clock.now().getTime() - 31 * 86_400_000),
      });
      const req = await step(child.access_token, '{"units":1}', {
        target_client_id: b.id,
        dpop_jkt: k.jkt,
      });
      // 8 lost tries, then a win, on a cold adapter, as above. Secret version 2 is current. W wins
      // the slot just before the new key. W of version 1 reseals. W of version 3 is the key of an
      // isolate with a newer secret, in the middle of a deploy: it does not open (ruling T15-R5).
      // Then the next new key loses a second race to W2. A parallel first write of the subject
      // of B (the same user and sector) wins just before the write of this call (ruling T15-R6).
      const winners = winner === "reseal" ? [w] : [{ ...w, secretVersion: 3 }, w2];
      let subjectRaced = false;
      const r = await invocation(
        (auth) => auth.handle(req),
        { ...opts, rotateEvery: 30, switched: true },
        {
          ...rivals(parentId, (n) => n < 8),
          beforeCreate: async (model, data) => {
            if (model === "oauthSubject" && !subjectRaced) {
              subjectRaced = true;
              await store.create("oauthSubject", {
                id: `sj_rival_${String(data.id)}`,
                userId: String(data.userId),
                sector: String(data.sector),
                subject: `rival-${String(data.subject)}`,
                createdAt: clock.now(),
                updatedAt: clock.now(),
              });
            }
            const next = model === "jwk" ? winners.shift() : undefined;
            if (next) await store.create("jwk", next);
          },
          afterCreate: async (model) => {
            if (model !== "agentGrant") return;
            await raw().delete("oauthClient", [{ field: "id", op: "eq", value: b.id }]);
          },
        },
      );
      expect([r.value.status, await r.value.json()]).toEqual([400, { error: "invalid_request" }]);
      // W keeps the slot after a reseal; a key that does not open retires, and W2 signs.
      const signing = await store.findOne("jwk", [...slot]);
      expect(signing?.id).toBe(winner === "reseal" ? w.id : w2.id);
      expect({ ...summary(r.count), fetches: r.count.fetches.length }).toEqual(
        MEASURED_WORST_OTHER[winner],
      );
      // A D1 query and a fetch count on one subrequest limit (agent-budget.ts).
      expect(r.count.queries + r.count.fetches.length).toBeLessThanOrEqual(50);
    },
  );
});

describe("the caps of ruling R15 on D1 (plan 14a Task 15)", () => {
  it("roots: the root at 99 live roots and the root past the cap of 100", async () => {
    const setup = engineOn(env.DB);
    const c = await clientOf(setup, {
      name: "Mail app",
      authMethod: "client_secret_basic",
      redirectUris: [REDIRECT],
      grantTypes: FULL,
    });
    const cookie = await signIn(setup);
    let u = await userToken(setup, c, cookie);
    const first = await invocation(async (auth) =>
      auth.handle(await delegation(c, u.access_token)),
    );
    await tokens(first.value);
    for (let i = 1; i < 99; i++) {
      // oauth-token:ip takes 60 for each 15 minutes, and the user token lives 15 minutes.
      if (i % 50 === 0) {
        clock.set(new Date(clock.now().getTime() + 900_001));
        u = await userToken(setup, c, cookie);
      }
      await tokens(await setup.handle(await delegation(c, u.access_token)));
    }
    const at99 = await invocation(async (auth) => auth.handle(await delegation(c, u.access_token)));
    await tokens(at99.value);
    const past = await invocation(async (auth) => auth.handle(await delegation(c, u.access_token)));
    expect([past.value.status, await past.value.json()]).toEqual([
      400,
      { error: "invalid_request" },
    ]);
    const row = (r: { count: Count }) => [r.count.queries, r.count.rowsRead];
    expect({ first: row(first), at99: row(at99), past: row(past) }).toEqual(MEASURED_ROOTS);
    // The same list as MEASURED_DELEGATION.root, with no revokedFor read.
    const noRevoked = MEASURED_DELEGATION.root.list.filter((s) => s !== "SELECT ta_verification");
    expect(listOf(at99.count)).toEqual(noRevoked);
  });

  /** The rows that D1 read for each live root count (agent-delegate.ts `liveRoots`) of `c`. */
  const rootReads = (c: Count) =>
    c.reads.filter((r) => /FROM ta_agent_grant WHERE user_id = \?/.test(r.sql)).map((r) => r.rows);

  /** `req` from the IP `n`, so a long seed stays inside `oauth-token:ip` (60 for each 15 minutes). */
  function fromIp(req: Request, n: number): Request {
    const headers = new Headers(req.headers);
    headers.set("cf-connecting-ip", `203.0.${Math.floor(n / 250)}.${n % 250}`);
    return new Request(req, { headers });
  }

  /**
   * A full table for one user and one root client, each row from a delegation at the token
   * route: 200 expired roots (two days of 100), with `ended` 200 roots that the user ended
   * before their expiry, then 99 live roots with 4 children each (396 child rows).
   */
  async function fullTable(ended: boolean) {
    const setup = engineOn(env.DB);
    const c = await clientOf(setup, {
      name: "Mail app",
      authMethod: "client_secret_basic",
      redirectUris: [REDIRECT],
      grantTypes: FULL,
    });
    const cookie = await signIn(setup);
    let ip = 0;
    const root = async (subject: string) =>
      tokens(await setup.handle(fromIp(await delegation(c, subject), ip++)));
    // The expired roots: a root lives 24 hours (agents.maxLifeHours), so each day of 100 roots
    // is past its expiry at START.
    for (const hoursBefore of [50, 25]) {
      clock.set(new Date(START.getTime() - hoursBefore * 3_600_000));
      const u = await userToken(setup, c, cookie);
      for (let i = 0; i < 100; i++) await root(u.access_token);
    }
    clock.set(START);
    const u = await userToken(setup, c, cookie);
    const store = raw();
    const live = [
      { field: "depth", op: "eq", value: 1 },
      { field: "endedAt", op: "eq", value: null },
      { field: "expiresAt", op: "gt", value: START },
    ] as const;
    if (ended)
      for (let round = 0; round < 2; round++) {
        for (let i = 0; i < 100; i++) await root(u.access_token);
        // An end of the user, as `endGrants` writes it, before the expiry.
        await store.update("agentGrant", [...live], {
          endedAt: START,
          endReason: "user",
          endedBy: null,
        });
      }
    for (let i = 0; i < 99; i++) {
      const r = await root(u.access_token);
      for (let k = 0; k < 4; k++)
        await tokens(await setup.handle(fromIp(await delegation(c, r.access_token), ip++)));
    }
    const all = await store.findMany("agentGrant", []);
    const roots = all.filter((g) => g.depth === 1);
    expect({
      rows: all.length,
      children: all.length - roots.length,
      live: roots.filter((g) => g.endedAt === null && g.expiresAt > START).length,
      ended: roots.filter((g) => g.endedAt !== null).length,
      expired: roots.filter((g) => g.expiresAt <= START).length,
    }).toEqual({
      rows: (ended ? 499 : 299) + 396,
      children: 396,
      live: 99,
      ended: ended ? 200 : 0,
      expired: 200,
    });
    const ask = async () =>
      invocation(async (auth) => auth.handle(fromIp(await delegation(c, u.access_token), ip++)));
    return { ask };
  }

  it("roots: the rows that the live root count reads in a full table, at 99 live roots and past the cap", async () => {
    const { ask } = await fullTable(false);
    const at99 = await ask();
    await tokens(at99.value);
    const past = await ask();
    expect([past.value.status, await past.value.json()]).toEqual([
      400,
      { error: "invalid_request" },
    ]);
    expect({
      at99: [at99.count.rowsRead, rootReads(at99.count)],
      past: [past.count.rowsRead, rootReads(past.count)],
    }).toEqual(MEASURED_FULL_TABLE.live);
  }, 120_000);

  it("roots: the refusal past the cap reads the 200 ended roots that are not expired too", async () => {
    const { ask } = await fullTable(true);
    await tokens((await ask()).value);
    const past = await ask();
    expect([past.value.status, await past.value.json()]).toEqual([
      400,
      { error: "invalid_request" },
    ]);
    expect([past.count.rowsRead, rootReads(past.count)]).toEqual(MEASURED_FULL_TABLE.ended);
  }, 120_000);
});

describe("a plain token on D1 (plan 14a Task 15)", () => {
  it("plain path: a plain token at auth.caller and at introspection sends the statements of 18908a197", async () => {
    const setup = engineOn(env.DB);
    const c = await clientOf(setup, {
      name: "Mail app",
      authMethod: "client_secret_basic",
      redirectUris: [REDIRECT],
      grantTypes: ["authorization_code", "refresh_token"],
    });
    const rs = await resourceServer(setup);
    const u = await userToken(setup, c, await signIn(setup));
    const caller = await invocation((auth) => auth.caller(atResource(u.access_token)));
    expect(caller.value?.kind).toBe("oauth");
    const req = await clientPost(rs, "/oauth/introspect", { token: u.access_token });
    const intro = await invocation((auth) => auth.handle(req));
    expect(((await intro.value.json()) as { active: boolean }).active).toBe(true);
    expect({ caller: summary(caller.count), introspect: summary(intro.count) }).toEqual(
      MEASURED_PLAIN,
    );
    for (const c of [caller.count, intro.count])
      expect(c.sql.filter((s) => s.includes("ta_agent_grant"))).toEqual([]);
  });
});
