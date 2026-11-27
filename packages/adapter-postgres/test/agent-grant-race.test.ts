import { createAuth, type StorageAdapter } from "@authtempo/core";
import type { Sql } from "postgres";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createPostgresAdapter } from "../src/index.js";
import { freshDatabase, PG_URL, postgres } from "./db.js";

// The agent grant races of plan 14a Task 17 (review focus lines 2 and 4) on the
// real Postgres adapter, through core's built output and `auth.handle`. Two
// instances of core run on two clients of one connection each, so the two
// calls of a round are two requests on two connections. Each round holds the
// calls at gates in the storage view: a gate opens only when the other call
// has reached a step, so the two calls of a round are in flight at one time.
// No pause runs. A third instance on its own client sets up each round.

const BASE = "https://api.example.com";
const ISSUER = `${BASE}/auth`;
const RESOURCE = `${BASE}/mcp`;
const REDIRECT = "https://client.example.com/callback";
const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS = "urn:ietf:params:oauth:token-type:access_token";
const ROUNDS = 50;
/** Rounds of race row 1 with the start barrier only, beside the gated ROUNDS. */
const FREE_ROUNDS = 10;

let db: Awaited<ReturnType<typeof freshDatabase>>;
let clients: Sql[] = [];
beforeEach(async () => {
  db = await freshDatabase();
});
afterEach(async () => {
  await Promise.all(clients.map((c) => c.end({ timeout: 5 })));
  clients = [];
  await db.close();
});

/** A client of one connection on the schema of `db`. */
async function connection(): Promise<Sql> {
  const [row] = await db.sql<{ schema: string }[]>`select current_schema() as schema`;
  const sql = postgres(PG_URL, {
    max: 1,
    onnotice: () => {},
    connection: { search_path: row?.schema ?? "" },
  });
  clients.push(sql);
  return sql;
}

/**
 * A promise that a step of the other call opens (`open`). `release` opens it
 * when the call that holds the step ended with no such step, so the other
 * call never hangs. `by` tells which one opened it: each round asserts
 * "step" for each gate of its order. No gate has a time limit.
 */
function gate() {
  let opened: "step" | "release" | null = null;
  let resolve = () => {};
  const done = new Promise<void>((r) => {
    resolve = r;
  });
  const to = (how: "step" | "release") => () => {
    if (opened !== null) return;
    opened = how;
    resolve();
  };
  return { done, open: to("step"), release: to("release"), by: () => opened };
}
type Gate = ReturnType<typeof gate>;

/** True when each gate was opened by its step. */
const bySteps = (gates: readonly Gate[]) => gates.map((g) => g.by());

/**
 * The steps of one instance in one round. Each runs on the `agentGrant`
 * calls of the instance, also inside a transaction. `start` runs before
 * the first call of the round.
 */
interface Steps {
  start?: () => Promise<void>;
  afterRead?: () => void;
  beforeUpdate?: () => Promise<void>;
  afterUpdate?: () => void;
  beforeCreate?: () => Promise<void>;
  afterCreate?: () => void;
}

/** The Postgres adapter of `sql`, with the steps of the round that `holder.steps` names. */
function stepped(sql: Sql, holder: { steps: Steps; started: boolean }): StorageAdapter {
  const view = (inner: StorageAdapter): StorageAdapter =>
    new Proxy(inner, {
      get(target, key, receiver) {
        const value = Reflect.get(target, key, receiver) as unknown;
        if (typeof value !== "function") return value;
        if (key === "transaction")
          return (fn: (tx: StorageAdapter) => Promise<unknown>) =>
            (value as (f: typeof fn) => Promise<unknown>).call(target, (tx) => fn(view(tx)));
        return async (...args: unknown[]) => {
          const s = holder.steps;
          if (!holder.started) {
            holder.started = true;
            await s.start?.();
          }
          const grant = args[0] === "agentGrant";
          if (grant && key === "update") await s.beforeUpdate?.();
          if (grant && key === "create") await s.beforeCreate?.();
          const out = await (value as (...a: unknown[]) => Promise<unknown>).apply(target, args);
          if (grant && key === "findOne") s.afterRead?.();
          if (grant && key === "update") s.afterUpdate?.();
          if (grant && key === "create") s.afterCreate?.();
          return out;
        };
      },
    }) as StorageAdapter;
  return view(createPostgresAdapter(sql));
}

/** Runs `run` only on its first call. */
const once = (run: () => Promise<void> | void) => {
  let ran = false;
  return async () => {
    if (ran) return;
    ran = true;
    await run();
  };
};

/** Two instances A and B on two connections, a setup instance, and the world of the races. */
async function world() {
  const mail: string[] = [];
  const now = new Date("2026-11-28T00:00:00.000Z");
  const config = {
    baseURL: BASE,
    secret: "0123456789abcdef".repeat(2),
    trustedOrigins: [],
    // The races are of storage: no limit decides a round.
    limiter: { allow: async () => true },
    mail: { send: async (m: { text: string }) => void mail.push(m.text) },
    clock: { now: () => now },
    oauth: {
      resources: [RESOURCE],
      scopes: { read: "Read your mail", write: "Change your mail" },
      registration: { cimd: false, dynamic: true },
    },
  };
  const a = { steps: {} as Steps, started: false };
  const b = { steps: {} as Steps, started: false };
  const authA = createAuth({ ...config, storage: stepped(await connection(), a) });
  const authB = createAuth({ ...config, storage: stepped(await connection(), b) });
  const storage = createPostgresAdapter(db.sql);
  const setup = createAuth({ ...config, storage });
  const clientsApi = setup.api.oauth?.clients;
  if (!clientsApi) throw new Error("oauth is off");
  const basic = async (input: Parameters<typeof clientsApi.create>[0]) => {
    const made = await clientsApi.create(input);
    if (!made.ok || !made.value.clientSecret) throw new Error("client create");
    const { id } = made.value.client;
    return { id, header: `Basic ${btoa(`${id}:${made.value.clientSecret}`)}` };
  };
  const c = await basic({
    name: "Mail app",
    authMethod: "client_secret_basic",
    redirectUris: [REDIRECT],
    grantTypes: ["authorization_code", "refresh_token", EXCHANGE],
  });
  const rs = await basic({
    name: "Mail server",
    authMethod: "client_secret_basic",
    grantTypes: ["client_credentials"],
    credentialsScopes: ["read"],
    introspect: true,
  });
  // The user and its session, by a magic link.
  await setup.api.requestMagicLink({ email: "ada@example.com", ip: null });
  const link = decodeURIComponent(/token=([A-Za-z0-9_%-]+)/.exec(mail.at(-1) ?? "")?.[1] ?? "");
  const signed = await setup.api.verifyMagicLink({ token: link, ip: null, userAgent: null });
  if (!signed.ok || !("token" in signed.value)) throw new Error("no session");
  const cookie = `__Host-tempo_session=${signed.value.token}`;
  // The authorize step, the consent, and the code exchange.
  const b64url = (bytes: Uint8Array) =>
    btoa(String.fromCharCode(...bytes))
      .replaceAll("+", "-")
      .replaceAll("/", "_")
      .replace(/=+$/, "");
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = b64url(
    new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))),
  );
  const query = new URLSearchParams({
    response_type: "code",
    client_id: c.id,
    redirect_uri: REDIRECT,
    code_challenge: challenge,
    code_challenge_method: "S256",
    scope: "read write",
    resource: RESOURCE,
    state: "st-1",
  });
  const page = await setup.handle(
    new Request(`${ISSUER}/oauth/authorize?${query}`, { headers: { cookie } }),
  );
  const requestId = /name="request_id" value="(oq_[A-Za-z0-9_-]{43})"/.exec(await page.text());
  const done = await setup.handle(
    new Request(`${ISSUER}/oauth/authorize`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", origin: BASE, cookie },
      body: new URLSearchParams({ request_id: requestId?.[1] ?? "", decision: "allow" }).toString(),
    }),
  );
  const code =
    new URL(done.headers.get("location") ?? "https://x.invalid/").searchParams.get("code") ?? "";
  const user = await tokenOf(
    await setup.handle(
      form(
        "/oauth/token",
        {
          grant_type: "authorization_code",
          code,
          code_verifier: verifier,
          redirect_uri: REDIRECT,
          resource: RESOURCE,
        },
        { authorization: c.header },
      ),
    ),
  );
  /** A delegation of `subject` by C, with `units` when a number is given. */
  const delegation = (subject: string, units?: number) =>
    form(
      "/oauth/token",
      {
        grant_type: EXCHANGE,
        subject_token: subject,
        subject_token_type: ACCESS,
        scope: "read",
        purpose: "sort mail",
        agent_name: "sorter",
        ...(units === undefined ? {} : { budget: JSON.stringify({ units }) }),
      },
      { authorization: c.header },
    );
  /**
   * One round: sets the steps of A and B and runs `runA` and `runB` at one
   * time. The gates of the steps prove the overlap: a gate that its step
   * opened means that the other call was in flight at that step. Then it
   * asserts that each gate of `gates` was opened by its step.
   */
  const round = async <T, U>(
    steps: { a: Steps; b: Steps },
    gates: readonly Gate[],
    runA: () => Promise<T>,
    runB: () => Promise<U>,
  ) => {
    a.steps = steps.a;
    b.steps = steps.b;
    a.started = false;
    b.started = false;
    const [x, y] = await Promise.all([runA(), runB()]);
    a.steps = {};
    b.steps = {};
    expect(bySteps(gates)).toEqual(gates.map(() => "step"));
    return [x, y] as const;
  };
  return { authA, authB, setup, storage, c, rs, cookie, user, delegation, round };
}

function form(path: string, body: Record<string, string>, headers: Record<string, string>) {
  return new Request(`${ISSUER}${path}`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
    body: new URLSearchParams(body).toString(),
  });
}

async function tokenOf(res: Response): Promise<string> {
  if (res.status !== 200) throw new Error(`token answered ${res.status}: ${await res.text()}`);
  return ((await res.json()) as { access_token: string }).access_token;
}

const gidOf = (jwt: string) =>
  String(
    (
      JSON.parse(atob((jwt.split(".")[1] ?? "").replaceAll("-", "+").replaceAll("_", "/"))) as {
        gid?: string;
      }
    ).gid,
  );

/** A start barrier: each call waits at its first storage call until the other has made its own. */
function barrier() {
  const [a, b] = [gate(), gate()];
  return {
    gates: [a, b] as const,
    a: async () => {
      a.open();
      await b.done;
    },
    b: async () => {
      b.open();
      await a.done;
    },
    releaseAll: () => {
      a.release();
      b.release();
    },
  };
}

describe("agent grant races on Postgres (plan 14a Task 17)", () => {
  it("review focus line 2: in 50 rounds of an end of a parent and a delegation below it at one time, no live row stays below the ended row", {
    timeout: 120_000,
  }, async () => {
    const w = await world();
    const orders = [
      "insert after the end call",
      "insert between the two runs",
      "end after the insert",
    ] as const;
    type Order = (typeof orders)[number] | "free";
    const seen: Record<Order, number[]> = {
      "insert after the end call": [],
      "insert between the two runs": [],
      "end after the insert": [],
      free: [],
    };
    // The gated rounds in which the delegation ran its reserve and its insert.
    let reached = 0;
    // ROUNDS rounds of the three gated orders, then rounds with the start barrier only.
    for (let i = 0; i < ROUNDS + FREE_ROUNDS; i++) {
      const parent = await tokenOf(await w.setup.handle(w.delegation(w.user)));
      const pid = gidOf(parent);
      const order: Order = i < ROUNDS ? (orders[i % orders.length] ?? "free") : "free";
      const start = barrier();
      const [reserved, ended, inserted, checked, endCall] = [
        gate(),
        gate(),
        gate(),
        gate(),
        gate(),
      ];
      const ran = { reserve: false, insert: false };
      // The update of each run of the end: the first waits for the reserve, the second for the insert.
      let runs = 0;
      const betweenRuns = async () => {
        runs += 1;
        await (runs === 1 ? reserved.done : inserted.done);
      };
      // B's steps: the reserve (its one update), the insert, and its read of the parent after the insert.
      const b = (extra: Steps): Steps => ({
        start: start.b,
        ...extra,
        afterUpdate: () => {
          ran.reserve = true;
          extra.afterUpdate?.();
        },
        afterCreate: () => {
          ran.insert = true;
          extra.afterCreate?.();
        },
        afterRead: () => {
          if (ran.insert) checked.open();
        },
      });
      // A ends the parent; B delegates below it. Each gate is also released when its
      // call ends, so a call that stops early never holds the other; the round then fails.
      const plan: { steps: { a: Steps; b: Steps }; gates: Gate[] } =
        order === "insert after the end call"
          ? {
              // Both runs of the end are done before the insert: only the check of the
              // delegation after its insert can end the child.
              steps: {
                a: { start: start.a, beforeUpdate: once(() => reserved.done) },
                b: b({ afterUpdate: reserved.open, beforeCreate: once(() => endCall.done) }),
              },
              gates: [...start.gates, reserved, endCall],
            }
          : order === "insert between the two runs"
            ? {
                // The first run commits before the insert, so the check of the delegation
                // after its insert ends the child; the second run meets it too. So this
                // order decides neither guard alone, and not the second run (R18):
                // agent-tree-view.test.ts holds the row that decides it.
                steps: {
                  a: { start: start.a, beforeUpdate: betweenRuns, afterUpdate: once(ended.open) },
                  b: b({
                    afterUpdate: reserved.open,
                    beforeCreate: once(() => ended.done),
                    afterCreate: inserted.open,
                  }),
                },
                gates: [...start.gates, reserved, ended, inserted],
              }
            : order === "end after the insert"
              ? {
                  // The end runs after the insert and after the check of the delegation
                  // after its insert: the delegation answers 200, and the end meets the child.
                  steps: {
                    a: { start: start.a, beforeUpdate: once(() => checked.done) },
                    b: b({}),
                  },
                  gates: [...start.gates, checked],
                }
              : {
                  steps: { a: { start: start.a }, b: { start: start.b } },
                  gates: [...start.gates],
                };
      const [end, child] = await w.round(
        plan.steps,
        plan.gates,
        () =>
          w.authA
            .handle(
              new Request(`${ISSUER}/oauth/grants/revoke`, {
                method: "POST",
                headers: { "content-type": "application/json", origin: BASE, cookie: w.cookie },
                body: JSON.stringify({ grantId: pid }),
              }),
            )
            .then((res) => {
              endCall.open();
              return res;
            })
            .finally(() => {
              start.releaseAll();
              ended.release();
              endCall.release();
            }),
        () =>
          w.authB.handle(w.delegation(parent)).finally(() => {
            start.releaseAll();
            reserved.release();
            inserted.release();
            checked.release();
          }),
      );
      expect(end.status).toBe(200);
      seen[order].push(child.status);
      if (order !== "free" && ran.reserve && ran.insert) reached += 1;
      const parentRow = await w.storage.findOne("agentGrant", [
        { field: "id", op: "eq", value: pid },
      ]);
      expect(parentRow?.endReason).toBe("user");
      const below = await w.storage.findMany("agentGrant", [
        { field: "rootId", op: "eq", value: parentRow?.rootId ?? "" },
        { field: "path", op: "startsWith", value: parentRow?.path ?? "" },
      ]);
      expect(below.filter((r) => r.endedAt === null)).toEqual([]);
      if (child.status === 200) {
        const token = await tokenOf(child);
        expect(below.map((r) => r.id)).toContain(gidOf(token));
        expect(
          await w.setup.caller(
            new Request(`${RESOURCE}/x`, { headers: { authorization: `Bearer ${token}` } }),
          ),
        ).toBeNull();
      } else expect(await child.json()).toEqual({ error: "invalid_request" });
    }
    // Each gated round reached the reserve and the insert, so no early refusal hides an order.
    expect(reached).toBe(ROUNDS);
    for (const order of orders) expect(seen[order].length).toBeGreaterThanOrEqual(16);
    expect(seen.free).toHaveLength(FREE_ROUNDS);
    // A child that landed after the whole end ends at its check after the insert.
    expect(seen["insert after the end call"].every((s) => s === 400)).toBe(true);
    // A child whose check passed before the end answers 200, and the end then ends it.
    expect(seen["end after the insert"].every((s) => s === 200)).toBe(true);
  });

  it("review focus line 4: in 50 rounds of two uses at one time of a grant with one unit, one allow and one budget_exhausted, and 0 units left", {
    timeout: 120_000,
  }, async () => {
    const w = await world();
    const use = (auth: ReturnType<typeof createAuth>, token: string) =>
      auth.handle(
        form(
          "/oauth/agents/use",
          { token, tool: "search", effect: "read" },
          { authorization: w.rs.header },
        ),
      );
    for (let i = 0; i < ROUNDS; i++) {
      const token = await tokenOf(await w.setup.handle(w.delegation(w.user, 1)));
      const gid = gidOf(token);
      // Each spend waits until the other call has read the grant: both read 1 unit left
      // before either writes, and the update of each decides on its own connection.
      const [readA, readB] = [gate(), gate()];
      const [x, y] = await w.round(
        {
          a: { afterRead: readA.open, beforeUpdate: () => readB.done },
          b: { afterRead: readB.open, beforeUpdate: () => readA.done },
        },
        [readA, readB],
        () => use(w.authA, token).finally(readA.release),
        () => use(w.authB, token).finally(readB.release),
      );
      const bodies = [await x.json(), await y.json()];
      expect(bodies).toContainEqual({ decision: "allow" });
      expect(bodies).toContainEqual({ decision: "deny", reason: "budget_exhausted" });
      const row = await w.storage.findOne("agentGrant", [{ field: "id", op: "eq", value: gid }]);
      expect(row?.unitsLeft).toBe(0);
    }
  });

  it("two delegations at one time from a parent with units for one: in 50 rounds one child, and the units of the children equal what the parent lost", {
    timeout: 120_000,
  }, async () => {
    const w = await world();
    for (let i = 0; i < ROUNDS; i++) {
      const parent = await tokenOf(await w.setup.handle(w.delegation(w.user, 1)));
      const pid = gidOf(parent);
      // Each reserve waits until the other call has read the parent: both read 1 unit left.
      const [readA, readB] = [gate(), gate()];
      const [x, y] = await w.round(
        {
          a: { afterRead: readA.open, beforeUpdate: () => readB.done },
          b: { afterRead: readB.open, beforeUpdate: () => readA.done },
        },
        [readA, readB],
        () => w.authA.handle(w.delegation(parent, 1)).finally(readA.release),
        () => w.authB.handle(w.delegation(parent, 1)).finally(readB.release),
      );
      expect([x.status, y.status].sort()).toEqual([200, 400]);
      const loser = x.status === 400 ? x : y;
      expect(await loser.json()).toEqual({ error: "invalid_request" });
      const row = await w.storage.findOne("agentGrant", [{ field: "id", op: "eq", value: pid }]);
      const children = await w.storage.findMany("agentGrant", [
        { field: "parentId", op: "eq", value: pid },
      ]);
      expect(children).toHaveLength(1);
      expect(row?.children).toBe(1);
      expect(children.reduce((sum, r) => sum + (r.unitsTotal ?? 0), 0)).toBe(
        1 - (row?.unitsLeft ?? 0),
      );
    }
  });
});
