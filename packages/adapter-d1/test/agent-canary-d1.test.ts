import { env } from "cloudflare:test";
import { createAuth, type StorageAdapter } from "@authtempo/core";
import { describe, expect, it } from "vitest";
import { createD1Adapter } from "../src/index.js";
import {
  BASE,
  type Client,
  clientOf,
  clock,
  counting,
  type Engine,
  EXCHANGE,
  engineOn,
  FULL,
  gidOf,
  grantOf,
  ISSUER,
  REDIRECT,
  RESOURCE,
  raw,
  START,
  signIn,
  tokens,
  userToken,
} from "./agent-grants-world.js";

// Plan 14b Task 14 on a real D1 binding, through the doors of an attacker: `auth.caller`
// and `auth.handle`.
// - "oracle time": an unknown value of a canary form costs the same storage calls, and reads
//   the same rows, with 0 and with 1000 canary rows in the table (ruling P-R2).
// - The review row "two trips at one time" (ruling C27): D1 has no isolation, so two trips
//   of one canary value can both pass the read of the mark. In each round the grant ends, one
//   mail goes, the hook runs once, exactly one trip receipt is written (number 1), and no
//   number has a gap.

const NOTICE = "A canary of an agent grant of your account was used.";
const ACCESS_URN = "urn:ietf:params:oauth:token-type:access_token";

let ips = 0;
/** A delegation of `subject` by `c` from an IP of its own: the token route allows 60 for each IP in 15 minutes. */
async function delegate(auth: Engine, c: Client, subject: string): Promise<string> {
  const a = await c.auth();
  const body = new URLSearchParams({
    grant_type: EXCHANGE,
    subject_token: subject,
    subject_token_type: ACCESS_URN,
    scope: "read",
    purpose: "sort mail",
    agent_name: "sorter",
    ...a.body,
  });
  const res = await auth.handle(
    new Request(`${ISSUER}/oauth/token`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        "cf-connecting-ip": `203.0.113.${(ips++ % 250) + 1}`,
        ...a.headers,
      },
      body: body.toString(),
    }),
  );
  return (await tokens(res)).access_token;
}

/** The client C, the resource server I, a user, and the user token of C. */
async function base() {
  clock.set(START);
  const auth = engineOn(env.DB);
  const c = await clientOf(auth, {
    name: "Mail app",
    authMethod: "client_secret_basic",
    redirectUris: [REDIRECT],
    grantTypes: FULL,
  });
  const rs = await clientOf(auth, {
    name: "Mail server",
    authMethod: "client_secret_basic",
    grantTypes: ["client_credentials"],
    credentialsScopes: ["read"],
    introspect: true,
  });
  const cookie = await signIn(auth);
  const u = await userToken(auth, c, cookie);
  return { auth, c, rs, subject: u.access_token };
}

/** A canary of the grant `gid`, through the api of the app. */
async function mint(auth: Engine, gid: string): Promise<string> {
  const r = await auth.api.agents?.canaries?.create({ grantId: gid, shape: "api-token" });
  if (!r?.ok) throw new Error(r ? r.code : "no canaries api");
  return r.value.value;
}

const b64url = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
/** A tk_ value of the API token form that no row holds. */
const unknownTk = () => `tk_${b64url(crypto.getRandomValues(new Uint8Array(32)))}`;

const atApp = (token: string) =>
  new Request(`${BASE}/app`, { headers: { authorization: `Bearer ${token}` } });

/** The p50 and the p95 of `ms`, in milliseconds. */
function spread(ms: number[]) {
  const s = [...ms].sort((a, b) => a - b);
  const at = (q: number) => s[Math.min(s.length - 1, Math.floor(q * s.length))] ?? 0;
  return { p50: at(0.5), p95: at(0.95) };
}

describe("oracle time on D1 (plan 14b Task 14)", () => {
  // The times of one run (Miniflare, 200 runs each). They are no evidence of a bound: the
  // asserts count the statements and the rows that D1 read. The clock of the Workers runtime
  // moves in steps of 1 ms. Measured 2026-12-09 at a machine load of 13.2 (above 12, so the
  // times are a record only): unknown, 0 canary rows: p50 1 ms, p95 3 ms; unknown, 1000 canary
  // rows: p50 0 ms, p95 1 ms; a repeat of a tripped canary: p50 1 ms, p95 3 ms; the first trip:
  // 4 ms. The first trip is slower: it writes the end, the mark, and the receipt, and sends the
  // notice. The guide states that limit.
  it("an unknown tk_ value at auth.caller sends 2 statements with 0 and with 1000 canary rows, and the canary read reads at most 1 row; a canary repeat sends 4", {
    timeout: 300_000,
  }, async () => {
    const w = await base();
    const { db, count } = counting(env.DB);
    const e = engineOn(db);
    // The schema check of a cold adapter goes before the runs.
    expect(await e.caller(atApp(unknownTk()))).toBeNull();
    const series = async (value: () => string, runs: number) => {
      const ms: number[] = [];
      const lists: string[][] = [];
      const rows: number[] = [];
      for (let i = 0; i < runs; i++) {
        const from = count.sql.length;
        const reads = count.reads.length;
        const t0 = performance.now();
        expect(await e.caller(atApp(value()))).toBeNull();
        ms.push(performance.now() - t0);
        lists.push(count.sql.slice(from).map((sql) => /\b(ta_\w+)/.exec(sql)?.[1] ?? sql));
        rows.push(
          ...count.reads
            .slice(reads)
            .filter((r) => r.sql.includes("ta_agent_canary"))
            .map((r) => r.rows),
        );
      }
      return { ms: spread(ms), lists, rows };
    };
    const empty = await series(unknownTk, 200);
    // 100 grants of 10 canaries each, through the product: 1000 rows. AGENT_ROOTS_MAX is 100.
    const roots: string[] = [];
    for (let g = 0; g < 100; g++) {
      roots.push(await delegate(w.auth, w.c, w.subject));
      const gid = gidOf(roots.at(-1) ?? "");
      for (let i = 0; i < 10; i++) await mint(w.auth, gid);
    }
    expect((await raw().findMany("agentCanary", [])).length).toBe(1000);
    const full = await series(unknownTk, 200);
    const unknown = ["ta_api_token", "ta_agent_canary"];
    for (const s of [empty, full]) {
      expect(new Set(s.lists.map((l) => l.join(" ")))).toEqual(new Set([unknown.join(" ")]));
      expect(Math.max(...s.rows)).toBeLessThanOrEqual(1);
    }
    // A canary: the first trip, then repeats with the event only (ruling P-R1). Its grant is a
    // child of the first root: the user holds AGENT_ROOTS_MAX roots now.
    const gid = gidOf(await delegate(w.auth, w.c, roots[0] ?? ""));
    const value = await mint(w.auth, gid);
    const first = await series(() => value, 1);
    const repeat = await series(() => value, 199);
    expect(new Set(repeat.lists.map((l) => l.join(" ")))).toEqual(
      new Set(["ta_api_token ta_agent_canary ta_agent_grant ta_agent_canary"]),
    );
    expect(first.lists[0]?.length).toBeGreaterThan(4);
    console.info("oracle time (ms)", {
      empty: empty.ms,
      full: full.ms,
      repeat: repeat.ms,
      first: first.ms.p50,
    });
  });
});

/**
 * A promise that a step of the other call opens. `release` opens it when the call that holds
 * the step ended with no such step, so the other call never hangs. `by` tells which one.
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

/** A step that waits for the gate `x` and then for the gate `y`. */
const both = (x: Gate, y: Gate) => async () => {
  await x.done;
  await y.done;
};

/** The steps of one engine in one round, by the port call `<method>:<model>#<n>`. */
interface Steps {
  before?: Record<string, () => Promise<void>>;
  after?: Record<string, () => void>;
}

/** The D1 adapter of the binding, with the steps of `holder.steps` around each port call. */
function stepped(holder: { steps: Steps; seen: Map<string, number> }): StorageAdapter {
  const view = (inner: StorageAdapter): StorageAdapter =>
    new Proxy(inner, {
      get(target, key, receiver) {
        const value = Reflect.get(target, key, receiver) as unknown;
        if (typeof value !== "function") return value;
        if (key === "transaction")
          return (fn: (tx: StorageAdapter) => Promise<unknown>) =>
            (value as (f: typeof fn) => Promise<unknown>).call(target, (tx) => fn(view(tx)));
        if (key === "statementsSent" || key === "rowsPerInsert") return value.bind(target);
        return async (...args: unknown[]) => {
          const call = `${String(key)}:${typeof args[0] === "string" ? args[0] : ""}`;
          const n = (holder.seen.get(call) ?? 0) + 1;
          holder.seen.set(call, n);
          const name = `${call}#${n}`;
          await holder.steps.before?.[name]?.();
          const out = await (value as (...a: unknown[]) => Promise<unknown>).apply(target, args);
          holder.steps.after?.[name]?.();
          return out;
        };
      },
    }) as StorageAdapter;
  return view(createD1Adapter(env.DB));
}

/** An engine on the stepped adapter, with the hook and the mail of a trip recorded. */
function racer(
  holder: { steps: Steps; seen: Map<string, number> },
  out: { hooks: unknown[]; mail: string[] },
) {
  return createAuth({
    baseURL: BASE,
    secret: "0123456789abcdef".repeat(2),
    trustedOrigins: [],
    storage: stepped(holder),
    clock,
    // The race is of storage: no limit decides a round.
    limiter: { allow: async () => true },
    mail: { send: async (m) => void out.mail.push(m.text) },
    hooks: { agents: { tripped: (e) => void out.hooks.push(e) } },
    oauth: {
      resources: [RESOURCE],
      scopes: { read: "Read your mail", write: "Change your mail" },
      registration: { cimd: false, dynamic: true },
    },
  });
}

const ROUNDS = 40;
const ORDERS = [
  "both read the mark, then A ends and marks, then B",
  "both read the mark; A ends, B ends, A marks, B marks",
  "both read the mark; B ends, A ends, B marks, A marks",
  "free",
] as const;

describe("two trips of one canary at one time on D1 (plan 14b Task 14, ruling C27)", () => {
  it(`in ${ROUNDS} rounds the grant ends, one mail goes, the hook runs once, and exactly one trip receipt is written, number 1`, {
    timeout: 300_000,
  }, async () => {
    const w = await base();
    const out = { hooks: [] as unknown[], mail: [] as string[] };
    const a = { steps: {} as Steps, seen: new Map<string, number>() };
    const b = { steps: {} as Steps, seen: new Map<string, number>() };
    const authA = racer(a, out);
    const authB = racer(b, out);
    const a64 = await w.rs.auth();
    const opened: Record<string, number> = {};
    for (let i = 0; i < ROUNDS; i++) {
      const gid = gidOf(await delegate(w.auth, w.c, w.subject));
      const value = await mint(w.auth, gid);
      const order = ORDERS[i % ORDERS.length] ?? "free";
      // The gates: each read of the mark (the second read of agentCanary, in tripGrant), and
      // each write of the trip (the end, then the mark: two writes with no transaction, C45).
      const [aRead, bRead, aEnd, bEnd, aMark, bMark] = [
        gate(),
        gate(),
        gate(),
        gate(),
        gate(),
        gate(),
      ];
      const used: Gate[] = [];
      const onA: Steps = { before: {}, after: {} };
      const onB: Steps = { before: {}, after: {} };
      if (order !== "free") {
        used.push(aRead, bRead);
        onA.after = { ...onA.after, "findOne:agentCanary#2": aRead.open };
        onB.after = { ...onB.after, "findOne:agentCanary#2": bRead.open };
        onA.before = { ...onA.before, "update:agentGrant#1": () => bRead.done };
        onB.before = { ...onB.before, "update:agentGrant#1": () => aRead.done };
      }
      if (order === "both read the mark, then A ends and marks, then B") {
        used.push(aMark);
        onA.after = { ...onA.after, "update:agentCanary#1": aMark.open };
        onB.before = { ...onB.before, "update:agentGrant#1": both(aRead, aMark) };
      }
      if (order === "both read the mark; A ends, B ends, A marks, B marks") {
        used.push(aEnd, bEnd, aMark);
        onA.after = {
          ...onA.after,
          "update:agentGrant#1": aEnd.open,
          "update:agentCanary#1": aMark.open,
        };
        onB.after = { ...onB.after, "update:agentGrant#1": bEnd.open };
        onB.before = {
          ...onB.before,
          "update:agentGrant#1": both(aRead, aEnd),
          "update:agentCanary#1": () => aMark.done,
        };
        onA.before = { ...onA.before, "update:agentCanary#1": () => bEnd.done };
      }
      if (order === "both read the mark; B ends, A ends, B marks, A marks") {
        used.push(aEnd, bEnd, bMark);
        onB.after = {
          ...onB.after,
          "update:agentGrant#1": bEnd.open,
          "update:agentCanary#1": bMark.open,
        };
        onA.after = { ...onA.after, "update:agentGrant#1": aEnd.open };
        onA.before = {
          ...onA.before,
          "update:agentGrant#1": both(bRead, bEnd),
          "update:agentCanary#1": () => bMark.done,
        };
        onB.before = { ...onB.before, "update:agentCanary#1": () => aEnd.done };
      }
      a.steps = onA;
      b.steps = onB;
      a.seen.clear();
      b.seen.clear();
      const hooks = out.hooks.length;
      const mails = out.mail.filter((m) => m.includes(NOTICE)).length;
      const releaseAll = () => {
        for (const g of [aRead, bRead, aEnd, bEnd, aMark, bMark]) g.release();
      };
      const [x, y] = await Promise.all([
        authA
          .handle(
            new Request(`${ISSUER}/tokens/current`, {
              headers: { authorization: `Bearer ${value}` },
            }),
          )
          .finally(releaseAll),
        authB
          .handle(
            new Request(`${ISSUER}/oauth/introspect`, {
              method: "POST",
              headers: { "content-type": "application/x-www-form-urlencoded", ...a64.headers },
              body: new URLSearchParams({ token: value, ...a64.body }).toString(),
            }),
          )
          .finally(releaseAll),
      ]);
      a.steps = {};
      b.steps = {};
      expect({ order, gates: used.map((g) => g.by()) }).toEqual({
        order,
        gates: used.map(() => "step"),
      });
      opened[order] = (opened[order] ?? 0) + 1;
      expect({ order, a: x.status, b: await y.json() }).toEqual({
        order,
        a: 401,
        b: { active: false },
      });
      const row = await grantOf(gid);
      const receipts = await raw().findMany(
        "agentReceipt",
        [{ field: "grantId", op: "eq", value: gid }],
        {
          sort: { field: "seq", dir: "asc" },
        },
      );
      expect({
        order,
        endReason: row.endReason,
        hooks: out.hooks.length - hooks,
        mails: out.mail.filter((m) => m.includes(NOTICE)).length - mails,
        trips: receipts.filter((r) => r.decision === "trip").length,
        seqs: receipts.map((r) => r.seq),
        grantSeq: row.seq,
      }).toEqual({
        order,
        endReason: "canary",
        hooks: 1,
        mails: 1,
        // One signal, one receipt: TRIP_RECEIPT_TRIES (8) covers the one rival of a round.
        trips: 1,
        seqs: [1],
        grantSeq: 1,
      });
    }
    expect(opened).toEqual(Object.fromEntries(ORDERS.map((o) => [o, ROUNDS / ORDERS.length])));
  });
});
