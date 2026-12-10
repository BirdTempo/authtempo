import { createAuth, type StorageAdapter } from "@authtempo/core";
import type { Sql } from "postgres";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createPostgresAdapter } from "../src/index.js";
import { freshDatabase, PG_URL, postgres } from "./db.js";

// Plan 14c Task 16, review focus 1: one approval allows one use (rulings A7, A8) on the real
// Postgres adapter, through core's built output and `auth.handle`. Each instance of core runs on
// a client of one connection, so the uses of a round are requests on their own connections. A
// gate holds the consume of each use (the update of `agentApproval`) until each use of the round
// read the live approvals, so all of them hold the approved row as read. No pause runs. A setup
// instance on its own client asks, and the person decides on the real page.

const BASE = "https://api.example.com";
const ISSUER = `${BASE}/auth`;
const RESOURCE = `${BASE}/mcp`;
const REDIRECT = "https://client.example.com/callback";
const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS = "urn:ietf:params:oauth:token-type:access_token";
const ROUNDS = 50;
const USES = 4;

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
 * A promise that a step of another call opens (`open`). `release` opens it when the call that
 * holds the step ended with no such step, so no call hangs. `by` tells which one opened it.
 * No gate has a time limit.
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

/** The steps of one instance in one round, on its `agentApproval` calls. */
interface Steps {
  afterRead?: () => void;
  beforeUpdate?: () => Promise<void>;
}

/** The Postgres adapter of `sql`, with the steps of the round that `holder.steps` names. */
function stepped(sql: Sql, holder: { steps: Steps }): StorageAdapter {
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
          const approval = args[0] === "agentApproval";
          if (approval && key === "update") await s.beforeUpdate?.();
          const out = await (value as (...a: unknown[]) => Promise<unknown>).apply(target, args);
          if (approval && key === "findMany") s.afterRead?.();
          return out;
        };
      },
    }) as StorageAdapter;
  return view(createPostgresAdapter(sql));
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

/** `n` instances on `n` connections, a setup instance, C, I, U with a session, and a grant of U. */
async function world(n: number) {
  const mail: string[] = [];
  const now = new Date("2026-12-10T00:00:00.000Z");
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
  const holders = Array.from({ length: n }, () => ({ steps: {} as Steps }));
  const instances = [];
  for (const holder of holders)
    instances.push(createAuth({ ...config, storage: stepped(await connection(), holder) }));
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
  await setup.api.requestMagicLink({ email: "ada@example.com", ip: null });
  const link = decodeURIComponent(/token=([A-Za-z0-9_%-]+)/.exec(mail.at(-1) ?? "")?.[1] ?? "");
  const signed = await setup.api.verifyMagicLink({ token: link, ip: null, userAgent: null });
  if (!signed.ok || !("token" in signed.value)) throw new Error("no session");
  const cookie = `__Host-tempo_session=${signed.value.token}`;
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
  const token = await tokenOf(
    await setup.handle(
      form(
        "/oauth/token",
        {
          grant_type: EXCHANGE,
          subject_token: user,
          subject_token_type: ACCESS,
          scope: "read",
          purpose: "sort mail",
          agent_name: "sorter",
        },
        { authorization: c.header },
      ),
    ),
  );
  /** One call of the use route by I on `auth` with the agent token. */
  const use = async (auth: ReturnType<typeof createAuth>, fields: Record<string, string>) => {
    const res = await auth.handle(
      form("/oauth/agents/use", { token, ...fields }, { authorization: rs.header }),
    );
    return { status: res.status, body: (await res.json()) as Record<string, unknown> };
  };
  /** The allow of the person on the real page: the GET of `url`, then the POST of its form. */
  const allow = async (url: string) => {
    const got = await setup.handle(new Request(url, { headers: { cookie } }));
    if (got.status !== 200) throw new Error(`the page answered ${got.status}`);
    const id = /<input type="hidden" name="id" value="([^"]+)">/.exec(await got.text())?.[1] ?? "";
    const posted = await setup.handle(
      new Request(`${ISSUER}/oauth/approve`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", origin: BASE, cookie },
        body: new URLSearchParams({ id, decision: "allow" }).toString(),
      }),
    );
    if (posted.status !== 200) throw new Error(`the decide answered ${posted.status}`);
    return id;
  };
  /** Runs `runs[i]` on instance `i` with `steps[i]`, all at one time. */
  const round = async <T>(steps: Steps[], runs: (() => Promise<T>)[]) => {
    steps.forEach((s, i) => {
      const h = holders[i];
      if (h) h.steps = s;
    });
    const out = await Promise.all(runs.map((run) => run()));
    for (const h of holders) h.steps = {};
    return out;
  };
  return { instances, storage, setup, use, allow, round };
}

const fieldsOf = (r: number) => ({
  tool: "send",
  effect: "write",
  approval: "always",
  details: JSON.stringify({ round: r }),
});

describe("the consume race on Postgres (plan 14c Task 16, review focus 1)", () => {
  it(`consume race: ${ROUNDS} rounds of ${USES} uses at once on one approved row: exactly 1 allow with its id; ${USES - 1} deny approval_expired`, {
    timeout: 300_000,
  }, async () => {
    const w = await world(USES);
    for (let r = 0; r < ROUNDS; r++) {
      const asked = await w.use(w.setup, fieldsOf(r));
      expect({ r, decision: asked.body.decision }).toEqual({ r, decision: "wait" });
      const id = await w.allow(String(asked.body.approval_url));
      expect(id).toBe(asked.body.approval_id);
      // Each use holds its consume until each of the round read the live approvals.
      const reads = Array.from({ length: USES }, () => gate());
      const steps: Steps[] = reads.map((g) => ({
        afterRead: g.open,
        beforeUpdate: async () => {
          await Promise.all(reads.map((x) => x.done));
        },
      }));
      const answers = await w.round(
        steps,
        w.instances.map(
          (auth) => () =>
            w.use(auth, fieldsOf(r)).finally(() => {
              for (const g of reads) g.release();
            }),
        ),
      );
      const allow = { status: 200, body: { decision: "allow", approval_id: id } };
      const lost = { status: 200, body: { decision: "deny", reason: "approval_expired" } };
      expect({ r, allows: answers.filter((a) => a.body.decision === "allow") }).toEqual({
        r,
        allows: [allow],
      });
      expect({ r, rest: answers.filter((a) => a.body.decision !== "allow") }).toEqual({
        r,
        rest: Array(USES - 1).fill(lost),
      });
      expect({ r, gates: reads.map((g) => g.by()) }).toEqual({
        r,
        gates: Array(USES).fill("step"),
      });
      const row = await w.storage.findOne("agentApproval", [{ field: "id", op: "eq", value: id }]);
      expect({ r, state: row?.state }).toEqual({ r, state: "used" });
    }
  });
});
