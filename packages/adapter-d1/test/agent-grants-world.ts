import { env } from "cloudflare:test";
import { type AuthConfig, createAuth, type StorageAdapter } from "@authtempo/core";
import { createD1Adapter, createD1Limiter } from "../src/index.js";

/**
 * The world of the agent grant counts on a real D1 binding (plan 14a Task
 * 15). Each grant comes from a real delegation at the token route, so no test
 * holds a row that the product cannot make. A counted call runs on a new
 * engine over a counting view of the binding: one Worker invocation. The D1
 * limiter runs on the same view, so each `limit` call is one query, as in a
 * deployment that keeps its limits in D1.
 */

export const BASE = "https://api.example.com";
export const RESOURCE = `${BASE}/mcp`;
export const ISSUER = `${BASE}/auth`;
export const TOKEN_URL = `${ISSUER}/oauth/token`;
export const REDIRECT = "https://client.example.com/callback";
/** The redirect of B: another host, so a pairwise B has a sector of its own. */
export const OTHER_REDIRECT = "https://agent.example.net/callback";
export const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_URN = "urn:ietf:params:oauth:token-type:access_token";
const ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
export const FULL = ["authorization_code", "refresh_token", EXCHANGE];
export const IP = "198.51.100.9";
/** The key that gives the statement of the binding under a counting view. */
const RAW = Symbol("raw");
const DAY_MS = 86_400_000;

export const START = new Date("2026-11-27T00:00:00.000Z");
let current = START;
export const clock = {
  now: () => current,
  set(at: Date) {
    current = at;
  },
};

/**
 * What one invocation sent: each statement, its SQL, the rows that D1 read and wrote, and each
 * `fetch` of the engine. A D1 query and a `fetch` count on one subrequest limit of Workers
 * (agent-budget.ts), so a bound check adds the two.
 */
export interface Count {
  queries: number;
  sql: string[];
  rowsRead: number;
  rowsWritten: number;
  fetches: string[];
  /**
   * The rows that D1 read for each statement that returned, with its SQL. Plan 14c Task 12: also
   * the bound values of a prepared statement (none for a statement of a batch), for a query plan.
   */
  reads: { sql: string; rows: number; values: unknown[] }[];
}

interface Meta {
  meta?: { rows_read?: number; rows_written?: number };
}

/**
 * A view of `db` that counts each statement, and each statement of a batch.
 * The D1 page of 2026-11-20 counts a batch as one query (see the budget test);
 * this view counts each statement, so it never counts less than D1 does. A
 * `first` runs as `all`, so the view reads the rows of its meta too.
 */
export function counting(db: D1Database): { db: D1Database; count: Count } {
  const count: Count = {
    queries: 0,
    sql: [],
    rowsRead: 0,
    rowsWritten: 0,
    fetches: [],
    reads: [],
  };
  const add = (r: Meta, sql = "(batch)", values: unknown[] = []) => {
    count.rowsRead += r.meta?.rows_read ?? 0;
    count.rowsWritten += r.meta?.rows_written ?? 0;
    count.reads.push({ sql, rows: r.meta?.rows_read ?? 0, values });
  };
  const wrap = (s: D1PreparedStatement, sql: string, values: unknown[] = []): D1PreparedStatement =>
    new Proxy(s, {
      get(target, key) {
        if (key === RAW) return target;
        if (key === "bind")
          return (...next: unknown[]) => wrap(target.bind(...next), sql, [...values, ...next]);
        if (key === "run" || key === "all")
          return async () => {
            count.queries++;
            count.sql.push(sql);
            const r = await target[key]();
            add(r, sql, values);
            return r;
          };
        if (key === "first")
          return async (column?: string) => {
            count.queries++;
            count.sql.push(sql);
            const r = await target.all<Record<string, unknown>>();
            add(r, sql, values);
            const row = r.results[0] ?? null;
            return column === undefined ? row : (row?.[column] ?? null);
          };
        if (key === "raw") throw new Error("the counting view has no raw");
        const value = Reflect.get(target, key);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
  const counted = new Proxy(db, {
    get(target, key) {
      if (key === "prepare") return (sql: string) => wrap(target.prepare(sql), sql);
      if (key === "batch")
        return async (statements: D1PreparedStatement[]) => {
          count.queries += statements.length;
          count.sql.push(...statements.map(() => "(batch)"));
          const out = await target.batch(
            statements.map((s) => (s as unknown as Record<symbol, D1PreparedStatement>)[RAW] ?? s),
          );
          for (const r of out) add(r);
          return out;
        };
      const value = Reflect.get(target, key);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  return { db: counted as D1Database, count };
}

/** Hooks of a storage wrapper. Each writes through `raw`, so it adds no counted statement. */
export interface Hooks {
  /**
   * Runs before each `update`, with the data that the update writes. Plan 14c Task 12: a trip
   * test reads the data, so that the clear of the owed fields (`tripDueAt` null) is not counted
   * as a receipt try.
   */
  beforeUpdate?: (model: string, data: Record<string, unknown>) => Promise<void>;
  /** Runs before each `create`, with the row that the create writes. */
  beforeCreate?: (model: string, data: Record<string, unknown>) => Promise<void>;
  afterCreate?: (model: string) => Promise<void>;
}

/** `s` with `hooks` around each `update` and `create`, inside a transaction too. */
export function hooked(s: StorageAdapter, hooks: Hooks): StorageAdapter {
  return new Proxy(s, {
    get(target, key, receiver) {
      const value = Reflect.get(target, key, receiver) as unknown;
      if (typeof value !== "function") return value;
      if (key === "transaction")
        return (fn: (tx: StorageAdapter) => Promise<unknown>) =>
          (value as (f: typeof fn) => Promise<unknown>).call(target, (tx) => fn(hooked(tx, hooks)));
      return async (...args: unknown[]) => {
        const model = typeof args[0] === "string" ? args[0] : "";
        if (key === "update")
          await hooks.beforeUpdate?.(model, (args[2] ?? {}) as Record<string, unknown>);
        if (key === "create") await hooks.beforeCreate?.(model, args[1] as Record<string, unknown>);
        const out = await (value as (...a: unknown[]) => Promise<unknown>).apply(target, args);
        if (key === "create") await hooks.afterCreate?.(model);
        return out;
      };
    },
  }) as StorageAdapter;
}

/** The store of the test on the binding itself: seeds, reads, and rival writes count nothing. */
export const raw = () => createD1Adapter(env.DB);

export const mail: string[] = [];

export interface Options {
  /** `agents.maxDepth`; the default config when absent. */
  maxDepth?: number;
  /** `jwtMint.rotateEvery` in days: a signing key of that age retires at the next signature. */
  rotateEvery?: number;
  /** Secret version 2 is the current one, so a key sealed under version 1 reseals. */
  switched?: boolean;
  /** The keys of plan 14b in `agents` (`canary`, `taint`, `receipts`), beside `maxDepth`. */
  agents?: { canary?: false | { onTrip?: "end" | "read-only" | "report" } } & Record<
    string,
    unknown
  >;
  /**
   * The mail port sends each mail by one `fetch`, as a mail API on Workers does (plan 14b Task
   * 12). The `fetch` counts on the subrequest limit with the D1 queries.
   */
  mailFetch?: boolean;
  /**
   * The `passkey` block of core (plan 14d Task 5): the decide path of `agents.approval.presence`
   * `"passkey"` needs it. Absent: the passkey feature is off, as before.
   */
  passkey?: { rpID: string; rpName: string; origins: string[] };
  /**
   * More keys of the core config, set last (extension of plan 14d, Task 13). The worst case of a
   * passkey delete needs `password` and `totp`: the passkey method of the second factor adds the
   * factor hold and the read of the passkeys left. Absent: no key more, as before.
   */
  config?: Partial<AuthConfig>;
}

/** The URL of the mail API of `mailFetch`. */
export const MAIL_API = "https://mail.example.net/send";

/** The app secret of version 1, built at run time. */
const SECRET_V1 = "0123456789abcdef".repeat(2);

/** The key sets that the `jwks_uri` of each test client serves, by URL. */
const keySets = new Map<string, unknown>();
/** The count of the invocation that runs now; null while the test seeds. */
let active: Count | null = null;

/** The `fetch` of the engine: it serves the key sets of `keySets`, and counts each call. */
const fetchStub = (async (url: string | URL | Request) => {
  const href = url instanceof Request ? url.url : String(url);
  active?.fetches.push(href);
  const set = keySets.get(href);
  if (set === undefined) return new Response(null, { status: 404 });
  return new Response(JSON.stringify(set), {
    status: 200,
    headers: { "content-type": "application/json" },
  });
}) as typeof fetch;

/** The engine on `db`, with the D1 limiter on the same `db`. */
export function engineOn(db: D1Database, opts: Options = {}, hooks: Hooks = {}) {
  const input: AuthConfig = {
    baseURL: BASE,
    ...(opts.switched
      ? {
          secrets: [
            { version: 2, value: "fedcba9876543210".repeat(2) },
            { version: 1, value: SECRET_V1 },
          ],
        }
      : { secret: SECRET_V1 }),
    trustedOrigins: [],
    storage: hooked(createD1Adapter(db), hooks),
    clock,
    limiter: createD1Limiter(db, clock),
    mail: {
      send: async (m) => {
        mail.push(m.text);
        if (opts.mailFetch) await fetchStub(MAIL_API, { method: "POST", body: m.text });
      },
    },
    oauth: {
      resources: [RESOURCE],
      scopes: { read: "Read your mail", write: "Change your mail" },
      registration: { cimd: false, dynamic: true },
      fetch: fetchStub,
    },
    ...(opts.rotateEvery !== undefined ? { jwtMint: { rotateEvery: opts.rotateEvery } } : {}),
    ...(opts.passkey !== undefined ? { passkey: opts.passkey } : {}),
    ...(opts.maxDepth !== undefined || opts.agents !== undefined
      ? {
          agents: {
            ...(opts.maxDepth !== undefined ? { maxDepth: opts.maxDepth } : {}),
            ...opts.agents,
          } as NonNullable<AuthConfig["agents"]>,
        }
      : {}),
    ...opts.config,
  };
  return createAuth(input);
}
export type Engine = ReturnType<typeof engineOn>;

/**
 * One invocation: `run` on a new engine over a counting view, and what it sent. The engine is
 * new, so the adapter is cold (its schema check counts) and the isolate holds no key set.
 */
export async function invocation<T>(
  run: (auth: Engine) => Promise<T>,
  opts: Options = {},
  hooks: Hooks = {},
): Promise<{ value: T; count: Count }> {
  const { db, count } = counting(env.DB);
  active = count;
  try {
    const value = await run(engineOn(db, opts, hooks));
    return { value, count };
  } finally {
    active = null;
  }
}

/** Each statement of `count` as its verb and table, such as `SELECT ta_agent_grant`. */
export function listOf(count: Count): string[] {
  return count.sql.map((sql) => {
    const verb = /^\s*(\w+)/.exec(sql)?.[1]?.toUpperCase() ?? "?";
    const table = /\b(ta_\w+)/.exec(sql)?.[1] ?? sql;
    return `${verb} ${table}`;
  });
}

let emails = 0;

/** A new user, signed in by a magic link: the session cookie. */
export async function signIn(auth: Engine): Promise<string> {
  const email = `u${++emails}@example.com`;
  await auth.api.requestMagicLink({ email, ip: null });
  const token = decodeURIComponent(/token=([A-Za-z0-9_%-]+)/.exec(mail.at(-1) ?? "")?.[1] ?? "");
  const r = await auth.api.verifyMagicLink({ token, ip: null, userAgent: null });
  if (!r.ok || !("token" in r.value)) throw new Error("no session");
  return `__Host-tempo_session=${r.value.token}`;
}

const b64url = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
const part = (v: unknown) => b64url(new TextEncoder().encode(JSON.stringify(v)));
const sha256 = async (text: string) =>
  b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))));

/** An ES256 key of the test (RFC 7638 thumbprint, RFC 9449 section 4.2 proof, read 2026-11-27). */
export async function esKey() {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const e = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey;
  const jwk = { crv: e.crv, kty: e.kty, x: e.x, y: e.y };
  const jkt = await sha256(JSON.stringify(jwk));
  const sign = async (header: Record<string, unknown>, claims: Record<string, unknown>) => {
    const input = `${part(header)}.${part(claims)}`;
    const sig = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      pair.privateKey,
      new TextEncoder().encode(input),
    );
    return `${input}.${b64url(new Uint8Array(sig))}`;
  };
  const proof = (htu: string) =>
    sign(
      { typ: "dpop+jwt", alg: "ES256", jwk },
      {
        jti: b64url(crypto.getRandomValues(new Uint8Array(16))),
        htm: "POST",
        htu,
        iat: Math.floor(clock.now().getTime() / 1000),
      },
    );
  return { jwk, jkt, sign, proof };
}
export type EsKey = Awaited<ReturnType<typeof esKey>>;

/**
 * A client of the test. `fields` gives the client auth of one request: a
 * Basic header, a fresh `private_key_jwt` assertion, or the `client_id` of a
 * public client. A key client was last seen a day ago at each request, so
 * each client auth writes `lastSeenAt` once more.
 */
export interface Client {
  id: string;
  auth(): Promise<{ headers: Record<string, string>; body: Record<string, string> }>;
}

type CreateInput = Parameters<NonNullable<Engine["api"]["oauth"]>["clients"]["create"]>[0];

let keyUrls = 0;

/**
 * A client of `api.oauth.clients`. A `private_key_jwt` client holds its key set in the row,
 * or with `viaUri` at a `jwks_uri` that the `fetch` of the engine serves.
 */
export async function clientOf(auth: Engine, input: CreateInput, viaUri = false): Promise<Client> {
  const key = input.authMethod === "private_key_jwt" ? await esKey() : null;
  const set = key ? { keys: [{ ...key.jwk, kid: "k1", alg: "ES256", use: "sig" }] } : null;
  const url = `https://keys.example.net/set-${++keyUrls}.json`;
  if (set && viaUri) keySets.set(url, set);
  const made = await auth.api.oauth?.clients.create(
    set ? { ...input, ...(viaUri ? { jwksUri: url } : { jwks: set }) } : input,
  );
  if (!made?.ok) throw new Error(`client create: ${made?.ok === false ? made.error : "no oauth"}`);
  const id = made.value.client.id;
  const secret = made.value.clientSecret;
  if (key)
    return {
      id,
      auth: async () => {
        await raw().update("oauthClient", [{ field: "id", op: "eq", value: id }], {
          lastSeenAt: new Date(clock.now().getTime() - DAY_MS),
        });
        const now = Math.floor(clock.now().getTime() / 1000);
        const assertion = await key.sign(
          { alg: "ES256", kid: "k1", typ: "client-authentication+jwt" },
          { iss: id, sub: id, aud: ISSUER, exp: now + 60, iat: now, jti: crypto.randomUUID() },
        );
        return {
          headers: {},
          body: { client_assertion_type: ASSERTION_TYPE, client_assertion: assertion },
        };
      },
    };
  if (secret) {
    const basic = `Basic ${btoa(`${encodeURIComponent(id)}:${encodeURIComponent(secret)}`)}`;
    return { id, auth: async () => ({ headers: { authorization: basic }, body: {} }) };
  }
  return { id, auth: async () => ({ headers: {}, body: { client_id: id } }) };
}

/** A form post to `path` of the auth routes, from the IP of the test. */
export function formPost(path: string, body: Record<string, string>, headers = {}): Request {
  return new Request(`${ISSUER}${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      "cf-connecting-ip": IP,
      ...headers,
    },
    body: new URLSearchParams(body).toString(),
  });
}

/** A request of `c` to `path` with `body` and, when given, a DPoP proof. */
export async function clientPost(
  c: Client,
  path: string,
  body: Record<string, string>,
  dpop?: string,
): Promise<Request> {
  const a = await c.auth();
  return formPost(path, { ...body, ...a.body }, { ...a.headers, ...(dpop ? { dpop } : {}) });
}

export interface Tokens {
  access_token: string;
  refresh_token?: string;
}

export async function tokens(res: Response): Promise<Tokens> {
  if (res.status !== 200) throw new Error(`token answered ${res.status}: ${await res.text()}`);
  return (await res.json()) as Tokens;
}

/** The user tokens of `c` for `scope`, through the authorize step, the consent, and the code exchange. */
export async function userToken(
  auth: Engine,
  c: Client,
  cookie: string,
  scope = "read write offline_access",
  redirect = REDIRECT,
): Promise<Tokens> {
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = await sha256(verifier);
  const query = new URLSearchParams({
    response_type: "code",
    client_id: c.id,
    redirect_uri: redirect,
    code_challenge: challenge,
    code_challenge_method: "S256",
    scope,
    resource: RESOURCE,
    state: "st-1",
  });
  const page = await auth.handle(
    new Request(`${ISSUER}/oauth/authorize?${query}`, { headers: { cookie } }),
  );
  let location = page.headers.get("location");
  if (page.status === 200) {
    const id = /name="request_id" value="(oq_[A-Za-z0-9_-]{43})"/.exec(await page.text())?.[1];
    const done = await auth.handle(
      new Request(`${ISSUER}/oauth/authorize`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", origin: BASE, cookie },
        body: new URLSearchParams({ request_id: id ?? "", decision: "allow" }).toString(),
      }),
    );
    location = done.headers.get("location");
  }
  const code = new URL(location ?? "https://x.invalid/").searchParams.get("code");
  if (!code) throw new Error(`authorize answered ${page.status} with no code`);
  return tokens(
    await auth.handle(
      await clientPost(c, "/oauth/token", {
        grant_type: "authorization_code",
        code,
        code_verifier: verifier,
        redirect_uri: redirect,
        resource: RESOURCE,
      }),
    ),
  );
}

/** The request of one delegation by `c` from `subject`. */
export function delegation(
  c: Client,
  subject: string,
  extra: Record<string, string> = {},
  dpop?: string,
): Promise<Request> {
  return clientPost(
    c,
    "/oauth/token",
    {
      grant_type: EXCHANGE,
      subject_token: subject,
      subject_token_type: ACCESS_URN,
      scope: "read",
      purpose: "sort mail",
      agent_name: "sorter",
      ...extra,
    },
    dpop,
  );
}

/** The `gid` claim of an agent token. */
export function gidOf(jwt: string): string {
  const p = jwt.split(".")[1] ?? "";
  const claims = JSON.parse(atob(p.replaceAll("-", "+").replaceAll("_", "/"))) as {
    gid?: unknown;
  };
  return String(claims.gid);
}

/** One tool call of `token` at the use route by the resource server `rs`. */
export const usePost = (rs: Client, token: string, units?: number) =>
  clientPost(rs, "/oauth/agents/use", {
    token,
    tool: "search",
    effect: "read",
    ...(units === undefined ? {} : { units: String(units) }),
  });

/** A request to the resource with the bearer `token`, as a tool call reaches it. */
export const atResource = (token: string) =>
  new Request(`${RESOURCE}/tools`, { headers: { authorization: `Bearer ${token}` } });

/** The grant row `id`, read with no count. */
export async function grantOf(id: string) {
  const row = await raw().findOne("agentGrant", [{ field: "id", op: "eq", value: id }]);
  if (!row) throw new Error(`no grant ${id}`);
  return row;
}

/** A rival that spends one unit of grant `id` before each `agentGrant` update while `lose` answers true. */
export function rivals(id: string, lose: (n: number) => boolean): Hooks {
  let tries = 0;
  return {
    beforeUpdate: async (model) => {
      if (model !== "agentGrant" || !lose(tries++)) return;
      const row = await grantOf(id);
      await raw().update("agentGrant", [{ field: "id", op: "eq", value: id }], {
        unitsLeft: (row.unitsLeft ?? 0) - 1,
      });
    },
  };
}
