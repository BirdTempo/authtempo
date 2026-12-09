import type { AuthConfig } from "../src/config.js";
import { endGrants } from "../src/engine/agent-grants.js";
import type { UseInput } from "../src/engine/agent-use.js";
import { ACCESS_TOKEN_URN, EXCHANGE_GRANT } from "../src/engine/oauth-grant-types.js";
import type { TokenAnswer } from "../src/engine/oauth-token.js";
import type { Caller } from "../src/engine/tokens.js";
import { createMemoryLimiter } from "../src/limiter/memory.js";
import type { LimiterPort, LimitWindow } from "../src/limiter/port.js";
import type { AuthEvent } from "../src/observe/port.js";
import { decodeJws } from "../src/primitives/jwk.js";
import type { StorageAdapter } from "../src/storage/port.js";
import { BASE_URL, recordCredential } from "./helpers.js";
import {
  authorized,
  basicHeader,
  type Handle,
  OTHER_RESOURCE,
  oauthHandle,
  pkce,
  REDIRECT,
  RESOURCE,
  signedIn,
  tokenPost,
} from "./oauth-helpers.js";

/**
 * The world of the use check tests (plan 14a Task 9). C is a confidential
 * client that delegates. I is a resource server that may introspect, and so
 * may ask the use check. Each grant comes from a real delegation at the
 * token route, so no test holds a row that the product cannot make.
 */

const SCOPES = { read: "Read your mail", write: "Change your mail" };
const FULL = ["authorization_code", "refresh_token", EXCHANGE_GRANT];
export const IP = "198.51.100.9";

/**
 * The OAuth block of the world. With no map it has one resource, so each
 * introspection client sees it. With a map it has two, and the map decides.
 */
const oauthInput = (introspection?: Record<string, string[]>) => ({
  resources: introspection ? [RESOURCE, OTHER_RESOURCE] : [RESOURCE],
  scopes: SCOPES,
  registration: { cimd: false, dynamic: true },
  ...(introspection ? { introspection } : {}),
});

/**
 * The counts of a world. `calls` holds each storage call as `method:model`.
 * With `limits` on it also holds each limiter call as `limit:<family>`: on D1
 * each of them is one query, as the D1 limiter sends one upsert for each
 * `allow`. `limiterFails` names one family whose `allow` throws, as a limiter
 * store that is down does.
 */
interface Meter {
  calls: string[] | null;
  before: ((call: string) => Promise<void>) | undefined;
  limits: boolean;
  limiterFails: string | null;
}

/** The limiter `inner`, with each `allow` counted in `meter` by its family. */
function countedLimiter(inner: LimiterPort, meter: Meter): LimiterPort {
  return new Proxy(inner, {
    get(target, key, receiver) {
      const value = Reflect.get(target, key, receiver) as unknown;
      if (key !== "allow" || typeof value !== "function") return value;
      return async (id: string, window: LimitWindow) => {
        // A key is <family>:<subject>, and a family has two parts.
        const family = id.split(":").slice(0, 2).join(":");
        if (meter.limits) meter.calls?.push(`limit:${family}`);
        if (meter.limiterFails === family) throw new Error("the limiter store is down");
        return (value as LimiterPort["allow"]).call(target, id, window);
      };
    },
  });
}

/**
 * The routes and the engine of one config over a storage that counts its
 * calls while `calls` is not null. `before` runs before each call, as
 * `method:model`, on the base storage, so it adds no counted call. A test
 * sets it to make a rival write at a known step.
 */
export function world(extra: Partial<AuthConfig> = {}) {
  const outer = oauthHandle();
  const base = outer.storage;
  const meter: Meter = { calls: null, before: undefined, limits: false, limiterFails: null };
  const wrap = (s: StorageAdapter): StorageAdapter =>
    new Proxy(s, {
      get(target, key, receiver) {
        const value = Reflect.get(target, key, receiver) as unknown;
        if (typeof value !== "function") return value;
        if (key === "transaction")
          return (fn: (tx: StorageAdapter) => Promise<unknown>) => {
            meter.calls?.push("transaction");
            return (value as (f: typeof fn) => Promise<unknown>).call(target, (tx) => fn(wrap(tx)));
          };
        // The counters answer a number at once. An async wrapper would give the call meter of
        // the sweep a promise, and its room a NaN (plan 14a final fix wave).
        if (key === "statementsSent" || key === "rowsPerInsert") return value.bind(target);
        return async (...args: unknown[]) => {
          const call = `${String(key)}:${typeof args[0] === "string" ? args[0] : ""}`;
          meter.calls?.push(call);
          await meter.before?.(call);
          return (value as (...a: unknown[]) => Promise<unknown>).apply(target, args);
        };
      },
    }) as StorageAdapter;
  const batches: AuthEvent[][] = [];
  // The limiter reads the clock of the world, so an advance of 60 s opens a new window.
  const overrides: Partial<AuthConfig> = {
    storage: wrap(base),
    clock: outer.clock,
    limiter: countedLimiter(createMemoryLimiter(outer.clock), meter),
    oauth: oauthInput(),
    observe: { sink: { write: (b: readonly AuthEvent[]) => void batches.push([...b]) } },
    ...extra,
  };
  const inner = oauthHandle(overrides);
  const events = async () => {
    await inner.auth.observe.flush();
    return batches.flat();
  };
  /** A second instance on the same storage and clock, with the introspection map `map`. */
  const twin = (map: Record<string, string[]>): Handle => ({
    ...oauthHandle({
      ...overrides,
      limiter: createMemoryLimiter(outer.clock),
      oauth: oauthInput(map),
    }),
    storage: base,
    clock: outer.clock,
  });
  return { ...inner, storage: base, clock: outer.clock, meter, events, twin };
}
export type World = ReturnType<typeof world>;

export interface Client {
  id: string;
  auth: string;
}

/** A client of `api.oauth.clients`, with the Basic header of its secret. */
export async function made(
  h: Handle,
  input: Parameters<NonNullable<Handle["auth"]["api"]["oauth"]>["clients"]["create"]>[0],
): Promise<Client> {
  const clients = h.auth.api.oauth?.clients;
  if (!clients) throw new Error("oauth is off");
  const r = await clients.create(input);
  if (!r.ok) throw new Error(r.error);
  const secret = r.value.clientSecret;
  if (!secret) throw new Error("create answered no secret");
  recordCredential(secret);
  return { id: r.value.client.id, auth: basicHeader(r.value.client.id, secret) };
}

/** The client C: confidential, of REDIRECT, with the exchange grant. */
export const delegator = (h: Handle) =>
  made(h, {
    name: "Mail app",
    authMethod: "client_secret_basic",
    redirectUris: [REDIRECT],
    grantTypes: FULL,
  });

/** The resource server I: confidential, with `introspect` as given. */
export const resourceServer = (h: Handle, introspect = true, name = "Mail server") =>
  made(h, {
    name,
    authMethod: "client_secret_basic",
    grantTypes: ["client_credentials"],
    credentialsScopes: ["read"],
    introspect,
  });

async function tokens(res: Response): Promise<TokenAnswer> {
  if (res.status !== 200) throw new Error(`token answered ${res.status}: ${await res.text()}`);
  const t = (await res.json()) as TokenAnswer;
  recordCredential(t.access_token);
  if (t.refresh_token) recordCredential(t.refresh_token);
  return t;
}

/** The user token of client `c` for `resource`, through the authorize step and the code exchange. */
export async function userToken(h: Handle, c: Client, cookie: string, resource = RESOURCE) {
  const p = await pkce();
  const { code } = await authorized(h, cookie, {
    clientId: c.id,
    challenge: p.challenge,
    scope: "read write",
    resource,
  });
  return tokens(
    await h.auth.handle(
      tokenPost(
        {
          grant_type: "authorization_code",
          code,
          code_verifier: p.verifier,
          redirect_uri: REDIRECT,
          resource,
        },
        { authorization: c.auth },
      ),
    ),
  );
}

/** A delegation of `subject` by `c`; `budget` is the R17 object, or none. */
export const delegated = async (
  h: Handle,
  c: Client,
  subject: string,
  budget?: { units: number; per_minute?: number },
) =>
  tokens(
    await h.auth.handle(
      tokenPost(
        {
          grant_type: EXCHANGE_GRANT,
          subject_token: subject,
          subject_token_type: ACCESS_TOKEN_URN,
          scope: "read",
          purpose: "sort mail",
          agent_name: "sorter",
          ...(budget ? { budget: JSON.stringify(budget) } : {}),
        },
        { authorization: c.auth },
      ),
    ),
  );

/** The grant G of the cases: `unitsLeft` 10, `perMinute` 2. */
export const G_BUDGET = { units: 10, per_minute: 2 };

/** A world, C, I, a user, and the agent token of a root grant with `budget`; null for no budget. */
export async function grantWorld(
  budget: { units: number; per_minute?: number } | null = G_BUDGET,
  extra: Partial<AuthConfig> = {},
) {
  const h = world(extra);
  const c = await delegator(h);
  const rs = await resourceServer(h);
  const s = await signedIn(h);
  const u = await userToken(h, c, s.cookie);
  const t = await delegated(h, c, u.access_token, budget ?? undefined);
  return { h, c, rs, s, u, t, gid: gidOf(t.access_token) };
}

/** The `gid` claim of an agent token. */
export const gidOf = (jwt: string) =>
  String((decodeJws(jwt)?.payload as Record<string, unknown> | undefined)?.gid);

/** A request to the resource with the bearer `token`, as a tool call reaches it. */
export const atResource = (token: string) =>
  new Request(`${RESOURCE}/tools`, { headers: { authorization: `Bearer ${token}` } });

/** The grant row `id`. */
export async function grantOf(h: { storage: StorageAdapter }, id: string) {
  const row = await h.storage.findOne("agentGrant", [{ field: "id", op: "eq", value: id }]);
  if (!row) throw new Error(`no grant ${id}`);
  return row;
}

/** Ends the grant `id` and each grant below it, as an end of the user does. */
export async function ended(h: World, id: string) {
  const row = await grantOf(h, id);
  await endGrants(
    h.storage,
    { rootId: row.rootId, path: row.path },
    { reason: "user", by: null, at: h.clock.now() },
  );
}

/** Each storage call of `run`, by the counting wrapper. */
export async function callsOf<T>(
  h: World,
  run: () => Promise<T>,
): Promise<{ value: T; calls: string[] }> {
  h.meter.calls = [];
  const value = await run();
  const calls = h.meter.calls;
  h.meter.calls = null;
  return { value, calls };
}

/** The use route with the form `body` and the headers `headers`. */
export const usePost = (body: string | Record<string, string>, headers: Record<string, string>) =>
  new Request(`${BASE_URL}/auth/oauth/agents/use`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      "cf-connecting-ip": IP,
      ...headers,
    },
    body: typeof body === "string" ? body : new URLSearchParams(body).toString(),
  });

/** The introspection route with the same form and headers, for the status rule of its client auth. */
export const introspectPost = (
  body: string | Record<string, string>,
  headers: Record<string, string>,
) =>
  new Request(`${BASE_URL}/auth/oauth/introspect`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      "cf-connecting-ip": IP,
      ...headers,
    },
    body: typeof body === "string" ? body : new URLSearchParams(body).toString(),
  });

/** The status, the body, and each header of an answer. */
export async function answerOf(res: Response) {
  return {
    status: res.status,
    body: (await res.json()) as Record<string, unknown>,
    headers: Object.fromEntries(res.headers),
  };
}

/** The `agents.use` events of a list. */
export const useEvents = (events: readonly AuthEvent[]) =>
  events.filter((e) => e.name === "agents.use");

/** The oauth caller of the agent token `token`, as `auth.caller` answers it. */
export async function callerOf(h: World, token: string): Promise<Caller> {
  const caller = await h.auth.caller(atResource(token));
  if (caller?.kind !== "oauth" || caller.agent === null) throw new Error("no agent caller");
  return caller;
}

/** One call of `auth.api.agents.use` with `input` over a read of the tool "search". */
export function apiUse(
  h: World,
  caller: unknown,
  input: Partial<Record<keyof UseInput, unknown>> = {},
) {
  const agents = h.auth.api.agents;
  if (!agents) throw new Error("agents is off");
  return agents.use({ caller, tool: "search", effect: "read", ...input } as UseInput & {
    caller: Caller;
  });
}

/** The receipts of the grant `grantId`, in `seq` order. */
export function receiptsOf(h: { storage: StorageAdapter }, grantId: string) {
  return h.storage.findMany("agentReceipt", [{ field: "grantId", op: "eq", value: grantId }], {
    sort: { field: "seq", dir: "asc" },
  });
}
