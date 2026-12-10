import { describe, expect, it } from "vitest";
import type { AuthConfig } from "../src/config.js";
import { RESERVE_TRIES, spendUnits } from "../src/engine/agent-budget.js";
import { endGrants } from "../src/engine/agent-grants.js";
import { type Trip, tripGrant } from "../src/engine/agent-trip.js";
import { endFamilies, familyEnds } from "../src/engine/oauth-family.js";
import { ACCESS_TOKEN_URN, EXCHANGE_GRANT } from "../src/engine/oauth-grant-types.js";
import type { OAuthResult } from "../src/engine/oauth-result.js";
import type { TokenAnswer } from "../src/engine/oauth-token.js";
import { endAllAccessPage, markAllAccessEnd } from "../src/engine/operator/access-end.js";
import { grantPlatformRole, revokePlatformRole } from "../src/engine/operator/platform-role.js";
import { requestPasswordReset, resetPassword } from "../src/engine/password.js";
import type { AuthEvent } from "../src/observe/port.js";
import { sha256Hex } from "../src/primitives/crypto.js";
import { decodeJws } from "../src/primitives/jwk.js";
import { AGENT_DEPTH_MAX, type AgentGrantRow } from "../src/schema.js";
import { meterOf } from "../src/storage/meter.js";
import { type StorageAdapter, StorageError } from "../src/storage/port.js";
import { BASE_URL, post, recordCredential } from "./helpers.js";
import {
  approvedDevice,
  authorized,
  basicHeader,
  codeFor,
  exchange,
  type Handle,
  ISSUER,
  OTHER_RESOURCE,
  oauthHandle,
  pkce,
  REDIRECT,
  RESOURCE,
  signedIn,
  tokenPost,
} from "./oauth-helpers.js";
import { OPERATOR_SECRETS, type OperatorAuth, secretActor } from "./operator-helpers.js";
import { FAST } from "./password-helpers.js";
import { dpopKey } from "./support/dpop-key.js";

/**
 * The delegation for the same client (plan 14a Task 5). A client changes its
 * user grant into a narrower agent grant at the token endpoint, with the
 * token exchange grant (RFC 8693 sections 2.1 to 2.2.2 and 4.1, read
 * 2026-11-27). C is a confidential client of `read write offline_access`
 * with the grant and `refresh_token`; `agents` has its defaults.
 */

const SCOPES = { read: "Read your mail", write: "Change your mail", admin: "Run the account" };
const HOUR_MS = 3_600_000;
const FULL = ["authorization_code", "refresh_token", EXCHANGE_GRANT];

type Tokens = TokenAnswer & { issued_token_type?: string };

/** The delegation engine, read at run time so that each test fails alone before the module exists. */
const engine = () => import("../src/engine/agent-delegate.js");

/** Hooks of a storage wrapper. Each runs on the base storage, so it adds no call of its own. */
interface Hooks {
  beforeCreate?: (model: string, data: Record<string, unknown>) => Promise<void>;
  afterCreate?: (model: string, data: Record<string, unknown>) => Promise<void>;
  /** A number answers the update in place of the store. */
  update?: (model: string) => number | undefined;
  beforeUpdate?: (model: string) => Promise<void>;
  /** Each call of the wrapped storage, as `method:model`, while it is not null. */
  calls: string[] | null;
}

/**
 * The routes and the engine of one config over a wrapped storage. `base` is
 * the unwrapped storage, so the test reads and seeds with no count and no hook.
 */
function world(extra: Partial<AuthConfig> = {}) {
  const outer = oauthHandle();
  const base = outer.storage;
  const hooks: Hooks = { calls: null };
  const wrap = (s: StorageAdapter): StorageAdapter =>
    new Proxy(s, {
      get(target, key, receiver) {
        const value = Reflect.get(target, key, receiver) as unknown;
        if (typeof value !== "function") return value;
        if (key === "transaction")
          return (fn: (tx: StorageAdapter) => Promise<unknown>) => {
            hooks.calls?.push("transaction");
            return (value as (f: typeof fn) => Promise<unknown>).call(target, (tx) => fn(wrap(tx)));
          };
        return async (...args: unknown[]) => {
          const model = typeof args[0] === "string" ? args[0] : "";
          hooks.calls?.push(`${String(key)}:${model}`);
          if (key === "create")
            await hooks.beforeCreate?.(model, args[1] as Record<string, unknown>);
          if (key === "update") {
            await hooks.beforeUpdate?.(model);
            const n = hooks.update?.(model);
            if (n !== undefined) return n;
          }
          const out = await (value as (...a: unknown[]) => Promise<unknown>).apply(target, args);
          if (key === "create")
            await hooks.afterCreate?.(model, args[1] as Record<string, unknown>);
          return out;
        };
      },
    }) as StorageAdapter;
  const batches: AuthEvent[][] = [];
  const oauth = {
    resources: [RESOURCE, OTHER_RESOURCE],
    scopes: SCOPES,
    registration: { cimd: false, dynamic: true },
    device: {},
  };
  const input = {
    oauth,
    observe: { sink: { write: (b: readonly AuthEvent[]) => void batches.push([...b]) } },
    ...extra,
  };
  const inner = oauthHandle({ ...input, storage: wrap(base), clock: outer.clock });
  // A second view on the base storage: a rival request that the wrapper does not see.
  const rival = oauthHandle({ ...input, storage: base, clock: outer.clock });
  const events = async () => {
    await inner.auth.observe.flush();
    return batches.flat();
  };
  return { ...inner, storage: base, clock: outer.clock, hooks, rival, events };
}
type World = ReturnType<typeof world>;

interface Client {
  id: string;
  auth: string;
}

/** A confidential client of `api.oauth.clients` on REDIRECT. */
async function clientOf(
  h: Handle,
  grantTypes: string[] = FULL,
  subjectType: "public" | "pairwise" = "public",
): Promise<Client> {
  const clients = h.auth.api.oauth?.clients;
  if (!clients) throw new Error("oauth is off");
  const made = await clients.create({
    name: "Mail app",
    authMethod: "client_secret_basic",
    redirectUris: [REDIRECT],
    grantTypes,
    subjectType,
  });
  if (!made.ok) throw new Error(made.error);
  const secret = made.value.clientSecret;
  if (!secret) throw new Error("create answered no secret");
  recordCredential(secret);
  return { id: made.value.client.id, auth: basicHeader(made.value.client.id, secret) };
}

async function tokens(res: Response): Promise<Tokens> {
  if (res.status !== 200) throw new Error(`token answered ${res.status}: ${await res.text()}`);
  const t = (await res.json()) as Tokens;
  recordCredential(t.access_token);
  if (t.refresh_token) recordCredential(t.refresh_token);
  return t;
}

/** The user tokens of client `c` for `scope`, through the authorize step and the code exchange. */
async function userTokens(
  h: Handle,
  c: Client,
  scope = "read write offline_access",
  cookie?: string,
) {
  const s = cookie ?? (await signedIn(h)).cookie;
  const p = await pkce();
  const { code } = await authorized(h, s, { clientId: c.id, challenge: p.challenge, scope });
  return tokens(
    await h.auth.handle(
      tokenPost(
        {
          grant_type: "authorization_code",
          code,
          code_verifier: p.verifier,
          redirect_uri: REDIRECT,
          resource: RESOURCE,
        },
        { authorization: c.auth },
      ),
    ),
  );
}

/** The fields of a delegation; a null value leaves the field out. */
function exchangeFields(subject: string, extra: Record<string, string | null> = {}) {
  const all: Record<string, string | null> = {
    grant_type: EXCHANGE_GRANT,
    subject_token: subject,
    subject_token_type: ACCESS_TOKEN_URN,
    scope: "read",
    purpose: "sort mail",
    agent_name: "sorter",
    ...extra,
  };
  return Object.entries(all).filter((e): e is [string, string] => e[1] !== null);
}

const delegatePost = (c: Client, subject: string, extra: Record<string, string | null> = {}) =>
  tokenPost(Object.fromEntries(exchangeFields(subject, extra)), { authorization: c.auth });

/** A delegation through the engine, past the route and its limiter, for a test that makes many. */
async function delegateDirect(
  h: Handle,
  c: Client,
  subject: string,
  extra: Record<string, string | null> | [string, string][] = {},
): Promise<OAuthResult<Tokens>> {
  const row = await h.config.storage.findOne("oauthClient", [
    { field: "id", op: "eq", value: c.id },
  ]);
  if (!row) throw new Error("no client");
  const form = new URLSearchParams(Array.isArray(extra) ? extra : exchangeFields(subject, extra));
  const { delegate } = await engine();
  return delegate(h.config, {
    client: { client: row, method: "client_secret_basic", confidential: true },
    form,
    dpop: null,
  });
}

async function delegated(
  h: Handle,
  c: Client,
  subject: string,
  extra: Record<string, string | null> = {},
): Promise<Tokens> {
  const r = await delegateDirect(h, c, subject, extra);
  if (!r.ok) throw new Error(`delegate answered ${r.error}`);
  recordCredential(r.value.access_token);
  return r.value;
}

const answer = async (res: Response) => ({
  status: res.status,
  body: (await res.json()) as Record<string, unknown>,
});
const claimsOf = (jwt: string) => decodeJws(jwt)?.payload as Record<string, unknown>;
const grants = (h: { storage: StorageAdapter }) => h.storage.findMany("agentGrant", []);
const grantOf = async (h: { storage: StorageAdapter }, id: string) => {
  const row = await h.storage.findOne("agentGrant", [{ field: "id", op: "eq", value: id }]);
  if (!row) throw new Error(`no grant ${id}`);
  return row;
};
const gidOf = (t: Tokens) => String(claimsOf(t.access_token).gid);
const refused = (error: string, status = 400) => ({ status, body: { error } });

/** The answer of one request and each storage call that it made, by the counting wrapper. */
async function callsOf(h: World, request: Request) {
  h.hooks.calls = [];
  const res = await h.auth.handle(request);
  const calls = h.hooks.calls;
  h.hooks.calls = null;
  return { status: res.status, body: (await res.json()) as Record<string, unknown>, calls };
}

const WRITE_RE = /^(create|createMany|update|delete|deleteRows|transaction):/;

/** The request answers `error` and makes no write: a refused request moves no unit and writes no row (CR6). */
async function refusedClean(h: World, request: Request, error: string) {
  const r = await callsOf(h, request);
  expect({ status: r.status, body: r.body }).toEqual(refused(error));
  expect(r.calls.filter((c) => WRITE_RE.test(c))).toEqual([]);
  return r.calls;
}

/**
 * The engine refuses with `invalid_request` before the reserve step (CR6).
 * The read of the root's refresh family comes right before `reserveUnits`
 * (R21), so no such read and no write show that the refusal came first.
 */
async function refusedBeforeReserve(h: World, run: () => Promise<OAuthResult<Tokens>>) {
  h.hooks.calls = [];
  const r = await run();
  const calls = h.hooks.calls;
  h.hooks.calls = null;
  expect(r).toMatchObject({ ok: false, error: "invalid_request" });
  expect(calls.filter((c) => c === "findOne:oauthToken" || WRITE_RE.test(c))).toEqual([]);
}

/** A world, the client C, and a user token U of `read write offline_access`. */
async function rootWorld(extra: Partial<AuthConfig> = {}, scope?: string) {
  const h = world(extra);
  const c = await clientOf(h);
  const u = await userTokens(h, c, scope);
  return { h, c, u };
}

describe("the delegation for the same client (plan 14a Task 5)", () => {
  it("root: answers an agent grant of the asked scope, with a refresh token and no ID token", async () => {
    const { h, c, u } = await rootWorld();
    const now = h.clock.now();
    const t = await tokens(await h.auth.handle(delegatePost(c, u.access_token)));
    expect(t).toMatchObject({
      issued_token_type: ACCESS_TOKEN_URN,
      token_type: "Bearer",
      scope: "read",
      expires_in: 300,
    });
    expect(t.refresh_token).toMatch(/^or_[A-Za-z0-9_-]{43}$/);
    expect(t.id_token).toBeUndefined();
    const rows = await grants(h);
    expect(rows).toHaveLength(1);
    const row = rows[0] as AgentGrantRow;
    expect(row).toMatchObject({
      depth: 1,
      parentId: null,
      rootId: row.id,
      path: `${row.id}/`,
      clientId: c.id,
      rootClientId: c.id,
      agentName: "sorter",
      purpose: "sort mail",
      scopes: ["read"],
      resource: RESOURCE,
      children: 0,
      endedAt: null,
      dpopJkt: null,
      unitsTotal: null,
      unitsLeft: null,
      perMinute: null,
    });
    expect(row.id).toMatch(/^ag_/);
    expect(row.expiresAt.getTime()).toBe(now.getTime() + 24 * HOUR_MS);
  });

  it("claims: gid, purpose, act of the grant with no nested act, sub U, and the agent life", async () => {
    const { h, c, u } = await rootWorld();
    const t = await tokens(await h.auth.handle(delegatePost(c, u.access_token)));
    const [row] = await grants(h);
    const p = claimsOf(t.access_token);
    const user = claimsOf(u.access_token).sub;
    expect(p).toMatchObject({
      gid: row?.id,
      purpose: "sort mail",
      act: { sub: row?.id, client_id: c.id },
      sub: user,
      client_id: c.id,
      aud: RESOURCE,
      scope: "read",
    });
    expect((p.act as Record<string, unknown>).act).toBeUndefined();
    expect(Number(p.exp) - Number(p.iat)).toBe(300);
  });

  it("child: a grant below the root, with the nested act; the root counts one child", async () => {
    const { h, c, u } = await rootWorld();
    const root = await tokens(await h.auth.handle(delegatePost(c, u.access_token)));
    const rootId = gidOf(root);
    const t = await tokens(await h.auth.handle(delegatePost(c, root.access_token)));
    const id = gidOf(t);
    const row = await grantOf(h, id);
    const top = await grantOf(h, rootId);
    expect(row).toMatchObject({ depth: 2, parentId: rootId, rootId, path: `${top.path}${id}/` });
    expect(top.children).toBe(1);
    expect(claimsOf(t.access_token).act).toEqual({
      sub: id,
      client_id: c.id,
      act: { sub: rootId, client_id: c.id },
    });
    // A grandchild: the chain of act, the current actor outermost (RFC 8693 section 4.1).
    const g = await delegated(h, c, t.access_token);
    expect(claimsOf(g.access_token).act).toEqual({
      sub: gidOf(g),
      client_id: c.id,
      act: { sub: id, client_id: c.id, act: { sub: rootId, client_id: c.id } },
    });
  });

  it("exp cap: a child token of a root of 120 s ends at or before the root's expiresAt", async () => {
    const { h, c, u } = await rootWorld();
    const root = await tokens(
      await h.auth.handle(delegatePost(c, u.access_token, { expires_in: "120" })),
    );
    const top = await grantOf(h, gidOf(root));
    expect(top.expiresAt.getTime()).toBe(h.clock.now().getTime() + 120_000);
    expect(Number(claimsOf(root.access_token).exp) * 1000).toBe(top.expiresAt.getTime());
    h.clock.advance(30_000);
    const child = await delegated(h, c, root.access_token);
    expect(Number(claimsOf(child.access_token).exp) * 1000).toBeLessThanOrEqual(
      top.expiresAt.getTime(),
    );
    expect(child.expires_in).toBe(90);
    expect((await grantOf(h, gidOf(child))).expiresAt.getTime()).toBeLessThanOrEqual(
      top.expiresAt.getTime(),
    );
  });

  it("refresh row: of the grant, in a new family, and no longer than the grant", async () => {
    const { h, c, u } = await rootWorld();
    await tokens(await h.auth.handle(delegatePost(c, u.access_token)));
    const [row] = await grants(h);
    if (!row) throw new Error("no grant");
    const fresh = await h.storage.findMany("oauthToken", [
      { field: "grantId", op: "eq", value: row.id },
    ]);
    expect(fresh).toHaveLength(1);
    const r = fresh[0];
    expect(r?.familyId).not.toBe(row.id);
    expect(r?.familyId).toMatch(/^[0-9A-Z]{26}$/);
    expect(r?.scopes).toEqual(["read"]);
    expect(r?.expiresAt.getTime()).toBeLessThanOrEqual(row.expiresAt.getTime());
    expect(r?.expiresAt.getTime()).toBe(row.expiresAt.getTime());
  });

  it("no refresh grant: no refresh token, no refresh row, and the life of the subject token (R21)", async () => {
    const h = world();
    const c = await clientOf(h, ["authorization_code", EXCHANGE_GRANT]);
    const u = await userTokens(h, c);
    const t = await tokens(await h.auth.handle(delegatePost(c, u.access_token)));
    expect(t.refresh_token).toBeUndefined();
    const [row] = await grants(h);
    expect(row?.expiresAt.getTime()).toBe(Number(claimsOf(u.access_token).exp) * 1000);
    expect(
      await h.storage.findMany("oauthToken", [{ field: "grantId", op: "ne", value: null }]),
    ).toHaveLength(0);
  });

  it("no offline access: the rest of the subject token's life, no refresh token (R21)", async () => {
    const { h, c, u } = await rootWorld({}, "read write");
    const exp = Number(claimsOf(u.access_token).exp);
    const rest = exp - Math.floor(h.clock.now().getTime() / 1000);
    expect(
      await answer(
        await h.auth.handle(delegatePost(c, u.access_token, { expires_in: String(rest + 1) })),
      ),
    ).toEqual(refused("invalid_request"));
    expect(await grants(h)).toHaveLength(0);
    const t = await tokens(await h.auth.handle(delegatePost(c, u.access_token)));
    expect(t.refresh_token).toBeUndefined();
    const row = await grantOf(h, gidOf(t));
    expect(row.expiresAt.getTime()).toBe(exp * 1000);
    // The child of that short root gets no refresh token and no longer life.
    const child = await tokens(await h.auth.handle(delegatePost(c, t.access_token)));
    expect(child.refresh_token).toBeUndefined();
    expect((await grantOf(h, gidOf(child))).expiresAt.getTime()).toBeLessThanOrEqual(
      row.expiresAt.getTime(),
    );
    expect(
      await h.storage.findMany("oauthToken", [{ field: "grantId", op: "ne", value: null }]),
    ).toHaveLength(0);
  });

  it("a child of a root with offline access gets its own refresh token", async () => {
    const { h, c, u } = await rootWorld();
    const root = await tokens(await h.auth.handle(delegatePost(c, u.access_token)));
    const child = await tokens(await h.auth.handle(delegatePost(c, root.access_token)));
    expect(child.refresh_token).toMatch(/^or_/);
    expect(
      await h.storage.findMany("oauthToken", [{ field: "grantId", op: "eq", value: gidOf(child) }]),
    ).toHaveLength(1);
  });

  it("pairwise (review line 12): sub is the pairwise subject of C, and no claim holds the user id", async () => {
    const h = world();
    const c = await clientOf(h, FULL, "pairwise");
    const s = await signedIn(h);
    const u = await userTokens(h, c, undefined, s.cookie);
    const pairwise = claimsOf(u.access_token).sub;
    expect(pairwise).not.toBe(s.user.id);
    const root = await tokens(await h.auth.handle(delegatePost(c, u.access_token)));
    const child = await tokens(await h.auth.handle(delegatePost(c, root.access_token)));
    for (const t of [root, child]) {
      const p = claimsOf(t.access_token);
      expect(p.sub).toBe(pairwise);
      const values: string[] = [];
      const walk = (v: unknown) => {
        if (typeof v === "string") values.push(v);
        else if (typeof v === "object" && v !== null) for (const x of Object.values(v)) walk(x);
      };
      walk(p);
      expect(values.filter((v) => v.includes(s.user.id))).toEqual([]);
    }
  });

  it("widen scope: a scope outside the subject answers invalid_scope and writes no row", async () => {
    const { h, c, u } = await rootWorld({}, "read offline_access");
    for (const scope of ["read admin", "write", "read write"])
      await refusedClean(h, delegatePost(c, u.access_token, { scope }), "invalid_scope");
    // A child never gets a scope of the user token that its parent lacks.
    const root = await delegated(h, c, u.access_token, { scope: "read" });
    const r = await delegateDirect(h, c, root.access_token, { scope: "read offline_access" });
    expect(r).toMatchObject({ ok: false, error: "invalid_scope" });
    expect(await grants(h)).toHaveLength(1);
  });

  it("empty scope: no scope and an empty scope each answer invalid_scope", async () => {
    const { h, c, u } = await rootWorld();
    for (const scope of [null, "", "   "])
      await refusedClean(h, delegatePost(c, u.access_token, { scope }), "invalid_scope");
    expect(await grants(h)).toHaveLength(0);
  });

  it("widen resource: another resource answers invalid_target; the subject's aud passes", async () => {
    const { h, c, u } = await rootWorld();
    await refusedClean(
      h,
      delegatePost(c, u.access_token, { resource: OTHER_RESOURCE }),
      "invalid_target",
    );
    expect(await grants(h)).toHaveLength(0);
    await tokens(await h.auth.handle(delegatePost(c, u.access_token, { resource: RESOURCE })));
  });

  it("widen life: a parent with 3600 s left refuses a child of 3601 s", async () => {
    const { h, c, u } = await rootWorld();
    const root = await delegated(h, c, u.access_token, { expires_in: "3600" });
    await refusedBeforeReserve(h, () =>
      delegateDirect(h, c, root.access_token, { expires_in: "3601" }),
    );
    expect(await grants(h)).toHaveLength(1);
    expect((await grantOf(h, gidOf(root))).children).toBe(0);
    await delegated(h, c, root.access_token, { expires_in: "3600" });
  });

  it("life above maxLifeHours answers invalid_request", async () => {
    const { h, c, u } = await rootWorld({ agents: { maxLifeHours: 2 } });
    expect(await delegateDirect(h, c, u.access_token, { expires_in: "7201" })).toMatchObject({
      ok: false,
      error: "invalid_request",
    });
    await delegated(h, c, u.access_token, { expires_in: "7200" });
  });

  it("short life and each malformed expires_in answer invalid_request", async () => {
    const { h, c, u } = await rootWorld();
    for (const expires_in of [
      "59",
      "",
      "0",
      "-60",
      "+60",
      "60.0",
      "60.5",
      "6e1",
      "060",
      " 60",
      "0x3c",
      "99999999999999999999",
      "1".repeat(400),
    ])
      expect({
        expires_in,
        r: await delegateDirect(h, c, u.access_token, { expires_in }),
      }).toMatchObject({ expires_in, r: { ok: false, error: "invalid_request" } });
    expect(await grants(h)).toHaveLength(0);
    await delegated(h, c, u.access_token, { expires_in: "60" });
  });

  it("text: each bad purpose and agent_name answers invalid_request", async () => {
    const { h, c, u } = await rootWorld();
    const bad = ["", "a\nb", "a\u0000b", "a\u0085b", "a b", "a‮b", "a�b"];
    const cases: Record<string, string | null>[] = [
      { purpose: null },
      { agent_name: null },
      { purpose: "p".repeat(201) },
      { agent_name: "n".repeat(81) },
      ...bad.map((v) => ({ purpose: v })),
      ...bad.map((v) => ({ agent_name: v })),
    ];
    for (const extra of cases)
      expect({ extra, r: await delegateDirect(h, c, u.access_token, extra) }).toMatchObject({
        extra,
        r: { ok: false, error: "invalid_request" },
      });
    // A lone surrogate reaches the engine as U+FFFD (URLSearchParams), and the route refuses it as bad text.
    expect(await delegateDirect(h, c, u.access_token, { purpose: "a\ud800b" })).toMatchObject({
      ok: false,
      error: "invalid_request",
    });
    const raw = new URLSearchParams(exchangeFields(u.access_token)).toString();
    const surrogate = new Request(`${BASE_URL}/auth/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", authorization: c.auth },
      body: raw.replace("purpose=sort+mail", "purpose=a%ED%A0%80b"),
    });
    expect(await answer(await h.auth.handle(surrogate))).toEqual(refused("invalid_request"));
    expect(await grants(h)).toHaveLength(0);
    await delegated(h, c, u.access_token, { purpose: "p".repeat(200), agent_name: "n".repeat(80) });
  });

  it("token types: another subject type or a refresh token type answers invalid_request", async () => {
    const { h, c, u } = await rootWorld();
    for (const extra of [
      { subject_token_type: "urn:ietf:params:oauth:token-type:id_token" },
      { subject_token_type: null },
      { requested_token_type: "urn:ietf:params:oauth:token-type:refresh_token" },
      { requested_token_type: "" },
    ])
      await refusedClean(h, delegatePost(c, u.access_token, extra), "invalid_request");
    await tokens(
      await h.auth.handle(
        delegatePost(c, u.access_token, { requested_token_type: ACCESS_TOKEN_URN }),
      ),
    );
  });

  it("absent: actor_token, actor_token_type, and audience each answer invalid_request; x and an empty target_client_id or dpop_jkt too (Task 7)", async () => {
    const { h, c, u } = await rootWorld();
    for (const name of [
      "actor_token",
      "actor_token_type",
      "audience",
      "target_client_id",
      "dpop_jkt",
    ])
      for (const value of ["x", ""])
        await refusedClean(
          h,
          delegatePost(c, u.access_token, { [name]: value }),
          "invalid_request",
        );
    expect(await grants(h)).toHaveLength(0);
  });

  it("an unknown field is ignored, as at each other grant of the endpoint", async () => {
    const { h, c, u } = await rootWorld();
    const t = await tokens(
      await h.auth.handle(delegatePost(c, u.access_token, { other_client: "cl_other" })),
    );
    expect((await grantOf(h, gidOf(t))).clientId).toBe(c.id);
  });

  it("duplicates: a field two times answers invalid_request, at the route and at the engine", async () => {
    const { h, c, u } = await rootWorld();
    const fields = exchangeFields(u.access_token, { budget: '{"units":1}', expires_in: "120" });
    const twice = new Request(`${BASE_URL}/auth/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", authorization: c.auth },
      body: new URLSearchParams([...fields, ["budget", '{"units":100}']]).toString(),
    });
    expect(await answer(await h.auth.handle(twice))).toEqual(refused("invalid_request"));
    for (const extra of [
      ["budget", '{"units":100}'],
      ["scope", "read write"],
      ["expires_in", "60"],
      ["purpose", "other"],
      ["subject_token", "x"],
    ] as [string, string][])
      expect({
        extra,
        r: await delegateDirect(h, c, u.access_token, [...fields, extra]),
      }).toMatchObject({ extra, r: { ok: false, error: "invalid_request" } });
    expect(await grants(h)).toHaveLength(0);
  });

  it("subject: a token of client D, an expired token, a refresh token, and x each answer invalid_request", async () => {
    const h = world();
    const c = await clientOf(h);
    const s = await signedIn(h);
    const u = await userTokens(h, c, undefined, s.cookie);
    const d = await clientOf(h);
    const ud = await userTokens(h, d, undefined, s.cookie);
    const credentials = await h.auth.api.oauth?.clients.create({
      name: "Machine",
      authMethod: "client_secret_basic",
      grantTypes: ["client_credentials", EXCHANGE_GRANT],
      credentialsScopes: ["read"],
    });
    if (!credentials?.ok || !credentials.value.clientSecret) throw new Error("no machine client");
    const m = {
      id: credentials.value.client.id,
      auth: basicHeader(
        credentials.value.client.id,
        recordCredential(credentials.value.clientSecret),
      ),
    };
    const mt = await tokens(
      await h.auth.handle(
        tokenPost(
          { grant_type: "client_credentials", resource: RESOURCE, scope: "read" },
          { authorization: m.auth },
        ),
      ),
    );
    for (const subject of [ud.access_token, u.refresh_token ?? "", "x", ""])
      await refusedClean(h, delegatePost(c, subject), "invalid_request");
    await refusedClean(
      h,
      delegatePost(c, u.access_token, { subject_token: null }),
      "invalid_request",
    );
    // A token of no user: the client_credentials grant has no user grant to narrow.
    await refusedClean(h, delegatePost(m, mt.access_token), "invalid_request");
    h.clock.advance(15 * 60_000);
    await refusedClean(h, delegatePost(c, u.access_token), "invalid_request");
    expect(await grants(h)).toHaveLength(0);
  });

  it("consent gone: the consent deleted after the issue answers invalid_request", async () => {
    const { h, c, u } = await rootWorld();
    await h.storage.delete("oauthConsent", [{ field: "clientId", op: "eq", value: c.id }]);
    await refusedClean(h, delegatePost(c, u.access_token), "invalid_request");
    expect(await grants(h)).toHaveLength(0);
  });

  it("a consent given again after the subject's iat does not serve the old token", async () => {
    const h = world();
    const c = await clientOf(h);
    const s = await signedIn(h);
    const old = await userTokens(h, c, undefined, s.cookie);
    await h.storage.delete("oauthConsent", [{ field: "clientId", op: "eq", value: c.id }]);
    h.clock.advance(2_000);
    const fresh = await userTokens(h, c, undefined, s.cookie);
    await refusedClean(h, delegatePost(c, old.access_token), "invalid_request");
    await tokens(await h.auth.handle(delegatePost(c, fresh.access_token)));
  });

  it("SCIM deactivate: a deactivate after the subject's iat answers invalid_request", async () => {
    const { h, c, u } = await rootWorld();
    const userId = String(claimsOf(u.access_token).sub);
    await h.storage.transaction(async (tx) => {
      const at = await markAllAccessEnd(
        tx,
        h.config,
        userId,
        meterOf(h.storage, 0),
        "revoked",
        familyEnds(),
      );
      const now = Math.max(h.clock.now().getTime(), at.getTime());
      await tx.update("user", [{ field: "id", op: "eq", value: userId }], {
        updatedAt: new Date(now),
      });
    });
    await refusedClean(h, delegatePost(c, u.access_token), "invalid_request");
    expect(await grants(h)).toHaveLength(0);
  });

  it("a user with no proved address, and a banned user, each answer invalid_request", async () => {
    const { h, c, u } = await rootWorld();
    const userId = String(claimsOf(u.access_token).sub);
    const where = [{ field: "id" as const, op: "eq" as const, value: userId }];
    await h.storage.update("user", where, { emailVerified: false });
    await refusedClean(h, delegatePost(c, u.access_token), "invalid_request");
    await h.storage.update("user", where, { emailVerified: true });
    h.clock.advance(1_000);
    await h.storage.update("user", where, {
      bannedAt: h.clock.now(),
      banReason: "spam",
      banUntil: null,
      updatedAt: h.clock.now(),
    });
    await refusedClean(h, delegatePost(c, u.access_token), "invalid_request");
  });

  it("no grant type: a client without the exchange grant answers unauthorized_client", async () => {
    const h = world();
    const c = await clientOf(h, ["authorization_code", "refresh_token"]);
    const u = await userTokens(h, c);
    await refusedClean(h, delegatePost(c, u.access_token), "unauthorized_client");
  });

  it("off: agents false answers unsupported_grant_type, and the metadata lacks the grant", async () => {
    const meta = async (h: Handle) =>
      (await (
        await h.auth.wellKnown(new Request(`${BASE_URL}/.well-known/oauth-authorization-server`))
      ).json()) as { grant_types_supported: string[] };
    const on = world();
    expect((await meta(on)).grant_types_supported).toContain(EXCHANGE_GRANT);
    const h = world({ agents: false });
    expect((await meta(h)).grant_types_supported).not.toContain(EXCHANGE_GRANT);
    const c = await clientOf(h, ["authorization_code", "refresh_token"]);
    const u = await userTokens(h, c);
    expect(await answer(await h.auth.handle(delegatePost(c, u.access_token)))).toEqual(
      refused("unsupported_grant_type"),
    );
    const { delegate } = await engine();
    const row = await h.storage.findOne("oauthClient", [{ field: "id", op: "eq", value: c.id }]);
    if (!row) throw new Error("no client");
    expect(
      await delegate(h.config, {
        client: { client: row, method: "client_secret_basic", confidential: true },
        form: new URLSearchParams(exchangeFields(u.access_token)),
        dpop: null,
      }),
    ).toMatchObject({ ok: false, error: "unsupported_grant_type" });
  });

  it("budget: units and per_minute land on the row", async () => {
    const { h, c, u } = await rootWorld();
    const t = await tokens(
      await h.auth.handle(
        delegatePost(c, u.access_token, { budget: '{"units":100,"per_minute":10}' }),
      ),
    );
    expect(await grantOf(h, gidOf(t))).toMatchObject({
      unitsTotal: 100,
      unitsLeft: 100,
      perMinute: 10,
    });
    const top = await delegated(h, c, u.access_token, {
      budget: ' { "per_minute" : 100000 , "units" : 2147483647 } ',
    });
    expect(await grantOf(h, gidOf(top))).toMatchObject({
      unitsTotal: 2147483647,
      perMinute: 100000,
    });
  });

  it("budget form: each malformed budget answers invalid_request", async () => {
    const { h, c, u } = await rootWorld();
    for (const budget of [
      '{"units":0}',
      '{"units":2147483648}',
      '{"units":1,"per_minute":100001}',
      '{"units":1,"per_minute":0}',
      "x",
      "[1]",
      '{"units":1,"cost":1}',
      "",
      "{}",
      "null",
      '{"per_minute":1}',
      '{"units":1.5}',
      '{"units":1.0}',
      '{"units":1e2}',
      '{"units":+1}',
      '{"units":-1}',
      '{"units":01}',
      '{"units":"1"}',
      '{"units":99999999999999999999}',
      '{"units":1,"units":2}',
      '{"units":1}x',
      '{"u\\u006eits":1}',
    ])
      expect({ budget, r: await delegateDirect(h, c, u.access_token, { budget }) }).toMatchObject({
        budget,
        r: { ok: false, error: "invalid_request" },
      });
    expect(await grants(h)).toHaveLength(0);
  });

  it("budget off: agents.budget false refuses a budget", async () => {
    const { h, c, u } = await rootWorld({ agents: { budget: false } });
    await refusedClean(
      h,
      delegatePost(c, u.access_token, { budget: '{"units":1}' }),
      "invalid_request",
    );
    await tokens(await h.auth.handle(delegatePost(c, u.access_token)));
  });

  it("budget widen: units above the parent's left and a rate above the parent's answer invalid_request", async () => {
    const { h, c, u } = await rootWorld();
    const root = await delegated(h, c, u.access_token, { budget: '{"units":50,"per_minute":10}' });
    const before = await grantOf(h, gidOf(root));
    for (const budget of ['{"units":51}', '{"units":1,"per_minute":11}', null])
      await refusedBeforeReserve(h, () => delegateDirect(h, c, root.access_token, { budget }));
    expect(await grantOf(h, gidOf(root))).toEqual(before);
    expect(await grants(h)).toHaveLength(1);
    const child = await delegated(h, c, root.access_token, { budget: '{"units":50}' });
    expect(await grantOf(h, gidOf(root))).toMatchObject({ unitsLeft: 0, children: 1 });
    // The rate default: the parent's perMinute.
    expect(await grantOf(h, gidOf(child))).toMatchObject({ unitsTotal: 50, perMinute: 10 });
  });

  it("depth (review line 5): a subject at maxDepth answers invalid_request and moves no unit", async () => {
    const { h, c, u } = await rootWorld({ agents: { maxDepth: 3 } });
    const one = await delegated(h, c, u.access_token, { budget: '{"units":100}' });
    const two = await delegated(h, c, one.access_token, { budget: '{"units":50}' });
    const three = await delegated(h, c, two.access_token, { budget: '{"units":10}' });
    const before = await grantOf(h, gidOf(three));
    expect(before.depth).toBe(3);
    await refusedBeforeReserve(h, () =>
      delegateDirect(h, c, three.access_token, { budget: '{"units":5}' }),
    );
    expect(await grantOf(h, gidOf(three))).toEqual(before);
    expect(await grants(h)).toHaveLength(3);
  });

  it("child 21 (review line 5): a parent with 20 children answers invalid_request", async () => {
    const { h, c, u } = await rootWorld();
    const root = await delegated(h, c, u.access_token);
    for (let i = 0; i < 20; i++) await delegated(h, c, root.access_token);
    expect((await grantOf(h, gidOf(root))).children).toBe(20);
    await refusedBeforeReserve(h, () => delegateDirect(h, c, root.access_token));
    expect(await grants(h)).toHaveLength(21);
    expect((await grantOf(h, gidOf(root))).children).toBe(20);
  });

  it("root 101 (review line 5): 100 live roots refuse one more; with one ended, it passes", async () => {
    const { h, c, u } = await rootWorld();
    const made: Tokens[] = [];
    for (let i = 0; i < 100; i++) made.push(await delegated(h, c, u.access_token));
    // A root has no reserve, and it reads its refresh family (T5-R2): the refusal makes no write.
    h.hooks.calls = [];
    expect(await delegateDirect(h, c, u.access_token)).toMatchObject({
      ok: false,
      error: "invalid_request",
    });
    expect(h.hooks.calls.filter((call) => WRITE_RE.test(call))).toEqual([]);
    h.hooks.calls = null;
    expect(await grants(h)).toHaveLength(100);
    // Only a live root counts: with one of them ended, one more passes.
    const first = await grantOf(h, gidOf(made[0] as Tokens));
    await endGrants(h.storage, first, { reason: "user", by: "u", at: h.clock.now() });
    await delegated(h, c, u.access_token);
    expect(await grants(h)).toHaveLength(101);
  });

  it("root count (ruling T15-R4): a child and an ended root are no live root; a root has depth 1, a child its parent's plus 1", async () => {
    const { h, c, u } = await rootWorld();
    const made: Tokens[] = [];
    for (let i = 0; i < 100; i++) made.push(await delegated(h, c, u.access_token));
    // One root ends, and one child and one grandchild of the user and the client go below another.
    const ended = await grantOf(h, gidOf(made[0] as Tokens));
    await endGrants(h.storage, ended, { reason: "user", by: "u", at: h.clock.now() });
    const child = await delegated(h, c, (made[1] as Tokens).access_token);
    await delegated(h, c, child.access_token);
    // 99 live roots: the ended root and the two rows below a root do not count, so one more passes.
    await delegated(h, c, u.access_token);
    const rows = await grants(h);
    expect(rows).toHaveLength(103);
    // The rule of the read by depth: parentId null is depth 1, and a child is its parent's depth plus 1.
    const byId = new Map(rows.map((r) => [r.id, r]));
    for (const r of rows)
      expect({ id: r.id, depth: r.depth }).toEqual({
        id: r.id,
        depth: r.parentId === null ? 1 : (byId.get(r.parentId)?.depth ?? 0) + 1,
      });
    expect(rows.filter((r) => r.depth > 1).map((r) => r.depth)).toEqual([2, 3]);
  });

  it("root cap after the insert: a rival root that lands first makes the call delete its own row", async () => {
    const { h, c, u } = await rootWorld();
    for (let i = 0; i < 99; i++) await delegated(h.rival, c, u.access_token);
    let rivals = 0;
    h.hooks.beforeCreate = async (model) => {
      if (model !== "agentGrant" || rivals++ > 0) return;
      await delegated(h.rival, c, u.access_token);
    };
    expect(await answer(await h.auth.handle(delegatePost(c, u.access_token)))).toEqual(
      refused("invalid_request"),
    );
    const rows = await grants(h);
    expect(rows).toHaveLength(100);
    const ids = new Set(rows.map((r) => r.id));
    for (const t of await h.storage.findMany("oauthToken", [
      { field: "grantId", op: "ne", value: null },
    ]))
      expect(ids.has(String(t.grantId))).toBe(true);
  });

  it("end after the insert (review line 2): an end that missed the child makes the call end it with the parent's reason", async () => {
    const { h, c, u } = await rootWorld();
    const root = await delegated(h, c, u.access_token);
    const rootId = gidOf(root);
    // An end that committed before the insert: it did not see the new row (R18).
    h.hooks.afterCreate = async (model) => {
      if (model !== "agentGrant") return;
      await h.storage.update("agentGrant", [{ field: "id", op: "eq", value: rootId }], {
        endedAt: h.clock.now(),
        endReason: "user",
        endedBy: "someone",
      });
    };
    expect(await answer(await h.auth.handle(delegatePost(c, root.access_token)))).toEqual(
      refused("invalid_request"),
    );
    const child = (await grants(h)).find((r) => r.id !== rootId);
    expect(child).toMatchObject({ endReason: "user", endedBy: "someone", parentId: rootId });
    expect(child?.endedAt).not.toBeNull();
    expect(
      await h.storage.findMany("oauthToken", [{ field: "grantId", op: "eq", value: child?.id }]),
    ).toHaveLength(0);
    const ends = (await h.events()).filter((e) => e.name === "agents.end");
    expect(ends.map((e) => [e.reason, e.count])).toEqual([["user", 1]]);
  });

  it("end after the insert, the other order: the end of the subtree reached the child", async () => {
    const { h, c, u } = await rootWorld();
    const root = await delegated(h, c, u.access_token);
    const top = await grantOf(h, gidOf(root));
    h.hooks.afterCreate = async (model) => {
      if (model !== "agentGrant") return;
      await endGrants(h.storage, top, { reason: "consent", by: "u", at: h.clock.now() });
    };
    expect(await answer(await h.auth.handle(delegatePost(c, root.access_token)))).toEqual(
      refused("invalid_request"),
    );
    const rows = await grants(h);
    expect(rows).toHaveLength(2);
    for (const r of rows) expect(r.endReason).toBe("consent");
    expect(
      await h.storage.findMany("oauthToken", [{ field: "grantId", op: "ne", value: top.id }]),
    ).toHaveLength(0);
  });

  it("end before the reserve (review line 2): an ended parent answers invalid_request and writes nothing", async () => {
    const { h, c, u } = await rootWorld();
    const root = await delegated(h, c, u.access_token, { budget: '{"units":10}' });
    const top = await grantOf(h, gidOf(root));
    await endGrants(h.storage, top, { reason: "user", by: "u", at: h.clock.now() });
    const ended = await grantOf(h, top.id);
    const calls = await refusedClean(
      h,
      delegatePost(c, root.access_token, { budget: '{"units":1}' }),
      "invalid_request",
    );
    // CR6: the parent check (grantLive) refuses before reserveUnits; no call follows the read of the parent.
    expect(calls.at(-1)).toBe("findOne:agentGrant");
    expect(await grants(h)).toEqual([ended]);
  });

  it("a rival reserve that takes the units first: the reserve refuses, and no row stays", async () => {
    const { h, c, u } = await rootWorld();
    const root = await delegated(h, c, u.access_token, { budget: '{"units":10}' });
    let rivals = 0;
    h.hooks.beforeUpdate = async (model) => {
      if (model !== "agentGrant" || rivals++ > 0) return;
      await delegated(h.rival, c, root.access_token, { budget: '{"units":6}' });
    };
    expect(await delegateDirect(h, c, root.access_token, { budget: '{"units":5}' })).toMatchObject({
      ok: false,
      error: "invalid_request",
    });
    expect(await grantOf(h, gidOf(root))).toMatchObject({ unitsLeft: 4, children: 1 });
    expect(await grants(h)).toHaveLength(2);
  });

  it("openid in the asked scope gives no ID token: a delegation answers none", async () => {
    const { h, c, u } = await rootWorld({}, "openid read offline_access");
    const t = await tokens(
      await h.auth.handle(delegatePost(c, u.access_token, { scope: "openid read" })),
    );
    expect(t.id_token).toBeUndefined();
    expect(t.scope).toBe("openid read");
  });

  it("an expired parent answers invalid_request and moves no unit", async () => {
    const { h, c, u } = await rootWorld();
    const root = await delegated(h, c, u.access_token, {
      expires_in: "600",
      budget: '{"units":10}',
    });
    // The parent's token lives 300 s; a parent of 60 s ends first.
    const short = await delegated(h, c, root.access_token, {
      expires_in: "60",
      budget: '{"units":5}',
    });
    h.clock.advance(61_000);
    const before = await grantOf(h, gidOf(short));
    expect(await delegateDirect(h, c, short.access_token, { budget: '{"units":1}' })).toMatchObject(
      {
        ok: false,
        error: "invalid_request",
      },
    );
    expect(await grantOf(h, gidOf(short))).toEqual(before);
  });

  it("CR1: a parent deleted after the insert makes the call delete its own row and refresh row", async () => {
    const { h, c, u } = await rootWorld();
    const root = await delegated(h, c, u.access_token);
    const rootId = gidOf(root);
    h.hooks.afterCreate = async (model) => {
      if (model !== "oauthToken") return;
      await h.storage.delete("agentGrant", [{ field: "id", op: "eq", value: rootId }]);
    };
    expect(await answer(await h.auth.handle(delegatePost(c, root.access_token)))).toEqual(
      refused("invalid_request"),
    );
    expect(await grants(h)).toHaveLength(0);
    expect(
      await h.storage.findMany("oauthToken", [
        { field: "grantId", op: "ne", value: null },
        { field: "grantId", op: "ne", value: rootId },
      ]),
    ).toHaveLength(0);
  });

  it("CR1: a consent deleted after the insert makes the root delete its own row and refresh row", async () => {
    const { h, c, u } = await rootWorld();
    h.hooks.afterCreate = async (model) => {
      if (model !== "oauthToken") return;
      await h.storage.delete("oauthConsent", [{ field: "clientId", op: "eq", value: c.id }]);
    };
    expect(await answer(await h.auth.handle(delegatePost(c, u.access_token)))).toEqual(
      refused("invalid_request"),
    );
    expect(await grants(h)).toHaveLength(0);
    expect(
      await h.storage.findMany("oauthToken", [{ field: "grantId", op: "ne", value: null }]),
    ).toHaveLength(0);
  });

  it("CR6: the child insert fails after the reserve; the parent keeps the moved units, and the error is not caught", async () => {
    const { h, c, u } = await rootWorld();
    const root = await delegated(h, c, u.access_token, { budget: '{"units":10}' });
    // A unique error of the insert: no code catches it, and no transaction holds the call.
    const thrown = new StorageError("unique_violation", "agentGrant", ["id"]);
    h.hooks.beforeCreate = async (model) => {
      if (model === "agentGrant") throw thrown;
    };
    await expect(delegateDirect(h, c, root.access_token, { budget: '{"units":4}' })).rejects.toBe(
      thrown,
    );
    expect(await grantOf(h, gidOf(root))).toMatchObject({ unitsLeft: 6, children: 1 });
    expect(await grants(h)).toHaveLength(1);
    expect(
      await h.storage.findMany("oauthToken", [
        { field: "grantId", op: "ne", value: null },
        { field: "grantId", op: "ne", value: gidOf(root) },
      ]),
    ).toHaveLength(0);
  });

  it("busy: a reserve that loses each try answers 429 rate_limited and writes no row", async () => {
    const { h, c, u } = await rootWorld();
    const root = await delegated(h, c, u.access_token);
    h.hooks.update = (model) => (model === "agentGrant" ? 0 : undefined);
    expect(await answer(await h.auth.handle(delegatePost(c, root.access_token)))).toEqual(
      refused("rate_limited", 429),
    );
    expect(await grants(h)).toHaveLength(1);
  });

  it("a bound subject token with no proof of its key answers invalid_dpop_proof (D4: a bound parent gives no unbound child)", async () => {
    const { dpopKey } = await import("./support/dpop-key.js");
    const h = world();
    const c = await clientOf(h);
    const s = await signedIn(h);
    const p = await pkce();
    const { code } = await authorized(h, s.cookie, {
      clientId: c.id,
      challenge: p.challenge,
      scope: "read offline_access",
    });
    const key = await dpopKey();
    const iat = () => Math.floor(h.clock.now().getTime() / 1000);
    const proof = () => key.proof({ htu: `${BASE_URL}/auth/oauth/token`, iat: iat() });
    const u = await tokens(
      await h.auth.handle(
        tokenPost(
          {
            grant_type: "authorization_code",
            code,
            code_verifier: p.verifier,
            redirect_uri: REDIRECT,
            resource: RESOURCE,
          },
          { authorization: c.auth, dpop: await proof() },
        ),
      ),
    );
    expect(u.token_type).toBe("DPoP");
    expect(await answer(await h.auth.handle(delegatePost(c, u.access_token)))).toEqual(
      refused("invalid_dpop_proof"),
    );
    const other = await dpopKey();
    const wrong = await other.proof({ htu: `${BASE_URL}/auth/oauth/token`, iat: iat() });
    expect(
      await answer(
        await h.auth.handle(
          tokenPost(Object.fromEntries(exchangeFields(u.access_token)), {
            authorization: c.auth,
            dpop: wrong,
          }),
        ),
      ),
    ).toEqual(refused("invalid_dpop_proof"));
    expect(await grants(h)).toHaveLength(0);
    const t = await tokens(
      await h.auth.handle(
        tokenPost(Object.fromEntries(exchangeFields(u.access_token)), {
          authorization: c.auth,
          dpop: await proof(),
        }),
      ),
    );
    expect(t.token_type).toBe("DPoP");
    expect(claimsOf(t.access_token).cnf).toEqual({ jkt: key.jkt });
    expect((await grantOf(h, gidOf(t))).dpopJkt).toBe(key.jkt);
    // The child of the bound grant needs the proof too.
    expect(await answer(await h.auth.handle(delegatePost(c, t.access_token)))).toEqual(
      refused("invalid_dpop_proof"),
    );
  });

  it("event: one agents.delegate on a success, and no purpose and no agent name in any event", async () => {
    const { h, c, u } = await rootWorld();
    await tokens(
      await h.auth.handle(
        delegatePost(c, u.access_token, { purpose: "file taxes", agent_name: "taxbot" }),
      ),
    );
    const events = await h.events();
    const delegations = events.filter((e) => e.name === "agents.delegate");
    expect(
      delegations.map(({ name, clientRef, depth, outcome }) => ({
        name,
        clientRef,
        depth,
        outcome,
      })),
    ).toEqual([{ name: "agents.delegate", clientRef: c.id, depth: 1, outcome: "success" }]);
    expect(delegations[0]?.rejected).toBeUndefined();
    const text = JSON.stringify(events);
    expect(text).not.toContain("file taxes");
    expect(text).not.toContain("taxbot");
    expect(text).not.toContain(u.access_token);
    expect(events.filter((e) => e.name === "oauth.token").map((e) => e.grant)).toContain(
      EXCHANGE_GRANT,
    );
  });
});

/**
 * Taints the grant `id` as an untrusted use of the tool `tool` does: the step of
 * `spendUnits` that the use check sends (plan 14b Task 4). The write goes through
 * the rival view on the base storage, past the hooks of the wrapper.
 */
async function taint(h: World, id: string, tool = "fetch") {
  const row = await grantOf(h, id);
  const step = { receipt: null, taint: tool, clean: false };
  expect(await spendUnits(h.rival.config, row, 0, step)).toBe("spent");
}

describe("the taint at the delegation (plan 14b Task 7, ruling P-R9)", () => {
  it("child of tainted: the child has taintedBy fetch, taintedAt the delegation time, seq 0; no agents.taint event", async () => {
    const { h, c, u } = await rootWorld();
    const g = await delegated(h, c, u.access_token);
    await taint(h, gidOf(g));
    const parent = await grantOf(h, gidOf(g));
    h.clock.advance(5_000);
    const at = h.clock.now();
    const child = await tokens(await h.auth.handle(delegatePost(c, g.access_token)));
    const row = await grantOf(h, gidOf(child));
    expect(row).toMatchObject({ parentId: gidOf(g), seq: 0, taintedBy: "fetch", taintedAt: at });
    expect(row.taintedAt?.getTime()).toBe(row.createdAt.getTime());
    expect(row.taintedAt?.getTime()).not.toBe(parent.taintedAt?.getTime());
    expect((await h.events()).filter((e) => e.name === "agents.taint")).toEqual([]);
  });

  it("child of clean: a delegation from a clean parent gives taintedAt and taintedBy null; a root too", async () => {
    const { h, c, u } = await rootWorld();
    const g = await delegated(h, c, u.access_token);
    const child = await delegated(h, c, g.access_token);
    for (const id of [gidOf(g), gidOf(child)])
      expect(await grantOf(h, id)).toMatchObject({ seq: 0, taintedAt: null, taintedBy: null });
  });

  it("race: the parent is clean at the read and a taint commits before the reserve: the reserve loses once, reads again, and the child is tainted", async () => {
    const { h, c, u } = await rootWorld();
    const g = await delegated(h, c, u.access_token);
    const id = gidOf(g);
    let updates = 0;
    h.hooks.beforeUpdate = async (model) => {
      if (model !== "agentGrant") return;
      updates += 1;
      // The parent was read clean; the taint commits before the first try of the reserve.
      if (updates === 1) await taint(h, id);
    };
    const child = await delegated(h, c, g.access_token);
    delete h.hooks.beforeUpdate;
    expect(updates).toBe(2);
    expect(await grantOf(h, gidOf(child))).toMatchObject({
      taintedBy: "fetch",
      taintedAt: h.clock.now(),
    });
    expect(await grantOf(h, id)).toMatchObject({ children: 1, taintedBy: "fetch" });
  });

  it("before the taint: a child made before the taint of its parent stays clean", async () => {
    const { h, c, u } = await rootWorld();
    const g = await delegated(h, c, u.access_token);
    const child = await delegated(h, c, g.access_token);
    await taint(h, gidOf(g));
    expect((await grantOf(h, gidOf(g))).taintedBy).toBe("fetch");
    expect(await grantOf(h, gidOf(child))).toMatchObject({ taintedAt: null, taintedBy: null });
  });

  // The order of the review (M2, ruling C39): the reserve read the parent clean and
  // committed, then a trip or a use taints the parent, then the child row goes in.
  // The hook runs before the first insert of an agent grant row.
  const tripOf = async (): Promise<Trip> => ({
    via: "tool",
    reader: "use",
    use: {
      tool: "export",
      effect: "write",
      source: "untrusted",
      units: 1,
      detailsHash: await sha256Hex('{"list":"all"}'),
      summary: "export the list",
      decision: "allow",
      reason: null,
      approvalId: null,
    },
  });

  it("race, a canary trip between the reserve and the insert: the read-only action and its second run miss the child, and the check after the insert taints it with the canary mark", async () => {
    const { h, c, u } = await rootWorld({ agents: { canary: { onTrip: "read-only" } } });
    const g = await delegated(h, c, u.access_token);
    const id = gidOf(g);
    const trip = await tripOf();
    let tripped = 0;
    h.hooks.beforeCreate = async (model) => {
      if (model !== "agentGrant" || tripped++ > 0) return;
      const parent = await grantOf(h, id);
      expect(parent.taintedAt).toBeNull();
      await tripGrant(h.rival.config, parent, trip);
    };
    const child = await delegated(h, c, g.access_token);
    delete h.hooks.beforeCreate;
    expect(tripped).toBe(1);
    expect(await grantOf(h, id)).toMatchObject({ taintedBy: "canary" });
    expect(await grantOf(h, gidOf(child))).toMatchObject({
      parentId: id,
      taintedBy: "canary",
      taintedAt: h.clock.now(),
      endedAt: null,
    });
  });

  // Ruling A53 (3): a trip with "read-only" marks a parent that a use tainted (ruling A49),
  // so a child that copied the taint of the use takes the canary mark in the race too.
  it("race, a parent tainted by a use and a canary trip between the reserve and the insert: the child copied the taint of the use, and the check after the insert gives it the canary mark", async () => {
    const { h, c, u } = await rootWorld({ agents: { canary: { onTrip: "read-only" } } });
    const g = await delegated(h, c, u.access_token);
    const id = gidOf(g);
    await taint(h, id);
    h.clock.advance(5_000);
    const trip = await tripOf();
    let tripped = 0;
    h.hooks.beforeCreate = async (model) => {
      if (model !== "agentGrant" || tripped++ > 0) return;
      const parent = await grantOf(h, id);
      expect(parent.taintedBy).toBe("fetch");
      await tripGrant(h.rival.config, parent, trip);
    };
    const child = await delegated(h, c, g.access_token);
    delete h.hooks.beforeCreate;
    expect(tripped).toBe(1);
    expect(await grantOf(h, id)).toMatchObject({
      taintedBy: "canary",
      taintedAt: h.clock.now(),
    });
    expect(await grantOf(h, gidOf(child))).toMatchObject({
      parentId: id,
      taintedBy: "canary",
      taintedAt: h.clock.now(),
      endedAt: null,
    });
  });

  it("race, a canary trip before the insert and an end of the tree between the parent read and the copy: the ended child gets no canary mark", async () => {
    const { h, c, u } = await rootWorld({ agents: { canary: { onTrip: "read-only" } } });
    const g = await delegated(h, c, u.access_token);
    const id = gidOf(g);
    const trip = await tripOf();
    let tripped = 0;
    h.hooks.beforeCreate = async (model) => {
      if (model !== "agentGrant" || tripped++ > 0) return;
      await tripGrant(h.rival.config, await grantOf(h, id), trip);
    };
    // The first update of a grant row after the insert is the copy of the mark (ruling C39).
    // The end of the tree commits after the parent read and before that update.
    let ended = 0;
    h.hooks.beforeUpdate = async (model) => {
      if (model !== "agentGrant" || tripped === 0 || ended++ > 0) return;
      await endGrants(h.storage, await grantOf(h, id), {
        reason: "user",
        by: "u",
        at: h.clock.now(),
      });
    };
    const child = await delegated(h, c, g.access_token);
    delete h.hooks.beforeCreate;
    delete h.hooks.beforeUpdate;
    expect([tripped, ended]).toEqual([1, 1]);
    expect(await grantOf(h, id)).toMatchObject({ taintedBy: "canary", endReason: "user" });
    expect(await grantOf(h, gidOf(child))).toMatchObject({
      parentId: id,
      endReason: "user",
      taintedAt: null,
      taintedBy: null,
    });
  });

  it("race, a taint by a use between the reserve and the insert: the child stays clean (the reserve committed first)", async () => {
    const { h, c, u } = await rootWorld({ agents: { canary: { onTrip: "read-only" } } });
    const g = await delegated(h, c, u.access_token);
    const id = gidOf(g);
    let used = 0;
    h.hooks.beforeCreate = async (model) => {
      if (model !== "agentGrant" || used++ > 0) return;
      await taint(h, id);
    };
    const child = await delegated(h, c, g.access_token);
    delete h.hooks.beforeCreate;
    expect(used).toBe(1);
    expect(await grantOf(h, id)).toMatchObject({ taintedBy: "fetch" });
    expect(await grantOf(h, gidOf(child))).toMatchObject({ taintedAt: null, taintedBy: null });
  });
});

describe("the storage calls of the token endpoint (a plain token pays nothing)", () => {
  it("the code exchange, the refresh, and the device poll make the calls of the base commit", async () => {
    const h = world();
    const c = await codeFor(h, "read offline_access");
    const code = await callsOf(h, exchange(c.code, c.clientId, c.verifier));
    expect(code.status).toBe(200);
    expect(code.calls).toEqual(PLAIN_CODE_CALLS);
    const rt = recordCredential(String(code.body.refresh_token));
    const refresh = await callsOf(
      h,
      tokenPost({ grant_type: "refresh_token", refresh_token: rt, client_id: c.clientId }),
    );
    expect(refresh.status).toBe(200);
    expect(refresh.calls).toEqual(PLAIN_REFRESH_CALLS);
    const res = await h.auth.handle(
      post("/auth/oauth/register", {
        redirect_uris: [REDIRECT],
        client_name: "TV",
        grant_types: [
          "authorization_code",
          "refresh_token",
          "urn:ietf:params:oauth:grant-type:device_code",
        ],
      }),
    );
    const tv = ((await res.json()) as { client_id: string }).client_id;
    const deviceCode = await approvedDevice(h, tv, c.cookie, "read");
    h.clock.advance(6_000);
    const poll = await callsOf(
      h,
      tokenPost({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: deviceCode,
        client_id: tv,
      }),
    );
    expect(poll.status).toBe(200);
    expect(poll.calls).toEqual(PLAIN_DEVICE_CALLS);
  });

  it("a delegation makes a pinned list of calls, for a root and for a child", async () => {
    const { h, c, u } = await rootWorld();
    const root = await callsOf(h, delegatePost(c, u.access_token));
    expect(root.status).toBe(200);
    expect(root.calls).toEqual(ROOT_CALLS);
    const rt = recordCredential(String(root.body.access_token));
    const child = await callsOf(h, delegatePost(c, rt));
    expect(child.status).toBe(200);
    expect(child.calls).toEqual(CHILD_CALLS);
  });

  it("the worst child delegation sends at most 50 storage calls, the check after the insert inside them (ruling T5-R1)", async () => {
    // The deepest child: maxDepth at its top, and a subject at maxDepth minus 1.
    const h = world({ agents: { maxDepth: AGENT_DEPTH_MAX } });
    const { u, step } = await keyClientWorld(h);
    let child = await tokens(await step(u.access_token, '{"units":1000}', false));
    for (let depth = 2; depth < AGENT_DEPTH_MAX; depth++)
      child = await tokens(
        await step(child.access_token, `{"units":${1000 - depth * 100}}`, false),
      );
    const parentId = gidOf(child);
    expect((await grantOf(h, parentId)).depth).toBe(AGENT_DEPTH_MAX - 1);
    // Each lost try but the last: a rival spends one unit of the parent first.
    let lost = 0;
    h.hooks.beforeUpdate = async (model) => {
      if (model !== "agentGrant" || lost >= RESERVE_TRIES - 1) return;
      lost++;
      const now = await grantOf(h, parentId);
      await h.storage.update("agentGrant", [{ field: "id", op: "eq", value: parentId }], {
        unitsLeft: (now.unitsLeft ?? 0) - 1,
      });
    };
    // An end of the parent that missed the new row (R18): the check after the insert ends it.
    h.hooks.afterCreate = async (model) => {
      if (model !== "agentGrant") return;
      await h.storage.update("agentGrant", [{ field: "id", op: "eq", value: parentId }], {
        endedAt: h.clock.now(),
        endReason: "user",
        endedBy: "u",
      });
    };
    h.hooks.calls = [];
    const res = await step(child.access_token, '{"units":1}', true);
    const calls = h.hooks.calls;
    h.hooks.calls = null;
    expect(lost).toBe(RESERVE_TRIES - 1);
    expect({ status: res.status, body: await res.json() }).toEqual(refused("invalid_request"));
    const reserves = calls.filter((c) => c === "update:agentGrant").length;
    // The tries of the reserve, then the end of the own row after the insert.
    expect(reserves).toBe(RESERVE_TRIES + 1);
    expect(calls.slice(calls.indexOf("create:agentGrant"))).toEqual([
      "create:agentGrant",
      "findOne:jwk",
      "create:oauthToken",
      "findOne:agentGrant",
      "update:agentGrant",
      "delete:oauthToken",
    ]);
    // resolveAccessToken reads the grant of the subject token, and subjectOf takes
    // that row, so the parent is read one time before the reserve (plan 14a Task 8).
    // RESERVE_TRIES is 9 since ruling T15-R6, so 16 + 17 calls (agent-budget.ts).
    expect(calls).toEqual([
      // The client auth of private_key_jwt, the jti of the DPoP proof, and the resolve.
      "findOne:oauthClient",
      "update:oauthClient",
      "create:verification",
      "create:verification",
      "findOne:jwk",
      "findOne:oauthSubject",
      "findOne:user",
      "findOne:agentGrant",
      // revokedFor at the parent's start, and the refresh family of the root.
      "findMany:verification",
      "findOne:oauthToken",
      ...Array.from({ length: RESERVE_TRIES - 1 }, () => [
        "update:agentGrant",
        "findOne:agentGrant",
      ]).flat(),
      "update:agentGrant",
      "create:agentGrant",
      "findOne:jwk",
      "create:oauthToken",
      "findOne:agentGrant",
      "update:agentGrant",
      "delete:oauthToken",
    ]);
    expect(calls.length).toBe(33);
    // At most 39: the subrequests of agent-budget.ts add 11 for the same client (the limit, the
    // schema check, a key rotation that loses two races, a jwks_uri fetch; no subject of B).
    // adapter-d1/test/agent-grants-budget.test.ts holds the bound of 50.
    expect(calls.length).toBeLessThanOrEqual(39);
    const ended = (await grants(h)).find((r) => r.parentId === parentId);
    expect(ended?.endReason).toBe("user");
    expect(ended?.depth).toBe(AGENT_DEPTH_MAX);
  });

  it("the worst root delegation sends at most 50 storage calls, with each optional part on (ruling T5-R1)", async () => {
    const h = world();
    const { u, step } = await keyClientWorld(h);
    // The plain family goes after the insert: the root reads each check again, then deletes its rows.
    h.hooks.afterCreate = async (model) => {
      if (model !== "agentGrant") return;
      await h.storage.delete("oauthToken", [{ field: "grantId", op: "eq", value: null }]);
    };
    h.hooks.calls = [];
    const res = await step(u.access_token, '{"units":10}', true);
    const calls = h.hooks.calls;
    h.hooks.calls = null;
    expect({ status: res.status, body: await res.json() }).toEqual(refused("invalid_request"));
    expect(calls).toEqual(WORST_ROOT_CALLS);
    expect(calls.length).toBeLessThanOrEqual(50);
    expect(await grants(h)).toEqual([]);
  });
});

/**
 * A world of the worst cost: a pairwise client of `private_key_jwt`, last
 * seen a day ago at each request, so each client auth writes `lastSeenAt`.
 * `u` is its user token of `read write offline_access`, with a plain
 * refresh family. `step` delegates from a subject with a budget, and with a
 * DPoP proof when `proof` is true.
 */
async function keyClientWorld(h: World) {
  const clientKey = await dpopKey();
  const proofKey = await dpopKey();
  const made = await h.auth.api.oauth?.clients.create({
    name: "Key client",
    authMethod: "private_key_jwt",
    redirectUris: [REDIRECT],
    grantTypes: FULL,
    subjectType: "pairwise",
    jwks: { keys: [{ ...clientKey.jwk, kid: "k1", alg: "ES256", use: "sig" }] },
  });
  if (!made?.ok) throw new Error("no key client");
  const id = made.value.client.id;
  const nowS = () => Math.floor(h.clock.now().getTime() / 1000);
  const auth = async () => ({
    client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    client_assertion: await clientKey.sign(
      { alg: "ES256", kid: "k1", typ: "client-authentication+jwt" },
      {
        iss: id,
        sub: id,
        aud: ISSUER,
        exp: nowS() + 60,
        iat: nowS(),
        jti: crypto.randomUUID(),
      },
    ),
  });
  const s = await signedIn(h);
  const p = await pkce();
  const { code } = await authorized(h, s.cookie, {
    clientId: id,
    challenge: p.challenge,
    scope: "read write offline_access",
  });
  const u = await tokens(
    await h.auth.handle(
      tokenPost({
        grant_type: "authorization_code",
        code,
        code_verifier: p.verifier,
        redirect_uri: REDIRECT,
        resource: RESOURCE,
        ...(await auth()),
      }),
    ),
  );
  const step = async (subject: string, budget: string, proof: boolean) => {
    // The client was last seen a day ago, so the auth writes lastSeenAt once more.
    await h.storage.update("oauthClient", [{ field: "id", op: "eq", value: id }], {
      lastSeenAt: new Date(h.clock.now().getTime() - 86_400_000),
    });
    return h.auth.handle(
      tokenPost(
        { ...Object.fromEntries(exchangeFields(subject, { budget })), ...(await auth()) },
        proof
          ? { dpop: await proofKey.proof({ htu: `${BASE_URL}/auth/oauth/token`, iat: nowS() }) }
          : {},
      ),
    );
  };
  return { u, step };
}

describe("the agents.delegate event of a refusal, and the act claim (plan 14a Task 5 fix round 1)", () => {
  it("a refused delegation emits one agents.delegate with outcome failure and its code, and no purpose, name, or token", async () => {
    const { h, c, u } = await rootWorld();
    const root = await tokens(
      await h.auth.handle(delegatePost(c, u.access_token, { budget: '{"units":5}' })),
    );
    await h.auth.handle(
      delegatePost(c, u.access_token, {
        scope: "admin",
        purpose: "file taxes",
        agent_name: "taxbot",
      }),
    );
    await h.auth.handle(
      delegatePost(c, root.access_token, { budget: '{"units":6}', purpose: "file taxes" }),
    );
    await h.auth.handle(delegatePost(c, "x"));
    const events = await h.events();
    const failures = events
      .filter((e) => e.name === "agents.delegate" && e.outcome === "failure")
      .map(({ clientRef, depth, outcome, code }) => ({ clientRef, depth, outcome, code }));
    expect(failures).toEqual([
      { clientRef: c.id, depth: 1, outcome: "failure", code: "invalid_scope" },
      { clientRef: c.id, depth: 2, outcome: "failure", code: "invalid_request" },
      { clientRef: c.id, depth: undefined, outcome: "failure", code: "invalid_request" },
    ]);
    for (const e of events.filter((x) => x.name === "agents.delegate"))
      expect(e.rejected).toBeUndefined();
    const text = JSON.stringify(events);
    for (const secret of ["file taxes", "taxbot", u.access_token, root.access_token])
      expect(text).not.toContain(secret);
  });

  it("actOf reads the chain of a grant as the token of the grant states it", async () => {
    const { h, c, u } = await rootWorld();
    const one = await delegated(h, c, u.access_token);
    const two = await delegated(h, c, one.access_token);
    const three = await delegated(h, c, two.access_token);
    const { actOf } = await engine();
    const row = await grantOf(h, gidOf(three));
    expect(await actOf(h.config, row)).toEqual(claimsOf(three.access_token).act);
    expect(await actOf(h.config, await grantOf(h, gidOf(one)))).toEqual({
      sub: gidOf(one),
      client_id: c.id,
    });
  });
});

describe("a root lives long only from a live refresh family (ruling T5-R2), and the root check after the insert", () => {
  /**
   * The answer of a delegation of `subject` gives no root with a long life
   * and no refresh token: a refusal, or a root that ends with the subject
   * token and has no refresh row.
   */
  async function noLongRoot(h: World, c: Client, subject: string) {
    const res = await h.auth.handle(delegatePost(c, subject));
    const body = (await res.json()) as Record<string, unknown>;
    const exp = Number(claimsOf(subject).exp) * 1000;
    if (res.status === 200) {
      expect(body.refresh_token).toBeUndefined();
      expect(
        (await grantOf(h, String(claimsOf(String(body.access_token)).gid))).expiresAt.getTime(),
      ).toBe(exp);
    } else expect({ status: res.status, body }).toEqual(refused("invalid_request"));
    for (const row of await grants(h)) expect(row.expiresAt.getTime()).toBeLessThanOrEqual(exp);
    expect(
      await h.storage.findMany("oauthToken", [{ field: "grantId", op: "ne", value: null }]),
    ).toEqual([]);
    return res.status;
  }

  it("a user token used after a password reset gives a root that ends with the token", async () => {
    const mails: string[] = [];
    const h = world({
      password: { hash: FAST, uniformSignUp: false },
      mail: { send: async (m) => void mails.push(m.text) },
    });
    const c = await clientOf(h);
    const s = await signedIn(h);
    const u = await userTokens(h, c, undefined, s.cookie);
    await requestPasswordReset(h.config, { email: s.user.email ?? "", ip: null });
    const token = /token=([A-Za-z0-9_%-]+)/.exec(mails.at(-1) ?? "")?.[1];
    if (!token) throw new Error("no reset mail");
    const reset = await resetPassword(h.config, {
      token: recordCredential(decodeURIComponent(token)),
      password: "a new long password",
      ip: null,
      userAgent: null,
    });
    if (!reset.ok) throw new Error(reset.code);
    expect(await noLongRoot(h, c, u.access_token)).toBe(200);
  });

  it("a user token used after an endAllAccessPage round that fits its page (a SCIM deactivate)", async () => {
    const { h, c, u } = await rootWorld();
    const userId = await userOf(h, u);
    const ends = { ended: undefined, families: familyEnds() };
    await h.storage.transaction((tx) =>
      endAllAccessPage(
        tx,
        h.config,
        userId,
        ends,
        h.clock.now(),
        meterOf(h.storage, 0),
        45,
        "revoked",
        null,
      ),
    );
    await endFamilies(h.config, ends.families);
    // The round wrote no record that revokedFor reads, so the token still resolves: a short root.
    expect(await noLongRoot(h, c, u.access_token)).toBe(200);
  });

  it("a user token used after an operator revoke of the platform role", async () => {
    for (const secret of Object.values(OPERATOR_SECRETS)) recordCredential(secret);
    const h = world({
      organizations: {
        platformRole: "operator",
        platformOrganization: "platform-co",
        ranks: { viewer: 1, member: 2, admin: 3, owner: 4, operator: 5 },
      },
      operator: {
        secrets: [
          {
            name: "support",
            secretHash: await sha256Hex(OPERATOR_SECRETS.support),
            scopes: ["users", "sessions", "audit"],
          },
        ],
        users: true,
      },
    });
    const now = h.clock.now();
    const root = await h.storage.create("user", {
      id: "u-root",
      email: "root@example.com",
      emailVerified: true,
      name: null,
      image: null,
      bannedAt: null,
      banReason: null,
      banUntil: null,
      username: null,
      displayUsername: null,
      phone: null,
      isAnonymous: false,
      createdAt: now,
      updatedAt: now,
    });
    await h.storage.create("organization", {
      id: "org-platform",
      slug: "platform-co",
      name: "Platform",
      metadata: null,
      createdAt: now,
      updatedAt: now,
    });
    await h.storage.create("member", {
      id: "m-root",
      organizationId: "org-platform",
      userId: root.id,
      role: "owner,operator",
      createdAt: now,
      updatedAt: now,
    });
    const c = await clientOf(h);
    const s = await signedIn(h);
    const actor = await secretActor(h as unknown as OperatorAuth, OPERATOR_SECRETS.support);
    const act = { actor, userId: s.user.id, reason: "Support case 9", ip: null, userAgent: null };
    const granted = await grantPlatformRole(h.config, act);
    if (!granted.ok) throw new Error(granted.code);
    h.clock.advance(1_000);
    const u = await userTokens(h, c, undefined, s.cookie);
    const revoked = await revokePlatformRole(h.config, act);
    if (!revoked.ok) throw new Error(revoked.code);
    expect(await noLongRoot(h, c, u.access_token)).toBe(200);
  });

  it("a user token used after a refresh reuse that ended the family", async () => {
    const { h, c, u } = await rootWorld();
    const refresh = (rt: string) =>
      h.auth.handle(
        tokenPost({ grant_type: "refresh_token", refresh_token: rt }, { authorization: c.auth }),
      );
    const fresh = await tokens(await refresh(u.refresh_token ?? ""));
    // The spent token again: a reuse, and the family ends.
    expect((await refresh(u.refresh_token ?? "")).status).toBe(400);
    expect(await noLongRoot(h, c, fresh.access_token)).toBe(200);
  });

  it("a family that goes after the insert makes the root remove its own row and refresh row", async () => {
    const { h, c, u } = await rootWorld();
    h.hooks.afterCreate = async (model) => {
      if (model !== "agentGrant") return;
      await h.storage.delete("oauthToken", [{ field: "grantId", op: "eq", value: null }]);
    };
    expect(await answer(await h.auth.handle(delegatePost(c, u.access_token)))).toEqual(
      refused("invalid_request"),
    );
    expect(await grants(h)).toHaveLength(0);
    expect(await h.storage.findMany("oauthToken", [])).toEqual([]);
  });

  it("M2: a user banned after the refresh write makes the root remove its rows", async () => {
    const { h, c, u } = await rootWorld();
    const userId = await userOf(h, u);
    h.hooks.afterCreate = async (model, data) => {
      if (model !== "oauthToken" || data.grantId === null) return;
      await h.storage.update("user", [{ field: "id", op: "eq", value: userId }], {
        bannedAt: h.clock.now(),
        banReason: "spam",
        banUntil: null,
      });
    };
    expect(await answer(await h.auth.handle(delegatePost(c, u.access_token)))).toEqual(
      refused("invalid_request"),
    );
    expect(await grants(h)).toHaveLength(0);
    expect(
      await h.storage.findMany("oauthToken", [{ field: "grantId", op: "ne", value: null }]),
    ).toEqual([]);
  });

  it("a small round of a deactivate after the insert: revokedFor after the insert makes the root remove its rows", async () => {
    const { h, c, u } = await rootWorld();
    const userId = await userOf(h, u);
    h.hooks.afterCreate = async (model) => {
      if (model !== "agentGrant") return;
      await h.storage.transaction(async (tx) => {
        const at = await markAllAccessEnd(
          tx,
          h.config,
          userId,
          meterOf(h.storage, 0),
          "revoked",
          familyEnds(),
        );
        await tx.update("user", [{ field: "id", op: "eq", value: userId }], {
          updatedAt: new Date(Math.max(h.clock.now().getTime(), at.getTime())),
        });
      });
    };
    expect(await answer(await h.auth.handle(delegatePost(c, u.access_token)))).toEqual(
      refused("invalid_request"),
    );
    expect(await grants(h)).toHaveLength(0);
    expect(
      await h.storage.findMany("oauthToken", [{ field: "grantId", op: "ne", value: null }]),
    ).toEqual([]);
  });

  it("M2: a client deleted after the refresh write makes the root remove its rows", async () => {
    const { h, c, u } = await rootWorld();
    h.hooks.afterCreate = async (model, data) => {
      if (model !== "oauthToken" || data.grantId === null) return;
      await h.storage.delete("oauthClient", [{ field: "id", op: "eq", value: c.id }]);
    };
    expect(await answer(await h.auth.handle(delegatePost(c, u.access_token)))).toEqual(
      refused("invalid_request"),
    );
    expect(await grants(h)).toHaveLength(0);
    expect(
      await h.storage.findMany("oauthToken", [{ field: "grantId", op: "ne", value: null }]),
    ).toEqual([]);
  });
});

/** The user id of a user token of a public client: its `sub`. */
async function userOf(h: World, u: Tokens): Promise<string> {
  const id = String(claimsOf(u.access_token).sub);
  if (!(await h.storage.findOne("user", [{ field: "id", op: "eq", value: id }])))
    throw new Error("the sub names no user");
  return id;
}

// The lists of the base commit c56b3cd1c, measured by this test before the change (plan 14a Task 5).
const PLAIN_CODE_CALLS = [
  "findOne:oauthClient",
  "findOne:verification",
  "update:verification",
  "findOne:user",
  "findMany:verification",
  "findOne:oauthConsent",
  // The first token of the world makes the signing key.
  "findOne:jwk",
  "create:jwk",
  "create:oauthToken",
  "findOne:verification",
  "findOne:verification",
  "findOne:oauthConsent",
];
const PLAIN_REFRESH_CALLS = [
  "findOne:oauthClient",
  "findOne:oauthToken",
  "findOne:verification",
  "findOne:user",
  "findMany:verification",
  "update:oauthToken",
  "findOne:jwk",
  "create:oauthToken",
  "findOne:verification",
  "findOne:oauthToken",
];
const PLAIN_DEVICE_CALLS = [
  "findOne:oauthDevice",
  "findOne:oauthClient",
  "findOne:oauthDevice",
  "update:oauthDevice",
  "update:oauthDevice",
  "findOne:user",
  "findMany:verification",
  "findOne:oauthConsent",
  "findOne:session",
  "findOne:jwk",
];
const ROOT_CALLS = [
  // The client auth, then resolveAccessToken: the key and the user. The client row of the auth serves it (T5-R1).
  "findOne:oauthClient",
  "findOne:jwk",
  "findOne:user",
  // revokedFor at iat, the consent, the live plain refresh family (T5-R2), and the count of the live roots.
  "findMany:verification",
  "findOne:oauthConsent",
  "findOne:oauthToken",
  "findMany:agentGrant",
  "create:agentGrant",
  // The tokens: the signing key and the refresh row.
  "findOne:jwk",
  "create:oauthToken",
  // The checks after the insert: the roots, the consent, the client, the user, revokedFor, the family.
  "findMany:agentGrant",
  "findOne:oauthConsent",
  "findOne:oauthClient",
  "findOne:user",
  "findMany:verification",
  "findOne:oauthToken",
];
// Measured 2026-11-27 (plan 14a Task 6, ruling T5-R1): 22 calls, at most 50.
const WORST_ROOT_CALLS = [
  // The client auth of private_key_jwt: the client, its lastSeenAt, and the jti of the assertion.
  "findOne:oauthClient",
  "update:oauthClient",
  "create:verification",
  // The jti of the DPoP proof, spent at the route. The key rules of Task 6 add no call.
  "create:verification",
  // resolveAccessToken: the key, the pairwise subject of the client, and the user.
  "findOne:jwk",
  "findOne:oauthSubject",
  "findOne:user",
  // revokedFor at iat, the consent, the live plain refresh family (T5-R2), and the live roots.
  "findMany:verification",
  "findOne:oauthConsent",
  "findOne:oauthToken",
  "findMany:agentGrant",
  "create:agentGrant",
  // The tokens: the signing key and the refresh row.
  "findOne:jwk",
  "create:oauthToken",
  // The checks after the insert, each of them, as the family goes last.
  "findMany:agentGrant",
  "findOne:oauthConsent",
  "findOne:oauthClient",
  "findOne:user",
  "findMany:verification",
  "findOne:oauthToken",
  // The family is gone: the root deletes its refresh row and its own row.
  "delete:oauthToken",
  "delete:agentGrant",
];
const CHILD_CALLS = [
  "findOne:oauthClient",
  "findOne:jwk",
  "findOne:user",
  // The parent: the grant of the subject token, read by resolveAccessToken (plan 14a Task 8).
  // Then revokedFor at the parent's start, and the refresh family of the root (R21).
  "findOne:agentGrant",
  "findMany:verification",
  "findOne:oauthToken",
  // One reserve try that wins. Each lost try adds 2 calls (RESERVE_TRIES, agent-budget.ts).
  "update:agentGrant",
  "create:agentGrant",
  "findOne:jwk",
  "create:oauthToken",
  // The parent again.
  "findOne:agentGrant",
];
