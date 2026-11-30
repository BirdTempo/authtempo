import { describe, expect, it } from "vitest";
import type { AuthConfig } from "../src/config.js";
import { agentGrantId, childPath, endGrants } from "../src/engine/agent-grants.js";
import { signToken } from "../src/engine/jwt.js";
import { ACCESS_TOKEN_URN, EXCHANGE_GRANT } from "../src/engine/oauth-grant-types.js";
import type { TokenAnswer } from "../src/engine/oauth-token.js";
import type { AuthEvent } from "../src/observe/port.js";
import { ACCESS_TOKEN_TYPE } from "../src/primitives/credentials.js";
import { sha256Hex } from "../src/primitives/crypto.js";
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
import { dpopKey } from "./support/dpop-key.js";

/**
 * An agent token in the readers of core (plan 14a Task 8): `auth.caller`,
 * introspection, the refresh of a grant, and the revoke by its holder. C
 * is a confidential client of `read write offline_access` with the exchange
 * grant and `refresh_token`. The config has one resource, so each
 * introspection client sees it. `agents` has its defaults.
 */

const SCOPES = { read: "Read your mail", write: "Change your mail", admin: "Run the account" };
const FULL = ["authorization_code", "refresh_token", EXCHANGE_GRANT];
const HOUR_MS = 3_600_000;

type Tokens = TokenAnswer;

const oauthInput = (extra: Record<string, unknown> = {}) => ({
  resources: [RESOURCE],
  scopes: SCOPES,
  registration: { cimd: false, dynamic: true },
  ...extra,
});

/** The routes and the engine of one config over a storage that counts its calls while `calls` is not null. */
function world(extra: Partial<AuthConfig> = {}) {
  const outer = oauthHandle();
  const base = outer.storage;
  /** `after` runs after each call, as `method:model`, on the base storage, so it adds no counted call. */
  const meter: { calls: string[] | null; after: ((call: string) => Promise<void>) | undefined } = {
    calls: null,
    after: undefined,
  };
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
        return async (...args: unknown[]) => {
          const call = `${String(key)}:${typeof args[0] === "string" ? args[0] : ""}`;
          meter.calls?.push(call);
          const out = await (value as (...a: unknown[]) => Promise<unknown>).apply(target, args);
          await meter.after?.(call);
          return out;
        };
      },
    }) as StorageAdapter;
  const batches: AuthEvent[][] = [];
  const inner = oauthHandle({
    oauth: oauthInput(),
    observe: { sink: { write: (b: readonly AuthEvent[]) => void batches.push([...b]) } },
    ...extra,
    storage: wrap(base),
    clock: outer.clock,
  });
  const events = async () => {
    await inner.auth.observe.flush();
    return batches.flat();
  };
  return { ...inner, storage: base, clock: outer.clock, meter, events };
}
type World = ReturnType<typeof world>;

interface Client {
  id: string;
  auth: string;
}

async function made(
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

/**
 * A confidential client of REDIRECT that delegates and refreshes. It may
 * introspect, because a refresh token answers only its own client.
 */
const clientOf = (h: Handle, name = "Mail app") =>
  made(h, {
    name,
    authMethod: "client_secret_basic",
    redirectUris: [REDIRECT],
    grantTypes: FULL,
    introspect: true,
  });

/** A resource server that may introspect. */
const resourceServer = (h: Handle) =>
  made(h, {
    name: "Mail server",
    authMethod: "client_secret_basic",
    grantTypes: ["client_credentials"],
    credentialsScopes: ["read"],
    introspect: true,
  });

async function tokens(res: Response): Promise<Tokens> {
  if (res.status !== 200) throw new Error(`token answered ${res.status}: ${await res.text()}`);
  const t = (await res.json()) as Tokens;
  recordCredential(t.access_token);
  if (t.refresh_token) recordCredential(t.refresh_token);
  return t;
}

/** The user tokens of client `c` through the authorize step and the code exchange. */
async function userTokens(
  h: Handle,
  c: Client,
  cookie: string,
  scope = "read write offline_access",
) {
  const p = await pkce();
  const { code } = await authorized(h, cookie, { clientId: c.id, challenge: p.challenge, scope });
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

/** A delegation of `subject` by `c` through the token route. */
const delegated = async (
  h: Handle,
  c: Client,
  subject: string,
  extra: Record<string, string> = {},
  headers: Record<string, string> = {},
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
          ...extra,
        },
        { authorization: c.auth, ...headers },
      ),
    ),
  );

const answer = async (res: Response) => ({
  status: res.status,
  body: (await res.json()) as Record<string, unknown>,
});
const refused = (error: string, status = 400) => ({ status, body: { error } });
const claimsOf = (jwt: string) => decodeJws(jwt)?.payload as Record<string, unknown>;
const gidOf = (t: Tokens) => String(claimsOf(t.access_token).gid);

const atResource = (token: string) =>
  new Request(`${RESOURCE}/tools`, { headers: { authorization: `Bearer ${token}` } });

const refreshPost = (c: Client, rt: string, extra: Record<string, string> = {}, headers = {}) =>
  tokenPost(
    { grant_type: "refresh_token", refresh_token: rt, ...extra },
    {
      authorization: c.auth,
      ...headers,
    },
  );

const introspectPost = (rs: Client, token: string) =>
  new Request(`${BASE_URL}/auth/oauth/introspect`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      authorization: rs.auth,
      "cf-connecting-ip": "198.51.100.9",
    },
    body: new URLSearchParams({ token }).toString(),
  });

const revokePost = (c: Client, token: string) =>
  new Request(`${BASE_URL}/auth/oauth/revoke`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", authorization: c.auth },
    body: new URLSearchParams({ token }).toString(),
  });

const introspected = async (h: Handle, rs: Client, token: string) =>
  (await answer(await h.auth.handle(introspectPost(rs, token)))).body;

/** The refresh row of a refresh token. */
async function rowOf(h: { storage: StorageAdapter }, rt: string) {
  const row = await h.storage.findOne("oauthToken", [
    { field: "tokenHash", op: "eq", value: await sha256Hex(rt) },
  ]);
  if (!row) throw new Error("no refresh row");
  return row;
}

async function grantOf(h: { storage: StorageAdapter }, id: string) {
  const row = await h.storage.findOne("agentGrant", [{ field: "id", op: "eq", value: id }]);
  if (!row) throw new Error(`no grant ${id}`);
  return row;
}

/** Ends the grant `id` and each grant below it, as an end of the user does. */
async function ended(h: World, id: string) {
  const row = await grantOf(h, id);
  await endGrants(
    h.storage,
    { rootId: row.rootId, path: row.path },
    { reason: "user", by: null, at: h.clock.now() },
  );
}

/** Each storage call of `run`, by the counting wrapper. */
async function callsOf<T>(h: World, run: () => Promise<T>): Promise<{ value: T; calls: string[] }> {
  h.meter.calls = [];
  const value = await run();
  const calls = h.meter.calls;
  h.meter.calls = null;
  return { value, calls };
}

/** A world, the client C, a user cookie, a user token U, and a root grant token of C. */
async function rootWorld(extra: Partial<AuthConfig> = {}, delegation: Record<string, string> = {}) {
  const h = world(extra);
  const c = await clientOf(h);
  const s = await signedIn(h);
  const u = await userTokens(h, c, s.cookie);
  const t = await delegated(h, c, u.access_token, delegation);
  return { h, c, s, u, t };
}

describe("an agent token at auth.caller and at introspection (plan 14a Task 8)", () => {
  it("caller: a live agent token answers kind oauth with agent { grantId, purpose }", async () => {
    const { h, c, t } = await rootWorld();
    const caller = await h.auth.caller(atResource(t.access_token));
    expect(caller).toMatchObject({
      kind: "oauth",
      clientId: c.id,
      scopes: ["read"],
      agent: { grantId: gidOf(t), purpose: "sort mail" },
    });
    if (caller?.kind !== "oauth") throw new Error("no oauth caller");
    expect(caller.agent).toEqual({ grantId: gidOf(t), purpose: "sort mail" });
  });

  it("plain pays nothing: a plain token at auth.caller and at introspection makes the calls of the base commit", async () => {
    const h = world();
    const c = await clientOf(h);
    const rs = await resourceServer(h);
    const s = await signedIn(h);
    const u = await userTokens(h, c, s.cookie);
    const caller = await callsOf(h, () => h.auth.caller(atResource(u.access_token)));
    const access = await callsOf(h, () => introspected(h, rs, u.access_token));
    const refresh = await callsOf(h, () => introspected(h, c, u.refresh_token ?? ""));
    const revoke = await callsOf(h, () => h.auth.handle(revokePost(c, u.refresh_token ?? "")));
    expect({
      caller: caller.calls,
      access: access.calls,
      refresh: refresh.calls,
      revoke: revoke.calls,
    }).toEqual({
      caller: PLAIN_CALLER_CALLS,
      access: PLAIN_INTROSPECT_CALLS,
      refresh: PLAIN_REFRESH_INTROSPECT_CALLS,
      revoke: PLAIN_REVOKE_CALLS,
    });
    for (const calls of [caller.calls, access.calls, refresh.calls, revoke.calls])
      expect(calls.filter((x) => x.endsWith(":agentGrant"))).toEqual([]);
    expect([access.value.active, refresh.value.active]).toEqual([true, true]);
    expect(revoke.value.status).toBe(200);
    expect(caller.value).toMatchObject({ kind: "oauth", agent: null });
  });

  it("an agent token adds one read of its grant at auth.caller and at introspection; a refresh reads it twice", async () => {
    const { h, c, t } = await rootWorld();
    const rs = await resourceServer(h);
    const caller = await callsOf(h, () => h.auth.caller(atResource(t.access_token)));
    const access = await callsOf(h, () => introspected(h, rs, t.access_token));
    const refresh = await callsOf(h, () => introspected(h, c, t.refresh_token ?? ""));
    const root = await callsOf(h, () => h.auth.handle(refreshPost(c, t.refresh_token ?? "")));
    const child = await delegated(h, c, t.access_token);
    const deep = await callsOf(h, () => h.auth.handle(refreshPost(c, child.refresh_token ?? "")));
    expect([root.value.status, deep.value.status]).toEqual([200, 200]);
    expect({
      caller: caller.calls,
      access: access.calls,
      refresh: refresh.calls,
      root: root.calls,
      deep: deep.calls,
    }).toEqual({
      caller: AGENT_CALLER_CALLS,
      access: AGENT_INTROSPECT_CALLS,
      refresh: AGENT_REFRESH_INTROSPECT_CALLS,
      root: AGENT_ROOT_REFRESH_CALLS,
      deep: AGENT_CHILD_REFRESH_CALLS,
    });
  });

  it("ended: the grant ended answers null at auth.caller and { active: false } at introspection", async () => {
    const { h, t } = await rootWorld();
    const rs = await resourceServer(h);
    expect(await h.auth.caller(atResource(t.access_token))).not.toBeNull();
    await ended(h, gidOf(t));
    expect(await h.auth.caller(atResource(t.access_token))).toBeNull();
    expect(await introspected(h, rs, t.access_token)).toEqual({ active: false });
  });

  it("parent ended: the end of the parent makes auth.caller answer null on the child token", async () => {
    const { h, c, t } = await rootWorld();
    const child = await delegated(h, c, t.access_token);
    expect(await h.auth.caller(atResource(child.access_token))).not.toBeNull();
    await ended(h, gidOf(t));
    expect(await h.auth.caller(atResource(child.access_token))).toBeNull();
  });

  it("introspect: a live agent token answers active with gid, purpose, and act equal to the claims", async () => {
    const { h, c, t } = await rootWorld();
    const rs = await resourceServer(h);
    const child = await delegated(h, c, t.access_token, { purpose: "file mail" });
    for (const token of [t.access_token, child.access_token]) {
      const claims = claimsOf(token);
      const body = await introspected(h, rs, token);
      expect(body).toMatchObject({ active: true, client_id: c.id, sub: claims.sub, scope: "read" });
      expect({ gid: body.gid, purpose: body.purpose, act: body.act }).toEqual({
        gid: claims.gid,
        purpose: claims.purpose,
        act: claims.act,
      });
    }
    expect((await introspected(h, rs, child.access_token)).act).toEqual({
      sub: gidOf(child),
      client_id: c.id,
      act: { sub: gidOf(t), client_id: c.id },
    });
  });

  it("introspect plain: a plain access token and a plain refresh token answer no gid, purpose, or act key", async () => {
    const h = world();
    const c = await clientOf(h);
    const rs = await resourceServer(h);
    const u = await userTokens(h, c, (await signedIn(h)).cookie);
    for (const [asker, token] of [
      [rs, u.access_token],
      [c, u.refresh_token ?? ""],
    ] as const) {
      const body = await introspected(h, asker, token);
      expect(body.active).toBe(true);
      expect(Object.keys(body).filter((k) => ["gid", "purpose", "act"].includes(k))).toEqual([]);
    }
  });

  it("CR2: a gid with no grant row answers null, { active: false }, and invalid_grant at a refresh", async () => {
    const { h, c, t } = await rootWorld();
    const rs = await resourceServer(h);
    const rt = t.refresh_token ?? "";
    // A refresh in flight can write a row after the delete of a client's trees (Task 3 concern).
    await h.storage.delete("agentGrant", [{ field: "id", op: "eq", value: gidOf(t) }]);
    expect(await h.auth.caller(atResource(t.access_token))).toBeNull();
    expect(await introspected(h, rs, t.access_token)).toEqual({ active: false });
    expect(await introspected(h, c, rt)).toEqual({ active: false });
    expect(await answer(await h.auth.handle(refreshPost(c, rt)))).toEqual(refused("invalid_grant"));
    expect((await rowOf(h, rt)).usedAt).toBeNull();
  });

  it("CR9: a refresh token of a live grant introspects as a refresh token of today; of an ended grant, inactive", async () => {
    const { h, c, t } = await rootWorld();
    const rt = t.refresh_token ?? "";
    const grant = await grantOf(h, gidOf(t));
    const body = await introspected(h, c, rt);
    expect(body).toMatchObject({
      active: true,
      scope: "read",
      client_id: c.id,
      sub: claimsOf(t.access_token).sub,
      aud: RESOURCE,
      exp: Math.floor(grant.expiresAt.getTime() / 1000),
      token_type: "Bearer",
    });
    expect(Object.keys(body).filter((k) => ["gid", "purpose", "act"].includes(k))).toEqual([]);
    await ended(h, gidOf(t));
    expect(await introspected(h, c, rt)).toEqual({ active: false });
  });

  it("class S: a gid that is not a string, is empty, or names a grant of another user or client answers null", async () => {
    const { h, c, s, t } = await rootWorld();
    const rs = await resourceServer(h);
    const claims = claimsOf(t.access_token);
    const signed = (over: Record<string, unknown>) =>
      signToken(h.config, ACCESS_TOKEN_TYPE, { ...claims, jti: crypto.randomUUID(), ...over });
    // The control: the same claims signed again pass.
    expect(await h.auth.caller(atResource(await signed({})))).toMatchObject({ kind: "oauth" });
    // A grant of user B by client C, and a grant of user A by client D.
    const b = await userTokens(h, c, (await signedIn(h, "bob@example.com")).cookie);
    const ofB = gidOf(await delegated(h, c, b.access_token));
    const d = await clientOf(h, "Other app");
    const ofD = gidOf(await delegated(h, d, (await userTokens(h, d, s.cookie)).access_token));
    const forged = [
      { gid: 42 },
      { gid: "" },
      { gid: null },
      { gid: ofB, act: { sub: ofB, client_id: c.id } },
      { gid: ofD, act: { sub: ofD, client_id: c.id } },
      { purpose: "read all mail" },
      { act: undefined },
      { act: { sub: "ag_other", client_id: c.id } },
      { act: { sub: gidOf(t), client_id: d.id } },
    ];
    for (const over of forged) {
      const token = await signed(over);
      expect({ over, caller: await h.auth.caller(atResource(token)) }).toEqual({
        over,
        caller: null,
      });
      expect({ over, body: await introspected(h, rs, token) }).toEqual({
        over,
        body: { active: false },
      });
    }
  });

  it("T12-R4: a token with purpose or act and no gid answers null, not a plain caller", async () => {
    const { h, u, t } = await rootWorld();
    const rs = await resourceServer(h);
    const claims = claimsOf(t.access_token);
    const signed = (over: Record<string, unknown>) =>
      signToken(h.config, ACCESS_TOKEN_TYPE, { ...claims, jti: crypto.randomUUID(), ...over });
    // The control: a plain user token passes, with no agent.
    expect(await h.auth.caller(atResource(u.access_token))).toMatchObject({
      kind: "oauth",
      agent: null,
    });
    for (const over of [
      { gid: undefined },
      { gid: undefined, act: undefined },
      { gid: undefined, purpose: undefined },
    ]) {
      const token = await signed(over);
      expect({ over, caller: await h.auth.caller(atResource(token)) }).toEqual({
        over,
        caller: null,
      });
      expect({ over, body: await introspected(h, rs, token) }).toEqual({
        over,
        body: { active: false },
      });
    }
  });

  it("M2: a forged aud of another resource, a scope outside the grant, or a bound grant token with no cnf answers null", async () => {
    // Two resources, so the other aud is still one of oauth.resources and the grant row must refuse it.
    const { h, t } = await rootWorld({
      oauth: oauthInput({ resources: [RESOURCE, OTHER_RESOURCE] }),
    });
    const claims = claimsOf(t.access_token);
    const signed = (over: Record<string, unknown>) =>
      signToken(h.config, ACCESS_TOKEN_TYPE, { ...claims, jti: crypto.randomUUID(), ...over });
    const at = (resource: string, token: string) =>
      new Request(`${resource}/tools`, { headers: { authorization: `Bearer ${token}` } });
    // The control: the same claims signed again pass.
    expect(await h.auth.caller(at(RESOURCE, await signed({})))).toMatchObject({ kind: "oauth" });
    expect(
      await h.auth.caller(at(OTHER_RESOURCE, await signed({ aud: OTHER_RESOURCE }))),
    ).toBeNull();
    expect(await h.auth.caller(at(RESOURCE, await signed({ scope: "read write" })))).toBeNull();

    // A grant bound to K, and its token signed again with no cnf: as a Bearer it is no caller.
    const b = world();
    const c = await clientOf(b);
    const rs = await resourceServer(b);
    const u = await userTokens(b, c, (await signedIn(b)).cookie);
    const key = await dpopKey();
    const bound = await delegated(
      b,
      c,
      u.access_token,
      {},
      {
        dpop: await key.proof({
          htu: `${BASE_URL}/auth/oauth/token`,
          iat: Math.floor(b.clock.now().getTime() / 1000),
        }),
      },
    );
    const { cnf, ...rest } = claimsOf(bound.access_token);
    expect(cnf).toEqual({ jkt: key.jkt });
    const bare = await signToken(b.config, ACCESS_TOKEN_TYPE, {
      ...rest,
      jti: crypto.randomUUID(),
    });
    expect(await b.auth.caller(atResource(bare))).toBeNull();
    expect(await introspected(b, rs, bare)).toEqual({ active: false });
  });

  it("agents off: an instance with agents false takes no agent token and refreshes no grant", async () => {
    const { h, c, t } = await rootWorld();
    const off = oauthHandle({
      storage: h.storage,
      clock: h.clock,
      oauth: oauthInput(),
      agents: false,
    });
    expect(await off.auth.caller(atResource(t.access_token))).toBeNull();
    const rt = t.refresh_token ?? "";
    expect(await answer(await off.auth.handle(refreshPost(c, rt)))).toEqual(
      refused("invalid_grant"),
    );
    expect((await rowOf(h, rt)).usedAt).toBeNull();
  });
});

describe("the refresh of an agent grant (plan 14a Task 8, review line 9)", () => {
  it("narrow refresh: a grant of read write refreshed with scope=read keeps gid, purpose, and act", async () => {
    const { h, c, t } = await rootWorld({}, { scope: "read write" });
    const grant = await grantOf(h, gidOf(t));
    h.clock.advance(60_000);
    const r = await tokens(
      await h.auth.handle(refreshPost(c, t.refresh_token ?? "", { scope: "read" })),
    );
    const claims = claimsOf(r.access_token);
    expect(r.scope).toBe("read");
    expect(r.id_token).toBeUndefined();
    const before = claimsOf(t.access_token);
    expect({ gid: claims.gid, purpose: claims.purpose, act: claims.act, sub: claims.sub }).toEqual({
      gid: before.gid,
      purpose: before.purpose,
      act: before.act,
      sub: before.sub,
    });
    expect(claims.client_id).toBe(c.id);
    expect(Number(claims.exp)).toBeLessThanOrEqual(grant.expiresAt.getTime() / 1000);
    expect(Number(claims.exp) - Number(claims.iat)).toBe(300);
    // The new refresh row stays in the grant, with the scopes of the grant.
    const fresh = await rowOf(h, r.refresh_token ?? "");
    expect({ grantId: fresh.grantId, scopes: fresh.scopes }).toEqual({
      grantId: grant.id,
      scopes: ["read", "write"],
    });
    expect(fresh.expiresAt.getTime()).toBeLessThanOrEqual(grant.expiresAt.getTime());
    expect(await h.auth.caller(atResource(r.access_token))).toMatchObject({
      agent: { grantId: grant.id, purpose: "sort mail" },
    });
  });

  it("a child grant refreshes with its nested act", async () => {
    const { h, c, t } = await rootWorld();
    const child = await delegated(h, c, t.access_token);
    const r = await tokens(await h.auth.handle(refreshPost(c, child.refresh_token ?? "")));
    expect(claimsOf(r.access_token).act).toEqual(claimsOf(child.access_token).act);
    expect(claimsOf(r.access_token).gid).toBe(gidOf(child));
  });

  it("wide refresh: scope=read admin on a grant of read answers invalid_scope; the row stays unspent", async () => {
    const { h, c, t } = await rootWorld();
    const rt = t.refresh_token ?? "";
    for (const scope of ["read admin", "write"])
      expect(await answer(await h.auth.handle(refreshPost(c, rt, { scope })))).toEqual(
        refused("invalid_scope"),
      );
    expect((await rowOf(h, rt)).usedAt).toBeNull();
  });

  it("late refresh: the clock past the grant's expiresAt answers invalid_grant; the row stays unspent", async () => {
    const { h, c, t } = await rootWorld({}, { expires_in: "3600" });
    const rt = t.refresh_token ?? "";
    h.clock.advance(HOUR_MS);
    expect(await answer(await h.auth.handle(refreshPost(c, rt)))).toEqual(refused("invalid_grant"));
    expect((await rowOf(h, rt)).usedAt).toBeNull();
  });

  it("ended refresh: the grant ended answers invalid_grant and gives no token", async () => {
    const { h, c, t } = await rootWorld();
    const rt = t.refresh_token ?? "";
    await ended(h, gidOf(t));
    expect(await answer(await h.auth.handle(refreshPost(c, rt)))).toEqual(refused("invalid_grant"));
    expect((await rowOf(h, rt)).usedAt).toBeNull();
  });

  it("refresh row cap: with refreshTtlDays 30 and a grant life of 1 h, the new row ends with the grant", async () => {
    const { h, c, t } = await rootWorld(
      { oauth: oauthInput({ refreshTtlDays: 30 }) },
      { expires_in: "3600" },
    );
    const grant = await grantOf(h, gidOf(t));
    h.clock.advance(58 * 60_000);
    const r = await tokens(await h.auth.handle(refreshPost(c, t.refresh_token ?? "")));
    expect((await rowOf(h, r.refresh_token ?? "")).expiresAt).toEqual(grant.expiresAt);
    // The access token ends with the grant too: 2 minutes left, below the 5 of accessTtlMinutes.
    expect(claimsOf(r.access_token).exp).toBe(grant.expiresAt.getTime() / 1000);
    expect(r.expires_in).toBe(120);
  });

  it("an end of the grant during the refresh: the new row goes, and the answer is invalid_grant", async () => {
    const { h, c, t } = await rootWorld();
    const rt = t.refresh_token ?? "";
    h.meter.after = async (call) => {
      if (call !== "create:oauthToken") return;
      h.meter.after = undefined;
      await ended(h, gidOf(t));
    };
    expect(await answer(await h.auth.handle(refreshPost(c, rt)))).toEqual(refused("invalid_grant"));
    const rows = await h.storage.findMany("oauthToken", [
      { field: "grantId", op: "eq", value: gidOf(t) },
    ]);
    expect(rows.map((r) => r.id)).toEqual([(await rowOf(h, rt)).id]);
  });

  it("reuse: a spent refresh row of a grant presented again answers invalid_grant and gives no token", async () => {
    const { h, c, t } = await rootWorld();
    const rt = t.refresh_token ?? "";
    const r = await tokens(await h.auth.handle(refreshPost(c, rt)));
    expect(await answer(await h.auth.handle(refreshPost(c, rt)))).toEqual(refused("invalid_grant"));
    // The family of the grant ended: the new refresh token gives nothing either.
    expect(await answer(await h.auth.handle(refreshPost(c, r.refresh_token ?? "")))).toEqual(
      refused("invalid_grant"),
    );
  });

  it("the DPoP rule of the grant: a bound grant refreshes only with a proof of its key", async () => {
    const h = world();
    const c = await clientOf(h);
    const u = await userTokens(h, c, (await signedIn(h)).cookie);
    const key = await dpopKey();
    const iat = () => Math.floor(h.clock.now().getTime() / 1000);
    const proof = async () => ({
      dpop: await key.proof({ htu: `${BASE_URL}/auth/oauth/token`, iat: iat() }),
    });
    const t = await delegated(h, c, u.access_token, {}, await proof());
    expect((await grantOf(h, gidOf(t))).dpopJkt).toBe(key.jkt);
    const rt = t.refresh_token ?? "";
    // The refresh row of a confidential client is unbound; the grant still holds the key.
    expect((await rowOf(h, rt)).dpopJkt).toBeNull();
    expect(await answer(await h.auth.handle(refreshPost(c, rt)))).toEqual(
      refused("invalid_dpop_proof"),
    );
    const other = await dpopKey();
    const wrong = await other.proof({ htu: `${BASE_URL}/auth/oauth/token`, iat: iat() });
    expect(await answer(await h.auth.handle(refreshPost(c, rt, {}, { dpop: wrong })))).toEqual(
      refused("invalid_dpop_proof"),
    );
    expect((await rowOf(h, rt)).usedAt).toBeNull();
    const r = await tokens(await h.auth.handle(refreshPost(c, rt, {}, await proof())));
    expect(r.token_type).toBe("DPoP");
    expect(claimsOf(r.access_token).cnf).toEqual({ jkt: key.jkt });
    // CR12: the next refresh of the bound grant again needs the proof of K.
    const next = r.refresh_token ?? "";
    expect(await answer(await h.auth.handle(refreshPost(c, next)))).toEqual(
      refused("invalid_dpop_proof"),
    );
    expect((await rowOf(h, next)).usedAt).toBeNull();
  });

  it("CR12: a bound agent token passes auth.caller only with a proof of its key, and introspects with its cnf", async () => {
    const h = world();
    const c = await clientOf(h);
    const rs = await resourceServer(h);
    const u = await userTokens(h, c, (await signedIn(h)).cookie);
    const key = await dpopKey();
    const iat = () => Math.floor(h.clock.now().getTime() / 1000);
    const t = await delegated(
      h,
      c,
      u.access_token,
      {},
      { dpop: await key.proof({ htu: `${BASE_URL}/auth/oauth/token`, iat: iat() }) },
    );
    const token = t.access_token;
    // As a Bearer, the bound token is no caller (RFC 9449 section 7.2), as each bound token of today.
    expect(await h.auth.caller(atResource(token))).toBeNull();
    const url = `${RESOURCE}/tools`;
    const withProof = new Request(url, {
      headers: {
        authorization: `DPoP ${token}`,
        dpop: await key.proof({ htu: url, htm: "GET", iat: iat(), accessToken: token }),
      },
    });
    expect(await h.auth.caller(withProof)).toMatchObject({
      kind: "oauth",
      dpopJkt: key.jkt,
      agent: { grantId: gidOf(t), purpose: "sort mail" },
    });
    expect(await introspected(h, rs, token)).toMatchObject({
      active: true,
      token_type: "DPoP",
      cnf: { jkt: key.jkt },
      gid: gidOf(t),
    });
  });

  it("M3: a refresh token of a bound grant introspects as DPoP with the cnf of the grant key", async () => {
    const h = world();
    const c = await clientOf(h);
    const u = await userTokens(h, c, (await signedIn(h)).cookie);
    const key = await dpopKey();
    const t = await delegated(
      h,
      c,
      u.access_token,
      {},
      {
        dpop: await key.proof({
          htu: `${BASE_URL}/auth/oauth/token`,
          iat: Math.floor(h.clock.now().getTime() / 1000),
        }),
      },
    );
    const rt = t.refresh_token ?? "";
    // The row of a confidential client is unbound, but each refresh needs a proof of K (CR12).
    expect((await rowOf(h, rt)).dpopJkt).toBeNull();
    expect(await introspected(h, c, rt)).toMatchObject({
      active: true,
      token_type: "DPoP",
      cnf: { jkt: key.jkt },
    });
  });

  it("CR12: an unbound grant refreshed with a proof gives a token bound to that key; the grant row stays unbound", async () => {
    const { h, c, t } = await rootWorld();
    const key = await dpopKey();
    const dpop = await key.proof({
      htu: `${BASE_URL}/auth/oauth/token`,
      iat: Math.floor(h.clock.now().getTime() / 1000),
    });
    const r = await tokens(
      await h.auth.handle(refreshPost(c, t.refresh_token ?? "", {}, { dpop })),
    );
    expect(r.token_type).toBe("DPoP");
    expect(claimsOf(r.access_token).cnf).toEqual({ jkt: key.jkt });
    expect((await grantOf(h, gidOf(t))).dpopJkt).toBeNull();
    // The refresh row of a confidential client stays unbound (RFC 9449 section 5).
    expect((await rowOf(h, r.refresh_token ?? "")).dpopJkt).toBeNull();
  });
});

describe("the revoke of an agent grant by its holder (plan 14a Task 8)", () => {
  it("holder revoke: the refresh token of a grant with one child ends both, by the client, with one agents.end", async () => {
    const { h, c, t } = await rootWorld();
    const child = await delegated(h, c, t.access_token);
    expect(await answer(await h.auth.handle(revokePost(c, t.refresh_token ?? "")))).toEqual({
      status: 200,
      body: {},
    });
    for (const id of [gidOf(t), gidOf(child)])
      expect(await grantOf(h, id)).toMatchObject({
        endedAt: h.clock.now(),
        endReason: "holder",
        endedBy: c.id,
      });
    const ends = (await h.events()).filter((e) => e.name === "agents.end");
    expect(ends.map(({ name, reason, count }) => ({ name, reason, count }))).toEqual([
      { name: "agents.end", reason: "holder", count: 2 },
    ]);
    expect(await h.auth.caller(atResource(child.access_token))).toBeNull();
    expect(await answer(await h.auth.handle(refreshPost(c, child.refresh_token ?? "")))).toEqual(
      refused("invalid_grant"),
    );
  });

  it("R18: a child row that lands after the first end is ended by the second run, and the count holds it", async () => {
    const { h, c, t } = await rootWorld();
    const root = await grantOf(h, gidOf(t));
    const id = agentGrantId(h.clock.now());
    // A delegation that reserved before the first end writes its row after it.
    h.meter.after = async (call) => {
      if (call !== "update:agentGrant") return;
      h.meter.after = undefined;
      await h.storage.create("agentGrant", {
        ...root,
        id,
        parentId: root.id,
        path: childPath(root, id),
        depth: 2,
        endedAt: null,
        endReason: null,
        endedBy: null,
      });
    };
    expect((await answer(await h.auth.handle(revokePost(c, t.refresh_token ?? "")))).status).toBe(
      200,
    );
    expect(await grantOf(h, id)).toMatchObject({ endReason: "holder", endedBy: c.id });
    const ends = (await h.events()).filter((e) => e.name === "agents.end");
    // One event for each committed run: the first run (1) and the second run (1), so a stop
    // after the first keeps its count (plan 14a final review M3).
    expect(ends.map(({ reason, count }) => ({ reason, count }))).toEqual([
      { reason: "holder", count: 1 },
      { reason: "holder", count: 1 },
    ]);
  });

  it("M1: a holder revoke of an expired grant answers 200 {}, ends nothing, and emits no agents.end", async () => {
    const { h, c, t } = await rootWorld({}, { expires_in: "3600" });
    const child = await delegated(h, c, t.access_token);
    // Past the life of both grants, and before the sweep deletes the rows.
    h.clock.advance(HOUR_MS);
    expect(await answer(await h.auth.handle(revokePost(c, t.refresh_token ?? "")))).toEqual({
      status: 200,
      body: {},
    });
    for (const id of [gidOf(t), gidOf(child)])
      expect(await grantOf(h, id)).toMatchObject({ endedAt: null, endReason: null, endedBy: null });
    // The family of the revoked refresh token still goes (P4 of plan 14a).
    expect(
      await h.storage.findOne("oauthToken", [
        { field: "tokenHash", op: "eq", value: await sha256Hex(t.refresh_token ?? "") },
      ]),
    ).toBeNull();
    // As the other ends of core: an end that ends no row emits no agents.end.
    expect((await h.events()).filter((e) => e.name === "agents.end")).toEqual([]);
  });

  it("other revoker: another client answers unauthorized_client and the grant stays live", async () => {
    const { h, t } = await rootWorld();
    const d = await clientOf(h, "Other app");
    expect(await answer(await h.auth.handle(revokePost(d, t.refresh_token ?? "")))).toEqual(
      refused("unauthorized_client"),
    );
    expect((await grantOf(h, gidOf(t))).endedAt).toBeNull();
    expect((await h.events()).filter((e) => e.name === "agents.end")).toEqual([]);
  });
});

// The lists of the base commit 14677a291, measured by this test before the change (plan 14a Task 8).
const PLAIN_CALLER_CALLS = ["findOne:jwk", "findOne:oauthClient", "findOne:user"];
const PLAIN_INTROSPECT_CALLS = [
  // The client auth of the resource server, then resolveAccessToken, then grantStands.
  "findOne:oauthClient",
  "findOne:jwk",
  "findOne:oauthClient",
  "findOne:user",
  "findOne:oauthConsent",
];
const PLAIN_REFRESH_INTROSPECT_CALLS = [
  // The client auth, the row, familyEnded, liveUser, and familyRevoked.
  "findOne:oauthClient",
  "findOne:oauthToken",
  "findOne:verification",
  "findOne:user",
  "findMany:verification",
];
// Fix round 1 (M4): measured on 14677a291 by a scratch copy of this flow, on a detached checkout.
const PLAIN_REVOKE_CALLS = [
  // The client auth, the row, familyEnded, then revokeFamily: the end mark and the delete.
  "findOne:oauthClient",
  "findOne:oauthToken",
  "findOne:verification",
  "create:verification",
  "delete:oauthToken",
];
// The lists of an agent token after this task (plan 14a Task 8).
const AGENT_CALLER_CALLS = [...PLAIN_CALLER_CALLS, "findOne:agentGrant"];
// No consent read: a token with gid skips grantStands.
const AGENT_INTROSPECT_CALLS = [
  "findOne:oauthClient",
  "findOne:jwk",
  "findOne:oauthClient",
  "findOne:user",
  "findOne:agentGrant",
];
const AGENT_REFRESH_INTROSPECT_CALLS = [
  "findOne:oauthClient",
  "findOne:oauthToken",
  "findOne:verification",
  "findOne:agentGrant",
  "findOne:user",
  "findMany:verification",
];
const AGENT_ROOT_REFRESH_CALLS = [
  "findOne:oauthClient",
  "findOne:oauthToken",
  "findOne:verification",
  // The grant before the spend.
  "findOne:agentGrant",
  "findOne:user",
  "findMany:verification",
  "update:oauthToken",
  "findOne:jwk",
  "create:oauthToken",
  // stillGranted: the family, the spent row, and the grant again.
  "findOne:verification",
  "findOne:oauthToken",
  "findOne:agentGrant",
];
// A child also reads the chain of grants above it (actOf).
const AGENT_CHILD_REFRESH_CALLS = [
  ...AGENT_ROOT_REFRESH_CALLS.slice(0, 6),
  "findMany:agentGrant",
  ...AGENT_ROOT_REFRESH_CALLS.slice(6),
];
