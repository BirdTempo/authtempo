import { describe, expect, it } from "vitest";
import { type AuthConfig, ConfigError } from "../src/config.js";
import { RESERVE_TRIES } from "../src/engine/agent-budget.js";
import { ACCESS_TOKEN_URN, EXCHANGE_GRANT } from "../src/engine/oauth-grant-types.js";
import type { OAuthResult } from "../src/engine/oauth-result.js";
import type { TokenAnswer } from "../src/engine/oauth-token.js";
import { sha256Hex } from "../src/primitives/crypto.js";
import { decodeJws } from "../src/primitives/jwk.js";
import { AGENT_CHILDREN_MAX, AGENT_DEPTH_MAX } from "../src/schema.js";
import type { StorageAdapter } from "../src/storage/port.js";
import { BASE_URL, recordCredential } from "./helpers.js";
import {
  authorized,
  basicHeader,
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
import { type DpopKey, dpopKey } from "./support/dpop-key.js";

/**
 * A grant for another client (plan 14a Task 7, rulings R2 and R7, rule D4,
 * spec 6.2 item 6). C is the client of the user's consent. B and D are other
 * clients. K, K2, and K3 are keys that the test makes at run time. The field
 * `dpop_jkt` names the key of the new grant; it is not the authorization
 * request parameter of RFC 9449 section 10 (read 2026-11-27).
 */

const SCOPES = { read: "Read your mail", write: "Change your mail" };
const FULL = ["authorization_code", "refresh_token", EXCHANGE_GRANT];
const TOKEN_URL = `${BASE_URL}/auth/oauth/token`;
/** The redirect of B: another host, so a pairwise B has a sector of its own. */
const OTHER_REDIRECT = "https://agent.example.net/callback";
const WRITE_RE = /^(create|createMany|update|delete|deleteRows|transaction):/;
const CONSENT = "read write delegate offline_access";

type Tokens = TokenAnswer & { issued_token_type?: string };

/** The delegation engine, read at run time, as in agent-delegate.test.ts. */
const engine = () => import("../src/engine/agent-delegate.js");

/** Hooks of the storage wrapper. Each runs on the base storage, so it adds no call of its own. */
interface Hooks {
  afterCreate?: (model: string) => Promise<void>;
  beforeUpdate?: (model: string) => Promise<void>;
  /** Runs after each `findOne`, with its `where`. */
  afterFindOne?: ((model: string, where: unknown) => Promise<void>) | undefined;
  /** Each call of the wrapped storage, as `method:model`, while it is not null. */
  calls: string[] | null;
}

/** The routes and the engine of one config over a wrapped storage. `storage` is the base storage. */
function world(extra: Partial<AuthConfig> = {}) {
  const outer = oauthHandle();
  const base = outer.storage;
  const hooks: Hooks = { calls: null };
  const wrapped = new Proxy(base, {
    get(target, key, receiver) {
      const value = Reflect.get(target, key, receiver) as unknown;
      if (typeof value !== "function") return value;
      return async (...args: unknown[]) => {
        const model = typeof args[0] === "string" ? args[0] : "";
        hooks.calls?.push(`${String(key)}:${model}`);
        if (key === "update") await hooks.beforeUpdate?.(model);
        const out = await (value as (...a: unknown[]) => Promise<unknown>).apply(target, args);
        if (key === "create") await hooks.afterCreate?.(model);
        if (key === "findOne") await hooks.afterFindOne?.(model, args[1]);
        return out;
      };
    },
  }) as StorageAdapter;
  const h = oauthHandle({
    oauth: {
      resources: [RESOURCE, OTHER_RESOURCE],
      scopes: SCOPES,
      registration: { cimd: false, dynamic: true },
    },
    storage: wrapped,
    clock: outer.clock,
    ...extra,
  });
  return { ...h, storage: base, clock: outer.clock, hooks };
}
type World = ReturnType<typeof world>;

/** A client of the test: `auth` is its Basic header, or null for a public client. */
interface Client {
  id: string;
  auth: string | null;
}

async function clientOf(
  h: Handle,
  input: {
    kind?: "public" | "confidential";
    grantTypes?: string[];
    subjectType?: "public" | "pairwise";
    redirect?: string;
  } = {},
): Promise<Client> {
  const clients = h.auth.api.oauth?.clients;
  if (!clients) throw new Error("oauth is off");
  const confidential = input.kind !== "public";
  const made = await clients.create({
    name: confidential ? "Secret app" : "Public app",
    authMethod: confidential ? "client_secret_basic" : "none",
    redirectUris: [input.redirect ?? REDIRECT],
    grantTypes: input.grantTypes ?? FULL,
    subjectType: input.subjectType ?? "public",
  });
  if (!made.ok) throw new Error(made.error);
  if (!confidential) return { id: made.value.client.id, auth: null };
  const secret = made.value.clientSecret;
  if (!secret) throw new Error("create answered no secret");
  return {
    id: made.value.client.id,
    auth: basicHeader(made.value.client.id, recordCredential(secret)),
  };
}

/** A confidential client that may introspect each token of the resource. */
async function resourceServer(h: Handle): Promise<Client> {
  const made = await h.auth.api.oauth?.clients.create({
    name: "Mail server",
    authMethod: "client_secret_basic",
    grantTypes: ["client_credentials"],
    credentialsScopes: ["read"],
    introspect: true,
  });
  if (!made?.ok || !made.value.clientSecret) throw new Error("no resource server");
  const secret = recordCredential(made.value.clientSecret);
  return { id: made.value.client.id, auth: basicHeader(made.value.client.id, secret) };
}

const nowS = (h: Handle) => Math.floor(h.clock.now().getTime() / 1000);
const proofOf = (h: Handle, key: DpopKey) => key.proof({ htu: TOKEN_URL, iat: nowS(h) });

/** A token request of `c`: a public client names itself with `client_id`, a confidential one with Basic. */
function request(c: Client, body: Record<string, string>, proof: string | null = null): Request {
  return tokenPost(c.auth === null ? { ...body, client_id: c.id } : body, {
    ...(c.auth !== null ? { authorization: c.auth } : {}),
    ...(proof !== null ? { dpop: proof } : {}),
  });
}

async function tokens(res: Response): Promise<Tokens> {
  if (res.status !== 200) throw new Error(`token answered ${res.status}: ${await res.text()}`);
  const t = (await res.json()) as Tokens;
  recordCredential(t.access_token);
  if (t.refresh_token) recordCredential(t.refresh_token);
  return t;
}

/** The user tokens of `c` for `scope`, through the authorize step and the code exchange. */
async function userTokens(
  h: Handle,
  c: Client,
  cookie: string,
  scope = CONSENT,
  key: DpopKey | null = null,
): Promise<Tokens> {
  const p = await pkce();
  const { code } = await authorized(h, cookie, { clientId: c.id, challenge: p.challenge, scope });
  const body = {
    grant_type: "authorization_code",
    code,
    code_verifier: p.verifier,
    redirect_uri: REDIRECT,
    resource: RESOURCE,
  };
  return tokens(await h.auth.handle(request(c, body, key ? await proofOf(h, key) : null)));
}

/** The fields of a delegation; a null value leaves the field out. */
function fields(
  subject: string,
  extra: Record<string, string | null> = {},
): Record<string, string> {
  const all: Record<string, string | null> = {
    grant_type: EXCHANGE_GRANT,
    subject_token: subject,
    subject_token_type: ACCESS_TOKEN_URN,
    scope: "read",
    purpose: "sort mail",
    agent_name: "sorter",
    ...extra,
  };
  return Object.fromEntries(
    Object.entries(all).filter((e): e is [string, string] => e[1] !== null),
  );
}

const ask = (
  c: Client,
  subject: string,
  extra: Record<string, string | null> = {},
  proof: string | null = null,
) => request(c, fields(subject, extra), proof);

/** A delegation of a confidential client through the engine, past the route limiter. */
async function direct(
  h: Handle,
  c: Client,
  subject: string,
  extra: Record<string, string | null> = {},
): Promise<OAuthResult<Tokens>> {
  const row = await h.config.storage.findOne("oauthClient", [
    { field: "id", op: "eq", value: c.id },
  ]);
  if (!row) throw new Error("no client");
  const { delegate } = await engine();
  return delegate(h.config, {
    client: { client: row, method: "client_secret_basic", confidential: true },
    form: new URLSearchParams(fields(subject, extra)),
    dpop: null,
  });
}

const claimsOf = (jwt: string) => decodeJws(jwt)?.payload as Record<string, unknown>;
const gidOf = (t: Tokens) => String(claimsOf(t.access_token).gid);
const grants = (h: { storage: StorageAdapter }) => h.storage.findMany("agentGrant", []);
async function grantOf(h: { storage: StorageAdapter }, id: string) {
  const row = await h.storage.findOne("agentGrant", [{ field: "id", op: "eq", value: id }]);
  if (!row) throw new Error(`no grant ${id}`);
  return row;
}
async function rowOf(h: { storage: StorageAdapter }, rt: string | undefined) {
  if (!rt) throw new Error("no refresh token");
  const row = await h.storage.findOne("oauthToken", [
    { field: "tokenHash", op: "eq", value: await sha256Hex(rt) },
  ]);
  if (!row) throw new Error("no refresh row");
  return row;
}
const answer = async (res: Response) => ({
  status: res.status,
  body: (await res.json()) as Record<string, unknown>,
});
const refused = (error: string) => ({ status: 400, body: { error } });

/** The request answers `error` and makes no write but the spend of a proof at the route. */
async function refusedClean(h: World, req: Request, error: string) {
  h.hooks.calls = [];
  const res = await h.auth.handle(req);
  const calls = h.hooks.calls;
  h.hooks.calls = null;
  expect(await answer(res)).toEqual(refused(error));
  expect(calls.filter((c) => WRITE_RE.test(c) && c !== "create:verification")).toEqual([]);
}

/** C, a confidential client of the consent; B, a public client; a user; and U, a user token of `scope`. */
async function otherWorld(
  extra: Partial<AuthConfig> = {},
  scope = CONSENT,
  b: Parameters<typeof clientOf>[1] = { kind: "public" },
) {
  const h = world(extra);
  const c = await clientOf(h);
  const other = await clientOf(h, { redirect: OTHER_REDIRECT, ...b });
  const s = await signedIn(h);
  const u = await userTokens(h, c, s.cookie, scope);
  const k = await dpopKey();
  return { h, c, b: other, s, u, k };
}

/** A root grant of C for B, bound to `k`, of `scope`. */
async function forB(
  w: Awaited<ReturnType<typeof otherWorld>>,
  scope = "read",
  extra: Record<string, string> = {},
) {
  return tokens(
    await w.h.auth.handle(
      ask(w.c, w.u.access_token, { target_client_id: w.b.id, dpop_jkt: w.k.jkt, scope, ...extra }),
    ),
  );
}

const refreshOf = (rt: string | undefined) => ({
  grant_type: "refresh_token",
  refresh_token: rt ?? "",
});

describe("a grant for another client (plan 14a Task 7)", () => {
  it("other client: C gives B a grant bound to K; the row, the token, and the refresh row are B's", async () => {
    const w = await otherWorld();
    const t = await forB(w);
    expect(t).toMatchObject({
      issued_token_type: ACCESS_TOKEN_URN,
      token_type: "DPoP",
      scope: "read",
    });
    const row = await grantOf(w.h, gidOf(t));
    expect(row).toMatchObject({
      clientId: w.b.id,
      rootClientId: w.c.id,
      parentId: null,
      depth: 1,
      dpopJkt: w.k.jkt,
      scopes: ["read"],
      userId: w.s.user.id,
    });
    const claims = claimsOf(t.access_token);
    expect(claims).toMatchObject({
      client_id: w.b.id,
      sub: w.s.user.id,
      cnf: { jkt: w.k.jkt },
      gid: row.id,
      act: { sub: row.id, client_id: w.b.id },
    });
    // A grant below the user grant has no nested act, so the id of C is in no claim.
    expect((claims.act as Record<string, unknown>).act).toBeUndefined();
    expect(JSON.stringify(claims)).not.toContain(w.c.id);
    // B is public, so its refresh row binds to K (RFC 9449 section 5).
    expect(await rowOf(w.h, t.refresh_token)).toMatchObject({
      clientId: w.b.id,
      grantId: row.id,
      dpopJkt: w.k.jkt,
      userId: w.s.user.id,
      usedAt: null,
    });
    expect((await grantOf(w.h, row.id)).children).toBe(0);
  });

  it("readers: B's token is B's at introspection and at auth.caller with a proof of K", async () => {
    // One resource: with no introspection map, the resource server then sees it.
    const w = await otherWorld({
      oauth: {
        resources: [RESOURCE],
        scopes: SCOPES,
        registration: { cimd: false, dynamic: true },
      },
    });
    const rs = await resourceServer(w.h);
    const t = await forB(w);
    const token = t.access_token;
    const introspect = new Request(`${BASE_URL}/auth/oauth/introspect`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        authorization: rs.auth ?? "",
      },
      body: new URLSearchParams({ token }).toString(),
    });
    expect((await answer(await w.h.auth.handle(introspect))).body).toMatchObject({
      active: true,
      client_id: w.b.id,
      sub: w.s.user.id,
      token_type: "DPoP",
      cnf: { jkt: w.k.jkt },
      gid: gidOf(t),
      act: { sub: gidOf(t), client_id: w.b.id },
    });
    const url = `${RESOURCE}/tools`;
    const atResource = new Request(url, {
      headers: {
        authorization: `DPoP ${token}`,
        dpop: await w.k.proof({ htu: url, htm: "GET", iat: nowS(w.h), accessToken: token }),
      },
    });
    expect(await w.h.auth.caller(atResource)).toMatchObject({
      kind: "oauth",
      clientId: w.b.id,
      dpopJkt: w.k.jkt,
      scopes: ["read"],
      agent: { grantId: gidOf(t), purpose: "sort mail" },
    });
  });

  it("B refreshes with its own auth and a proof of K; C, no proof, and a proof of K2 each fail and leave the row unspent", async () => {
    const w = await otherWorld();
    const t = await forB(w);
    const k2 = await dpopKey();
    const unspent = async () => expect((await rowOf(w.h, t.refresh_token)).usedAt).toBeNull();
    // C presents B's refresh token with C's own auth.
    expect(await answer(await w.h.auth.handle(request(w.c, refreshOf(t.refresh_token))))).toEqual(
      refused("invalid_grant"),
    );
    await unspent();
    expect(await answer(await w.h.auth.handle(request(w.b, refreshOf(t.refresh_token))))).toEqual(
      refused("invalid_dpop_proof"),
    );
    await unspent();
    expect(
      await answer(
        await w.h.auth.handle(request(w.b, refreshOf(t.refresh_token), await proofOf(w.h, k2))),
      ),
    ).toEqual(refused("invalid_dpop_proof"));
    await unspent();
    const next = await tokens(
      await w.h.auth.handle(request(w.b, refreshOf(t.refresh_token), await proofOf(w.h, w.k))),
    );
    expect(next.token_type).toBe("DPoP");
    expect(claimsOf(next.access_token)).toMatchObject({
      client_id: w.b.id,
      sub: w.s.user.id,
      cnf: { jkt: w.k.jkt },
      gid: gidOf(t),
      act: { sub: gidOf(t), client_id: w.b.id },
    });
    expect(await rowOf(w.h, next.refresh_token)).toMatchObject({
      clientId: w.b.id,
      dpopJkt: w.k.jkt,
    });
  });

  it("B confidential: its refresh row is unbound, and each refresh still needs a proof of K", async () => {
    const w = await otherWorld({}, CONSENT, { kind: "confidential" });
    const t = await forB(w);
    expect(await rowOf(w.h, t.refresh_token)).toMatchObject({ clientId: w.b.id, dpopJkt: null });
    expect(await answer(await w.h.auth.handle(request(w.b, refreshOf(t.refresh_token))))).toEqual(
      refused("invalid_dpop_proof"),
    );
    const next = await tokens(
      await w.h.auth.handle(request(w.b, refreshOf(t.refresh_token), await proofOf(w.h, w.k))),
    );
    expect(claimsOf(next.access_token)).toMatchObject({ client_id: w.b.id, cnf: { jkt: w.k.jkt } });
  });

  it("B delegates: a child of B's grant has clientId B and rootClientId C, with the nested act", async () => {
    const w = await otherWorld();
    const t = await forB(w);
    const child = await tokens(
      await w.h.auth.handle(ask(w.b, t.access_token, {}, await proofOf(w.h, w.k))),
    );
    const row = await grantOf(w.h, gidOf(child));
    expect(row).toMatchObject({
      clientId: w.b.id,
      rootClientId: w.c.id,
      parentId: gidOf(t),
      depth: 2,
      dpopJkt: w.k.jkt,
    });
    expect(claimsOf(child.access_token)).toMatchObject({
      client_id: w.b.id,
      act: { sub: row.id, client_id: w.b.id, act: { sub: gidOf(t), client_id: w.b.id } },
    });
    // The root had a refresh family, and B refreshes: the child gets its own refresh token.
    expect(await rowOf(w.h, child.refresh_token)).toMatchObject({
      clientId: w.b.id,
      grantId: row.id,
    });
    expect((await grantOf(w.h, gidOf(t))).children).toBe(1);
  });

  it("B with delegate gives on to a third client D; B without it cannot", async () => {
    const w = await otherWorld();
    const d = await clientOf(w.h, { kind: "public" });
    const k3 = await dpopKey();
    const withIt = await forB(w, "read delegate");
    expect(withIt.scope).toBe("read delegate");
    const toD = await tokens(
      await w.h.auth.handle(
        ask(
          w.b,
          withIt.access_token,
          { target_client_id: d.id, dpop_jkt: k3.jkt },
          await proofOf(w.h, w.k),
        ),
      ),
    );
    const row = await grantOf(w.h, gidOf(toD));
    expect(row).toMatchObject({
      clientId: d.id,
      rootClientId: w.c.id,
      parentId: gidOf(withIt),
      depth: 2,
      dpopJkt: k3.jkt,
      scopes: ["read"],
    });
    expect(claimsOf(toD.access_token)).toMatchObject({
      client_id: d.id,
      cnf: { jkt: k3.jkt },
      act: { sub: row.id, client_id: d.id, act: { sub: gidOf(withIt), client_id: w.b.id } },
    });
    expect(await rowOf(w.h, toD.refresh_token)).toMatchObject({ clientId: d.id, dpopJkt: k3.jkt });

    const without = await forB(w, "read");
    await refusedClean(
      w.h,
      ask(
        w.b,
        without.access_token,
        { target_client_id: d.id, dpop_jkt: k3.jkt },
        await proofOf(w.h, w.k),
      ),
      "invalid_scope",
    );
    expect((await grantOf(w.h, gidOf(without))).children).toBe(0);
    expect(await grants(w.h)).toHaveLength(3);
  });

  it("no consent: a consent of read only answers invalid_scope and writes nothing", async () => {
    const w = await otherWorld({}, "read offline_access");
    await refusedClean(
      w.h,
      ask(w.c, w.u.access_token, { target_client_id: w.b.id, dpop_jkt: w.k.jkt }),
      "invalid_scope",
    );
    expect(await grants(w.h)).toEqual([]);
  });

  it("subject lacks it: the consent holds delegate and the subject token does not: invalid_scope", async () => {
    const w = await otherWorld();
    // The same consent covers this second token, which asks no delegate.
    const narrow = await userTokens(w.h, w.c, w.s.cookie, "read offline_access");
    expect(narrow.scope).toBe("read offline_access");
    await refusedClean(
      w.h,
      ask(w.c, narrow.access_token, { target_client_id: w.b.id, dpop_jkt: w.k.jkt }),
      "invalid_scope",
    );
    // A root grant of C with no delegate gives no child to B either.
    const root = await tokens(await w.h.auth.handle(ask(w.c, w.u.access_token, { scope: "read" })));
    await refusedClean(
      w.h,
      ask(w.c, root.access_token, { target_client_id: w.b.id, dpop_jkt: w.k.jkt }),
      "invalid_scope",
    );
    expect(await grants(w.h)).toHaveLength(1);
  });

  it("consent revoked: a child for B below a root of C writes no row after the user revokes C", async () => {
    const w = await otherWorld();
    const root = await tokens(
      await w.h.auth.handle(ask(w.c, w.u.access_token, { scope: "read delegate" })),
    );
    const revoked = await w.h.auth.api.oauth?.revoke({ userId: w.s.user.id, clientId: w.c.id });
    expect(revoked?.ok).toBe(true);
    const res = await answer(
      await w.h.auth.handle(
        ask(w.c, root.access_token, { target_client_id: w.b.id, dpop_jkt: w.k.jkt }),
      ),
    );
    // The revoke ends the tree (Task 10), so the subject token of the root no
    // longer resolves, and the subject check refuses first: invalid_request.
    // The consent read of `holderOf` (invalid_scope) never runs.
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("invalid_request");
    expect(await grants(w.h)).toHaveLength(1);
  });

  it("no key: target_client_id without dpop_jkt answers invalid_request (R2)", async () => {
    const w = await otherWorld();
    await refusedClean(
      w.h,
      ask(w.c, w.u.access_token, { target_client_id: w.b.id }),
      "invalid_request",
    );
    expect(await grants(w.h)).toEqual([]);
  });

  it("bad key: abc, empty, 42 and 44 characters, and a character outside base64url each answer invalid_request", async () => {
    const w = await otherWorld();
    for (const jkt of ["abc", "", "a".repeat(42), "a".repeat(44), `${"a".repeat(42)}+`])
      for (const target of [w.b.id, null])
        await refusedClean(
          w.h,
          ask(w.c, w.u.access_token, { target_client_id: target, dpop_jkt: jkt }),
          "invalid_request",
        );
    expect(await grants(w.h)).toEqual([]);
  });

  it("unknown client, an empty id, the caller's own id, and a field two times each answer invalid_request", async () => {
    const w = await otherWorld();
    for (const target of ["cl_unknown", "", w.c.id])
      await refusedClean(
        w.h,
        ask(w.c, w.u.access_token, { target_client_id: target, dpop_jkt: w.k.jkt }),
        "invalid_request",
      );
    const twice = new URLSearchParams(fields(w.u.access_token, { dpop_jkt: w.k.jkt }));
    twice.append("target_client_id", w.b.id);
    twice.append("target_client_id", w.b.id);
    const jktTwice = new URLSearchParams(fields(w.u.access_token, { target_client_id: w.b.id }));
    jktTwice.append("dpop_jkt", w.k.jkt);
    jktTwice.append("dpop_jkt", w.k.jkt);
    for (const form of [twice, jktTwice])
      await refusedClean(
        w.h,
        new Request(TOKEN_URL, {
          method: "POST",
          headers: {
            "content-type": "application/x-www-form-urlencoded",
            authorization: w.c.auth ?? "",
          },
          body: form.toString(),
        }),
        "invalid_request",
      );
    expect(await grants(w.h)).toEqual([]);
  });

  it("key alone: dpop_jkt binds a grant of the same client to K, and a consent with no delegate serves it (CR5)", async () => {
    const w = await otherWorld({}, "read offline_access");
    const t = await tokens(
      await w.h.auth.handle(ask(w.c, w.u.access_token, { dpop_jkt: w.k.jkt })),
    );
    expect(t.token_type).toBe("DPoP");
    expect(await grantOf(w.h, gidOf(t))).toMatchObject({
      clientId: w.c.id,
      rootClientId: w.c.id,
      dpopJkt: w.k.jkt,
    });
    expect(claimsOf(t.access_token)).toMatchObject({ client_id: w.c.id, cnf: { jkt: w.k.jkt } });
    // A child of the same client with no key field: no delegate in the consent, and 200.
    const plain = await tokens(await w.h.auth.handle(ask(w.c, w.u.access_token)));
    expect(await grantOf(w.h, gidOf(plain))).toMatchObject({ clientId: w.c.id, dpopJkt: null });
  });

  it("CR13: a dpop_jkt other than the proof's key binds the grant to dpop_jkt; the caller still proves its own key (D1 to D3)", async () => {
    const h = world();
    const p = await clientOf(h, { kind: "public" });
    const b = await clientOf(h, { kind: "public", redirect: OTHER_REDIRECT });
    const s = await signedIn(h);
    const own = await dpopKey();
    const k = await dpopKey();
    const bound = await userTokens(h, p, s.cookie, CONSENT, own);
    const t = await tokens(
      await h.auth.handle(
        ask(
          p,
          bound.access_token,
          { target_client_id: b.id, dpop_jkt: k.jkt },
          await proofOf(h, own),
        ),
      ),
    );
    expect(await grantOf(h, gidOf(t))).toMatchObject({ clientId: b.id, dpopJkt: k.jkt });
    expect(claimsOf(t.access_token)).toMatchObject({ cnf: { jkt: k.jkt } });
    // D1: dpop_jkt is no proof. A bound subject with no proof of its key fails.
    await refusedClean(
      h,
      ask(p, bound.access_token, { target_client_id: b.id, dpop_jkt: k.jkt }),
      "invalid_dpop_proof",
    );
    // D1: a proof of the named key is not a proof of the subject's key.
    await refusedClean(
      h,
      ask(p, bound.access_token, { target_client_id: b.id, dpop_jkt: k.jkt }, await proofOf(h, k)),
      "invalid_dpop_proof",
    );
    // D2 (R5): a public client with a bearer subject token fails, also with dpop_jkt.
    const bearer = await userTokens(h, p, s.cookie, CONSENT);
    await refusedClean(
      h,
      ask(p, bearer.access_token, { target_client_id: b.id, dpop_jkt: k.jkt }),
      "invalid_dpop_proof",
    );
    expect(await grants(h)).toHaveLength(1);
  });

  it("D3: with agents.dpop required, a grant for B with no proof fails, and one with a proof of C's key binds to dpop_jkt", async () => {
    const w = await otherWorld({ agents: { dpop: "required" } });
    await refusedClean(
      w.h,
      ask(w.c, w.u.access_token, { target_client_id: w.b.id, dpop_jkt: w.k.jkt }),
      "invalid_dpop_proof",
    );
    const own = await dpopKey();
    const t = await tokens(
      await w.h.auth.handle(
        ask(
          w.c,
          w.u.access_token,
          { target_client_id: w.b.id, dpop_jkt: w.k.jkt },
          await proofOf(w.h, own),
        ),
      ),
    );
    expect(await grantOf(w.h, gidOf(t))).toMatchObject({ clientId: w.b.id, dpopJkt: w.k.jkt });
  });

  it("pairwise (review line 12): sub of B's token is the pairwise subject of B, never of C, and no claim or answer field holds the user id", async () => {
    const w = await otherWorld({}, CONSENT, {
      kind: "public",
      subjectType: "pairwise",
      redirect: OTHER_REDIRECT,
    });
    const userId = w.s.user.id;
    const t = await forB(w);
    const sub = String(claimsOf(t.access_token).sub);
    const subjects = await w.h.storage.findMany("oauthSubject", [
      { field: "userId", op: "eq", value: userId },
    ]);
    expect(subjects.map((r) => r.subject)).toEqual([sub]);
    expect(sub).not.toBe(userId);
    expect(JSON.stringify(claimsOf(t.access_token))).not.toContain(userId);
    expect(JSON.stringify(t)).not.toContain(userId);
    // A refresh of B keeps the subject of B.
    const next = await tokens(
      await w.h.auth.handle(request(w.b, refreshOf(t.refresh_token), await proofOf(w.h, w.k))),
    );
    expect(claimsOf(next.access_token).sub).toBe(sub);
    expect(JSON.stringify(claimsOf(next.access_token))).not.toContain(userId);
  });

  it("pairwise C and pairwise B: each token holds the subject of its own client's sector", async () => {
    const h = world();
    const c = await clientOf(h, { subjectType: "pairwise" });
    const b = await clientOf(h, {
      kind: "public",
      subjectType: "pairwise",
      redirect: OTHER_REDIRECT,
    });
    const s = await signedIn(h);
    const u = await userTokens(h, c, s.cookie);
    const k = await dpopKey();
    const ofC = String(claimsOf(u.access_token).sub);
    const t = await tokens(
      await h.auth.handle(ask(c, u.access_token, { target_client_id: b.id, dpop_jkt: k.jkt })),
    );
    const ofB = String(claimsOf(t.access_token).sub);
    const subjects = (
      await h.storage.findMany("oauthSubject", [{ field: "userId", op: "eq", value: s.user.id }])
    ).map((r) => r.subject);
    expect(subjects.sort()).toEqual([ofB, ofC].sort());
    expect(ofB).not.toBe(ofC);
    for (const value of [ofB, JSON.stringify(claimsOf(t.access_token))]) {
      expect(value).not.toContain(s.user.id);
      expect(value).not.toContain(ofC);
    }
  });

  it("refresh rule: B with no refresh grant gets no refresh token, and a root of the short life gives B none", async () => {
    const w = await otherWorld({}, CONSENT, { kind: "public", grantTypes: ["authorization_code"] });
    const t = await forB(w, "read offline_access");
    expect(t.refresh_token).toBeUndefined();
    expect(t.scope).toBe("read");
    const rows = await w.h.storage.findMany("oauthToken", [
      { field: "grantId", op: "eq", value: gidOf(t) },
    ]);
    expect(rows).toEqual([]);

    // A user token with no offline_access: the root lives the rest of the subject token (R21).
    const v = await otherWorld({}, "read delegate");
    const short = await forB(v);
    expect(short.refresh_token).toBeUndefined();
    const row = await grantOf(v.h, gidOf(short));
    expect(row.expiresAt.getTime()).toBeLessThanOrEqual(
      Number(claimsOf(v.u.access_token).exp) * 1000,
    );
  });

  it("caps (review line 5): child 21 and the depth cap hold for a grant to another client", async () => {
    const w = await otherWorld();
    const root = await tokens(
      await w.h.auth.handle(ask(w.c, w.u.access_token, { scope: "read delegate" })),
    );
    for (let i = 0; i < AGENT_CHILDREN_MAX; i++) {
      const r = await direct(w.h, w.c, root.access_token);
      if (!r.ok) throw new Error(r.error);
    }
    expect((await grantOf(w.h, gidOf(root))).children).toBe(AGENT_CHILDREN_MAX);
    w.h.hooks.calls = [];
    const r = await direct(w.h, w.c, root.access_token, {
      target_client_id: w.b.id,
      dpop_jkt: w.k.jkt,
    });
    const calls = w.h.hooks.calls;
    w.h.hooks.calls = null;
    expect(r).toMatchObject({ ok: false, error: "invalid_request" });
    // The cap refuses before the reserve: no read of the root's refresh family and no write.
    expect(calls.filter((c) => c === "findOne:oauthToken" || WRITE_RE.test(c))).toEqual([]);
    expect(await grants(w.h)).toHaveLength(AGENT_CHILDREN_MAX + 1);

    const v = await otherWorld({ agents: { maxDepth: 1 } });
    const top = await forB(v, "read delegate");
    const d = await clientOf(v.h, { kind: "public" });
    await refusedClean(
      v.h,
      ask(
        v.b,
        top.access_token,
        { target_client_id: d.id, dpop_jkt: v.k.jkt },
        await proofOf(v.h, v.k),
      ),
      "invalid_request",
    );
    expect(await grants(v.h)).toHaveLength(1);
  });

  it("root 101 for B (fix round 1, M2): the live roots count by the root client C, also the roots of B", async () => {
    const w = await otherWorld();
    // 100 live roots under the consent of C: half for C, half for B.
    for (let i = 0; i < 100; i++) {
      const r = await direct(
        w.h,
        w.c,
        w.u.access_token,
        i % 2 === 0 ? {} : { target_client_id: w.b.id, dpop_jkt: w.k.jkt },
      );
      if (!r.ok) throw new Error(r.error);
    }
    w.h.hooks.calls = [];
    const r = await direct(w.h, w.c, w.u.access_token, {
      target_client_id: w.b.id,
      dpop_jkt: w.k.jkt,
    });
    const calls = w.h.hooks.calls;
    w.h.hooks.calls = null;
    expect(r).toMatchObject({ ok: false, error: "invalid_request" });
    // The cap refuses before the insert: no write. The check after the insert is a second guard.
    expect(calls.filter((c) => WRITE_RE.test(c))).toEqual([]);
    expect(await grants(w.h)).toHaveLength(100);
  });

  it("B deleted after holderOf read it (fix round 1, M1): a root and a child for B leave no grant row and no refresh row", async () => {
    for (const below of [false, true]) {
      const w = await otherWorld();
      const subject = below
        ? (
            await tokens(
              await w.h.auth.handle(ask(w.c, w.u.access_token, { scope: "read delegate" })),
            )
          ).access_token
        : w.u.access_token;
      const before = await grants(w.h);
      // A delete of B that commits right after the read of B in holderOf, before the insert.
      let fired = false;
      w.h.hooks.afterFindOne = async (model, where) => {
        if (fired || model !== "oauthClient" || !JSON.stringify(where).includes(w.b.id)) return;
        fired = true;
        const gone = await w.h.auth.api.oauth?.clients.delete({ clientId: w.b.id });
        expect(gone?.ok).toBe(true);
      };
      const res = await answer(
        await w.h.auth.handle(ask(w.c, subject, { target_client_id: w.b.id, dpop_jkt: w.k.jkt })),
      );
      w.h.hooks.afterFindOne = undefined;
      expect({ below, fired }).toEqual({ below, fired: true });
      expect({ below, res }).toEqual({ below, res: refused("invalid_request") });
      // No new row. A parent still counts the child of its reserve: `children` never goes down.
      const ids = (rows: { id: string }[]) => rows.map((r) => r.id).sort();
      expect(ids(await grants(w.h))).toEqual(ids(before));
      expect(
        await w.h.storage.findMany("oauthToken", [{ field: "clientId", op: "eq", value: w.b.id }]),
      ).toEqual([]);
    }
  });
});

describe("the built-in scope delegate (plan 14a Task 7)", () => {
  const OWN = { ...SCOPES, delegate: "Hand work to a helper" };
  /** The handle of `oauth.scopes` = `scopes`, with `agents` as `extra` gives it. */
  const handle = (extra: Partial<AuthConfig> = {}, scopes: Record<string, string> = SCOPES) =>
    oauthHandle({
      oauth: { resources: [RESOURCE], scopes, registration: { cimd: false } },
      ...extra,
    });

  it("scopes: delegate is in oauth.scopes with its consent text while agents is on; agents false leaves it out", () => {
    expect(handle().config.oauth?.scopes.get("delegate")).toBe(
      "Give a part of this access to another app",
    );
    expect(handle({ agents: false }).config.oauth?.scopes.has("delegate")).toBe(false);
  });

  it("app scope: oauth.scopes.delegate throws a ConfigError while agents is on; with agents false it passes", () => {
    const make = () => handle({}, OWN);
    expect(make).toThrow(ConfigError);
    expect(make).toThrow("oauth.scopes.delegate is built in");
    expect(handle({ agents: false }, OWN).config.oauth?.scopes.get("delegate")).toBe(
      "Hand work to a helper",
    );
  });

  it("client scope: credentialsScopes delegate answers invalid_client_metadata; an app scope of that name passes with agents false", async () => {
    const client = {
      authMethod: "client_secret_basic" as const,
      grantTypes: ["client_credentials"],
      credentialsScopes: ["delegate"],
    };
    expect(await handle().auth.api.oauth?.clients.create(client)).toMatchObject({
      ok: false,
      error: "invalid_client_metadata",
    });
    const off = handle({ agents: false }, OWN);
    const made = await off.auth.api.oauth?.clients.create(client);
    expect(made?.ok).toBe(true);
    if (made?.ok) recordCredential(made.value.clientSecret ?? "");
  });

  it("stored client scope (fix round 1, M4): a client of delegate from agents false gets no delegate from client_credentials once agents is on", async () => {
    const off = handle({ agents: false }, OWN);
    const made = await off.auth.api.oauth?.clients.create({
      authMethod: "client_secret_basic",
      grantTypes: ["client_credentials"],
      credentialsScopes: ["read", "delegate"],
    });
    if (!made?.ok || !made.value.clientSecret) throw new Error("no client");
    const auth = basicHeader(made.value.client.id, recordCredential(made.value.clientSecret));
    // The same storage, now with agents on and no app scope delegate.
    const on = handle({ storage: off.config.storage, clock: off.clock });
    const grant = (scope: string | null) =>
      on.auth.handle(
        tokenPost(
          {
            grant_type: "client_credentials",
            resource: RESOURCE,
            ...(scope !== null ? { scope } : {}),
          },
          { authorization: auth },
        ),
      );
    const all = await grant(null);
    expect(all.status).toBe(200);
    const body = (await all.json()) as { access_token: string; scope: string };
    recordCredential(body.access_token);
    expect(body.scope).toBe("read");
    expect(claimsOf(body.access_token).scope).toBe("read");
    expect(await answer(await grant("delegate"))).toEqual(refused("invalid_scope"));
  });
});

describe("the storage calls of a grant for another client (ruling T5-R1)", () => {
  /**
   * The deepest child: maxDepth at its top, a subject at maxDepth minus 1, a
   * pairwise private_key_jwt caller that writes lastSeenAt, a DPoP proof, a
   * pairwise target B with no subject row yet, and RESERVE_TRIES - 1 lost
   * tries. `afterInsert` runs after the insert of the grant row. Answers the
   * response, each storage call, and the count of lost tries.
   */
  async function worstOther(
    afterInsert: (w: { h: World; b: Client; parentId: string }) => Promise<void>,
  ) {
    const h = world({ agents: { maxDepth: AGENT_DEPTH_MAX } });
    const { u, step } = await keyClientWorld(h);
    const b = await clientOf(h, {
      kind: "public",
      subjectType: "pairwise",
      redirect: OTHER_REDIRECT,
    });
    const k = await dpopKey();
    let child = await tokens(await step(u.access_token, '{"units":1000}'));
    for (let depth = 2; depth < AGENT_DEPTH_MAX; depth++)
      child = await tokens(await step(child.access_token, `{"units":${1000 - depth * 100}}`));
    const parentId = gidOf(child);
    expect((await grantOf(h, parentId)).depth).toBe(AGENT_DEPTH_MAX - 1);
    let lost = 0;
    h.hooks.beforeUpdate = async (model) => {
      if (model !== "agentGrant" || lost >= RESERVE_TRIES - 1) return;
      lost++;
      const now = await grantOf(h, parentId);
      await h.storage.update("agentGrant", [{ field: "id", op: "eq", value: parentId }], {
        unitsLeft: (now.unitsLeft ?? 0) - 1,
      });
    };
    h.hooks.afterCreate = async (model) => {
      if (model === "agentGrant") await afterInsert({ h, b, parentId });
    };
    h.hooks.calls = [];
    const res = await step(child.access_token, '{"units":1}', {
      target_client_id: b.id,
      dpop_jkt: k.jkt,
    });
    const calls = h.hooks.calls;
    h.hooks.calls = null;
    return { h, b, parentId, res, calls, lost };
  }

  /** The calls before the insert of the worst delegation: 14, then the reserve of RESERVE_TRIES tries. */
  const BEFORE_INSERT = () => [
    // The client auth of private_key_jwt: the client, its lastSeenAt, and the jti of the assertion.
    "findOne:oauthClient",
    "update:oauthClient",
    "create:verification",
    // The jti of the DPoP proof, spent at the route.
    "create:verification",
    // resolveAccessToken: the key, the pairwise subject of C, the user, and the grant of the token.
    "findOne:jwk",
    "findOne:oauthSubject",
    "findOne:user",
    "findOne:agentGrant",
    // revokedFor at the parent's start.
    "findMany:verification",
    // Task 7: the client B and the consent of the user and C for delegate.
    "findOne:oauthClient",
    "findOne:oauthConsent",
    // The refresh family of the root (R21).
    "findOne:oauthToken",
    // Task 7: the pairwise subject of B, new.
    "findOne:oauthSubject",
    "create:oauthSubject",
    // RESERVE_TRIES - 1 lost tries (an update and a read again each), then a try that wins.
    ...Array.from({ length: RESERVE_TRIES - 1 }, () => [
      "update:agentGrant",
      "findOne:agentGrant",
    ]).flat(),
    "update:agentGrant",
  ];

  it("P7: the worst delegation to another client with a parent end after the insert sends 37 calls: the end of the parent stops the check before the read of B", async () => {
    const { h, b, parentId, res, calls, lost } = await worstOther(async ({ h, parentId }) => {
      await h.storage.update("agentGrant", [{ field: "id", op: "eq", value: parentId }], {
        endedAt: h.clock.now(),
        endReason: "user",
        endedBy: "u",
      });
    });
    expect(lost).toBe(RESERVE_TRIES - 1);
    expect(await answer(res)).toEqual(refused("invalid_request"));
    expect(calls).toEqual([
      ...BEFORE_INSERT(),
      // The insert, the signing key, the refresh row of B.
      "create:agentGrant",
      "findOne:jwk",
      "create:oauthToken",
      // The parent again (ended), the end of the own row, and the delete of its refresh rows.
      "findOne:agentGrant",
      "update:agentGrant",
      "delete:oauthToken",
    ]);
    // 14 before the reserve, 2 * RESERVE_TRIES - 1 in it, and 6 after it: 37, one less than the
    // delete of B (ruling T15-R6). The bound of 38 holds both branches.
    expect(calls.length).toBe(37);
    expect(calls.length).toBeLessThanOrEqual(38);
    // The own row ends with the reason of the parent, and no refresh row of B stays.
    const [own] = (await grants(h)).filter((r) => r.parentId === parentId);
    expect(own).toMatchObject({ clientId: b.id, endReason: "user", endedBy: "u" });
    expect(
      await h.storage.findMany("oauthToken", [{ field: "clientId", op: "eq", value: b.id }]),
    ).toEqual([]);
  });

  it("the worst delegation to another client sends at most 50 storage calls, the check after the insert inside them", async () => {
    // The deepest child of `worstOther`, and a delete of B after the insert (fix round 1, M1).
    // A parent end after the insert costs one call less (the row P7 above).
    const { h, b, parentId, res, calls, lost } = await worstOther(async ({ h, b }) => {
      await h.storage.delete("oauthClient", [{ field: "id", op: "eq", value: b.id }]);
    });
    expect(lost).toBe(RESERVE_TRIES - 1);
    expect(await answer(res)).toEqual(refused("invalid_request"));
    const reserve = Array.from({ length: RESERVE_TRIES - 1 }, () => [
      "update:agentGrant",
      "findOne:agentGrant",
    ]).flat();
    expect(calls).toEqual([
      // The client auth of private_key_jwt: the client, its lastSeenAt, and the jti of the assertion.
      "findOne:oauthClient",
      "update:oauthClient",
      "create:verification",
      // The jti of the DPoP proof, spent at the route.
      "create:verification",
      // resolveAccessToken: the key, the pairwise subject of C, the user, and the grant of the token.
      "findOne:jwk",
      "findOne:oauthSubject",
      "findOne:user",
      "findOne:agentGrant",
      // revokedFor at the parent's start.
      "findMany:verification",
      // Task 7: the client B and the consent of the user and C for delegate.
      "findOne:oauthClient",
      "findOne:oauthConsent",
      // The refresh family of the root (R21).
      "findOne:oauthToken",
      // Task 7: the pairwise subject of B, new.
      "findOne:oauthSubject",
      "create:oauthSubject",
      // RESERVE_TRIES - 1 lost tries (an update and a read again each), then a try that wins.
      ...reserve,
      "update:agentGrant",
      // The insert, the signing key, the refresh row of B.
      "create:agentGrant",
      "findOne:jwk",
      "create:oauthToken",
      // The parent again, B again (gone), and the delete of the own refresh rows and row.
      "findOne:agentGrant",
      "findOne:oauthClient",
      "delete:oauthToken",
      "delete:agentGrant",
    ]);
    // 14 before the reserve, 2 * RESERVE_TRIES - 1 in it, and 7 after it: 38 (ruling T15-R6).
    expect(calls.length).toBe(38);
    // At most 38: the subrequests of agent-budget.ts add 12 (the limit, the schema check, a
    // key rotation that loses two races to keys that do not open or open, a lost race on the
    // subject of B, a jwks_uri fetch). adapter-d1/test/agent-grants-budget.test.ts holds 50.
    expect(calls.length).toBeLessThanOrEqual(38);
    expect((await grants(h)).filter((r) => r.parentId === parentId)).toEqual([]);
    expect(
      await h.storage.findMany("oauthToken", [{ field: "clientId", op: "eq", value: b.id }]),
    ).toEqual([]);
  });
});

/**
 * The caller of the worst cost: a pairwise client of `private_key_jwt`, last
 * seen a day ago at each request, so each client auth writes `lastSeenAt`.
 * `u` is its user token of CONSENT, with a plain refresh family. `step`
 * delegates `read delegate` from a subject with a budget and a DPoP proof.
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
  const auth = async () => ({
    client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    client_assertion: await clientKey.sign(
      { alg: "ES256", kid: "k1", typ: "client-authentication+jwt" },
      { iss: id, sub: id, aud: ISSUER, exp: nowS(h) + 60, iat: nowS(h), jti: crypto.randomUUID() },
    ),
  });
  const s = await signedIn(h);
  const p = await pkce();
  const { code } = await authorized(h, s.cookie, {
    clientId: id,
    challenge: p.challenge,
    scope: CONSENT,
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
  const step = async (subject: string, budget: string, extra: Record<string, string> = {}) => {
    await h.storage.update("oauthClient", [{ field: "id", op: "eq", value: id }], {
      lastSeenAt: new Date(h.clock.now().getTime() - 86_400_000),
    });
    return h.auth.handle(
      tokenPost(
        { ...fields(subject, { budget, scope: "read delegate", ...extra }), ...(await auth()) },
        { dpop: await proofOf(h, proofKey) },
      ),
    );
  };
  return { u, step };
}
