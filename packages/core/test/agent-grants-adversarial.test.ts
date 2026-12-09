import { describe, expect, it } from "vitest";
import { type AuthConfig, REUSE_WINDOW_MAX_S } from "../src/config.js";
import { BUDGET_TRIES, RESERVE_TRIES } from "../src/engine/agent-budget.js";
import { LIFE_MIN_S, PER_MINUTE_MAX } from "../src/engine/agent-delegate.js";
import { signToken } from "../src/engine/jwt.js";
import { ACCESS_TOKEN_URN, EXCHANGE_GRANT } from "../src/engine/oauth-grant-types.js";
import type { TokenAnswer } from "../src/engine/oauth-token.js";
import { COUNT_MAX } from "../src/engine/token-use.js";
import type { Caller } from "../src/engine/tokens.js";
import { BODY_CAP_FLOOR } from "../src/http/body-cap.js";
import { ACCESS_TOKEN_TYPE } from "../src/primitives/credentials.js";
import { sha256Hex } from "../src/primitives/crypto.js";
import { decodeJws } from "../src/primitives/jwk.js";
import {
  AGENT_CHILDREN_MAX,
  AGENT_DEPTH_MAX,
  AGENT_NAME_MAX,
  AGENT_PURPOSE_MAX,
  AGENT_ROOTS_MAX,
} from "../src/schema.js";
import {
  answerOf,
  callsOf,
  delegated,
  delegator,
  gidOf,
  grantOf,
  IP,
  made,
  receiptsOf,
  resourceServer,
  usePost,
  userToken,
  type World,
  world,
} from "./agent-use-world.js";
import { BASE_URL, get, post, recordCredential } from "./helpers.js";
import {
  authorized,
  OTHER_RESOURCE,
  oauthHandle,
  pkce,
  REDIRECT,
  RESOURCE,
  registered,
  signedIn,
  tokenPost,
} from "./oauth-helpers.js";
import { type DpopKey, dpopKey } from "./support/dpop-key.js";

/**
 * The adversarial proofs of plan 14a (Task 17). Each row attacks through
 * `auth.handle` (or `auth.api` where the product has no route), never
 * through the engine. The world of the use check tests
 * (`agent-use-world.ts`) counts each storage call. C is a confidential
 * client that delegates, P a public one, I a resource server that may
 * introspect, U and V are users. K, K2 are DPoP keys that the test makes
 * at run time.
 */

const SCOPES = { read: "Read your mail", write: "Change your mail" };
const FULL = ["authorization_code", "refresh_token", EXCHANGE_GRANT];
const TOKEN_URL = `${BASE_URL}/auth/oauth/token`;
const WRITE_RE = /^(create|createMany|update|delete|deleteRows|transaction):/;
const TWO_RESOURCES = {
  oauth: {
    resources: [RESOURCE, OTHER_RESOURCE],
    scopes: SCOPES,
    registration: { cimd: false, dynamic: true },
  },
};

let requests = 0;
/** A new IP for each token request, so the per-IP window of the token route decides no row. */
function nextIp(): string {
  requests += 1;
  return `203.0.${Math.floor(requests / 250) % 250}.${requests % 250}`;
}

/** A client of a test: `auth` is its Basic header, or null for a public client. */
interface Party {
  id: string;
  auth: string | null;
}

/** A token request of `c`: a public client names itself with `client_id`. */
function tokenOf(
  c: Party,
  body: Record<string, string>,
  proof: string | null = null,
  headers: Record<string, string> = {},
): Request {
  return tokenPost(c.auth === null ? { ...body, client_id: c.id } : body, {
    "cf-connecting-ip": nextIp(),
    ...(c.auth !== null ? { authorization: c.auth } : {}),
    ...(proof !== null ? { dpop: proof } : {}),
    ...headers,
  });
}

async function tokens(res: Response): Promise<TokenAnswer> {
  if (res.status !== 200) throw new Error(`token answered ${res.status}: ${await res.text()}`);
  const t = (await res.json()) as TokenAnswer;
  recordCredential(t.access_token);
  if (t.refresh_token) recordCredential(t.refresh_token);
  if (t.id_token) recordCredential(t.id_token);
  return t;
}

const nowS = (h: World) => Math.floor(h.clock.now().getTime() / 1000);
const proofOf = (h: World, key: DpopKey) => key.proof({ htu: TOKEN_URL, iat: nowS(h) });
const claimsOf = (jwt: string) => decodeJws(jwt)?.payload as Record<string, unknown>;

/** A public client of the code, refresh, and exchange grants. */
async function publicClient(h: World): Promise<Party> {
  const r = await h.auth.api.oauth?.clients.create({
    name: "Public app",
    authMethod: "none",
    redirectUris: [REDIRECT],
    grantTypes: FULL,
  });
  if (!r?.ok) throw new Error("no public client");
  return { id: r.value.client.id, auth: null };
}

/** The user tokens of `c` for `scope` by the authorize step and the code exchange; bound to `key` when one is given. */
async function userTokens(
  h: World,
  c: Party,
  cookie: string,
  scope = "read write offline_access",
  key: DpopKey | null = null,
): Promise<TokenAnswer> {
  const p = await pkce();
  const { code } = await authorized(h, cookie, { clientId: c.id, challenge: p.challenge, scope });
  const body = {
    grant_type: "authorization_code",
    code,
    code_verifier: p.verifier,
    redirect_uri: REDIRECT,
    resource: RESOURCE,
  };
  return tokens(await h.auth.handle(tokenOf(c, body, key ? await proofOf(h, key) : null)));
}

/** The fields of a delegation; a null value leaves the field out. */
function exchange(subject: string, extra: Record<string, string | null> = {}) {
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
  c: Party,
  subject: string,
  extra: Record<string, string | null> = {},
  proof: string | null = null,
) => tokenOf(c, exchange(subject, extra), proof);

/** A delegation that must succeed. */
const delegate = async (
  h: World,
  c: Party,
  subject: string,
  extra: Record<string, string | null> = {},
  proof: string | null = null,
) => tokens(await h.auth.handle(ask(c, subject, extra, proof)));

/** Each grant row and each refresh row of a grant: what a refusal must leave as it was. */
async function grantState(h: World) {
  return {
    grants: await h.storage.findMany("agentGrant", []),
    refresh: await h.storage.findMany("oauthToken", [{ field: "grantId", op: "ne", value: null }]),
  };
}

/**
 * The request answers `error` with `status`. It writes nothing but the spend
 * of a DPoP proof, and each grant row stays as it was: no row, no unit, no
 * child count.
 */
async function refusedClean(h: World, req: Request, error: string, status = 400) {
  const before = await grantState(h);
  const r = await callsOf(h, () => h.auth.handle(req));
  expect({ status: r.value.status, body: await r.value.json() }).toEqual({
    status,
    body: { error },
  });
  expect(r.calls.filter((c) => WRITE_RE.test(c) && c !== "create:verification")).toEqual([]);
  expect(await grantState(h)).toEqual(before);
}

/** The use route form of `token`. */
const useForm = (token: string, extra: Record<string, string> = {}) => ({
  token,
  tool: "search",
  effect: "read",
  ...extra,
});

/** One use route call of the resource server `rs`. */
const useAt = async (h: World, rs: Party, form: string | Record<string, string>) =>
  answerOf(await h.auth.handle(usePost(form, { authorization: rs.auth ?? "" })));

const ALLOW = { decision: "allow" };
const deny = (reason: string) => ({ decision: "deny", reason });

/** The oauth caller of an agent token, as `auth.caller` answers it at the resource. */
async function callerOf(h: World, token: string): Promise<Caller> {
  const caller = await h.auth.caller(
    new Request(`${RESOURCE}/tools`, { headers: { authorization: `Bearer ${token}` } }),
  );
  if (caller?.kind !== "oauth" || caller.agent === null) throw new Error("no agent caller");
  return caller;
}

/** One in-process use of `caller`. */
function useOf(h: World, caller: unknown, extra: Record<string, unknown> = {}) {
  const agents = h.auth.api.agents;
  if (!agents) throw new Error("agents is off");
  return agents.use({ caller, tool: "search", effect: "read", ...extra } as Parameters<
    typeof agents.use
  >[0]);
}

/** C, I, the user U, and U's user token of C of `scope`. */
async function base(extra: Partial<AuthConfig> = {}, scope?: string) {
  const h = world(extra);
  const c = await delegator(h);
  const rs = await resourceServer(h);
  const u = await signedIn(h);
  const ut = await userTokens(h, c, u.cookie, scope);
  return { h, c, rs, u, ut };
}

describe("theft at the exchange (review focus line 1)", () => {
  it("stolen token: a bearer token of a public client with no client secret and no proof answers invalid_dpop_proof; a proof of the thief's own key too; no row", async () => {
    const h = world();
    const p = await publicClient(h);
    const u = await signedIn(h);
    const ut = await userTokens(h, p, u.cookie);
    expect(ut.token_type).toBe("Bearer");
    await refusedClean(h, ask(p, ut.access_token), "invalid_dpop_proof");
    const thief = await dpopKey();
    await refusedClean(
      h,
      ask(p, ut.access_token, {}, await proofOf(h, thief)),
      "invalid_dpop_proof",
    );
    expect(await h.storage.findMany("agentGrant", [])).toEqual([]);
  });

  it("stolen bound token: a token of P bound to K with no proof or a proof of K2 answers invalid_dpop_proof; the holder of K delegates", async () => {
    const h = world();
    const p = await publicClient(h);
    const [k, k2] = [await dpopKey(), await dpopKey()];
    const u = await signedIn(h);
    const ut = await userTokens(h, p, u.cookie, undefined, k);
    expect(ut.token_type).toBe("DPoP");
    await refusedClean(h, ask(p, ut.access_token), "invalid_dpop_proof");
    await refusedClean(h, ask(p, ut.access_token, {}, await proofOf(h, k2)), "invalid_dpop_proof");
    const root = await delegate(
      h,
      p,
      ut.access_token,
      { budget: '{"units":10}' },
      await proofOf(h, k),
    );
    // The grant token of K, stolen: no proof and a proof of K2 move no unit and count no child.
    for (const proof of [null, await proofOf(h, k2)])
      await refusedClean(
        h,
        ask(p, root.access_token, { budget: '{"units":5}' }, proof),
        "invalid_dpop_proof",
      );
    expect(await grantOf(h, gidOf(root.access_token))).toMatchObject({
      unitsLeft: 10,
      children: 0,
      dpopJkt: k.jkt,
    });
  });

  it("stolen confidential: a token of C with no secret or a wrong secret answers invalid_client; the thief's own client gets invalid_request; no row", async () => {
    const { h, c, ut } = await base();
    // The thief names C and has no secret.
    await refusedClean(
      h,
      tokenOf({ id: c.id, auth: null }, exchange(ut.access_token)),
      "invalid_client",
    );
    await refusedClean(
      h,
      tokenOf({ id: c.id, auth: null }, { ...exchange(ut.access_token), client_secret: "x" }),
      "invalid_client",
    );
    // The thief's own client D, with the exchange grant: the subject is a token of another client.
    const d = await made(h, {
      name: "Thief app",
      authMethod: "client_secret_basic",
      redirectUris: [REDIRECT],
      grantTypes: FULL,
    });
    await refusedClean(h, ask(d, ut.access_token), "invalid_request");
    expect(await h.storage.findMany("agentGrant", [])).toEqual([]);
  });
});

describe("widen each (narrow only)", () => {
  /** C, U, and a root R of `read` for 600 s with 10 units at 5 a minute; maxDepth at its top. */
  async function rootWorld() {
    const w = await base({ ...TWO_RESOURCES, agents: { maxDepth: AGENT_DEPTH_MAX } });
    const root = await delegate(w.h, w.c, w.ut.access_token, {
      expires_in: "600",
      budget: '{"units":10,"per_minute":5}',
    });
    return { ...w, root };
  }

  it("scope, resource, expires_in, units, per_minute, a missing budget, and depth each answer the refusal of the contract; no row; no unit moves", async () => {
    const { h, c, ut, root } = await rootWorld();
    const r = root.access_token;
    // A root never takes a scope or a resource that the user token lacks.
    await refusedClean(h, ask(c, ut.access_token, { scope: "read admin" }), "invalid_scope");
    await refusedClean(h, ask(c, ut.access_token, { resource: OTHER_RESOURCE }), "invalid_target");
    const cases: [Record<string, string | null>, string][] = [
      [{ scope: "read write", budget: '{"units":1}' }, "invalid_scope"],
      [{ scope: "write", budget: '{"units":1}' }, "invalid_scope"],
      [{ resource: OTHER_RESOURCE, budget: '{"units":1}' }, "invalid_target"],
      // The parent has 600 s left: one second more is wider.
      [{ expires_in: "601", budget: '{"units":1}' }, "invalid_request"],
      // The parent has 10 units left: one more is wider.
      [{ budget: '{"units":11}' }, "invalid_request"],
      // The parent allows 5 a minute: one more is wider.
      [{ budget: '{"units":1,"per_minute":6}' }, "invalid_request"],
      // A parent with units gives no unbudgeted child.
      [{}, "invalid_request"],
    ];
    for (const [extra, error] of cases) await refusedClean(h, ask(c, r, extra), error);
    // The edges pass: the rest of the life, each unit left, the same rate.
    const edge = await delegate(h, c, r, {
      expires_in: "600",
      budget: '{"units":10,"per_minute":5}',
    });
    expect(await grantOf(h, gidOf(edge.access_token))).toMatchObject({
      unitsTotal: 10,
      perMinute: 5,
      depth: 2,
    });
    expect(await grantOf(h, gidOf(r))).toMatchObject({ unitsLeft: 0, children: 1 });
  });

  it("depth 6: below a grant at maxDepth 5 a child answers invalid_request; no row; no unit moves", async () => {
    const { h, c, root } = await rootWorld();
    let parent = root.access_token;
    for (let depth = 2; depth <= AGENT_DEPTH_MAX; depth++)
      parent = (await delegate(h, c, parent, { budget: `{"units":${11 - depth}}` })).access_token;
    expect((await grantOf(h, gidOf(parent))).depth).toBe(AGENT_DEPTH_MAX);
    await refusedClean(h, ask(c, parent, { budget: '{"units":1}' }), "invalid_request");
    expect((await grantOf(h, gidOf(parent))).children).toBe(0);
  });

  it("child 21: a parent with AGENT_CHILDREN_MAX children answers invalid_request; no row; no unit moves", async () => {
    const { h, c, ut } = await base();
    const root = await delegate(h, c, ut.access_token, { budget: '{"units":100}' });
    for (let i = 0; i < AGENT_CHILDREN_MAX; i++)
      await delegate(h, c, root.access_token, { budget: '{"units":1}' });
    expect(await grantOf(h, gidOf(root.access_token))).toMatchObject({
      unitsLeft: 100 - AGENT_CHILDREN_MAX,
      children: AGENT_CHILDREN_MAX,
    });
    await refusedClean(h, ask(c, root.access_token, { budget: '{"units":1}' }), "invalid_request");
  });

  it("agents.budget false: a budget answers invalid_request; no row", async () => {
    const { h, c, ut } = await base({ agents: { budget: false } });
    await refusedClean(h, ask(c, ut.access_token, { budget: '{"units":1}' }), "invalid_request");
  });
});

describe("the subject token of the exchange", () => {
  it("a refresh token, an ID token, an API token, an expired access token, a token of an ended grant, of another client, and of a client each answer invalid_request; no row", async () => {
    const h = world();
    const c = await delegator(h);
    const u = await signedIn(h);
    const ut = await userTokens(h, c, u.cookie, "openid read write offline_access");
    const root = await delegate(h, c, ut.access_token);
    const d = await delegator(h);
    const ud = await userTokens(h, d, u.cookie);
    const session = await h.auth.session(
      new Request(`${BASE_URL}/app`, { headers: { cookie: u.cookie } }),
    );
    if (!session) throw new Error("no session");
    const api = await h.auth.api.tokens.create({ session, name: "script" });
    if (!api.ok) throw new Error(api.code);
    const machine = await made(h, {
      name: "Machine",
      authMethod: "client_secret_basic",
      grantTypes: ["client_credentials", EXCHANGE_GRANT],
      credentialsScopes: ["read"],
    });
    const mt = await tokens(
      await h.auth.handle(
        tokenOf(machine, { grant_type: "client_credentials", resource: RESOURCE, scope: "read" }),
      ),
    );
    const subjects = [
      ut.refresh_token ?? "",
      ut.id_token ?? "",
      recordCredential(api.value.token),
      ud.access_token,
      "x",
    ];
    for (const subject of subjects) await refusedClean(h, ask(c, subject), "invalid_request");
    // A token of no user: the client grant has no user grant to narrow.
    await refusedClean(h, ask(machine, mt.access_token), "invalid_request");
    // The root ended: its token is no subject.
    expect(
      await h.auth.handle(
        post(
          "/auth/oauth/grants/revoke",
          { grantId: gidOf(root.access_token) },
          { cookie: u.cookie },
        ),
      ),
    ).toMatchObject({ status: 200 });
    await refusedClean(h, ask(c, root.access_token), "invalid_request");
    // The user token past its exp.
    h.clock.advance(15 * 60_000);
    await refusedClean(h, ask(c, ut.access_token), "invalid_request");
    expect(await h.storage.findMany("agentGrant", [])).toHaveLength(1);
  });
});

describe("a grant for another client (Task 7)", () => {
  it("target_client_id with no delegate in the subject: invalid_scope; the caller's own id, an unknown id, or no dpop_jkt: invalid_request; no row", async () => {
    const h = world();
    const c = await delegator(h);
    const b = await publicClient(h);
    const k = await dpopKey();
    const u = await signedIn(h);
    // The user consented to delegate, and the subject token holds read only.
    await userTokens(h, c, u.cookie, "read write delegate offline_access");
    const narrow = await userTokens(h, c, u.cookie, "read offline_access");
    await refusedClean(
      h,
      ask(c, narrow.access_token, { target_client_id: b.id, dpop_jkt: k.jkt }),
      "invalid_scope",
    );
    const wide = await userTokens(h, c, u.cookie, "read write delegate offline_access");
    for (const extra of [
      { target_client_id: c.id, dpop_jkt: k.jkt },
      { target_client_id: "cl_unknown", dpop_jkt: k.jkt },
      { target_client_id: b.id },
      { target_client_id: b.id, dpop_jkt: "abc" },
    ])
      await refusedClean(h, ask(c, wide.access_token, extra), "invalid_request");
    // A child for B below a root of C needs delegate in the root's consent and in the parent.
    const root = await delegate(h, c, wide.access_token, { scope: "read" });
    await refusedClean(
      h,
      ask(c, root.access_token, { target_client_id: b.id, dpop_jkt: k.jkt }),
      "invalid_scope",
    );
    // The control: the same request with delegate gives B a grant bound to K.
    const given = await delegate(h, c, wide.access_token, {
      scope: "read delegate",
      target_client_id: b.id,
      dpop_jkt: k.jkt,
    });
    expect(await grantOf(h, gidOf(given.access_token))).toMatchObject({
      clientId: b.id,
      rootClientId: c.id,
      dpopJkt: k.jkt,
    });
  });
});

describe("two delegations at once from one parent (memory, a race hook)", () => {
  it.each([
    [10, 10],
    [6, 6],
  ])(
    "a parent of 10 units, children of %i and %i: one child, and the parent lost exactly its units",
    async (a, b) => {
      const { h, c, ut } = await base();
      const root = await delegate(h, c, ut.access_token, { budget: '{"units":10}' });
      const parentId = gidOf(root.access_token);
      // The first reserve waits until the second reaches its update, so both read 10 units left.
      let first: (() => void) | null = null;
      let arrived = 0;
      h.meter.before = async (call) => {
        if (call !== "update:agentGrant") return;
        arrived += 1;
        if (arrived === 1) await new Promise<void>((go) => (first = go));
        else if (arrived === 2) (first as (() => void) | null)?.();
      };
      const answers = await Promise.all(
        [a, b].map(async (units) =>
          answerOf(
            await h.auth.handle(ask(c, root.access_token, { budget: `{"units":${units}}` })),
          ),
        ),
      );
      h.meter.before = undefined;
      expect(arrived).toBeGreaterThanOrEqual(2);
      expect(answers.map((x) => x.status).sort()).toEqual([200, 400]);
      expect(answers.find((x) => x.status === 400)?.body).toEqual({ error: "invalid_request" });
      const children = await h.storage.findMany("agentGrant", [
        { field: "parentId", op: "eq", value: parentId },
      ]);
      const parent = await grantOf(h, parentId);
      const lost = 10 - (parent.unitsLeft ?? 0);
      expect(children).toHaveLength(1);
      expect(parent.children).toBe(1);
      expect(children.reduce((sum, r) => sum + (r.unitsTotal ?? 0), 0)).toBe(lost);
    },
  );
});

describe("the use check: units, the expiry instant, and the route form", () => {
  it("units 0 allows and moves nothing; a negative, a float, 2^53, NaN, and a string are refused at the route and in process, and move nothing", async () => {
    const { h, c, rs, ut } = await base();
    const t = await delegate(h, c, ut.access_token, { budget: '{"units":10}' });
    const gid = gidOf(t.access_token);
    expect(await useAt(h, rs, useForm(t.access_token, { units: "0" }))).toMatchObject({
      status: 200,
      body: ALLOW,
    });
    for (const units of ["-1", "1.5", String(2 ** 53), "NaN", "ten", "0x1", "1e1"])
      expect(await useAt(h, rs, useForm(t.access_token, { units })), units).toMatchObject({
        status: 400,
        body: { error: "invalid_request" },
      });
    const caller = await callerOf(h, t.access_token);
    expect(await useOf(h, caller, { units: 0 })).toEqual({ ok: true, value: ALLOW });
    for (const units of [-1, 1.5, 2 ** 53, Number.NaN, Number.POSITIVE_INFINITY, "1", null])
      expect(await useOf(h, caller, { units }), String(units)).toEqual({
        ok: false,
        code: "invalid_body",
        status: 400,
      });
    expect((await grantOf(h, gid)).unitsLeft).toBe(10);
  });

  // Core never signs an agent token that outlives its grant: `agentExp` (engine/oauth-token.ts)
  // caps `exp` at the grant's `expiresAt`. So at the route the token's `exp` always comes first.
  // A caller that the app builds by hand can name a later `expiresAt`, and then the grant's own
  // expiry decides, in the rule live, before the rate rule counts a use.
  it("the expiry instant: at the token's exp the route and the api answer invalid_token; a hand-built caller of a later expiresAt meets the grant's expiresAt: grant_ended, and no use counted", async () => {
    const { h, c, rs, ut } = await base({ agents: { accessTtlMinutes: 1 } });
    const t = await delegate(h, c, ut.access_token, {
      expires_in: "90",
      budget: '{"units":10,"per_minute":100}',
    });
    const gid = gidOf(t.access_token);
    const row = await grantOf(h, gid);
    const exp = Number(claimsOf(t.access_token).exp) * 1000;
    expect(exp).toBeLessThan(row.expiresAt.getTime());
    const caller = await callerOf(h, t.access_token);
    const later = { ...caller, expiresAt: new Date(row.expiresAt.getTime() + 86_400_000) };
    h.clock.advance(exp - 1 - h.clock.now().getTime());
    expect(await useAt(h, rs, useForm(t.access_token))).toMatchObject({ body: ALLOW });
    expect(await useOf(h, caller)).toEqual({ ok: true, value: ALLOW });
    h.clock.advance(1);
    expect(await useAt(h, rs, useForm(t.access_token))).toMatchObject({
      status: 200,
      body: deny("invalid_token"),
    });
    expect(await useOf(h, caller)).toEqual({ ok: true, value: deny("invalid_token") });
    // Past the token: the grant is live to 1 ms before its expiresAt.
    h.clock.advance(row.expiresAt.getTime() - 1 - h.clock.now().getTime());
    expect(await useOf(h, later)).toEqual({ ok: true, value: ALLOW });
    h.clock.advance(1);
    h.meter.limits = true;
    const r = await callsOf(h, () => useOf(h, later));
    h.meter.limits = false;
    expect(r.value).toEqual({ ok: true, value: deny("grant_ended") });
    // No use counted: the rate limiter did not run. The deny receipt passes its own limiter
    // first (plan 14b ruling C20).
    expect(r.calls.filter((x) => x.startsWith("limit:"))).toEqual(["limit:agents-deny:grant"]);
    expect((await grantOf(h, gid)).unitsLeft).toBe(7);
  });

  it("route tricks: two Authorization headers, a body above the cap, a wrong content type, and the token in the query string move nothing", async () => {
    const { h, c, rs, ut } = await base();
    const t = await delegate(h, c, ut.access_token, { budget: '{"units":10}' });
    const gid = gidOf(t.access_token);
    const other = await resourceServer(h, true, "Other server");
    const form = new URLSearchParams(useForm(t.access_token)).toString();
    const raw = (init: { url?: string; headers?: Headers; body: string }) => {
      const headers =
        init.headers ??
        new Headers({
          "content-type": "application/x-www-form-urlencoded",
          "cf-connecting-ip": IP,
        });
      return h.auth.handle(
        new Request(init.url ?? `${BASE_URL}/auth/oauth/agents/use`, {
          method: "POST",
          headers,
          body: init.body,
        }),
      );
    };
    // Two field lines: Headers joins them, and the joined value is no Basic credential.
    const two = new Headers({
      "content-type": "application/x-www-form-urlencoded",
      "cf-connecting-ip": IP,
    });
    two.append("authorization", rs.auth ?? "");
    two.append("authorization", other.auth ?? "");
    expect(await answerOf(await raw({ headers: two, body: form }))).toMatchObject({
      status: 401,
      body: { error: "invalid_client" },
    });
    // One byte past the cap of the route.
    const big = `${form}&pad=${"a".repeat(BODY_CAP_FLOOR)}`;
    const capped = await h.auth.handle(usePost(big, { authorization: rs.auth ?? "" }));
    expect([capped.status, await capped.json()]).toEqual([413, { error: "body_too_large" }]);
    for (const type of ["application/json", "text/plain", "multipart/form-data"]) {
      const headers = new Headers({
        "content-type": type,
        "cf-connecting-ip": IP,
        authorization: rs.auth ?? "",
      });
      expect(await answerOf(await raw({ headers, body: form })), type).toMatchObject({
        status: 400,
        body: { error: "invalid_request" },
      });
    }
    // The token in the query string is no field of the form.
    const query = `${BASE_URL}/auth/oauth/agents/use?${new URLSearchParams({ token: t.access_token })}`;
    const noToken = new URLSearchParams({ tool: "search", effect: "read" }).toString();
    const inQuery = await h.auth.handle(
      new Request(query, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          "cf-connecting-ip": IP,
          authorization: rs.auth ?? "",
        },
        body: noToken,
      }),
    );
    expect([inQuery.status, await inQuery.json()]).toEqual([400, { error: "invalid_request" }]);
    expect((await grantOf(h, gid)).unitsLeft).toBe(10);
    // The control: the same form with one header allows.
    expect(await useAt(h, rs, form)).toMatchObject({ status: 200, body: ALLOW });
  });
});

describe("the ends and the readers", () => {
  it("cross user (review focus line 10): V revokes the grant id of U and reads its grants: { ok: true }, nothing ends, no row of U", async () => {
    const { h, c, u, ut } = await base();
    const root = await delegate(h, c, ut.access_token);
    const child = await delegate(h, c, root.access_token);
    const ids = [gidOf(root.access_token), gidOf(child.access_token)];
    const v = await signedIn(h, "bob@example.com");
    const vt = await userTokens(h, c, v.cookie);
    const vRoot = gidOf((await delegate(h, c, vt.access_token)).access_token);
    for (const grantId of ids) {
      const res = await h.auth.handle(
        post("/auth/oauth/grants/revoke", { grantId }, { cookie: v.cookie }),
      );
      expect([res.status, await res.json()]).toEqual([200, { ok: true }]);
    }
    for (const id of ids) expect((await grantOf(h, id)).endedAt).toBeNull();
    const list = await h.auth.handle(get("/auth/oauth/grants", { cookie: v.cookie }));
    const text = await list.text();
    expect(list.status).toBe(200);
    expect(text).toContain(vRoot);
    for (const id of [...ids, u.user.id]) expect(text).not.toContain(id);
    // U's own revoke ends both.
    await h.auth.handle(
      post("/auth/oauth/grants/revoke", { grantId: ids[0] }, { cookie: u.cookie }),
    );
    for (const id of ids) expect((await grantOf(h, id)).endReason).toBe("user");
  });

  it("other client introspection: a Task 7 token of B introspects as active with client_id B at I", async () => {
    const h = world();
    const c = await delegator(h);
    const rs = await resourceServer(h);
    const b = await publicClient(h);
    const k = await dpopKey();
    const u = await signedIn(h);
    const ut = await userTokens(h, c, u.cookie, "read write delegate offline_access");
    const t = await delegate(h, c, ut.access_token, { target_client_id: b.id, dpop_jkt: k.jkt });
    const res = await h.auth.handle(
      new Request(`${BASE_URL}/auth/oauth/introspect`, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          authorization: rs.auth ?? "",
          "cf-connecting-ip": IP,
        },
        body: new URLSearchParams({ token: t.access_token }).toString(),
      }),
    );
    expect(await res.json()).toMatchObject({
      active: true,
      client_id: b.id,
      gid: gidOf(t.access_token),
      cnf: { jkt: k.jkt },
    });
  });

  it("CR24: a delete of C, then the in-process use and the route use of its grant: deny, and no unit moved", async () => {
    const { h, c, rs, ut } = await base();
    const t = await delegate(h, c, ut.access_token, { budget: '{"units":10}' });
    const gid = gidOf(t.access_token);
    const caller = await callerOf(h, t.access_token);
    expect((await h.auth.api.oauth?.clients.delete({ clientId: c.id }))?.ok).toBe(true);
    expect(await useOf(h, caller)).toEqual({ ok: true, value: deny("invalid_token") });
    expect(await useAt(h, rs, useForm(t.access_token))).toMatchObject({
      status: 200,
      body: deny("invalid_token"),
    });
    // The delete took the tree: no row is left to spend.
    expect(
      await h.storage.findOne("agentGrant", [{ field: "id", op: "eq", value: gid }]),
    ).toBeNull();
  });

  it("CR24: a delete of C that stops before its tree delete leaves the grant ended: the in-process use denies grant_ended, the route invalid_token, and no unit moved", async () => {
    const { h, c, rs, ut } = await base();
    const t = await delegate(h, c, ut.access_token, { budget: '{"units":10}' });
    const gid = gidOf(t.access_token);
    const caller = await callerOf(h, t.access_token);
    // As D1 at its query limit: the call stops at its first grant row delete.
    h.meter.before = async (call) => {
      if (call === "delete:agentGrant") throw new Error("D1: too many API requests");
    };
    await expect(h.auth.api.oauth?.clients.delete({ clientId: c.id })).rejects.toThrow("D1");
    h.meter.before = undefined;
    expect(await grantOf(h, gid)).toMatchObject({ endReason: "operator", unitsLeft: 10 });
    expect(await useOf(h, caller)).toEqual({ ok: true, value: deny("grant_ended") });
    expect(await useAt(h, rs, useForm(t.access_token))).toMatchObject({
      body: deny("invalid_token"),
    });
    expect((await grantOf(h, gid)).unitsLeft).toBe(10);
  });

  it("CR24: a sweep that removes an idle client B, then the in-process use and the route use of B's grant: deny, and no unit moved", async () => {
    const h = world();
    // B registered 91 days ago and was never seen since: it holds no consent and no refresh
    // row. The sweep takes a registered client only, never one of api.oauth.clients.
    const b = { id: await registered(h, ["https://agent.example.net/callback"], "Agent app") };
    h.clock.advance(91 * 86_400_000);
    const c = await delegator(h);
    const rs = await resourceServer(h);
    const u = await signedIn(h);
    const ut = await userTokens(h, c, u.cookie, "read write delegate");
    const k = await dpopKey();
    const t = await delegate(h, c, ut.access_token, {
      target_client_id: b.id,
      dpop_jkt: k.jkt,
      budget: '{"units":10}',
    });
    const gid = gidOf(t.access_token);
    const url = `${RESOURCE}/tools`;
    const caller = await h.auth.caller(
      new Request(url, {
        headers: {
          authorization: `DPoP ${t.access_token}`,
          dpop: await k.proof({ htu: url, htm: "GET", iat: nowS(h), accessToken: t.access_token }),
        },
      }),
    );
    expect(caller).toMatchObject({ kind: "oauth", clientId: b.id });
    await h.auth.api.sweepExpired({ callBudget: 1000 });
    expect(
      await h.storage.findOne("oauthClient", [{ field: "id", op: "eq", value: b.id }]),
    ).toBeNull();
    expect(await grantOf(h, gid)).toMatchObject({ endReason: "operator", unitsLeft: 10 });
    expect(await useOf(h, caller)).toEqual({ ok: true, value: deny("grant_ended") });
    expect(await useAt(h, rs, useForm(t.access_token))).toMatchObject({
      body: deny("invalid_token"),
    });
    expect((await grantOf(h, gid)).unitsLeft).toBe(10);
  });
});

describe("agents false (plan row off, ruling T10-R5, P6)", () => {
  /** A core with agents false on the storage and the clock of `h`. */
  const offOf = (h: World) =>
    oauthHandle({ oauth: TWO_RESOURCES.oauth, agents: false, storage: h.storage, clock: h.clock });

  it("off: the use route 404, both metadata documents hold no exchange grant and no delegate, the exchange unsupported_grant_type, auth.api.agents undefined", async () => {
    const h = world({ agents: false });
    const rs = await resourceServer(h);
    const res = await h.auth.handle(usePost(useForm("x"), { authorization: rs.auth }));
    expect([res.status, await res.json()]).toEqual([404, { error: "not_found" }]);
    for (const path of [
      "/.well-known/oauth-authorization-server",
      "/.well-known/openid-configuration",
    ]) {
      const doc = (await (await h.auth.wellKnown(new Request(`${BASE_URL}${path}`))).json()) as {
        grant_types_supported: string[];
        scopes_supported: string[];
      };
      expect(doc.grant_types_supported, path).not.toContain(EXCHANGE_GRANT);
      expect(doc.scopes_supported, path).not.toContain("delegate");
    }
    const c = await made(h, {
      name: "Mail app",
      authMethod: "client_secret_basic",
      redirectUris: [REDIRECT],
      grantTypes: ["authorization_code", "refresh_token"],
    });
    const u = await signedIn(h);
    const ut = await userTokens(h, c, u.cookie);
    await refusedClean(h, ask(c, ut.access_token), "unsupported_grant_type");
    expect(h.auth.api.agents).toBeUndefined();
  });

  it("T10-R5: a consent revoke while agents is off ends the tree; then on, the refresh of the grant answers invalid_grant and each use denies", async () => {
    const { h, c, rs, u, ut } = await base();
    const t = await delegate(h, c, ut.access_token, { budget: '{"units":10}' });
    expect(t.refresh_token).toMatch(/^or_/);
    const caller = await callerOf(h, t.access_token);
    const off = offOf(h);
    const done = await off.auth.handle(
      post("/auth/oauth/grants/revoke", { clientId: c.id }, { cookie: u.cookie }),
    );
    expect(done.status).toBe(200);
    expect((await grantOf(h, gidOf(t.access_token))).endReason).toBe("consent");
    const refreshed = await h.auth.handle(
      tokenOf(c, { grant_type: "refresh_token", refresh_token: t.refresh_token ?? "" }),
    );
    expect([refreshed.status, await refreshed.json()]).toEqual([400, { error: "invalid_grant" }]);
    expect(await useOf(h, caller)).toEqual({ ok: true, value: deny("grant_ended") });
    expect(await useAt(h, rs, useForm(t.access_token))).toMatchObject({
      body: deny("invalid_token"),
    });
    expect((await grantOf(h, gidOf(t.access_token))).unitsLeft).toBe(10);
  });

  it("T10-R5: the revoke by grantId works while agents is off, and the core with agents on refuses the grant", async () => {
    const { h, c, rs, u, ut } = await base();
    const root = await delegate(h, c, ut.access_token);
    const child = await delegate(h, c, root.access_token);
    const off = offOf(h);
    const res = await off.auth.handle(
      post(
        "/auth/oauth/grants/revoke",
        { grantId: gidOf(root.access_token) },
        { cookie: u.cookie },
      ),
    );
    expect([res.status, await res.json()]).toEqual([200, { ok: true }]);
    for (const t of [root, child])
      expect(await grantOf(h, gidOf(t.access_token))).toMatchObject({
        endReason: "user",
        endedBy: u.user.id,
      });
    expect(await useAt(h, rs, useForm(child.access_token))).toMatchObject({
      body: deny("invalid_token"),
    });
  });

  it("P6: an app scope named delegate is served to a client while agents is false", async () => {
    const own = { ...SCOPES, delegate: "Hand work to a helper" };
    const h = world({
      agents: false,
      oauth: { resources: [RESOURCE], scopes: own, registration: { cimd: false, dynamic: true } },
    });
    const c = await made(h, {
      name: "Mail app",
      authMethod: "client_secret_basic",
      redirectUris: [REDIRECT],
      grantTypes: ["authorization_code", "refresh_token"],
    });
    const u = await signedIn(h);
    const ut = await userTokens(h, c, u.cookie, "read delegate");
    expect(ut.scope).toBe("read delegate");
    expect(claimsOf(ut.access_token).scope).toBe("read delegate");
    expect(
      await h.auth.caller(
        new Request(`${RESOURCE}/x`, { headers: { authorization: `Bearer ${ut.access_token}` } }),
      ),
    ).toMatchObject({
      kind: "oauth",
      scopes: ["read", "delegate"],
      agent: null,
    });
    const machine = await made(h, {
      name: "Machine",
      authMethod: "client_secret_basic",
      grantTypes: ["client_credentials"],
      credentialsScopes: ["delegate"],
    });
    const mt = await tokens(
      await h.auth.handle(
        tokenOf(machine, {
          grant_type: "client_credentials",
          resource: RESOURCE,
          scope: "delegate",
        }),
      ),
    );
    expect(mt.scope).toBe("delegate");
  });
});

/** Runs `action` one time on the base storage, before the first storage call `trigger` of the world. */
function rivalBefore(h: World, trigger: string, action: () => Promise<unknown>) {
  let done = false;
  h.meter.before = async (call) => {
    if (done || call !== trigger) return;
    done = true;
    await action();
  };
}

/** Runs `action` one time, at the first storage call after `trigger`: after the insert of a grant row, for one. */
function rivalAfter(h: World, trigger: string, action: () => Promise<unknown>) {
  let seen = false;
  let done = false;
  h.meter.before = async (call) => {
    if (done) return;
    if (seen) {
      done = true;
      await action();
    } else if (call === trigger) seen = true;
  };
}

/** The first two calls `trigger` wait for each other, so both read the row before either writes it. */
function meet(h: World, trigger: string) {
  let first: (() => void) | null = null;
  let arrived = 0;
  h.meter.before = async (call) => {
    if (call !== trigger) return;
    arrived += 1;
    if (arrived === 1) await new Promise<void>((go) => (first = go));
    else if (arrived === 2) (first as (() => void) | null)?.();
  };
  return () => arrived;
}

const userEnd = (h: World) => ({
  endedAt: h.clock.now(),
  endReason: "user" as const,
  endedBy: "u",
});
const byId = (id: string) => [{ field: "id" as const, op: "eq" as const, value: id }];

describe("the form, the grant type, and the subject of the exchange", () => {
  it("each refusal of the form answers its code through the token route; the edges pass; no row", async () => {
    const { h, c, ut } = await base();
    const u = ut.access_token;
    const jkt = (await dpopKey()).jkt;
    const cases: [Record<string, string | null>, string][] = [
      [{ actor_token: u }, "invalid_request"],
      [{ actor_token_type: ACCESS_TOKEN_URN }, "invalid_request"],
      [{ audience: RESOURCE }, "invalid_request"],
      [{ subject_token: null }, "invalid_request"],
      [{ subject_token: "" }, "invalid_request"],
      [{ subject_token_type: null }, "invalid_request"],
      [{ subject_token_type: "urn:ietf:params:oauth:token-type:id_token" }, "invalid_request"],
      [
        { requested_token_type: "urn:ietf:params:oauth:token-type:refresh_token" },
        "invalid_request",
      ],
      [{ purpose: null }, "invalid_request"],
      [{ purpose: "p".repeat(AGENT_PURPOSE_MAX + 1) }, "invalid_request"],
      [{ agent_name: null }, "invalid_request"],
      [{ agent_name: "a\u0007b" }, "invalid_request"],
      [{ agent_name: "n".repeat(AGENT_NAME_MAX + 1) }, "invalid_request"],
      [{ expires_in: String(LIFE_MIN_S - 1) }, "invalid_request"],
      [{ expires_in: "60.5" }, "invalid_request"],
      [{ expires_in: "abc" }, "invalid_request"],
      [{ budget: "x" }, "invalid_request"],
      [{ budget: '{"units":0}' }, "invalid_request"],
      [{ budget: `{"units":${COUNT_MAX + 1}}` }, "invalid_request"],
      [{ budget: '{"units":1,"units":2}' }, "invalid_request"],
      [{ budget: '{"per_minute":1}' }, "invalid_request"],
      [{ budget: '{"units":1,"per_minute":0}' }, "invalid_request"],
      [{ budget: `{"units":1,"per_minute":${PER_MINUTE_MAX + 1}}` }, "invalid_request"],
      [{ target_client_id: "", dpop_jkt: jkt }, "invalid_request"],
      [{ dpop_jkt: "abc" }, "invalid_request"],
      [{ scope: null }, "invalid_scope"],
      [{ scope: "" }, "invalid_scope"],
    ];
    for (const [extra, error] of cases) await refusedClean(h, ask(c, u, extra), error);
    expect(await h.storage.findMany("agentGrant", [])).toEqual([]);
    const edge = await delegate(h, c, u, {
      purpose: "p".repeat(AGENT_PURPOSE_MAX),
      agent_name: "n".repeat(AGENT_NAME_MAX),
      expires_in: String(LIFE_MIN_S),
      budget: `{"per_minute":${PER_MINUTE_MAX},"units":${COUNT_MAX}}`,
    });
    expect(await grantOf(h, gidOf(edge.access_token))).toMatchObject({
      unitsTotal: COUNT_MAX,
      perMinute: PER_MINUTE_MAX,
    });
  });

  it("a client without the exchange grant answers unauthorized_client; no row", async () => {
    const h = world();
    const c = await made(h, {
      name: "Mail app",
      authMethod: "client_secret_basic",
      redirectUris: [REDIRECT],
      grantTypes: ["authorization_code", "refresh_token"],
    });
    const u = await signedIn(h);
    const ut = await userTokens(h, c, u.cookie);
    await refusedClean(h, ask(c, ut.access_token), "unauthorized_client");
  });

  it("a user with no proved address, a revoked consent, and a consent given again after the token: invalid_request; no row", async () => {
    const { h, c, u, ut } = await base();
    const where = byId(u.user.id);
    await h.storage.update("user", where, { emailVerified: false });
    await refusedClean(h, ask(c, ut.access_token), "invalid_request");
    await h.storage.update("user", where, { emailVerified: true });
    const revoked = await h.auth.handle(
      post("/auth/oauth/grants/revoke", { clientId: c.id }, { cookie: u.cookie }),
    );
    expect(revoked.status).toBe(200);
    await refusedClean(h, ask(c, ut.access_token), "invalid_request");
    h.clock.advance(2_000);
    const fresh = await userTokens(h, c, u.cookie);
    await refusedClean(h, ask(c, ut.access_token), "invalid_request");
    await delegate(h, c, fresh.access_token);
  });

  it("agents.dpop required: no proof answers invalid_dpop_proof; a proof binds the grant to its key", async () => {
    const { h, c, ut } = await base({ agents: { dpop: "required" } });
    await refusedClean(h, ask(c, ut.access_token), "invalid_dpop_proof");
    const k = await dpopKey();
    const t = await delegate(h, c, ut.access_token, {}, await proofOf(h, k));
    expect((await grantOf(h, gidOf(t.access_token))).dpopJkt).toBe(k.jkt);
  });

  it("root 101: AGENT_ROOTS_MAX live roots refuse one more; an ended root frees a place", async () => {
    const { h, c, u, ut } = await base();
    let last = "";
    for (let i = 0; i < AGENT_ROOTS_MAX; i++)
      last = (await delegate(h, c, ut.access_token)).access_token;
    await refusedClean(h, ask(c, ut.access_token), "invalid_request");
    await h.auth.handle(
      post("/auth/oauth/grants/revoke", { grantId: gidOf(last) }, { cookie: u.cookie }),
    );
    await delegate(h, c, ut.access_token);
  });
});

describe("races at the writes of a delegation (memory, a race hook)", () => {
  it("child 21 in a race: two children at once of a parent with 19 give one child, and 20 children in all", async () => {
    const { h, c, ut } = await base();
    const root = await delegate(h, c, ut.access_token);
    const pid = gidOf(root.access_token);
    for (let i = 0; i < AGENT_CHILDREN_MAX - 1; i++) await delegate(h, c, root.access_token);
    const arrived = meet(h, "update:agentGrant");
    const answers = await Promise.all([
      h.auth.handle(ask(c, root.access_token)),
      h.auth.handle(ask(c, root.access_token)),
    ]);
    h.meter.before = undefined;
    expect(arrived()).toBeGreaterThanOrEqual(2);
    expect(answers.map((r) => r.status).sort()).toEqual([200, 400]);
    const rows = await h.storage.findMany("agentGrant", [
      { field: "parentId", op: "eq", value: pid },
    ]);
    expect(rows).toHaveLength(AGENT_CHILDREN_MAX);
    expect((await grantOf(h, pid)).children).toBe(AGENT_CHILDREN_MAX);
  });

  it("an end or a delete of the parent between its read and the reserve: invalid_request; no child, no unit, no child count", async () => {
    for (const rival of ["end", "delete"] as const) {
      const { h, c, ut } = await base();
      const root = await delegate(h, c, ut.access_token, { budget: '{"units":10}' });
      const pid = gidOf(root.access_token);
      rivalBefore(h, "update:agentGrant", () =>
        rival === "end"
          ? h.storage.update("agentGrant", byId(pid), userEnd(h))
          : h.storage.delete("agentGrant", byId(pid)),
      );
      const res = await h.auth.handle(ask(c, root.access_token, { budget: '{"units":5}' }));
      h.meter.before = undefined;
      expect([rival, res.status, await res.json()]).toEqual([
        rival,
        400,
        { error: "invalid_request" },
      ]);
      expect(
        await h.storage.findMany("agentGrant", [{ field: "parentId", op: "eq", value: pid }]),
      ).toEqual([]);
      if (rival === "end")
        expect(await grantOf(h, pid)).toMatchObject({
          unitsLeft: 10,
          children: 0,
          endReason: "user",
        });
    }
  });

  it("a use of the parent between its read and the reserve: the child meets the units after the use", async () => {
    const { h, c, rs, ut } = await base();
    const root = await delegate(h, c, ut.access_token, { budget: '{"units":10}' });
    const pid = gidOf(root.access_token);
    const spend = () => useAt(h, rs, useForm(root.access_token, { units: "5" }));
    rivalBefore(h, "update:agentGrant", spend);
    const res = await h.auth.handle(ask(c, root.access_token, { budget: '{"units":10}' }));
    h.meter.before = undefined;
    expect([res.status, await res.json()]).toEqual([400, { error: "invalid_request" }]);
    expect(await grantOf(h, pid)).toMatchObject({ unitsLeft: 5, children: 0 });
    // The control: a child of the 5 units left.
    await delegate(h, c, root.access_token, { budget: '{"units":5}' });
    expect(await grantOf(h, pid)).toMatchObject({ unitsLeft: 0, children: 1 });
  });

  it("root 101 in a race: two roots at once at 99 live roots leave at most AGENT_ROOTS_MAX live roots", async () => {
    const { h, c, ut } = await base();
    for (let i = 0; i < AGENT_ROOTS_MAX - 1; i++) await delegate(h, c, ut.access_token);
    // Both read 99 live roots before either inserts its row.
    const arrived = meet(h, "create:agentGrant");
    const answers = await Promise.all([
      h.auth.handle(ask(c, ut.access_token)),
      h.auth.handle(ask(c, ut.access_token)),
    ]);
    h.meter.before = undefined;
    expect(arrived()).toBe(2);
    const live = await h.storage.findMany("agentGrant", [
      { field: "endedAt", op: "eq", value: null },
    ]);
    expect(live.length).toBeLessThanOrEqual(AGENT_ROOTS_MAX);
    // Each answer of 200 is a live root; each refusal left no row.
    const ok = answers.filter((r) => r.status === 200).length;
    expect(live).toHaveLength(AGENT_ROOTS_MAX - 1 + ok);
  });

  it.each(["root", "child"] as const)(
    "a delete of B after holderOf read it and before the insert of a %s for B: invalid_request, and no row and no refresh row of B stay",
    async (kind) => {
      const h = world();
      const c = await delegator(h);
      const b = await publicClient(h);
      const k = await dpopKey();
      const u = await signedIn(h);
      const ut = await userTokens(h, c, u.cookie, "read write delegate offline_access");
      const root =
        kind === "root" ? ut : await delegate(h, c, ut.access_token, { scope: "read delegate" });
      // The client auth reads C, then holderOf reads B: the delete of B runs right after that read.
      let reads = 0;
      let done = false;
      h.meter.before = async (call) => {
        if (call === "findOne:oauthClient") reads += 1;
        else if (reads === 2 && !done) {
          done = true;
          expect((await h.auth.api.oauth?.clients.delete({ clientId: b.id }))?.ok).toBe(true);
        }
      };
      const res = await h.auth.handle(
        ask(c, root.access_token, { target_client_id: b.id, dpop_jkt: k.jkt }),
      );
      h.meter.before = undefined;
      expect(done).toBe(true);
      expect([res.status, await res.json()]).toEqual([400, { error: "invalid_request" }]);
      for (const field of ["clientId", "rootClientId"] as const)
        expect(await h.storage.findMany("agentGrant", [{ field, op: "eq", value: b.id }])).toEqual(
          [],
        );
      expect(
        await h.storage.findMany("oauthToken", [{ field: "clientId", op: "eq", value: b.id }]),
      ).toEqual([]);
    },
  );

  it("rivals win each reserve try: 429 rate_limited after RESERVE_TRIES, and no child", async () => {
    const { h, c, ut } = await base();
    const root = await delegate(h, c, ut.access_token, { budget: '{"units":100}' });
    const pid = gidOf(root.access_token);
    let tries = 0;
    h.meter.before = async (call) => {
      if (call !== "update:agentGrant") return;
      tries += 1;
      const row = await grantOf(h, pid);
      await h.storage.update("agentGrant", byId(pid), { unitsLeft: (row.unitsLeft ?? 0) - 1 });
    };
    const res = await h.auth.handle(ask(c, root.access_token, { budget: '{"units":1}' }));
    h.meter.before = undefined;
    expect([res.status, await res.json()]).toEqual([429, { error: "rate_limited" }]);
    expect(tries).toBe(RESERVE_TRIES);
    expect(await grantOf(h, pid)).toMatchObject({ unitsLeft: 100 - RESERVE_TRIES, children: 0 });
  });

  it("the parent ends after the insert: invalid_request, and the own row ends with its reason; the parent is deleted: the own row goes", async () => {
    for (const rival of ["end", "delete"] as const) {
      const { h, c, ut } = await base({}, "read write offline_access");
      const root = await delegate(h, c, ut.access_token, { budget: '{"units":10}' });
      const pid = gidOf(root.access_token);
      rivalAfter(h, "create:agentGrant", () =>
        rival === "end"
          ? h.storage.update("agentGrant", byId(pid), userEnd(h))
          : h.storage.delete("agentGrant", byId(pid)),
      );
      const res = await h.auth.handle(ask(c, root.access_token, { budget: '{"units":5}' }));
      h.meter.before = undefined;
      expect([rival, res.status, await res.json()]).toEqual([
        rival,
        400,
        { error: "invalid_request" },
      ]);
      const own = await h.storage.findMany("agentGrant", [
        { field: "parentId", op: "eq", value: pid },
      ]);
      if (rival === "end") expect(own).toMatchObject([{ endReason: "user", endedBy: "u" }]);
      else expect(own).toEqual([]);
      for (const row of own)
        expect(
          await h.storage.findMany("oauthToken", [{ field: "grantId", op: "eq", value: row.id }]),
        ).toEqual([]);
    }
  });
});

describe("races at the spend of a use (memory, a race hook)", () => {
  it("two uses at once on one unit: one allow, one budget_exhausted, and 0 left", async () => {
    const { h, c, rs, ut } = await base();
    const t = await delegate(h, c, ut.access_token, { budget: '{"units":1}' });
    const arrived = meet(h, "update:agentGrant");
    const answers = await Promise.all([
      useAt(h, rs, useForm(t.access_token)),
      useAt(h, rs, useForm(t.access_token)),
    ]);
    h.meter.before = undefined;
    // The spend of each use, and the update of `seq` of the deny receipt of budget_exhausted
    // (plan 14b Task 5: a deny other than invalid_token and rate_limited has a receipt).
    expect(arrived()).toBe(3);
    expect(answers.map((a) => a.body)).toContainEqual(ALLOW);
    expect(answers.map((a) => a.body)).toContainEqual(deny("budget_exhausted"));
    expect((await grantOf(h, gidOf(t.access_token))).unitsLeft).toBe(0);
    expect(
      (await receiptsOf(h, gidOf(t.access_token))).map((r) => [r.seq, r.decision, r.reason]),
    ).toEqual([[1, "deny", "budget_exhausted"]]);
  });

  it("an end or a delete of the grant between the resolve and the spend: deny grant_ended, and no unit moved", async () => {
    for (const rival of ["end", "delete"] as const) {
      const { h, c, rs, ut } = await base();
      const t = await delegate(h, c, ut.access_token, { budget: '{"units":10}' });
      const gid = gidOf(t.access_token);
      rivalBefore(h, "update:agentGrant", () =>
        rival === "end"
          ? h.storage.update("agentGrant", byId(gid), userEnd(h))
          : h.storage.delete("agentGrant", byId(gid)),
      );
      expect(await useAt(h, rs, useForm(t.access_token))).toMatchObject({
        status: 200,
        body: deny("grant_ended"),
      });
      h.meter.before = undefined;
      if (rival === "end") expect((await grantOf(h, gid)).unitsLeft).toBe(10);
    }
  });

  it("rivals win each spend try: deny rate_limited after BUDGET_TRIES, and the use moved no unit", async () => {
    const { h, c, rs, ut } = await base();
    const t = await delegate(h, c, ut.access_token, { budget: '{"units":100}' });
    const gid = gidOf(t.access_token);
    h.meter.before = async (call) => {
      if (call !== "update:agentGrant") return;
      const row = await grantOf(h, gid);
      await h.storage.update("agentGrant", byId(gid), { unitsLeft: (row.unitsLeft ?? 0) - 1 });
    };
    expect(await useAt(h, rs, useForm(t.access_token))).toMatchObject({
      body: deny("rate_limited"),
    });
    h.meter.before = undefined;
    expect((await grantOf(h, gid)).unitsLeft).toBe(100 - BUDGET_TRIES);
  });

  it("units above the units left: budget_exhausted and no unit moved; the rest of the units allows; per_minute caps the uses", async () => {
    const { h, c, rs, ut } = await base();
    const t = await delegate(h, c, ut.access_token, { budget: '{"units":2,"per_minute":2}' });
    const gid = gidOf(t.access_token);
    expect(await useAt(h, rs, useForm(t.access_token, { units: "3" }))).toMatchObject({
      body: deny("budget_exhausted"),
    });
    expect((await grantOf(h, gid)).unitsLeft).toBe(2);
    expect(await useAt(h, rs, useForm(t.access_token, { units: "2" }))).toMatchObject({
      body: ALLOW,
    });
    // The third use of the minute: the rate rule denies before the budget rule.
    expect(await useAt(h, rs, useForm(t.access_token, { units: "0" }))).toMatchObject({
      body: deny("rate_limited"),
    });
    expect((await grantOf(h, gid)).unitsLeft).toBe(0);
  });
});

describe("the use route fields, the tokens it takes, and the caller of the api", () => {
  it("the rule live runs first: an ended grant over its rate denies grant_ended at the api, and counts no use", async () => {
    const { h, c, ut } = await base();
    const t = await delegate(h, c, ut.access_token, { budget: '{"units":10,"per_minute":1}' });
    const caller = await callerOf(h, t.access_token);
    expect(await useOf(h, caller)).toEqual({ ok: true, value: ALLOW });
    await h.storage.update("agentGrant", byId(gidOf(t.access_token)), userEnd(h));
    h.meter.limits = true;
    const r = await callsOf(h, () => useOf(h, caller));
    h.meter.limits = false;
    expect(r.value).toEqual({ ok: true, value: deny("grant_ended") });
    // No use counted: the rate limiter did not run. The deny receipt passes its own limiter
    // first (plan 14b ruling C20).
    expect(r.calls.filter((x) => x.startsWith("limit:"))).toEqual(["limit:agents-deny:grant"]);
  });

  it("a missing or empty token, a wrong tool, and a wrong effect answer 400; a plain token, a client token, and a token outside the resources of I deny invalid_token", async () => {
    const { h, c, rs, u, ut } = await base();
    const t = await delegate(h, c, ut.access_token, { budget: '{"units":10}' });
    const gid = gidOf(t.access_token);
    for (const body of [
      { tool: "search", effect: "read" },
      useForm(""),
      useForm(t.access_token, { tool: "" }),
      useForm(t.access_token, { tool: "a\u0007" }),
      useForm(t.access_token, { effect: "delete" }),
    ])
      expect(await useAt(h, rs, body)).toMatchObject({
        status: 400,
        body: { error: "invalid_request" },
      });
    const machine = await tokens(
      await h.auth.handle(
        tokenOf(rs, { grant_type: "client_credentials", resource: RESOURCE, scope: "read" }),
      ),
    );
    for (const token of [ut.access_token, recordCredential(machine.access_token)])
      expect(await useAt(h, rs, useForm(token))).toMatchObject({
        status: 200,
        body: deny("invalid_token"),
      });
    expect((await grantOf(h, gid)).unitsLeft).toBe(10);
    // A twin of two resources whose map shows I the resource RESOURCE only.
    const twin = h.twin({ [rs.id]: [RESOURCE] });
    const other = await userToken(twin, { id: c.id, auth: c.auth ?? "" }, u.cookie, OTHER_RESOURCE);
    const outside = await delegated(twin, { id: c.id, auth: c.auth ?? "" }, other.access_token, {
      units: 10,
    });
    const res = await twin.auth.handle(
      usePost(useForm(outside.access_token), { authorization: rs.auth ?? "" }),
    );
    expect(await res.json()).toEqual(deny("invalid_token"));
    expect((await grantOf(h, gidOf(outside.access_token))).unitsLeft).toBe(10);
  });

  it("the api: a session caller and an oauth caller of no grant answer invalid_body; a caller that disagrees with its grant answers invalid_token", async () => {
    const { h, c, u, ut } = await base();
    const t = await delegate(h, c, ut.access_token, { budget: '{"units":10}' });
    const v = await signedIn(h, "bob@example.com");
    const theirs = await delegate(h, c, (await userTokens(h, c, v.cookie)).access_token);
    const caller = await callerOf(h, t.access_token);
    if (caller.kind !== "oauth" || caller.agent === null) throw new Error("no agent caller");
    const session = await h.auth.caller(
      new Request(`${BASE_URL}/app`, { headers: { cookie: u.cookie } }),
    );
    const plain = await h.auth.caller(
      new Request(`${RESOURCE}/x`, { headers: { authorization: `Bearer ${ut.access_token}` } }),
    );
    // A caller that the app built by hand with each oauth field and another kind is no oauth caller.
    const badShapes = [
      { ...caller, kind: "session" },
      { ...caller, user: null },
      { ...caller, agent: { grantId: caller.agent.grantId, purpose: 7 } },
      { ...caller, clientId: 7 },
      { ...caller, expiresAt: "tomorrow" },
    ];
    for (const c0 of [session, plain, null, ...badShapes])
      expect(await useOf(h, c0)).toEqual({ ok: false, code: "invalid_body", status: 400 });
    for (const forged of [
      { ...caller, agent: { ...caller.agent, grantId: gidOf(theirs.access_token) } },
      { ...caller, agent: { ...caller.agent, purpose: "send mail" } },
      { ...caller, user: { ...caller.user, id: v.user.id } },
      { ...caller, clientId: "cl_other" },
      { ...caller, resource: OTHER_RESOURCE },
    ])
      expect(await useOf(h, forged)).toEqual({ ok: true, value: deny("invalid_token") });
    expect((await grantOf(h, gidOf(t.access_token))).unitsLeft).toBe(10);
    expect(await useOf(h, { ...caller })).toEqual({ ok: true, value: ALLOW });
  });
});

describe("the refresh of an agent grant", () => {
  /** C, U with offline_access, and a root R of read with a refresh token. */
  async function refreshWorld(extra: Partial<AuthConfig> = {}) {
    const w = await base(extra);
    const root = await delegate(w.h, w.c, w.ut.access_token, { budget: '{"units":10}' });
    expect(root.refresh_token).toMatch(/^or_/);
    const refresh = (extraForm: Record<string, string> = {}, auth = w.h.auth) =>
      auth.handle(
        tokenOf(w.c, {
          grant_type: "refresh_token",
          refresh_token: root.refresh_token ?? "",
          ...extraForm,
        }),
      );
    const unspent = async () =>
      (
        await w.h.storage.findOne("oauthToken", [
          { field: "tokenHash", op: "eq", value: await sha256Hex(root.refresh_token ?? "") },
        ])
      )?.usedAt ?? null;
    return { ...w, root, refresh, unspent };
  }

  it("a wider scope answers invalid_scope; at a core with agents false the refresh answers invalid_grant; the row stays unspent", async () => {
    const { h, refresh, unspent } = await refreshWorld();
    const wide = await refresh({ scope: "read write" });
    expect([wide.status, await wide.json()]).toEqual([400, { error: "invalid_scope" }]);
    const off = oauthHandle({
      oauth: TWO_RESOURCES.oauth,
      agents: false,
      storage: h.storage,
      clock: h.clock,
    });
    const offAnswer = await refresh({}, off.auth);
    expect([offAnswer.status, await offAnswer.json()]).toEqual([400, { error: "invalid_grant" }]);
    expect(await unspent()).toBeNull();
    const next = await tokens(await refresh());
    expect(claimsOf(next.access_token)).toMatchObject({ scope: "read" });
  });

  it("an end of the grant during its refresh: the new refresh row goes, and the answer is invalid_grant", async () => {
    const { h, root, refresh } = await refreshWorld();
    const gid = gidOf(root.access_token);
    rivalBefore(h, "create:oauthToken", () =>
      h.storage.update("agentGrant", byId(gid), userEnd(h)),
    );
    const res = await refresh();
    h.meter.before = undefined;
    expect([res.status, await res.json()]).toEqual([400, { error: "invalid_grant" }]);
    const rows = await h.storage.findMany("oauthToken", [
      { field: "grantId", op: "eq", value: gid },
    ]);
    expect(rows.filter((r) => r.usedAt === null)).toEqual([]);
  });

  it("after the revoke of the grant by its id the refresh answers invalid_grant and gives no token", async () => {
    const { h, u, root, refresh, unspent } = await refreshWorld();
    await h.auth.handle(
      post(
        "/auth/oauth/grants/revoke",
        { grantId: gidOf(root.access_token) },
        { cookie: u.cookie },
      ),
    );
    const res = await refresh();
    expect([res.status, await res.json()]).toEqual([400, { error: "invalid_grant" }]);
    expect(await unspent()).toBeNull();
  });

  it("a bound grant of a confidential B: its refresh row is unbound, and a refresh with no proof or a proof of K2 answers invalid_dpop_proof", async () => {
    const h = world();
    const c = await delegator(h);
    const b = await made(h, {
      name: "Agent app",
      authMethod: "client_secret_basic",
      redirectUris: ["https://agent.example.net/callback"],
      grantTypes: ["authorization_code", "refresh_token"],
    });
    const [k, k2] = [await dpopKey(), await dpopKey()];
    const u = await signedIn(h);
    const ut = await userTokens(h, c, u.cookie, "read write delegate offline_access");
    const t = await delegate(h, c, ut.access_token, { target_client_id: b.id, dpop_jkt: k.jkt });
    const body = { grant_type: "refresh_token", refresh_token: t.refresh_token ?? "" };
    for (const proof of [null, await proofOf(h, k2)]) {
      const res = await h.auth.handle(tokenOf(b, body, proof));
      expect([res.status, await res.json()]).toEqual([400, { error: "invalid_dpop_proof" }]);
    }
    const next = await tokens(await h.auth.handle(tokenOf(b, body, await proofOf(h, k))));
    expect(claimsOf(next.access_token).cnf).toEqual({ jkt: k.jkt });
  });
});

describe("the second tree end of a reuse (ruling R18)", () => {
  /**
   * A reuse ends the trees of the user and the client, revokes the family, and
   * ends the trees again. A delegation of another token of the same user and
   * client lands between the two ends: only the second end can reach its root.
   */
  const lateRoot = (h: World, c: Party, subject: string) => {
    const late = { id: "" };
    rivalAfter(h, "update:agentGrant", async () => {
      late.id = gidOf((await delegate(h, c, subject)).access_token);
    });
    return late;
  };

  it("code reuse: a root that a delegation inserts between the two ends ends at the second, with reason reuse", async () => {
    const h = world();
    const c = await delegator(h);
    const u = await signedIn(h);
    const p = await pkce();
    const { code } = await authorized(h, u.cookie, {
      clientId: c.id,
      challenge: p.challenge,
      scope: "read write",
    });
    const body = {
      grant_type: "authorization_code",
      code,
      code_verifier: p.verifier,
      redirect_uri: REDIRECT,
      resource: RESOURCE,
    };
    const ut = await tokens(await h.auth.handle(tokenOf(c, body)));
    const late = lateRoot(h, c, ut.access_token);
    const again = await h.auth.handle(tokenOf(c, body));
    h.meter.before = undefined;
    expect([again.status, await again.json()]).toEqual([400, { error: "invalid_grant" }]);
    expect(late.id).toMatch(/^ag_/);
    expect(await grantOf(h, late.id)).toMatchObject({ endReason: "reuse" });
  });

  it("refresh reuse: a root that a delegation inserts between the two ends ends at the second, with reason reuse", async () => {
    const { h, c, u, ut } = await base();
    // Another token of U and C, with no refresh family of its own: a root of the short life.
    const other = await userTokens(h, c, u.cookie, "read write");
    const refresh = { grant_type: "refresh_token", refresh_token: ut.refresh_token ?? "" };
    await tokens(await h.auth.handle(tokenOf(c, refresh)));
    // Past the reuse window, the spent row is a copy.
    h.clock.advance(REUSE_WINDOW_MAX_S * 1000);
    const late = lateRoot(h, c, other.access_token);
    const again = await h.auth.handle(tokenOf(c, refresh));
    h.meter.before = undefined;
    expect([again.status, await again.json()]).toEqual([400, { error: "invalid_grant" }]);
    expect(late.id).toMatch(/^ag_/);
    expect(await grantOf(h, late.id)).toMatchObject({ endReason: "reuse" });
  });
});

describe("claims that core never signs, signed by the key of core", () => {
  it("each changed agent claim is no caller and no use; the same claims signed again pass; agents false takes no agent token", async () => {
    const { h, c, rs, u, ut } = await base();
    const k = await dpopKey();
    const t = await delegate(h, c, ut.access_token, { budget: '{"units":10}' });
    const bound = await delegate(h, c, ut.access_token, {}, await proofOf(h, k));
    const claims = claimsOf(t.access_token);
    const signed = (over: Record<string, unknown>, from = claims) =>
      signToken(h.config, ACCESS_TOKEN_TYPE, { ...from, jti: crypto.randomUUID(), ...over }).then(
        recordCredential,
      );
    const at = (token: string) =>
      h.auth.caller(
        new Request(`${RESOURCE}/x`, { headers: { authorization: `Bearer ${token}` } }),
      );
    expect(await at(await signed({}))).toMatchObject({ kind: "oauth" });
    const { gid: _gid, purpose: _purpose, act: _act, ...plain } = claims;
    // A grant of user V by C, and a grant of U by another client D: real rows of other holders.
    const v = await signedIn(h, "bob@example.com");
    const ofV = gidOf(
      (await delegate(h, c, (await userTokens(h, c, v.cookie)).access_token)).access_token,
    );
    const d = await delegator(h);
    const ofD = gidOf(
      (await delegate(h, d, (await userTokens(h, d, u.cookie)).access_token)).access_token,
    );
    const forged = [
      await signed({ gid: 42 }),
      await signed({ gid: "" }),
      await signed({ purpose: 7 }),
      await signed({ purpose: "send mail" }),
      await signed({ act: "x" }),
      await signed({ act: undefined }),
      await signed({ gid: ofV, act: { sub: ofV, client_id: c.id } }),
      await signed({ gid: ofD, act: { sub: ofD, client_id: c.id } }),
      await signed({ act: { sub: "ag_other", client_id: c.id } }),
      await signed({ act: { sub: claims.gid, client_id: "cl_other" } }),
      await signed({ scope: "read write" }),
      await signed({ sub: c.id }),
      await signed({ purpose: "sort mail" }, plain),
      await signed({ act: claims.act }, plain),
      // A token of a bound grant with no cnf.
      await signed({ cnf: undefined }, claimsOf(bound.access_token)),
    ];
    for (const [i, token] of forged.entries()) {
      expect({ i, caller: await at(token) }).toEqual({ i, caller: null });
      expect({ i, use: (await useAt(h, rs, useForm(token))).body }).toEqual({
        i,
        use: deny("invalid_token"),
      });
    }
    expect((await grantOf(h, gidOf(t.access_token))).unitsLeft).toBe(10);
    // A twin of two resources on the same storage and keys: the grant is of RESOURCE, the forged aud is the other.
    const twin = h.twin({ [rs.id]: [RESOURCE] });
    const otherAud = recordCredential(
      await signToken(twin.config, ACCESS_TOKEN_TYPE, {
        ...claims,
        jti: crypto.randomUUID(),
        aud: OTHER_RESOURCE,
      }),
    );
    expect(
      await twin.auth.caller(
        new Request(`${OTHER_RESOURCE}/x`, { headers: { authorization: `Bearer ${otherAud}` } }),
      ),
    ).toBeNull();
    const off = oauthHandle({
      oauth: TWO_RESOURCES.oauth,
      agents: false,
      storage: h.storage,
      clock: h.clock,
    });
    expect(
      await off.auth.caller(
        new Request(`${RESOURCE}/x`, { headers: { authorization: `Bearer ${t.access_token}` } }),
      ),
    ).toBeNull();
  });
});
