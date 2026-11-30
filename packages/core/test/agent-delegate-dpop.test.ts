import { describe, expect, it } from "vitest";
import type { AuthConfig } from "../src/config.js";
import { signToken } from "../src/engine/jwt.js";
import { ACCESS_TOKEN_URN, EXCHANGE_GRANT } from "../src/engine/oauth-grant-types.js";
import type { TokenAnswer } from "../src/engine/oauth-token.js";
import type { AuthEvent } from "../src/observe/port.js";
import { ACCESS_TOKEN_TYPE } from "../src/primitives/credentials.js";
import { decodeJws } from "../src/primitives/jwk.js";
import type { StorageAdapter } from "../src/storage/port.js";
import { BASE_URL, recordCredential } from "./helpers.js";
import {
  authorized,
  basicHeader,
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
 * The DPoP rules of a delegation (plan 14a Task 6, rules D1 to D4, ruling
 * R5). K and K2 are keys that the test makes at run time. P is a public
 * client and S a confidential client, each with the exchange grant and the
 * refresh grant. RFC 9449 sections 5, 7, and 10 read 2026-11-27.
 */

const SCOPES = { read: "Read your mail", write: "Change your mail" };
const FULL = ["authorization_code", "refresh_token", EXCHANGE_GRANT];
const TOKEN_URL = `${BASE_URL}/auth/oauth/token`;
const WRITE_RE = /^(create|createMany|update|delete|deleteRows|transaction):/;

type Tokens = TokenAnswer & { issued_token_type?: string };

/** The routes of one config over a storage that logs each call while `log.calls` is not null. */
function world(extra: Partial<AuthConfig> = {}) {
  const outer = oauthHandle();
  const base = outer.storage;
  const log: { calls: string[] | null } = { calls: null };
  const wrapped = new Proxy(base, {
    get(target, key, receiver) {
      const value = Reflect.get(target, key, receiver) as unknown;
      if (typeof value !== "function") return value;
      return (...args: unknown[]) => {
        log.calls?.push(`${String(key)}:${typeof args[0] === "string" ? args[0] : ""}`);
        return (value as (...a: unknown[]) => unknown).apply(target, args);
      };
    },
  }) as StorageAdapter;
  const batches: AuthEvent[][] = [];
  const h = oauthHandle({
    oauth: {
      resources: [RESOURCE, OTHER_RESOURCE],
      scopes: SCOPES,
      registration: { cimd: false, dynamic: true },
    },
    observe: { sink: { write: (b: readonly AuthEvent[]) => void batches.push([...b]) } },
    storage: wrapped,
    clock: outer.clock,
    ...extra,
  });
  const events = async () => {
    await h.auth.observe.flush();
    return batches.flat();
  };
  return { ...h, storage: base, clock: outer.clock, log, events };
}
type World = ReturnType<typeof world>;

/** A client of the test: `auth` is the Basic header of S, or null for P. */
interface Client {
  id: string;
  auth: string | null;
}

async function clientOf(h: World, kind: "public" | "confidential"): Promise<Client> {
  const clients = h.auth.api.oauth?.clients;
  if (!clients) throw new Error("oauth is off");
  const made = await clients.create({
    name: kind === "public" ? "Public app" : "Secret app",
    authMethod: kind === "public" ? "none" : "client_secret_basic",
    redirectUris: [REDIRECT],
    grantTypes: FULL,
  });
  if (!made.ok) throw new Error(made.error);
  const secret = made.value.clientSecret;
  if (kind === "public") return { id: made.value.client.id, auth: null };
  if (!secret) throw new Error("create answered no secret");
  return {
    id: made.value.client.id,
    auth: basicHeader(made.value.client.id, recordCredential(secret)),
  };
}

const nowS = (h: World) => Math.floor(h.clock.now().getTime() / 1000);

/** A proof of `key` for the token route, unless `input` names another target. */
const proofOf = (h: World, key: DpopKey, input: { htu?: string; htm?: string } = {}) =>
  key.proof({
    htu: input.htu ?? TOKEN_URL,
    iat: nowS(h),
    ...(input.htm ? { htm: input.htm } : {}),
  });

/** A token request of client `c`: P names itself with `client_id`, S with Basic. */
function request(c: Client, body: Record<string, string>, proof: string | null): Request {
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

/** The user tokens of `c` through the code exchange; bound to `key` when a key is given. */
async function userTokens(h: World, c: Client, key: DpopKey | null): Promise<Tokens> {
  const s = await signedIn(h);
  const p = await pkce();
  const { code } = await authorized(h, s.cookie, {
    clientId: c.id,
    challenge: p.challenge,
    scope: "read write offline_access",
  });
  const body = {
    grant_type: "authorization_code",
    code,
    code_verifier: p.verifier,
    redirect_uri: REDIRECT,
    resource: RESOURCE,
  };
  const t = await tokens(await h.auth.handle(request(c, body, key ? await proofOf(h, key) : null)));
  expect(t.token_type).toBe(key ? "DPoP" : "Bearer");
  return t;
}

const delegation = (subject: string) => ({
  grant_type: EXCHANGE_GRANT,
  subject_token: subject,
  subject_token_type: ACCESS_TOKEN_URN,
  scope: "read",
  purpose: "sort mail",
  agent_name: "sorter",
});

const delegatePost = (c: Client, subject: string, proof: string | null) =>
  request(c, delegation(subject), proof);

const claimsOf = (jwt: string) => decodeJws(jwt)?.payload as Record<string, unknown>;
const gidOf = (t: Tokens) => String(claimsOf(t.access_token).gid);
const grants = (h: World) => h.storage.findMany("agentGrant", []);
async function grantOf(h: World, id: string) {
  const row = await h.storage.findOne("agentGrant", [{ field: "id", op: "eq", value: id }]);
  if (!row) throw new Error(`no grant ${id}`);
  return row;
}
const refreshRowsOf = (h: World, id: string) =>
  h.storage.findMany("oauthToken", [{ field: "grantId", op: "eq", value: id }]);

/**
 * The request answers 400 `invalid_dpop_proof` and makes no write but the
 * spend of its own proof (`create:verification`, at the route): no grant
 * row, no refresh row, no unit, no child count.
 */
async function refusedProof(h: World, req: Request) {
  h.log.calls = [];
  const res = await h.auth.handle(req);
  const calls = h.log.calls;
  h.log.calls = null;
  expect({ status: res.status, body: await res.json() }).toEqual({
    status: 400,
    body: { error: "invalid_dpop_proof" },
  });
  const writes = calls.filter((c) => WRITE_RE.test(c));
  expect(writes.filter((c) => c !== "create:verification")).toEqual([]);
  return writes;
}

/**
 * The request answers 400 `invalid_request` and makes no write but the spend
 * of its own proof: `resolveAccessToken` refuses the subject token, because
 * its `cnf` and the key of its grant row differ (plan 14a Task 8).
 */
async function refusedSubject(h: World, req: Request) {
  h.log.calls = [];
  const res = await h.auth.handle(req);
  const calls = h.log.calls;
  h.log.calls = null;
  expect({ status: res.status, body: await res.json() }).toEqual({
    status: 400,
    body: { error: "invalid_request" },
  });
  expect(calls.filter((c) => WRITE_RE.test(c) && c !== "create:verification")).toEqual([]);
}

/** The `code` of each `agents.delegate` failure, in order. */
const failureCodes = async (h: World) =>
  (await h.events())
    .filter((e) => e.name === "agents.delegate" && e.outcome === "failure")
    .map((e) => e.code);

describe("the DPoP rules of a delegation (plan 14a Task 6)", () => {
  it("stolen bearer (review line 1, R5): a bearer token of P with no proof answers invalid_dpop_proof and writes nothing", async () => {
    const h = world();
    const p = await clientOf(h, "public");
    const u = await userTokens(h, p, null);
    const writes = await refusedProof(h, delegatePost(p, u.access_token, null));
    expect(writes).toEqual([]);
    expect(await grants(h)).toEqual([]);
    expect(
      await h.storage.findMany("oauthToken", [{ field: "grantId", op: "ne", value: null }]),
    ).toEqual([]);
    expect(await failureCodes(h)).toEqual(["invalid_dpop_proof"]);
  });

  it("bearer with proof (R5): a bearer token of P with a proof of K answers invalid_dpop_proof", async () => {
    const h = world();
    const k = await dpopKey();
    const p = await clientOf(h, "public");
    const u = await userTokens(h, p, null);
    await refusedProof(h, delegatePost(p, u.access_token, await proofOf(h, k)));
    expect(await grants(h)).toEqual([]);
    expect(await failureCodes(h)).toEqual(["invalid_dpop_proof"]);
  });

  it("public bound: a token of P bound to K with a proof of K gives a grant and a refresh row bound to K", async () => {
    const h = world();
    const k = await dpopKey();
    const p = await clientOf(h, "public");
    const u = await userTokens(h, p, k);
    const t = await tokens(
      await h.auth.handle(delegatePost(p, u.access_token, await proofOf(h, k))),
    );
    expect(t.token_type).toBe("DPoP");
    expect(t.refresh_token).toMatch(/^or_/);
    expect(claimsOf(t.access_token).cnf).toEqual({ jkt: k.jkt });
    expect((await grantOf(h, gidOf(t))).dpopJkt).toBe(k.jkt);
    const fresh = await refreshRowsOf(h, gidOf(t));
    expect(fresh.map((r) => r.dpopJkt)).toEqual([k.jkt]);
  });

  it("a stolen bound grant token of P with no proof answers invalid_dpop_proof, moves no unit, and counts no child", async () => {
    const h = world();
    const k = await dpopKey();
    const p = await clientOf(h, "public");
    const u = await userTokens(h, p, k);
    const root = await tokens(
      await h.auth.handle(
        request(p, { ...delegation(u.access_token), budget: '{"units":10}' }, await proofOf(h, k)),
      ),
    );
    const before = await grantOf(h, gidOf(root));
    const writes = await refusedProof(
      h,
      request(p, { ...delegation(root.access_token), budget: '{"units":5}' }, null),
    );
    expect(writes).toEqual([]);
    expect(await grantOf(h, before.id)).toEqual(before);
    expect(before).toMatchObject({ unitsLeft: 10, children: 0 });
    expect(await grants(h)).toHaveLength(1);
  });

  it("other key (D1): a token of S bound to K with a proof of K2 answers invalid_dpop_proof", async () => {
    const h = world();
    const [k, k2] = [await dpopKey(), await dpopKey()];
    const s = await clientOf(h, "confidential");
    const u = await userTokens(h, s, k);
    await refusedProof(h, delegatePost(s, u.access_token, await proofOf(h, k2)));
    expect(await grants(h)).toEqual([]);
    expect(await failureCodes(h)).toEqual(["invalid_dpop_proof"]);
  });

  it("no proof (D1): a token of S bound to K with no proof answers invalid_dpop_proof", async () => {
    const h = world();
    const k = await dpopKey();
    const s = await clientOf(h, "confidential");
    const u = await userTokens(h, s, k);
    expect(await refusedProof(h, delegatePost(s, u.access_token, null))).toEqual([]);
    expect(await grants(h)).toEqual([]);
    expect(await failureCodes(h)).toEqual(["invalid_dpop_proof"]);
  });

  it("required (D3): with agents.dpop required, a bearer token of S with no proof answers invalid_dpop_proof", async () => {
    const h = world({ agents: { dpop: "required" } });
    const s = await clientOf(h, "confidential");
    const u = await userTokens(h, s, null);
    expect(await refusedProof(h, delegatePost(s, u.access_token, null))).toEqual([]);
    expect(await grants(h)).toEqual([]);
    expect(await failureCodes(h)).toEqual(["invalid_dpop_proof"]);
  });

  it("required with proof: the same request with a proof of K gives a grant bound to K", async () => {
    const h = world({ agents: { dpop: "required" } });
    const k = await dpopKey();
    const s = await clientOf(h, "confidential");
    const u = await userTokens(h, s, null);
    const t = await tokens(
      await h.auth.handle(delegatePost(s, u.access_token, await proofOf(h, k))),
    );
    expect(t.token_type).toBe("DPoP");
    expect((await grantOf(h, gidOf(t))).dpopJkt).toBe(k.jkt);
  });

  it("when offered: a bearer token of S with no proof gives a Bearer grant with no key", async () => {
    const h = world();
    const s = await clientOf(h, "confidential");
    const u = await userTokens(h, s, null);
    const t = await tokens(await h.auth.handle(delegatePost(s, u.access_token, null)));
    expect(t.token_type).toBe("Bearer");
    expect(claimsOf(t.access_token).cnf).toBeUndefined();
    expect((await grantOf(h, gidOf(t))).dpopJkt).toBeNull();
  });

  it("when offered with proof: a bearer token of S with a proof of K gives a grant of K and an unbound refresh row", async () => {
    const h = world();
    const k = await dpopKey();
    const s = await clientOf(h, "confidential");
    const u = await userTokens(h, s, null);
    const t = await tokens(
      await h.auth.handle(delegatePost(s, u.access_token, await proofOf(h, k))),
    );
    expect(t.token_type).toBe("DPoP");
    expect(claimsOf(t.access_token).cnf).toEqual({ jkt: k.jkt });
    expect((await grantOf(h, gidOf(t))).dpopJkt).toBe(k.jkt);
    // RFC 9449 section 5: the client auth of S ties its refresh token to S.
    const fresh = await refreshRowsOf(h, gidOf(t));
    expect(fresh.map((r) => r.dpopJkt)).toEqual([null]);
  });

  it("bound parent (D4): a child of a grant of K needs a proof of K and binds to K", async () => {
    const h = world();
    const [k, k2] = [await dpopKey(), await dpopKey()];
    const s = await clientOf(h, "confidential");
    const u = await userTokens(h, s, null);
    const root = await tokens(
      await h.auth.handle(delegatePost(s, u.access_token, await proofOf(h, k))),
    );
    await refusedProof(h, delegatePost(s, root.access_token, null));
    await refusedProof(h, delegatePost(s, root.access_token, await proofOf(h, k2)));
    expect((await grantOf(h, gidOf(root))).children).toBe(0);
    const child = await tokens(
      await h.auth.handle(delegatePost(s, root.access_token, await proofOf(h, k))),
    );
    expect(child.token_type).toBe("DPoP");
    expect(claimsOf(child.access_token).cnf).toEqual({ jkt: k.jkt });
    expect(await grantOf(h, gidOf(child))).toMatchObject({ dpopJkt: k.jkt, parentId: gidOf(root) });
  });

  it("bound parent (D4), defense (state core cannot reach): a grant row and its token of different keys answer invalid_request for each key", async () => {
    // A defense row. No path of core makes this state: a grant token carries the cnf of its row.
    // Since plan 14a Task 8, resolveAccessToken refuses such a token before the key check of
    // the delegation, so the subject is not valid (RFC 8693 section 2.2.2).
    const h = world();
    const [k, k2] = [await dpopKey(), await dpopKey()];
    const s = await clientOf(h, "confidential");
    const u = await userTokens(h, s, null);
    const root = await tokens(
      await h.auth.handle(delegatePost(s, u.access_token, await proofOf(h, k))),
    );
    await h.storage.update("agentGrant", [{ field: "id", op: "eq", value: gidOf(root) }], {
      dpopJkt: k2.jkt,
    });
    await refusedSubject(h, delegatePost(s, root.access_token, await proofOf(h, k)));
    await refusedSubject(h, delegatePost(s, root.access_token, await proofOf(h, k2)));
    expect(await grants(h)).toHaveLength(1);
  });

  it("bound parent (D4), defense against a later defect: a token of a grant of K with no cnf is no subject and no caller", async () => {
    // A defense row. A later path that issues grant tokens from the row (the refresh of
    // Task 8) can drop cnf by a defect. The product signer makes that token here. Since
    // plan 14a Task 8 the resolve refuses it: as a Bearer it would pass each resource.
    const h = world();
    const k = await dpopKey();
    const s = await clientOf(h, "confidential");
    const u = await userTokens(h, s, null);
    const root = await tokens(
      await h.auth.handle(delegatePost(s, u.access_token, await proofOf(h, k))),
    );
    const { cnf, ...claims } = claimsOf(root.access_token);
    expect(cnf).toEqual({ jkt: k.jkt });
    const bare = recordCredential(await signToken(h.config, ACCESS_TOKEN_TYPE, claims));
    expect(claimsOf(bare).cnf).toBeUndefined();
    expect((await grantOf(h, gidOf(root))).dpopJkt).toBe(k.jkt);
    await refusedSubject(h, delegatePost(s, bare, null));
    await refusedSubject(h, delegatePost(s, bare, await proofOf(h, k)));
    expect((await grantOf(h, gidOf(root))).children).toBe(0);
    const atResource = new Request(`${RESOURCE}/tools`, {
      headers: { authorization: `Bearer ${bare}` },
    });
    expect(await h.auth.caller(atResource)).toBeNull();
  });

  it("replay: one proof sent to two exchanges; the second answers invalid_dpop_proof", async () => {
    const h = world();
    const k = await dpopKey();
    const s = await clientOf(h, "confidential");
    const u = await userTokens(h, s, null);
    const proof = await proofOf(h, k);
    await tokens(await h.auth.handle(delegatePost(s, u.access_token, proof)));
    // The second spend of the jti is the one write: the unique key refuses it.
    expect(await refusedProof(h, delegatePost(s, u.access_token, proof))).toEqual([
      "create:verification",
    ]);
    expect(await grants(h)).toHaveLength(1);
  });

  it("wrong target: a proof of the right key for /oauth/introspect, or for GET, answers invalid_dpop_proof", async () => {
    const h = world();
    const k = await dpopKey();
    const p = await clientOf(h, "public");
    const u = await userTokens(h, p, k);
    const introspect = `${BASE_URL}/auth/oauth/introspect`;
    for (const target of [{ htu: introspect }, { htm: "GET" }])
      expect(
        await refusedProof(h, delegatePost(p, u.access_token, await proofOf(h, k, target))),
      ).toEqual([]);
    expect(await grants(h)).toEqual([]);
    await tokens(await h.auth.handle(delegatePost(p, u.access_token, await proofOf(h, k))));
  });
});
