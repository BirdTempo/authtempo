import { afterEach, describe, expect, it, vi } from "vitest";
import { publicKeySet, rotateKey, verifyLocal } from "../src/engine/jwt.js";
import { TRACE_HEADER } from "../src/observe/trace.js";
import { fromBase64Url, toBase64Url } from "../src/primitives/crypto.js";
import { ID_RE, newId } from "../src/primitives/ids.js";
import { BASE_URL } from "./helpers.js";
import {
  authorized,
  exchange,
  type Handle,
  oauthHandle,
  pkce,
  RESOURCE,
  registered,
  signedIn,
} from "./oauth-helpers.js";
import { type DpopKey, dpopKey } from "./support/dpop-key.js";

// A kid that core cannot have made gets the answer of a kid that no row has,
// with the same headers, and it costs no read.

const USERINFO_URL = `${BASE_URL}/auth/oauth/userinfo`;
const enc = new TextEncoder();
const dec = new TextDecoder();

/** The shape of a kid of core, and no row has it. */
const UNKNOWN = "01JA0000000000000000000000";

/** Each value is refused by its shape. */
const MALFORMED: readonly [name: string, kid: string][] = [
  ["a NUL", "\u0000"],
  ["a NUL at the end of a kid of core's length", `${UNKNOWN.slice(0, 25)}\u0000`],
  ["a lone high surrogate", "\uD800"],
  ["a lone low surrogate in a kid of core's length", `${UNKNOWN.slice(0, 25)}\uDC00`],
  ["an empty kid", ""],
  ["25 characters", UNKNOWN.slice(0, 25)],
  ["27 characters", `${UNKNOWN}0`],
  ["a line feed after 26 characters", `${UNKNOWN}\n`],
  ["a lower case letter", UNKNOWN.toLowerCase()],
  ["65 characters", "0".repeat(65)],
];

/** `token` with another kid in its header. The payload and the signature stay. */
function withKid(token: string, kid: string): string {
  const [head = "", body = "", sig = ""] = token.split(".");
  const header = JSON.parse(dec.decode(fromBase64Url(head))) as Record<string, unknown>;
  const text = JSON.stringify({ ...header, kid });
  return `${toBase64Url(enc.encode(text))}.${body}.${sig}`;
}

interface World {
  h: Handle;
  cookie: string;
  sessionId: string;
  key: DpopKey;
  /** A session JWT, an ID token, an access token, and an access token of `key`. */
  session: string;
  idToken: string;
  access: string;
  bound: string;
}

const nowS = (h: Handle) => Math.floor(h.clock.now().getTime() / 1000);

/** The tokens of one signed-in user, each from the route that makes it. */
async function world(): Promise<World> {
  const h = oauthHandle();
  const s = await signedIn(h);
  const key = await dpopKey();
  const clientId = await registered(h);
  const issue = async (proof?: string) => {
    const p = await pkce();
    const { code } = await authorized(h, s.cookie, {
      clientId,
      challenge: p.challenge,
      scope: "openid mcp:read",
    });
    const req = exchange(code, clientId, p.verifier);
    if (proof !== undefined) req.headers.set("dpop", proof);
    const res = await h.auth.handle(req);
    if (res.status !== 200) throw new Error(`the exchange answered ${res.status}`);
    return (await res.json()) as { access_token: string; id_token: string };
  };
  const plain = await issue();
  const bound = await issue(await key.proof({ htu: `${BASE_URL}/auth/oauth/token`, iat: nowS(h) }));
  const minted = await h.auth.handle(
    new Request(`${BASE_URL}/auth/token`, { headers: { cookie: s.cookie } }),
  );
  if (minted.status !== 200) throw new Error(`GET /token answered ${minted.status}`);
  return {
    h,
    cookie: s.cookie,
    sessionId: s.session.id,
    key,
    session: ((await minted.json()) as { token: string }).token,
    idToken: plain.id_token,
    access: plain.access_token,
    bound: bound.access_token,
  };
}

/** A proof of `w.key` for `token` at `htu`. */
const proofFor = (w: World, token: string, htu: string) =>
  w.key.proof({ htu, htm: "GET", iat: nowS(w.h), accessToken: token });

/** Each header of an answer but the trace id, which is new for each request. */
const headersOf = (res: Response) =>
  Object.fromEntries([...res.headers].filter(([name]) => name !== TRACE_HEADER));

/** The parts of an answer that a client can see. */
async function seen(res: Response) {
  return {
    status: res.status,
    body: await res.text(),
    challenge: res.headers.get("www-authenticate"),
    headers: headersOf(res),
  };
}

/** The headers of the route answers are compared with each other, not with a list. */
const HEADERS = expect.objectContaining({ "cache-control": expect.any(String) });

interface Call {
  name: string;
  /** The good token of the call. */
  token(w: World): string;
  /** The call with `token` in the place of the good token. */
  run(w: World, token: string): Promise<unknown>;
  /** The answer for an unknown kid. */
  unknown: unknown;
  /** The answer for the good token. */
  good: unknown;
}

const CALLS: readonly Call[] = [
  {
    name: "POST /token/live",
    token: (w) => w.session,
    run: async (w, token) =>
      seen(
        await w.h.auth.handle(
          new Request(`${BASE_URL}/auth/token/live`, {
            method: "POST",
            headers: { authorization: `Bearer ${token}` },
          }),
        ),
      ),
    unknown: { status: 401, body: '{"error":"unauthorized"}', challenge: null, headers: HEADERS },
    good: { status: 200, body: '{"live":true}', challenge: null, headers: HEADERS },
  },
  {
    name: "GET /oauth/userinfo with Bearer",
    token: (w) => w.access,
    run: async (w, token) =>
      seen(
        await w.h.auth.handle(
          new Request(USERINFO_URL, { headers: { authorization: `Bearer ${token}` } }),
        ),
      ),
    unknown: {
      status: 401,
      body: '{"error":"invalid_token"}',
      challenge: expect.stringMatching(/^Bearer error="invalid_token", DPoP /),
      headers: HEADERS,
    },
    good: {
      status: 200,
      body: expect.stringContaining('"sub"'),
      challenge: null,
      headers: HEADERS,
    },
  },
  {
    name: "POST /oauth/userinfo with Bearer",
    token: (w) => w.access,
    run: async (w, token) =>
      seen(
        await w.h.auth.handle(
          new Request(USERINFO_URL, {
            method: "POST",
            headers: { authorization: `Bearer ${token}` },
          }),
        ),
      ),
    unknown: {
      status: 401,
      body: '{"error":"invalid_token"}',
      challenge: expect.stringMatching(/^Bearer error="invalid_token", DPoP /),
      headers: HEADERS,
    },
    good: {
      status: 200,
      body: expect.stringContaining('"sub"'),
      challenge: null,
      headers: HEADERS,
    },
  },
  {
    name: "GET /oauth/userinfo with DPoP",
    token: (w) => w.bound,
    run: async (w, token) =>
      seen(
        await w.h.auth.handle(
          new Request(USERINFO_URL, {
            headers: {
              authorization: `DPoP ${token}`,
              dpop: await proofFor(w, token, USERINFO_URL),
            },
          }),
        ),
      ),
    unknown: {
      status: 401,
      body: '{"error":"invalid_token"}',
      challenge: expect.stringMatching(/^DPoP error="invalid_token", /),
      headers: HEADERS,
    },
    good: {
      status: 200,
      body: expect.stringContaining('"sub"'),
      challenge: null,
      headers: HEADERS,
    },
  },
  {
    name: "GET /oauth/end-session with id_token_hint",
    token: (w) => w.idToken,
    run: async (w, token) => {
      const query = new URLSearchParams({
        id_token_hint: token,
        post_logout_redirect_uri: "https://client.example.com/bye",
      });
      return seen(
        await w.h.auth.handle(new Request(`${BASE_URL}/auth/oauth/end-session?${query}`)),
      );
    },
    unknown: {
      status: 200,
      body: expect.stringContaining("You are signed out"),
      challenge: null,
      headers: HEADERS,
    },
    good: {
      status: 200,
      body: expect.stringContaining("You are signed out"),
      challenge: null,
      headers: HEADERS,
    },
  },
  {
    name: "auth.caller with Bearer",
    token: (w) => w.access,
    run: (w, token) =>
      w.h.auth.caller(new Request(RESOURCE, { headers: { authorization: `Bearer ${token}` } })),
    unknown: null,
    good: expect.objectContaining({ kind: "oauth" }),
  },
  {
    name: "auth.caller with DPoP",
    token: (w) => w.bound,
    run: async (w, token) =>
      w.h.auth.caller(
        new Request(RESOURCE, {
          headers: { authorization: `DPoP ${token}`, dpop: await proofFor(w, token, RESOURCE) },
        }),
      ),
    unknown: null,
    good: expect.objectContaining({ kind: "oauth" }),
  },
];

/** The storage reads from now on: all of them, and those of a signing key. */
function readsOf(h: Handle) {
  const one = vi.spyOn(h.storage, "findOne");
  const many = vi.spyOn(h.storage, "findMany");
  return () => ({
    all: one.mock.calls.length + many.mock.calls.length,
    jwk: one.mock.calls.filter(([model]) => model === "jwk").length,
  });
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe.each(CALLS)("a malformed kid at $name", (call) => {
  it.each(MALFORMED)("answers %s as an unknown kid, with no read", async (_name, kid) => {
    const w = await world();
    const good = call.token(w);
    const reads = readsOf(w.h);
    const bad = await call.run(w, withKid(good, kid));
    expect(reads()).toEqual({ all: 0, jwk: 0 });
    expect(bad).toEqual(call.unknown);
    // The unknown kid gives the same answer, and it is the one key read.
    expect(await call.run(w, withKid(good, UNKNOWN))).toEqual(bad);
    expect(reads().jwk).toBe(1);
  });

  it("answers the good kid as before", async () => {
    const w = await world();
    const reads = readsOf(w.h);
    expect(await call.run(w, call.token(w))).toEqual(call.good);
    expect(reads().jwk).toBe(1);
  });
});

describe("a malformed kid of a hint, with a session", () => {
  const end = (w: World, hint: string) =>
    w.h.auth.handle(
      new Request(
        `${BASE_URL}/auth/oauth/end-session?${new URLSearchParams({ id_token_hint: hint })}`,
        { headers: { cookie: w.cookie } },
      ),
    );
  const live = async (w: World) =>
    (await w.h.storage.findOne("session", [{ field: "id", op: "eq", value: w.sessionId }])) !==
    null;

  it.each(MALFORMED)(
    "asks the person for %s, and the good hint ends the session",
    async (_n, kid) => {
      const w = await world();
      const bad = await end(w, withKid(w.idToken, kid));
      expect(bad.status).toBe(200);
      // The page holds the hint, so the bodies differ. The headers do not.
      const unknown = await end(w, withKid(w.idToken, UNKNOWN));
      expect(headersOf(bad)).toEqual(headersOf(unknown));
      expect(await bad.text()).toContain('name="confirm" value="yes"');
      expect(await live(w)).toBe(true);
      const good = await end(w, w.idToken);
      expect(good.status).toBe(200);
      expect(await good.text()).toContain("You are signed out");
      expect(await live(w)).toBe(false);
    },
  );
});

describe("the shape of a kid", () => {
  it("is the shape of newId, so each key of core fits it", async () => {
    // The first and the last time that a Date can hold after 1970, and 1,000 ids of now.
    for (const ms of [0, 1, 8.64e15]) expect(newId(new Date(ms))).toMatch(ID_RE);
    for (let i = 0; i < 1000; i++) expect(newId(new Date())).toMatch(ID_RE);
  });

  it.each(["EdDSA", "ES256", "RS256"] as const)(
    "fits the signing key and the retired key of %s, and both verify",
    async (alg) => {
      const h = oauthHandle({ jwtMint: { alg } });
      const s = await signedIn(h);
      const mint = async () => {
        const r = await h.auth.api.jwt?.mint({ userId: s.user.id, sessionId: s.session.id });
        if (!r?.ok) throw new Error("no token");
        return r.value.token;
      };
      const first = await mint();
      await rotateKey(h.config);
      const second = await mint();
      const { keys } = await publicKeySet(h.config);
      expect(keys).toHaveLength(2);
      for (const key of keys) expect(key.kid).toMatch(ID_RE);
      expect(await verifyLocal(h.config, first)).not.toBeNull();
      expect(await verifyLocal(h.config, second)).not.toBeNull();
    },
  );
});
