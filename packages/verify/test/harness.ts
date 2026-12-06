import {
  type AuthConfig,
  createAuth,
  createMemoryAdapter,
  type MailMessage,
} from "@authtempo/core";
import { DEFAULT_COOKIE_NAME } from "@authtempo/core/credentials";

export const BASE = "https://api.example.com";
export const ISSUER = `${BASE}/auth`;
/** The audience of a session JWT: the files server. */
export const FILES = "https://files.example.com";
/** The OAuth resource: the MCP server. */
export const MCP = `${BASE}/mcp`;
export const REDIRECT = "http://127.0.0.1:8123/callback";
export const SECRET = "0123456789abcdef0123456789abcdef";

/** A clock that the test moves. */
export function makeClock(start = "2026-01-01T00:00:00.000Z") {
  let current = new Date(start);
  return {
    now: () => current,
    advance(ms: number) {
      current = new Date(current.getTime() + ms);
    },
    set(ms: number) {
      current = new Date(ms);
    },
  };
}

/**
 * A core instance on the memory adapter, with JWT minting for FILES and the provider for MCP.
 * It has a clock that the test moves.
 * Its fetch counts each path and can fail as an outage does.
 * No test calls the network: the fetch hands each request to `auth.handle`.
 */
export function makeServer(extra: Partial<AuthConfig> = {}) {
  const clock = makeClock();
  const mail: MailMessage[] = [];
  const storage = createMemoryAdapter();
  const auth = createAuth({
    baseURL: BASE,
    secret: SECRET,
    trustedOrigins: [],
    storage,
    mail: {
      send: async (m) => {
        mail.push(m);
      },
    },
    clock,
    jwtMint: { audience: [FILES] },
    oauth: { resources: [MCP], registration: { cimd: false, dynamic: true } },
    ...extra,
  });
  const counts = new Map<string, number>();
  const inits: (RequestInit | undefined)[] = [];
  let down: string | null = null;
  let serving = auth;
  const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    inits.push(init);
    const req = new Request(input, init);
    const path = new URL(req.url).pathname;
    counts.set(path, (counts.get(path) ?? 0) + 1);
    if (down !== null && path.endsWith(down)) throw new TypeError("fetch failed");
    return serving.handle(req);
  }) as typeof globalThis.fetch;
  return {
    auth,
    /** The app that answers each later fetch, as after a deploy on the same host. */
    serve(next: typeof auth) {
      serving = next;
    },
    storage,
    mail,
    clock,
    fetch,
    /** The init of every fetch, in order. */
    inits,
    count: (path: string) => counts.get(path) ?? 0,
    /** Every fetch whose path ends with `suffix` rejects, as in an outage. Null ends it. */
    outage(suffix: string | null) {
      down = suffix;
    },
  };
}

export type Server = ReturnType<typeof makeServer>;

/** A person signed in by magic link: the session token and its cookie. */
export async function signedIn(server: Server, email = "ada@example.com") {
  const r = await server.auth.api.requestMagicLink({ email, ip: null });
  if (!r.ok) throw new Error(r.code);
  const token = /token=([A-Za-z0-9_-]+)/.exec(server.mail.at(-1)?.text ?? "")?.[1] ?? "";
  const v = await server.auth.api.verifyMagicLink({ token, ip: null, userAgent: null });
  if (!v.ok) throw new Error(v.code);
  // No second factor is on in this harness, so the sign-in opens a session.
  if ("twoFactor" in v.value) throw new Error("a second factor challenge");
  return {
    user: v.value.user,
    sessionToken: v.value.token,
    cookie: `${DEFAULT_COOKIE_NAME}=${v.value.token}`,
  };
}

/** A session JWT of GET /token for a session token. */
export async function sessionJwt(server: Server, sessionToken: string): Promise<string> {
  const res = await server.auth.handle(
    new Request(`${ISSUER}/token`, { headers: { authorization: `Bearer ${sessionToken}` } }),
  );
  if (res.status !== 200) throw new Error(`GET /token answered ${res.status}`);
  return ((await res.json()) as { token: string }).token;
}

async function s256(text: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
  let bin = "";
  for (const b of d) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** An access token through the real provider flow: register, consent, exchange. For MCP by default. */
export async function accessToken(
  server: Server,
  cookie: string,
  scope = "openid",
  resource = MCP,
  /** More headers of the token request, such as a `dpop` proof. */
  tokenHeaders: Record<string, string> = {},
  /** More registration fields, such as `subject_type`, and the redirect URI of the client. */
  client: { redirect?: string; metadata?: Record<string, unknown> } = {},
): Promise<string> {
  const redirect = client.redirect ?? REDIRECT;
  const post = (path: string, headers: Record<string, string>, body: string) =>
    server.auth.handle(new Request(`${ISSUER}${path}`, { method: "POST", headers, body }));
  const reg = await post(
    "/oauth/register",
    { "content-type": "application/json" },
    JSON.stringify({ client_name: "Agent", redirect_uris: [redirect], ...client.metadata }),
  );
  const { client_id: clientId } = (await reg.json()) as { client_id: string };
  const verifier = "v".repeat(43);
  const query = new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: redirect,
    code_challenge: await s256(verifier),
    code_challenge_method: "S256",
    scope,
    resource,
    state: "st",
  });
  const page = await server.auth.handle(
    new Request(`${ISSUER}/oauth/authorize?${query}`, { headers: { cookie } }),
  );
  const id = /name="request_id" value="(oq_[A-Za-z0-9_-]{43})"/.exec(await page.text())?.[1];
  const allowed = await post(
    "/oauth/authorize",
    { "content-type": "application/x-www-form-urlencoded", origin: BASE, cookie },
    new URLSearchParams({ request_id: id ?? "", decision: "allow" }).toString(),
  );
  const code = new URL(allowed.headers.get("location") ?? "").searchParams.get("code") ?? "";
  const tokens = await post(
    "/oauth/token",
    { "content-type": "application/x-www-form-urlencoded", ...tokenHeaders },
    new URLSearchParams({
      grant_type: "authorization_code",
      code,
      code_verifier: verifier,
      client_id: clientId,
      redirect_uri: redirect,
      resource,
    }).toString(),
  );
  if (tokens.status !== 200) throw new Error(`token answered ${tokens.status}`);
  return ((await tokens.json()) as { access_token: string }).access_token;
}

/** The grant type and the token type of a delegation: a token exchange of RFC 8693. */
const EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN_URN = "urn:ietf:params:oauth:token-type:access_token";

/** A client of `api.oauth.clients`, with its secret and its Basic header. */
export interface MadeClient {
  id: string;
  secret: string;
  basic: string;
}

/** A confidential client of `client_secret_basic`, made by `api.oauth.clients.create`. */
export async function madeClient(
  server: Server,
  input: Parameters<NonNullable<Server["auth"]["api"]["oauth"]>["clients"]["create"]>[0],
): Promise<MadeClient> {
  const clients = server.auth.api.oauth?.clients;
  if (!clients) throw new Error("oauth is off");
  const r = await clients.create(input);
  if (!r.ok || !r.value.clientSecret) throw new Error("the client create failed");
  const id = r.value.client.id;
  const secret = r.value.clientSecret;
  return { id, secret, basic: `Basic ${btoa(`${id}:${secret}`)}` };
}

/** A resource server that may introspect, and so may ask the use check (plan 14a). */
export const useClient = (server: Server, scope: string) =>
  madeClient(server, {
    name: "MCP server",
    authMethod: "client_secret_basic",
    grantTypes: ["client_credentials"],
    credentialsScopes: [scope],
    introspect: true,
  });

/**
 * An agent token of plan 14a through the real flow. A confidential client
 * gets a user token for MCP by the code flow, and then delegates it at the
 * token route. `dpop` is a proof for the token route: the grant then binds
 * to its key. `budget` is the budget object of the delegation.
 */
export async function agentToken(
  server: Server,
  cookie: string,
  options: {
    scope?: string;
    budget?: { units: number; per_minute?: number };
    dpop?: string;
  } = {},
): Promise<{ token: string; grantId: string; clientId: string }> {
  const scope = options.scope ?? "openid";
  const c = await madeClient(server, {
    name: "Agent app",
    authMethod: "client_secret_basic",
    redirectUris: [REDIRECT],
    grantTypes: ["authorization_code", "refresh_token", EXCHANGE_GRANT],
  });
  const post = (headers: Record<string, string>, body: Record<string, string>) =>
    server.auth.handle(
      new Request(`${ISSUER}/oauth/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
        body: new URLSearchParams(body).toString(),
      }),
    );
  const verifier = "v".repeat(43);
  const query = new URLSearchParams({
    response_type: "code",
    client_id: c.id,
    redirect_uri: REDIRECT,
    code_challenge: await s256(verifier),
    code_challenge_method: "S256",
    scope,
    resource: MCP,
    state: "st",
  });
  const page = await server.auth.handle(
    new Request(`${ISSUER}/oauth/authorize?${query}`, { headers: { cookie } }),
  );
  const id = /name="request_id" value="(oq_[A-Za-z0-9_-]{43})"/.exec(await page.text())?.[1];
  const allowed = await server.auth.handle(
    new Request(`${ISSUER}/oauth/authorize`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", origin: BASE, cookie },
      body: new URLSearchParams({ request_id: id ?? "", decision: "allow" }).toString(),
    }),
  );
  const code = new URL(allowed.headers.get("location") ?? "").searchParams.get("code") ?? "";
  const user = await post(
    { authorization: c.basic },
    {
      grant_type: "authorization_code",
      code,
      code_verifier: verifier,
      redirect_uri: REDIRECT,
      resource: MCP,
    },
  );
  if (user.status !== 200) throw new Error(`the code exchange answered ${user.status}`);
  const subject = ((await user.json()) as { access_token: string }).access_token;
  const delegated = await post(
    { authorization: c.basic, ...(options.dpop ? { dpop: options.dpop } : {}) },
    {
      grant_type: EXCHANGE_GRANT,
      subject_token: subject,
      subject_token_type: ACCESS_TOKEN_URN,
      scope,
      purpose: "sort mail",
      agent_name: "sorter",
      ...(options.budget ? { budget: JSON.stringify(options.budget) } : {}),
    },
  );
  if (delegated.status !== 200)
    throw new Error(`the delegation answered ${delegated.status}: ${await delegated.text()}`);
  const token = ((await delegated.json()) as { access_token: string }).access_token;
  return { token, grantId: String(claimsOf(token).gid), clientId: c.id };
}

/** A request to a resource server with a bearer. */
export function withBearer(url: string, bearer: string): Request {
  return new Request(url, { headers: { authorization: `Bearer ${bearer}` } });
}

/** The `exp` of a JWT, in seconds. The test reads it to stand the clock at the edge. */
export function expOf(token: string): number {
  const part = token.split(".")[1] ?? "";
  const json = atob(part.replace(/-/g, "+").replace(/_/g, "/"));
  return (JSON.parse(json) as { exp: number }).exp;
}

function b64url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * A DPoP key of RFC 9449 that the test generates: an ES256 pair. `proof`
 * signs a proof of section 4.2 with a new `jti` for each call. `ath` binds
 * the proof to an access token at a resource (section 7).
 */
export async function dpopKey() {
  const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const { kty, crv, x, y } = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const enc = new TextEncoder();
  return {
    async proof(
      server: Server,
      claims: { htm: string; htu: string; accessToken?: string; iat?: number },
    ): Promise<string> {
      const header = { typ: "dpop+jwt", alg: "ES256", jwk: { kty, crv, x, y } };
      const payload = {
        jti: b64url(crypto.getRandomValues(new Uint8Array(16))),
        htm: claims.htm,
        htu: claims.htu,
        iat: claims.iat ?? Math.floor(server.clock.now().getTime() / 1000),
        ...(claims.accessToken !== undefined ? { ath: await s256(claims.accessToken) } : {}),
      };
      const input = `${b64url(enc.encode(JSON.stringify(header)))}.${b64url(enc.encode(JSON.stringify(payload)))}`;
      const sig = await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        pair.privateKey,
        enc.encode(input),
      );
      return `${input}.${b64url(new Uint8Array(sig))}`;
    },
  };
}

export type DpopKey = Awaited<ReturnType<typeof dpopKey>>;

/**
 * A DPoP proof for a token request, by a new ES256 key that the test
 * generates. Core binds the token to that key.
 */
export async function dpopProof(server: Server): Promise<string> {
  return (await dpopKey()).proof(server, { htm: "POST", htu: `${ISSUER}/oauth/token` });
}

/** A request to a resource server with `Authorization: DPoP` and its proof. */
export function withDpop(url: string, token: string, proof: string, method = "GET"): Request {
  return new Request(url, { method, headers: { authorization: `DPoP ${token}`, dpop: proof } });
}

/** A DPoP-bound access token of `key`, through the real provider flow. */
export async function boundToken(
  server: Server,
  cookie: string,
  key: DpopKey,
  scope = "openid",
): Promise<string> {
  const dpop = await key.proof(server, { htm: "POST", htu: `${ISSUER}/oauth/token` });
  return accessToken(server, cookie, scope, MCP, { dpop });
}

/** The claims of a compact JWS, read here with no check. */
export function claimsOf(token: string): Record<string, unknown> {
  const part = token.split(".")[1] ?? "";
  return JSON.parse(atob(part.replace(/-/g, "+").replace(/_/g, "/"))) as Record<string, unknown>;
}

/**
 * A test key of its own: an Ed25519 pair, its key set, and a signer that takes any header.
 * A test of the header rules needs a token that core never mints (no typ, or another typ).
 * The key set is served by a stub fetch, so the token verifies only by this key.
 */
export async function ownKey(kid = "own-1") {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const jwk = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey;
  const keySet = {
    keys: [{ kty: "OKP", crv: "Ed25519", x: jwk.x, kid, alg: "EdDSA", use: "sig" }],
  };
  const enc = new TextEncoder();
  return {
    keySet,
    fetch: (async () => Response.json(keySet)) as typeof globalThis.fetch,
    async sign(header: Record<string, unknown>, payload: Record<string, unknown>) {
      const input = `${b64url(enc.encode(JSON.stringify({ alg: "EdDSA", kid, ...header })))}.${b64url(enc.encode(JSON.stringify(payload)))}`;
      const sig = await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey, enc.encode(input));
      return `${input}.${b64url(new Uint8Array(sig))}`;
    },
  };
}
