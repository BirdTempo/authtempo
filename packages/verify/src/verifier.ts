import {
  type ApiTokenSummaryJSON,
  type ClientFailure,
  createTransport,
  type OrganizationJSON,
  type OrganizationTokenSummaryJSON,
} from "@authtempo/client";
import type { PublicSession, UseInput } from "@authtempo/core";
import {
  ACCESS_TOKEN_TYPE,
  API_TOKEN_PREFIX,
  decodeJws,
  isResourceUrl,
  JWS_RE,
  movedPrefixFault,
  ORGANIZATION_TOKEN_PREFIX,
  readBearer,
  readDpopToken,
  resourceOf,
  SESSION_JWT_TYPE,
  SESSION_TOKEN_PREFIX,
  verifyJws,
} from "@authtempo/core/credentials";
import { type AgentUseResult, agentUseCall } from "./agent-use.js";
import { VERIFY_CALLS, type VerifyOperation } from "./calls.js";
import { type DpopOptions, resolveDpop, resourceProofHolds } from "./dpop.js";
import { ownedFetch, TIMEOUT_DEFAULT_MS, TIMEOUT_MAX_MS, TIMEOUT_MIN_MS } from "./fetch.js";
import { checkIntrospect, type IntrospectOptions, introspectActive } from "./introspect.js";
import { createKeyCache } from "./jwks.js";
import { checkReceiptHead, type ReceiptHeadCheck, type ReceiptHeadInput } from "./receipts.js";
import {
  bearerChallenge,
  type ChallengeInput,
  dpopChallenge,
  insufficientScopeResponse,
  insufficientScopeWith,
  unauthorizedWith,
} from "./unauthorized.js";

export type CallerKind =
  | "session-jwt"
  | "oauth"
  | "oauth-client"
  | "api-token"
  | "organization-token"
  | "session-token";
const KINDS: readonly CallerKind[] = [
  "session-jwt",
  "oauth",
  "oauth-client",
  "api-token",
  "organization-token",
  "session-token",
];

/**
 * The caller of a request, by the credential it carried (plan 11d). Mirrors `auth.caller` of
 * core. The `userId` of an `oauth` caller is the `subject` of core's caller.
 */
export type Caller =
  | {
      kind: "session-jwt";
      userId: string;
      sessionId: string;
      email: string;
      emailVerified: boolean;
      name: string | null;
      organizationId: string | null;
      /** Every claim of the token, the app's own `jwtMint.claims` among them. */
      claims: Readonly<Record<string, unknown>>;
      expiresAt: Date;
    }
  | {
      kind: "oauth";
      /**
       * The token's `sub`: the user id for a public client, the pairwise
       * subject for a pairwise client (ruling 34 of plan 12e). Core's
       * `auth.caller` names it `subject`, beside the user.
       */
      userId: string;
      clientId: string;
      scopes: string[];
      resource: string;
      tokenId: string;
      expiresAt: Date;
      /** The `cnf.jkt` of a DPoP-bound token that came with its proof, or null for a Bearer token. */
      dpopJkt: string | null;
      /**
       * The agent grant of the token (plan 14a), from its claims `gid` and
       * `purpose`, or null for a token of no grant. Ask `agentUse` at each
       * tool call of such a caller: an offline check cannot see the budget
       * or an end of the grant.
       */
      agent: { grantId: string; purpose: string } | null;
    }
  | {
      /** A client that acts for no user: a token of the `client_credentials` grant (plan 12e). */
      kind: "oauth-client";
      clientId: string;
      scopes: string[];
      resource: string;
      tokenId: string;
      expiresAt: Date;
      dpopJkt: string | null;
    }
  | { kind: "api-token"; user: PublicSession["user"]; apiToken: ApiTokenSummaryJSON }
  | {
      /** A token that an organization owns (`to_`, plan 12k): it acts for the organization, never a user. */
      kind: "organization-token";
      organization: OrganizationJSON;
      apiToken: OrganizationTokenSummaryJSON;
    }
  | { kind: "session-token"; user: PublicSession["user"]; session: PublicSession["session"] };

/** A caller, null for no valid credential, or a failure when the auth app did not answer. */
export type VerifyResult = { ok: true; value: Caller | null } | ClientFailure;

/** The longest `tk_` answer cache. A revoke then takes effect within a minute at most. */
export const API_TOKEN_CACHE_MAX_SECONDS = 60;
/** The refused proofs whose signature a verifier keeps, for the 401 of a clone of the request. */
const REFUSED_PROOFS_MAX = 1000;
/**
 * The longest signature part that the record keeps: a 4096-bit RSA
 * signature is 512 bytes, so 683 base64url characters. A longer part is no
 * real proof, and the record keeps nothing for it. So 1000 entries hold at
 * most about 1.4 MB.
 */
const SIGNATURE_MAX = 683;
/** The codes of `GET /tokens/current` that mean "no caller" (plan 12k, ruling 6). */
const NO_TOKEN_CALLER: readonly string[] = ["unauthorized", "token_retired", "token_exhausted"];
/** The `tk_` answers a verifier keeps at most; the oldest goes first. */
const API_TOKEN_CACHE_MAX = 1000;
/** Core's rule of a `jwtMint.audience` entry (config.ts): 1 to 10 entries of 1 to 2048 characters. */
const AUDIENCE_MAX = 10;
const AUDIENCE_LENGTH_MAX = 2048;
// biome-ignore lint/suspicious/noControlCharactersInRegex: the rule refuses control characters.
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;

export interface VerifierOptions {
  /** `baseURL + basePath` of the auth app, the `iss` of its tokens, such as `https://api.example.com/auth`. */
  issuer: string;
  /** The session JWT audience of this server: one or more `jwtMint.audience` entries. Needed for `session-jwt`. */
  audience?: string | readonly string[] | undefined;
  /** The `oauth.resources` entries that this server serves. Needed for `oauth` and `oauth-client`. */
  resources?: readonly string[] | undefined;
  /** The credential kinds to accept. Default `["session-jwt"]`. */
  accept?: readonly CallerKind[] | undefined;
  /** Ask `POST /token/live` for each session JWT, so a sign-out ends access at once. Default false. */
  checkSessionEnd?: boolean | undefined;
  /**
   * `apiTokenSeconds`: how long a `tk_` answer is kept, 0 to 60. Default 0: a
   * revoke takes effect at once. A token with a window or a quota is never kept.
   * An answer kept before the app adds a window or a quota lives up to
   * `apiTokenSeconds`, as after a revoke. Those calls skip core and spend
   * nothing. A key on the limit fields would not help: the kept answer holds
   * the old fields, and only a call to core reads the new ones.
   */
  cache?: { apiTokenSeconds?: number | undefined } | undefined;
  /**
   * The prefixes of keys that moved into core's token tables, such as
   * `laaa_`: the app's `tokens.movedPrefixes` (plan 12k, review finding m6).
   * A bearer with one goes to the route of `movedKind`. Each entry follows
   * core's moved prefix rule. Default none.
   */
  movedPrefixes?: readonly string[] | undefined;
  /**
   * The kind of every moved key: `"api-token"` (`GET /tokens/current`, the
   * default) for keys of users, `"organization-token"`
   * (`GET /organizations/tokens/current`) for keys of organizations. It must
   * be in `accept` while `movedPrefixes` has an entry.
   */
  movedKind?: "api-token" | "organization-token" | undefined;
  /** The deadline of each call to the auth app, 100 to 30000 ms. Default 5000. */
  timeoutMs?: number | undefined;
  /** The fetch of the calls to the auth app. Any function of a request and its init that answers a Response. */
  fetch?: ((input: RequestInfo | URL, init?: RequestInit) => Promise<Response>) | undefined;
  /** Tests inject a clock. */
  clock?: { now(): Date } | undefined;
  /**
   * Accept `Authorization: DPoP` with a proof of RFC 9449, checked offline.
   * Needs `oauth` or `oauth-client` in `accept`. Without it, a DPoP request answers null.
   */
  dpop?: DpopOptions | undefined;
  /**
   * Ask `POST /oauth/introspect` about each access token after its offline
   * check passes (RFC 7662), as this confidential client. Needs `oauth` or `oauth-client`.
   */
  introspect?: IntrospectOptions | undefined;
  /**
   * Ask `POST /oauth/agents/use` at each tool call of an agent token (plan
   * 14a), as this confidential client with `introspect: true`: the client of
   * `introspect` serves. Needs `oauth` in `accept`. Without it the verifier
   * has no `agentUse`.
   */
  agentUse?: IntrospectOptions | undefined;
}

/** The input of `Verifier.unauthorized`. */
export type UnauthorizedInput = ChallengeInput & {
  /**
   * The refused request. The verifier then reads its scheme, and the error
   * goes into the challenge of that scheme (RFC 9449 section 7.2).
   */
  request?: Request | undefined;
};

export interface Verifier {
  /** The caller of a request. Never throws for an answer. */
  verifyRequest(request: Request): Promise<VerifyResult>;
  /**
   * The 401 of a request with no valid credential (RFC 6750, RFC 9728). Pass the scope that the
   * route needs. With `dpop`, the `DPoP` challenge follows the `Bearer` one.
   */
  unauthorized(input?: UnauthorizedInput): Response;
  /**
   * The 403 of a valid token without a scope that the operation needs. With `dpop` and a
   * DPoP `request`, the `DPoP` challenge carries the error (RFC 9449 section 7.2).
   */
  insufficientScope(
    input: ChallengeInput & { scope: string | readonly string[]; request?: Request | undefined },
  ): Response;
  /**
   * The use check of one tool call of an agent token (plan 14a): present
   * with the `agentUse` option only. The answer is allow, or deny with a
   * reason. A decision or a reason that this package does not know reads as
   * deny `invalid_token`. A call that got no decision fails: treat it as a
   * deny, never as an allow. Check a DPoP proof before: the call sends the
   * token only.
   */
  agentUse?(input: { token: string } & UseInput): Promise<AgentUseResult>;
  /**
   * The check of one page of the receipt read against its signed head (plan
   * 14b): the head is a JWS of a key of the key set of the issuer, and it
   * covers these rows of one grant, with no gap. A page with `head` null has
   * no rows and nothing to check. An empty list answers `claims`. A key set
   * that does not answer rejects the promise: that is no verdict.
   */
  checkReceiptHead(input: ReceiptHeadInput): Promise<ReceiptHeadCheck>;
}

function pathOf(operation: VerifyOperation): string {
  const c = VERIFY_CALLS.find((x) => x.operation === operation);
  // Unreachable: the type of `operation` is a name of the table.
  if (!c) throw new Error(`authtempo verify: no call ${operation}`);
  return c.path;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * True for an object with a string `id`: the run-time check of a 200 answer of the auth app.
 * The client types the body at compile time only.
 */
function hasId(value: unknown): boolean {
  return isObject(value) && typeof value.id === "string" && value.id !== "";
}

async function sha256Hex(text: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
  return [...d].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * The claim rule of a session JWT: a copy of `verifySessionJwt` in core's `engine/jwt.ts`.
 * It holds the checks after the signature. `typ` is `JWT`, and `iss` is the issuer.
 * `sub` and `sid` are strings, and `exp` is a number after now with no clock skew.
 * `aud`, a string or a list, holds an entry of the audience.
 * THE TWO COPIES MUST STAY EQUAL: `test/engine-parity.test.ts` asks both copies about the same tokens.
 */
type Claims = Record<string, unknown>;

function sessionClaimsPass(
  p: Claims,
  issuer: string,
  audience: readonly string[],
  nowSeconds: number,
): p is Claims & { sub: string; sid: string; exp: number } {
  if (p.iss !== issuer || typeof p.sub !== "string" || typeof p.sid !== "string") return false;
  if (typeof p.exp !== "number" || p.exp <= nowSeconds) return false;
  const aud: unknown[] = typeof p.aud === "string" ? [p.aud] : Array.isArray(p.aud) ? p.aud : [];
  return aud.some((a) => typeof a === "string" && audience.includes(a));
}

/**
 * The claim rule of an access token: a copy of `resolveAccessToken` in core's `engine/oauth-token.ts`.
 * It also copies the resource check of `callerFromRequest` in `engine/tokens.ts`.
 * `typ` is `at+jwt`, and `iss` is the issuer.
 * `aud` is a string, and it is the resource that the request URL falls under, by `resourceOf`.
 * `exp` is a number after now with no clock skew.
 * `sub`, `client_id`, `scope`, and `jti` are strings.
 * Core also makes checks that an offline check cannot make, because each one reads core's
 * storage or config. For a user token: the user exists, and each scope is in `oauth.scopes`.
 * For a client token: the client exists, and it holds the `client_credentials` grant.
 * Each scope is in its `credentialsScopes` and in `oauth.scopes` (plan 12e rulings 28 and 29).
 * THE COPIES MUST STAY EQUAL: `test/engine-parity.test.ts` pins them.
 */
function accessClaimsPass(
  p: Claims,
  issuer: string,
  resource: string | null,
  nowSeconds: number,
): p is Claims & { sub: string; client_id: string; scope: string; jti: string; exp: number } {
  if (p.iss !== issuer || typeof p.aud !== "string" || resource === null || p.aud !== resource)
    return false;
  if (typeof p.exp !== "number" || p.exp <= nowSeconds) return false;
  return (
    typeof p.sub === "string" &&
    typeof p.client_id === "string" &&
    typeof p.scope === "string" &&
    typeof p.jti === "string"
  );
}

/** The id form of an agent grant: `ag_` and a ULID of core's `newId` (upper-case Crockford base 32). */
const GRANT_ID_RE = /^ag_[0-9A-HJKMNP-TV-Z]{26}$/;

/**
 * The agent claims of an access token (plan 14a): a copy of `agentClaims` in
 * core's `engine/oauth-token.ts`, with the checks that an offline check can
 * make in place of the grant read. Null for a token of no grant, undefined
 * for a token to refuse. `gid` has the id form of a grant, `purpose` is a
 * string that is not empty, and the outer actor of `act` names the grant
 * and the token's client (RFC 8693 section 4.1, read 2026-11-27). Core
 * signs `purpose` and `act` only with `gid`, so either one alone is no
 * token of core. A grant read in core also refuses a grant that ended or
 * that disagrees with the token: an offline check cannot see that, so
 * `introspect` or `agentUse` must ask.
 * THE COPIES MUST STAY EQUAL: `test/engine-parity.test.ts` pins them.
 */
function agentClaimsOf(p: Claims): { grantId: string; purpose: string } | null | undefined {
  const { gid, purpose, act } = p;
  if (gid === undefined) return purpose === undefined && act === undefined ? null : undefined;
  if (typeof gid !== "string" || !GRANT_ID_RE.test(gid)) return undefined;
  if (typeof purpose !== "string" || purpose.length === 0) return undefined;
  if (!isObject(act) || act.sub !== gid || act.client_id !== p.client_id) return undefined;
  return { grantId: gid, purpose };
}

/**
 * The origin of the issuer of each verifier of `createVerifier` (ruling A35
 * (3)). The guard of `mcp.ts` reads a `wait` only when its `approval_url`
 * has this origin. A map, and no field of `Verifier`, so the public type
 * does not change. A verifier of another maker has no entry: the guard
 * then reads no wait.
 */
const ISSUER_ORIGINS = new WeakMap<Verifier, string>();

/** The origin of the issuer of `verifier`, or null for a verifier that `createVerifier` did not make. */
export function issuerOriginOf(verifier: Verifier): string | null {
  return ISSUER_ORIGINS.get(verifier) ?? null;
}

/**
 * The resource-server SDK (plan 11d, spec 20).
 * A session JWT and an access token verify offline against the key set.
 * A `tk_` token, a `to_` token, a moved key, and a `ts_` token verify by one
 * call to the auth app.
 * It reads the `Authorization` header only: a resource server never reads the session cookie.
 * A wrong config throws here.
 */
export function createVerifier(options: VerifierOptions): Verifier {
  let issuerURL: URL;
  try {
    issuerURL = new URL(options.issuer);
  } catch {
    throw new Error("authtempo verify: issuer must be an absolute URL");
  }
  if (
    (issuerURL.protocol !== "https:" && issuerURL.protocol !== "http:") ||
    issuerURL.search ||
    issuerURL.hash ||
    issuerURL.username ||
    issuerURL.password
  )
    throw new Error(
      "authtempo verify: issuer must be an http or https URL with no query, fragment, or user info",
    );
  const issuer = options.issuer.replace(/\/$/, "");
  const accept = options.accept ?? ["session-jwt"];
  if (accept.length === 0 || accept.some((k) => !KINDS.includes(k)))
    throw new Error(`authtempo verify: accept must list one or more of ${KINDS.join(", ")}`);
  const audience =
    options.audience === undefined
      ? []
      : typeof options.audience === "string"
        ? [options.audience]
        : [...options.audience];
  if (
    audience.length > AUDIENCE_MAX ||
    audience.some(
      (a) =>
        typeof a !== "string" || a.length < 1 || a.length > AUDIENCE_LENGTH_MAX || CONTROL.test(a),
    )
  )
    throw new Error(
      "authtempo verify: audience must be 1 to 10 strings of 1 to 2048 characters with no control character",
    );
  const resources = [...(options.resources ?? [])];
  // The rule of core's `oauth.resources` check, by its one copy (Task 1 review): a
  // malformed resource throws here, not at each request.
  for (const r of resources)
    if (!isResourceUrl(r))
      throw new Error(
        `authtempo verify: the resource ${JSON.stringify(r)} must be an http or https URL with no query, fragment, or user info`,
      );
  if (accept.includes("session-jwt") && audience.length === 0)
    throw new Error("authtempo verify: accept holds session-jwt, so audience is required");
  const oauthKinds = accept.includes("oauth") || accept.includes("oauth-client");
  if (oauthKinds && resources.length === 0)
    throw new Error("authtempo verify: accept holds oauth, so resources is required");
  // Spec 8.12 (review I-2): one key signs both kinds of token with one issuer.
  // So a URL that is both could let one kind pass as the other where a check skips typ.
  for (const a of audience)
    if (resources.includes(a))
      throw new Error(`authtempo verify: ${a} is both an audience and a resource`);
  const apiTokenSeconds = options.cache?.apiTokenSeconds ?? 0;
  if (
    !Number.isInteger(apiTokenSeconds) ||
    apiTokenSeconds < 0 ||
    apiTokenSeconds > API_TOKEN_CACHE_MAX_SECONDS
  )
    throw new Error(
      `authtempo verify: cache.apiTokenSeconds must be an integer from 0 to ${API_TOKEN_CACHE_MAX_SECONDS}`,
    );
  const movedPrefixes = [...(options.movedPrefixes ?? [])];
  const movedKind = options.movedKind ?? "api-token";
  if (movedKind !== "api-token" && movedKind !== "organization-token")
    throw new Error('authtempo verify: movedKind must be "api-token" or "organization-token"');
  for (const [i, p] of movedPrefixes.entries())
    if (typeof p !== "string" || movedPrefixFault(p) !== null || movedPrefixes.indexOf(p) !== i)
      throw new Error(
        `authtempo verify: the moved prefix ${JSON.stringify(p)} must follow core's tokens.movedPrefixes rule, once`,
      );
  if (movedPrefixes.length > 0 && !accept.includes(movedKind))
    throw new Error(`authtempo verify: movedPrefixes needs ${movedKind} in accept`);
  const timeoutMs = options.timeoutMs ?? TIMEOUT_DEFAULT_MS;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < TIMEOUT_MIN_MS || timeoutMs > TIMEOUT_MAX_MS)
    throw new Error(
      `authtempo verify: timeoutMs must be an integer from ${TIMEOUT_MIN_MS} to ${TIMEOUT_MAX_MS}`,
    );
  const doFetch = ownedFetch(options.fetch ?? globalThis.fetch.bind(globalThis), timeoutMs);
  const clock = options.clock ?? { now: () => new Date() };
  const now = () => clock.now().getTime();
  if ((options.dpop !== undefined || options.introspect !== undefined) && !oauthKinds)
    throw new Error("authtempo verify: dpop and introspect need oauth or oauth-client in accept");
  const dpop = options.dpop === undefined ? null : resolveDpop(options.dpop, clock);
  if (options.introspect !== undefined) checkIntrospect(options.introspect);
  const introspect = options.introspect ?? null;
  if (options.agentUse !== undefined) {
    if (!accept.includes("oauth"))
      throw new Error(
        "authtempo verify: agentUse needs oauth in accept: only a token of a user has an agent grant",
      );
    checkIntrospect(options.agentUse, "agentUse");
  }
  const agentUseClient = options.agentUse ?? null;
  const keys = createKeyCache({ url: `${issuer}${pathOf("verify.jwks")}`, fetch: doFetch, now });
  const transport = (bearer: string) =>
    createTransport({
      baseURL: issuerURL.origin,
      basePath: issuerURL.pathname.replace(/\/$/, ""),
      fetch: doFetch,
      credentials: "omit",
      token: () => bearer,
    });
  const none: VerifyResult = { ok: true, value: null };
  // A 200 answer whose shape is not core's: a proxy page or a wrong route, never a caller.
  const unexpected200: VerifyResult = { ok: false, code: "unexpected", status: 200 };
  const apiCache = new Map<string, { until: number; caller: Caller }>();

  async function apiToken(bearer: string): Promise<VerifyResult> {
    const hash = apiTokenSeconds > 0 ? await sha256Hex(bearer) : "";
    const hit = apiTokenSeconds > 0 ? apiCache.get(hash) : undefined;
    if (hit && hit.until > now()) return { ok: true, value: hit.caller };
    const r = await transport(bearer)<{
      user: PublicSession["user"];
      apiToken: ApiTokenSummaryJSON;
    }>("GET", "/tokens/current");
    // A retired or spent token is no caller, as in core's `auth.caller`. Over the window, or after
    // a spend that core could not finish (conflict), the call fails. The token is valid, and a
    // later call may act (plan 12k).
    if (!r.ok) return NO_TOKEN_CALLER.includes(r.code) ? none : r;
    const body: unknown = r.value;
    if (!isObject(body) || !hasId(body.user) || !hasId(body.apiToken)) return unexpected200;
    const caller: Caller = {
      kind: "api-token",
      user: body.user as PublicSession["user"],
      apiToken: body.apiToken as ApiTokenSummaryJSON,
    };
    // A kept answer skips core, so core would count no call of a window or a quota. Such a
    // token is never kept: the limits are ours, and only core enforces them.
    const limited = caller.apiToken.remaining !== null || caller.apiToken.rateLimit !== null;
    if (apiTokenSeconds > 0 && !limited) {
      apiCache.delete(hash);
      apiCache.set(hash, { until: now() + apiTokenSeconds * 1000, caller });
      while (apiCache.size > API_TOKEN_CACHE_MAX) {
        const oldest = apiCache.keys().next().value;
        if (oldest === undefined) break;
        apiCache.delete(oldest);
      }
    }
    return { ok: true, value: caller };
  }

  /** A `to_` token, or a moved key of an organization: one call, never kept. */
  async function organizationToken(bearer: string): Promise<VerifyResult> {
    const r = await transport(bearer)<{
      organization: OrganizationJSON;
      apiToken: OrganizationTokenSummaryJSON;
    }>("GET", "/organizations/tokens/current");
    if (!r.ok) return NO_TOKEN_CALLER.includes(r.code) ? none : r;
    const body: unknown = r.value;
    if (!isObject(body) || !hasId(body.organization) || !hasId(body.apiToken)) return unexpected200;
    return {
      ok: true,
      value: {
        kind: "organization-token",
        organization: body.organization as OrganizationJSON,
        apiToken: body.apiToken as OrganizationTokenSummaryJSON,
      },
    };
  }

  async function sessionToken(token: string): Promise<VerifyResult> {
    const r = await transport(token)<PublicSession>("GET", "/session");
    if (!r.ok) return r.code === "unauthorized" ? none : r;
    const body: unknown = r.value;
    if (!isObject(body) || !hasId(body.user) || !hasId(body.session)) return unexpected200;
    return {
      ok: true,
      value: {
        kind: "session-token",
        user: body.user as PublicSession["user"],
        session: body.session as PublicSession["session"],
      },
    };
  }

  /**
   * The result of the proof check of each DPoP request, for the challenge
   * of `unauthorized`. "passed": the proof holds, so a refusal is of the token.
   */
  const refusals = new WeakMap<Request, "passed" | "invalid_dpop_proof">();
  /**
   * The signature part of each refused proof, so a clone of a refused
   * request gets its error too. A signature names its proof. The oldest
   * goes first above `REFUSED_PROOFS_MAX`, and each key is at most
   * `SIGNATURE_MAX` characters, so the memory has a bound in bytes.
   */
  const refusedProofs = new Set<string>();
  /** The key of a proof in the record: its signature part, or null for none or a long one. */
  const proofKey = (proof: string | null): string | null => {
    const signature = proof?.split(".")[2];
    return signature === undefined || signature.length > SIGNATURE_MAX ? null : signature;
  };
  const refuseProof = (request: Request) => {
    refusals.set(request, "invalid_dpop_proof");
    const key = proofKey(request.headers.get("dpop"));
    if (key === null) return;
    refusedProofs.delete(key);
    refusedProofs.add(key);
    while (refusedProofs.size > REFUSED_PROOFS_MAX) {
      const oldest = refusedProofs.values().next().value;
      if (oldest === undefined) break;
      refusedProofs.delete(oldest);
    }
  };
  /** The error of a refused DPoP request: its record, else its proof, else the token. */
  const dpopRefusal = (request: Request): "invalid_token" | "invalid_dpop_proof" => {
    const record = refusals.get(request);
    if (record !== undefined) return record === "passed" ? "invalid_token" : record;
    const proof = request.headers.get("dpop");
    if (proof === null) return "invalid_dpop_proof";
    const key = proofKey(proof);
    return key !== null && refusedProofs.has(key) ? "invalid_dpop_proof" : "invalid_token";
  };
  /**
   * The answer of each DPoP request, so a second `verifyRequest` of one
   * request answers the same. The proof's `jti` is spent at the first call,
   * and a replay is another request.
   */
  const dpopAnswers = new WeakMap<Request, Promise<VerifyResult>>();

  /**
   * A session JWT or an access token. `scheme` is the scheme of the
   * request: a DPoP request needs a bound access token and its proof.
   */
  async function jwt(
    token: string,
    request: Request,
    scheme: "Bearer" | "DPoP",
  ): Promise<VerifyResult> {
    const d = decodeJws(token);
    if (!d) return none;
    const kind =
      d.header.typ === SESSION_JWT_TYPE
        ? "session-jwt"
        : d.header.typ === ACCESS_TOKEN_TYPE
          ? "oauth"
          : null;
    if (kind === null || (kind === "session-jwt" ? !accept.includes(kind) : !oauthKinds))
      return none;
    if (scheme === "DPoP" && kind !== "oauth") return none;
    const k = await keys.key(d.header.kid);
    if (!k.ok) return k;
    if (!k.value || !(await verifyJws(d, k.value))) return none;
    const p = d.payload;
    const nowSeconds = Math.floor(now() / 1000);
    if (kind === "session-jwt") {
      if (!sessionClaimsPass(p, issuer, audience, nowSeconds)) return none;
      // Core writes these claims in every session JWT (`mintSessionJwt`), and only core holds the key.
      // So a token without them is not core's: null, never a throw.
      if (typeof p.email !== "string" || typeof p.email_verified !== "boolean") return none;
      if (options.checkSessionEnd) {
        const live = await transport(token)<{ live: boolean }>("POST", "/token/live");
        if (!live.ok) return live.code === "unauthorized" ? none : live;
        const answer: unknown = live.value;
        if (!isObject(answer) || typeof answer.live !== "boolean") return unexpected200;
        if (!answer.live) return none;
      }
      return {
        ok: true,
        value: {
          kind,
          userId: p.sub,
          sessionId: p.sid,
          email: p.email,
          emailVerified: p.email_verified,
          name: typeof p.name === "string" ? p.name : null,
          organizationId: typeof p.org === "string" ? p.org : null,
          claims: p,
          expiresAt: new Date(p.exp * 1000),
        },
      };
    }
    const resource = resourceOf(resources, request.url);
    if (!accessClaimsPass(p, issuer, resource, nowSeconds) || resource === null) return none;
    // Core's rule (`resolveAccessToken`): a client token names the client as its subject.
    // A user id is a ULID and a client id is a `cl_` token or an https URL, so they never collide.
    const callerKind = p.sub === p.client_id ? "oauth-client" : "oauth";
    if (!accept.includes(callerKind)) return none;
    // Before the proof check, so a token of another form spends no `jti`. A client token never has a gid.
    const agent = agentClaimsOf(p);
    if (agent === undefined || (agent !== null && callerKind !== "oauth")) return none;
    let dpopJkt: string | null = null;
    if (scheme === "Bearer") {
      // RFC 9449 section 7.2, as callerFromRequest of core: a DPoP-bound
      // token never passes as a bearer (plan 12e Task 9).
      if (p.cnf !== undefined) return none;
      // RFC 9728 section 2: this server takes bound tokens only.
      if (dpop?.required) return none;
    } else {
      // The DPoP scheme is read only with `dpop` set (verifyRequest).
      if (!dpop) return none;
      const jkt = isObject(p.cnf) && typeof p.cnf.jkt === "string" ? p.cnf.jkt : null;
      if (jkt === null) return none;
      // The proof is checked last, so a request that fails another check spends no `jti`.
      let holds: boolean;
      try {
        holds = await resourceProofHolds(dpop, request, { token, jkt }, nowSeconds);
      } catch {
        // A shared store that does not answer: a failure, never a pass and never null.
        return { ok: false, code: "network", status: 0 };
      }
      if (!holds) {
        refuseProof(request);
        return none;
      }
      dpopJkt = jkt;
      refusals.set(request, "passed");
    }
    // After the offline check, so a bad token costs no call (RFC 7662).
    if (introspect) {
      const active = await introspectActive(
        doFetch,
        `${issuer}${pathOf("verify.introspect")}`,
        introspect,
        token,
      );
      if (!active.ok) return active;
      if (!active.value) return none;
    }
    const scopes = p.scope.split(" ").filter((s) => s.length > 0);
    const expiresAt = new Date(p.exp * 1000);
    return {
      ok: true,
      value:
        callerKind === "oauth"
          ? {
              kind: callerKind,
              userId: p.sub,
              clientId: p.client_id,
              scopes,
              resource,
              tokenId: p.jti,
              expiresAt,
              dpopJkt,
              agent,
            }
          : {
              kind: callerKind,
              clientId: p.client_id,
              scopes,
              resource,
              tokenId: p.jti,
              expiresAt,
              dpopJkt,
            },
    };
  }

  /** The scheme of the credential of a request, or null for none. */
  const schemeOf = (request: Request): "Bearer" | "DPoP" | null =>
    readDpopToken(request) !== null ? "DPoP" : readBearer(request) !== null ? "Bearer" : null;

  const verifier: Verifier = {
    async verifyRequest(request) {
      // The Authorization header only (Task 1 review): a resource server never reads the session
      // cookie. So a browser's cookie on a cross-site request is no credential here.
      const bound = readDpopToken(request);
      if (bound !== null) {
        if (!dpop) return none;
        const seen = dpopAnswers.get(request);
        if (seen) return seen;
        const answer = JWS_RE.test(bound) ? jwt(bound, request, "DPoP") : Promise.resolve(none);
        dpopAnswers.set(request, answer);
        return answer;
      }
      const bearer = readBearer(request);
      if (bearer === null) return none;
      if (bearer.startsWith(API_TOKEN_PREFIX))
        return accept.includes("api-token") ? apiToken(bearer) : none;
      if (bearer.startsWith(ORGANIZATION_TOKEN_PREFIX))
        return accept.includes("organization-token") ? organizationToken(bearer) : none;
      // A moved key keeps its old prefix. The constructor checked movedKind against accept.
      if (movedPrefixes.some((p) => bearer.startsWith(p)))
        return movedKind === "api-token" ? apiToken(bearer) : organizationToken(bearer);
      if (bearer.startsWith(SESSION_TOKEN_PREFIX))
        return accept.includes("session-token") ? sessionToken(bearer) : none;
      if (JWS_RE.test(bearer)) return jwt(bearer, request, "Bearer");
      return none;
    },
    unauthorized(input = {}) {
      const { request, ...challenge } = input;
      // With the request, its scheme decides. Without it, `invalidToken` names a refused Bearer token.
      const scheme = request ? schemeOf(request) : challenge.invalidToken ? "Bearer" : null;
      // A server with no `dpop` does not support the DPoP scheme. RFC 6750 section 3.1: a
      // request of a method that the server does not support gets no error code.
      const bearerError = scheme === "Bearer";
      const bearer = bearerChallenge({
        ...challenge,
        ...(bearerError ? { error: "invalid_token" as const } : {}),
      });
      if (!dpop) return unauthorizedWith(bearer);
      const dpopError =
        scheme === "DPoP" ? (request ? dpopRefusal(request) : "invalid_token") : undefined;
      return unauthorizedWith(
        `${bearer}, ${dpopChallenge({ ...challenge, algs: dpop.algs, ...(dpopError ? { error: dpopError } : {}) })}`,
      );
    },
    insufficientScope(input) {
      const { request, ...challenge } = input;
      if (!dpop || !request || schemeOf(request) !== "DPoP")
        return insufficientScopeResponse(challenge);
      return insufficientScopeWith(
        dpopChallenge({ ...challenge, algs: dpop.algs, error: "insufficient_scope" }),
      );
    },
    checkReceiptHead: (input) => checkReceiptHead(input, issuer, keys),
    ...(agentUseClient === null
      ? {}
      : {
          agentUse: (input: { token: string } & UseInput) =>
            agentUseCall(doFetch, `${issuer}${pathOf("verify.agentUse")}`, agentUseClient, input),
        }),
  };
  ISSUER_ORIGINS.set(verifier, issuerURL.origin);
  return verifier;
}
