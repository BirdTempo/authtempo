import { CAPTCHA_HEADER } from "../../captcha.js";
import type { ResolvedConfig } from "../../config.js";
import { APPROVAL_ID_RE } from "../../engine/agent-approval.js";
import { canaryOf } from "../../engine/agent-canary.js";
import { delegate } from "../../engine/agent-delegate.js";
import { issuerOf } from "../../engine/jwt.js";
import {
  type AuthorizeStep,
  approvePagePath,
  authorizeStep,
  decideAuthorize,
  devicePagePath,
  deviceSignIn,
} from "../../engine/oauth-authorize.js";
import {
  type AuthedClient,
  authenticateClient,
  claimedClientId,
  namesClient,
} from "../../engine/oauth-client-auth.js";
import {
  findClient,
  ORIGIN_CHECK_PER_IP,
  redirectOrigins,
  registerClient,
  registeredClient,
  tokenGrantTypes,
} from "../../engine/oauth-clients.js";
import { CREDENTIALS_GRANT, credentialsGrant } from "../../engine/oauth-credentials.js";
import {
  DEVICE_DELEGATE_FIELD,
  DEVICE_DELEGATE_VALUE,
  DEVICE_GRANT,
  DEVICE_START_PER_IP,
  type DeviceStep,
  decideDevice,
  findDeviceCode,
  normalizeUserCode,
  pollDevice,
  pollLimited,
  pollOnCode,
  startDevice,
  USER_CODE_RE,
} from "../../engine/oauth-device.js";
import {
  deviceStartDpop,
  dpopAlgs,
  readDpopToken,
  resourceProofHolds,
  routeUrl,
  tokenDpop,
} from "../../engine/oauth-dpop.js";
import { EXCHANGE_GRANT } from "../../engine/oauth-grant-types.js";
import { listGrants, revokeUserGrant } from "../../engine/oauth-grants.js";
import { introspect, introspectLimited } from "../../engine/oauth-introspect.js";
import {
  checkIdTokenHint,
  endSession,
  endSessionLimited,
  hintNamesSession,
  logoutRedirect,
} from "../../engine/oauth-logout.js";
import { type OAuthResult, oauthFail } from "../../engine/oauth-result.js";
import {
  exchangeCode,
  refreshGrant,
  resolveAccessTokenWhy,
  revokeToken,
  type TokenAnswer,
  tokenLimited,
  userinfoClaims,
} from "../../engine/oauth-token.js";
import { readBearer, renewedSessionCookie, sessionFromRequest } from "../../engine/sessions.js";
import { INVALID_CLIENT_NO_HEADER, OAUTH_ERRORS, type OAuthErrorCode } from "../../errors.js";
import { ipKey } from "../../limiter/ip-key.js";
import { limit } from "../../limiter/limit.js";
import { clientRef } from "../../redact.js";
import type { OAuthClientRow } from "../../schema.js";
import { parseBodyForm, parseBodyJson, readBodyText } from "../body-cap.js";
import { holdsBadText } from "../body-text.js";
import { revokeGrantBody } from "../contract/oauth.js";
import { consentPagePolicy, noScriptPagePolicy, pageHeaders } from "../csp.js";
import { DEVICE_WARNING, type DevicePageInput } from "../device-page.js";
import { defaultEndSessionPage } from "../end-session-page.js";
import { json, readJson, respond } from "../json.js";
import { authErrorRedirect, errorRedirect, redirect } from "../redirect.js";
import { originTrusted, type Route, type RouteContext } from "../router.js";
import { safeNext } from "../safe-next.js";
import { signInPageResponse } from "../sign-in-response.js";
import { authorizationServerMetadata, PUBLIC_METADATA_HEADERS } from "../well-known.js";
import { clearSessionCookies } from "./sessions.js";

/** An OAuth answer: the value with `status`, or `{ error }` with the status of `OAUTH_ERRORS`. No cache keeps either. */
export function oauthJson<T>(r: OAuthResult<T>, status = 200): Response {
  return r.ok ? json(r.value, status) : json({ error: r.error }, r.status);
}

/**
 * A JSON object body, or null. The read stops at the cap of the route, and
 * the depth and the item limits apply (rulings 43 and 46 of the 12j lane).
 */
async function readObject(request: Request): Promise<Record<string, unknown> | null> {
  const value = parseBodyJson(await readBodyText(request));
  if (value === undefined || holdsBadText(value)) return null;
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

/**
 * A form body whose fields each come once (RFC 6749 section 3.1), or null.
 * The read stops at the cap of the route. A form of more than
 * `FORM_PAIRS_MAX` pairs is null before the parse (ruling 51 of the 12j lane).
 */
export async function formParams(request: Request): Promise<URLSearchParams | null> {
  const type = (request.headers.get("content-type") ?? "").split(";")[0]?.trim().toLowerCase();
  if (type !== "application/x-www-form-urlencoded") return null;
  const params = parseBodyForm(await readBodyText(request));
  if (params === null || !fieldsOnce(params)) return null;
  if (holdsBadText([...params])) return null;
  return params;
}

/**
 * True when each key of `params` comes once. One pass with a set (ruling 51
 * Minor 4 of the 12j lane): a `getAll` for each key took time of the keys
 * squared, 714 ms for 64 KiB of distinct keys on Node.
 */
function fieldsOnce(params: URLSearchParams): boolean {
  const seen = new Set<string>();
  for (const key of params.keys()) {
    if (seen.has(key)) return false;
    seen.add(key);
  }
  return true;
}

/** RFC 6749 section 5.1: an answer with a token carries no-store and no-cache. */
export function noCache(res: Response): Response {
  res.headers.set("pragma", "no-cache");
  return res;
}

/**
 * A refusal of a route with client auth. RFC 6749 section 5.2: after an
 * `Authorization` header, `invalid_client` is 401 with the Basic challenge,
 * which RFC 7235 section 3.1 asks of every 401. With no header it is 400
 * with no challenge, so no browser shows a sign-in dialog. The use route of
 * plan 14a takes this rule too.
 */
export function clientRefused(
  scoped: ResolvedConfig,
  request: Request,
  r: { ok: false; error: OAuthErrorCode; status: number },
): Response {
  if (r.error !== "invalid_client") return json({ error: r.error }, r.status);
  if (request.headers.has("authorization"))
    return json({ error: r.error }, r.status, {
      // The issuer of the request's entry of baseURL (plan 12i Task 18).
      "www-authenticate": `Basic realm="${issuerOf(scoped)}"`,
    });
  return json({ error: r.error }, INVALID_CLIENT_NO_HEADER);
}

/**
 * The provider routes (plan 9g, spec 8.13). None exists while `oauth` is
 * off. The router's Origin rule applies: a native client sends no Origin
 * and passes; a browser on an origin that is not trusted gets 403. The one
 * exception is `POST /oauth/token` (plan 11d): it answers a web origin of
 * the client that its form names, with CORS and no credentials, and a
 * preflight of `?client_id=` of a registered client from such an origin.
 */
export function oauthRoutes(config: ResolvedConfig): Route[] {
  const oauth = config.oauth;
  if (!oauth) return [];
  const routes: Route[] = [];
  if (oauth.dynamic)
    routes.push({
      method: "POST",
      path: "/oauth/register",
      key: "POST /oauth/register",
      async handler(ctx) {
        // The bearer is the initial access token while its hash is set (RFC 7591 section 3).
        const bearer = readBearer(ctx.request);
        const metadata = await readObject(ctx.request);
        const r = await registerClient(ctx.config, { metadata, ip: ctx.ip, bearer });
        if (!r.ok && r.error === "invalid_token")
          return json({ error: "invalid_token" }, 401, {
            "www-authenticate": 'Bearer error="invalid_token"',
          });
        return oauthJson(r, 201);
      },
    });
  /**
   * True for the device page as the sign-in step names it (ruling 44): the
   * path alone, or with a user code of the `XXXX-XXXX` form. No other query.
   */
  const deviceNext = (next: string): boolean => {
    if (!oauth.device) return false;
    const path = devicePagePath(config, null);
    if (next === path) return true;
    const prefix = `${path}?user_code=`;
    return next.startsWith(prefix) && USER_CODE_RE.test(next.slice(prefix.length));
  };
  /**
   * True for the approve page as its sign-in step names it (plan 14c Task 6):
   * the path with exactly one `id` of the approval id form, and no other text.
   * The anchored form of `APPROVAL_ID_RE` refuses a second key, a second id, a
   * fragment, a slash, a backslash, and an encoded character. Only while
   * `agents.approval` is on: else the page does not exist.
   */
  const approveNext = (next: string): boolean => {
    if (!config.agents?.approval) return false;
    const prefix = `${approvePagePath(config, null)}?id=`;
    return next.startsWith(prefix) && APPROVAL_ID_RE.test(next.slice(prefix.length));
  };
  const stepResponse = (step: AuthorizeStep): Response => {
    if (step.kind === "error") return json({ error: step.error }, OAUTH_ERRORS[step.error]);
    if (step.kind === "redirect" && step.error !== undefined)
      return errorRedirect(step.location, step.error);
    if (step.kind !== "consent") return redirect(step.location);
    const { request, client, user, requestId } = step;
    const target = new URL(request.redirectUri);
    const html = oauth.consentPage({
      action: `${config.basePath}/oauth/authorize`,
      appName: config.appName,
      clientName: client.name ?? client.id,
      clientId: client.id,
      redirectTo:
        target.protocol === "https:" || target.protocol === "http:"
          ? target.origin
          : target.protocol,
      email: user.email,
      scopes: request.scopes.map((name) => ({ name, description: oauth.scopes.get(name) ?? name })),
      resource: request.resource,
      otherResources: oauth.resources.filter((r) => r !== request.resource),
      // The request stays on the server (plan 9h): the form posts its short id only.
      fields: { request_id: requestId },
    });
    return new Response(html, {
      status: 200,
      headers: pageHeaders(config, consentPagePolicy(config, request.redirectUri)),
    });
  };
  routes.push(
    {
      method: "GET",
      path: "/oauth/authorize",
      key: "GET /oauth/authorize",
      async handler(ctx) {
        const session = await sessionFromRequest(ctx.config, ctx.request);
        return stepResponse(
          await authorizeStep(ctx.config, { params: ctx.url.searchParams, session, ip: ctx.ip }),
        );
      },
    },
    {
      method: "POST",
      path: "/oauth/authorize",
      key: "POST /oauth/authorize",
      async handler(ctx) {
        // The consent form posts from this origin only. The router admits a
        // POST with no Origin, as from a script; a consent never comes from one.
        if (ctx.request.headers.get("origin") !== ctx.config.baseURL)
          return json({ error: "origin_not_trusted" }, 403);
        const session = await sessionFromRequest(ctx.config, ctx.request);
        if (!session) return json({ error: "unauthorized" }, 401);
        const form = await formParams(ctx.request);
        if (!form) return json({ error: "invalid_request" }, 400);
        return stepResponse(
          await decideAuthorize(ctx.config, {
            requestId: form.get("request_id") ?? "",
            decision: form.get("decision") ?? "",
            session,
            ip: ctx.ip,
          }),
        );
      },
    },
    {
      // The login step of the authorize request: core's sign-in page, landing back on it.
      method: "GET",
      path: "/oauth/sign-in",
      key: "GET /oauth/sign-in",
      async handler(ctx) {
        const next = ctx.url.searchParams.get("next") ?? "";
        if (
          !(
            next.startsWith(`${ctx.config.basePath}/oauth/authorize?`) ||
            deviceNext(next) ||
            approveNext(next)
          ) ||
          safeNext(next) !== next
        )
          return authErrorRedirect(ctx.config, "invalid_request");
        return signInPageResponse(ctx.config, next);
      },
    },
  );
  const tokenAnswer = (r: OAuthResult<TokenAnswer>): Response => noCache(oauthJson(r));
  /** CORS for a client's own web origin (plan 11d): the exact origin, no credentials, and Vary for every cache. */
  const clientCors = (res: Response, origin: string): Response => {
    res.headers.set("access-control-allow-origin", origin);
    res.headers.append("vary", "Origin");
    return res;
  };
  /**
   * The client takes CORS from `origin`: a public client, from the origin of
   * one of its redirect URIs. A secret in a browser is not a secret (plan 12e).
   */
  const corsClient = (client: OAuthClientRow | null, origin: string) =>
    client !== null &&
    client.authMethod === "none" &&
    redirectOrigins(client.redirectUris).has(origin);
  // The config of the request, so a limit.hit keeps the trace of its request (plan 12h Task 7).
  const originChecked = async (scoped: ResolvedConfig, ip: string | null) =>
    limit(scoped, "oauth-token-origin:ip", ipKey(ip), ORIGIN_CHECK_PER_IP);
  // The metadata documents read the same list (Task 17 of plan 12e).
  const GRANTS = new Set(tokenGrantTypes(config));
  /**
   * The grant of a form; the answer of the endpoint before any CORS header.
   * The client auth runs before the grant, so a failed auth spends nothing.
   * `client` is the row of `client_id` that the origin check read, so the
   * auth does not read it again.
   */
  const grantAnswer = async (
    config: ResolvedConfig,
    request: Request,
    form: URLSearchParams | null,
    ip: string | null,
    client?: OAuthClientRow,
  ) => {
    if (!form) return tokenAnswer(oauthFail("invalid_request"));
    const grant = form.get("grant_type") ?? "";
    if (!GRANTS.has(grant)) return tokenAnswer(oauthFail("unsupported_grant_type"));
    // A poll of a code by its own client counts on the code key (RFC 8628 section 3.5).
    // Reviews M1 and n1 of plan 12e.
    const device =
      grant === DEVICE_GRANT ? await findDeviceCode(config, form.get("device_code") ?? "") : null;
    const claimed = claimedClientId(request, form);
    const limited =
      grant === DEVICE_GRANT
        ? await pollLimited(config, device, claimed, ip)
        : (await tokenLimited(config, ip))
          ? "rate_limited"
          : null;
    if (limited !== null) return tokenAnswer(oauthFail(limited));
    const authed = await authenticateClient(config, request, form, client);
    if (!authed.ok) {
      // A failed auth costs on oauth-token:ip on every grant.
      // A poll that counted on its code key spends it here.
      if (grant === DEVICE_GRANT && pollOnCode(device, claimed)) await tokenLimited(config, ip);
      // The token route's pragma of RFC 6749 section 5.1, as tokenAnswer sets it.
      const refused = clientRefused(config, request, authed);
      refused.headers.set("pragma", "no-cache");
      return refused;
    }
    // RFC 9449 section 5: the proof is checked and spent before the grant, so a bad proof spends no code.
    const dpop = await tokenDpop(config, request, authed.value.client);
    if (!dpop.ok) return tokenAnswer(dpop);
    const r =
      grant === "authorization_code"
        ? await exchangeCode(config, {
            code: form.get("code") ?? "",
            codeVerifier: form.get("code_verifier"),
            client: authed.value,
            redirectUri: form.get("redirect_uri") ?? "",
            resource: form.get("resource"),
            dpop: dpop.value,
          })
        : grant === DEVICE_GRANT
          ? await pollDevice(config, {
              deviceCode: form.get("device_code") ?? "",
              client: authed.value,
              dpop: dpop.value,
            })
          : grant === CREDENTIALS_GRANT
            ? await credentialsGrant(config, {
                client: authed.value,
                scope: form.get("scope"),
                resource: form.get("resource"),
                dpop: dpop.value,
              })
            : grant === EXCHANGE_GRANT
              ? await delegate(config, { client: authed.value, form, dpop: dpop.value })
              : await refreshGrant(config, {
                  refreshToken: form.get("refresh_token") ?? "",
                  client: authed.value,
                  scope: form.get("scope"),
                  resource: form.get("resource"),
                  dpop: dpop.value,
                });
    // The one place that knows the grant. A refusal is in the request event (plan 12h Task 6).
    if (r.ok)
      config.observe.emit({
        name: "oauth.token",
        grant,
        clientRef: await clientRef(authed.value.client.id),
        outcome: "success",
      });
    return tokenAnswer(r);
  };
  /**
   * A 401 or 403 of userinfo with its challenges. RFC 9449 section 7.2: the
   * scheme of the request carries the error, and the other scheme is named
   * beside it. A request with no credential gets no error in either.
   */
  const userinfoRefused = (
    status: 401 | 403,
    scheme: "Bearer" | "DPoP" | null,
    error: "invalid_token" | "invalid_dpop_proof" | "insufficient_scope",
  ) => {
    const algs = dpopAlgs(config);
    const params =
      error === "insufficient_scope" ? `error="${error}", scope="openid"` : `error="${error}"`;
    const challenge =
      scheme === "DPoP"
        ? `DPoP ${params}, ${algs}`
        : scheme === "Bearer"
          ? `Bearer ${params}, DPoP ${algs}`
          : `Bearer, DPoP ${algs}`;
    // The body names the code of the challenge (ruling 31 of plan 12e).
    return json({ error }, status, { "www-authenticate": challenge });
  };
  /**
   * The resolve of userinfo. A value that verifies under no key is looked up
   * as a canary with the reader `userinfo` (plan 14b, ruling C37), and the
   * route then gives its unknown answer (ruling C8).
   */
  const userinfoAccess = async (config: ResolvedConfig, token: string) => {
    const r = await resolveAccessTokenWhy(config, token);
    if (r !== "unsigned") return r;
    await canaryOf(config, token, "userinfo");
    return null;
  };
  const userinfo = async (ctx: RouteContext): Promise<Response> => {
    const request = ctx.request;
    const dpopToken = readDpopToken(request);
    if (dpopToken !== null) {
      // RFC 9449 section 7.1: a bound token with a proof of its key.
      const r = await userinfoAccess(ctx.config, dpopToken);
      if (r?.kind !== "oauth" || r.access.dpopJkt === null)
        return userinfoRefused(401, "DPoP", "invalid_token");
      // The public URL of this route, not the request URL (ruling 31 of plan 12e).
      const url = routeUrl(ctx.config, "/oauth/userinfo");
      const bound = { token: dpopToken, jkt: r.access.dpopJkt };
      if (!(await resourceProofHolds(ctx.config, request, url, bound)))
        return userinfoRefused(401, "DPoP", "invalid_dpop_proof");
      const claims = userinfoClaims(r.access, r.subject);
      return claims ? json(claims) : userinfoRefused(403, "DPoP", "insufficient_scope");
    }
    const bearer = readBearer(request);
    // A client_credentials token names no user, so userinfo has no claims for it.
    const r = bearer ? await userinfoAccess(ctx.config, bearer) : null;
    // RFC 9449 section 7.2: a bound token never passes as a Bearer token.
    const access = r?.kind === "oauth" && r.access.dpopJkt === null ? r : null;
    if (!access) return userinfoRefused(401, bearer ? "Bearer" : null, "invalid_token");
    const claims = userinfoClaims(access.access, access.subject);
    if (!claims) return userinfoRefused(403, "Bearer", "insufficient_scope");
    return json(claims);
  };
  routes.push(
    {
      method: "POST",
      path: "/oauth/token",
      key: "POST /oauth/token",
      // A foreign origin reaches the handler, which admits only the named client's own origins (plan 11d).
      clientOrigin: true,
      async preflight({ url, origin, request, ip, config }) {
        // A preflight has no body, so the client rides in the query. Only a registered
        // client, read by its id: a preflight never fetches a metadata document.
        if (request.headers.get("access-control-request-method") !== "POST") return null;
        if (!(await originChecked(config, ip)))
          return json({ error: "rate_limited" }, OAUTH_ERRORS.rate_limited);
        const client = await registeredClient(config, url.searchParams.get("client_id") ?? "");
        if (!corsClient(client, origin)) return null;
        return clientCors(
          new Response(null, {
            status: 204,
            headers: {
              "access-control-allow-methods": "POST",
              // CAPTCHA_HEADER: the same captcha header as the router's preflight (plan 12b).
              // dpop: a browser client sends its proof in this header (RFC 9449 section 4.1).
              "access-control-allow-headers": `content-type, ${CAPTCHA_HEADER}, dpop`,
              "access-control-max-age": "600",
            },
          }),
          origin,
        );
      },
      async handler(ctx) {
        const form = await formParams(ctx.request);
        const origin = ctx.request.headers.get("origin");
        // No Origin: the router applied the Origin rule and the Fetch Metadata rule. A trusted
        // Origin gets the router's credentialed CORS, as before plan 12b.
        // The router's config decides trust, so the handler and the router agree.
        if (origin === null || originTrusted(ctx.config, origin))
          return grantAnswer(ctx.config, ctx.request, form, ctx.ip);
        // A foreign origin: the check runs before the grant, so a refused origin spends no code and no token.
        if (!(await originChecked(ctx.config, ctx.ip)))
          return json({ error: "rate_limited" }, OAUTH_ERRORS.rate_limited);
        // findClient, not registeredClient: its lastSeenAt write keeps a used client
        // from the sweep. A refused probe can make that write too, at most once
        // per client per day, under the per-IP count above.
        const client = form ? await findClient(ctx.config, form.get("client_id") ?? "") : null;
        if (!client || !corsClient(client, origin))
          return json({ error: "origin_not_trusted" }, 403);
        return clientCors(await grantAnswer(ctx.config, ctx.request, form, ctx.ip, client), origin);
      },
    },
    {
      method: "POST",
      path: "/oauth/revoke",
      key: "POST /oauth/revoke",
      async handler(ctx) {
        const form = await formParams(ctx.request);
        if (!form) return oauthJson(oauthFail("invalid_request"));
        if (await tokenLimited(ctx.config, ctx.ip)) return oauthJson(oauthFail("rate_limited"));
        // RFC 7009 section 2.1: a client that names itself authenticates. With no
        // client named, revokeToken lets only a public client's token go.
        let client: AuthedClient | null = null;
        if (namesClient(ctx.request, form)) {
          const authed = await authenticateClient(ctx.config, ctx.request, form);
          if (!authed.ok) return clientRefused(ctx.config, ctx.request, authed);
          client = authed.value;
        }
        const r = await revokeToken(ctx.config, { token: form.get("token") ?? "", client });
        return r.ok ? json({}) : clientRefused(ctx.config, ctx.request, r);
      },
    },
    {
      // RFC 7662: a resource server asks whether a token is live. The client auth is that of the token route.
      method: "POST",
      path: "/oauth/introspect",
      key: "POST /oauth/introspect",
      async handler(ctx) {
        const form = await formParams(ctx.request);
        if (!form) return noCache(oauthJson(oauthFail("invalid_request")));
        if (await introspectLimited(ctx.config, ctx.ip))
          return noCache(oauthJson(oauthFail("rate_limited")));
        const authed = await authenticateClient(ctx.config, ctx.request, form);
        const r = authed.ok
          ? await introspect(ctx.config, {
              caller: authed.value,
              token: form.get("token"),
              hint: form.get("token_type_hint"),
            })
          : authed;
        return noCache(r.ok ? json(r.value) : clientRefused(ctx.config, ctx.request, r));
      },
    },
    { method: "GET", path: "/oauth/userinfo", key: "GET /oauth/userinfo", handler: userinfo },
    { method: "POST", path: "/oauth/userinfo", key: "POST /oauth/userinfo", handler: userinfo },
  );
  if (oauth.device) routes.push(...deviceRoutes(config, clientRefused, noCache));
  // The grants of the signed-in person (plan 9g final fix wave, review I-1).
  // A session only, through `sessionFromRequest`: a `tk_` bearer and an
  // access token answer 401, so an agent cannot list or end grants. The
  // POST takes the router's Origin rule, as every session POST does.
  const withSession = async (ctx: RouteContext) => {
    const resolved = await sessionFromRequest(ctx.config, ctx.request);
    if (!resolved) return null;
    return {
      user: resolved.user,
      renewed: renewedSessionCookie(ctx.config, ctx.request, resolved),
    };
  };
  const send = (res: Response, renewed: string | null) => {
    if (renewed) res.headers.append("set-cookie", renewed);
    return res;
  };
  routes.push(
    {
      method: "GET",
      path: "/oauth/grants",
      key: "GET /oauth/grants",
      async handler(ctx) {
        const s = await withSession(ctx);
        if (!s) return json({ error: "unauthorized" }, 401);
        const r = await listGrants(ctx.config, { userId: s.user.id });
        return send(r.ok ? json({ grants: r.value }) : respond(r), s.renewed);
      },
    },
    {
      method: "POST",
      path: "/oauth/grants/revoke",
      key: "POST /oauth/grants/revoke",
      async handler(ctx) {
        const s = await withSession(ctx);
        if (!s) return json({ error: "unauthorized" }, 401);
        const body = await readJson(ctx.request, revokeGrantBody);
        if (!body.ok) return send(respond(body), s.renewed);
        // Exactly one of clientId and grantId: the schema and the engine hold the rule (plan 14a Task 11).
        return send(
          respond(await revokeUserGrant(ctx.config, { ...body.value, userId: s.user.id })),
          s.renewed,
        );
      },
    },
  );
  // OIDC RP-Initiated Logout 1.0, read 2026-10-20 (final, 12 September 2022).
  // Section 2: GET and POST. A POST comes cross-site from the relying party's
  // page, so the route skips the router's Origin rule. The hint, or the yes
  // from this origin, binds the end to the person.
  const endSessionAnswer = async (ctx: RouteContext, params: URLSearchParams | null) => {
    if (await endSessionLimited(ctx.config, ctx.ip)) return oauthJson(oauthFail("rate_limited"));
    if (!params) return oauthJson(oauthFail("invalid_request"));
    // An empty value counts as omitted (RFC 6749 section 3.1). logout_hint and ui_locales are ignored.
    const value = (name: string) => params.get(name) || null;
    const resolved = await sessionFromRequest(ctx.config, ctx.request);
    // The rule: no answer says signed out, or redirects as a done logout, when
    // the request could not see the session. A cross-site POST carries no
    // SameSite=Lax cookie, so a POST with no session goes on as a GET of the
    // same request, without the yes. A top-level GET carries the Lax cookie.
    // A GET in a frame carries none either. With Sec-Fetch-Dest present and
    // not `document`, and no session, a page offers the same GET at the top.
    // A request with no Sec-Fetch-Dest keeps the GET rules.
    const query = new URLSearchParams(
      [...params].filter(([name]) => name !== "confirm"),
    ).toString();
    const topLevel = `${ctx.config.baseURL}${ctx.config.basePath}/oauth/end-session${query === "" ? "" : `?${query}`}`;
    if (!resolved && ctx.request.method === "POST") return redirect(topLevel, 303);
    const dest = ctx.request.headers.get("sec-fetch-dest");
    if (!resolved && dest !== null && dest !== "document")
      return new Response(
        defaultEndSessionPage({ kind: "framed", appName: ctx.config.appName, href: topLevel }),
        { status: 200, headers: pageHeaders(ctx.config, noScriptPagePolicy(ctx.config)) },
      );
    const hintText = value("id_token_hint");
    let hint = hintText === null ? null : await checkIdTokenHint(ctx.config, hintText);
    // Section 2: a client_id beside the hint must be the client of the hint.
    const clientId = value("client_id");
    if (hint && clientId !== null && clientId !== hint.clientId) hint = null;
    // A hint that names another user than this session's is a suspect request: no hint.
    if (hint && resolved && hint.sub !== resolved.user.id) hint = null;
    const target = await logoutRedirect(ctx.config, {
      hint,
      uri: value("post_logout_redirect_uri"),
      state: value("state"),
    });
    let ended = false;
    if (resolved) {
      // Stricter than the router: only the page of this origin posts the yes. A GET never confirms.
      const confirmed =
        ctx.request.method === "POST" &&
        params.get("confirm") === "yes" &&
        ctx.request.headers.get("origin") === ctx.config.baseURL;
      const named =
        hint !== null && (await hintNamesSession(ctx.config, hint, resolved.session.id));
      if (!confirmed && !named) {
        // Section 2: with no valid hint of this session, ask the person first.
        const fields: Record<string, string> = {};
        for (const name of ["id_token_hint", "client_id", "post_logout_redirect_uri", "state"]) {
          const v = value(name);
          if (v !== null) fields[name] = v;
        }
        const html = defaultEndSessionPage({
          kind: "confirm",
          action: `${ctx.config.basePath}/oauth/end-session`,
          appName: ctx.config.appName,
          fields,
        });
        // The yes can answer a redirect, and Chromium applies form-action to it.
        const policy =
          target === null ? noScriptPagePolicy(ctx.config) : consentPagePolicy(ctx.config, target);
        return new Response(html, { status: 200, headers: pageHeaders(ctx.config, policy) });
      }
      ended = await endSession(ctx.config, { session: resolved.session });
    }
    const res =
      target !== null
        ? redirect(target, ctx.request.method === "POST" ? 303 : 302)
        : new Response(defaultEndSessionPage({ kind: "signed-out", appName: ctx.config.appName }), {
            status: 200,
            headers: pageHeaders(ctx.config, noScriptPagePolicy(ctx.config)),
          });
    return ended ? clearSessionCookies(ctx.config, res) : res;
  };
  routes.push(
    {
      method: "GET",
      path: "/oauth/end-session",
      key: "GET /oauth/end-session",
      async handler(ctx) {
        const params = ctx.url.searchParams;
        return endSessionAnswer(ctx, fieldsOnce(params) ? params : null);
      },
    },
    {
      method: "POST",
      path: "/oauth/end-session",
      key: "POST /oauth/end-session",
      allowCrossSiteForm: true,
      handler: async (ctx) => endSessionAnswer(ctx, await formParams(ctx.request)),
    },
  );
  // The issuer's own well-known paths under basePath (RFC 8414 as consumerb's
  // clients read it, and OIDC Discovery). The protected-resource document has
  // no route here: it lives at the origin root (RFC 9728), so this path answers 404.
  // The issuer of the request's entry of baseURL (plan 12i Task 18).
  const metadata = async (ctx: RouteContext): Promise<Response> =>
    json(authorizationServerMetadata(ctx.config), 200, PUBLIC_METADATA_HEADERS);
  routes.push(
    {
      method: "GET",
      path: "/.well-known/oauth-authorization-server",
      key: "GET /.well-known/oauth-authorization-server",
      handler: metadata,
    },
    {
      method: "GET",
      path: "/.well-known/openid-configuration",
      key: "GET /.well-known/openid-configuration",
      handler: metadata,
    },
  );
  return routes;
}

/**
 * The routes of the device grant (plan 12e, RFC 8628). They exist only while
 * `oauth.device` is on. The device asks at `/oauth/device_authorization`
 * with the client auth of the token route. The person uses `/oauth/device`.
 * The page has no script, and its POST needs this origin and a session.
 */
function deviceRoutes(
  config: ResolvedConfig,
  clientRefused: (
    scoped: ResolvedConfig,
    request: Request,
    r: { ok: false; error: OAuthErrorCode; status: number },
  ) => Response,
  noCache: (res: Response) => Response,
): Route[] {
  const oauth = config.oauth;
  if (!oauth) return [];
  const action = devicePagePath(config, null);
  const page = (input: DevicePageInput): Response =>
    new Response(oauth.devicePage(input), {
      status: 200,
      headers: pageHeaders(config, noScriptPagePolicy(config)),
    });
  const stepPage = (
    step: Exclude<DeviceStep, { kind: "error" }>,
    email: string | null,
  ): Response => {
    if (step.kind === "done")
      return page({ step: "done", appName: config.appName, approved: step.approved });
    if (step.kind === "code")
      return page({
        step: "code",
        action,
        appName: config.appName,
        email,
        userCode: step.userCode,
        error: step.error,
      });
    const { row, client } = step;
    return page({
      step: "consent",
      action,
      appName: config.appName,
      email,
      clientName: client.name ?? client.id,
      clientId: client.id,
      userCode: step.userCode,
      scopes: row.scopes.map((name) => ({ name, description: oauth.scopes.get(name) ?? name })),
      resource: row.resource,
      otherResources: oauth.resources.filter((r) => r !== row.resource),
      warning: DEVICE_WARNING,
      // The form posts the code again with the decision: the server holds no other state.
      // A page of the built-in text of `delegate` also posts its mark (ruling T19-R3).
      fields: {
        user_code: step.userCode,
        ...(step.delegateText ? { [DEVICE_DELEGATE_FIELD]: DEVICE_DELEGATE_VALUE } : {}),
      },
    });
  };
  return [
    {
      method: "POST",
      path: "/oauth/device_authorization",
      key: "POST /oauth/device_authorization",
      async handler(ctx) {
        const form = await formParams(ctx.request);
        if (!form) return noCache(oauthJson(oauthFail("invalid_request")));
        if (!(await limit(ctx.config, "oauth-device:ip", ipKey(ctx.ip), DEVICE_START_PER_IP)))
          return noCache(oauthJson(oauthFail("rate_limited")));
        const authed = await authenticateClient(ctx.config, ctx.request, form);
        if (!authed.ok) return noCache(clientRefused(ctx.config, ctx.request, authed));
        const dpop = await deviceStartDpop(ctx.config, ctx.request);
        if (!dpop.ok) return noCache(oauthJson(dpop));
        return noCache(
          oauthJson(
            await startDevice(ctx.config, {
              client: authed.value,
              scope: form.get("scope"),
              resource: form.get("resource"),
              dpop: dpop.value,
            }),
          ),
        );
      },
    },
    {
      method: "GET",
      path: "/oauth/device",
      key: "GET /oauth/device",
      async handler(ctx) {
        // RFC 8628 section 3.3.1: the code of the URL fills the field, and the person still submits it.
        const raw = ctx.url.searchParams.get("user_code");
        const userCode = raw === null ? null : normalizeUserCode(raw);
        const session = await sessionFromRequest(ctx.config, ctx.request);
        if (!session) {
          const location = await deviceSignIn(ctx.config, userCode, ctx.ip);
          if (location === null) return json({ error: "rate_limited" }, OAUTH_ERRORS.rate_limited);
          return redirect(location);
        }
        return page({
          step: "code",
          action,
          appName: ctx.config.appName,
          email: session.user.email,
          userCode: userCode ?? "",
          error: null,
        });
      },
    },
    {
      method: "POST",
      path: "/oauth/device",
      key: "POST /oauth/device",
      async handler(ctx) {
        // The page posts from this origin only. The router admits a POST with no Origin; a person's form always sends one.
        if (ctx.request.headers.get("origin") !== ctx.config.baseURL)
          return json({ error: "origin_not_trusted" }, 403);
        const session = await sessionFromRequest(ctx.config, ctx.request);
        if (!session) return json({ error: "unauthorized" }, 401);
        const form = await formParams(ctx.request);
        if (!form) return json({ error: "invalid_request" }, OAUTH_ERRORS.invalid_request);
        const step = await decideDevice(ctx.config, {
          userCode: form.get("user_code") ?? "",
          decision: form.get("decision"),
          session,
          ip: ctx.ip,
          delegateText: form.get(DEVICE_DELEGATE_FIELD) === DEVICE_DELEGATE_VALUE,
        });
        if (step.kind === "error") return json({ error: step.error }, OAUTH_ERRORS[step.error]);
        return stepPage(step, session.user.email);
      },
    },
  ];
}
