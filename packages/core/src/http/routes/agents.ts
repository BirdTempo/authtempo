import type { ResolvedConfig } from "../../config.js";
import { APPROVAL_ID_RE, approvalView, decidedApproval } from "../../engine/agent-approval.js";
import { listReceipts } from "../../engine/agent-receipt-list.js";
import {
  AGENT_USE_PER_CLIENT,
  AGENT_USE_PER_IP,
  useFieldsOf,
  useOfToken,
} from "../../engine/agent-use.js";
import { requireFresh } from "../../engine/fresh.js";
import { approveLimited, approvePagePath, approveSignIn } from "../../engine/oauth-authorize.js";
import { authenticateClient } from "../../engine/oauth-client-auth.js";
import { clearTaint } from "../../engine/oauth-grants.js";
import { oauthFail } from "../../engine/oauth-result.js";
import { renewedSessionCookie, sessionFromRequest } from "../../engine/sessions.js";
import { OAUTH_ERRORS } from "../../errors.js";
import { ipKey } from "../../limiter/ip-key.js";
import { limit } from "../../limiter/limit.js";
import { type ApprovalPageInput, defaultApprovalPage } from "../approve-page.js";
import { clearTaintBody, receiptsQuery } from "../contract/agents.js";
import { noScriptPagePolicy, pageHeaders } from "../csp.js";
import { json, readJson, respond } from "../json.js";
import { redirect } from "../redirect.js";
import type { Route } from "../router.js";
import { clientRefused, formParams, noCache, oauthJson } from "./oauth.js";
import { readQuery } from "./sso.js";

/**
 * The receipt read of plan 14b Task 8: one page of the receipts of one
 * agent grant of the signed-in person, with its signed head. It exists
 * while `agents.receipts` is on. A session only, through
 * `sessionFromRequest`, as `GET /oauth/grants`: an agent token answers 401,
 * so an agent cannot read the receipts. The query has the form of
 * `receiptsQuery`; the engine (`listReceipts`) authorizes by the user of
 * each receipt (ruling C4). `json` sets `cache-control: no-store`.
 */
const receiptsRoute: Route = {
  method: "GET",
  path: "/oauth/grants/receipts",
  key: "GET /oauth/grants/receipts",
  async handler(ctx) {
    const resolved = await sessionFromRequest(ctx.config, ctx.request);
    if (!resolved) return json({ error: "unauthorized" }, 401);
    const renewed = renewedSessionCookie(ctx.config, ctx.request, resolved);
    const query = readQuery(ctx.url, receiptsQuery);
    const r = query.ok
      ? await listReceipts(ctx.config, { ...query.value, userId: resolved.user.id })
      : query;
    const res = r.ok ? json(r.value) : respond(r);
    if (renewed) res.headers.append("set-cookie", renewed);
    return res;
  },
};

/**
 * The use route of agent grants (plan 14a Task 9). A resource server asks
 * core at each tool call of an agent token, and the answer decides the
 * call. It exists while `agents` is on, and so `oauth`.
 *
 * The client auth is that of `POST /oauth/introspect`: a confidential client
 * with `introspect: true` (RFC 7662 section 4, read 2026-11-27: the endpoint
 * must require the auth of a resource server, so a caller cannot fish for
 * live tokens). Each other caller gets `invalid_client` with the status rule
 * of `clientRefused`. The order: the form, the IP count, the client auth,
 * the client count, then the fields. So a failed auth counts on its IP, and
 * a wrong field spends no read of a token.
 */
export function agentRoutes(config: ResolvedConfig): Route[] {
  if (!config.oauth || !config.agents) return [];
  return [
    ...(config.agents.receipts ? [receiptsRoute] : []),
    {
      method: "POST",
      path: "/oauth/agents/use",
      key: "POST /oauth/agents/use",
      async handler(ctx) {
        const form = await formParams(ctx.request);
        if (!form) return noCache(oauthJson(oauthFail("invalid_request")));
        if (!(await limit(ctx.config, "agents-use:ip", ipKey(ctx.ip), AGENT_USE_PER_IP)))
          return noCache(oauthJson(oauthFail("rate_limited")));
        const authed = await authenticateClient(ctx.config, ctx.request, form);
        if (!authed.ok) return noCache(clientRefused(ctx.config, ctx.request, authed));
        const { client, confidential } = authed.value;
        if (!confidential || !client.introspect)
          return noCache(
            clientRefused(ctx.config, ctx.request, {
              ok: false,
              error: "invalid_client",
              status: OAUTH_ERRORS.invalid_client,
            }),
          );
        if (!(await limit(ctx.config, "agents-use:client", client.id, AGENT_USE_PER_CLIENT)))
          return noCache(oauthJson(oauthFail("rate_limited")));
        const fields = await useFieldsOf(ctx.config, form);
        if (!fields) return noCache(oauthJson(oauthFail("invalid_request")));
        return noCache(json(await useOfToken(ctx.config, client.id, fields.token, fields.use)));
      },
    },
    ...(config.agents.taint ? [clearTaintRoute] : []),
    ...(config.agents.approval ? approveRoutes : []),
  ];
}

/** One step of the approve page, with the headers of each page of core and its no-script policy. */
function approvePage(config: ResolvedConfig, input: ApprovalPageInput, status: 200 | 404) {
  return new Response(defaultApprovalPage(input), {
    status,
    headers: pageHeaders(config, noScriptPagePolicy(config)),
  });
}

/**
 * The page `gone` (contract section 6): the one answer of each id that the
 * user cannot decide. An unknown id, an id of another form, an approval of
 * another user, a decided one, an ended one, and one of a grant that is not
 * live each get the same status, bytes, and headers.
 */
const gonePage = (config: ResolvedConfig) =>
  approvePage(config, { step: "gone", appName: config.appName }, 404);

/** The 429 of the authorize step's count. */
const rateLimited = () => json({ error: "rate_limited" }, OAUTH_ERRORS.rate_limited);

/** The one `id` of the query when it has the approval id form; else null. The page ignores each other key. */
function approveIdOf(params: URLSearchParams): string | null {
  const ids = params.getAll("id");
  const id = ids.length === 1 ? ids[0] : undefined;
  return id !== undefined && APPROVAL_ID_RE.test(id) ? id : null;
}

/**
 * The approve page of one agent action (plan 14c Task 6, contract section
 * 6, rulings A17, P-R6, P-R7, and P-R12). It exists while `agents.approval`
 * is on. The page of core is the one surface of a decision; no app hook
 * replaces it. Each step has no script and the policy of `noScriptPagePolicy`.
 *
 * The user id comes only from the session, through `sessionFromRequest`: it
 * refuses a banned user, a claimed session, and an ended one, as at
 * `POST /oauth/authorize` and `POST /oauth/device`. The router refuses an
 * impersonation session at both routes, and an anonymous user at the POST.
 *
 * The GET reads only: a cross-site top-level GET carries the session cookie,
 * so it must change no row. With no session it is the sign-in step, which
 * counts on the key of the authorize step. The POST decides.
 */
const approveRoutes: Route[] = [
  {
    method: "GET",
    path: "/oauth/approve",
    key: "GET /oauth/approve",
    async handler(ctx) {
      const id = approveIdOf(ctx.url.searchParams);
      const session = await sessionFromRequest(ctx.config, ctx.request);
      if (!session) {
        // Each signed-out GET counts, also one of an id that no row can hold. Such an id gets
        // no sign-in step: the sign-in route refuses its `next`, and no row is held for it.
        if (id === null)
          return (await approveLimited(ctx.config, ctx.ip)) ? rateLimited() : gonePage(ctx.config);
        const location = await approveSignIn(ctx.config, id, ctx.ip);
        return location === null ? rateLimited() : redirect(location);
      }
      const view =
        id === null
          ? null
          : await approvalView(ctx.config, { userId: session.user.id, approvalId: id });
      if (!view?.ok) return gonePage(ctx.config);
      const { approval, grant, clientName } = view.value;
      return approvePage(
        ctx.config,
        {
          step: "ask",
          action: approvePagePath(ctx.config, null),
          appName: ctx.config.appName,
          email: session.user.email,
          // Null when the client gave no name: the page says so, and never shows the id as a name.
          clientName,
          clientId: grant.clientId,
          agentName: grant.agentName,
          purpose: grant.purpose,
          tool: approval.tool,
          summary: approval.summary,
          expiresAt: approval.expiresAt,
          // The form posts the id with the decision: the server holds no other state.
          fields: { id: approval.id },
          // Plan 14d Task 0: the page of 0.7.0, with no proof and no script. Task 2 reads the
          // mode of the config and the state of the session here.
          presence: { mode: "none", ready: true, hasPasskey: false, until: null },
          nonce: null,
        },
        200,
      );
    },
  },
  {
    method: "POST",
    path: "/oauth/approve",
    key: "POST /oauth/approve",
    async handler(ctx) {
      // The page posts from this origin only. The router admits a POST with no Origin, as from
      // a script; a person's form always sends one. So the check comes before each read here.
      if (ctx.request.headers.get("origin") !== ctx.config.baseURL)
        return json({ error: "origin_not_trusted" }, 403);
      const session = await sessionFromRequest(ctx.config, ctx.request);
      if (!session) return json({ error: "unauthorized" }, 401);
      if (await approveLimited(ctx.config, ctx.ip)) return rateLimited();
      const form = await formParams(ctx.request);
      const id = form?.get("id");
      const decision = form?.get("decision");
      if (typeof id !== "string" || (decision !== "allow" && decision !== "deny"))
        return json({ error: "invalid_request" }, OAUTH_ERRORS.invalid_request);
      const r = await decidedApproval(ctx.config, {
        userId: session.user.id,
        approvalId: id,
        decision,
      });
      if (r.ok)
        return approvePage(
          ctx.config,
          // The end of the approval as its row holds it: the page says to when the decision holds.
          { step: "done", appName: ctx.config.appName, decision, expiresAt: r.value.expiresAt },
          200,
        );
      if (r.code === "invalid_body")
        return json({ error: "invalid_request" }, OAUTH_ERRORS.invalid_request);
      return gonePage(ctx.config);
    },
  },
];

/**
 * The clear of a taint by the user (plan 14b Task 7). It exists while
 * `agents.taint` is on. A session only, through `sessionFromRequest`: a `tk_`
 * bearer and an access token answer 401, so an agent cannot clear its own
 * mark. The clear gives writes back to a grant that read untrusted content,
 * so it needs a fresh session (ruling C19), before the body is read. An
 * impersonation session is never fresh, so it is refused too. The POST takes
 * the router's Origin rule, as every session POST does.
 */
const clearTaintRoute: Route = {
  method: "POST",
  path: "/oauth/grants/clear-taint",
  key: "POST /oauth/grants/clear-taint",
  async handler(ctx) {
    const resolved = await sessionFromRequest(ctx.config, ctx.request);
    if (!resolved) return json({ error: "unauthorized" }, 401);
    const renewed = renewedSessionCookie(ctx.config, ctx.request, resolved);
    const send = (res: Response) => {
      if (renewed) res.headers.append("set-cookie", renewed);
      return res;
    };
    const fresh = requireFresh(ctx.config, resolved.session);
    if (!fresh.ok) return send(respond(fresh));
    const body = await readJson(ctx.request, clearTaintBody);
    if (!body.ok) return send(respond(body));
    return send(
      respond(
        await clearTaint(ctx.config, { userId: resolved.user.id, grantId: body.value.grantId }),
      ),
    );
  },
};
