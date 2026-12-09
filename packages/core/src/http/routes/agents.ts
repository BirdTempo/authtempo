import type { ResolvedConfig } from "../../config.js";
import { listReceipts } from "../../engine/agent-receipt-list.js";
import {
  AGENT_USE_PER_CLIENT,
  AGENT_USE_PER_IP,
  useFieldsOf,
  useOfToken,
} from "../../engine/agent-use.js";
import { requireFresh } from "../../engine/fresh.js";
import { authenticateClient } from "../../engine/oauth-client-auth.js";
import { clearTaint } from "../../engine/oauth-grants.js";
import { oauthFail } from "../../engine/oauth-result.js";
import { renewedSessionCookie, sessionFromRequest } from "../../engine/sessions.js";
import { OAUTH_ERRORS } from "../../errors.js";
import { ipKey } from "../../limiter/ip-key.js";
import { limit } from "../../limiter/limit.js";
import { clearTaintBody, receiptsQuery } from "../contract/agents.js";
import { json, readJson, respond } from "../json.js";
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
        const fields = await useFieldsOf(form);
        if (!fields) return noCache(oauthJson(oauthFail("invalid_request")));
        return noCache(json(await useOfToken(ctx.config, client.id, fields.token, fields.use)));
      },
    },
    ...(config.agents.taint ? [clearTaintRoute] : []),
  ];
}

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
