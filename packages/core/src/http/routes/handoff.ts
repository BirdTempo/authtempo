import type { ResolvedConfig } from "../../config.js";
import {
  browserCounts,
  continueHandoff,
  continuePath,
  peekHandoff,
  redeemHandoff,
  startHandoff,
} from "../../engine/handoff.js";
import { publicSession, sessionFromRequest } from "../../engine/sessions.js";
import { fail } from "../../result.js";
import { readBody } from "../body.js";
import { continueBody, redeemBody } from "../contract/handoff.js";
import { confirmPagePolicy, pageHeaders } from "../csp.js";
import { json, readJson, respond } from "../json.js";
import { authErrorRedirect, redirect } from "../redirect.js";
import type { Route } from "../router.js";
import { signInPageResponse } from "../sign-in-response.js";
import { clearSessionCookies } from "./sessions.js";

/** The parameters of `GET /handoff/start`. Each may come once only (plan 16a). */
const START_PARAMS = ["challenge", "redirect", "client", "state"] as const;

export function handoffRoutes(config: ResolvedConfig): Route[] {
  const handoff = config.handoff;
  if (!handoff) return [];
  const page = (handoffId: string): Response =>
    signInPageResponse(config, continuePath(config, handoffId));
  const confirm = (handoffId: string, email: string | null, redirectTo: string): Response => {
    const html = handoff.confirmPage({
      action: `${config.basePath}/handoff/continue`,
      handoffId,
      email,
      redirect: redirectTo,
      appName: config.appName,
    });
    return new Response(html, {
      status: 200,
      headers: pageHeaders(config, confirmPagePolicy(config, redirectTo)),
    });
  };
  return [
    {
      method: "GET",
      path: "/handoff/start",
      key: "GET /handoff/start",
      async handler(ctx) {
        // Two values of one parameter are refused, not read as the first (plan 16a): a proxy and core could read different ones, and the redirect binds the label.
        const params = ctx.url.searchParams;
        if (START_PARAMS.some((name) => params.getAll(name).length > 1))
          return respond(fail("invalid_body"));
        const r = await startHandoff(ctx.config, {
          challenge: params.get("challenge") ?? "",
          redirect: params.get("redirect") ?? "",
          client: params.get("client"),
          state: params.get("state"),
          ip: ctx.ip,
        });
        if (!r.ok) return respond(r);
        // A browser that already holds a session still sees the confirm page. A GET never mints a code.
        // With `browserSession: "single-use"`, only a sign-in at or after the start counts (plan 16a).
        const session = await sessionFromRequest(ctx.config, ctx.request);
        if (session && browserCounts(ctx.config, session.session, r.value.startedAt))
          return redirect(`${ctx.config.baseURL}${continuePath(ctx.config, r.value.handoffId)}`);
        return page(r.value.handoffId);
      },
    },
    {
      method: "GET",
      path: "/handoff/continue",
      key: "GET /handoff/continue",
      async handler(ctx) {
        const handoffId = ctx.url.searchParams.get("h") ?? "";
        // Never render a page for an id that is spent, expired, or unknown.
        const live = await peekHandoff(ctx.config, handoffId);
        if (!live.ok) return authErrorRedirect(ctx.config, live.code);
        const session = await sessionFromRequest(ctx.config, ctx.request);
        // No session yet: the person came back here before any sign-in
        // completed, so show the page again for the same handoff. A session
        // that does not count for this start gets the same page (plan 16a).
        if (!session || !browserCounts(ctx.config, session.session, live.value.startedAt))
          return page(handoffId);
        return confirm(handoffId, session.user.email, live.value.redirect);
      },
    },
    {
      method: "POST",
      path: "/handoff/continue",
      key: "POST /handoff/continue",
      async handler(ctx) {
        // Stricter than the router: the confirm page posts from baseURL only. A trusted app origin, or a sibling subdomain, must not be able to post this form, even with a SameSite=None cookie.
        const origin = ctx.request.headers.get("origin");
        if (origin !== ctx.config.baseURL) return json({ error: "origin_not_trusted" }, 403);
        const site = ctx.request.headers.get("sec-fetch-site");
        if (site !== null && site !== "same-origin")
          return json({ error: "origin_not_trusted" }, 403);
        const body = await readBody(ctx.request, continueBody);
        if (!body.ok) return authErrorRedirect(ctx.config, "invalid_token");
        const handoffId = body.value.h;
        // The same rule as the GET: no page for a spent, expired, or unknown id.
        const live = await peekHandoff(ctx.config, handoffId);
        if (!live.ok) return authErrorRedirect(ctx.config, live.code);
        const session = await sessionFromRequest(ctx.config, ctx.request);
        // No session, or one that does not count for this start (plan 16a): mint nothing, and show the sign-in page for this id.
        if (!session || !browserCounts(ctx.config, session.session, live.value.startedAt))
          return page(handoffId);
        const r = await continueHandoff(ctx.config, {
          handoffId,
          userId: session.user.id,
          sessionId: session.session.id,
        });
        if (!r.ok)
          return r.code === "session_not_fresh"
            ? page(handoffId)
            : authErrorRedirect(ctx.config, r.code);
        // The continue ended the browser session: the browser drops its cookie too.
        return r.value.ended
          ? clearSessionCookies(ctx.config, redirect(r.value.location))
          : redirect(r.value.location);
      },
    },
    {
      method: "POST",
      path: "/handoff/redeem",
      key: "POST /handoff/redeem",
      async handler(ctx) {
        const body = await readJson(ctx.request, redeemBody);
        if (!body.ok) return respond(body);
        const r = await redeemHandoff(ctx.config, {
          code: body.value.code,
          verifier: body.value.verifier,
          ip: ctx.ip,
          userAgent: ctx.request.headers.get("user-agent"),
        });
        if (!r.ok) return respond(r);
        // A bearer answer: the app keeps the token. No cookie.
        return json({
          token: r.value.token,
          ...publicSession({ user: r.value.user, session: r.value.session, refreshed: false }),
        });
      },
    },
  ];
}
