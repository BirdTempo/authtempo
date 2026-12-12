import { defineRouteMiddleware } from "@astrojs/starlight/route-data";
import { faqJsonLd, jsonLdText } from "./data/json-ld.ts";
import { twinHref } from "./data/twins.ts";

/** The id of the FAQ entry of the docs collection. */
const FAQ_ID = "docs/faq";
/** The id that Starlight gives the not-found route. */
const NOT_FOUND_ID = "404";

/**
 * The route data of the docs pages (Starlight 0.42.6 `routeMiddleware`, read
 * in dist/route-data.d.ts and dist/utils/routing/middleware.js on
 * 2026-12-11). Starlight gives each page a clone of its route data, and
 * Head.astro writes each tag of `head`. The FAQ page gets one JSON-LD script,
 * built from the body of its entry at build time, so a new entry joins it
 * with no change here (site update Task 5).
 */
export const onRequest = defineRouteMiddleware((context) => {
  const route = context.locals.starlightRoute;
  // Each docs page links its Markdown copy (Task 1 of the agent quickstarts). Starlight
  // 0.42.6 gives the not-found page the id "404" (dist/utils/routing/data.js, read
  // 2026-12-12), and the build writes no twin for it, so it gets no link.
  if (route.id !== NOT_FOUND_ID)
    route.head.push({
      tag: "link",
      attrs: { rel: "alternate", type: "text/markdown", href: twinHref(context.url.pathname) },
    });
  if (route.id !== FAQ_ID) return;
  const body = route.entry.body;
  if (body === undefined || body === "")
    throw new Error("route-data.ts: the FAQ entry has no body, so it has no JSON-LD");
  route.head.push({
    tag: "script",
    attrs: { type: "application/ld+json" },
    content: jsonLdText([faqJsonLd(body)]),
  });
});
