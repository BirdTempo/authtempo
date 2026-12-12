import { defineRouteMiddleware } from "@astrojs/starlight/route-data";
import { faqJsonLd, jsonLdText } from "./data/json-ld.ts";

/** The id of the FAQ entry of the docs collection. */
const FAQ_ID = "docs/faq";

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
