// A deployment that answers as core does, as a fetch for runChecks (plan 11c).
// check.test.ts and check-schema.test.ts share it (plan 11c2 Task 7).

import type { KeyAgreement } from "../../src/checks.js";

export const BASE = "https://api.example.com";
/**
 * The answer of the TLS probe for a host with the hybrid group. A test with
 * the real io and a fake fetch gives it, because BASE names no real host.
 * The real probe gives the same answer for authtempo.com (seen 2026-12-03).
 */
export const HYBRID: KeyAgreement = {
  kind: "negotiated",
  protocol: "TLSv1.3",
  group: "X25519MLKEM768",
};
export const COOKIE = "__Host-tempo_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax";
export type Route = (init: RequestInit) => Response;

export const signedOut = (cookie: string | null) =>
  new Response('{"ok":true}', {
    status: 200,
    headers: [
      ["content-type", "application/json"],
      ...(cookie === null ? [] : [["set-cookie", cookie] as [string, string]]),
    ],
  });
/** Core's sign-out: 403 for a foreign Origin, else 200 with the clear cookie. */
export const signOut =
  (cookie: string | null): Route =>
  (init) =>
    new Headers(init.headers).has("origin")
      ? Response.json({ error: "origin_not_trusted" }, { status: 403 })
      : signedOut(cookie);
export const keySet = (keys: unknown[], cache: string | null = "public, max-age=300") =>
  Response.json({ keys }, { headers: cache === null ? {} : { "cache-control": cache } });
export const KEY = { kty: "OKP", crv: "Ed25519", x: "AAAA", kid: "K1", alg: "EdDSA", use: "sig" };
export const doc =
  (issuer = `${BASE}/auth`, jwks = `${BASE}/auth/jwks`) =>
  () =>
    Response.json({ issuer, jwks_uri: jwks });

/** A deployment that answers as core does, route by route. */
export function healthy(): Map<string, Route> {
  return new Map<string, Route>([
    ["GET /auth/session", () => Response.json({ error: "unauthorized" }, { status: 401 })],
    // Core answers /health in every deployment; /ready is off by default (plan 12h).
    ["GET /auth/health", () => Response.json({ status: "ok" })],
    ["POST /auth/sign-out", signOut(COOKIE)],
    ["GET /auth/jwks", () => keySet([KEY])],
    ["GET /.well-known/openid-configuration", doc()],
    ["GET /.well-known/oauth-authorization-server", doc()],
  ]);
}
/** The deployment with `observe.readiness: true` and a store that answers (plan 12h). */
export function readinessOn(routes: Map<string, Route>): Map<string, Route> {
  routes.set("GET /auth/ready", () => Response.json({ status: "ready" }));
  return routes;
}
export const deployment = (routes: Map<string, Route>) => async (url: string, init: RequestInit) =>
  routes.get(`${init.method ?? "GET"} ${new URL(url).pathname}`)?.(init) ??
  Response.json({ error: "not_found" }, { status: 404 });
