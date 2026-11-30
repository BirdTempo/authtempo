import type { ClientCall } from "@authtempo/client";

/**
 * Every route that the verifier calls (plan 11d). `ClientCall` types each
 * path as a `RoutePath` of its method, so a path that core does not serve
 * fails the compile. The drift test of `@authtempo/sdk-conformance` holds the
 * table to `ROUTES`.
 */
export const VERIFY_CALLS = [
  { operation: "verify.jwks", method: "GET", path: "/jwks" },
  { operation: "verify.live", method: "POST", path: "/token/live" },
  { operation: "verify.apiToken", method: "GET", path: "/tokens/current" },
  {
    operation: "verify.organizationToken",
    method: "GET",
    path: "/organizations/tokens/current",
  },
  { operation: "verify.session", method: "GET", path: "/session" },
  { operation: "verify.introspect", method: "POST", path: "/oauth/introspect" },
  // The use check of an agent grant at each tool call (plan 14a).
  { operation: "verify.agentUse", method: "POST", path: "/oauth/agents/use" },
] as const satisfies readonly ClientCall[];

export type VerifyOperation = (typeof VERIFY_CALLS)[number]["operation"];
