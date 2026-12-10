import { ROUTES, type RouteFeature } from "@authtempo/core/routes";
import { describe, expect, it } from "vitest";
import { DEMO_EXEMPT, DEMO_FEATURES } from "../src/facts.js";
import { call, LONG_TEST_MS, newSandbox } from "./helpers.js";

/**
 * Apple posts its callback to a path of its own. The route exists only with
 * the Apple preset, and the demo has the demo provider only.
 */
const APPLE_CALLBACK = "POST /social/apple/callback";

const demo = new Set<RouteFeature>(DEMO_FEATURES);
const exempt = new Set(Object.keys(DEMO_EXEMPT) as RouteFeature[]);

/** True when core's router has no route for the request: 404 with the code not_found. */
async function notFound(res: Response): Promise<boolean> {
  if (res.status !== 404) return false;
  const body = (await res.json().catch(() => null)) as { error?: string } | null;
  return body?.error === "not_found";
}

function request(route: (typeof ROUTES)[number]) {
  const path = `/auth${route.path.replace(":provider", "demo")}`;
  return { method: route.method, path, body: route.method === "POST" ? {} : undefined };
}

describe("the demo lists and the routes of core", () => {
  it(
    "serves every route of each demo feature",
    async () => {
      const jar = await newSandbox();
      const missing: string[] = [];
      let served = 0;
      for (const route of ROUTES) {
        if (!demo.has(route.feature)) continue;
        const key = `${route.method} ${route.path}`;
        const r = request(route);
        const res = await call(jar, r.method, r.path, r.body);
        if (key === APPLE_CALLBACK) {
          expect(await notFound(res)).toBe(true);
          continue;
        }
        if (await notFound(res)) missing.push(key);
        else served++;
      }
      expect(missing).toEqual([]);
      // Count what ran: the routes of the thirteen demo features, less the Apple callback.
      // Plan 12k Task 3 added two organizations routes: has-permission and permissions.
      // Plan 12k Task 6 added one organizations route: check-slug.
      // Plan 12k Task 7 added one tokens route: update.
      // Plan 12k Task 8 added five organizations routes: the organization tokens.
      // Plan 12h adds GET /health, so 86 became 87.
      // Plan 12i Task 20 adds POST /password/verify/code of password, so 87 became 88.
      // Plan 13b adds GET /organizations/audit of organizations, so 88 became 89 (run of 2026-11-23).
      // POST /sessions/revoke-all of account, so 89 became 90 (run of 2026-11-25).
      expect(served).toBe(90);
    },
    LONG_TEST_MS,
  );

  it(
    "answers 404 for every route of an exempt feature",
    async () => {
      const jar = await newSandbox();
      const served: string[] = [];
      let checked = 0;
      for (const route of ROUTES) {
        if (!exempt.has(route.feature)) continue;
        const r = request(route);
        const res = await call(jar, r.method, r.path, r.body);
        if (!(await notFound(res))) served.push(`${route.method} ${route.path} ${res.status}`);
        checked++;
      }
      expect(served).toEqual([]);
      // Count what ran: the routes of the sixteen exempt features. Plan 12e added
      // three oauth routes (GET and POST /oauth/end-session, POST /oauth/introspect)
      // and the three routes of oauthDevice, so 24 became 30. Plan 12f adds the
      // eleven routes of operatorUsers and the two routes of
      // operatorImpersonation, so 30 became 43. Plan 12k Task 4 adds the five
      // routes of dynamicRoles, so 43 became 48. Plan 12k Task 5 adds the nine
      // routes of teams, so 48 became 57. Plan 12h adds GET /ready of
      // readiness, so 57 became 58. Plan 12d Task 2b adds the five routes
      // of sso and the override of operatorSso, so 58 became 64. Plan 12d Task 3
      // adds the four connection routes of sso, so 64 became 68. Plan 12d Task 4
      // adds the discovery, the start, and the callback of sso, so 68 became 71.
      // Plan 12d Task 9b adds the thirteen routes of scim, so 71 became 84.
      // Plan 12d Task 8 adds the ACS and the SP metadata of sso, so 84 became 86.
      // Plan 12d Task 10 adds the six routes of the SCIM Users, so 86 became 92.
      // Plan 12d Task 11 adds the six routes of the SCIM Groups, so 92 became 98.
      // Plan 12i Task 9 adds GET /.well-known/webauthn of passkeyRelatedOrigins,
      // so 98 became 99. Plan 12i Task 2 adds the two routes of username: 101.
      // Plan 12i Task 5 adds the five routes of phone: 106. Task 6 adds the
      // two routes of anonymous: 108. Task 11 adds the three routes of
      // multiSession: 111. Plan 12i Task 10 adds the two routes of
      // socialIdToken: 113. Task 8 adds the two routes of passkeySignUp: 115.
      // Plan 12f2 Task 5 adds the update and the delete of operatorUsers: 117.
      // Plan 12f2 Task 3 adds the two routes of the invitation confirm: 119.
      // Plan 12f2 Task 5 adds the create of operatorUsers in its second wave: 120.
      // Plan 13a adds the thirteen routes of ssoSetup: the five of the setup links and the
      // eight of the setup session. The demo turns ssoSetup off (DEMO_EXEMPT.ssoSetup), so
      // 120 became 133 (run of 2026-11-23). Plan 14a Task 9 adds POST /oauth/agents/use of
      // agents, so 133 became 134. Plan 14b Task 8 adds GET /oauth/grants/receipts: 135.
      // Plan 14b Task 7 adds POST /oauth/grants/clear-taint of agents: 136.
      // Plan 14c Task 6 adds GET and POST /oauth/approve of agents: 138.
      // Plan 14d Task 0 adds POST /oauth/approve/passkey/options of agents: 139.
      // Plan q1 Task 0 adds GET /operator/outbound of operator: 140.
      expect(checked).toBe(140);
    },
    LONG_TEST_MS,
  );

  it("names every feature of ROUTES in one list", () => {
    const features = new Set(ROUTES.map((r) => r.feature));
    const named = new Set<RouteFeature>([...demo, ...exempt]);
    expect([...named].sort()).toEqual([...features].sort());
    expect([...demo].filter((f) => exempt.has(f))).toEqual([]);
  });
});
