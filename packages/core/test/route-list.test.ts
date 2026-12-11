import { describe, expect, it } from "vitest";
import { type AuthConfig, resolveConfig } from "../src/config.js";
import { ID_TOKEN_PROVIDERS } from "../src/engine/id-token.js";
import { routeKeyOf } from "../src/http/route-key.js";
import {
  ROUTE_FEATURES,
  ROUTER_CODES,
  ROUTES,
  type RouteEntry,
  type RouteFeature,
  USER_ACTOR_CODES,
} from "../src/http/route-list.js";
import { coreRouteModules, coreRoutes, type RouteModule } from "../src/http/routes/index.js";
import { createRecordingSms } from "../src/testing/recording-sms.js";
import { BASE, base, everyFeature, SOCIAL } from "./every-feature.js";
import { MOUNTED_ROUTES, UNMOUNTED_ROUTES } from "./unmounted-routes.js";

/** The key of a mounted route as `ROUTES` writes it (plan 11g: `routeKeyOf`). */
function templated(r: { method: string; path: string }): string {
  return routeKeyOf(r.method, r.path);
}

/** The platform organization of plan 12f, so the user tools have a user actor and no secret. */
const PLATFORM = {
  platformRole: "operator",
  platformOrganization: "platform-co",
  ranks: { viewer: 1, member: 2, admin: 3, owner: 4, operator: 5 },
};

/** A passkey config, the base of the passkey proof of an approval (plan 14d). */
const PASSKEY = { rpID: "api.example.com", rpName: "Example", origins: [BASE] };
/** The agents config that mounts each route of `agents` (plan 14d Task 2). */
const PASSKEY_APPROVAL = { approval: { presence: "passkey" as const } };

/** The features that each route module serves (plan 11g). A route's entry must have one of them. */
const MODULE_FEATURES: Record<RouteModule, readonly RouteFeature[]> = {
  sessions: ["session", "account"],
  reauth: ["account", "passkey", "emailOtp"],
  user: ["account", "emailOtp", "accountDelete"],
  username: ["username"],
  phone: ["phone"],
  anonymous: ["anonymous"],
  "multi-session": ["multiSession"],
  identities: ["account"],
  "magic-link": ["magicLink"],
  social: ["social", "socialIdToken"],
  passkeys: ["passkey", "passkeyRelatedOrigins", "passkeySignUp"],
  password: ["password"],
  totp: ["totp"],
  "second-factor": ["totp"],
  "email-otp": ["emailOtp", "emailOtpReset"],
  handoff: ["handoff"],
  organizations: ["organizations"],
  roles: ["dynamicRoles"],
  teams: ["teams"],
  tokens: ["tokens"],
  jwt: ["jwtMint"],
  operator: ["operator", "operatorUsers", "operatorImpersonation", "operatorSso"],
  // Plan 12f2 Task 3: the invitation link of a user that an operator created.
  "user-invite": ["operatorUsers"],
  oauth: ["oauth", "oauthRegistration", "oauthDevice"],
  // Plan 14a Task 9: the use check of an agent grant.
  agents: ["agents"],
  sso: ["sso"],
  "sso-setup": ["ssoSetup"],
  scim: ["scim"],
  openapi: ["openapi"],
  health: ["health", "readiness"],
};

describe("ROUTES (plan 11a)", () => {
  it("the router serves exactly ROUTES when every feature is on", () => {
    const routes = coreRoutes(everyFeature());
    // The Set below folds the providers into one template, so it would also fold a route that is
    // mounted twice. Check the raw method and path first: each one is mounted once.
    const raw = routes.map((r) => `${r.method} ${r.path}`);
    expect(new Set(raw).size).toBe(raw.length);
    const served = [...new Set(routes.map(templated))].sort();
    const listed = ROUTES.map((r) => `${r.method} ${r.path}`);
    expect(served).toEqual(MOUNTED_ROUTES.map((r) => `${r.method} ${r.path}`).sort());
    expect(new Set(listed).size).toBe(listed.length);
    // Plan 12k Task 8 adds the five organization token routes.
    // Plan 12h Task 8 adds GET /health and GET /ready, so 144 became 146.
    // Plan 12d Task 2b adds the five domain routes and the operator's override.
    // Plan 12d Task 3 adds the four connection routes.
    // Plan 12d Task 4 adds the discovery, the start, and the callback.
    // Plan 12d Task 9b adds the three SCIM token routes and ten routes of /scim/v2.
    // Plan 12d Task 8 adds the SAML ACS and the SP metadata.
    // Plan 12d Task 10 adds the six routes of the SCIM Users.
    // Plan 12d Task 11 adds the six routes of the SCIM Groups.
    // Plan 12i Task 9 adds GET /.well-known/webauthn.
    // Plan 12i Task 2 adds GET /username/available and POST /user/username.
    // Plan 12i Task 5 adds the five phone routes, and Task 6 the two anonymous routes.
    // Plan 12i Task 11 adds the three multi-session routes.
    // Plan 12i Task 10 adds the nonce and the sign-in of the ID-token route.
    // Plan 12i Task 20 adds POST /password/verify/code.
    // Plan 12i Task 8 adds the two routes of the passkey-first sign-up.
    // Plan 12f2 Task 5 adds POST /operator/users/update and /delete.
    // Plan 12f2 Task 3 adds the GET and the POST of /user/invite/confirm.
    // Plan 12f2 Task 5 adds POST /operator/users/create in its second wave.
    // Plan 13a Task 0 adds the 13 routes of the enterprise setup, not mounted yet.
    // Plan 13b Task 0 adds GET /organizations/audit, and Task 6 mounts it.
    // POST /sessions/revoke-all adds one: the end of every session of the user in one call.
    // Plan 14a Task 9 adds POST /oauth/agents/use.
    // Plan 14b Task 8 adds GET /oauth/grants/receipts.
    // Plan 14b Task 7 adds POST /oauth/grants/clear-taint.
    // Plan 14c Task 6 adds GET and POST /oauth/approve.
    // Plan 14d Task 0 adds POST /oauth/approve/passkey/options (ruling P14: in each config).
    // Plan q1 Task 0 adds GET /operator/outbound.
    expect(listed.length).toBe(231);
  });

  it("lists only routes that no module mounts as unmounted (plan 13a)", () => {
    const listed = new Set(ROUTES.map((r) => `${r.method} ${r.path}`));
    const served = new Set(coreRoutes(everyFeature()).map(templated));
    for (const key of UNMOUNTED_ROUTES) {
      expect(listed.has(key), `ROUTES has no entry ${key}`).toBe(true);
      expect(served.has(key), `${key} is mounted: remove it from test/unmounted-routes.ts`).toBe(
        false,
      );
    }
    expect(MOUNTED_ROUTES.length + UNMOUNTED_ROUTES.size).toBe(ROUTES.length);
  });

  it("serves only the routes of the features that are on by default for a minimal config", () => {
    const served = coreRoutes(resolveConfig(base)).map(templated).sort();
    const always = new Set([
      "session",
      "account",
      "accountDelete",
      "magicLink",
      "emailOtp",
      "tokens",
      "jwtMint",
      "health",
    ]);
    const listed = ROUTES.filter((r) => always.has(r.feature)).map((r) => `${r.method} ${r.path}`);
    expect(served).toEqual(listed.sort());
  });

  it("names each route's feature from the config that turns it on", () => {
    const withPassword = coreRoutes(resolveConfig({ ...base, password: {} })).map(templated);
    for (const r of ROUTES.filter((x) => x.feature === "emailOtpReset" || x.feature === "totp"))
      expect(withPassword).toContain(`${r.method} ${r.path}`);
  });

  /**
   * Each row is the smallest config change for a feature, and the features whose routes it turns
   * on. `password` also turns on `totp`, and `emailOtpReset` with the default `emailOtp`. `oauth`
   * with `registration.dynamic: true` also turns on `oauthRegistration`, which is off by default
   * since plan 12e. A row with `off` is a feature that is on by default: the change turns it off,
   * and the routes go. `start` is
   * the config that the change applies to, on top of `base`. With `start`, a row can isolate one
   * feature of a group: a row that turns on only a group cannot see a route tagged with the
   * wrong feature of that group.
   */
  const deltas: {
    name: string;
    start?: Partial<AuthConfig>;
    delta: Partial<AuthConfig>;
    features: RouteFeature[];
    off?: true;
  }[] = [
    { name: "social", delta: { social: SOCIAL }, features: ["social", "socialIdToken"] },
    // Plan 12i Task 10: social.idToken false keeps the redirect flow and drops the ID-token route.
    {
      name: "social without the ID-token route",
      delta: { social: { ...SOCIAL, idToken: false } },
      features: ["social"],
    },
    {
      name: "social.idToken false",
      start: { social: SOCIAL },
      delta: { social: { ...SOCIAL, idToken: false } },
      features: ["socialIdToken"],
      off: true,
    },
    {
      name: "passkey",
      delta: { passkey: { rpID: "api.example.com", rpName: "Example", origins: [BASE] } },
      features: ["passkey"],
    },
    // Plan 12i Task 9: the related origins document needs its own key.
    {
      name: "passkey related origins",
      start: { passkey: { rpID: "api.example.com", rpName: "Example", origins: [BASE] } },
      delta: {
        passkey: {
          rpID: "api.example.com",
          rpName: "Example",
          origins: [BASE],
          relatedOrigins: true,
        },
      },
      features: ["passkeyRelatedOrigins"],
    },
    // Plan 12i Task 8: the passkey-first sign-up needs its own key.
    {
      name: "passkey sign-up",
      start: { passkey: { rpID: "api.example.com", rpName: "Example", origins: [BASE] } },
      delta: {
        passkey: {
          rpID: "api.example.com",
          rpName: "Example",
          origins: [BASE],
          signUp: { isolateLimiter: "allow" },
        },
      },
      features: ["passkeySignUp"],
    },
    { name: "password", delta: { password: {} }, features: ["password", "totp", "emailOtpReset"] },
    {
      name: "password alone",
      start: { totp: false, emailOtp: false },
      delta: { password: {} },
      features: ["password"],
    },
    {
      name: "totp off",
      start: { password: {} },
      delta: { totp: false },
      features: ["totp"],
      off: true,
    },
    {
      name: "emailOtp off with password",
      start: { password: {} },
      delta: { emailOtp: false },
      features: ["emailOtp", "emailOtpReset"],
      off: true,
    },
    { name: "handoff", delta: { handoff: { schemes: ["example://"] } }, features: ["handoff"] },
    { name: "organizations", delta: { organizations: {} }, features: ["organizations"] },
    {
      name: "dynamicRoles",
      start: { organizations: {} },
      delta: { organizations: { dynamicRoles: {} } },
      features: ["dynamicRoles"],
    },
    {
      name: "teams",
      start: { organizations: {} },
      delta: { organizations: { teams: {} } },
      features: ["teams"],
    },
    // Plan 14d Task 2: the passkey options of the approve step mount only with
    // `agents.approval.presence` "passkey", which needs `passkey`. So each row of `agents`
    // starts with `passkey` and sets that mode: the change then holds every route of `agents`.
    // agent-approval-presence-route.test.ts proves that modes "none" and "fresh" do not mount it.
    {
      name: "oauth with dynamic registration",
      start: { passkey: PASSKEY },
      delta: {
        oauth: { resources: [`${BASE}/mcp`], registration: { cimd: false, dynamic: true } },
        agents: PASSKEY_APPROVAL,
      },
      // `agents` is on with `oauth` (ruling R1 of plan 14a).
      features: ["oauth", "oauthRegistration", "agents"],
    },
    {
      name: "oauth without dynamic registration",
      start: { passkey: PASSKEY },
      delta: {
        oauth: {
          resources: [`${BASE}/mcp`],
          registration: { dynamic: false },
          fetch: async () => new Response(),
        },
        agents: PASSKEY_APPROVAL,
      },
      features: ["oauth", "agents"],
    },
    {
      name: "agents off",
      start: {
        passkey: PASSKEY,
        oauth: { resources: [`${BASE}/mcp`], registration: { cimd: false } },
        agents: PASSKEY_APPROVAL,
      },
      delta: {
        oauth: { resources: [`${BASE}/mcp`], registration: { cimd: false } },
        agents: false,
      },
      features: ["agents"],
      off: true,
    },
    {
      name: "oauth device",
      start: {
        oauth: { resources: [`${BASE}/mcp`], registration: { cimd: false } },
      },
      delta: {
        oauth: { resources: [`${BASE}/mcp`], registration: { cimd: false }, device: {} },
      },
      features: ["oauthDevice"],
    },
    { name: "emailOtp off", delta: { emailOtp: false }, features: ["emailOtp"], off: true },
    { name: "jwtMint off", delta: { jwtMint: false }, features: ["jwtMint"], off: true },
    {
      name: "account delete off",
      delta: { account: { delete: false } },
      features: ["accountDelete"],
      off: true,
    },
    // The mailed confirm adds no route: its two routes come with the delete (plan 12a Task 20).
    { name: "account delete confirm on", delta: { account: { deleteConfirm: {} } }, features: [] },
    {
      name: "account delete off with the confirm on",
      start: { account: { deleteConfirm: {} } },
      delta: { account: { delete: false, deleteConfirm: {} } },
      features: ["accountDelete"],
      off: true,
    },
    {
      name: "operator",
      delta: { operator: { secretHash: "0".repeat(64) } },
      features: ["operator"],
    },
    {
      name: "operator users with a secret",
      start: { operator: { secretHash: "0".repeat(64) } },
      delta: {
        operator: {
          secrets: [{ name: "support", secretHash: "0".repeat(64), scopes: ["users"] }],
          users: true,
        },
      },
      features: ["operatorUsers"],
    },
    // Ruling 22 of plan 12f: with no secret entry, the four secret routes are off.
    {
      name: "operator users with a platform role and no secret",
      start: { organizations: PLATFORM },
      delta: { organizations: PLATFORM, operator: { users: true } },
      features: ["operatorUsers"],
    },
    {
      name: "operator impersonation",
      start: {
        organizations: { platformRole: "owner", platformOrganization: "platform-co" },
        operator: { secretHash: "0".repeat(64), users: true },
      },
      delta: {
        organizations: { platformRole: "owner", platformOrganization: "platform-co" },
        operator: { secretHash: "0".repeat(64), users: true, impersonation: {} },
      },
      features: ["operatorImpersonation"],
    },
    // A platform operator starts it with a session, so no secret entry is needed.
    {
      name: "operator impersonation with no secret",
      start: { organizations: PLATFORM, operator: { users: true } },
      delta: { organizations: PLATFORM, operator: { users: true, impersonation: {} } },
      features: ["operatorImpersonation"],
    },
    // Plan 12d: the domain routes need organizations and a resolver list.
    {
      name: "sso",
      start: { organizations: {} },
      delta: { organizations: {}, sso: { dns: [{ name: "a", txt: async () => [] }] } },
      features: ["sso"],
    },
    // The override needs operator and sso; the start holds both of the other features.
    {
      name: "operator sso",
      start: {
        organizations: {},
        sso: { dns: [{ name: "a", txt: async () => [] }] },
      },
      delta: {
        organizations: {},
        sso: { dns: [{ name: "a", txt: async () => [] }] },
        operator: { secretHash: "0".repeat(64) },
      },
      features: ["operator", "operatorSso"],
    },
    // Plan 12d Task 9b: the SCIM routes need organizations and scim.
    {
      name: "scim",
      start: { organizations: {} },
      delta: { organizations: {}, scim: {} },
      features: ["scim"],
    },
    { name: "openapi", delta: { openapi: true }, features: ["openapi"] },
    // Plan 12i Task 2: the username needs its own key, and no other feature.
    { name: "username", delta: { username: {} }, features: ["username"] },
    // Plan 12i Task 5: the phone needs its own key, and no other feature.
    {
      name: "phone",
      delta: { phone: { sms: createRecordingSms(), regions: ["+1"], isolateLimiter: "allow" } },
      features: ["phone"],
    },
    // Plan 12i Task 11: multi-session needs its own key, and no other feature.
    { name: "multi-session", delta: { multiSession: {} }, features: ["multiSession"] },
    // Plan 12h Task 8: a sink with no readiness adds no route; readiness adds GET /ready.
    {
      name: "observe with a sink",
      delta: { observe: { sink: { write: () => {} } } },
      features: [],
    },
    {
      name: "readiness",
      delta: { observe: { sink: { write: () => {} }, readiness: true } },
      features: ["readiness"],
    },
  ];

  it.each(deltas)(
    "the $name change adds or removes exactly the routes of its features",
    ({ start, delta, features, off }) => {
      const first = { ...base, ...start };
      const before = new Set(coreRoutes(resolveConfig(first)).map(templated));
      const after = new Set(coreRoutes(resolveConfig({ ...first, ...delta })).map(templated));
      const [from, to] = off ? [after, before] : [before, after];
      const changed = [...to].filter((k) => !from.has(k)).sort();
      // A listed route that no module mounts yet (test/unmounted-routes.ts) is not served.
      const tagged = ROUTES.filter((r) => features.includes(r.feature))
        .map((r) => `${r.method} ${r.path}`)
        .filter((k) => !UNMOUNTED_ROUTES.has(k));
      expect(changed).toEqual(tagged.sort());
      // The change only adds (or, for `off`, only removes): no route of another feature moves.
      expect([...from].filter((k) => !to.has(k))).toEqual([]);
    },
  );
});

describe("the entry fields and the module tie (plan 11g)", () => {
  const entries = new Map(ROUTES.map((r) => [`${r.method} ${r.path}`, r]));

  it("ties each mounted route to its entry by key", () => {
    const modules = coreRouteModules(everyFeature());
    expect(modules.length).toBe(Object.keys(MODULE_FEATURES).length);
    const mounted = new Map<string, number>();
    for (const { module, routes } of modules)
      for (const route of routes) {
        const where = `${module} ${route.method} ${route.path}`;
        const key: string = routeKeyOf(route.method, route.path);
        // A core route with no key is a failure, never a skip (ruling 3).
        expect(route.key, `${where} has no key`).toBeDefined();
        expect(route.key, `${where} has the key ${route.key}, not ${key}`).toBe(key);
        expect(entries.has(key), `${where}: ROUTES has no entry ${key}`).toBe(true);
        mounted.set(key, (mounted.get(key) ?? 0) + 1);
      }
    // Both ways: each entry is the key of exactly one route, or of one route per configured
    // provider for a `:provider` template. Apple's callback is the POST entry, not the GET template.
    const providers = everyFeature().social.providers.length;
    for (const key of entries.keys()) {
      if (UNMOUNTED_ROUTES.has(key)) continue;
      const template = key.includes("/:provider/");
      // The ID-token route serves google and apple only (plan 12i Task 10).
      const want = !template
        ? 1
        : key.includes("/:provider/id-token")
          ? ID_TOKEN_PROVIDERS.length
          : key.endsWith("/callback")
            ? providers - 1
            : providers;
      const got = mounted.get(key) ?? 0;
      expect(got, `${key} is the key of ${got} routes, not ${want}`).toBe(want);
    }
  });

  it("tags each route with a feature of its module", () => {
    for (const { module, routes } of coreRouteModules(everyFeature()))
      for (const route of routes) {
        const feature = route.key === undefined ? undefined : entries.get(route.key)?.feature;
        expect(
          feature !== undefined && MODULE_FEATURES[module].includes(feature),
          `${route.key} has the feature ${feature}, not one of the module ${module}`,
        ).toBe(true);
      }
  });

  it("marks the cross-site form posts both ways", () => {
    const crossSite = coreRoutes(everyFeature())
      .filter((r) => r.allowCrossSiteForm === true)
      .map((r) => routeKeyOf(r.method, r.path))
      .sort();
    const marked = ROUTES.filter((r) => "crossSiteForm" in r && r.crossSiteForm === true)
      .map((r) => `${r.method} ${r.path}`)
      .sort();
    expect(crossSite).toEqual(marked);
    expect(marked).toEqual([
      "POST /oauth/end-session",
      "POST /social/apple/callback",
      "POST /sso/:connectionId/acs",
    ]);
  });

  it("names each code once and no router code", () => {
    const router: readonly string[] = ROUTER_CODES;
    // The entry type, not the literal tuple: a literal `codes` of `[]` has no member to read.
    const listed: readonly RouteEntry[] = ROUTES;
    for (const r of listed) {
      const key = `${r.method} ${r.path}`;
      expect(new Set(r.codes).size, key).toBe(r.codes.length);
      expect(new Set(r.oauthCodes).size, key).toBe(r.oauthCodes.length);
      expect(
        r.codes.filter((c) => router.includes(c)),
        key,
      ).toEqual([]);
      if (r.auth.length === 1 && r.auth[0] === "none")
        expect(r.codes.includes("unauthorized"), key).toBe(false);
    }
  });

  it("names the codes that only a request with a session gets (plan 12f)", () => {
    expect(USER_ACTOR_CODES).toEqual(["operator_self", "impersonation_session"]);
    // The entry type, not the literal tuple, as in the test above.
    const listed: readonly RouteEntry[] = ROUTES;
    const self = listed.filter((r) => r.codes.includes("operator_self"));
    expect(self.length).toBeGreaterThan(0);
    // A platform operator is the actor of operator_self: each route that answers it takes a session.
    for (const r of self) expect(r.auth, `${r.method} ${r.path}`).toContain("session");
  });

  it("gives scimTypes to each route of /scim/v2 and to no other route (plan 12d)", () => {
    // The entry type, not the literal tuple: most entries have no scimTypes.
    const listed: readonly RouteEntry[] = ROUTES;
    const typed = listed
      .filter((r) => r.scimTypes !== undefined)
      .map((r) => `${r.method} ${r.path}`);
    const scim = listed
      .filter((r) => r.path.startsWith("/scim/v2/"))
      .map((r) => `${r.method} ${r.path}`);
    expect(typed).toEqual(scim);
    // Plan 12d Task 10 adds the six routes of the SCIM Users.
    // Plan 12d Task 11 adds the six routes of the SCIM Groups.
    expect(scim).toHaveLength(22);
    for (const r of listed)
      if (r.path.startsWith("/scim/v2/")) expect(r.auth, r.path).toEqual(["scimToken"]);
  });

  it("lists every feature once in ROUTE_FEATURES", () => {
    expect(new Set(ROUTE_FEATURES).size).toBe(ROUTE_FEATURES.length);
    expect(new Set(ROUTES.map((r) => r.feature))).toEqual(new Set(ROUTE_FEATURES));
  });
});
