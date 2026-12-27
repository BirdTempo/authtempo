import type { RouteFeature } from "@authtempo/core/routes";

/** What the demo turns on. coverage.test.ts holds it to ROUTES both ways. */
export const DEMO_FEATURES = [
  "session",
  // account and accountDelete are on in every deployment of core (plan 12a, ruling 33 of the lane).
  "account",
  "accountDelete",
  "magicLink",
  "social",
  "passkey",
  "password",
  "totp",
  "emailOtp",
  "emailOtpReset",
  "organizations",
  "tokens",
  // Plan 12h: the health route is in every deployment of core, so the demo serves it.
  "health",
] as const satisfies readonly RouteFeature[];

/** Off in the demo, each with its reason. A new feature of core fails the coverage test until it is in one list. */
export const DEMO_EXEMPT = {
  handoff: "It needs a native or desktop app on the visitor's device.",
  oauth: "The provider needs a client app, and the demo has none.",
  oauthRegistration: "The provider needs a client app.",
  oauthDevice: "The device grant needs a client app on a device, and the demo has none.",
  // Plan 14a Task 9: the use check serves a resource server of agent tokens.
  agents:
    "The use check needs an agent of a client app and a resource server, and the demo has neither.",
  jwtMint: "Its key set and tokens serve a client app, which the demo does not have.",
  operator: "An operator tool, not a sign-in method.",
  operatorUsers: "An operator tool, not a sign-in method.",
  operatorImpersonation: "An operator tool, not a sign-in method.",
  dynamicRoles: "An organization tool, not a sign-in method.",
  teams: "An organization tool, not a sign-in method.",
  // Plan 12d: a domain proof needs a DNS record of the visitor's own domain.
  // Plan 13a: a setup link serves an IT admin of an organization, not a visitor of the demo.
  ssoSetup: "A setup link is for the IT admin of an organization, and the demo has none.",
  sso: "Enterprise SSO needs a domain that the visitor proves by DNS, and a sign-in provider of its own.",
  operatorSso: "An operator tool, not a sign-in method.",
  // Plan 12d Task 9b: a SCIM server needs a directory of the visitor's own.
  scim: "SCIM provisioning needs a directory, such as Entra ID or Okta, and a domain that the visitor proves by DNS.",
  // Ruling 33 of the lane: the owner may move it later.
  openapi: "A machine document of the routes, not a sign-in method; the docs serve it.",
  readiness: "A probe for a host, not a sign-in method.",
  passkeyRelatedOrigins: "The demo has one origin, so it has no related origin to list.",
  username: "The demo signs in by a mailed link and a passkey, so it has no name to sign in with.",
  phone:
    "The demo sends no SMS: a supplier costs money per text, and the demo has no number to prove.",
  anonymous: "A guest has no way back in, and the demo shows the ways in.",
  multiSession:
    "The demo shows one visitor's own account, so it keeps one session in each browser.",
  socialIdToken: "The demo provider issues no ID token, and the demo has no Google or Apple app.",
  passkeySignUp: "The demo signs up by a mailed link, so each account has an address to show.",
} as const satisfies Partial<Record<RouteFeature, string>>;

/**
 * Where a part that the demo turns off would live. "config" is a key path of
 * the core config that demoConfig leaves unset. "cron" is a scheduled handler
 * of the Worker. "package" is a workspace package that the demo does not depend on.
 */
export type DemoOffPlace =
  | { kind: "config"; path: string }
  | { kind: "cron" }
  | { kind: "package"; name: string };

/**
 * The parts of authtempo that the design turns off in the demo, each with its
 * reason (plan 11b design, "Turned off in the demo"). No one of them is a
 * route feature. The tests test/off.test.ts and test/node/off.test.ts hold
 * each place (final review m3). So a part that the demo turns on fails a test.
 */
export const DEMO_OFF: readonly { name: string; reason: string; place: DemoOffPlace }[] = [
  {
    name: "The breach check",
    reason: "It calls a service of another company, and the demo sends no request out.",
    place: { kind: "config", path: "password.breachCheck" },
  },
  {
    name: "The captcha",
    reason:
      "A real Turnstile key is a key of a real provider, and the demo uses no outside provider.",
    place: { kind: "config", path: "captcha" },
  },
  {
    name: "The hooks",
    reason: "A hook runs the code of an app, and the demo has no app code.",
    place: { kind: "config", path: "hooks" },
  },
  {
    name: "The sweep",
    reason: "The alarm of each sandbox deletes its whole store, so no sweep is necessary.",
    // An app runs auth.sweepExpired() from a scheduled handler.
    place: { kind: "cron" },
  },
  {
    name: "The Better Auth compatibility instance",
    reason: "It serves an app that moves from Better Auth, and the demo has no such app.",
    place: { kind: "package", name: "@authtempo/compat-better-auth" },
  },
];

/** True since the publication at DEMO_PLANNED_ORIGIN. The /demo/ page of the site links the demo only when it is true. */
export const DEMO_PUBLISHED = true;

/**
 * The planned origin of the hosted demo (decision 2 of 2026-10-14). The var
 * DEMO_ORIGIN of wrangler.jsonc has this value, and a Node test holds the two equal.
 */
export const DEMO_PLANNED_ORIGIN = "https://demo.authtempo.com";

/** The port of the local demo. scripts/dev.mjs listens on it unless DEMO_PORT names another. */
export const DEMO_DEV_PORT = 8787;

/**
 * The origin of the local demo on `port`. The dev script passes it as
 * DEMO_ORIGIN, so core trusts the page origin. Each mail link and each
 * provider URL then names this origin, not the planned host.
 */
export function demoDevOrigin(port: number = DEMO_DEV_PORT): string {
  return `https://localhost:${port}`;
}

/**
 * The docs base of the site. Each demo page links its guide under it. A site
 * test holds it to the origin of the site, so the two cannot drift.
 */
export const DOCS_BASE = "https://authtempo.com/docs";

/**
 * Every limit of the demo, in one place, each with its reason. Code of the
 * demo enforces each one, and no Cloudflare setting holds a limit alone.
 * gate.ts checks the gate limits, and limits.ts checks the sandbox limits.
 */
export const DEMO_LIMITS = {
  /** New sandboxes per IP per hour. The gate counts the rows of its admit table with this visitor key (an IPv6 address by its /64). One visitor rarely needs more than one. */
  sandboxesPerIp: 5,
  /**
   * New sandboxes per IPv6 /48 per hour. One host can hold a whole /48, which
   * has 65,536 /64 keys, so sandboxesPerIp alone does not hold that host. An
   * IPv4 address has no such row.
   */
  sandboxesPerNetwork: 30,
  /** New sandboxes in total per hour. The gate counts all rows of its admit table. Holds the platform cost of the demo. */
  sandboxesTotal: 600,
  /**
   * New sandboxes in total per UTC day. The hourly total alone permits 14,400
   * a day. This total holds the cost of a flood that lasts a day, on each
   * Workers plan. At 24 rows a create, it also stays below the 100,000 rows a
   * day that Workers Free can write (limits.ts).
   */
  sandboxesPerDay: 3_000,
  /** The window of the three hourly gate counts. The gate also deletes each visitor key at its end (spec 24 item 11). */
  windowMs: 3_600_000,
  /** The life of a sandbox from its creation. No extension on use. */
  sandboxLifeMs: 3_600_000,
  /** Users in one sandbox, through each route that can make a user (USER_ROUTES). */
  usersPerSandbox: 10,
  passkeysPerSandbox: 10,
  tokensPerSandbox: 10,
  organizationsPerSandbox: 10,
  /** The mailbox keeps the newest mails of a sandbox only. */
  mailsKept: 50,
  /** A body above this answers 413 before the parse. The largest demo form is under 2 KiB. */
  bodyBytes: 16_384,
  /**
   * Requests that one sandbox answers in its life. The sandbox keeps the count
   * in its store, so the count is exact across isolates. A visitor who tries
   * each flow sends a few hundred. "Start again" gives a new sandbox.
   */
  requestsPerSandbox: 2_000,
  /**
   * Requests per IP per minute in one isolate, counted before any Durable
   * Object call (src/flood.ts). A person who clicks through the demo sends far
   * fewer. Weak: each isolate counts alone (final review m7). The rate limit
   * binding FLOOD of wrangler.jsonc has the same number for all isolates of
   * one Cloudflare location.
   */
  requestsPerIpPerMinute: 600,
} as const;

/** The four limits that the gate checks, by their keys of DEMO_LIMITS. */
export type GateLimit = Extract<
  keyof typeof DEMO_LIMITS,
  "sandboxesPerIp" | "sandboxesPerNetwork" | "sandboxesTotal" | "sandboxesPerDay"
>;

/**
 * The prefix length of the IPv6 network that sandboxesPerNetwork counts, a
 * multiple of 16 below the /64 of core ipKey. The site states it on /demo/.
 */
export const DEMO_NETWORK_PREFIX = 48;
