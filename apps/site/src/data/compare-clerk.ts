/**
 * The facts of /compare/clerk/, by the rules of /compare/ (owner decision 3
 * of 2026-10-14): only facts that we hold, each with its source and the day
 * of the read, and no price. check-facts fails a fact older than
 * FACT_MAX_DAYS of compare.ts.
 */

/**
 * Which side has more on one row. `model` is a row where the two products
 * differ by design and neither has more: Clerk is a hosted service, and
 * authtempo is a library.
 */
export type ClerkSide = "model" | "authtempo" | "parity" | "clerk";

/** The sides in the order of the page. check-facts needs one row of each. */
export const CLERK_SIDES: readonly ClerkSide[] = ["model", "authtempo", "parity", "clerk"];

/** The heading of each side in the entry compare-clerk.md. The page throws on a heading that the entry lacks. */
export const CLERK_HEADINGS: Readonly<Record<ClerkSide, string>> = {
  model: "Where the model differs",
  authtempo: "Where authtempo does more",
  parity: "Where both do the same",
  clerk: "Where Clerk does more today",
};

/**
 * One row, at 25 words a sentence at most. `source` names each docs page of
 * Clerk that states the Clerk cell, then the file of this repository that
 * holds the authtempo cell. Parts end at "; ". `read` is an ISO date: the
 * older read of the two cells.
 */
export interface ClerkRow {
  id: string;
  topic: string;
  authtempo: string;
  clerk: string;
  side: ClerkSide;
  source: string;
  read: string;
}

/**
 * The day of the read, as a UTC day: check-facts reads the build day in UTC.
 * On that day each Clerk cell was read in the Markdown form of its docs
 * page, and each authtempo cell in the docs and the code of this repository.
 * At the next read, change this date, CLERK_DOCS, and each cell that moved.
 */
export const CLERK_READ = "2026-11-30";

/** The base of each docs page of Clerk. */
export const CLERK_DOCS_BASE = "https://clerk.com/docs/";

/**
 * Each docs page of Clerk that a row names, by its path under CLERK_DOCS_BASE.
 * The read of CLERK_READ fetched each one. check-facts fails a source of
 * that base with a path that this list lacks. `llms.txt` is the index of
 * the docs: it lists one page for each social provider.
 */
export const CLERK_DOCS = [
  "cli",
  "getting-started/core-concepts",
  "guides/account-portal/overview",
  "guides/ai/restrict-agent-sessions",
  "guides/billing/overview",
  "guides/configure/auth-strategies/enterprise-connections/directory-sync",
  "guides/configure/auth-strategies/enterprise-connections/jit-provisioning",
  "guides/configure/auth-strategies/enterprise-connections/overview",
  "guides/configure/auth-strategies/enterprise-connections/self-serve-sso",
  "guides/configure/auth-strategies/oauth/device-authorization-grant",
  "guides/configure/auth-strategies/oauth/how-clerk-implements-oauth",
  "guides/configure/auth-strategies/oauth/single-sign-on",
  "guides/configure/auth-strategies/sign-up-sign-in-options",
  "guides/configure/auth-strategies/social-connections/custom-provider",
  "guides/customizing-clerk/email-sms-templates",
  "guides/dashboard/logs/application-logs",
  "guides/dashboard/logs/overview",
  "guides/development/custom-flows/account-updates/add-email",
  "guides/development/custom-flows/authentication/last-authentication-strategy",
  "guides/development/machine-auth/api-keys",
  "guides/development/machine-auth/m2m-tokens",
  "guides/development/machine-auth/overview",
  "guides/development/managing-environments",
  "guides/development/migrating/export-from-clerk",
  "guides/development/sdk-development/backend-only",
  "guides/development/webhooks/overview",
  "guides/development/webhooks/syncing",
  "guides/how-clerk-works/overview",
  "guides/how-clerk-works/security/clerk-telemetry",
  "guides/how-clerk-works/security/vulnerability-disclosure-policy",
  "guides/how-clerk-works/system-limits",
  "guides/organizations/add-members/invitations",
  "guides/organizations/add-members/sso",
  "guides/organizations/add-members/verified-domains",
  "guides/organizations/configure",
  "guides/organizations/control-access/role-sets",
  "guides/organizations/control-access/roles-and-permissions",
  "guides/protect/bot-protection",
  "guides/protect/user-enumeration-protection",
  "guides/protect/user-lockout",
  "guides/secure/best-practices/protect-email-links",
  "guides/secure/password-protection-and-rules",
  "guides/secure/restricting-access",
  "guides/secure/reverification",
  "guides/secure/session-options",
  "guides/users/impersonation",
  "guides/users/managing",
  "llms.txt",
  "maintenance-mode",
  "nextjs/guides/ai/mcp/build-mcp-server",
  "nextjs/reference/components/authentication/google-one-tap",
  "nextjs/reference/objects/session",
  "nextjs/reference/objects/user",
  "reference/api/overview",
  "reference/backend-api",
  "reference/backend/sessions/revoke-session",
  "reference/backend/user/ban-user",
  "reference/backend/user/get-user-oauth-access-token",
  "reference/backend/user/lock-user",
  "reference/frontend-api",
  "reference/overview",
  "reference/platform-api",
  "vue/reference/objects/sign-in-future",
] as const;

/** A docs page of Clerk that the read fetched. */
export type ClerkDoc = (typeof CLERK_DOCS)[number];

/** A page of the authtempo docs. Its frontmatter names the code that it states. */
const DOCS = "apps/site/src/content/docs/docs";
const guide = (name: string) => `${DOCS}/guides/${name}.mdx`;
const reference = (name: string) => `${DOCS}/reference/${name}.md`;
const concept = (name: string) => `${DOCS}/concepts/${name}.md`;

/**
 * A row read on CLERK_READ. `docs` are the pages of Clerk that state the
 * Clerk cell. `files` are the files of this repository that hold the
 * authtempo cell: a docs page of ours, or the one module of the feature.
 */
function row(
  id: string,
  side: ClerkSide,
  topic: string,
  authtempo: string,
  clerk: string,
  docs: readonly ClerkDoc[],
  files: readonly string[],
): ClerkRow {
  const source = [...docs.map((path) => `${CLERK_DOCS_BASE}${path}`), ...files].join("; ");
  return { id, topic, authtempo, clerk, side, source, read: CLERK_READ };
}

/**
 * The rows, by side, by the rule of /compare/ (rulings 25 and 26 of the plan
 * 11b lane). A row is "parity" only when authtempo has each part of its
 * Clerk cell. A row is "authtempo" only when it also has more. A row where
 * Clerk keeps a part is "clerk", also when authtempo has a part that the
 * Clerk cell lacks, and also when the lack of authtempo is by design. A row
 * is "model" when the two differ by design, and neither has more.
 *
 * A row stays "parity" when the one extra part of authtempo is a part that
 * no page of Clerk names: the rows of the OAuth clients, of OIDC, and of the
 * API tokens. The side "authtempo" would say that Clerk lacks that part, and
 * no page says so. On the two "authtempo" rows, a page of Clerk states the
 * limit.
 *
 * A Clerk cell states only what a docs page of Clerk states. It never says
 * that Clerk lacks a feature, unless a page says so: the row of the OAuth
 * grants is the one such cell. So this page has no row for DPoP, for a
 * client assertion, for a sign-out at the provider, for a guest session, or
 * for the token exchange: the read found no page of Clerk that names them.
 * A cell names no plan: some features of Clerk need a paid plan or an
 * add-on, and the entry of the page says so one time.
 */
export const CLERK_ROWS: readonly ClerkRow[] = [
  // Where the model differs.
  row(
    "users",
    "model",
    "Where the users are",
    "In your database: D1, Postgres, MySQL, or SQLite.",
    "In the systems of Clerk. An app can copy them to its own database with webhooks, and a delivery can fail or come more than once.",
    ["reference/api/overview", "guides/development/webhooks/syncing"],
    [concept("storage-port")],
  ),
  row(
    "sign-in",
    "model",
    "Who runs the sign-in",
    "Your app. The handler of core runs in your Worker or on your server.",
    "Clerk. The browser calls the Frontend API, an instance that Clerk makes for each application.",
    ["guides/how-clerk-works/overview"],
    [concept("architecture")],
  ),
  row(
    "maintenance",
    "model",
    "Maintenance of the provider",
    "authtempo runs in your app, so it has no maintenance window of its own.",
    "Clerk enters Maintenance Mode one or two times a year. A signed-in user stays signed in, and a new sign-in or sign-up gets an error.",
    ["maintenance-mode"],
    [concept("architecture")],
  ),
  row(
    "server-calls",
    "model",
    "Calls from your server",
    "auth.api runs in your process. A call has no hop to a provider and no rate limit of a provider.",
    "The Backend API allows 1000 requests in 10 seconds for a production instance.",
    ["guides/how-clerk-works/system-limits"],
    [reference("api")],
  ),
  row(
    "export",
    "model",
    "Your users on the way out",
    "The users are rows of your database, with their password hashes.",
    "An export comes from the Dashboard, the CLI, or the Backend API. Only the Dashboard export holds the password digests.",
    ["guides/development/migrating/export-from-clerk"],
    [reference("schema")],
  ),
  row(
    "cookie",
    "model",
    "Session cookie",
    "__Host-tempo_session by default. It is HttpOnly, on the host of your app.",
    "__client is HttpOnly, on the Frontend API domain. __session is on the app domain and is not HttpOnly, and its token lasts 60 seconds.",
    ["guides/how-clerk-works/overview"],
    [reference("cookies")],
  ),
  row(
    "magic-link",
    "model",
    "Magic link",
    "The link opens a confirm page with no side effect, so a mail scanner that follows it spends nothing.",
    "The link signs the user in. By default it works only in the device and the browser that asked for it.",
    [
      "guides/configure/auth-strategies/sign-up-sign-in-options",
      "guides/secure/best-practices/protect-email-links",
    ],
    [guide("magic-link")],
  ),
  row(
    "events",
    "model",
    "Events to your code",
    "Hooks run in your process, in the request. A before hook can refuse the change.",
    "Webhooks. A delivery is asynchronous, Clerk tries a failed one again, and events can come out of order.",
    ["guides/development/webhooks/overview"],
    [guide("hooks")],
  ),
  row(
    "logs",
    "model",
    "Logs",
    "@authtempo/observe sends logs, a span for each request, and metrics as OTLP JSON over HTTP.",
    "The Dashboard shows the application log, the email log, and the admin log. A log drain sends the entries to a storage bucket of the app.",
    ["guides/dashboard/logs/overview", "guides/dashboard/logs/application-logs"],
    ["packages/observe/src/otlp.ts"],
  ),
  row(
    "agents",
    "model",
    "AI agents",
    "A client changes a user grant into a narrower grant for one agent run, with a scope, a life, and a budget (RFC 8693).",
    "Clerk gives an agent a browser session that is signed in as the user. Clerk limits what that session does in Clerk. Backend code reads the agent from the Auth object.",
    ["guides/ai/restrict-agent-sessions"],
    [guide("agent-grants")],
  ),
  row(
    "preview",
    "model",
    "Preview hosts",
    "baseURL takes a list of exact hosts, and each provider takes a redirectURI.",
    "A preview host such as *.vercel.app uses the development keys. A preview with the production users must be on a subdomain of the production domain.",
    ["guides/development/managing-environments"],
    [guide("preview-deployments")],
  ),

  row(
    "telemetry",
    "model",
    "Telemetry",
    "No telemetry, by design: authtempo sends no usage data to its makers, and no setting turns it on.",
    "The SDKs send usage data from development instances only. An environment variable or a prop turns it off.",
    ["guides/how-clerk-works/security/clerk-telemetry"],
    ["packages/compat-better-auth/src/server/check-options.ts"],
  ),

  // Where authtempo does more.
  row(
    "passkeys",
    "authtempo",
    "Passkeys",
    "Autofill, passkey-first sign-up, and related origins, so one passkey signs in on several sites of one owner.",
    "Autofill. A user makes a passkey only after sign-up, and an account holds 10 at most. A passkey works on its domain and its subdomains only.",
    [
      "guides/configure/auth-strategies/sign-up-sign-in-options",
      "vue/reference/objects/sign-in-future",
    ],
    [reference("client"), guide("passkey-sign-up"), guide("related-origins")],
  ),
  row(
    "grants",
    "authtempo",
    "OAuth grants",
    "authorization_code, refresh_token, client_credentials, and the device code. oauth.device turns on the device code.",
    "The authorization code, the refresh token, and the device code. The docs say that Clerk does not yet support the client credentials flow.",
    [
      "guides/configure/auth-strategies/oauth/how-clerk-implements-oauth",
      "guides/development/machine-auth/overview",
    ],
    ["packages/core/src/engine/oauth-token.ts"],
  ),

  // Where both do the same.
  row(
    "email-codes",
    "parity",
    "Email codes",
    "A code for sign-in, for a reset, for the address check of a sign-up, and for a change of address.",
    "A code for sign-in, for a reset, for the address check of a sign-up, and for a new address.",
    [
      "guides/configure/auth-strategies/sign-up-sign-in-options",
      "guides/secure/password-protection-and-rules",
      "guides/development/custom-flows/account-updates/add-email",
    ],
    [guide("email-code")],
  ),
  row(
    "phone",
    "parity",
    "Phone sign-in",
    "Sign-in by an SMS code, which phone turns on.",
    "Sign-in by an SMS code, to the countries of an allowlist.",
    ["guides/configure/auth-strategies/sign-up-sign-in-options"],
    [guide("phone")],
  ),
  row(
    "username",
    "parity",
    "User name sign-in",
    "Sign-in with a user name, which username turns on.",
    "Sign-in with a user name, as a setting of the sign-in options.",
    ["guides/configure/auth-strategies/sign-up-sign-in-options"],
    [guide("username")],
  ),
  row(
    "one-tap",
    "parity",
    "Google One Tap",
    "A route takes the ID token of Google One Tap, with a nonce by default.",
    "The GoogleOneTap component signs a user up or in with a Google account.",
    ["nextjs/reference/components/authentication/google-one-tap"],
    [guide("one-tap")],
  ),
  row(
    "multi-session",
    "parity",
    "Several sessions",
    "multiSession keeps the sessions of several users in one browser, with an account switch.",
    "A setting lets several accounts sign in from one browser at the same time.",
    ["guides/secure/session-options"],
    [guide("multi-session")],
  ),
  row(
    "last-method",
    "parity",
    "The last method",
    "lastMethod sets a cookie with the last sign-in method, so the sign-in page of the app can show it first.",
    "The client object holds the last sign-in method, and the sign-in screen shows a Last used badge.",
    [
      "guides/development/custom-flows/authentication/last-authentication-strategy",
      "guides/protect/user-enumeration-protection",
    ],
    [guide("last-method")],
  ),
  row(
    "session-lifetime",
    "parity",
    "Session lifetime",
    "A sliding lifetime of 30 days by default. session.absoluteDays ends a session after a fixed number of days.",
    "A maximum lifetime of 7 days by default on a new instance, and an inactivity timeout that is off by default.",
    ["guides/secure/session-options"],
    [reference("config")],
  ),
  row(
    "fresh",
    "parity",
    "A new check before a sensitive change",
    "A sensitive change needs a sign-in or a new check within session.freshMinutes, 1440 minutes by default.",
    "Reverification asks a signed-in user for a credential again before a sensitive action. The default window is 10 minutes.",
    ["guides/secure/reverification"],
    [concept("fresh-sessions")],
  ),
  row(
    "self-service",
    "parity",
    "Account self-service",
    "Routes to update the profile, change the address, delete the account, list and end sessions, and link and unlink a provider.",
    "A user can change the addresses, delete the account, list and end sessions, and add a social account.",
    [
      "guides/configure/auth-strategies/sign-up-sign-in-options",
      "nextjs/reference/objects/user",
      "nextjs/reference/objects/session",
    ],
    [guide("account-settings")],
  ),
  row(
    "enumeration",
    "parity",
    "A taken address at sign-up",
    "By default, each sign-up gets the same answer, and the owner of a taken address gets a mail.",
    "Rate limits by default. A strict setting gives no answer about an account until the user proves the identity.",
    ["guides/protect/user-enumeration-protection"],
    [guide("password")],
  ),
  row(
    "oauth-clients",
    "parity",
    "OAuth clients",
    "Public and confidential clients. A confidential client sends a secret by Basic or the form, or signs a client assertion.",
    "Public and confidential clients. A confidential client sends its client ID and its client secret, by HTTP Basic in the examples of the docs.",
    [
      "guides/configure/auth-strategies/oauth/how-clerk-implements-oauth",
      "guides/configure/auth-strategies/oauth/device-authorization-grant",
    ],
    ["packages/core/src/engine/oauth-token.ts"],
  ),
  row(
    "introspection",
    "parity",
    "Introspection (RFC 7662)",
    "An introspection route for a confidential client that api.oauth.clients marks with introspect.",
    "An introspection route. The caller sends its client ID and its client secret.",
    ["guides/configure/auth-strategies/oauth/single-sign-on"],
    [guide("oauth-provider")],
  ),
  row(
    "metadata",
    "parity",
    "Server metadata",
    "Served at the root and under the base path.",
    "Served on the Frontend API URL, as OAuth server metadata and as an OpenID configuration.",
    [
      "guides/configure/auth-strategies/oauth/how-clerk-implements-oauth",
      "guides/configure/auth-strategies/oauth/device-authorization-grant",
    ],
    [guide("oauth-provider")],
  ),
  row(
    "oidc",
    "parity",
    "OIDC",
    "ID tokens, UserInfo, consent, and pairwise subjects for a client of the pairwise subject type.",
    "ID tokens, a UserInfo route, and a consent screen that is on by default.",
    [
      "guides/configure/auth-strategies/oauth/single-sign-on",
      "guides/configure/auth-strategies/oauth/how-clerk-implements-oauth",
    ],
    [guide("oauth-provider")],
  ),
  row(
    "mcp",
    "parity",
    "MCP servers",
    "Client metadata documents, and dynamic registration that is off by default. requireMcpAuth lets a request reach a tool only with a valid token.",
    "Client metadata documents, dynamic client registration, and a guide to build an MCP server.",
    [
      "guides/configure/auth-strategies/oauth/how-clerk-implements-oauth",
      "nextjs/guides/ai/mcp/build-mcp-server",
    ],
    [guide("mcp-server")],
  ),
  row(
    "api-tokens",
    "parity",
    "API tokens",
    "Permissions, a rate limit, a quota with a refill, and metadata for each token, and tokens that an organization owns.",
    "API tokens of a user or an organization, with scopes and no expiry by default. M2M tokens serve the calls between the services of an app.",
    ["guides/development/machine-auth/api-keys", "guides/development/machine-auth/m2m-tokens"],
    [guide("api-tokens")],
  ),
  row(
    "workers",
    "parity",
    "Cloudflare Workers",
    "Core imports no node: module. The D1 Worker sets no_nodejs_compat, and a bundle proof fails on any node: import.",
    "@clerk/backend is built for Node.js and for V8 isolates such as Cloudflare Workers.",
    ["guides/development/sdk-development/backend-only"],
    [reference("runtimes"), "examples/worker/proof/bundle-no-node.mjs"],
  ),
  row(
    "disclosure",
    "parity",
    "Disclosure policy",
    "A SECURITY.md with a first answer within 72 hours and a disclosure within 90 days.",
    "A policy with a first answer within 3 business days, and 90 days before a disclosure.",
    ["guides/how-clerk-works/security/vulnerability-disclosure-policy"],
    ["SECURITY.md"],
  ),
  row(
    "openapi",
    "parity",
    "OpenAPI document",
    "An OpenAPI document of every route, served by core and by the docs, and held to the routes by a check.",
    "OpenAPI documents of the Backend API, the Frontend API, and the Platform API.",
    ["reference/backend-api", "reference/frontend-api", "reference/platform-api"],
    ["packages/core/src/openapi/document.ts"],
  ),

  // Where Clerk does more today.
  row(
    "ui",
    "clerk",
    "Prebuilt pages",
    "Your app renders each form and calls the client. Core serves a few plain pages, such as the magic link confirm page.",
    "Components such as SignIn, UserButton, and OrganizationSwitcher, and an Account Portal of pages that Clerk hosts.",
    ["getting-started/core-concepts", "guides/account-portal/overview"],
    [guide("pages")],
  ),
  row(
    "delivery",
    "clerk",
    "Mail and SMS delivery",
    "Your app sends each mail and each SMS through a port.",
    "Clerk sends each mail and each SMS with its own providers. An app can turn that off and send them itself.",
    ["guides/customizing-clerk/email-sms-templates"],
    [guide("phone"), guide("magic-link")],
  ),
  row(
    "social",
    "clerk",
    "Social presets",
    "Presets for Google, Apple, GitHub, LinkedIn, Microsoft Entra ID, Discord, GitLab, Slack, X, and Facebook. Any other provider comes through the OIDC or the OAuth 2 setting.",
    "Presets for more than 20 providers, and a custom OIDC provider.",
    ["llms.txt", "guides/configure/auth-strategies/social-connections/custom-provider"],
    [guide("social-providers")],
  ),
  row(
    "web3",
    "clerk",
    "Web3 wallets",
    "No Web3 sign-in.",
    "Sign-in with Base, MetaMask, Coinbase Wallet, OKX Wallet, or Solana.",
    ["guides/configure/auth-strategies/sign-up-sign-in-options"],
    [],
  ),
  row(
    "second-factor",
    "clerk",
    "Second factor",
    "TOTP, backup codes, trusted devices, a passkey, or an email code. The factor gates each sign-in method but the passkey, which is two factors itself. No SMS code.",
    "An SMS code, an authenticator app, and backup codes. A passkey can be the second factor, and an app can require the factor for all users.",
    ["guides/configure/auth-strategies/sign-up-sign-in-options"],
    [guide("second-factor")],
  ),
  row(
    "lockout",
    "clerk",
    "Failed sign-ins",
    "No lockout of an account. A limiter counts the password tries for each address and for each IP.",
    "A new instance locks an account after 10 failed sign-ins, for one hour. An app can change both values.",
    ["guides/protect/user-lockout"],
    [reference("limits")],
  ),
  row(
    "breach",
    "clerk",
    "Breach check",
    "@authtempo/breach-check tests each new password with padding and a time limit, and fails closed. It does not test a password at a sign-in.",
    "Clerk tests a password against breach data when a user sets it and at each password sign-in. The test is on by default for a new application.",
    ["guides/secure/password-protection-and-rules"],
    [guide("breach-check")],
  ),
  row(
    "sign-up",
    "clerk",
    "Who can sign up",
    "signUp is open, invited, or false. No waitlist.",
    "Open, invite-only, or waitlist, with an allowlist and a blocklist of identifiers.",
    ["guides/secure/restricting-access"],
    [reference("config")],
  ),
  row(
    "organizations",
    "clerk",
    "Organizations",
    "Roles with permission statements, custom and dynamic roles, teams, and a slug check. Also ranked roles, invitations, limits, and hooks.",
    "Admin and member roles, custom roles, role sets, slugs, and invitations. A verified domain invites or suggests the users of that domain.",
    [
      "guides/organizations/control-access/roles-and-permissions",
      "guides/organizations/control-access/role-sets",
      "guides/organizations/configure",
      "guides/organizations/add-members/invitations",
      "guides/organizations/add-members/verified-domains",
    ],
    [guide("organizations"), guide("roles-and-permissions")],
  ),
  row(
    "sso",
    "clerk",
    "SAML 2.0 and SSO",
    "SAML 2.0 and OIDC SSO for each organization, with verified domains, just-in-time users, and a setup link for the IT admin. authtempo has no EASIE connection.",
    "SAML, OIDC, and EASIE connections, also for one organization, with just-in-time provisioning and a self-serve setup.",
    [
      "guides/configure/auth-strategies/enterprise-connections/overview",
      "guides/organizations/add-members/sso",
      "guides/configure/auth-strategies/enterprise-connections/jit-provisioning",
      "guides/configure/auth-strategies/enterprise-connections/self-serve-sso",
    ],
    [guide("sso"), guide("sso-setup-link")],
  ),
  row(
    "scim",
    "clerk",
    "SCIM 2.0",
    "Users, Groups, and Bulk for each organization, with a SCIM token. A SCIM group gives a role, a team, or both.",
    "SCIM 2.0 for Okta, Microsoft Entra ID, and custom providers, with a map of groups to roles. Google Workspace syncs through the Google Admin SDK.",
    ["guides/configure/auth-strategies/enterprise-connections/directory-sync"],
    [guide("scim")],
  ),
  row(
    "admin",
    "clerk",
    "Admin tools",
    "Operator routes list users, ban a user, set the platform role, act as a user, and end the sessions of a user. authtempo has no dashboard.",
    "A Dashboard, and Backend API calls that ban, lock, and delete a user, end a session, and act as a user.",
    [
      "guides/users/managing",
      "guides/users/impersonation",
      "reference/backend/user/ban-user",
      "reference/backend/user/lock-user",
      "reference/backend/sessions/revoke-session",
    ],
    [guide("operator-tools")],
  ),
  row(
    "billing",
    "clerk",
    "Billing",
    "No billing. An app uses its own billing service.",
    "Clerk Billing sells recurring subscriptions to the users or the organizations of an app, with Stripe as the payment processor.",
    ["guides/billing/overview"],
    [],
  ),
  row(
    "sdks",
    "clerk",
    "Frameworks",
    "Packages for React, Next.js, React Router, TanStack Start, Vue, Solid, SvelteKit, Astro, Hono, Express, and Fastify. No native SDK for iOS or Android.",
    "SDKs for Next.js, React, Expo, Vue, Nuxt, Astro, iOS, and Android, and backend SDKs for Go, Python, Ruby, and more.",
    ["reference/overview"],
    ["apps/site/src/data/features.ts"],
  ),
  row(
    "provider-tokens",
    "clerk",
    "Tokens of a social provider",
    "No provider token at rest, by design: the store holds none to steal. So an app cannot call the provider API with a stored token.",
    "A server call gives the app the access token of a social provider.",
    ["reference/backend/user/get-user-oauth-access-token"],
    [`${DOCS}/faq.md`],
  ),
  row(
    "captcha",
    "clerk",
    "Captcha",
    "A captcha port with a Turnstile adapter, on the sign-up and on the mail request flows. Another provider answers the same port.",
    "A Turnstile check on a sign-up that the bot detection flags, or that comes through a VPN, Tor, or a proxy. It never challenges a sign-in.",
    ["guides/protect/bot-protection"],
    [guide("captcha")],
  ),
  row(
    "pkce",
    "clerk",
    "PKCE (RFC 7636)",
    "S256 only. A public client sends it on every code. A confidential client may omit it only when it asks for openid with a nonce.",
    "With Require PKCE, each request with no PKCE or with a method other than S256 fails. The setting is on by default for a new instance.",
    ["guides/configure/auth-strategies/oauth/how-clerk-implements-oauth"],
    [guide("oauth-provider")],
  ),
  row(
    "import",
    "clerk",
    "Import from another provider",
    "authtempo import reads the users of Supabase, Clerk, Auth0, Firebase, Cognito, WorkOS, and Auth.js. A Better Auth app moves in place through the compatibility package.",
    "clerk migrate reads the users of Auth0, Auth.js, Better Auth, Firebase, Supabase, WorkOS, or another Clerk instance. A custom source reads any other platform.",
    ["cli"],
    [reference("cli/import"), `${DOCS}/migrate/better-auth.mdx`],
  ),
];

/**
 * The labels of /compare/clerk/ outside its entry. The other labels are
 * those of COMPARE_PAGE. `stated` is the sentence of the entry that gives
 * the day of the read, and check-facts holds the page to it.
 */
export const CLERK_PAGE = {
  clerk: "Clerk",
  stated: `We read each Clerk cell on ${CLERK_READ}`,
} as const;
