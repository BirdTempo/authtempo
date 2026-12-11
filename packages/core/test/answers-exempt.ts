import type { RouteKey } from "../src/http/route-list.js";
import { MOUNTED_ROUTES } from "./unmounted-routes.js";

/** One declared code of one route that no test of core answers, with the reason (plan 11g Task 5). */
export interface AnswersExempt {
  readonly key: RouteKey;
  readonly code: string;
  readonly reason: string;
}

/**
 * The key of each entry of `ROUTES` that a module mounts. The check holds no
 * code of a route that no module mounts yet (plan 13a), so it needs no row.
 */
const KEYS = MOUNTED_ROUTES.map((r) => `${r.method} ${r.path}` as RouteKey);

/** One row per key of `keys` for `code`, with `reason`. */
function rows(code: string, reason: string, keys: readonly RouteKey[]): AnswersExempt[] {
  return keys.map((key) => ({ key, code, reason }));
}

/**
 * One row per route for a router code, except the routes in `answered`, where
 * a test causes the code. The check refuses a row whose code a record holds.
 * So a route that a test covers must be in `answered`, and no other may be.
 */
function routerRows(code: string, reason: string, answered: readonly RouteKey[]): AnswersExempt[] {
  return rows(
    code,
    reason,
    KEYS.filter((key) => !answered.includes(key)),
  );
}

const ROUTER_REASON = "the router's code; router.test.ts proves the path for one route";

/** The routes on which a test answers `internal`: a storage or a hook that throws inside the route. */
const INTERNAL_ANSWERED: readonly RouteKey[] = [
  // An outbox write that throws: the session end stays undone (plan 12e Task 16).
  "GET /oauth/end-session",
  // A store that is down at the session read: the router line of each error class (plan 12h Task 3).
  "GET /session",
  // A token over the ML-DSA-44 cap (plan 17a, jwt-ml-dsa.test.ts).
  "GET /token",
  // A store that stops: the trace header and the request event of a 500 (plan 12h Task 4).
  "POST /magic-link/request",
  // A family delete that throws after the end mark (ruling 43 of plan 12e).
  "POST /oauth/token",
  // A spend of an agent grant that throws (plan 14a Task 9, agent-use-route.test.ts).
  "POST /oauth/agents/use",
  "POST /password/sign-up",
  "POST /reauth/email",
  // An outbox write that throws (plan 12e Task 16).
  "POST /sign-out",
];

/** The routes on which a test causes not_found: a feature that is off, or an id that names no row. */
const NOT_FOUND_ANSWERED: readonly RouteKey[] = [
  "GET /.well-known/openid-configuration",
  // A request to a host other than the RP ID (plan 12i Task 9).
  "GET /.well-known/webauthn",
  "GET /handoff/start",
  "GET /jwks",
  // Plan 16a Task 6: the three link routes with magicLink: false (magic-link-off.test.ts).
  "GET /magic-link/verify",
  "POST /magic-link/request",
  "POST /magic-link/verify",
  "GET /oauth/device",
  "GET /oauth/grants",
  // The route with agents: false (the "off" test of agent-receipt-route.test.ts).
  "GET /oauth/grants/receipts",
  "GET /openapi.json",
  "GET /operator/audit",
  "GET /operator/info",
  // Plan q1 Task 1: the host list with no operator (operator-outbound.test.ts row 15).
  "GET /operator/outbound",
  "GET /operator/secrets/status",
  "GET /operator/users",
  "GET /operator/users/get",
  "GET /operator/users/search",
  // An organization id that names no organization (plan 12k Task 3).
  "GET /organizations/permissions",
  // The five role routes with organizations.dynamicRoles off (plan 12k Task 4).
  "GET /organizations/roles",
  "GET /organizations/roles/get",
  // The nine team routes with organizations.teams off, and a team id that names no team (plan 12k Task 5).
  "GET /organizations/teams",
  "GET /organizations/teams/members",
  "GET /organizations/teams/mine",
  "GET /password/reset",
  "GET /password/verify",
  "GET /ready",
  "GET /social/:provider/callback",
  "GET /social/:provider/start",
  "GET /token",
  "GET /totp",
  "GET /totp/challenge",
  "GET /user/delete/confirm",
  "POST /identities/unlink",
  // Plan 12i Task 6: the anonymous routes with anonymous off.
  "POST /anonymous/sign-in",
  "POST /anonymous/delete",
  // Plan 12i Task 10: the ID-token paths of a provider that has no such route.
  "POST /social/:provider/id-token/nonce",
  "POST /social/:provider/id-token",
  // Plan 14a Task 9: the use route with agents off (agent-use-route.test.ts).
  "POST /oauth/agents/use",
  "POST /oauth/device",
  "POST /oauth/device_authorization",
  "POST /oauth/grants/revoke",
  // Plan 14b Task 7: the clear with agents.taint false (agent-taint-clear.test.ts).
  "POST /oauth/grants/clear-taint",
  // Plan 14c Task 6: the approve page with agents.approval false (agent-approval-route.test.ts).
  "GET /oauth/approve",
  "POST /oauth/approve",
  // Plan 14d Task 2: the options in mode none, and an id that the user cannot decide.
  "POST /oauth/approve/passkey/options",
  "POST /oauth/register",
  "POST /operator/impersonate",
  "POST /operator/impersonate/stop",
  "POST /operator/keys/rotate",
  "POST /operator/secrets/rewrap",
  "POST /operator/sessions/end-all",
  "POST /operator/sessions/end-user",
  "POST /operator/users/ban",
  "POST /operator/users/create",
  "POST /operator/users/create-admin",
  "POST /operator/users/delete",
  "POST /operator/users/platform-role",
  "POST /operator/users/second-factor/disable",
  "POST /operator/users/unban",
  "POST /operator/users/update",
  "POST /organizations/create",
  "POST /organizations/delete",
  "POST /organizations/invitations/revoke",
  "POST /organizations/invite",
  "POST /organizations/members/add",
  "POST /organizations/members/remove",
  "POST /organizations/members/role",
  "POST /organizations/roles/create",
  "POST /organizations/roles/delete",
  "POST /organizations/roles/update",
  "POST /organizations/teams/active",
  "POST /organizations/teams/create",
  "POST /organizations/teams/delete",
  "POST /organizations/teams/members/add",
  "POST /organizations/teams/members/remove",
  "POST /organizations/teams/update",
  "POST /organizations/tokens/revoke",
  "POST /organizations/tokens/update",
  "POST /organizations/update",
  "POST /otp/request",
  "POST /otp/reset",
  "POST /otp/reset/request",
  "POST /otp/verify",
  "POST /passkey/authenticate/options",
  // Plan 12i Task 8: the sign-up with passkey.signUp off, at the engine call.
  "POST /passkey/sign-up/options",
  "POST /passkey/sign-up/verify",
  "POST /passkeys/delete",
  "POST /passkeys/rename",
  // Plan 12i Task 5: the remove of a user with no phone.
  "POST /phone/remove",
  "POST /password/change",
  "POST /password/reset",
  "POST /password/reset/request",
  "POST /password/sign-in",
  "POST /password/sign-up",
  "POST /password/verify",
  "POST /password/verify/resend",
  "POST /second-factor/passkey/enable",
  "POST /sessions/revoke",
  "POST /token/live",
  "POST /tokens",
  "POST /tokens/revoke",
  "POST /tokens/update",
  "POST /totp/backup-codes",
  "POST /totp/challenge",
  "POST /totp/devices/revoke",
  "POST /totp/disable",
  "POST /totp/enable",
  "POST /totp/setup",
  "POST /totp/verify",
  "POST /user/change-email",
  "POST /user/change-email/verify",
  "POST /user/delete",
  "POST /user/delete/confirm",
  // Plan 12d: a domain id that names no domain, or sso off.
  "POST /operator/sso/enforce-off",
  "POST /sso/domains/add",
  "POST /sso/domains/delete",
  "POST /sso/domains/update",
  "POST /sso/domains/verify",
  // Plan 12d Task 3: a connection id that names no connection, or an organization that does not exist.
  // Plan 12l: the update answers not_found before its body read, for the id of its query.
  "GET /sso/connections",
  "POST /sso/connections/create",
  "POST /sso/connections/delete",
  "POST /sso/connections/update",
  // Plan 12d Task 8: the ACS with sso off.
  "POST /sso/:connectionId/acs",
  // Plan 12d Task 4: the discovery with sso off.
  "POST /sso/discover", // Plan 12d Task 9b: the SCIM posts with scim off, and a token id that names no token.
  "POST /scim/tokens/create",
  "POST /scim/tokens/revoke",
  "POST /scim/v2/.search",
  "POST /scim/v2/Bulk",
  "POST /scim/v2/Groups",
  "POST /scim/v2/Groups/.search",
  "POST /scim/v2/Users",
  "POST /scim/v2/Users/.search",
  // A check of a name on a deployment with the username off (plan 12i Task 2).
  "GET /username/available",
  // Plan 12i Task 11: the routes with multiSession off, and an id of no session of the browser.
  "GET /multi-session",
  "POST /multi-session/sign-out",
  "POST /multi-session/switch",
  // Plan 12f2 Task 3: the invitation confirm with operator.users off.
  "POST /user/invite/confirm",
  // Plan 13a Task 3: the two setup routes with sso.setup off (sso-setup-routes.test.ts).
  "GET /sso/setup",
  "POST /sso/setup/open",
  // Plan 13a Task 11: the setup routes with sso.setup off, and a link id that names no row.
  "GET /sso/setup-links/get",
  "POST /sso/setup-links/activate",
  "POST /sso/setup-links/create",
  "POST /sso/setup-links/revoke",
  "POST /sso/setup/connection",
  "POST /sso/setup/domains/add",
  "POST /sso/setup/domains/verify",
  "POST /sso/setup/handback",
  "POST /sso/setup/scim-token",
];

/** The POST routes on which a test sends an Origin that is not trusted. */
const ORIGIN_ANSWERED: readonly RouteKey[] = [
  // Plan 13a Task 11: a cross-site post to each setup write (sso-setup-routes.test.ts and the router sweep).
  "POST /sso/setup-links/activate",
  "POST /sso/setup-links/create",
  "POST /sso/setup-links/revoke",
  "POST /sso/setup/connection",
  "POST /sso/setup/domains/add",
  "POST /sso/setup/domains/verify",
  "POST /sso/setup/handback",
  "POST /sso/setup/scim-token",
  // Plan 12f2 Task 3: the form post of the invitation page.
  "POST /user/invite/confirm",
  // Plan 13a Task 3: a cross-site post to the open of a setup link (sso-setup-routes.test.ts).
  "POST /sso/setup/open",
  "POST /handoff/continue",
  "POST /handoff/redeem",
  "POST /identities/unlink",
  "POST /magic-link/request",
  "POST /magic-link/verify",
  // Plan 14a Task 9: the use route, by the router sweep.
  "POST /oauth/agents/use",
  "POST /oauth/authorize",
  "POST /oauth/device",
  "POST /oauth/device_authorization",
  "POST /oauth/grants/revoke",
  // Plan 14b Task 7: the clear of a taint, by the router sweep.
  "POST /oauth/grants/clear-taint",
  // Plan 14c Task 6: a post of the approve page with a foreign Origin (agent-approval-route.test.ts).
  "POST /oauth/approve",
  // Plan 14d Task 2: the options with a foreign Origin and with none (agent-approval-presence-route.test.ts).
  "POST /oauth/approve/passkey/options",
  "POST /oauth/introspect",
  "POST /oauth/register",
  "POST /oauth/revoke",
  "POST /oauth/token",
  "POST /oauth/userinfo",
  "POST /operator/impersonate",
  "POST /operator/impersonate/stop",
  "POST /operator/keys/rotate",
  "POST /operator/secrets/rewrap",
  "POST /operator/sessions/end-all",
  "POST /operator/sessions/end-user",
  "POST /operator/users/ban",
  "POST /operator/users/create",
  "POST /operator/users/create-admin",
  "POST /operator/users/delete",
  "POST /operator/users/platform-role",
  "POST /operator/users/second-factor/disable",
  "POST /operator/users/unban",
  "POST /operator/users/update",
  "POST /organizations/active",
  "POST /organizations/check-slug",
  "POST /organizations/create",
  "POST /organizations/delete",
  "POST /organizations/has-permission",
  "POST /organizations/invitations/accept",
  "POST /organizations/invitations/decline",
  "POST /organizations/invitations/revoke",
  "POST /organizations/invite",
  "POST /organizations/members/add",
  "POST /organizations/members/remove",
  "POST /organizations/members/role",
  "POST /organizations/roles/create",
  "POST /organizations/roles/delete",
  "POST /organizations/roles/update",
  "POST /organizations/teams/active",
  "POST /organizations/teams/create",
  "POST /organizations/teams/delete",
  "POST /organizations/teams/members/add",
  "POST /organizations/teams/members/remove",
  "POST /organizations/teams/update",
  "POST /organizations/tokens",
  "POST /organizations/tokens/revoke",
  "POST /organizations/tokens/update",
  "POST /organizations/update",
  "POST /otp/request",
  "POST /otp/reset",
  "POST /otp/reset/request",
  "POST /otp/verify",
  "POST /passkey/authenticate/options",
  "POST /passkey/authenticate/verify",
  "POST /passkey/register/options",
  "POST /passkey/register/verify",
  // Plan 12i Task 8: the passkey-first sign-up.
  "POST /passkey/sign-up/options",
  "POST /passkey/sign-up/verify",
  "POST /passkeys/delete",
  "POST /passkeys/rename",
  "POST /password/change",
  "POST /password/reset",
  "POST /password/reset/request",
  "POST /password/sign-in",
  "POST /password/sign-up",
  "POST /password/verify",
  "POST /password/verify/code",
  "POST /password/verify/resend",
  "POST /reauth",
  "POST /reauth/email",
  "POST /reauth/passkey/options",
  "POST /second-factor/disable",
  "POST /second-factor/email/enable",
  "POST /second-factor/email/send",
  "POST /second-factor/passkey/enable",
  "POST /second-factor/passkey/options",
  "POST /session/refresh",
  "POST /sessions/revoke",
  "POST /sessions/revoke-all",
  "POST /sessions/revoke-others",
  "POST /sign-out",
  "POST /social/:provider/link",
  "POST /token/live",
  "POST /tokens",
  "POST /tokens/revoke",
  "POST /tokens/update",
  "POST /totp/backup-codes",
  "POST /totp/challenge",
  "POST /totp/devices/revoke",
  "POST /totp/disable",
  "POST /totp/enable",
  "POST /totp/setup",
  "POST /totp/verify",
  "POST /user/change-email",
  "POST /user/change-email/confirm",
  "POST /user/change-email/verify",
  "POST /user/delete",
  "POST /user/delete/confirm",
  "POST /user/update",
  // Plan 12d: the domain writes and the override.
  "POST /operator/sso/enforce-off",
  "POST /sso/domains/add",
  "POST /sso/domains/delete",
  "POST /sso/domains/update",
  "POST /sso/domains/verify",
  // Plan 12d Task 3: the connection writes.
  "POST /sso/connections/create",
  "POST /sso/connections/delete",
  "POST /sso/connections/update",
  // Plan 12i Task 2: the set of a username.
  "POST /user/username",
  // Plan 12i Task 5: the phone routes.
  "POST /phone/request",
  "POST /phone/verify",
  "POST /phone/add",
  "POST /phone/add/verify",
  "POST /phone/remove",
  // Plan 12i Task 6: the anonymous routes.
  "POST /anonymous/sign-in",
  "POST /anonymous/delete",
  // Plan 12i Task 11: the cross-site switch, and the Fetch Metadata test of every POST.
  "POST /multi-session/sign-out",
  "POST /multi-session/switch",
  // Plan 12i Task 10: the Fetch Metadata test of every POST.
  "POST /social/:provider/id-token/nonce",
  "POST /social/:provider/id-token",
  // Plan 12d Task 4: the discovery at sign-in.
  "POST /sso/discover", // Plan 12d Task 9b: the SCIM token writes and the posts of /scim/v2.
  "POST /scim/tokens/create",
  "POST /scim/tokens/revoke",
  "POST /scim/v2/.search",
  "POST /scim/v2/Bulk",
  "POST /scim/v2/Groups",
  "POST /scim/v2/Groups/.search",
  "POST /scim/v2/Users",
  "POST /scim/v2/Users/.search",
];

/** The two provider callbacks: one engine function, `completeSocial`, after a provider exchange. */
const CALLBACKS: readonly RouteKey[] = [
  "GET /social/:provider/callback",
  "POST /social/apple/callback",
];

/**
 * Every declared code with no test that answers it through the router, one
 * row each with the reason. The check run fails on a row that a record
 * makes unneeded, so a row leaves when its test arrives.
 */
export const ANSWERS_EXEMPT: readonly AnswersExempt[] = [
  ...routerRows("internal", ROUTER_REASON, INTERNAL_ANSWERED),
  ...routerRows("origin_not_trusted", ROUTER_REASON, ORIGIN_ANSWERED),
  ...routerRows("not_found", ROUTER_REASON, NOT_FOUND_ANSWERED),
  // The confirm page reads no row, so it cannot tell a bad link: the open answers it, and a scanner learns nothing.
  ...rows(
    "setup_link_invalid",
    "the page reads no row by design (spec 6.1 item 5); sso-setup-routes.test.ts proves the answer at the open",
    ["GET /sso/setup"],
  ),
  // Plan 13a Task 11. The activate answers `setup_link_invalid` only when two activations race for one link.
  ...rows(
    "setup_link_invalid",
    "the get and the revoke read the row, so a gone link is not_found; the activate test answers it for a second activation",
    ["GET /sso/setup-links/get", "POST /sso/setup-links/revoke"],
  ),
  ...rows(
    "conflict",
    "a draft write that loses its compare-and-set round; no single request causes it. sso-setup-drafts.test.ts proves the engine path. The domain add has a route test: sso-setup-session-routes.test.ts",
    ["POST /sso/setup/connection"],
  ),

  // `conflict` needs a lost compare-and-set round, which no request can cause on its own.
  ...rows(
    "conflict",
    "five lost rounds of the user hold at a sign-in; account-delete.test.ts proves the engine path",
    [
      ...CALLBACKS,
      // Plan 12i Task 10: the ID-token route runs the social resolution of the callbacks.
      "POST /social/:provider/id-token",
      "POST /handoff/redeem",
      // POST /magic-link/verify left: session-proof.test.ts answers 409 to a claim that meets a live lease (plan 12p).
      "POST /otp/reset",
      "POST /otp/verify",
      "POST /passkey/authenticate/verify",
      "POST /password/reset",
      "POST /password/sign-in",
      "POST /password/sign-up",
      "POST /password/verify",
      // Plan 12i Task 20: the sign-up code runs the confirm of the link.
      "POST /password/verify/code",
      "POST /totp/challenge",
      "POST /totp/verify",
      "POST /organizations/create",
      "POST /organizations/members/add",
      "POST /organizations/invitations/accept",
      "POST /organizations/teams/members/add",
    ],
  ),
  ...rows(
    "conflict",
    "a write that races the owner lock; organizations.test.ts proves the engine path. The organization delete also answers it after five rounds lost to a set of the active organization on Postgres; organization-delete-gap-race.test.ts of adapter-postgres proves that path",
    [
      "POST /organizations/delete",
      "POST /organizations/members/remove",
      "POST /organizations/members/role",
    ],
  ),
  ...rows(
    "conflict",
    "five lost rounds of the credential guard; identities.test.ts proves the engine path",
    ["POST /identities/unlink", "POST /passkeys/delete", "POST /phone/remove"],
  ),
  ...rows(
    "conflict",
    "five team delete rounds lost to a set of the active team on Postgres; team-delete-gap-race.test.ts of adapter-postgres proves the engine path",
    ["POST /organizations/teams/delete"],
  ),
  ...rows(
    "conflict",
    "a change that races the verify; sessions-claim.test.ts proves the engine path",
    ["POST /password/change"],
  ),
  ...rows(
    "conflict",
    "a factor row that changed under the write; second-factor.test.ts proves the engine path",
    [
      "POST /second-factor/disable",
      "POST /second-factor/email/enable",
      "POST /second-factor/email/send",
      "POST /second-factor/passkey/enable",
    ],
  ),
  ...rows(
    "conflict",
    "a factor row that changed under the write; totp.test.ts proves the engine path",
    ["POST /totp/setup", "POST /totp/enable", "POST /totp/disable", "POST /totp/backup-codes"],
  ),
  ...rows(
    "conflict",
    "five lost rounds of the user hold; email-change.test.ts proves the engine path",
    ["POST /user/change-email/confirm", "POST /user/change-email/verify"],
  ),
  ...rows(
    "conflict",
    "five lost rounds of the user hold; account-delete.test.ts proves the engine path",
    ["POST /user/delete", "POST /user/delete/confirm"],
  ),
  ...rows("conflict", "five lost rounds of the user hold; profile.test.ts proves the engine path", [
    "POST /user/update",
  ]),
  // Plan 12i Task 5: the set of a phone, the compare-and-set of the profile update.
  ...rows(
    "conflict",
    "five lost rounds of the compare-and-set of the user row; default-lines.test.ts proves the engine path (phone.set_gave_up)",
    ["POST /phone/add/verify"],
  ),
  // Plan 12d: two adds of one domain at once, and an update that races another write of the row.
  ...rows(
    "conflict",
    "a parallel add of the same domain loses the unique key, and a parallel write moves updatedAt under an update; no request can cause either on its own",
    ["POST /sso/domains/add", "POST /sso/domains/update"],
  ),
  // Plan 12d Task 3: an update of a connection that races another write of the row.
  ...rows(
    "conflict",
    "a parallel write moves updatedAt between the read and the update of a connection; no request can cause it on its own",
    ["POST /sso/connections/update"],
  ),
  ...rows(
    "conflict",
    "five lost rounds of the user hold; account-delete.test.ts proves the engine path",
    ["POST /operator/users/second-factor/disable", "POST /operator/sessions/end-user"],
  ),
  ...rows(
    "conflict",
    "five lost rounds of the compare-and-set of the ban fields (writeBanFields of ban.ts); no request can lose them, and no engine test loses them yet: an open point of plan 12f Task 10",
    ["POST /operator/users/ban", "POST /operator/users/unban"],
  ),
  ...rows(
    "conflict",
    "a grant that an account delete or a parallel grant races, or a role change that races the revoke; operator-platform-role.test.ts proves the engine path",
    ["POST /operator/users/platform-role"],
  ),
  ...rows(
    "conflict",
    "an organization or a user that a parallel act writes between the read and the transaction; operator-create-admin.test.ts proves the engine path",
    ["POST /operator/users/create-admin"],
  ),
  ...rows(
    "conflict",
    "five lost rounds of the compare-and-set of the user row; operator-update-delete.test.ts proves the engine path",
    ["POST /operator/users/update"],
  ),
  ...rows(
    "conflict",
    "five lost rounds of the user hold (lockUser); the operator delete races of account-races.test.ts of adapter-postgres and adapter-mysql let the loser answer it",
    ["POST /operator/users/delete"],
  ),
  ...rows(
    "delete_too_large",
    "only a store with a per-invocation query limit (D1) refuses on size; operator-delete-budget.test.ts of adapter-d1 proves the edge, and operator-update-delete.test.ts the engine path",
    ["POST /operator/users/delete"],
  ),

  // A code that only a race, or a state that no flow reaches, answers.
  ...rows(
    "account_banned",
    "the sign-in needs a passkey ceremony or a provider exchange; operator-ban-doors.test.ts proves the ban at the engine door of each",
    [
      ...CALLBACKS,
      "POST /passkey/authenticate/verify",
      "GET /sso/:connectionId/callback",
      "POST /sso/:connectionId/acs",
    ],
  ),
  // Plan 12d Task 5: the doors of the enforcement and the SSO resolution.
  ...rows(
    "sso_required",
    "the Apple callback needs an Apple key; sso/enforce.test.ts drives the same door of completeSocial through the Google callback",
    ["POST /social/apple/callback"],
  ),
  ...rows(
    "sso_required",
    "the form route of verifyTwoFactor; sso/enforce.test.ts drives the same door through POST /totp/verify (ruling 38 of plan 12d)",
    ["POST /totp/challenge"],
  ),
  ...rows(
    "account_disabled",
    "the ACS needs a signed SAML Response; it shares resolveSsoUser with the OIDC callback, where sso/resolve.test.ts proves the refusal (plan 12d Task 10)",
    ["POST /sso/:connectionId/acs"],
  ),
  // sso/resolve.test.ts answers it at the OIDC callback: an address change before the hold
  // (ruling 78 of plan 12d).
  ...rows(
    "conflict",
    "the ACS needs a signed SAML Response; it shares resolveSsoUser with the OIDC callback, where sso/resolve.test.ts answers it",
    ["POST /sso/:connectionId/acs"],
  ),
  ...rows(
    "account_banned",
    "only a race with the ban reaches it: the ban deletes the challenges and the handoff codes in its transaction; operator-ban-doors.test.ts proves both, and writeSession stops the race row",
    ["POST /handoff/redeem", "POST /totp/verify", "POST /totp/challenge"],
  ),
  ...rows(
    "already_member",
    "a concurrent addMember wins the unique key while the token stays live; no test races it (invitations.ts)",
    ["POST /organizations/invitations/accept"],
  ),
  ...rows(
    "totp_not_enabled",
    "the factor row is read twice; a removal between the reads answers it; totp.test.ts proves proveUserFactor on the engine",
    ["POST /reauth"],
  ),
  ...rows(
    "invalid_client",
    "the consent re-checks the held request; a client that changed since the page answers it; oauth-authorize.test.ts proves checkAuthorize",
    ["POST /oauth/authorize"],
  ),
  ...rows(
    "invalid_scope",
    "the consent re-checks the held request; a scope that changed since the page answers it; oauth-authorize.test.ts proves checkAuthorize",
    ["POST /oauth/authorize"],
  ),
  ...rows(
    "invalid_target",
    "the consent re-checks the held request; a resource that changed since the page answers it; oauth-authorize.test.ts proves checkAuthorize",
    ["POST /oauth/authorize"],
  ),
  ...rows(
    "unsupported_response_type",
    "the consent re-checks the held request; a response type that changed since the page answers it; oauth-authorize.test.ts proves checkAuthorize",
    ["POST /oauth/authorize"],
  ),
];

/**
 * One optional or nullable key of one JSON answer that no test answers in
 * that form (plan 11g Task 5, ruling 8). The reason names the engine test.
 * The field is a path: a top-level key, or a key in a nested object or an
 * array item (`sessions[].freshAt`). The recorder writes the paths each
 * answer leaves out and the paths it sets null. The check holds each
 * optional path to one absent record and each nullable path to one null
 * record, or to a row here. A row that a record covers fails.
 */
export interface AnswerShapeExempt {
  readonly key: RouteKey;
  readonly field: string;
  readonly form: "absent" | "null";
  readonly reason: string;
}

/** One row per optional key of a WebAuthn options answer, for each options route. */
function optionsRows(key: RouteKey, fields: readonly string[]): AnswerShapeExempt[] {
  return fields.map((field) => ({
    key,
    field,
    form: "absent",
    reason:
      "the WebAuthn seam always writes it, and the schema keeps it optional as the WebAuthn JSON standard does; webauthn-seam.test.ts proves the options",
  }));
}

/** The optional keys of a request options answer that the seam always writes. */
const REQUEST_OPTION_KEYS = ["timeout", "rpId", "allowCredentials", "userVerification"] as const;

export const ANSWER_SHAPE_EXEMPT: readonly AnswerShapeExempt[] = [
  ...optionsRows("POST /passkey/register/options", [
    "timeout",
    "attestation",
    "authenticatorSelection",
    "excludeCredentials",
    "hints",
    "rp.id",
    "authenticatorSelection.residentKey",
    "authenticatorSelection.requireResidentKey",
    "authenticatorSelection.userVerification",
  ]),
  ...optionsRows("POST /passkey/authenticate/options", REQUEST_OPTION_KEYS),
  // Plan 12i Task 8: the creation options of a passkey-first sign-up, as of a registration.
  ...optionsRows("POST /passkey/sign-up/options", [
    "timeout",
    "attestation",
    "authenticatorSelection",
    "excludeCredentials",
    "hints",
    "rp.id",
    "authenticatorSelection.residentKey",
    "authenticatorSelection.requireResidentKey",
    "authenticatorSelection.userVerification",
  ]),
  {
    key: "POST /passkey/sign-up/options",
    field: "excludeCredentials[].transports",
    form: "absent",
    reason:
      "a new user has no passkey: passkeys.ts passkeySignUpOptions calls the seam with an empty excludeCredentials, so no item exists",
  },
  {
    key: "POST /passkey/authenticate/options",
    field: "allowCredentials[].transports",
    form: "absent",
    reason:
      "the sign-in options carry no credentials: passkeys.ts passkeyAuthenticationOptions calls the seam with no list, so no item exists; webauthn-seam.test.ts:96 proves the empty list",
  },
  ...optionsRows("POST /reauth/passkey/options", REQUEST_OPTION_KEYS),
  ...optionsRows("POST /second-factor/passkey/options", REQUEST_OPTION_KEYS),
  // Plan 14d Task 2: the options of the passkey proof of an allow.
  ...optionsRows("POST /oauth/approve/passkey/options", REQUEST_OPTION_KEYS),
  // A ban of the product always holds its reason: the ban takes one, and the unban keeps it.
  ...(["GET /operator/users", "GET /operator/users/search"] as const).map(
    (key): AnswerShapeExempt => ({
      key,
      field: "users[].ban.reason",
      form: "null",
      reason:
        "every ban writes its reason, so no flow leaves a ban with none; the field is nullable because the user row allows it; operator-ban.test.ts proves the ban fields",
    }),
  ),
  {
    key: "POST /operator/users/update",
    field: "user.ban.reason",
    form: "null",
    reason:
      "every ban writes its reason, so no flow leaves a ban with none; the field is nullable because the user row allows it; operator-ban.test.ts proves the ban fields",
  },
  {
    key: "GET /operator/users/get",
    field: "user.ban.reason",
    form: "null",
    reason:
      "every ban writes its reason, so no flow leaves a ban with none; the field is nullable because the user row allows it; operator-ban.test.ts proves the ban fields",
  },
  // Plan 12d: a verify answers 200 only for a verified domain, where both times are set.
  ...(["verifiedAt", "checkedAt"] as const).map(
    (field): AnswerShapeExempt => ({
      key: "POST /sso/domains/verify",
      field: `domain.${field}`,
      form: "null",
      reason:
        "a verify answers 200 only with the claim, which sets both times; GET /sso/domains and POST /sso/domains/update answer them null; sso/domain-routes.test.ts proves both",
    }),
  ),
  {
    key: "POST /passkeys/rename",
    field: "passkey.name",
    form: "null",
    reason:
      "the rename sets a name, so its answer always has one; GET /passkeys answers the null name; passkey-rename.test.ts proves the rename",
  },
  {
    key: "GET /tokens/current",
    field: "apiToken.lastUsedAt",
    form: "null",
    reason:
      "the bearer check stamps lastUsedAt before the route answers; GET /tokens answers the null form; tokens.test.ts proves the stamp",
  },
  {
    key: "GET /organizations/tokens/current",
    field: "apiToken.lastUsedAt",
    form: "null",
    reason:
      "the bearer check stamps lastUsedAt before the route answers; GET /organizations/tokens answers the null form; organization-tokens.test.ts proves the stamp",
  },
  // The enable answers the status after the write, where both keys are set.
  {
    key: "POST /totp/enable",
    field: "enabledAt",
    form: "null",
    reason:
      "the answer is the status after the write, where the key is set; GET /totp answers it null; totp.test.ts proves the enable",
  },
  {
    key: "POST /totp/enable",
    field: "backupCodesVersion",
    form: "null",
    reason:
      "the answer is the status after the write, where the key is set; GET /totp answers it null; totp.test.ts proves the enable",
  },
  // Plan 12i Task 1: the address is nullable, and these routes answer the user of an address.
  ...(
    [
      ["POST /magic-link/verify", "user.email"],
      ["POST /otp/verify", "user.email"],
      ["POST /otp/reset", "user.email"],
      ["POST /password/reset", "user.email"],
      ["POST /password/sign-up", "user.email"],
      ["POST /password/verify/code", "user.email"],
      ["POST /user/change-email/confirm", "user.email"],
      ["POST /user/change-email/verify", "user.email"],
      // Plan 12f2 Task 3: an invitation exists only for a user with an address.
      ["POST /user/invite/confirm", "user.email"],
    ] as const
  ).map(
    ([key, field]): AnswerShapeExempt => ({
      key,
      field,
      form: "null",
      reason:
        "the route proves an address or sets one, so its user always has one; the schema is nullable because a user can have no address (plan 12i); address-less.test.ts proves the null rules",
    }),
  ),
  // Plan 12i Task 10: the ID-token route makes a user of a verified address
  // or finds the user of its identity, and a link needs the user's own address.
  {
    key: "POST /social/:provider/id-token",
    field: "user.email",
    form: "null",
    reason:
      "a new user needs the token's address (email_required), and a link of google or apple needs the user's own verified address (email_mismatch), so no user of core with no address holds such an identity; address-less.test.ts proves the null rules",
  },
  // Plan 12i Task 1 (ruling 15): these routes need a member, and every member
  // has a verified address. The organization create, the member add, and the
  // invitation accept each need one (`verified` in organizations.ts), and no
  // route takes an address away. No task of plan 12i changes these gates.
  ...(
    [
      ["POST /organizations/active", "user.email"],
      ["POST /organizations/teams/active", "user.email"],
      ["POST /organizations/create", "member.email"],
      ["POST /organizations/invitations/accept", "member.email"],
      ["POST /organizations/members/add", "member.email"],
      ["POST /organizations/members/role", "member.email"],
      ["POST /organizations/teams/members/add", "member.email"],
      ["GET /organizations/members", "members[].email"],
      ["GET /organizations/teams/members", "members[].email"],
    ] as const
  ).map(
    ([key, field]): AnswerShapeExempt => ({
      key,
      field,
      form: "null",
      reason:
        "every member has a verified address: the organization create, the member add, and the invitation accept need one, and no route takes an address away; address-less.test.ts proves the engine reads",
    }),
  ),
  // Plan 13a Task 11: the setup routes answer one shape in their route tests. The other forms
  // need a draft of the other kind, a passed test run, or a domain in its other state, and
  // the engine tests prove those reads.
  ...(
    [
      ["POST /sso/setup/domains/add", "domain.record", "null"],
      ["POST /sso/setup/domains/add", "domain.expiresAt", "null"],
      ["POST /sso/setup/domains/verify", "domain.verifiedAt", "null"],
      ["POST /sso/setup/domains/verify", "domain.checkedAt", "null"],
      ["GET /sso/setup/status", "domains[].record", "null"],
      ["GET /sso/setup/status", "domains[].verifiedAt", "null"],
      ["GET /sso/setup/status", "domains[].checkedAt", "null"],
      ["GET /sso/setup/status", "domains[].connectionId", "null"],
      ["GET /sso/setup/status", "domains[].expiresAt", "null"],
    ] as const
  ).map(
    ([key, field, form]): AnswerShapeExempt => ({
      key,
      field,
      form,
      reason:
        "the route tests answer the other form of this field: a domain in its other state needs a verify or a time step; sso-setup-drafts.test.ts proves the engine read of this form",
    }),
  ),
  {
    key: "POST /sso/setup-links/activate",
    field: "connection.oidc.endpoints",
    form: "null",
    reason:
      "the activate test must run the real test run, which needs fixed endpoints on the draft; the route test of POST /sso/setup/connection answers null endpoints for a draft with discovery, and publicConnection builds the field the same for each route",
  },
  // The connection of a SAML draft: the route tests use an OIDC draft (test/sso-setup-adversarial
  // answers the activate route with a SAML draft, so its rows are gone). publicConnection builds
  // this shape for each route, and test/sso/connections.test.ts (the SAML create, the lines that
  // read `oidc` undefined, `subjectAttribute: null`, and `attributes.name: null`) proves it.
  ...(
    [
      ["GET /sso/setup/status", "connection.oidc", "absent"],
      ["GET /sso/setup/status", "connection.saml.subjectAttribute", "null"],
      ["GET /sso/setup/status", "connection.saml.attributes.name", "null"],
    ] as const
  ).map(
    ([key, field, form]): AnswerShapeExempt => ({
      key,
      field,
      form,
      reason:
        "the route tests use an OIDC draft; publicConnection builds the SAML form of this field for every route, and test/sso/connections.test.ts proves it",
    }),
  ),
  // Plan 13b Task 6: each writer of an organization row gives `data`.
  {
    key: "GET /organizations/audit",
    field: "rows[].data",
    form: "null",
    reason:
      "each writer of a row with an organizationId gives data with the organizationId (plan 13b Task 3), so no flow writes a row of an organization with null data; the field is nullable because the audit row allows it; organization-audit-read.test.ts proves the view",
  },
];
