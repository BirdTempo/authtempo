import type { RouteMethod, RoutePath } from "@authtempo/core/routes";

/**
 * One call of the client: its operation, and the method and path of the
 * route it calls. `select` names the one key of the route's answer that the
 * client method answers (plan 11g): `passkeys.list` answers the `passkeys`
 * of `{ passkeys }`. The call reads the key through `selected`, and the
 * type test holds the method's answer to the same key of the contract. A
 * row with `select` has no `:name` in its path: the client's `part` fills
 * no template, so the type refuses one.
 */
export type ClientCall = {
  [M in RouteMethod]:
    | {
        readonly operation: string;
        readonly method: M;
        readonly path: RoutePath<M>;
        readonly select?: undefined;
      }
    | {
        readonly operation: string;
        readonly method: M;
        readonly path: Exclude<RoutePath<M>, `${string}/:${string}`>;
        readonly select: string;
      };
}[RouteMethod];

/**
 * Every route that the client calls (plan 11d, spec 20). The client takes each
 * path from this table, `calls.test.ts` proves that a run of every operation
 * calls exactly these routes, and the drift test of plan 11d Task 13 (the SDK
 * conformance package) holds the table to `ROUTES`. A ceremony of two calls
 * has one row per call, and two operations can call one route.
 */
export const CLIENT_CALLS = [
  { operation: "session", method: "GET", path: "/session" },
  { operation: "session.refresh", method: "POST", path: "/session/refresh" },
  { operation: "signOut", method: "POST", path: "/sign-out" },
  { operation: "magicLink.request", method: "POST", path: "/magic-link/request" },
  { operation: "magicLink.verify", method: "POST", path: "/magic-link/verify" },
  // A browser navigation, not a fetch: client.social builds its URL from this row.
  { operation: "social.start", method: "GET", path: "/social/:provider/start" },
  // Plan 12i Task 10: the ID-token route of Google One Tap and the native Apple sheet.
  // `social.oneTapNonce` calls the nonce row for google.
  { operation: "social.idTokenNonce", method: "POST", path: "/social/:provider/id-token/nonce" },
  { operation: "social.idToken", method: "POST", path: "/social/:provider/id-token" },
  { operation: "handoff.redeem", method: "POST", path: "/handoff/redeem" },
  { operation: "passkey.register.options", method: "POST", path: "/passkey/register/options" },
  {
    operation: "passkey.register.verify",
    method: "POST",
    path: "/passkey/register/verify",
    select: "passkey",
  },
  { operation: "passkey.signIn.options", method: "POST", path: "/passkey/authenticate/options" },
  { operation: "passkey.signIn.verify", method: "POST", path: "/passkey/authenticate/verify" },
  // Plan 12i Task 8: the passkey-first sign-up, a ceremony of two calls.
  { operation: "passkey.signUp.options", method: "POST", path: "/passkey/sign-up/options" },
  { operation: "passkey.signUp.verify", method: "POST", path: "/passkey/sign-up/verify" },
  { operation: "passkeys.list", method: "GET", path: "/passkeys", select: "passkeys" },
  // Plan 12i Task 9: the list gives the inputs of the Signal API to the two signal calls.
  { operation: "passkeys.sync", method: "GET", path: "/passkeys" },
  { operation: "passkeys.signalDetails", method: "GET", path: "/passkeys" },
  { operation: "passkeys.delete", method: "POST", path: "/passkeys/delete" },
  { operation: "passkeys.rename", method: "POST", path: "/passkeys/rename", select: "passkey" },
  { operation: "password.signUp", method: "POST", path: "/password/sign-up" },
  { operation: "password.signIn", method: "POST", path: "/password/sign-in" },
  { operation: "password.resendVerification", method: "POST", path: "/password/verify/resend" },
  { operation: "password.verifyEmail", method: "POST", path: "/password/verify" },
  // Plan 12i Task 20: the sign-up code of password.verifyBy "code".
  { operation: "password.verifyCode", method: "POST", path: "/password/verify/code" },
  { operation: "password.requestReset", method: "POST", path: "/password/reset/request" },
  { operation: "password.reset", method: "POST", path: "/password/reset" },
  { operation: "password.change", method: "POST", path: "/password/change" },
  { operation: "emailOtp.request", method: "POST", path: "/otp/request" },
  { operation: "emailOtp.verify", method: "POST", path: "/otp/verify" },
  { operation: "emailOtp.requestReset", method: "POST", path: "/otp/reset/request" },
  { operation: "emailOtp.reset", method: "POST", path: "/otp/reset" },
  // Plan 12i Task 5: the phone code. The add, its verify, and the remove need a fresh session.
  { operation: "phone.request", method: "POST", path: "/phone/request" },
  { operation: "phone.verify", method: "POST", path: "/phone/verify" },
  { operation: "phone.add", method: "POST", path: "/phone/add" },
  { operation: "phone.verifyAdd", method: "POST", path: "/phone/add/verify" },
  { operation: "phone.remove", method: "POST", path: "/phone/remove" },
  // Plan 12i Task 6: the anonymous sign-in and its own delete.
  { operation: "anonymous.signIn", method: "POST", path: "/anonymous/sign-in" },
  { operation: "anonymous.delete", method: "POST", path: "/anonymous/delete" },
  // Plan 12i Task 11: the sessions of the browser. The routes read the cookies only.
  { operation: "multiSession.list", method: "GET", path: "/multi-session", select: "sessions" },
  { operation: "multiSession.switch", method: "POST", path: "/multi-session/switch" },
  { operation: "multiSession.signOut", method: "POST", path: "/multi-session/sign-out" },
  { operation: "organizations.create", method: "POST", path: "/organizations/create" },
  {
    operation: "organizations.list",
    method: "GET",
    path: "/organizations",
    select: "organizations",
  },
  {
    operation: "organizations.update",
    method: "POST",
    path: "/organizations/update",
    select: "organization",
  },
  { operation: "organizations.delete", method: "POST", path: "/organizations/delete" },
  {
    operation: "organizations.members.list",
    method: "GET",
    path: "/organizations/members",
    select: "members",
  },
  {
    operation: "organizations.members.add",
    method: "POST",
    path: "/organizations/members/add",
    select: "member",
  },
  {
    operation: "organizations.members.role",
    method: "POST",
    path: "/organizations/members/role",
    select: "member",
  },
  {
    operation: "organizations.members.remove",
    method: "POST",
    path: "/organizations/members/remove",
  },
  {
    operation: "organizations.invitations.invite",
    method: "POST",
    path: "/organizations/invite",
    select: "invitation",
  },
  {
    operation: "organizations.invitations.list",
    method: "GET",
    path: "/organizations/invitations",
    select: "invitations",
  },
  {
    operation: "organizations.invitations.revoke",
    method: "POST",
    path: "/organizations/invitations/revoke",
  },
  {
    operation: "organizations.invitations.accept",
    method: "POST",
    path: "/organizations/invitations/accept",
  },
  {
    operation: "organizations.invitations.decline",
    method: "POST",
    path: "/organizations/invitations/decline",
  },
  { operation: "organizations.setActive", method: "POST", path: "/organizations/active" },
  {
    operation: "organizations.hasPermission",
    method: "POST",
    path: "/organizations/has-permission",
    select: "success",
  },
  { operation: "organizations.permissions", method: "GET", path: "/organizations/permissions" },
  { operation: "organizations.checkSlug", method: "POST", path: "/organizations/check-slug" },
  {
    operation: "organizations.roles.list",
    method: "GET",
    path: "/organizations/roles",
    select: "roles",
  },
  {
    operation: "organizations.roles.get",
    method: "GET",
    path: "/organizations/roles/get",
    select: "role",
  },
  {
    operation: "organizations.roles.create",
    method: "POST",
    path: "/organizations/roles/create",
    select: "role",
  },
  {
    operation: "organizations.roles.update",
    method: "POST",
    path: "/organizations/roles/update",
    select: "role",
  },
  { operation: "organizations.roles.delete", method: "POST", path: "/organizations/roles/delete" },
  {
    operation: "organizations.teams.list",
    method: "GET",
    path: "/organizations/teams",
    select: "teams",
  },
  {
    operation: "organizations.teams.create",
    method: "POST",
    path: "/organizations/teams/create",
    select: "team",
  },
  {
    operation: "organizations.teams.update",
    method: "POST",
    path: "/organizations/teams/update",
    select: "team",
  },
  { operation: "organizations.teams.delete", method: "POST", path: "/organizations/teams/delete" },
  {
    operation: "organizations.teams.members.list",
    method: "GET",
    path: "/organizations/teams/members",
    select: "members",
  },
  {
    operation: "organizations.teams.members.add",
    method: "POST",
    path: "/organizations/teams/members/add",
    select: "member",
  },
  {
    operation: "organizations.teams.members.remove",
    method: "POST",
    path: "/organizations/teams/members/remove",
  },
  {
    operation: "organizations.teams.setActive",
    method: "POST",
    path: "/organizations/teams/active",
  },
  {
    operation: "organizations.teams.mine",
    method: "GET",
    path: "/organizations/teams/mine",
    select: "teams",
  },
  { operation: "organizations.tokens.create", method: "POST", path: "/organizations/tokens" },
  {
    operation: "organizations.tokens.list",
    method: "GET",
    path: "/organizations/tokens",
    select: "tokens",
  },
  {
    operation: "organizations.tokens.update",
    method: "POST",
    path: "/organizations/tokens/update",
  },
  {
    operation: "organizations.tokens.revoke",
    method: "POST",
    path: "/organizations/tokens/revoke",
  },
  {
    operation: "organizations.tokens.current",
    method: "GET",
    path: "/organizations/tokens/current",
  },
  // Plan 13b Task 7: the audit of one organization. The export calls this row once for each page.
  { operation: "organizations.audit.list", method: "GET", path: "/organizations/audit" },
  { operation: "tokens.create", method: "POST", path: "/tokens" },
  { operation: "tokens.list", method: "GET", path: "/tokens", select: "tokens" },
  { operation: "tokens.revoke", method: "POST", path: "/tokens/revoke" },
  { operation: "tokens.update", method: "POST", path: "/tokens/update" },
  { operation: "tokens.current", method: "GET", path: "/tokens/current" },
  { operation: "jwt.token", method: "GET", path: "/token" },
  { operation: "oauth.grants", method: "GET", path: "/oauth/grants", select: "grants" },
  { operation: "oauth.revoke", method: "POST", path: "/oauth/grants/revoke" },
  // Plan 14b Task 11: the receipts of one agent grant, and the clear of its taint.
  { operation: "oauth.receipts", method: "GET", path: "/oauth/grants/receipts" },
  { operation: "oauth.clearTaint", method: "POST", path: "/oauth/grants/clear-taint" },
  // Plan 14d Task 4: the passkey options of one approval. The client answers the assertion;
  // the app's server passes it as the proof of an allow to `auth.api.oauth.decideApproval`.
  {
    operation: "oauth.approvalPasskey",
    method: "POST",
    path: "/oauth/approve/passkey/options",
  },
  { operation: "totp.setup", method: "POST", path: "/totp/setup" },
  { operation: "totp.enable", method: "POST", path: "/totp/enable" },
  { operation: "totp.verify", method: "POST", path: "/totp/verify" },
  { operation: "totp.disable", method: "POST", path: "/totp/disable" },
  { operation: "totp.regenerateBackupCodes", method: "POST", path: "/totp/backup-codes" },
  { operation: "totp.status", method: "GET", path: "/totp" },
  { operation: "totp.revokeTrustedDevices", method: "POST", path: "/totp/devices/revoke" },
  // Plan 12c: the second-factor methods. The passkey enable takes a sign-in
  // assertion, and the passkey verify ends at the TOTP verify route.
  {
    operation: "secondFactor.passkey.enable.options",
    method: "POST",
    path: "/passkey/authenticate/options",
  },
  {
    operation: "secondFactor.passkey.enable.verify",
    method: "POST",
    path: "/second-factor/passkey/enable",
  },
  {
    operation: "secondFactor.passkey.verify.options",
    method: "POST",
    path: "/second-factor/passkey/options",
  },
  { operation: "secondFactor.passkey.verify.verify", method: "POST", path: "/totp/verify" },
  { operation: "secondFactor.email.enable", method: "POST", path: "/second-factor/email/enable" },
  { operation: "secondFactor.email.send", method: "POST", path: "/second-factor/email/send" },
  { operation: "secondFactor.disable", method: "POST", path: "/second-factor/disable" },
  // Plan 12a: the settings page. `reauth.password`, `reauth.emailCode`, and
  // `reauth.passkey` send their proof to one route, so they share the row
  // "reauth". `GET /user/change-email/confirm` and `GET /user/delete/confirm`
  // are the pages of the mailed links, not client calls.
  { operation: "sessions.list", method: "GET", path: "/sessions", select: "sessions" },
  { operation: "sessions.revoke", method: "POST", path: "/sessions/revoke" },
  { operation: "sessions.revokeOthers", method: "POST", path: "/sessions/revoke-others" },
  { operation: "sessions.revokeAll", method: "POST", path: "/sessions/revoke-all" },
  { operation: "reauth", method: "POST", path: "/reauth" },
  { operation: "reauth.email.request", method: "POST", path: "/reauth/email" },
  // The extension of plan 14d: `passkey.register` and `passkeys.delete` also send to this row
  // for the passkey proof of rule B. It is the same route and the same ceremony as
  // `reauth.passkey`, so the calls share the row, as the three proofs share the row "reauth".
  { operation: "reauth.passkey.options", method: "POST", path: "/reauth/passkey/options" },
  { operation: "user.update", method: "POST", path: "/user/update" },
  { operation: "user.changeEmail", method: "POST", path: "/user/change-email" },
  { operation: "user.confirmEmailChange", method: "POST", path: "/user/change-email/confirm" },
  { operation: "user.verifyEmailChange", method: "POST", path: "/user/change-email/verify" },
  { operation: "user.delete", method: "POST", path: "/user/delete" },
  { operation: "user.confirmDelete", method: "POST", path: "/user/delete/confirm" },
  // Plan 12i Task 2: the username. The check is public; the set needs a fresh session.
  { operation: "username.available", method: "GET", path: "/username/available" },
  { operation: "username.set", method: "POST", path: "/user/username" },
  { operation: "identities.list", method: "GET", path: "/identities" },
  { operation: "identities.unlink", method: "POST", path: "/identities/unlink" },
  // A POST, not a navigation: the start needs the session. client.identities.link
  // puts the provider's name in the template, then navigates to the answer's URL.
  { operation: "identities.link", method: "POST", path: "/social/:provider/link" },
  // Plan 12d: enterprise SSO and the SCIM tokens. The session routes need a
  // fresh session of an owner with a second factor. The directory, not the
  // client, calls the SCIM protocol routes under /scim/v2.
  { operation: "sso.discover", method: "POST", path: "/sso/discover" },
  // A browser navigation, not a fetch: client.sso builds its URL from this row.
  { operation: "sso.start", method: "GET", path: "/sso/:connectionId/start" },
  { operation: "sso.domains.list", method: "GET", path: "/sso/domains", select: "domains" },
  { operation: "sso.domains.add", method: "POST", path: "/sso/domains/add", select: "domain" },
  {
    operation: "sso.domains.verify",
    method: "POST",
    path: "/sso/domains/verify",
    select: "domain",
  },
  {
    operation: "sso.domains.update",
    method: "POST",
    path: "/sso/domains/update",
    select: "domain",
  },
  { operation: "sso.domains.delete", method: "POST", path: "/sso/domains/delete" },
  {
    operation: "sso.connections.list",
    method: "GET",
    path: "/sso/connections",
    select: "connections",
  },
  {
    operation: "sso.connections.create",
    method: "POST",
    path: "/sso/connections/create",
    select: "connection",
  },
  {
    operation: "sso.connections.update",
    method: "POST",
    path: "/sso/connections/update",
    select: "connection",
  },
  { operation: "sso.connections.delete", method: "POST", path: "/sso/connections/delete" },
  { operation: "scim.tokens.list", method: "GET", path: "/scim/tokens", select: "tokens" },
  { operation: "scim.tokens.create", method: "POST", path: "/scim/tokens/create" },
  { operation: "scim.tokens.revoke", method: "POST", path: "/scim/tokens/revoke" },
  // Plan 13a Task 11: the setup links of a manager. The page of the confirm step
  // (`GET /sso/setup`) is a link that a browser opens, so it has no row.
  { operation: "sso.setupLinks.create", method: "POST", path: "/sso/setup-links/create" },
  {
    operation: "sso.setupLinks.list",
    method: "GET",
    path: "/sso/setup-links/list",
    select: "links",
  },
  { operation: "sso.setupLinks.get", method: "GET", path: "/sso/setup-links/get" },
  { operation: "sso.setupLinks.revoke", method: "POST", path: "/sso/setup-links/revoke" },
  {
    operation: "sso.setupLinks.activate",
    method: "POST",
    path: "/sso/setup-links/activate",
    select: "connection",
  },
  // Plan 13a Task 11: the calls of a setup session. The session is the setup cookie.
  { operation: "sso.setup.open", method: "POST", path: "/sso/setup/open" },
  { operation: "sso.setup.status", method: "GET", path: "/sso/setup/status" },
  {
    operation: "sso.setup.domains.add",
    method: "POST",
    path: "/sso/setup/domains/add",
    select: "domain",
  },
  {
    operation: "sso.setup.domains.verify",
    method: "POST",
    path: "/sso/setup/domains/verify",
    select: "domain",
  },
  {
    operation: "sso.setup.connection",
    method: "POST",
    path: "/sso/setup/connection",
    select: "connection",
  },
  { operation: "sso.setup.scimToken", method: "POST", path: "/sso/setup/scim-token" },
  { operation: "sso.setup.handback", method: "POST", path: "/sso/setup/handback" },
] as const satisfies readonly ClientCall[];

/** The name of one row of `CLIENT_CALLS`. */
export type ClientOperation = (typeof CLIENT_CALLS)[number]["operation"];

type CallOf<O extends ClientOperation> = Extract<(typeof CLIENT_CALLS)[number], { operation: O }>;

const BY_OPERATION: ReadonlyMap<string, ClientCall> = new Map(
  CLIENT_CALLS.map((c) => [c.operation, c]),
);

/** The method and path of an operation. A name that the table lacks fails the compile. */
export function callOf<O extends ClientOperation>(operation: O): CallOf<O> {
  const c = BY_OPERATION.get(operation);
  // Unreachable: the type of `operation` is a name of the table.
  if (!c) throw new Error(`authtempo client: no call ${operation}`);
  return c as CallOf<O>;
}

/** The part of an answer `V` that a row's `select` names, or the whole answer for a row with none. */
export type Selected<V, S> = S extends keyof V ? V[S] : V;

/**
 * The part of a route's answer that the row's `select` names (plan 11g).
 * The one place that reads the key, so the call and the type test agree.
 */
export function selected<V, R extends ClientCall>(row: R, value: V): Selected<V, R["select"]> {
  const key = row.select;
  if (key === undefined) return value as Selected<V, R["select"]>;
  return (value as Record<string, unknown>)[key] as Selected<V, R["select"]>;
}
