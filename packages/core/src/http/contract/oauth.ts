import { z } from "zod";
import { CHALLENGE_RE, DPOP_JKT_RE, MAX_AGE_RE } from "../../engine/oauth-authorize.js";
import { DEVICE_GRANT } from "../../engine/oauth-clients.js";
import { EXCHANGE_GRANT } from "../../engine/oauth-grant-types.js";
import type { RouteKey } from "../route-list.js";
import { AgentGrantNodeJson, OkAnswer } from "./shapes.js";
import type { RouteContract } from "./types.js";

/**
 * The revoke of the signed-in person: exactly one of the two keys (plan 14a
 * Task 11). `clientId` is a client id of either kind: a `cl_` id or a
 * metadata document URL of at most 2048 characters. `grantId` is the id of
 * one agent grant. The schema and the engine both hold the rule of one key.
 * The engine answers `{ ok: true }` with no read for a grant id of another
 * form. The body cap of the route bounds its length.
 */
export const revokeGrantBody = z
  .object({
    clientId: z.string().min(1).max(2048).optional(),
    grantId: z.string().optional(),
  })
  .refine((b) => (b.clientId === undefined) !== (b.grantId === undefined), "exactly one key");

/** A JWK Set of the client: 1 to 10 keys. The engine rules on each key. */
const ClientKeySet = z.strictObject({
  keys: z.array(z.record(z.string(), z.unknown())).min(1).max(10),
});

/** The token endpoint auth methods of a client (plan 12e). `none` is a public client. */
const AuthMethod = z.enum(["none", "client_secret_basic", "client_secret_post", "private_key_jwt"]);

/**
 * The registration of RFC 7591 section 2 and OIDC Registration section 2,
 * read by hand: `redirect_uris` is the one required key. An omitted
 * `token_endpoint_auth_method` is `none` (plan 12e, owner decision 4). The
 * grant types are the code, the refresh, the device grant while
 * `oauth.device` is on, and the exchange grant while `agents` is on (plan
 * 14a). The one response type is `code`. The engine rules
 * on each value.
 */
export const registerBody = z.object({
  redirect_uris: z.array(z.string()).min(1),
  client_name: z.string().min(1).max(80).optional(),
  token_endpoint_auth_method: AuthMethod.optional(),
  grant_types: z
    .array(z.enum(["authorization_code", "refresh_token", DEVICE_GRANT, EXCHANGE_GRANT]))
    .optional(),
  response_types: z.array(z.literal("code")).optional(),
  jwks: ClientKeySet.optional(),
  jwks_uri: z.string().optional(),
  post_logout_redirect_uris: z.array(z.string()).max(10).optional(),
  backchannel_logout_uri: z.string().optional(),
  backchannel_logout_session_required: z.boolean().optional(),
  subject_type: z.enum(["public", "pairwise"]).optional(),
  id_token_signed_response_alg: z.string().optional(),
  dpop_bound_access_tokens: z.boolean().optional(),
});

/**
 * The authorization request of OAuth 2.1 with PKCE, read by hand. Each key
 * comes once. `request_id` alone names a request that core holds after the
 * sign-in; the engine refuses it beside another key. PKCE is optional only
 * for a confidential client that asks `openid` with a `nonce` (plan 12e,
 * `pkceRequired`). The engine refuses its absence for every other request.
 * `dpop_jkt` binds the code to a DPoP key (RFC 9449 section 10).
 */
/**
 * An anchored engine pattern that also takes an empty value. RFC 6749
 * section 3.1 treats an empty parameter as omitted, and the engine does so.
 */
const orEmpty = (re: RegExp) => new RegExp(`^(?:${re.source.slice(1, -1)})?$`);

export const authorizeQuery = z.object({
  response_type: z.literal("code"),
  client_id: z.string().min(1).max(2048),
  redirect_uri: z.string().min(1),
  code_challenge: z.string().regex(CHALLENGE_RE).optional(),
  code_challenge_method: z.literal("S256").optional(),
  scope: z.string().min(1),
  // Optional: with oauth.defaultResource set, an absent resource takes it (ruling 52 of plan 12e).
  resource: z.string().min(1).optional(),
  state: z.string().max(512).optional(),
  nonce: z.string().max(512).optional(),
  prompt: z.string().optional(),
  dpop_jkt: z.string().regex(orEmpty(DPOP_JKT_RE)).optional(),
  // OIDC Core 1.0 section 3.1.2.1 (plan 12e): seconds since the last sign-in.
  max_age: z.string().regex(orEmpty(MAX_AGE_RE)).optional(),
  // Read once each and ignored (OIDC Core 1.0 sections 3.1.2.1, 5.2, and 5.5).
  display: z.string().optional(),
  ui_locales: z.string().optional(),
  claims_locales: z.string().optional(),
  login_hint: z.string().optional(),
  acr_values: z.string().optional(),
  id_token_hint: z.string().optional(),
  claims: z.string().optional(),
  // Refused to the client (OIDC Core 1.0 section 3.1.2.6).
  request: z.string().optional(),
  request_uri: z.string().optional(),
  registration: z.string().optional(),
  request_id: z.string().optional(),
});

/** The consent form: the short id of the held request and the person's decision (plan 9h). */
export const consentBody = z.object({
  request_id: z.string(),
  decision: z.enum(["allow", "deny"]),
});

/** The sign-in step of an authorize request or the device page: `next` is the page to land back on. */
export const signInQuery = z.object({ next: z.string().min(1) });

/**
 * The token request of RFC 6749 section 4.1.3 and section 6, read by hand
 * as a form. The code grant takes `code`, `code_verifier`, and
 * `redirect_uri`; the refresh grant takes `refresh_token`. `resource` is
 * the audience of RFC 8707, and `scope` narrows a refresh. A
 * `client_secret_post` client sends `client_secret`; a
 * `client_secret_basic` client sends its id in the header and may omit
 * `client_id`. A `private_key_jwt` client sends `client_assertion_type`
 * and `client_assertion` (plan 12e). The `client_credentials` grant takes
 * `resource` and `scope?` from a confidential client (plan 12e). The device
 * grant of RFC 8628 section 3.4 takes `device_code` (plan 12e). The token
 * exchange of RFC 8693 section 2.1 takes `subject_token`,
 * `subject_token_type`, `requested_token_type?`, `scope`, `resource?`, and
 * core's `purpose`, `agent_name`, `expires_in?`, and `budget?` (plan 14a).
 * `target_client_id?` and `dpop_jkt?` give the grant to another client and
 * bind it to a key (plan 14a Task 7). The engine checks their form.
 */
export const tokenBody = z.object({
  grant_type: z.enum([
    "authorization_code",
    "refresh_token",
    "client_credentials",
    DEVICE_GRANT,
    EXCHANGE_GRANT,
  ]),
  client_id: z.string().min(1).max(2048).optional(),
  client_secret: z.string().optional(),
  client_assertion_type: z.string().optional(),
  client_assertion: z.string().optional(),
  code: z.string().optional(),
  code_verifier: z.string().optional(),
  redirect_uri: z.string().optional(),
  resource: z.string().optional(),
  refresh_token: z.string().optional(),
  scope: z.string().optional(),
  device_code: z.string().optional(),
  subject_token: z.string().optional(),
  subject_token_type: z.string().optional(),
  requested_token_type: z.string().optional(),
  purpose: z.string().optional(),
  agent_name: z.string().optional(),
  expires_in: z.string().optional(),
  // R17: one JSON object as a string, `{"units":100,"per_minute":10}`.
  budget: z.string().optional(),
  target_client_id: z.string().optional(),
  dpop_jkt: z.string().optional(),
});

/** The revocation of RFC 7009 section 2.1, read by hand as a form. The client auth is that of the token route (plan 12e). */
export const revokeBody = z.object({
  token: z.string(),
  client_id: z.string().optional(),
  client_secret: z.string().optional(),
  client_assertion_type: z.string().optional(),
  client_assertion: z.string().optional(),
});

/**
 * The introspection request of RFC 7662 section 2.1, read by hand as a
 * form. The caller authenticates as at the token route (plan 12e).
 * `token_type_hint` orders the lookups only.
 */
export const introspectBody = z.object({
  token: z.string(),
  token_type_hint: z.string().optional(),
  client_id: z.string().optional(),
  client_secret: z.string().optional(),
  client_assertion_type: z.string().optional(),
  client_assertion: z.string().optional(),
});

/**
 * The device authorization request of RFC 8628 section 3.1, read by hand as
 * a form. The client auth is that of the token route (plan 12e).
 */
export const deviceAuthorizationBody = z.object({
  client_id: z.string().optional(),
  client_secret: z.string().optional(),
  client_assertion_type: z.string().optional(),
  client_assertion: z.string().optional(),
  scope: z.string().optional(),
  resource: z.string().optional(),
});

/** The answer of RFC 8628 section 3.2, as `startDevice` answers it. */
export const DeviceAuthorizationJson = z.strictObject({
  device_code: z.string(),
  user_code: z.string(),
  verification_uri: z.string(),
  verification_uri_complete: z.string(),
  expires_in: z.number().int(),
  interval: z.number().int(),
});

/** The device page: `user_code` of `verification_uri_complete` fills the field. */
export const deviceQuery = z.object({ user_code: z.string().optional() });

/**
 * A post of the device page: the code, and the decision on the consent step.
 * `delegate_text` is the mark of a page that showed the built-in text of
 * `delegate` (ruling T19-R3). Only the value `1` counts, and only then does
 * the allow write the consent time of `delegate`.
 */
export const deviceBody = z.object({
  user_code: z.string(),
  decision: z.enum(["allow", "deny"]).optional(),
  delegate_text: z.string().optional(),
});

/**
 * The answer of RFC 7662 section 2.2, as `introspect` answers it. An
 * inactive token answers `active` alone (plan 12e). An access token of an
 * agent grant also answers `gid`, `purpose`, and `act` (plan 14a). `act` is
 * the actor of RFC 8693 section 4.1, with the chain above it nested in it.
 */
export const IntrospectAnswerJson = z.union([
  z.strictObject({ active: z.literal(false) }),
  z.strictObject({
    active: z.literal(true),
    scope: z.string(),
    client_id: z.string(),
    sub: z.string(),
    aud: z.string(),
    iss: z.string(),
    exp: z.number().int(),
    iat: z.number().int(),
    jti: z.string(),
    token_type: z.enum(["Bearer", "DPoP"]),
    cnf: z.strictObject({ jkt: z.string() }).optional(),
    gid: z.string().optional(),
    purpose: z.string().optional(),
    act: z.looseObject({ sub: z.string(), client_id: z.string() }).optional(),
  }),
]);

/**
 * The token answer of RFC 6749 section 5.1. `id_token` comes with the
 * `openid` scope. `token_type` is `DPoP` after a DPoP proof (RFC 9449 section 5).
 * A delegation answers `issued_token_type` (RFC 8693 section 2.2.1) and no `id_token`.
 */
export const TokenAnswerJson = z.strictObject({
  access_token: z.string(),
  issued_token_type: z.string().optional(),
  token_type: z.enum(["Bearer", "DPoP"]),
  expires_in: z.number().int(),
  scope: z.string(),
  refresh_token: z.string().optional(),
  id_token: z.string().optional(),
});

/**
 * The registered client of RFC 7591 section 3.2.1, as `registerClient`
 * answers it. A secret client gets `client_secret` and
 * `client_secret_expires_at` in this one answer (plan 12e).
 */
export const RegisteredClientJson = z.strictObject({
  client_id: z.string(),
  client_id_issued_at: z.number().int(),
  client_name: z.string().optional(),
  redirect_uris: z.array(z.string()),
  token_endpoint_auth_method: AuthMethod,
  grant_types: z.array(z.string()),
  response_types: z.array(z.string()),
  jwks: ClientKeySet.optional(),
  jwks_uri: z.string().optional(),
  post_logout_redirect_uris: z.array(z.string()).optional(),
  backchannel_logout_uri: z.string().optional(),
  backchannel_logout_session_required: z.boolean().optional(),
  subject_type: z.enum(["public", "pairwise"]),
  id_token_signed_response_alg: z.string(),
  dpop_bound_access_tokens: z.boolean(),
  client_secret: z.string().optional(),
  client_secret_expires_at: z.number().int().optional(),
});

/** The userinfo claims by scope (OIDC Core 1.0 section 5.3), as `userinfoClaims` answers them. */
export const UserinfoJson = z.strictObject({
  sub: z.string(),
  email: z.string().optional(),
  email_verified: z.boolean().optional(),
  name: z.string().nullable().optional(),
  picture: z.string().nullable().optional(),
});

/** One consent of the signed-in person, as `listGrants` answers it, with its agent trees (plan 14a Task 11). */
export const GrantJson = z.strictObject({
  clientId: z.string(),
  clientName: z.string().nullable(),
  scopes: z.array(z.string()),
  createdAt: z.iso.datetime(),
  refreshTokens: z.number().int().min(0),
  agents: z.array(AgentGrantNodeJson),
  agentsTruncated: z.boolean(),
  // Plan 14c Task 7: true when the user has more pending approvals than the view shows.
  approvalsTruncated: z.boolean(),
});

/**
 * The request of OIDC RP-Initiated Logout 1.0 section 2, read by hand from
 * the query (plan 12e). `logout_hint` and `ui_locales` are read and ignored.
 */
export const endSessionQuery = z.object({
  id_token_hint: z.string().optional(),
  logout_hint: z.string().optional(),
  client_id: z.string().optional(),
  post_logout_redirect_uri: z.string().optional(),
  state: z.string().optional(),
  ui_locales: z.string().optional(),
});

/** The same request as a form. `confirm` is the yes of the confirmation page, which only a POST takes. */
export const endSessionForm = endSessionQuery.extend({ confirm: z.literal("yes").optional() });

const userinfo = { answer: { kind: "json", schema: UserinfoJson } } as const;
const metadata = (standard: "rfc8414" | "oidc-discovery") =>
  ({ answer: { kind: "metadata", standard } }) as const;

/** The contract of `routes/oauth.ts` (plan 11g). A provider route that redirects carries `error` to the client. */
export const OAUTH_CONTRACT = {
  "POST /oauth/register": {
    body: { schema: registerBody, media: ["json"], parsedBy: "hand" },
    answer: { kind: "json", schema: RegisteredClientJson, status: 201 },
  },
  "GET /oauth/authorize": {
    query: { schema: authorizeQuery, parsedBy: "hand" },
    // The client's redirect with the code or the error, or the sign-in page; the consent page with a session.
    answer: { kind: "redirect", param: "error" },
    alt: { kind: "html" },
  },
  "POST /oauth/authorize": {
    body: { schema: consentBody, media: ["form"], parsedBy: "hand" },
    answer: { kind: "redirect", param: "error" },
  },
  "GET /oauth/sign-in": {
    query: { schema: signInQuery, parsedBy: "hand" },
    // The sign-in page; a `next` that is not an authorize URL or the device page goes to the app's error page.
    answer: { kind: "html" },
    alt: { kind: "redirect", param: "auth_error" },
  },
  "POST /oauth/token": {
    body: { schema: tokenBody, media: ["form"], parsedBy: "hand" },
    answer: { kind: "json", schema: TokenAnswerJson },
  },
  "POST /oauth/revoke": {
    body: { schema: revokeBody, media: ["form"], parsedBy: "hand" },
    // RFC 7009 section 2.2: an empty object, for a revoked and for an unknown token.
    answer: { kind: "json", schema: z.strictObject({}) },
  },
  "POST /oauth/introspect": {
    body: { schema: introspectBody, media: ["form"], parsedBy: "hand" },
    answer: { kind: "json", schema: IntrospectAnswerJson },
  },
  "POST /oauth/device_authorization": {
    body: { schema: deviceAuthorizationBody, media: ["form"], parsedBy: "hand" },
    answer: { kind: "json", schema: DeviceAuthorizationJson },
  },
  "GET /oauth/device": {
    query: { schema: deviceQuery, parsedBy: "hand" },
    // The code form with a session; else the sign-in step.
    answer: { kind: "html" },
    alt: { kind: "redirect" },
  },
  "POST /oauth/device": {
    body: { schema: deviceBody, media: ["form"], parsedBy: "hand" },
    answer: { kind: "html" },
  },
  "GET /oauth/userinfo": userinfo,
  "POST /oauth/userinfo": userinfo,
  "GET /oauth/grants": {
    answer: { kind: "json", schema: z.strictObject({ grants: z.array(GrantJson) }) },
  },
  "POST /oauth/grants/revoke": {
    body: { schema: revokeGrantBody, media: ["json"], parsedBy: "zod" },
    answer: { kind: "json", schema: OkAnswer },
  },
  "GET /oauth/end-session": {
    query: { schema: endSessionQuery, parsedBy: "hand" },
    // The confirmation page or the signed-out page; with a valid hint, the client's exact redirect.
    answer: { kind: "html" },
    alt: { kind: "redirect" },
  },
  "POST /oauth/end-session": {
    body: { schema: endSessionForm, media: ["form"], parsedBy: "hand" },
    answer: { kind: "html" },
    // A 303: to the client's redirect, or to the same GET when no session shows.
    alt: { kind: "redirect", status: 303 },
  },
  "GET /.well-known/oauth-authorization-server": metadata("rfc8414"),
  "GET /.well-known/openid-configuration": metadata("oidc-discovery"),
} as const satisfies Partial<Record<RouteKey, RouteContract>>;
