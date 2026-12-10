/** Every failure code with its HTTP status. A new code is a minor version. */
export const ERRORS = {
  invalid_body: 400,
  invalid_token: 400,
  token_expired: 400,
  oauth_denied: 400,
  oauth_failed: 400,
  email_required: 400,
  passkey_failed: 400,
  email_unverified: 403,
  unauthorized: 401,
  origin_not_trusted: 403,
  not_found: 404,
  rate_limited: 429,
  email_taken_unverified: 409,
  // plan 6: organizations
  forbidden_rank: 403,
  slug_reserved: 400,
  slug_taken: 409,
  last_owner: 409,
  already_member: 409,
  email_mismatch: 403,
  // plan 6: a concurrent write changed the row; the caller retries
  conflict: 409,
  // plan 8: passwords
  invalid_credentials: 401,
  password_policy: 400,
  password_breached: 400,
  email_taken: 409,
  // plan 8b: a user holds API_TOKEN_CAP tokens
  token_limit: 409,
  // plan 9d: a before hook refused (with a message) or threw
  hook_refused: 403,
  hook_failed: 500,
  // plan 9d: organizations.limits
  organization_limit: 409,
  member_limit: 409,
  invitation_limit: 409,
  // plan 9e: email codes. A wrong, expired, spent, or unknown code is one code: no probe.
  invalid_code: 400,
  too_many_attempts: 400,
  // plan 9f: the TOTP second factor
  totp_enabled: 409,
  totp_not_enabled: 400,
  // plan 12c: the last passkey of a user whose passkey is a second-factor
  // method stays; the person turns the method off first.
  second_factor_last_method: 409,
  // plan 12b: the sign-up rule refused a new user
  sign_up_closed: 403,
  // plan 12b: the captcha port
  captcha_required: 400,
  captcha_failed: 403,
  captcha_unavailable: 503,
  // plan 12b: the breach check gave no answer; the check fails closed
  breach_check_unavailable: 503,
  // plan 12a: a sensitive change needs a sign-in or a re-authentication within session.freshMinutes
  session_not_fresh: 403,
  // plan 12a: the removal would leave the user with no way to sign in
  last_credential: 409,
  // plan 12a: the provider account is linked to another user; core never moves an identity
  identity_taken: 409,
  // plan 12a: the account is the last owner of an organization with other members
  sole_owner: 409,
  // plan 12k: dynamic roles
  role_in_use: 409,
  role_limit: 409,
  role_taken: 409,
  // plan 13b ruling R20: a stored role names a core statement that only a role of the
  // config grants (`audit`). The audit shows the IP of each member, so only the owner rank reads it.
  statement_not_grantable: 400,
  // plan 12k: teams
  team_limit: 409,
  team_member_limit: 409,
  last_team: 409,
  // plan 12k: the token quota and the retired keys of the shim cutover
  token_exhausted: 429,
  token_retired: 401,
  // plan 12k: an organization holds ORGANIZATION_TOKEN_CAP live tokens
  organization_token_limit: 409,
  // plan 11g: an unhandled error of a route. The router answers it; no route names it.
  internal: 500,
  // plan 12f: operator tools
  account_banned: 403,
  operator_required: 403,
  operator_self: 409,
  impersonation_refused: 403,
  impersonation_session: 403,
  // plan 12h: the readiness route (spec 31 item 12)
  not_ready: 503,
  // plan 12d: the domain proof. A resolver did not give the value, another
  // organization holds the domain, or the organization holds its limit.
  domain_unverified: 400,
  domain_taken: 409,
  domain_limit: 409,
  // plan 12d ruling 30: an account delete takes at most IN_CHUNK solo organizations at once.
  // Plan 12f2 ruling 1 Q3: the operator delete refuses with it when its least work passes
  // the call budget.
  delete_too_large: 409,
  // plan 12d Task 3: the organization holds its limit of SSO connections, and the
  // SSO manager guard needs a second factor of the owner.
  connection_limit: 409,
  second_factor_required: 403,
  // plan 12d Task 4: an SSO sign-in failed at a named step. Or the connection
  // is gone, is off, or is of a kind that cannot sign in yet.
  sso_failed: 400,
  sso_not_configured: 404,
  // plan 13a: the organization holds its limit of open setup links. No passed test run
  // exists for the current version of the draft. The setup link is unknown, expired,
  // revoked, or ended: one code and one body for each, so an answer tells nothing.
  setup_link_limit: 409,
  setup_not_tested: 409,
  setup_link_invalid: 404,
  // plan 12d Task 5, in order. Only SSO signs in an address of an enforced
  // domain. The address is outside the verified domains of the connection's
  // organization. The connection creates no user (jit off). SCIM deactivated
  // the user.
  sso_required: 403,
  sso_domain_mismatch: 403,
  sso_not_provisioned: 403,
  account_disabled: 403,
  // plan 12d ruling 25 N2: the connection's default role is gone from the organization.
  role_not_found: 409,
  // plan 12i: an assertion of a credential with no row, for signalUnknownCredential (spec 32 item 3)
  passkey_unknown: 400,
  // plan 16a D1: the key algorithm of the passkey is outside `passkey.algorithms`
  passkey_algorithm: 400,
  // plan 12i Task 2: the unique key of the username refused it (spec 32 item 7)
  username_taken: 409,
  // plan 12i Task 2: the form, the length bounds, or the reserved set refused the name
  username_invalid: 400,
  // plan 12i: the phone code (spec 32 item 4). A number that is not E.164, a
  // number outside every region of `phone.regions`, and an SMS port that did
  // not send.
  phone_invalid: 400,
  phone_region: 400,
  sms_unavailable: 503,
  // plan 12i Task 18: the request's host is not an entry of the baseURL list
  // (spec 32 item 18). RFC 9110 section 15.5.20: 421 is the misdirected request.
  host_not_allowed: 421,
  // plan 12i Task 5: the unique key of the phone refused the number (spec 32 item 5)
  phone_taken: 409,
  // plan 12i Task 6: a route of ANONYMOUS_REFUSED and an anonymous session (spec 32 item 8)
  anonymous_refused: 403,
  // 12j rulings 43 and 46: a request body past the cap of its route (bodyCapOf). The router
  // answers it, and no parse runs.
  body_too_large: 413,
  // 12j ruling 51 Minor 2: a read above the floor past LARGE_READ_BUDGET of the isolate.
  // The router answers it with Retry-After, and no parse runs.
  body_busy: 503,
  // 12j ruling 59 Major 1: a read above the floor that stalled past LARGE_READ_IDLE_MS
  // or ran past largeReadDeadlineMs. The router answers it, and no parse runs.
  body_timeout: 408,
  // `limits.noClientIp: "refuse"`: the request has no client IP, so the router answers
  // it before any route. A request with no IP did not come through the proxy that sets it.
  client_ip_missing: 403,
  // plan 14d: the proof of presence of an allow (`agents.approval.presence`). An allow with no
  // proof of the passkey form; a passkey proof that did not pass; a user with no passkey at
  // the options of the proof. The approval stays pending in each case.
  approval_presence_required: 403,
  approval_presence_failed: 403,
  approval_presence_unavailable: 409,
  // The extension of plan 14d, rule B: while `agents.approval.presence` is "passkey", a session
  // that adds or deletes a passkey of an account that has one needs the proof of a passkey of
  // the account (`POST /passkey/register/options`, `POST /passkeys/delete`). No proof in the
  // body; a proof that did not pass, also a limiter refusal of the proof.
  passkey_proof_required: 403,
  passkey_proof_failed: 403,
} as const;

export type ErrorCode = keyof typeof ERRORS;

/**
 * The codes of `StorageError`, as one list (plan 12g): the type derives from
 * it, and the errors page of the site holds one heading per code. The type
 * and the class live with the storage port (ruling 6 of the 12g lane). The
 * list lives here, because this file imports nothing: the demo copies
 * core/errors.js to the browser, and an import of the port adds a file.
 */
export const STORAGE_ERROR_CODES = [
  "unique_violation",
  "unknown_model",
  "unknown_field",
  "invalid_argument",
  "schema_mismatch",
  /**
   * Thrown when a D1 rollback could not reverse every write. `cause` holds
   * `{ original, failures }`: the error that started the rollback and the
   * errors of the undo entries that failed.
   */
  "rollback_failed",
  /**
   * The database or the driver handle has a setting that breaks the port's
   * rules (plan 12g): a driver that reads integers as BigInt, a MySQL pool
   * without FOUND_ROWS, a session without strict mode, a table without a
   * binary collation. The message names the setting, never a value.
   */
  "config_mismatch",
] as const;

/**
 * The OAuth 2.1 and OIDC wire errors of the provider routes (plan 9g), with
 * their status. A key is the string an OAuth client reads, so no map stands
 * between them. RFC 6749 sections 4.1.2.1 and 5.2, RFC 7591 section 3.2.2,
 * RFC 8707 section 2, RFC 6750 section 3.1, and OIDC Core 1.0 section
 * 3.1.2.6 (not re-read on 2026-10-13). `rate_limited` is core's own name.
 * A provider route answers the codes of this table and the router codes of
 * `ERRORS` (`not_found`, `internal`, and `origin_not_trusted` on a POST). The
 * routes that a session drives also answer codes of `ERRORS`: the consent post
 * and the two grant routes answer `unauthorized`. `ERRORS` gains no code for
 * them, so the client codes and the compatibility table do not change.
 */
export const OAUTH_ERRORS = {
  invalid_request: 400,
  invalid_client: 401,
  // RFC 7009 section 2.1: a revoke of a token that was not issued to the
  // client is refused. Section 2.2.1 takes the codes of RFC 6749 section 5.2
  // and names none for this case; the owner chose unauthorized_client
  // (plan 9h, decision 1a of 2026-10-14). RFC 6749 section 5.2: 400.
  unauthorized_client: 400,
  invalid_grant: 400,
  unsupported_grant_type: 400,
  invalid_scope: 400,
  invalid_target: 400,
  unsupported_response_type: 400,
  access_denied: 400,
  login_required: 400,
  consent_required: 400,
  // OIDC Core 1.0 section 3.1.2.6 (read 2026-10-20): core takes no request
  // object, no request URI, and no registration parameter (plan 12e).
  request_not_supported: 400,
  request_uri_not_supported: 400,
  registration_not_supported: 400,
  invalid_redirect_uri: 400,
  invalid_client_metadata: 400,
  // RFC 6750: the bearer of the userinfo endpoint. Not ERRORS.invalid_token (400), which is a mailed link.
  invalid_token: 401,
  insufficient_scope: 403,
  // RFC 9449 section 5 (read 2026-10-20): a DPoP proof at the token endpoint
  // fails a check of section 4.3. Or a client that must send a proof sent none.
  // At userinfo the status is DPOP_PROOF_AT_RESOURCE.
  invalid_dpop_proof: 400,
  // RFC 8628 section 3.5 (read 2026-10-20): the answers of a device poll.
  // RFC 6749 section 5.2 gives an error of the token endpoint the status 400.
  authorization_pending: 400,
  slow_down: 400,
  expired_token: 400,
  rate_limited: 429,
} as const;

export type OAuthErrorCode = keyof typeof OAUTH_ERRORS;

/**
 * The `scimType` values of the SCIM error message, with their status
 * (RFC 7644 section 3.12, plan 12d Task 9). Section 3.12 was not re-read on
 * 2026-10-20, because this task allowed no network read. A SCIM route answers
 * the SCIM error message and never a code of `ERRORS`. So the client codes and
 * the compatibility table do not change (spec section 30 item 21).
 */
export const SCIM_ERRORS = {
  invalidFilter: 400,
  tooMany: 400,
  uniqueness: 409,
  mutability: 400,
  invalidSyntax: 400,
  invalidPath: 400,
  noTarget: 400,
  invalidValue: 400,
  invalidVers: 400,
  sensitive: 403,
} as const;

export type ScimType = keyof typeof SCIM_ERRORS;

/**
 * The status of `invalid_client` at a route that takes client auth, for a
 * request with no `Authorization` header (plan 12e, ruling 19). RFC 6749
 * section 5.2 allows 400 there. A 400 needs no challenge (RFC 7235), so no
 * browser shows a sign-in dialog. With a header the status stays 401.
 */
export const INVALID_CLIENT_NO_HEADER = 400;

/**
 * The status of `invalid_dpop_proof` at a route of a bound access token
 * (userinfo, plan 12e ruling 31). RFC 9449 section 7.1 makes the refusal
 * of a protected resource a 401 with the DPoP challenge.
 */
export const DPOP_PROOF_AT_RESOURCE = 401;
