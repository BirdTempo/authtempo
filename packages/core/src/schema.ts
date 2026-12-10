export const SCHEMA_VERSION = 22;

export interface BaseRow {
  id: string;
  createdAt: Date;
  updatedAt: Date;
}

export interface UserRow extends BaseRow {
  /**
   * The address, in the form of `normalizeEmail`. Null from schema version 15
   * (plan 12i): an account can have no address. A read takes the guard
   * `hasAddress` (`engine/address.ts`), never an assertion.
   */
  email: string | null;
  emailVerified: boolean;
  name: string | null;
  image: string | null;
  /** When an operator banned the user (plan 12f). Null: no ban. */
  bannedAt: Date | null;
  /** The operator's reason for the ban. Null when no ban holds. */
  banReason: string | null;
  /** The end of the ban. Null with `bannedAt` set: the ban has no end. */
  banUntil: Date | null;
  /** The stored username (plan 12i): NFKC, then lower case. Unique; null for none. */
  username: string | null;
  /** The username in the case that the person typed (plan 12i). */
  displayUsername: string | null;
  /**
   * The phone number in E.164 (plan 12i). Unique. A stored phone is not
   * always a proved phone: a Better Auth store can hold one that no code
   * proved. It counts as a way in only with `config.phone` (`phoneSignsIn`).
   */
  phone: string | null;
  /** True for an anonymous account (plan 12i). A sign-in replaces it. */
  isAnonymous: boolean;
}

export interface IdentityRow extends BaseRow {
  userId: string;
  provider: string;
  subject: string;
  linkedAt: Date;
}

export interface SessionRow extends BaseRow {
  userId: string;
  tokenHash: string;
  expiresAt: Date;
  lastSeenAt: Date;
  ip: string | null;
  userAgent: string | null;
  activeOrganizationId: string | null;
  /**
   * When a sign-in or a re-authentication last proved the person (plan 12a,
   * spec 8.15). A sensitive change needs it within `session.freshMinutes`.
   * Null is never fresh: a row of schema version 9 or older holds null.
   */
  freshAt: Date | null;
  /**
   * The id of the platform operator who impersonates the user (plan 12f).
   * Null on every other session.
   */
  actorId: string | null;
  /** The team the session acts in, of its active organization (plan 12k). Null: none. */
  activeTeamId: string | null;
  /**
   * The proof flag of the session (plan 12p). It is true when the session
   * came after the proof of its address. It is also true when the user has
   * no address and is not anonymous (ruling 20). The engine sets it once, at
   * the creation, and a hook cannot set it. Only the confirm of a change of address changes it later, to true
   * on the session it keeps. A verified-only action reads it with the user
   * row. So a session made before the proof of its address never gains
   * verified powers. Migration 0016 fills a row of version 15 from its
   * user: true for a verified user with an address, else false.
   */
  proved: boolean;
  /**
   * The client label of the session (plan 16a decision D3b): the label of
   * `handoff.clients` whose redirect received the handoff code. It tells which
   * redirect received the code, not which program holds the session. Only the
   * handoff redeem sets it, and a hook cannot set it. Every other session holds
   * null. Migration 0020 adds the column with no fill, so a row of version 19
   * reads null.
   */
  client: string | null;
}

export type VerificationPurpose =
  | "magic-link"
  | "oauth-state"
  /**
   * The state of a link (plan 12a). identifier: the provider name; data:
   * the data of `oauth-state` and `link: { userId, sessionId }`. Its own
   * purpose, so a link state never signs in and a sign-in state never links.
   */
  | "oauth-link-state"
  | "handoff-code"
  | "passkey-challenge"
  /**
   * data: { passwordId: string, anonymousUserId?: string, proofHash?: string }.
   * `proofHash` is the SHA-256 hex of the sign-up proof (ruling 11 of plan 12q).
   */
  | "password-verify"
  /** data: { next: string } */
  | "password-reset"
  /** data: { attempts: number }. valueHash is HMAC-SHA256(secret, `<id>:<code>`) in hex (plan 9e). */
  | "email-otp"
  /** As `email-otp`, for a password reset by code (plan 9e). */
  | "password-reset-otp"
  /**
   * A second-factor challenge (plan 9f). identifier: the user id; valueHash:
   * the SHA-256 hex of the `tf_` token; data: { via, ip, userAgent, next, attempts }.
   */
  | "two-factor"
  /**
   * An OAuth authorization code (plan 9g). identifier: the user id (plan 9g
   * final fix wave, round 2: a reset deletes the user's codes by it);
   * valueHash: the SHA-256 hex of the `oc_` code; data: { clientId,
   * redirectUri, codeChallenge, scopes, resource, userId, nonce, sessionId }.
   */
  | "oauth-code"
  /**
   * A held authorize request (plan 9h). identifier: the client id;
   * valueHash: the SHA-256 hex of the `oq_` id; data: { params, userId }.
   * Lives 10 minutes; spent at the decision, the code, or another final answer.
   */
  | "oauth-request"
  /**
   * A spent client assertion of `private_key_jwt` (plan 12e, RFC 7523).
   * identifier: the client id; valueHash: the SHA-256 hex of
   * `client-assertion:<clientId>:<jti>` (`replayHash`); data: null. Lives
   * to the ceiling of the assertion's `exp` plus 31 seconds. The unique key
   * on `valueHash` refuses a replay on every adapter.
   */
  | "client-assertion"
  /**
   * A spent DPoP proof (plan 12e, RFC 9449 section 11.1). identifier: the JWK
   * thumbprint; valueHash: the SHA-256 hex of `dpop-proof:<thumbprint>:<jti>`
   * (`replayHash`); data: null. Lives to the ceiling of the proof's `iat`
   * plus twice `oauth.dpop.windowSeconds`.
   */
  | "dpop-proof"
  /**
   * The end mark of a refresh family (ruling 40 of plan 12e). identifier:
   * the family id; valueHash: the SHA-256 hex of `oauth-family-end:<familyId>`;
   * data: null. A reuse or a revoke writes it before it deletes the family,
   * and a new refresh row reads it after its write. Lives `refreshTtlDays`.
   */
  | "oauth-family-end"
  /**
   * A re-authentication code (plan 12a), as `email-otp`: identifier the
   * address, data { attempts }, valueHash the keyed hash of `<id>:<code>`.
   */
  | "reauth-otp"
  /**
   * A change-of-address link (plan 12a). identifier: the user id, so one
   * user has one live request; valueHash: the SHA-256 hex of the `ec_`
   * token; data: { newEmail, oldEmail, sessionId, next, attempts }.
   */
  | "email-change"
  /**
   * A change-of-address code (plan 12a). identifier: the user id; data:
   * `email-change`'s data; the code rules of `email-otp`.
   */
  | "email-change-otp"
  /**
   * The mailed confirm of an account delete (plan 12a Task 20). identifier:
   * the user id, so one user has one live link; valueHash: the SHA-256 hex
   * of the `ad_` token; data: null.
   */
  | "account-delete"
  /**
   * The invitation link of a created user (plan 12f2 Task 3). identifier:
   * the user id, so the account delete takes it; valueHash: the SHA-256 hex
   * of the `ui_` token; data: { email }, the address at the create. The
   * confirm refuses the row when the user's address is not that address.
   */
  | "user-invite"
  /**
   * The sessions that an act left for the sweep (rulings 44 and 63 of plan
   * 12f). Four acts write it: a ban, a revoke of the platform role, an
   * account delete, and a role loss. A role loss is a removal, a leave, or a
   * role change of the platform member row. The identifier is the user id,
   * and the valueHash is the SHA-256 hex of `session-end:<id>`. The data is
   * { reason, before } or { reason, before, targets }. A row with no
   * `targets` names the user's own sessions: only a ban or a revoke writes
   * one. A row with `targets` names the impersonation sessions that the user
   * opened on those users as an operator. The row lives 3650 days. The sweep
   * deletes it when no session from before `before` stays. A row of a SCIM
   * deactivate (reason `revoked`) becomes a `session-end-record` instead.
   */
  | "session-end"
  /**
   * The record of a SCIM deactivate (ruling 56 of plan 12d): a
   * `session-end` row of reason `revoked` after the sweep ended its work.
   * The data is { reason, before }. The session door and the refresh grant
   * read it, so a session or an OAuth family that started at or before
   * `before` stays refused. The expiresAt is `before` plus `recordLife`,
   * and the sweep deletes the row then. One act writes at most one row per
   * user.
   */
  | "session-end-record"
  /**
   * The rows of the solo organizations of an account delete that wait for
   * the sweep (ruling 78 of plan 12d). The act deleted the organization,
   * connection, domain, SCIM token, and member rows. The identifier is the
   * first organization id, and the valueHash is the SHA-256 hex of
   * `organization-rest:<id>`. The data is { organizations }, the ids. The
   * row lives 3650 days. The sweep deletes the rest of the rows of those
   * organizations, and then the row.
   */
  | "organization-rest"
  /**
   * The cursor of the sweep step of the agent grants of deleted users
   * (ruling O-R7 of plan 14a). One row: its id, its identifier, and its
   * purpose are this text, and the valueHash is the SHA-256 hex of
   * `agent-user-cursor:agent-user-cursor`. The data is { userId }, the last
   * user of the page before, or empty text for the start. The row lives
   * 3650 days from its last write.
   */
  | "agent-user-cursor"
  /**
   * The cursor of the sweep step of the agent receipts of deleted users
   * (ruling C15 of plan 14b), in the form of `agent-user-cursor`: one row,
   * whose id, identifier, and purpose are this text. The data is { userId }.
   */
  | "agent-receipt-user-cursor"
  /**
   * One SAML AuthnRequest that core sent (plan 12d). The ACS spends it
   * once, so one Response opens at most one session.
   */
  | "saml-request"
  /**
   * The ID of one SAML assertion that the ACS took (plan 12d, SAML
   * Profiles 4.1.4.5). valueHash is unique, so a replay of the assertion
   * fails while the row lives.
   */
  | "saml-assertion"
  /**
   * The address and the name that one test run of a draft read (plan 13a
   * Task 7). The run row holds neither, so this row carries them to the
   * result page of the person who ran the test. The identifier is the run
   * id. The valueHash is the SHA-256 hex of `sso-test-result:<run id>`. The
   * data is { address, name }. It lives 15 minutes, and the sweep deletes it.
   */
  | "sso-test-result"
  /**
   * The latest expiry of one session: a SAML `SessionNotOnOrAfter` (ruling
   * 38 Q1 of plan 12d). The session create writes it in its own handle.
   * The sliding refresh reads it, so a refresh never moves `expiresAt` past
   * the cap. The identifier is the user id. The valueHash is the SHA-256
   * hex of `session-cap:<sessionId>`. The expiresAt is the cap, and the data
   * is null. The session ends at the cap, so the sweep deletes the row with it.
   */
  | "session-cap"
  /**
   * A phone sign-in code (plan 12i). The identifier is the number in E.164.
   * The valueHash is HMAC-SHA256 under the current secret version of
   * `<row id>:<code>`, in hex. The data is { attempts }.
   */
  | "phone-otp"
  /**
   * A code that adds a phone to an account (plan 12i). The identifier is the
   * user id. The data is { phone, attempts }, and the hash is as for `phone-otp`.
   */
  | "phone-add-otp"
  /**
   * A nonce for an ID-token sign-in (plan 12i). The identifier is the
   * provider name. The valueHash is the SHA-256 hex of the nonce.
   */
  | "id-token-nonce"
  /**
   * A spent ID token (plan 12i). The identifier is the provider name. The
   * valueHash is the SHA-256 hex of `id-token-used:<provider>:<payload>`,
   * with the payload part of the token in the canonical base64url. A hash
   * of the token text would miss a copy with other spare bits (Task 10).
   * The row lives until the token's `exp`, so a replay fails while the
   * token is valid.
   */
  | "id-token-used"
  /**
   * The address proof at sign-up by an email code (plan 12i). The
   * identifier is the normalized address. The data is { passwordId,
   * attempts, anonymousUserId, proofHash }, and the hash is as for
   * `email-otp`. `proofHash` is as for `password-verify` (plan 12q).
   */
  | "password-verify-otp"
  /**
   * The lease of a claim on a store with no isolation (ruling 16 of plan
   * 12p): D1, the SQLite drivers, and the memory store. The id is
   * `claim-lease:<userId>`, so one user has one lease. The identifier is
   * the user id. The valueHash is the SHA-256 hex of the id, and the data
   * is null. It lives `CLAIM_LEASE_MS` (users.ts). The claim does not
   * delete it; the sweep deletes it after its expiry.
   */
  | "claim-lease";

export interface VerificationRow extends BaseRow {
  purpose: VerificationPurpose;
  identifier: string;
  valueHash: string;
  expiresAt: Date;
  consumedAt: Date | null;
  data: Record<string, unknown> | null;
  /**
   * The version of the app secret that keys this row's code (plan 12b, spec
   * 22): an `email-otp` or `password-reset-otp` row, and a `two-factor` row
   * whose `data` holds `emailCodeHash`. Every other purpose holds an unkeyed
   * SHA-256, and its version means nothing. Migration 0009 writes 1 into
   * every row of today.
   */
  secretVersion: number;
}

export interface PasskeyRow extends BaseRow {
  userId: string;
  credentialId: string;
  publicKey: string;
  counter: number;
  transports: string | null;
  deviceType: string;
  backedUp: boolean;
  name: string | null;
  /**
   * The `credProps.rk` output of the registration (plan 12i): true for a
   * discoverable credential. Null when the browser did not answer it. The
   * three flags are advice of the client and decide nothing.
   */
  discoverable: boolean | null;
  /** True when the authenticator said that it supports the PRF extension (plan 12i). */
  prf: boolean;
  /** True when the authenticator said that it supports the `largeBlob` extension (plan 12i). */
  largeBlob: boolean;
}

export interface OrganizationRow extends BaseRow {
  /** NFKC-normalized, lowercase, unique. */
  slug: string;
  name: string;
  metadata: Record<string, unknown> | null;
}

export interface MemberRow extends BaseRow {
  organizationId: string;
  userId: string;
  /** One or more roles joined by comma. The rank is the highest part. */
  role: string;
}

export interface InvitationRow extends BaseRow {
  organizationId: string;
  email: string;
  role: string;
  inviterId: string;
  tokenHash: string;
  expiresAt: Date;
  acceptedAt: Date | null;
  /** Team ids that an accept adds the person to. Null: none. */
  teamIds: string[] | null;
}

export interface PasswordRow extends BaseRow {
  userId: string;
  /** Names its algorithm and its cost, so a later hash seam can rehash. */
  hash: string;
}

export interface ApiTokenRow extends BaseRow {
  userId: string;
  /** 1 to 80 UTF-16 code units, no control character. */
  name: string;
  /** SHA-256 hex of the clear token. The clear token is never stored. */
  tokenHash: string;
  /** The 8 characters after `tk_`, so a list tells the tokens apart. */
  hint: string;
  /** Null: the token never expires. */
  expiresAt: Date | null;
  /** Written at most once per hour. */
  lastUsedAt: Date | null;
  /** The one organization the token acts in, or null. */
  organizationId: string | null;
  /** The statements the token may use (plan 12k). Null: the rights of its user. */
  permissions: Record<string, string[]> | null;
  /** The app's own data on the token. Core never reads it. */
  metadata: Record<string, unknown> | null;
  /** The length of the per-token window in seconds. Null: no window. */
  rateLimitSeconds: number | null;
  /** The calls that one window allows. Null: no window. */
  rateLimitMax: number | null;
  /** The calls that the quota still allows. Null: no quota. */
  remaining: number | null;
  /** The value that a refill sets `remaining` to. Null: no refill. */
  refillAmount: number | null;
  /** The seconds between two refills. Null: no refill. */
  refillSeconds: number | null;
  /** The time of the last refill. Null: no refill yet. */
  lastRefillAt: Date | null;
  /** The time of the retirement of the token. A retired token never acts. Null: live. */
  retiredAt: Date | null;
}

/** One row per user with a second factor (plan 9f). */
export interface TotpRow extends BaseRow {
  userId: string;
  /**
   * The 20-byte secret, sealed: base64url of the 12-byte IV and the
   * AES-256-GCM ciphertext, under HKDF-SHA256 of the app secret, with the
   * user id as additional data. The clear secret is never stored.
   */
  secret: string;
  /** Null while the setup is unconfirmed. */
  enabledAt: Date | null;
  /** The last accepted 30-second step. A code of this step or an earlier one never passes again. */
  lastStep: number;
  /** HMAC-SHA256 hex under the app secret of `<id>:<code>`, one per unused backup code. */
  backupCodes: string[];
  /**
   * The version of the app secret that seals or keys this row's value (plan
   * 12b, spec 22). Migration 0009 writes 1 into every row of today. A read
   * opens the value only under this version.
   */
  secretVersion: number;
}

/** A device that skips the second factor until `expiresAt` (plan 9f). */
export interface TrustedDeviceRow extends BaseRow {
  userId: string;
  /** SHA-256 hex of the `td_` token. The clear token is never stored. */
  tokenHash: string;
  expiresAt: Date;
  lastSeenAt: Date;
}

/** A second-factor method (plan 12c). The TOTP method keeps its secret in `totp`. */
export type SecondFactorMethod = "totp" | "passkey" | "email";

/**
 * The second factor of one user, apart from its methods (plan 12c). The row
 * exists only while at least one method is on: "the factor is on" is "the
 * row exists", and every gate reads this row.
 */
export interface SecondFactorRow extends BaseRow {
  userId: string;
  /** When the first method of this row went on. */
  enabledAt: Date;
  /** The methods that are on, in the order of their enable. Never empty. */
  methods: SecondFactorMethod[];
  /** HMAC-SHA256 hex under the app secret of `<id>:<code>`, one per unused backup code. */
  backupCodes: string[];
  /**
   * 1: a list of plan 9f (8 to 12 characters, about 40 to 60 bits), copied
   * by migration 0008. 2: codes of 23 to 32 characters, 112 bits or more
   * (ASVS 5.0 6.5.2). Core cannot rehash a code it never sees, so a list of
   * version 1 stays valid until it is spent or replaced.
   */
  backupCodesVersion: number;
  /**
   * The version of the app secret that seals or keys this row's value (plan
   * 12b, spec 22). Migration 0009 writes 1 into every row of today. A read
   * opens the value only under this version.
   */
  secretVersion: number;
}

/** A signing key of this instance (plan 9g). The id is the `kid`. */
export interface JwkRow extends BaseRow {
  /** The public JWK: kty, crv, x, (y), kid, alg, use. The algorithm is read from here. */
  publicJwk: Record<string, unknown>;
  /**
   * The PKCS#8 private key, sealed: base64url of the 12-byte IV and the
   * AES-256-GCM ciphertext under HKDF-SHA256 of the app secret (info
   * `tempo-auth jwk`), with the kid as additional data. Never the clear key.
   */
  privateKey: string;
  /** `"signing"` for the one key that signs; null once retired. The unique key keeps one signing key. */
  slot: string | null;
  /** Null while the key signs. A retired key verifies for 24 hours and signs nothing. */
  retiredAt: Date | null;
  /**
   * The version of the app secret that seals or keys this row's value (plan
   * 12b, spec 22). Migration 0009 writes 1 into every row of today. A read
   * opens the value only under this version.
   */
  secretVersion: number;
}

/** How a client proves itself at the token endpoint (plan 12e). `none` is a public client. */
export type ClientAuthMethod =
  | "none"
  | "client_secret_basic"
  | "client_secret_post"
  | "private_key_jwt";

/**
 * The state of one device grant (plan 12e, RFC 8628). `spent`: the poll
 * took the tokens, and a later poll answers `invalid_grant` (ruling 44).
 * The column is text with no SQL check, so the value needs no migration.
 */
export type DeviceStatus = "pending" | "approved" | "denied" | "spent";

/** An OAuth client (plan 9g). */
export interface OAuthClientRow extends BaseRow {
  /**
   * `registered`: a `cl_` id from `POST /oauth/register`. `api`: a `cl_` id
   * from `api.oauth.clients.create` (plan 12e); the idle sweep keeps it.
   * `cimd`: the id is the https URL of the client's metadata document.
   */
  kind: "registered" | "cimd" | "api";
  /** The client's own name: a claim of the client, not a fact. */
  name: string | null;
  redirectUris: string[];
  /** Moved at most once a day. The sweep deletes a client unseen for 90 days with no consent and no refresh token. */
  lastSeenAt: Date;
  /** The client's auth method at the token endpoint (plan 12e). A row of version 10 reads `none`. */
  authMethod: ClientAuthMethod;
  /** SHA-256 hex of the `cs_` secret (plan 12e). Null for a client with no secret. The clear secret is never stored. */
  secretHash: string | null;
  /** Always null in plan 12e: a secret does not expire (OIDC Registration 3.2, `client_secret_expires_at` 0). */
  secretExpiresAt: Date | null;
  /** SHA-256 hex of the secret before the last rotation (plan 12e). It is valid until `previousSecretUntil`. */
  previousSecretHash: string | null;
  /** The end of the overlap of the previous secret (plan 12e). Null when no rotation is in progress. */
  previousSecretUntil: Date | null;
  /** The client's public key set for `private_key_jwt` (plan 12e). Not together with `jwksUri`. */
  jwks: Record<string, unknown> | null;
  /** The https URL of the client's public key set for `private_key_jwt` (plan 12e). Not together with `jwks`. */
  jwksUri: string | null;
  /** The grants this client may use (plan 12e). A row of version 10 reads `authorization_code` and `refresh_token`. */
  grantTypes: string[];
  /** The scopes this client may ask on the `client_credentials` grant (plan 12e). */
  credentialsScopes: string[];
  /** True when this client may call the introspection endpoint (plan 12e, RFC 7662). */
  introspect: boolean;
  /** The exact URIs of an RP-initiated logout redirect (plan 12e). */
  postLogoutRedirectUris: string[];
  /** The URI that gets the back-channel logout token (plan 12e). Null: no back-channel logout. */
  backchannelLogoutUri: string | null;
  /** True when the logout token of this client must hold `sid` (plan 12e). */
  backchannelLogoutSessionRequired: boolean;
  /** `pairwise`: the `sub` of this client comes from `oauthSubject` (plan 12e, OIDC Core 8). */
  subjectType: "public" | "pairwise";
  /** True when every token of this client must be DPoP-bound (plan 12e, RFC 9449 section 10). */
  dpopBound: boolean;
}

/** The scopes one user allowed one client (plan 9g). A request for any other scope asks again. */
export interface OAuthConsentRow extends BaseRow {
  userId: string;
  clientId: string;
  scopes: string[];
  /**
   * The time when the user approved the built-in `delegate` text (plan 14a,
   * ruling T17-R1). Null: the user did not. The scope string alone is no
   * proof: a row can hold `delegate` from an app scope of that name, from a
   * time when `agents` was off. No migration fills it.
   */
  delegateAt: Date | null;
}

/** One refresh token (plan 9g). A rotation spends the row and adds a row to the family. */
export interface OAuthTokenRow extends BaseRow {
  /** SHA-256 hex of the `or_` token. The clear token is never stored. */
  tokenHash: string;
  /** The first row's grant: every rotation of one authorization shares it. */
  familyId: string;
  userId: string;
  clientId: string;
  scopes: string[];
  /** The resource indicator (RFC 8707) of the grant: the `aud` of every access token it gives. */
  resource: string;
  expiresAt: Date;
  /** Set when the token was exchanged. A second exchange deletes the family. */
  usedAt: Date | null;
  /** The spent row that issued this one (plan 12e, the reuse window). Null for the first row of a family. */
  parentId: string | null;
  /** The JWK thumbprint of a public client's DPoP key (plan 12e, RFC 9449 section 5). Null: no binding. */
  dpopJkt: string | null;
  /**
   * The agent grant of this family (plan 14a). Null: a grant of a user's
   * consent, or a row from before schema version 19. No migration fills it.
   */
  grantId: string | null;
}

/** The prefix of an agent grant id: `ag_` and the id of `newId` (plan 14a). */
export const AGENT_GRANT_PREFIX = "ag_";
/** The reasons that end an agent grant and each grant below it (plan 14a, rulings R6 and R19). */
export const AGENT_END_REASONS = [
  "holder",
  "user",
  "consent",
  "ban",
  "deprovision",
  "operator",
  "reset",
  "reuse",
  // Plan 14b: a canary trip with `onTrip: "end"`.
  "canary",
] as const;
export type AgentEndReason = (typeof AGENT_END_REASONS)[number];
/**
 * The top of `agents.maxDepth`. The MySQL width of `agentGrant.path` reads
 * it (storage/ddl.ts), so a deeper tree needs a new schema version.
 */
export const AGENT_DEPTH_MAX = 5;
/**
 * The delegations that one grant makes in its life (ruling R15). Plan 14a Task 15 measured it
 * on D1 on 2026-11-28 and kept it. The count is in the parent row, so one reserve is one update
 * of that row at each count: a child sends 13 queries. So the cap costs no query. It bounds a
 * tree: at the default depth 3 a root holds at most 421 grants, and at depth 5 168421.
 */
export const AGENT_CHILDREN_MAX = 20;
/**
 * The live root grants of one user for one client (ruling R15). Plan 14a Task 15 measured it on
 * D1 on 2026-11-28 and kept it. A root reads the live roots two times. The root at 99 live
 * roots sends 16 queries. The index `[userId, rootClientId, depth, expiresAt]` gives the read
 * only the roots of the user and the client that are not expired: the live ones, at most 100,
 * and the ones that ended before their expiry. It reads no child and no expired root. On D1
 * (adapter-d1/test/agent-grants-budget.test.ts) one count reads 100 or 101 rows at 99 or 100
 * live roots, with 396 children and 200 expired roots in the table. With 200 ended roots that
 * are not expired, it reads 301.
 */
export const AGENT_ROOTS_MAX = 100;
/**
 * The days that the sweep keeps a grant after its expiry, also for an ended grant (ruling R15).
 * Plan 14a Task 15 kept it. The sweep reads by the index on `expiresAt` and deletes at most 100
 * grants in 3 queries (adapter-d1/test/agent-sweep-budget.test.ts). So the keep sets how long
 * the rows stay, not the cost of a sweep. It equals the longest grant life, 720 hours.
 */
export const AGENT_GRANT_KEEP_DAYS = 30;
/** The most rows of one tree view. */
export const AGENT_TREE_LIST_MAX = 200;
/** The longest `purpose` of a grant, in characters. */
export const AGENT_PURPOSE_MAX = 200;
/** The longest `agentName` of a grant, in characters. */
export const AGENT_NAME_MAX = 80;
/** The longest tool name of a use check, in characters. */
export const AGENT_TOOL_MAX = 128;
/** The effects of one tool call at the use check (plan 14a, ruling R10). */
export const USE_EFFECTS = ["read", "write"] as const;
export type UseEffect = (typeof USE_EFFECTS)[number];
/**
 * The reasons of a deny at the use check (plan 14a, ruling R13 adds `invalid_token`). Plan 14b
 * adds `grant_tainted` (a write on a tainted grant) and `canary` (a decoy tool, ruling C7). Plan
 * 14c adds `approval_denied` (the user denied the action) and `approval_expired` (the approval
 * is used or past its end, rulings A8 and A9).
 * `@authtempo/verify` holds a copy (`AGENT_DENY_REASONS`), and a test holds the two lists equal.
 */
export const USE_DENY_REASONS = [
  "invalid_token",
  "grant_ended",
  "budget_exhausted",
  "rate_limited",
  "grant_tainted",
  "canary",
  "approval_denied",
  "approval_expired",
] as const;
export type UseDenyReason = (typeof USE_DENY_REASONS)[number];
/** The decisions of the use check (plan 14c): a `wait` waits for the user's approval. */
export const USE_DECISIONS = ["allow", "deny", "wait"] as const;
export type UseDecision = (typeof USE_DECISIONS)[number];
/**
 * The `approval` of a use (plan 14c, contract section 5). `"always"`: each use waits for an
 * approval. `"never"`: no approval, and a write on a tainted grant denies `grant_tainted`.
 */
export const USE_APPROVALS = ["never", "always"] as const;
export type UseApproval = (typeof USE_APPROVALS)[number];
/** The states of an approval (contract section 3.1). No row holds a state "expired" (ruling A9). */
export const APPROVAL_STATES = ["pending", "approved", "denied", "used"] as const;
export type ApprovalState = (typeof APPROVAL_STATES)[number];
/** The prefix of an approval id: `aa_` and the id of `newId` (plan 14c). No other model has it. */
export const AGENT_APPROVAL_PREFIX = "aa_";
/** The bounds and the default of `agents.approval.ttlMinutes` (ruling A9). */
export const AGENT_APPROVAL_TTL_MINUTES = { min: 1, max: 60, default: 10 } as const;
/**
 * The proofs of presence that an allow of an approval can need (`agents.approval.presence`, plan
 * 14d contract section 2). `"none"`: no proof, the behaviour of 0.7.0 and the default (ruling P1).
 * `"fresh"`: a session of the user with a recent `freshAt`. `"passkey"`: one passkey assertion
 * that is bound to the approval.
 */
export const APPROVAL_PRESENCE = ["none", "fresh", "passkey"] as const;
/**
 * The bounds and the default of `agents.approval.presenceMinutes` (ruling P4): with `"fresh"`, the
 * age limit of `session.freshAt` at an allow. `session.freshMinutes` has the default 1440, so the
 * global rule proves nothing about presence.
 */
export const AGENT_APPROVAL_PRESENCE_MINUTES = { min: 1, max: 60, default: 5 } as const;
/**
 * With `"fresh"`, the most seconds that `session.freshAt` can stand after now at an allow
 * (ruling P17). Two servers of one app can have clocks that differ by a few seconds, so a
 * session opened on one server can show a `freshAt` in the future on another. A `freshAt`
 * further in the future is a clock fault or a bad row, and with no bound it would open the
 * window for longer than `presenceMinutes`.
 */
export const AGENT_APPROVAL_FRESH_SKEW_SECONDS = 60;
/**
 * The bounds and the default of `agents.approval.passkeyAgeMinutes` (rule A, contract a3d 11.1):
 * with `"passkey"`, a passkey confirms an allow only when it is at least this old. Why: an agent
 * with only the cookie of the person can register its own passkey, so a new passkey proves no
 * presence until the person had time to see the notice `passkey_added`. 0 turns the rule off.
 * The most is one week.
 */
export const AGENT_APPROVAL_PASSKEY_AGE_MINUTES = { min: 0, max: 10080, default: 1440 } as const;
/** The `interval` of a `wait` answer: the seconds that the agent waits before it asks again. */
export const AGENT_APPROVAL_INTERVAL_SECONDS = 5;
/**
 * The most pending approvals of one grant (ruling A11 (1)). A start value: Task 12 measures the
 * live read on D1. Past it a use that needs a new approval denies `rate_limited`.
 *
 * Keep (plan 14c Task 12, measured 2026-12-10 13:18 UTC+8 on D1 (Miniflare) before the landing
 * of this commit, base da4973c0a with the change of plan 14c Task 12, Apple M5 Max, 18 cores, load
 * 16.36; adapter-d1 agent-approval-budget.test.ts): the count comes from the live read and costs
 * no query. Past it the worst use sends 13 subrequests and writes no row. With 864 old rows and 3
 * live ones the live read reads 3 rows. No number asks for a change. Plan 14c Task 12b (ruling
 * A40): a new ask deletes the dead rows of its grant, so a grant holds at most 2 x
 * `AGENT_APPROVAL_ASKS.max` - 1 = 11 rows with the defaults and a shared limiter (measured again
 * 2026-12-10 14:11 UTC+8, base 455235233 with the change of this commit, load 7.15).
 */
export const AGENT_APPROVALS_PENDING_MAX = 3;
/**
 * The most pending approvals of one user in the tree view. A start value: Task 12 measures it.
 *
 * Keep (Task 12, the conditions of `AGENT_APPROVALS_PENDING_MAX`): a user with 100 pending rows
 * and 864 old rows gets `GET /oauth/grants` in 9 queries, under 50. The approval read orders by
 * the index `[userId, expiresAt]`, latest end first, with no sort step in the store (core orders
 * rows of one end by id after the read), and reads no old row. So the LIMIT of 101 bounds the
 * rows read: 100 at 100 live rows, and 101 at 150 (adapter-d1 MEASURED_READS and
 * MEASURED_VIEW_PAST_CAP: 2026-12-10 15:16 UTC+8 on D1 (Miniflare), base 2648a523c with the
 * change, Apple M5 Max, 18 cores, load 19.10; 9 queries, 100 shown, `approvalsTruncated` true at
 * 150). Before the ordered read the sort came before the limit, and the read took 200 rows at
 * 100 live rows and 300 at 150. The asks of ruling A11 (2) in `ttlMinutes`
 * bound the live rows of one grant. Since ruling A40 (Task 12b) no grant holds 864 old rows: each
 * new ask deletes the dead rows of its grant.
 */
export const AGENT_APPROVALS_VIEW_MAX = 100;
/**
 * The seconds from an ask to the time when a poll may send the notice again (ruling A13).
 *
 * Keep (Task 12, the conditions of `AGENT_APPROVALS_PENDING_MAX`): a poll that takes the lease
 * sends 18 subrequests in the worst world, with the port call, under 49. An agent polls each 5 s
 * (`AGENT_APPROVAL_INTERVAL_SECONDS`), so at most one poll in 6 pays it.
 */
export const AGENT_APPROVAL_RENOTIFY_SECONDS = 30;
/**
 * The seconds from a trip to the time when the sweep may send its owed signal (ruling A14).
 *
 * Keep (Task 12, measured 2026-12-10 13:14 UTC+8 before the landing of this commit, base
 * da4973c0a with the change of plan 14c Task 12, Apple M5 Max, 18 cores, load 7.33): no count
 * depends on it, and the worst resend fits its 16 calls. A trip sends its own
 * signal in the same call (the worst trip is 47 subrequests), so the sweep needs no shorter wait.
 */
export const AGENT_TRIP_RESEND_SECONDS = 300;

/** The prefix of a receipt id: `ar_` and the id of `newId` (plan 14b). */
export const AGENT_RECEIPT_PREFIX = "ar_";
/** The prefix of a canary id: `ac_` and the id of `newId` (plan 14b). */
export const AGENT_CANARY_PREFIX = "ac_";
/** The `tool` of the receipt of a credential trip, and the `taintedBy` of a trip (plan 14b). */
export const AGENT_CANARY_MARK = "canary";
/** The sources of the content of one tool call (spec 6.7). Default `"trusted"`. */
export const USE_SOURCES = ["trusted", "untrusted"] as const;
export type UseSource = (typeof USE_SOURCES)[number];
/** The forms of a canary value: an API token or an access token (spec 6.6). */
export const CANARY_SHAPES = ["api-token", "access-token"] as const;
export type CanaryShape = (typeof CANARY_SHAPES)[number];
/** What a trip does to the grant and each grant below it (`agents.canary.onTrip`). */
export const CANARY_TRIP_ACTIONS = ["end", "read-only", "report"] as const;
export type CanaryTripAction = (typeof CANARY_TRIP_ACTIONS)[number];
/** How a trip came: a canary credential, or a decoy tool through the use check. */
export const CANARY_VIAS = ["credential", "tool"] as const;
export type CanaryVia = (typeof CANARY_VIAS)[number];
/**
 * The readers that look a failed value up as a canary: `auth.caller` and `api.tokens.current`,
 * the token endpoint, introspection, the use route (contract section 5), and
 * `GET /oauth/userinfo` (ruling C37).
 */
export const CANARY_READERS = ["caller", "token", "introspect", "use", "userinfo"] as const;
export type CanaryReader = (typeof CANARY_READERS)[number];
/** The uses that get a receipt (`agents.receipts.record`): the writes only, or each use. */
export const RECEIPT_RECORDS = ["writes", "all"] as const;
export type ReceiptRecord = (typeof RECEIPT_RECORDS)[number];
/** The decision of a receipt. Plan 14c adds `"wait"`: the receipt of a new approval. */
export const RECEIPT_DECISIONS = ["allow", "deny", "trip", "wait"] as const;
export type ReceiptDecision = (typeof RECEIPT_DECISIONS)[number];
/** The longest `summary` of a use, in characters. The text rule of `purpose` applies. */
export const AGENT_SUMMARY_MAX = 200;
/** The most UTF-8 bytes of the canonical JSON of the `details` of a use. Core stores the hash only. */
export const AGENT_DETAILS_MAX_BYTES = 8192;
/** The bounds and the default of `agents.receipts.retainDays`. */
export const RECEIPT_RETAIN_DAYS = { min: 1, max: 3650, default: 90 } as const;
/**
 * The most receipts of one page of the receipt read. Measured on D1 2026-12-09 by Task 12 of plan
 * 14b (head 16cd88421, Apple M5 Max, 18 cores, load 9.58; again at head 70bac441a with the fix
 * round, load 13.30): a page of 100 receipts with a summary of 200 characters and 5 actors of 80
 * sends 6 queries, reads 107 rows (101 receipts), and answers 100 570 bytes. So 100 stays: the
 * answer stays near 100 KB, and the read near 100 rows.
 */
export const AGENT_RECEIPT_PAGE_MAX = 100;
/**
 * The most canaries of one grant. Set by Task 12 of plan 14b (D1, 2026-12-09, head 16cd88421,
 * Apple M5 Max, 18 cores, load 17.42; again at head 70bac441a with the fix round, load 9.22): a
 * lookup reads one row by the unique hash, so the count of canaries does not change a reader's
 * cost. A full page of the step of old grants (100 grants) with 10 canaries each still sends 4
 * queries; its canary delete binds one list of 100 grant ids. So 10 stays: enough trap values
 * for the places of one agent, and about 1000 canary rows in one D1 transaction of a sweep page.
 * The cap is a read before the insert, so parallel mints can each pass it by one.
 */
export const AGENT_CANARIES_MAX = 10;

/**
 * One agent grant (plan 14a): a part of a user's OAuth access that a client
 * gives to an agent. The grants of one consent make a tree. `path` holds
 * each id from the root to this row, each followed by `/`, so `ag_A/` never
 * matches `ag_AB/`. A grant never has more than its parent.
 */
export interface AgentGrantRow extends BaseRow {
  /** The id of the root of the tree. The root holds its own id. */
  rootId: string;
  /** The grant that made this one. Null: a root. */
  parentId: string | null;
  path: string;
  /** 1 for a root. A child is one more than its parent, at most `agents.maxDepth`. */
  depth: number;
  userId: string;
  /** The client that holds this grant. */
  clientId: string;
  /** The client of the user's consent that the tree hangs on. */
  rootClientId: string;
  agentName: string;
  purpose: string;
  scopes: string[];
  /** The resource indicator (RFC 8707) of the grant. */
  resource: string;
  expiresAt: Date;
  /** Set once by the end of the grant or of a grant above it. Null: live. */
  endedAt: Date | null;
  endReason: AgentEndReason | null;
  /** The id of the user or the client that ended the grant. Null: an end of core. */
  endedBy: string | null;
  /** The JWK thumbprint of the key that the grant binds to. Null: no binding. */
  dpopJkt: string | null;
  /** The units of the budget at the start. Null: no budget. */
  unitsTotal: number | null;
  /** The units that stay. Null: no budget. */
  unitsLeft: number | null;
  /** The most uses in one minute. Null: no cap. */
  perMinute: number | null;
  /** The count of the delegations of this grant. It never goes down. */
  children: number;
  /**
   * The last receipt number of the grant (plan 14b). 0: no receipt. The one update of a use
   * that writes a receipt moves it by 1, so the numbers have no gap.
   */
  seq: number;
  /**
   * Set once by the first use with `source: "untrusted"`, by a trip with `onTrip: "read-only"`,
   * or at the delegation from a tainted parent. Null: clean. A tainted grant refuses writes.
   */
  taintedAt: Date | null;
  /** The tool of the use that set the taint, `AGENT_CANARY_MARK` for a trip, or the parent's value. Null: clean. */
  taintedBy: string | null;
  /**
   * Null: no trip signal is owed (plan 14c, ruling A14). Else the time from which the sweep may
   * send the owed signal of a trip. A trip writes it before its action and clears it after its
   * last signal step.
   */
  tripDueAt: Date | null;
  /** The facts of the owed trip. Null with `tripDueAt` null. */
  tripOwed: TripOwed | null;
}

/**
 * The facts of one owed trip signal (plan 14c, contract section 3.2). `at`: the ISO time of the
 * trip. `action`: the `onTrip` that the trip applied, so a resend applies the same action and
 * not the one of the config at the resend (ruling A21). The other keys are those of the trip.
 * `use` has the keys of `ReceiptDraft` (engine/agent-receipts.ts), so this file imports no
 * engine file; a test holds the two types equal.
 */
export type TripOwed =
  | {
      at: string;
      action: CanaryTripAction;
      via: "credential";
      reader: CanaryReader;
      shape: CanaryShape;
      canaryId: string;
    }
  | {
      at: string;
      action: CanaryTripAction;
      via: "tool";
      reader: "use";
      use: Pick<
        AgentReceiptRow,
        | "tool"
        | "effect"
        | "source"
        | "units"
        | "detailsHash"
        | "summary"
        | "decision"
        | "reason"
        | "approvalId"
      >;
    };

/**
 * One approval of one agent action (plan 14c, contract section 3.1, spec 6.8). The action is
 * the grant, the tool, and the hash of `details` (ruling A3). A row past `expiresAt` is expired
 * by the read: no writer sets a state "expired" (ruling A9).
 */
export interface AgentApprovalRow extends BaseRow {
  grantId: string;
  /** The approver: the user of the grant (ruling A18). */
  userId: string;
  /** The client that holds the grant. */
  clientId: string;
  tool: string;
  summary: string | null;
  /** SHA-256 hex of the canonical JSON of `details`. Never null (ruling A4). */
  detailsHash: string;
  state: ApprovalState;
  /** The creation time plus `agents.approval.ttlMinutes` (ruling A9). */
  expiresAt: Date;
  /** The time of `approved` or `denied`. Null: not decided. */
  decidedAt: Date | null;
  /** Null: no notice is owed. Else the time from which a poll may send it again (ruling A13). */
  notifyDueAt: Date | null;
}

/**
 * One receipt of an agent tool call that core decided (plan 14b, spec 6.9). Core never
 * updates a receipt row. A receipt can outlive its grant row, so the read authorizes by
 * `userId` (ruling C4).
 */
export interface AgentReceiptRow extends BaseRow {
  grantId: string;
  /** From 1, unique with `grantId`: the `seq` of the grant after the use. */
  seq: number;
  rootId: string;
  userId: string;
  /** The client that holds the grant. */
  clientId: string;
  /** The agent names from the root to this grant. */
  actors: string[];
  /** The tool name, or `AGENT_CANARY_MARK` for a trip of a credential. */
  tool: string;
  /** Null for a trip of a credential. */
  effect: UseEffect | null;
  /** Null for a trip of a credential. */
  source: UseSource | null;
  /** 0 for a deny and a trip. */
  units: number;
  /** SHA-256 hex of the canonical JSON of `details`. Null: no `details`. */
  detailsHash: string | null;
  summary: string | null;
  decision: ReceiptDecision;
  /** The deny reason, the action of a trip, or null for an allow. */
  reason: UseDenyReason | CanaryTripAction | null;
  /** Always null in plan 14b (ruling C11). Plan 14c writes it. */
  approvalId: string | null;
}

/**
 * One receipt as the receipt read answers it, and as the hash of a signed head reads it
 * (plan 14b, Tasks 1, 8, and 10). No `userId`, and `createdAt` as ISO text.
 */
export type AgentReceiptJson = Omit<AgentReceiptRow, "userId" | "createdAt" | "updatedAt"> & {
  createdAt: string;
};

/**
 * One canary of an agent grant (plan 14b, spec 6.6, ruling C14). Core keeps the SHA-256 of
 * the value, never the value. It lives as long as its grant row.
 */
export interface AgentCanaryRow extends BaseRow {
  grantId: string;
  userId: string;
  /** SHA-256 hex of the value. Unique. */
  valueHash: string;
  shape: CanaryShape;
  /** The first trip. A later trip does not change it. Null: no trip. */
  trippedAt: Date | null;
}

/**
 * One device grant (plan 12e, RFC 8628). The table holds the hashes of the
 * device code and the user code, never the codes.
 */
export interface OAuthDeviceRow extends BaseRow {
  /** SHA-256 hex of the device code. */
  deviceCodeHash: string;
  /** The keyed hash of the user code under the secret of `secretVersion`. */
  userCodeHash: string;
  /** The version of the app secret that keys `userCodeHash` (spec 22). */
  secretVersion: number;
  clientId: string;
  scopes: string[];
  /** The resource indicator (RFC 8707) of the grant. */
  resource: string;
  status: DeviceStatus;
  /** The user that decided. Null while the grant is pending. */
  userId: string | null;
  /** The session of the decision. Null while the grant is pending. */
  sessionId: string | null;
  /** The poll interval in seconds. A poll that comes too early adds 5 (RFC 8628 section 3.5). */
  interval: number;
  lastPolledAt: Date | null;
  /** The JWK thumbprint of the DPoP key of the device request. Null: no binding. */
  dpopJkt: string | null;
  expiresAt: Date;
}

/** One pairwise subject (plan 12e, OIDC Core 8): a random subject per user and sector. */
export interface OAuthSubjectRow extends BaseRow {
  userId: string;
  /** The host of the client's redirect URI. */
  sector: string;
  subject: string;
}

/** One link of a session to a client that got tokens in it (plan 12e). The logout of the session reaches the client. */
export interface OAuthSessionClientRow extends BaseRow {
  sessionId: string;
  clientId: string;
  userId: string;
  /**
   * The `sid` that the ID tokens of this link carry (ruling 57 of plan 12e).
   * The logout token sends it back, so a new secret version never changes it.
   */
  sid: string;
  /**
   * The issuer of the ID tokens of this link: the entry of a `baseURL` list
   * where the client got them (plan 12i Task 18). The logout token names it.
   * Null for a link of a core before this field.
   */
  issuer: string | null;
}

/** One back-channel logout to deliver (plan 12e): the outbox. The sweep retries a failed delivery. */
export interface OAuthLogoutRow extends BaseRow {
  clientId: string;
  userId: string;
  sessionId: string;
  /** The `sid` of the link that this row replaced: the logout token carries it. */
  sid: string;
  attempts: number;
  nextAttemptAt: Date;
  /** The `issuer` of the link that this row replaced (plan 12i Task 18). Null: the primary. */
  issuer: string | null;
}

/** The acts that write an operator audit row (plan 12f, spec 26 item 8). */
export type OperatorAction =
  | "ban"
  | "unban"
  | "platform_role_grant"
  | "platform_role_revoke"
  | "second_factor_disable"
  | "sessions_end_user"
  | "sessions_end_all"
  | "impersonation_start"
  | "impersonation_stop"
  | "create_admin"
  | "user_create"
  | "user_update"
  | "user_delete"
  | (typeof SSO_AUDIT_ACTIONS)[number]
  | (typeof ORGANIZATION_AUDIT_ACTIONS)[number];

/** The audit actions of plan 12d (spec 30 item 22). 12f's `OperatorAction` is their union with its own. */
export const SSO_AUDIT_ACTIONS = [
  "sso_connection_create",
  "sso_connection_update",
  "sso_connection_delete",
  "sso_domain_add",
  "sso_domain_verify",
  "sso_domain_update",
  "sso_domain_delete",
  "sso_domain_lost",
  "sso_enforce_off",
  "scim_token_create",
  "scim_token_revoke",
  "scim_user_create",
  "scim_user_update",
  "scim_user_deactivate",
  "scim_user_delete",
  "scim_group_create",
  "scim_group_update",
  "scim_group_delete",
  // Plan 13a: the setup link and the test run.
  "sso_setup_link_create",
  "sso_setup_link_open",
  "sso_setup_link_revoke",
  "sso_setup_link_activate",
  "sso_test_run",
  // Plan 13b (owner decision 1): the IT admin handed the drafts back to the owners.
  "sso_setup_link_ready",
] as const;

/**
 * The audit actions of the acts of an organization on its members, invitations, tokens, and
 * roles (plan 13b, spec 6.6 item 3). Each row of these acts names its organization.
 */
export const ORGANIZATION_AUDIT_ACTIONS = [
  "organization_member_add",
  "organization_member_remove",
  "organization_member_role_change",
  "organization_invitation_create",
  "organization_invitation_accept",
  "organization_invitation_revoke",
  "organization_token_create",
  "organization_token_revoke",
  "organization_role_create",
  "organization_role_update",
  "organization_role_delete",
] as const;

/**
 * The actions that the organization audit shows to an owner (plan 13b). The operator acts on a
 * user are not in it: a ban or an impersonation stays in the operator audit only.
 */
export const ORGANIZATION_VISIBLE_ACTIONS = [
  ...SSO_AUDIT_ACTIONS,
  ...ORGANIZATION_AUDIT_ACTIONS,
] as const;

/**
 * The actor kinds of an audit row (plan 12f; `scim` is plan 12d). The row
 * type and the audit contract read this one list.
 */
export const AUDIT_ACTOR_KINDS = ["secret", "user", "app", "scim"] as const;

/** One operator act (plan 12f). Append-only: core has no update and no delete of it. */
export interface OperatorAuditRow extends BaseRow {
  /** `scim`: a SCIM token of plan 12d, and `actorId` holds the token's name. */
  actorKind: (typeof AUDIT_ACTOR_KINDS)[number];
  /** The secret's name, the user id, or the app's name. Never the secret. */
  actorId: string;
  action: OperatorAction;
  /** Null for `sessions_end_all` only. Not `userId`, so the account delete keeps the row. */
  targetUserId: string | null;
  reason: string;
  data: Record<string, unknown> | null;
  ip: string | null;
  userAgent: string | null;
  /**
   * The organization of the act (plan 13b). Null: an operator act on a user, or a row from
   * before schema version 18. No migration fills it.
   */
  organizationId: string | null;
}

/** A role that one organization stored (plan 12k). */
export interface OrganizationRoleRow extends BaseRow {
  organizationId: string;
  name: string;
  rank: number;
  /** Any JSON: a stored row can hold any value, so each read parses it. */
  permissions: unknown;
}

/** A named group of members of one organization (plan 12k). */
export interface TeamRow extends BaseRow {
  organizationId: string;
  name: string;
}

/** One member of one team (plan 12k). */
export interface TeamMemberRow extends BaseRow {
  teamId: string;
  organizationId: string;
  userId: string;
}

/** A token that an organization owns (plan 12k). */
export interface OrganizationTokenRow extends BaseRow {
  organizationId: string;
  /** The member who created the token. Not `userId`: the token outlives the person. */
  createdById: string;
  /** 1 to 80 UTF-16 code units, no control character. */
  name: string;
  /** SHA-256 hex of the clear token. The clear token is never stored. */
  tokenHash: string;
  /** The characters after the prefix, so a list tells the tokens apart. */
  hint: string;
  permissions: Record<string, string[]>;
  metadata: Record<string, unknown> | null;
  expiresAt: Date | null;
  lastUsedAt: Date | null;
  rateLimitSeconds: number | null;
  rateLimitMax: number | null;
  remaining: number | null;
  refillAmount: number | null;
  refillSeconds: number | null;
  lastRefillAt: Date | null;
  retiredAt: Date | null;
}

/**
 * One key of another system that a move wrote into a core token (plan 12k).
 * The move writes it in the transaction of the token, and a later run skips
 * each recorded key. So a revoke of a moved token stays a revoke.
 */
export interface MovedTokenRow extends BaseRow {
  /** The system and table of the key, such as `better-auth:apikey`. */
  source: string;
  /** The key's id in that table. */
  sourceId: string;
  /** The id of the core token that the key became. The row stays after a revoke of that token. */
  tokenId: string;
}

/** The second-factor values of an IdP that pass the gate of plan 12c (owner decision 3 of plan 12d). */
export interface SsoMfaList {
  amr?: string[];
  acr?: string[];
  authnContext?: string[];
}

/** One OIDC or SAML connection of one organization to its IdP (plan 12d). */
export interface SsoConnectionRow extends BaseRow {
  organizationId: string;
  kind: "oidc" | "saml";
  label: string;
  enabled: boolean;
  /** True: the first sign-in of a person with no member row adds one. */
  jit: boolean;
  defaultRole: string;
  /** The issuer, the endpoints, or the IdP metadata, by kind. Never a secret. */
  config: Record<string, unknown>;
  /** The OIDC client secret, sealed with the keyring. Never the clear secret. */
  clientSecret: string | null;
  /** The keyring version that seals `clientSecret` (plan 12b, spec 22). */
  secretVersion: number;
  mfa: SsoMfaList | null;
  /** The SCIM group name to role map (design 9.4). Null: no map. */
  scimRoles: Record<string, string> | null;
  /**
   * True: a setup link made the row and no owner activated it (plan 13a). A
   * draft signs no user in. The default false lives in migration 0017 only.
   */
  draft: boolean;
  /** One more for each change of a draft. A test run binds to it. The default 1 lives in migration 0017 only. */
  version: number;
  /** The setup link that made the row. Null: an act of the manager or the app. */
  setupLinkId: string | null;
  /**
   * The latest `notAfter` of the SAML certificates (plan 13b, owner decision 8): during a
   * rollover the new certificate keeps sign-in working. Null: OIDC, or no certificate.
   */
  certificateEndsAt: Date | null;
  /** The last expiry stage that sent a notice: 30, 7, or 1 days (plan 13b). Null: none yet. */
  expiryStage: number | null;
  /** The time of the next expiry notice (plan 13b). Null: no notice is due. The sweep reads it. */
  expiryNoticeAt: Date | null;
  /** The last sign-in through the connection that passed (plan 13b). */
  lastSuccessAt: Date | null;
  /** The last sign-in through the connection that failed (plan 13b). */
  lastFailureAt: Date | null;
  /** The step of the last failure (plan 13b). A step name, never a message of the IdP. */
  lastFailureStep: string | null;
}

/** One email domain that one organization claims by a DNS proof (plan 12d). */
export interface SsoDomainRow extends BaseRow {
  organizationId: string;
  domain: string;
  /** The value of the TXT record that proves the claim. */
  challenge: string;
  /** The domain while the proof holds, else null. Unique: one organization per claimed domain. */
  claimedDomain: string | null;
  connectionId: string | null;
  /** True: only SSO signs in an address of this domain (owner decision 2). */
  enforce: boolean;
  includeSubdomains: boolean;
  verifiedAt: Date | null;
  checkedAt: Date | null;
  /** The count of failed rechecks in a row. */
  failures: number;
  /** The first failed recheck of the row of failures, so the loss rule reads the span. */
  firstFailureAt: Date | null;
  expiresAt: Date | null;
  /** The setup link that added the domain (plan 13a). Null: an act of the manager or the app. */
  setupLinkId: string | null;
}

/** The scopes of a SCIM token (plan 12d). */
export type ScimScope =
  | "scim.users.read"
  | "scim.users.write"
  | "scim.groups.read"
  | "scim.groups.write";

/** One SCIM bearer token of one organization (plan 12d). */
export interface ScimTokenRow extends BaseRow {
  organizationId: string;
  name: string;
  /** SHA-256 hex of the clear token. The clear token is never stored. */
  tokenHash: string;
  /** The characters after the prefix, so a list tells the tokens apart. */
  hint: string;
  scopes: ScimScope[];
  expiresAt: Date | null;
  lastUsedAt: Date | null;
  /**
   * True: a setup link made the token and no owner activated it (plan 13a).
   * A pending token authenticates no request. The default false lives in
   * migration 0017 only.
   */
  pending: boolean;
  /** The setup link that made the token. Null: an act of the manager or the app. */
  setupLinkId: string | null;
  /** The last expiry stage that sent a notice: 30, 7, or 1 days (plan 13b). Null: none yet. */
  expiryStage: number | null;
  /** The time of the next expiry notice (plan 13b). Null: no notice is due. The sweep reads it. */
  expiryNoticeAt: Date | null;
}

/** The SCIM view of one user in one organization (plan 12d, RFC 7643 4.1). */
export interface ScimUserRow extends BaseRow {
  organizationId: string;
  userId: string;
  userName: string;
  /** The lower case of `userName`: RFC 7643 makes userName unique without case. */
  userNameKey: string;
  externalId: string | null;
  active: boolean;
  displayName: string | null;
  /** The other attributes of the SCIM resource. */
  data: Record<string, unknown>;
  /** The ETag version (RFC 7644 3.14). A write spends the version it read. */
  version: number;
}

/** One SCIM group of one organization (plan 12d, RFC 7643 4.2). */
export interface ScimGroupRow extends BaseRow {
  organizationId: string;
  displayName: string;
  /** The lower case of `displayName`. */
  displayNameKey: string;
  externalId: string | null;
  /** The 12k team that the group feeds. Null: no team. */
  teamId: string | null;
  /** The ETag version (RFC 7644 3.14). */
  version: number;
}

/** One member of one SCIM group (plan 12d). */
export interface ScimGroupMemberRow extends BaseRow {
  groupId: string;
  scimUserId: string;
}

/** The steps that a setup link can give to the IT admin (plan 13a, spec 6.1). */
export const SETUP_STEPS = ["domain", "connection", "directory"] as const;
export type SetupStep = (typeof SETUP_STEPS)[number];

/**
 * The longest life of a setup link, in hours: 7 days (spec 6.1). The config
 * check and the route contract read this one value.
 */
export const SETUP_TTL_HOURS_MAX = 168;

/** The outcomes of a test run (plan 13a, spec 6.4). */
export const TEST_RUN_OUTCOMES = ["passed", "failed", "pending"] as const;
export type TestRunOutcome = (typeof TEST_RUN_OUTCOMES)[number];

/**
 * One setup link of one organization (plan 13a, spec 6.1). The owner gives
 * the link to an IT admin, who makes draft rows through it.
 */
export interface SsoSetupLinkRow extends BaseRow {
  organizationId: string;
  /** SHA-256 hex of the clear `sl_` token. The clear token is never stored. */
  tokenHash: string;
  /** The characters after the prefix, so a list tells the links apart. */
  hint: string;
  steps: SetupStep[];
  kinds: ("oidc" | "saml")[];
  /** The name of the IT contact, 1 to 80 characters. */
  note: string;
  /** The user id or the app name of the maker. */
  createdBy: string;
  expiresAt: Date;
  revokedAt: Date | null;
  /**
   * The activation ended the link. The hand back does not: it sets `readyAt`, and the link
   * stays live until the owner activates or revokes it, or it expires.
   */
  endedAt: Date | null;
  openedAt: Date | null;
  /** The IT admin handed the drafts back to the owners. */
  readyAt: Date | null;
  /** The last expiry stage that sent a notice: 30, 7, or 1 days (plan 13b). Null: none yet. */
  expiryStage: number | null;
  /** The time of the next expiry notice (plan 13b). Null: no notice is due. The sweep reads it. */
  expiryNoticeAt: Date | null;
}

/** The rows whose end the sweep tells the owners of (plan 13b). */
export const EXPIRY_KINDS = ["saml_certificate", "scim_token", "setup_link"] as const;
export type ExpiryKind = (typeof EXPIRY_KINDS)[number];

/** The days before an end that each send one notice, the earliest first (plan 13b). */
export const EXPIRY_STAGES = [30, 7, 1] as const;
export type ExpiryStage = (typeof EXPIRY_STAGES)[number];

/**
 * One test sign-in against a draft connection (plan 13a, spec 6.4). It holds
 * no attribute value and no address.
 */
export interface SsoTestRunRow extends BaseRow {
  organizationId: string;
  connectionId: string;
  /** The setup link of the run. Null: a manager ran the test. */
  linkId: string | null;
  outcome: TestRunOutcome;
  /** The named step of a refusal. Null: no refusal. */
  step: string | null;
  /** The names of the attributes that came, never their values. */
  attributeNames: string[];
  /** True: a verified domain of the organization claims the address. */
  domainClaimed: boolean;
  /** The `version` of the draft that the run tested. */
  draftVersion: number;
}

/** One setup session of one setup link (plan 13a, spec 6.2). Cookie `__Host-tempo_setup`. */
export interface SsoSetupSessionRow extends BaseRow {
  linkId: string;
  organizationId: string;
  /** SHA-256 hex of the clear session token. The clear token is never stored. */
  tokenHash: string;
  lastSeenAt: Date;
  expiresAt: Date;
  endedAt: Date | null;
}

export interface Models {
  user: UserRow;
  identity: IdentityRow;
  session: SessionRow;
  verification: VerificationRow;
  passkey: PasskeyRow;
  organization: OrganizationRow;
  member: MemberRow;
  invitation: InvitationRow;
  password: PasswordRow;
  apiToken: ApiTokenRow;
  totp: TotpRow;
  trustedDevice: TrustedDeviceRow;
  jwk: JwkRow;
  oauthClient: OAuthClientRow;
  oauthConsent: OAuthConsentRow;
  oauthToken: OAuthTokenRow;
  oauthDevice: OAuthDeviceRow;
  oauthSubject: OAuthSubjectRow;
  oauthSessionClient: OAuthSessionClientRow;
  oauthLogout: OAuthLogoutRow;
  secondFactor: SecondFactorRow;
  operatorAudit: OperatorAuditRow;
  organizationRole: OrganizationRoleRow;
  team: TeamRow;
  teamMember: TeamMemberRow;
  organizationToken: OrganizationTokenRow;
  movedToken: MovedTokenRow;
  ssoConnection: SsoConnectionRow;
  ssoDomain: SsoDomainRow;
  scimToken: ScimTokenRow;
  scimUser: ScimUserRow;
  scimGroup: ScimGroupRow;
  scimGroupMember: ScimGroupMemberRow;
  ssoSetupLink: SsoSetupLinkRow;
  ssoTestRun: SsoTestRunRow;
  ssoSetupSession: SsoSetupSessionRow;
  agentGrant: AgentGrantRow;
  agentReceipt: AgentReceiptRow;
  agentCanary: AgentCanaryRow;
  agentApproval: AgentApprovalRow;
}

export type ModelName = keyof Models;

export type FieldType = "string" | "boolean" | "integer" | "date" | "json";

export interface FieldDef {
  type: FieldType;
  nullable?: boolean;
  /**
   * An integer that needs 64 bits: bigint on Postgres and MySQL. One source:
   * the Postgres column map read the field names before plan 12g.
   */
  int64?: true;
}

/**
 * The field list derives from the row interface. A field missing here, or one
 * the row does not have, fails the compile. This ties the two lists together.
 */
export interface ModelDef<M extends ModelName = ModelName> {
  fields: { [K in keyof Models[M] & string]: FieldDef };
  unique: readonly (readonly (keyof Models[M] & string)[])[];
  indexes: readonly (readonly (keyof Models[M] & string)[])[];
}

const base = {
  id: { type: "string" },
  createdAt: { type: "date" },
  updatedAt: { type: "date" },
} as const satisfies Record<string, FieldDef>;

/** The one source for model and field metadata. Adapters map this to SQL. */
export const schema: { [M in ModelName]: ModelDef<M> } = {
  user: {
    fields: {
      ...base,
      email: { type: "string", nullable: true },
      emailVerified: { type: "boolean" },
      name: { type: "string", nullable: true },
      image: { type: "string", nullable: true },
      bannedAt: { type: "date", nullable: true },
      banReason: { type: "string", nullable: true },
      banUntil: { type: "date", nullable: true },
      username: { type: "string", nullable: true },
      displayUsername: { type: "string", nullable: true },
      phone: { type: "string", nullable: true },
      isAnonymous: { type: "boolean" },
    },
    unique: [["email"], ["username"], ["phone"]],
    // The anonymous step of the sweep reads by flag and age, oldest first (ruling 25 H1).
    indexes: [["isAnonymous", "createdAt"]],
  },
  identity: {
    fields: {
      ...base,
      userId: { type: "string" },
      provider: { type: "string" },
      subject: { type: "string" },
      linkedAt: { type: "date" },
    },
    unique: [["provider", "subject"]],
    indexes: [["userId"]],
  },
  session: {
    fields: {
      ...base,
      userId: { type: "string" },
      tokenHash: { type: "string" },
      expiresAt: { type: "date" },
      lastSeenAt: { type: "date" },
      ip: { type: "string", nullable: true },
      userAgent: { type: "string", nullable: true },
      activeOrganizationId: { type: "string", nullable: true },
      freshAt: { type: "date", nullable: true },
      actorId: { type: "string", nullable: true },
      activeTeamId: { type: "string", nullable: true },
      // NOT NULL. The default false lives in migration 0016 only (plan 12p):
      // a field here has no default, and core writes every field on each insert.
      proved: { type: "boolean" },
      // Nullable with no fill (plan 16a): only the handoff redeem writes a label.
      client: { type: "string", nullable: true },
    },
    unique: [["tokenHash"]],
    indexes: [["userId"], ["activeOrganizationId"]],
  },
  verification: {
    fields: {
      ...base,
      purpose: { type: "string" },
      identifier: { type: "string" },
      valueHash: { type: "string" },
      expiresAt: { type: "date" },
      consumedAt: { type: "date", nullable: true },
      data: { type: "json", nullable: true },
      secretVersion: { type: "integer" },
    },
    unique: [["valueHash"]],
    indexes: [["purpose", "identifier"]],
  },
  passkey: {
    fields: {
      ...base,
      userId: { type: "string" },
      credentialId: { type: "string" },
      publicKey: { type: "string" },
      counter: { type: "integer", int64: true },
      transports: { type: "string", nullable: true },
      deviceType: { type: "string" },
      backedUp: { type: "boolean" },
      name: { type: "string", nullable: true },
      discoverable: { type: "boolean", nullable: true },
      prf: { type: "boolean" },
      largeBlob: { type: "boolean" },
    },
    unique: [["credentialId"]],
    indexes: [["userId"]],
  },
  organization: {
    fields: {
      ...base,
      slug: { type: "string" },
      name: { type: "string" },
      metadata: { type: "json", nullable: true },
    },
    unique: [["slug"]],
    indexes: [],
  },
  member: {
    fields: {
      ...base,
      organizationId: { type: "string" },
      userId: { type: "string" },
      role: { type: "string" },
    },
    unique: [["organizationId", "userId"]],
    indexes: [["userId"]],
  },
  invitation: {
    fields: {
      ...base,
      organizationId: { type: "string" },
      email: { type: "string" },
      role: { type: "string" },
      inviterId: { type: "string" },
      tokenHash: { type: "string" },
      expiresAt: { type: "date" },
      acceptedAt: { type: "date", nullable: true },
      teamIds: { type: "json", nullable: true },
    },
    unique: [["tokenHash"]],
    indexes: [["organizationId", "email"]],
  },
  // plan 8: one password per user. Not an identity row: the identity unique key is (provider, subject).
  password: {
    fields: {
      ...base,
      userId: { type: "string" },
      hash: { type: "string" },
    },
    unique: [["userId"]],
    indexes: [],
  },
  // plan 8b: one row per API token. The table holds the hash, never the token.
  apiToken: {
    fields: {
      ...base,
      userId: { type: "string" },
      name: { type: "string" },
      tokenHash: { type: "string" },
      hint: { type: "string" },
      expiresAt: { type: "date", nullable: true },
      lastUsedAt: { type: "date", nullable: true },
      organizationId: { type: "string", nullable: true },
      permissions: { type: "json", nullable: true },
      metadata: { type: "json", nullable: true },
      rateLimitSeconds: { type: "integer", nullable: true },
      rateLimitMax: { type: "integer", nullable: true },
      remaining: { type: "integer", nullable: true },
      refillAmount: { type: "integer", nullable: true },
      refillSeconds: { type: "integer", nullable: true },
      lastRefillAt: { type: "date", nullable: true },
      retiredAt: { type: "date", nullable: true },
    },
    unique: [["tokenHash"]],
    indexes: [["userId"]],
  },
  // plan 9f: one second factor per user. The table holds the sealed secret, never the secret.
  totp: {
    fields: {
      ...base,
      userId: { type: "string" },
      secret: { type: "string" },
      enabledAt: { type: "date", nullable: true },
      lastStep: { type: "integer", int64: true },
      backupCodes: { type: "json" },
      secretVersion: { type: "integer" },
    },
    unique: [["userId"]],
    indexes: [],
  },
  // plan 9f: one row per trusted device. The table holds the hash, never the token.
  trustedDevice: {
    fields: {
      ...base,
      userId: { type: "string" },
      tokenHash: { type: "string" },
      expiresAt: { type: "date" },
      lastSeenAt: { type: "date" },
    },
    unique: [["tokenHash"]],
    indexes: [["userId"]],
  },
  // plan 9g: the signing keys. The table holds the sealed private key, never the key.
  jwk: {
    fields: {
      ...base,
      publicJwk: { type: "json" },
      privateKey: { type: "string" },
      slot: { type: "string", nullable: true },
      retiredAt: { type: "date", nullable: true },
      secretVersion: { type: "integer" },
    },
    // One signing key. A retired key has slot null, and a null never conflicts.
    unique: [["slot"]],
    indexes: [],
  },
  // plan 9g: the OAuth clients, registered or read from a metadata document.
  oauthClient: {
    fields: {
      ...base,
      kind: { type: "string" },
      name: { type: "string", nullable: true },
      redirectUris: { type: "json" },
      lastSeenAt: { type: "date" },
      // A default makes each row of version 10 read as the public client it
      // was (plan 12e). The defaults live in migration 0011 only: a field
      // here has no default, and core writes every field on each insert.
      authMethod: { type: "string" },
      secretHash: { type: "string", nullable: true },
      secretExpiresAt: { type: "date", nullable: true },
      previousSecretHash: { type: "string", nullable: true },
      previousSecretUntil: { type: "date", nullable: true },
      jwks: { type: "json", nullable: true },
      jwksUri: { type: "string", nullable: true },
      grantTypes: { type: "json" },
      credentialsScopes: { type: "json" },
      introspect: { type: "boolean" },
      postLogoutRedirectUris: { type: "json" },
      backchannelLogoutUri: { type: "string", nullable: true },
      backchannelLogoutSessionRequired: { type: "boolean" },
      subjectType: { type: "string" },
      dpopBound: { type: "boolean" },
    },
    unique: [],
    indexes: [],
  },
  // plan 9g: one consent per user and client.
  oauthConsent: {
    fields: {
      ...base,
      userId: { type: "string" },
      clientId: { type: "string" },
      scopes: { type: "json" },
      // Plan 14a, ruling T17-R1. The time of the approval of the built-in delegate scope; null
      // for each row from before version 19. No read filters on it, so it has no index.
      delegateAt: { type: "date", nullable: true },
    },
    // clientId first: the sweep looks up the consents of one client, and the
    // authorize compares both fields, so the one index serves both.
    unique: [["clientId", "userId"]],
    // userId: the grants list reads the consents of one user (plan 9g final
    // fix wave, round 2). The unique key above starts with clientId, so it
    // cannot serve that read.
    indexes: [["userId"]],
  },
  // plan 9g: one row per refresh token. The table holds the hash, never the token.
  oauthToken: {
    fields: {
      ...base,
      tokenHash: { type: "string" },
      familyId: { type: "string" },
      userId: { type: "string" },
      clientId: { type: "string" },
      scopes: { type: "json" },
      resource: { type: "string" },
      expiresAt: { type: "date" },
      usedAt: { type: "date", nullable: true },
      parentId: { type: "string", nullable: true },
      dpopJkt: { type: "string", nullable: true },
      // Plan 14a. Null for a grant of a consent and for each row from before version 19.
      grantId: { type: "string", nullable: true },
    },
    unique: [["tokenHash"]],
    // clientId: the sweep looks up the refresh tokens of one client.
    // parentId: the reuse window finds the child of a spent row (plan 12e).
    // grantId: the end of a tree finds the refresh rows of each grant (plan 14a).
    indexes: [["userId"], ["familyId"], ["clientId"], ["parentId"], ["grantId"]],
  },
  // plan 12e: one row per device grant. The table holds the hashes, never the codes.
  oauthDevice: {
    fields: {
      ...base,
      deviceCodeHash: { type: "string" },
      userCodeHash: { type: "string" },
      secretVersion: { type: "integer" },
      clientId: { type: "string" },
      scopes: { type: "json" },
      resource: { type: "string" },
      status: { type: "string" },
      userId: { type: "string", nullable: true },
      sessionId: { type: "string", nullable: true },
      interval: { type: "integer" },
      lastPolledAt: { type: "date", nullable: true },
      dpopJkt: { type: "string", nullable: true },
      expiresAt: { type: "date" },
    },
    unique: [["deviceCodeHash"], ["userCodeHash"]],
    // expiresAt: the sweep deletes the grants past their expiry.
    indexes: [["expiresAt"]],
  },
  // plan 12e: one pairwise subject per user and sector.
  oauthSubject: {
    fields: {
      ...base,
      userId: { type: "string" },
      sector: { type: "string" },
      subject: { type: "string" },
    },
    // (sector, userId): the token endpoint reads the subject of one user.
    // subject: the userinfo and the logout read the user of one subject.
    unique: [["sector", "userId"], ["subject"]],
    // userId: a user delete removes the user's subjects.
    indexes: [["userId"]],
  },
  // plan 12e: the clients that got tokens in one session.
  oauthSessionClient: {
    fields: {
      ...base,
      sessionId: { type: "string" },
      clientId: { type: "string" },
      userId: { type: "string" },
      sid: { type: "string" },
      issuer: { type: "string", nullable: true },
    },
    unique: [["sessionId", "clientId"]],
    // userId: the end of a user's sessions reads the user's links.
    indexes: [["userId"]],
  },
  // plan 12e: the back-channel logouts to deliver.
  oauthLogout: {
    fields: {
      ...base,
      clientId: { type: "string" },
      userId: { type: "string" },
      sessionId: { type: "string" },
      sid: { type: "string" },
      attempts: { type: "integer" },
      nextAttemptAt: { type: "date" },
      issuer: { type: "string", nullable: true },
    },
    unique: [],
    // nextAttemptAt: the sweep reads the due rows. userId: a flow delivers the user's due rows.
    indexes: [["nextAttemptAt"], ["userId"]],
  },
  // plan 12c: one second factor per user, apart from its methods. The TOTP
  // secret stays in `totp`; the method list and the backup codes are here.
  secondFactor: {
    fields: {
      ...base,
      userId: { type: "string" },
      enabledAt: { type: "date" },
      methods: { type: "json" },
      backupCodes: { type: "json" },
      backupCodesVersion: { type: "integer" },
      secretVersion: { type: "integer" },
    },
    unique: [["userId"]],
    indexes: [],
  },
  // plan 12f: one row per operator act. Append-only. No userId field, so the
  // account delete and the D1 undo of a user create do not read it.
  operatorAudit: {
    fields: {
      ...base,
      actorKind: { type: "string" },
      actorId: { type: "string" },
      action: { type: "string" },
      targetUserId: { type: "string", nullable: true },
      reason: { type: "string" },
      data: { type: "json", nullable: true },
      ip: { type: "string", nullable: true },
      userAgent: { type: "string", nullable: true },
      // Plan 13b. Null for an operator act on a user and for each row from before version 18.
      organizationId: { type: "string", nullable: true },
    },
    unique: [],
    // targetUserId: the audit of one user. actorId: the acts of one operator. organizationId and
    // id: the audit of one organization (plan 13b); one index serves the filter and the order.
    indexes: [["targetUserId"], ["actorId"], ["organizationId", "id"]],
  },
  // A role that one organization stored (plan 12k). Never the owner rank; never a name of the config.
  organizationRole: {
    fields: {
      ...base,
      organizationId: { type: "string" },
      name: { type: "string" },
      rank: { type: "integer" },
      permissions: { type: "json" },
    },
    unique: [["organizationId", "name"]],
    indexes: [],
  },
  // A named group of members of one organization. A team has no role (owner decision 1 of 2026-10-14).
  team: {
    fields: {
      ...base,
      organizationId: { type: "string" },
      name: { type: "string" },
    },
    unique: [],
    indexes: [["organizationId"]],
  },
  // organizationId is a copy, so a member removal deletes the person's team rows in one statement.
  teamMember: {
    fields: {
      ...base,
      teamId: { type: "string" },
      organizationId: { type: "string" },
      userId: { type: "string" },
    },
    unique: [["teamId", "userId"]],
    indexes: [["userId"], ["organizationId", "userId"]],
  },
  // A token that an organization owns. No userId field: the account delete of plan 12a leaves it,
  // so a script outlives the person (owner decision 2 of 2026-10-14).
  organizationToken: {
    fields: {
      ...base,
      organizationId: { type: "string" },
      createdById: { type: "string" },
      name: { type: "string" },
      tokenHash: { type: "string" },
      hint: { type: "string" },
      permissions: { type: "json" },
      metadata: { type: "json", nullable: true },
      expiresAt: { type: "date", nullable: true },
      lastUsedAt: { type: "date", nullable: true },
      rateLimitSeconds: { type: "integer", nullable: true },
      rateLimitMax: { type: "integer", nullable: true },
      remaining: { type: "integer", nullable: true },
      refillAmount: { type: "integer", nullable: true },
      refillSeconds: { type: "integer", nullable: true },
      lastRefillAt: { type: "date", nullable: true },
      retiredAt: { type: "date", nullable: true },
    },
    unique: [["tokenHash"]],
    indexes: [["organizationId"]],
  },
  // A key of another system that a move made a core token (plan 12k Task 12 review, M2). No
  // userId field and no tie to the token row, so neither the account delete nor a revoke removes it.
  movedToken: {
    fields: {
      ...base,
      source: { type: "string" },
      sourceId: { type: "string" },
      tokenId: { type: "string" },
    },
    unique: [["source", "sourceId"]],
    indexes: [],
  },
  // An IdP connection of one organization (plan 12d). No userId field.
  ssoConnection: {
    fields: {
      ...base,
      organizationId: { type: "string" },
      kind: { type: "string" },
      label: { type: "string" },
      enabled: { type: "boolean" },
      jit: { type: "boolean" },
      defaultRole: { type: "string" },
      config: { type: "json" },
      clientSecret: { type: "string", nullable: true },
      secretVersion: { type: "integer" },
      mfa: { type: "json", nullable: true },
      scimRoles: { type: "json", nullable: true },
      // Plan 13a. NOT NULL; the defaults false and 1 live in migration 0017 only: a field here
      // has no default, and core writes every field on each insert.
      draft: { type: "boolean" },
      version: { type: "integer" },
      setupLinkId: { type: "string", nullable: true },
      // Plan 13b: the expiry notice and the status of the last sign-in.
      certificateEndsAt: { type: "date", nullable: true },
      expiryStage: { type: "integer", nullable: true },
      expiryNoticeAt: { type: "date", nullable: true },
      lastSuccessAt: { type: "date", nullable: true },
      lastFailureAt: { type: "date", nullable: true },
      lastFailureStep: { type: "string", nullable: true },
    },
    unique: [],
    // expiryNoticeAt: the sweep reads the rows whose notice is due (plan 13b).
    indexes: [["organizationId"], ["expiryNoticeAt"]],
  },
  // A claimed email domain (plan 12d). The unique key on claimedDomain gives a domain to one
  // organization; a null claimedDomain is no claim, so many rows can hold it.
  ssoDomain: {
    fields: {
      ...base,
      organizationId: { type: "string" },
      domain: { type: "string" },
      challenge: { type: "string" },
      claimedDomain: { type: "string", nullable: true },
      connectionId: { type: "string", nullable: true },
      enforce: { type: "boolean" },
      includeSubdomains: { type: "boolean" },
      verifiedAt: { type: "date", nullable: true },
      checkedAt: { type: "date", nullable: true },
      failures: { type: "integer" },
      firstFailureAt: { type: "date", nullable: true },
      expiresAt: { type: "date", nullable: true },
      setupLinkId: { type: "string", nullable: true },
    },
    unique: [["organizationId", "domain"], ["claimedDomain"]],
    indexes: [["connectionId"]],
  },
  // A SCIM token of one organization (plan 12d). No userId field: a directory owns it, not a person.
  scimToken: {
    fields: {
      ...base,
      organizationId: { type: "string" },
      name: { type: "string" },
      tokenHash: { type: "string" },
      hint: { type: "string" },
      scopes: { type: "json" },
      expiresAt: { type: "date", nullable: true },
      lastUsedAt: { type: "date", nullable: true },
      // Plan 13a. NOT NULL; the default false lives in migration 0017 only.
      pending: { type: "boolean" },
      setupLinkId: { type: "string", nullable: true },
      // Plan 13b: the expiry notice.
      expiryStage: { type: "integer", nullable: true },
      expiryNoticeAt: { type: "date", nullable: true },
    },
    unique: [["tokenHash"]],
    // expiryNoticeAt: the sweep reads the rows whose notice is due (plan 13b).
    indexes: [["organizationId"], ["expiryNoticeAt"]],
  },
  // The SCIM view of one user (plan 12d). Its userId field makes it a user child model, so the
  // account delete removes it.
  scimUser: {
    fields: {
      ...base,
      organizationId: { type: "string" },
      userId: { type: "string" },
      userName: { type: "string" },
      userNameKey: { type: "string" },
      externalId: { type: "string", nullable: true },
      active: { type: "boolean" },
      displayName: { type: "string", nullable: true },
      data: { type: "json" },
      version: { type: "integer" },
    },
    unique: [
      ["organizationId", "userId"],
      ["organizationId", "userNameKey"],
    ],
    indexes: [["organizationId", "externalId"]],
  },
  // A SCIM group of one organization (plan 12d). The role map of the connection is the one
  // source of a group's role, so the group has no role field.
  scimGroup: {
    fields: {
      ...base,
      organizationId: { type: "string" },
      displayName: { type: "string" },
      displayNameKey: { type: "string" },
      externalId: { type: "string", nullable: true },
      teamId: { type: "string", nullable: true },
      version: { type: "integer" },
    },
    unique: [["organizationId", "displayNameKey"]],
    indexes: [["organizationId", "externalId"]],
  },
  // One member of a SCIM group (plan 12d). It names scimUserId, not userId, so it is no user
  // child model.
  scimGroupMember: {
    fields: {
      ...base,
      groupId: { type: "string" },
      scimUserId: { type: "string" },
    },
    unique: [["groupId", "scimUserId"]],
    indexes: [["scimUserId"]],
  },
  // A setup link of one organization (plan 13a). No userId field: `createdBy` can name the app.
  ssoSetupLink: {
    fields: {
      ...base,
      organizationId: { type: "string" },
      tokenHash: { type: "string" },
      hint: { type: "string" },
      steps: { type: "json" },
      kinds: { type: "json" },
      note: { type: "string" },
      createdBy: { type: "string" },
      expiresAt: { type: "date" },
      revokedAt: { type: "date", nullable: true },
      endedAt: { type: "date", nullable: true },
      openedAt: { type: "date", nullable: true },
      readyAt: { type: "date", nullable: true },
      // Plan 13b: the expiry notice.
      expiryStage: { type: "integer", nullable: true },
      expiryNoticeAt: { type: "date", nullable: true },
    },
    unique: [["tokenHash"]],
    // expiryNoticeAt: the sweep reads the rows whose notice is due (plan 13b).
    indexes: [["organizationId"], ["expiryNoticeAt"]],
  },
  // One test sign-in against a draft connection (plan 13a). No value and no address of the user.
  ssoTestRun: {
    fields: {
      ...base,
      organizationId: { type: "string" },
      connectionId: { type: "string" },
      linkId: { type: "string", nullable: true },
      outcome: { type: "string" },
      step: { type: "string", nullable: true },
      attributeNames: { type: "json" },
      domainClaimed: { type: "boolean" },
      draftVersion: { type: "integer" },
    },
    unique: [],
    indexes: [["connectionId"]],
  },
  // One setup session of one setup link (plan 13a). No userId field: the IT admin has no account.
  ssoSetupSession: {
    fields: {
      ...base,
      linkId: { type: "string" },
      organizationId: { type: "string" },
      tokenHash: { type: "string" },
      lastSeenAt: { type: "date" },
      expiresAt: { type: "date" },
      endedAt: { type: "date", nullable: true },
    },
    unique: [["tokenHash"]],
    indexes: [["linkId"]],
  },
  // One agent grant (plan 14a). Its userId field makes it a user child model, so the account
  // delete removes it. No field has a default: core writes every field on each insert.
  agentGrant: {
    fields: {
      ...base,
      rootId: { type: "string" },
      parentId: { type: "string", nullable: true },
      path: { type: "string" },
      depth: { type: "integer" },
      userId: { type: "string" },
      clientId: { type: "string" },
      rootClientId: { type: "string" },
      agentName: { type: "string" },
      purpose: { type: "string" },
      scopes: { type: "json" },
      resource: { type: "string" },
      expiresAt: { type: "date" },
      endedAt: { type: "date", nullable: true },
      endReason: { type: "string", nullable: true },
      endedBy: { type: "string", nullable: true },
      dpopJkt: { type: "string", nullable: true },
      unitsTotal: { type: "integer", nullable: true },
      unitsLeft: { type: "integer", nullable: true },
      perMinute: { type: "integer", nullable: true },
      children: { type: "integer" },
      // Schema version 21 (plan 14b): the receipt number and the taint. The migration fills
      // seq 0 and leaves the taint null. No index: each read of them reads the row by id.
      seq: { type: "integer" },
      taintedAt: { type: "date", nullable: true },
      taintedBy: { type: "string", nullable: true },
      // Schema version 22 (plan 14c): the owed signal of a trip (ruling A14). The migration
      // fills null.
      tripDueAt: { type: "date", nullable: true },
      tripOwed: { type: "json", nullable: true },
    },
    // One path per grant: the path is the key of a subtree.
    unique: [["path"]],
    // rootId: each end of a subtree, because startsWith on path uses no index. parentId: the
    // children of one grant. userId, rootClientId, depth, expiresAt: the live root count of the
    // delegation (ruling T15-R4). A root has depth 1, and the range on expiresAt comes last, so
    // the read takes only the roots that are not expired. Its prefix serves a read by userId, and
    // by userId and rootClientId. The name is 61 bytes, under the 63 of Postgres and the 64 of
    // MySQL. userId and id: the tree view of a user, newest first (ruling T11-R2). An id is ag_
    // and a ULID, so id order is time order, and the index gives it with no sort step. The
    // primary key is id alone, so it cannot give that order inside the rows of one user.
    // clientId and userId: the held read of a consent revoke of one user and one client (ruling
    // F-R4). It reads the rows that the client holds for that user only, not each row of the
    // client. Its prefix serves each read by clientId alone: the client delete, the idle client
    // sweep, and the refresh of a client document. rootClientId alone: the client delete, a
    // fixed end of the grants of a client, and the idle client sweep. These reads have no
    // userId, so the indexes that start with userId cannot serve them (ruling T10-R2).
    // expiresAt: the sweep. tripDueAt: the sweep step of the owed trip signals reads the rows
    // whose due time is past (plan 14c).
    indexes: [
      ["rootId"],
      ["parentId"],
      ["userId", "rootClientId", "depth", "expiresAt"],
      ["userId", "id"],
      ["clientId", "userId"],
      ["rootClientId"],
      ["expiresAt"],
      ["tripDueAt"],
    ],
  },
  // One receipt of an agent tool call (plan 14b). Its userId field makes it a user child
  // model. The account delete keeps it, and the sweep removes it (ruling C2).
  agentReceipt: {
    fields: {
      ...base,
      grantId: { type: "string" },
      seq: { type: "integer" },
      rootId: { type: "string" },
      userId: { type: "string" },
      clientId: { type: "string" },
      actors: { type: "json" },
      tool: { type: "string" },
      effect: { type: "string", nullable: true },
      source: { type: "string", nullable: true },
      units: { type: "integer" },
      detailsHash: { type: "string", nullable: true },
      summary: { type: "string", nullable: true },
      decision: { type: "string" },
      reason: { type: "string", nullable: true },
      approvalId: { type: "string", nullable: true },
    },
    // grantId and seq: the numbers of one grant have no gap and no twin. The key also serves
    // the receipt read of one grant in seq order.
    unique: [["grantId", "seq"]],
    // userId and id: the sweep of a gone user (ruling C15). createdAt: the retention sweep.
    indexes: [["userId", "id"], ["createdAt"]],
  },
  // One canary of an agent grant (plan 14b, ruling C14). Its userId field makes it a user
  // child model. The account delete keeps it, and the sweep removes it.
  agentCanary: {
    fields: {
      ...base,
      grantId: { type: "string" },
      userId: { type: "string" },
      valueHash: { type: "string" },
      shape: { type: "string" },
      trippedAt: { type: "date", nullable: true },
    },
    // valueHash: the lookup of a failed credential.
    unique: [["valueHash"]],
    // grantId: the count of the mint and the delete with the grant rows. userId: the sweep of
    // a gone user.
    indexes: [["grantId"], ["userId"]],
  },
  // One approval of an agent action (plan 14c). Its userId field makes it a user child model.
  // The account delete keeps it, and the sweep removes it (ruling A18).
  agentApproval: {
    fields: {
      ...base,
      grantId: { type: "string" },
      userId: { type: "string" },
      clientId: { type: "string" },
      tool: { type: "string" },
      summary: { type: "string", nullable: true },
      detailsHash: { type: "string" },
      state: { type: "string" },
      expiresAt: { type: "date" },
      decidedAt: { type: "date", nullable: true },
      notifyDueAt: { type: "date", nullable: true },
    },
    // Two asks in a race can make two rows of one action (ruling A23), so no unique key.
    unique: [],
    // Ruling A22: each read of live rows has expiresAt after now in its where, so the end time
    // bounds the read to the rows of the last ttlMinutes. grantId and expiresAt: the live rows
    // of one grant (the action read and the count of ruling A11 (1)). userId and expiresAt: the
    // tree view and the deletes by user. The read by the id of a retry uses the primary key.
    indexes: [
      ["grantId", "expiresAt"],
      ["userId", "expiresAt"],
    ],
  },
};
