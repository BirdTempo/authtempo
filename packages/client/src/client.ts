import type {
  AgentApprovalNode,
  AgentGrantNode,
  AgentReceiptJson,
  ApiTokenSummary,
  AuthenticationResponseJSON,
  ConnectionFields,
  IdentityEntry,
  InvitationSummary,
  LastMethod,
  MemberSummary,
  OAuthGrantSummary,
  OrganizationSummary,
  OrganizationTokenSummary,
  PasskeyHint,
  PasskeySignInExtensions,
  PasskeySummary,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  PublicSession,
  PublicUser,
  ScimScope,
  ScimTokenSummary,
  SessionSummary,
  SsoConnectionSummary,
  SsoDomainSummary,
  TeamMemberSummary,
  TeamSummary,
} from "@authtempo/core";
import { ERRORS, type ErrorCode, type OAuthErrorCode } from "@authtempo/core/errors";
import type { AnswerOf, BodyOf, QueryOf } from "@authtempo/core/openapi";
import {
  DEFAULT_LAST_METHOD_COOKIE,
  isLastMethod,
  PARAM_SEGMENT_RE,
  PROVIDER_NAME_RE,
  type RouteMethod,
} from "@authtempo/core/routes";
import { type ClientOperation, callOf, selected } from "./calls.js";
import { readRedirectError } from "./redirect-error.js";
import { type ClientFailure, type ClientResult, fail, ok } from "./result.js";
import {
  createSessionStore,
  SESSION_CHANNEL,
  type SessionState,
  type SessionStore,
} from "./store.js";
import { createRawTransport, type Query, routeURL, type TransportOptions } from "./transport.js";
import {
  type BrowserWebAuthn,
  base64UrlEncode,
  browserWebAuthn,
  type CeremonyOptions,
  type PasskeyExtensionResults,
  signalPasskeys,
  splitExtensionResults,
  supportsAutofill,
  WebAuthnCancelled,
} from "./webauthn.js";

export type PasskeySummaryJSON = Omit<PasskeySummary, "createdAt"> & { createdAt: string };

/**
 * The session answer of every route but `GET /session` (plan 11g): a
 * sign-in, the refresh, and the active organization answer the user and the
 * session. None carries `needsRefresh`; only the read does.
 */
type PublicSessionJSON = Omit<PublicSession, "needsRefresh">;
/**
 * The method of a sign-in (plan 12i Task 12): `via` of each sign-in answer
 * while the server has `lastMethod` on. A browser also gets it in a cookie;
 * a bearer app keeps it itself. A reset and the handoff carry none.
 */
type Via = { via?: LastMethod };
/** The answer of a sign-in that opens a session and answers its bearer token. */
type SignInJSON = { token: string } & PublicSessionJSON & Via;
/**
 * The sign-up proof of each sign-up answer (plan 12q). A browser also gets
 * it in an HttpOnly cookie. A bearer app keeps it and passes it to
 * `verifyCode` and `resendVerification`: a confirm without it deletes the
 * sign-up's password.
 */
type SignUpProof = { signUpProof: string };
/**
 * `passwordKept` of a sign-up confirm (plan 12q). False when the confirm
 * had no sign-up proof, so the password went. The app then asks for a first
 * password through `password.change` with no `currentPassword`.
 */
type PasswordKept = { passwordKept: boolean };

/**
 * The identifier of a password sign-in (plan 12i Task 3): exactly one of
 * an address, a username, or a phone number in E.164 form.
 */
export type PasswordIdentifier =
  | { email: string; username?: undefined; phone?: undefined }
  | { username: string; email?: undefined; phone?: undefined }
  | { phone: string; email?: undefined; username?: undefined };

/**
 * The nonce of the ID-token route (plan 12i Task 10, ruling 37). Give
 * `providerNonce` to Google or Apple, and send `nonce` with the token.
 * Neither goes in a URL or a log line.
 */
export interface IdTokenNonceJSON {
  nonce: string;
  providerNonce: string;
  expiresAt: string;
}

/** One session of this browser (plan 12i Task 11). It holds no token. */
export interface BrowserSessionJSON {
  sessionId: string;
  active: boolean;
  user: {
    id: string;
    name: string | null;
    email: string | null;
    username: string | null;
    image: string | null;
  };
}

/**
 * The app payload of a social sign-in or link (plan 12i Task 19): a JSON
 * object. The client sends it as the base64url of its UTF-8 JSON. It needs
 * the server's `social.stateData`. It is never a secret: it rides in the
 * start URL, and the person's browser sends it.
 */
export type SocialStateData = Record<string, unknown>;

export type OrganizationJSON = Omit<OrganizationSummary, "createdAt"> & { createdAt: string };
export type MemberJSON = Omit<MemberSummary, "createdAt"> & { createdAt: string };
/** One stored role of an organization (plan 12k), as `RoleSummary` answers it on the wire. */
export interface RoleJSON {
  id: string;
  name: string;
  rank: number;
  permissions: Record<string, string[]>;
  createdAt: string;
  updatedAt: string;
}
/** One team of an organization (plan 12k), as `TeamSummary` answers it on the wire. */
export type TeamJSON = Omit<TeamSummary, "createdAt" | "updatedAt"> & {
  createdAt: string;
  updatedAt: string;
};
/** One member of a team (plan 12k), as `TeamMemberSummary` answers it on the wire. */
export type TeamMemberJSON = Omit<TeamMemberSummary, "createdAt"> & { createdAt: string };
export type InvitationJSON = Omit<InvitationSummary, "expiresAt" | "createdAt"> & {
  expiresAt: string;
  createdAt: string;
};
export type ApiTokenSummaryJSON = Omit<
  ApiTokenSummary,
  "expiresAt" | "lastUsedAt" | "createdAt" | "permissions"
> & {
  expiresAt: string | null;
  lastUsedAt: string | null;
  createdAt: string;
  /** The token's set as JSON holds it (plan 12k). Null: the rights of its user. */
  permissions: Record<string, string[]> | null;
};

/** One token of an organization as JSON holds it (plan 12k). Never the hash, never the token. */
export type OrganizationTokenSummaryJSON = Omit<
  OrganizationTokenSummary,
  "expiresAt" | "lastUsedAt" | "createdAt" | "permissions"
> & {
  expiresAt: string | null;
  lastUsedAt: string | null;
  createdAt: string;
  permissions: Record<string, string[]>;
};

/**
 * One agent grant of the tree view (plan 14a Task 11), as JSON holds it:
 * each date is an ISO string. `clientId` is the client that holds the grant.
 * `taintedAt` is null for a clean grant, `taintedBy` names what set the
 * taint, and `receipts` is the last receipt number of the grant (`seq`, plan
 * 14b), not the count of rows that the receipt read answers.
 */
export type AgentGrantNodeJSON = Omit<
  AgentGrantNode,
  "createdAt" | "expiresAt" | "endedAt" | "taintedAt" | "approvals" | "children"
> & {
  createdAt: string;
  expiresAt: string;
  endedAt: string | null;
  /** The text form of the date, as `endedAt` (ruling C16). */
  taintedAt: string | null;
  /**
   * The pending approvals of the grant that are not past `expiresAt`, newest
   * first (plan 14c Task 7), with each date as an ISO string. The user
   * decides one on the approve page of core. The client has no call for it.
   */
  approvals: (Omit<AgentApprovalNode, "createdAt" | "expiresAt"> & {
    createdAt: string;
    expiresAt: string;
  })[];
  children: AgentGrantNodeJSON[];
};

/** One receipt of an agent grant (plan 14b), as the receipt route sends it. It holds no user id. */
export type AgentReceiptJSON = AgentReceiptJson;

/** One OAuth grant of the signed-in person (plan 9g final fix wave), with its agent trees (plan 14a). */
export type OAuthGrantJSON = Omit<OAuthGrantSummary, "createdAt" | "agents"> & {
  createdAt: string;
  agents: AgentGrantNodeJSON[];
};

/** One SSO domain of an organization (plan 12d). `record` is the TXT record to publish while it is pending. */
export type SsoDomainJSON = SsoDomainSummary;
/** One SSO connection of an organization (plan 12d). No answer holds the client secret. */
export type SsoConnectionJSON = SsoConnectionSummary;
/**
 * One connection of the list, with the status of its last sign-ins and its certificate end
 * (plan 13b). It is an `SsoConnectionJSON` too, so an app that typed the list with that type
 * before 13b still compiles.
 */
export type SsoConnectionListedJSON = SsoConnectionJSON & {
  status: AnswerOf<"GET /sso/connections">["connections"][number]["status"];
};
/** One SCIM token of an organization (plan 12d). Never the token, never its hash. */
export type ScimTokenJSON = ScimTokenSummary;
/**
 * The setup of an SSO connection by the IT admin of a customer (plan 13a). Each type is the type
 * of the route contract, so the client and the server keep one shape. None holds a client secret.
 */
/** One setup link. It holds no token and no hash. */
export type SetupLinkJSON = AnswerOf<"GET /sso/setup-links/list">["links"][number];
/** What the activation of a link makes live. Null: the link has no draft connection yet. */
export type SetupPreviewJSON = AnswerOf<"GET /sso/setup-links/get">["preview"];
/** The mint of a setup link. The organization goes in the query, the rest in the body. */
export type SetupLinkInput = QueryOf<"POST /sso/setup-links/create"> &
  BodyOf<"POST /sso/setup-links/create">;
/** One row of the audit of an organization (plan 13b), as the route contract answers it. */
export type OrganizationAuditView = AnswerOf<"GET /organizations/audit">["rows"][number];
/** The query of the audit of an organization. `limit` is 1 to 100, and the server default is 50. */
export type OrganizationAuditQuery = Omit<QueryOf<"GET /organizations/audit">, "limit"> & {
  limit?: number | undefined;
};
/** The IdP values of the draft connection of a setup session. The owner sets the rest after the setup. */
export type SetupConnectionInput = BodyOf<"POST /sso/setup/connection">;
/** What a setup session sees: its link, its own drafts, and the result of a test. */
export type SetupStatusJSON = AnswerOf<"GET /sso/setup/status">;

/** The fields of a new SSO connection. Core checks the rules of each kind and names the field it refuses. */
export type SsoConnectionInput = Omit<ConnectionFields, "organizationId" | "kind" | "label"> & {
  organizationId: string;
  kind: "oidc" | "saml";
  label: string;
};

/** A method that a challenge offers, in the order of preference (plan 12c). */
export type ChallengeMethodJSON = "passkey" | "totp" | "email" | "backup";

/**
 * The answer of a flow whose user has the second factor on (plan 9f): no
 * session yet. The password sign-in, the reset, the magic link, the email
 * code, and social answer it (plan 12c). Call `totp.verify` with one method
 * of `methods`, or `secondFactor.passkey.verify` for `passkey`.
 */
export interface TwoFactorChallengeJSON {
  twoFactor: { challenge: string; expiresAt: string; methods: ChallengeMethodJSON[] };
}

/** A method's enable: the methods that are on, and the backup codes, answered once with the first method (else empty). */
export interface SecondFactorEnableJSON {
  methods: ("totp" | "passkey" | "email")[];
  backupCodes: string[];
}
export interface TotpStatusJSON {
  /** True when the second factor is on, by any method. */
  enabled: boolean;
  enabledAt: string | null;
  backupCodesLeft: number;
  trustedDevices: number;
  /** The methods that are on: `totp`, `passkey`, `email`. */
  methods: ("totp" | "passkey" | "email")[];
  /** 1 for an old list of short codes; ask the person to make new codes. Null when the factor is off. */
  backupCodesVersion: number | null;
}
export type TwoFactorSessionJSON = { token: string } & PublicSessionJSON & {
    next: string;
    backupCodesLeft: number;
    /** Set when the verify asked for it. A native app sends `token` as `trustDevice` at the next sign-in. */
    trustDevice: { token: string; expiresAt: string } | null;
  } & Via;

/** One live session of the signed-in person (plan 12a). It holds no token. */
export type SessionSummaryJSON = Omit<
  SessionSummary,
  "createdAt" | "lastSeenAt" | "expiresAt" | "freshAt"
> & { createdAt: string; lastSeenAt: string; expiresAt: string; freshAt: string | null };
/** The user of a profile or address answer (plan 12a). */
export type PublicUserJSON = PublicUser;
/** One linked identity (plan 12a). `email` is set for the `email` identity only. */
export type IdentityEntryJSON = Omit<IdentityEntry, "linkedAt"> & { linkedAt: string };
/** The ways in of the signed-in person (plan 12a). */
export interface IdentityListJSON {
  identities: IdentityEntryJSON[];
  password: boolean;
  passkeys: number;
}
/** The answer of a re-authentication: the end of the fresh window. The session token stays. */
export interface FreshJSON {
  freshUntil: string;
}

export interface ClientOptions extends TransportOptions {
  /** The browser WebAuthn seam. Default `browserWebAuthn()`. Tests inject a soft one. */
  webauthn?: BrowserWebAuthn | undefined;
  /**
   * Tell the other tabs of this origin after a change, and read again when one
   * tells, on the `BroadcastChannel` named `authtempo-session`. Default true
   * where the runtime has `BroadcastChannel`.
   */
  broadcast?: boolean | undefined;
  /** Read the session again when the page becomes visible. Default true where `document` exists. */
  refetchOnVisible?: boolean | undefined;
  /**
   * Runs when `session()` answers null to a read that sent a token: the token
   * is dead, and the app clears it from its store (plan 11d). After the clear,
   * a read sends no token and runs no handler. `sent` is the token that the
   * read sent: clear the store only when it still holds that token, because a
   * newer sign-in may have written another one since.
   */
  onSessionEnd?: ((sent: string) => void | Promise<void>) | undefined;
  /** Sends the browser to a URL: the social start. Default `location.assign`. Tests and a router inject one. */
  navigate?: ((url: string) => void) | undefined;
  /**
   * The cookies that page script can read, as `document.cookie` holds
   * them (plan 12i Task 15). `lastMethod()` reads them. Default
   * `document.cookie`, or none where `document` does not exist.
   */
  cookies?: (() => string) | undefined;
  /** The name of the server's `lastMethod.cookieName`. Default `__Host-tempo_last_method`. */
  lastMethodCookie?: string | undefined;
}

/** The state of `client.store`. */
export type ClientSessionState = SessionState<PublicSession, ClientFailure>;

/** The answer of `client.signIn.password` (plan 11d): a session, or the second factor step. */
export type PasswordSignIn =
  | { kind: "session"; session: { token: string } & PublicSessionJSON }
  | {
      kind: "second-factor";
      challenge: string;
      expiresAt: string;
      /** The methods that this challenge takes, in the order of preference (plan 12c). */
      methods: ChallengeMethodJSON[];
      /**
       * Ends the step with a current code, a backup code, or an email code. Get an
       * email code with `secondFactor.email.send({ challenge })`. For the passkey
       * method, call `secondFactor.passkey.verify({ challenge })` instead.
       * `trustDevice` asks core to trust this device.
       */
      verify(
        factor: { code: string } | { backupCode: string } | { emailCode: string },
        options?: { trustDevice?: boolean | undefined },
      ): Promise<ClientResult<TwoFactorSessionJSON>>;
    };

export interface Client {
  session: {
    /**
     * The caller's session, or null when the API answers 401. A null is a normal state, not a failure.
     * With core's `session.deferRefresh` on, the answer holds `needsRefresh` (plan 12a).
     */
    (): Promise<ClientResult<PublicSession | null>>;
    /**
     * `POST /session/refresh` (plan 12a): slides the expiry when the refresh is
     * due, and renews the cookie. Call it when `session()` answers
     * `needsRefresh: true`. It answers as `session()` does, and the store reads again.
     */
    refresh(): Promise<ClientResult<PublicSessionJSON | null>>;
  };
  signOut(): Promise<ClientResult<{ ok: true }>>;
  /**
   * The error code of a URL that a browser flow failure landed on
   * (`?auth_error=<code>`): a code of core's `ERRORS` or `OAUTH_ERRORS`,
   * `unexpected` for an unknown code, or null.
   */
  readRedirectError(url: string | URL): ErrorCode | OAuthErrorCode | "unexpected" | null;
  /** Social sign-in in a browser (plan 11d). A native app rides a social sign-in through the handoff's `next`. */
  social: {
    /**
     * The URL of `GET <basePath>/social/:provider/start`. `invalid_body` with
     * status 0 for a name that core refuses. `data` is the app payload
     * (plan 12i): the hooks of the sign-in get it.
     */
    startURL(input: {
      provider: string;
      next?: string | undefined;
      data?: SocialStateData | undefined;
    }): ClientResult<string>;
    /** Sends the browser to the start URL through `navigate`. With the default `navigate` and no `location`, it answers `unexpected` with status 0. */
    signIn(input: {
      provider: string;
      next?: string | undefined;
      data?: SocialStateData | undefined;
    }): ClientResult<{ url: string }>;
    /**
     * A nonce for an ID token of `google` or `apple` (plan 12i). Give
     * `providerNonce` to the provider's script or sheet, then pass `nonce`
     * to `idToken`. It answers `not_found` while the server's
     * `social.idToken` is off.
     */
    idTokenNonce(input: { provider: string }): Promise<ClientResult<IdTokenNonceJSON>>;
    /** `idTokenNonce({ provider: "google" })`, for Google One Tap. */
    oneTapNonce(): Promise<ClientResult<IdTokenNonceJSON>>;
    /**
     * The sign-in by an ID token of Google One Tap or the native Apple
     * sheet (plan 12i). The token and the nonce go in the body, never in
     * the URL. A session, or `{ twoFactor }` for a user with the second
     * factor on. `name` is the name that Apple's sheet gives the app.
     */
    idToken(input: {
      provider: string;
      idToken: string;
      nonce?: string | undefined;
      name?: string | undefined;
      next?: string | undefined;
      trustDevice?: string | undefined;
    }): Promise<ClientResult<SignInJSON | TwoFactorChallengeJSON>>;
  };
  /** Sign-ins in one call (plan 11d). */
  signIn: {
    /** `password.signIn`, with the second factor step as an object whose `verify` ends it. */
    password(
      input: PasswordIdentifier & {
        password: string;
        trustDevice?: string | undefined;
        next?: string | undefined;
        /** The captcha widget's token (plan 12b). The client sends it in the header `x-captcha-response`. */
        captchaToken?: string | undefined;
        /** The `signUpProof` of a bearer app's sign-up, as for `password.signIn` (plan 12q). */
        signUpProof?: string | undefined;
      },
    ): Promise<ClientResult<PasswordSignIn>>;
  };
  /**
   * The session store (plan 11d): one read at the first subscriber, and one
   * after each call that changes the session (every sign-in, the sign-out,
   * the second factor verify and enable, a password reset or change, the
   * address verify, the active organization, an organization delete or a
   * member remove, and the handoff redeem), after
   * another tab's change, and when the page becomes visible. No poll. The
   * revoke of a session, a profile update, an address change confirm, and
   * the account delete change the session too (plan 12a).
   */
  store: SessionStore<PublicSession, ClientFailure>;
  magicLink: {
    request(input: {
      email: string;
      next?: string | undefined;
      /** The captcha widget's token (plan 12b). The client sends it in the header `x-captcha-response`. */
      captchaToken?: string | undefined;
    }): Promise<ClientResult<{ sent: true }>>;
    /**
     * The JSON verify: the session answer with the cookie, or `{ twoFactor }`
     * for a user with the second factor on (plan 12c). A form post is the
     * page's job, not the client's.
     */
    verify(input: {
      token: string;
      trustDevice?: string | undefined;
    }): Promise<ClientResult<(PublicSessionJSON & Via) | TwoFactorChallengeJSON>>;
  };
  handoff: {
    redeem(input: {
      code: string;
      verifier: string;
    }): Promise<ClientResult<{ token: string } & PublicSessionJSON>>;
  };
  passkey: {
    /**
     * Needs a session. Registers a new passkey for the signed-in user.
     * `hints` (WebAuthn Level 3, plan 12i) replace the server's list for
     * this ceremony: `security-key`, `client-device`, or `hybrid`.
     *
     * While the server sets `agents.approval.presence: "passkey"` and the
     * account has a passkey, the server answers `passkey_proof_required`.
     * The call then runs the proof by itself: one prompt with a passkey of
     * the account, and the options again. So the person sees two prompts:
     * first the proof, then the creation of the new passkey. The call
     * proves one time only: a second `passkey_proof_required`, or
     * `passkey_proof_failed`, is the answer. A dismissed prompt is
     * `cancelled`, and `passkey.abort()` ends the proof prompt too. It does
     * not end the create prompt.
     *
     * The verify answers `passkey_proof_required` when the registration
     * started before the account had a passkey, and the account has one
     * now. The call does not retry there. Run `register` again from the
     * start. The authenticator can keep a credential that the server does
     * not know. The person can remove it in the authenticator.
     */
    register(input?: {
      name?: string | undefined;
      hints?: PasskeyHint[] | undefined;
    }): Promise<ClientResult<PasskeySummaryJSON>>;
    /**
     * The passkey-first sign-up (plan 12i): a new account whose only way in
     * is the new passkey. Needs the server's `passkey.signUp`. `name` is
     * the person's name. The session comes with its cookie.
     * `captchaToken` is sent in the header `x-captcha-response`.
     */
    signUp(input: {
      name: string;
      hints?: PasskeyHint[] | undefined;
      captchaToken?: string | undefined;
    }): Promise<ClientResult<PublicSessionJSON & Via>>;
    /**
     * A discoverable-credential sign-in. Answers the session; the browser gets
     * the cookie. With `autofill: true` the browser waits for the person to pick
     * a passkey from the autofill of a field with `autocomplete="username
     * webauthn"`; where the browser has no conditional mediation it answers
     * `cancelled` with no request (plan 11d).
     */
    signIn(input?: {
      autofill?: boolean | undefined;
      /** The hints of this ceremony (WebAuthn Level 3, plan 12i). */
      hints?: PasskeyHint[] | undefined;
      /**
       * PRF salts (base64url of 32 bytes each) and a `largeBlob` read (plan
       * 12i). Each needs its key of the server's `passkey.extensions` on.
       */
      extensions?: PasskeySignInExtensions | undefined;
      /**
       * Gets the PRF output and the large blob after a sign-in that
       * succeeded. The client never sends them to the server.
       */
      onExtensionResults?: ((results: PasskeyExtensionResults) => void) | undefined;
    }): Promise<ClientResult<PublicSessionJSON & Via>>;
    /**
     * Tells the browser's passkey provider that the server has no such
     * credential (the Signal API, plan 12i). `signIn` calls it on
     * `passkey_unknown`. True when the browser has the method. It sends
     * nothing to the server and never throws.
     */
    signalUnknown(input: { rpId: string; credentialId: string }): Promise<boolean>;
    /**
     * Ends a waiting passkey ceremony, the autofill or another. It answers `cancelled`.
     * It ends a sign-in prompt and a proof prompt. It does not end the create prompt of a
     * registration.
     */
    abort(): void;
  };
  passkeys: {
    list(): Promise<ClientResult<PasskeySummaryJSON[]>>;
    /**
     * Needs a fresh session. Deletes one passkey of the caller. While the
     * server sets `agents.approval.presence: "passkey"` and the account has
     * a passkey, the server answers `passkey_proof_required`. The call then
     * runs the proof by itself: one prompt with a passkey of the account,
     * and the delete again. The passkey of the proof can be the passkey
     * that the call deletes. The call proves one time only: a second
     * `passkey_proof_required`, or `passkey_proof_failed`, is the answer.
     * A dismissed prompt is `cancelled`, and `passkey.abort()` ends the
     * proof prompt too.
     */
    delete(input: { id: string }): Promise<ClientResult<{ ok: true }>>;
    /**
     * Renames one passkey of the caller (plan 12a). A name has 1 to 64
     * characters, with no control or format character except the zero-width
     * joiners. The rename needs no fresh session.
     */
    rename(input: { id: string; name: string }): Promise<ClientResult<PasskeySummaryJSON>>;
    /**
     * Needs a session. Tells the browser's passkey provider which passkeys
     * of the person the server still holds, so the device hides a deleted
     * one (`signalAllAcceptedCredentials`, plan 12i). `signaled` is false
     * where the browser has no such method.
     */
    sync(): Promise<ClientResult<{ signaled: boolean }>>;
    /**
     * Needs a session. Tells the browser's passkey provider the current
     * names of the person, for example after a new username
     * (`signalCurrentUserDetails`, plan 12i).
     */
    signalDetails(): Promise<ClientResult<{ signaled: boolean }>>;
  };
  /**
   * Every operation answers `not_found` when the server runs without the `password` config.
   * `signUp`, `signIn`, and `reset` answer the bearer token. A browser app keeps the cookie, and a native app stores the token.
   * By default the server answers `{ sent: true }` and opens the session at the verify link (plan 12b).
   * With the server's `password.uniformSignUp: false` and `password.requireVerified` on, or `signUp: "invited"`, `signUp` answers `{ user, verifyRequired: true }` and no token.
   * Each `signUp` answer carries `signUpProof` (plan 12q). A confirm keeps the password only with it: a browser sends its cookie, and a bearer app passes the value.
   */
  password: {
    signUp(input: {
      email: string;
      password: string;
      name?: string | undefined;
      /**
       * The username (plan 12i). It needs the server's `username` config on and
       * `password.uniformSignUp: false`; else the server answers `invalid_body`.
       */
      username?: string | undefined;
      /** The captcha widget's token (plan 12b). The client sends it in the header `x-captcha-response`. */
      captchaToken?: string | undefined;
    }): Promise<
      ClientResult<
        // The third shape is the default (plan 12b). The second: uniformSignUp off and
        // requireVerified on. Neither opens a session. Each carries the sign-up proof (plan 12q).
        (SignInJSON | { user: PublicSession["user"]; verifyRequired: true } | { sent: true }) &
          SignUpProof
      >
    >;
    /**
     * A session, or `{ twoFactor }` for a user with the second factor on
     * (plan 9f): then call `totp.verify` with the challenge. `trustDevice` is
     * a native app's token from an earlier verify; a browser sends the cookie.
     */
    signIn(
      input: PasswordIdentifier & {
        password: string;
        trustDevice?: string | undefined;
        next?: string | undefined;
        /** The captcha widget's token (plan 12b). The client sends it in the header `x-captcha-response`. */
        captchaToken?: string | undefined;
        /**
         * A bearer app passes the `signUpProof` of its sign-up (plan 12q). An
         * unverified user then gets a new link or code that keeps the password.
         */
        signUpProof?: string | undefined;
      },
    ): Promise<ClientResult<SignInJSON | TwoFactorChallengeJSON>>;
    /**
     * A new verify link. Always `{ sent: true }`, except `rate_limited`, so it does not tell whether the address has an account.
     * A bearer app passes its `signUpProof`, so that the new link or code keeps the password (plan 12q).
     */
    resendVerification(input: {
      email: string;
      signUpProof?: string | undefined;
    }): Promise<ClientResult<{ sent: true }>>;
    /**
     * The JSON verify of the link's token. Sets the session cookie when the address was unverified.
     * `passwordKept` is false when the browser held no sign-up proof (plan 12q).
     */
    verifyEmail(input: { token: string }): Promise<ClientResult<{ verified: true } & PasswordKept>>;
    /**
     * The sign-up code of `password.verifyBy: "code"` (plan 12i Task 20). A
     * session with its cookie when the address was unverified, else
     * `{ verified: true }`. A wrong, expired, or spent code is `invalid_code`.
     * A bearer app passes the `signUpProof` of its sign-up. Without it, and
     * with no cookie, the answer says `passwordKept: false` (plan 12q).
     */
    verifyCode(input: {
      email: string;
      code: string;
      signUpProof?: string | undefined;
    }): Promise<ClientResult<(SignInJSON | { verified: true }) & PasswordKept>>;
    requestReset(input: {
      email: string;
      next?: string | undefined;
      /** The captcha widget's token (plan 12b). The client sends it in the header `x-captcha-response`. */
      captchaToken?: string | undefined;
    }): Promise<ClientResult<{ sent: true }>>;
    /** A session, or `{ twoFactor }` for a user with the second factor on (plan 12c): the password is set and every session ended. */
    reset(input: {
      token: string;
      password: string;
      trustDevice?: string | undefined;
    }): Promise<ClientResult<({ token: string } & PublicSessionJSON) | TwoFactorChallengeJSON>>;
    change(input: {
      currentPassword?: string | undefined;
      newPassword: string;
    }): Promise<ClientResult<{ ok: true }>>;
  };
  /**
   * Email codes (plan 9e). Every operation answers `not_found` when the
   * server sets `emailOtp: false`, and the two reset operations also when the
   * server has no `password` config. `verify` and `reset` answer the bearer
   * token: a browser app keeps the cookie, and a native app stores the token.
   */
  emailOtp: {
    /** `captchaToken`: the captcha widget's token (plan 12b), sent in the header `x-captcha-response`. */
    request(input: {
      email: string;
      captchaToken?: string | undefined;
    }): Promise<ClientResult<{ sent: true }>>;
    verify(input: {
      email: string;
      code: string;
      trustDevice?: string | undefined;
    }): Promise<ClientResult<SignInJSON | TwoFactorChallengeJSON>>;
    /** `captchaToken`: as in `request`. */
    requestReset(input: {
      email: string;
      captchaToken?: string | undefined;
    }): Promise<ClientResult<{ sent: true }>>;
    reset(input: {
      email: string;
      code: string;
      password: string;
      trustDevice?: string | undefined;
    }): Promise<ClientResult<({ token: string } & PublicSessionJSON) | TwoFactorChallengeJSON>>;
  };
  /** Every operation answers `not_found` when the server runs without the `organizations` config. */
  organizations: {
    create(input: {
      slug: string;
      name: string;
      metadata?: Record<string, unknown> | null | undefined;
    }): Promise<ClientResult<{ organization: OrganizationJSON; member: MemberJSON }>>;
    list(): Promise<ClientResult<{ organization: OrganizationJSON; role: string }[]>>;
    update(input: {
      organizationId: string;
      name?: string | undefined;
      slug?: string | undefined;
      metadata?: Record<string, unknown> | null | undefined;
    }): Promise<ClientResult<OrganizationJSON>>;
    delete(input: { organizationId: string }): Promise<ClientResult<{ ok: true }>>;
    members: {
      list(input: { organizationId: string }): Promise<ClientResult<MemberJSON[]>>;
      add(input: {
        organizationId: string;
        userId: string;
        role: string;
      }): Promise<ClientResult<MemberJSON>>;
      role(input: {
        organizationId: string;
        userId: string;
        role: string;
      }): Promise<ClientResult<MemberJSON>>;
      /**
       * With `revokeTokens: true`, the person's organization tokens go too (plan
       * 12k). That needs `apiToken:revoke` and a fresh session.
       */
      remove(input: {
        organizationId: string;
        userId: string;
        revokeTokens?: boolean | undefined;
      }): Promise<ClientResult<{ ok: true }>>;
    };
    invitations: {
      /** The invitation is mailed. The token never comes back to the inviter. */
      invite(input: {
        organizationId: string;
        email: string;
        role: string;
        /** Plan 12k: the teams that the accept adds the person to, at most 20. */
        teamIds?: string[] | undefined;
      }): Promise<ClientResult<InvitationJSON>>;
      list(input: { organizationId: string }): Promise<ClientResult<InvitationJSON[]>>;
      revoke(input: {
        organizationId: string;
        invitationId: string;
      }): Promise<ClientResult<{ ok: true }>>;
      accept(input: {
        token: string;
      }): Promise<ClientResult<{ organization: OrganizationJSON; member: MemberJSON }>>;
      decline(input: { token: string }): Promise<ClientResult<{ ok: true }>>;
    };
    /** Answers the session, so the caller reads `session.activeOrganizationId` from it. `null` clears it. */
    setActive(input: { organizationId: string | null }): Promise<ClientResult<PublicSessionJSON>>;
    /**
     * True when the session holds every permission in the organization (plan
     * 12k). It only helps a page hide a control: the server check decides.
     */
    hasPermission(input: {
      organizationId: string;
      permissions: Record<string, string[]>;
    }): Promise<ClientResult<boolean>>;
    /** The session's role string and permissions in the organization. A non-member gets `role: null` and `{}`. */
    permissions(input: {
      organizationId: string;
    }): Promise<ClientResult<{ role: string | null; permissions: Record<string, string[]> }>>;
    /**
     * The normalized slug and its status, or a null slug for `invalid`. It
     * needs a verified address. `available` is a hint, not a hold: the create
     * can still answer `slug_taken`.
     */
    checkSlug(input: { slug: string }): Promise<
      ClientResult<{
        slug: string | null;
        status: "available" | "taken" | "reserved" | "invalid";
      }>
    >;
    /**
     * The stored roles of an organization (plan 12k). They exist when the
     * server sets `organizations.dynamicRoles`. The list and the get need
     * `ac:read`. The three writes need a fresh session and `ac:create`,
     * `ac:update`, or `ac:delete`.
     */
    roles: {
      list(input: { organizationId: string }): Promise<ClientResult<RoleJSON[]>>;
      get(input: { organizationId: string; name: string }): Promise<ClientResult<RoleJSON>>;
      create(input: {
        organizationId: string;
        name: string;
        rank?: number | undefined;
        permissions: Record<string, string[]>;
      }): Promise<ClientResult<RoleJSON>>;
      update(input: {
        organizationId: string;
        name: string;
        rank?: number | undefined;
        permissions?: Record<string, string[]> | undefined;
      }): Promise<ClientResult<RoleJSON>>;
      delete(input: { organizationId: string; name: string }): Promise<ClientResult<{ ok: true }>>;
    };
    /**
     * The teams of an organization (plan 12k). They exist when the server
     * sets `organizations.teams`. A team has no role. The create, the update,
     * and the delete need `team:create`, `team:update`, and `team:delete`.
     * The member add needs `member:update`, the removal of another person
     * `member:delete`, and the members list `member:read`.
     */
    teams: {
      list(input: { organizationId: string }): Promise<ClientResult<TeamJSON[]>>;
      create(input: { organizationId: string; name: string }): Promise<ClientResult<TeamJSON>>;
      update(input: { teamId: string; name: string }): Promise<ClientResult<TeamJSON>>;
      delete(input: { teamId: string }): Promise<ClientResult<{ ok: true }>>;
      members: {
        list(input: { teamId: string }): Promise<ClientResult<TeamMemberJSON[]>>;
        add(input: { teamId: string; userId: string }): Promise<ClientResult<TeamMemberJSON>>;
        /** A member leaves a team with their own `userId`. */
        remove(input: { teamId: string; userId: string }): Promise<ClientResult<{ ok: true }>>;
      };
      /** Answers the session, so the caller reads `session.activeTeamId` from it. `null` clears it. */
      setActive(input: { teamId: string | null }): Promise<ClientResult<PublicSessionJSON>>;
      /** The teams of the session's user in every organization. */
      mine(): Promise<ClientResult<TeamJSON[]>>;
    };
    /**
     * Tokens that the organization owns (plan 12k). A token acts for the
     * organization with its own set, and stays when its creator leaves.
     * `create`, `list`, `update`, and `revoke` need a session and a right of
     * `apiToken`; `create` and `update` need a fresh session. `current` needs
     * the organization token: a script passes `token: () => "to_…"`.
     */
    tokens: {
      /** The set is a subset of your own; `{}` grants nothing. The clear token appears once. */
      create(input: {
        organizationId: string;
        name: string;
        permissions: Record<string, string[]>;
        expiresInDays?: number | null | undefined;
        metadata?: Record<string, unknown> | null | undefined;
      }): Promise<ClientResult<{ token: string; apiToken: OrganizationTokenSummaryJSON }>>;
      list(input: {
        organizationId: string;
      }): Promise<ClientResult<OrganizationTokenSummaryJSON[]>>;
      /** Narrows only: a wider set or a later expiry answers `invalid_body`. */
      update(input: {
        organizationId: string;
        id: string;
        name?: string | undefined;
        permissions?: Record<string, string[]> | undefined;
        expiresAt?: string | null | undefined;
      }): Promise<ClientResult<OrganizationTokenSummaryJSON>>;
      revoke(input: { organizationId: string; id: string }): Promise<ClientResult<{ ok: true }>>;
      current(): Promise<
        ClientResult<{ organization: OrganizationJSON; apiToken: OrganizationTokenSummaryJSON }>
      >;
    };
    /**
     * The audit of one organization (plan 13b), in id order. It needs `audit:read`, which
     * the owner holds by default. A row from before schema version 18 is not in it.
     */
    audit: {
      /**
       * One page. Pass `next` as `after` to read the page after it. `next` is null on the last page.
       * A 200 with no list of `rows`, or with no `next`, answers `unexpected` with status 200.
       */
      list(
        input: OrganizationAuditQuery,
      ): Promise<ClientResult<{ rows: OrganizationAuditView[]; next: string | null }>>;
      /**
       * Every row of the query, page by page with `limit` 100. It holds one page at a time.
       * A failed page throws its `ClientFailure`, after the rows of the pages before it. A 200
       * that is not a page fails too: it throws `unexpected` with status 200.
       */
      export(
        input: Omit<OrganizationAuditQuery, "after" | "limit">,
      ): AsyncIterable<OrganizationAuditView>;
    };
  };
  /**
   * API tokens for scripts and CLIs. `create`, `list`, `revoke`, and `update`
   * need a session: a token answers `unauthorized` there. `current` needs a
   * token: a CLI passes `token: () => "tk_…"` to `createClient`.
   */
  tokens: {
    create(input: {
      name: string;
      expiresInDays?: number | null | undefined;
      organizationId?: string | undefined;
      /** A set that narrows the token (plan 12k). Absent: the user's own rights. */
      permissions?: Record<string, string[]> | undefined;
      /** The app's own data, at most 4096 bytes as JSON. */
      metadata?: Record<string, unknown> | undefined;
    }): Promise<ClientResult<{ token: string; apiToken: ApiTokenSummaryJSON }>>;
    list(): Promise<ClientResult<ApiTokenSummaryJSON[]>>;
    revoke(input: { id: string }): Promise<ClientResult<{ ok: true }>>;
    /**
     * Narrows a token (plan 12k): a smaller set, a set over none, an earlier
     * expiry as an ISO date, or a new name. A wider set, `null` over a set,
     * and a later expiry answer `invalid_body`. It needs a fresh session.
     */
    update(input: {
      id: string;
      name?: string | undefined;
      permissions?: Record<string, string[]> | null | undefined;
      expiresAt?: string | null | undefined;
    }): Promise<ClientResult<ApiTokenSummaryJSON>>;
    current(): Promise<
      ClientResult<{ user: PublicSession["user"]; apiToken: ApiTokenSummaryJSON }>
    >;
  };
  /**
   * A signed JWT of the caller's session (plan 9g), for a server that
   * verifies it offline against `<basePath>/jwks`. Needs a session: a `tk_`
   * token answers `unauthorized`. It lives `jwtMint.ttlMinutes`; a sign-out does not end it.
   */
  jwt: {
    token(): Promise<ClientResult<{ token: string }>>;
  };
  /**
   * The OAuth grants of the signed-in person (plan 9g final fix wave), for
   * a "connected apps" page. Both calls need a session: a token answers
   * `unauthorized`. Both answer `not_found` when the server runs without
   * `oauth`. `grants` answers the agent trees of each grant too (plan 14a).
   * `revoke` takes exactly one key. `clientId` ends the client's consent,
   * refresh tokens, and agent trees. `grantId` ends one agent grant and each
   * grant below it. Both answer `{ ok: true }` also when nothing existed.
   */
  oauth: {
    grants(): Promise<ClientResult<OAuthGrantJSON[]>>;
    revoke(
      input: { clientId: string; grantId?: undefined } | { grantId: string; clientId?: undefined },
    ): Promise<ClientResult<{ ok: true }>>;
    /**
     * One page of the receipts of one agent grant (plan 14b), in `seq` order.
     * Pass `next` as `after` for the next page; `next` is null on the last
     * page. `head` is the signed head of the page, null for an empty page.
     * `checkReceiptHead` of a `@authtempo/verify` verifier checks a head
     * against its page. A grant of another
     * person answers an empty page. It answers `not_found` while the server
     * has `agents.receipts` off.
     */
    receipts(input: {
      grantId: string;
      after?: string;
    }): Promise<
      ClientResult<{ receipts: AgentReceiptJSON[]; next: string | null; head: string | null }>
    >;
    /**
     * Clears the taint of one agent grant (plan 14b), so the grant can write
     * again. A grant below it keeps its own taint. It needs a fresh session:
     * a stale one answers `session_not_fresh`. It answers `{ ok: true }` also
     * for an unknown id, and `not_found` while the server has `agents.taint` off.
     */
    clearTaint(input: { grantId: string }): Promise<ClientResult<{ ok: true }>>;
    /**
     * The passkey proof of one approval (plan 14d), for an app with its own decide screen
     * while the server has `agents.approval.presence` `"passkey"`. It posts `{ id }` to the
     * options route, runs the assertion in the browser, and answers the assertion. It decides
     * nothing: send `passkey` to your server, and pass it as `proof: { passkey }` to
     * `auth.api.oauth.decideApproval`. One assertion proves one allow of this approval only.
     * It answers `not_found` for an unknown id, an id of another person, and a decided id,
     * and also while the mode is not `"passkey"`. A person with no passkey gets
     * `approval_presence_unavailable`. A dismissed prompt answers `cancelled`.
     */
    approvalPasskey(input: {
      id: string;
    }): Promise<ClientResult<{ passkey: AuthenticationResponseJSON }>>;
  };
  /**
   * The TOTP second factor (plan 9f). Every call but `verify` needs a
   * session; a token answers `unauthorized`. Every call answers `not_found`
   * when the server runs without `password` or with `totp: false`.
   */
  totp: {
    /**
     * The secret, the key URI, and the backup codes, each answered once. Takes
     * one proof: the user's password, or a code of `reauth.requestEmailCode()`
     * for a user with no password. A wrong password answers
     * `invalid_credentials`, a wrong code answers `invalid_code`, and no setup
     * is written.
     */
    setup(
      input: { password: string } | { emailCode: string },
    ): Promise<ClientResult<{ secret: string; uri: string; backupCodes: string[] }>>;
    enable(input: { code: string }): Promise<ClientResult<TotpStatusJSON>>;
    verify(input: {
      challenge: string;
      code?: string | undefined;
      backupCode?: string | undefined;
      emailCode?: string | undefined;
      trustDevice?: boolean | undefined;
    }): Promise<ClientResult<TwoFactorSessionJSON>>;
    /** `code` is a current code or a backup code. */
    disable(input: { code: string }): Promise<ClientResult<{ ok: true }>>;
    regenerateBackupCodes(input: {
      code: string;
    }): Promise<ClientResult<{ backupCodes: string[] }>>;
    status(): Promise<ClientResult<TotpStatusJSON>>;
    revokeTrustedDevices(): Promise<ClientResult<{ ok: true }>>;
  };
  /**
   * The second-factor methods beside TOTP (plan 12c). The enable and the
   * disable need a session and the password; `passkey.verify` and
   * `email.send` take the challenge of a sign-in. Every call answers
   * `not_found` when the server runs without `password` or with
   * `totp: false`, and the passkey calls also without the `passkey` config.
   */
  secondFactor: {
    passkey: {
      /** Asks the browser for a passkey of the user, then turns the method on. */
      enable(input: { password: string }): Promise<ClientResult<SecondFactorEnableJSON>>;
      /** Asks the browser for a passkey over the challenge's options, then verifies the challenge. */
      verify(input: {
        challenge: string;
        trustDevice?: boolean | undefined;
      }): Promise<ClientResult<TwoFactorSessionJSON>>;
    };
    email: {
      enable(input: { password: string }): Promise<ClientResult<SecondFactorEnableJSON>>;
      /** Mails a code for this challenge. Then call `totp.verify` with `emailCode`. */
      send(input: { challenge: string }): Promise<ClientResult<{ sent: true }>>;
    };
    /** Turns the passkey or the email method off. With no method left, the factor is off. */
    disable(input: {
      method: "passkey" | "email";
      password: string;
    }): Promise<ClientResult<{ ok: true; methods: ("totp" | "passkey" | "email")[] }>>;
  };
  /**
   * The sessions of the signed-in person (plan 12a). The two revokes need a
   * fresh session, else they answer `session_not_fresh`.
   */
  sessions: {
    list(): Promise<ClientResult<SessionSummaryJSON[]>>;
    /**
     * Ends one session. `current` is true when `id` is the caller's own
     * session: that session has ended, and a bearer app clears its token.
     */
    revoke(input: { id: string }): Promise<ClientResult<{ ok: true; current: boolean }>>;
    /** Ends every other session of the person. `ended` is the count. */
    revokeOthers(): Promise<ClientResult<{ ended: number }>>;
    /**
     * Ends every session of the person, the caller's own too, in one call.
     * `ended` is the count, with the caller's session. The caller's session
     * has ended, and a bearer app clears its token.
     */
    revokeAll(): Promise<ClientResult<{ ended: number }>>;
  };
  /** The re-authentication (plan 12a). Each proof makes the session fresh and keeps its token. */
  reauth: {
    /** `code` is the authenticator code or a backup code. It is necessary while the second factor is on. */
    password(input: {
      password: string;
      code?: string | undefined;
    }): Promise<ClientResult<FreshJSON>>;
    /** Mails a code to the account's address. `not_found` when the server sets `emailOtp: false`. */
    requestEmailCode(): Promise<ClientResult<{ sent: true }>>;
    emailCode(input: {
      emailCode: string;
      code?: string | undefined;
    }): Promise<ClientResult<FreshJSON>>;
    /** The options, the browser prompt, and the proof. A dismissed prompt is `cancelled`. */
    passkey(): Promise<ClientResult<FreshJSON>>;
  };
  /** The profile, the address, and the delete of the signed-in person (plan 12a). */
  user: {
    /** `null` clears a field. A field that the caller leaves out stays. */
    update(input: {
      name?: string | null | undefined;
      image?: string | null | undefined;
    }): Promise<ClientResult<{ user: PublicUserJSON }>>;
    /**
     * Needs a fresh session. A proof goes to the new address. The answer is
     * the same when another account holds that address.
     */
    changeEmail(input: {
      newEmail: string;
      method?: "link" | "code" | undefined;
      next?: string | undefined;
    }): Promise<ClientResult<{ sent: true }>>;
    /** The token of the mailed link, for an app that serves its own confirm page. Needs no session. */
    confirmEmailChange(input: { token: string }): Promise<ClientResult<{ user: PublicUserJSON }>>;
    /** The mailed code of `changeEmail({ method: "code" })`. */
    verifyEmailChange(input: { code: string }): Promise<ClientResult<{ user: PublicUserJSON }>>;
    /**
     * Needs a fresh session. The account and the caller's session end:
     * `{ ok: true }`. With the server's `account.deleteConfirm` on, it mails
     * a link, deletes nothing, and answers `{ sent: true }` (plan 12a Task 20).
     */
    delete(): Promise<ClientResult<{ ok: true } | { sent: true }>>;
    /**
     * The token of the mailed delete link, for an app that serves its own
     * confirm page. Needs a session of the same user, not a fresh one.
     */
    confirmDelete(input: { token: string }): Promise<ClientResult<{ ok: true }>>;
  };
  /**
   * The username (plan 12i). Every operation answers `not_found` when the
   * server runs without the `username` config. A username is public.
   */
  username: {
    /** True when no account holds the name. `username_invalid` for a name that breaks a rule. */
    available(input: { username: string }): Promise<ClientResult<{ available: boolean }>>;
    /**
     * Needs a fresh session. Answers the stored form and the typed case.
     * `username_taken` when another account holds the name.
     */
    set(input: {
      username: string;
    }): Promise<ClientResult<{ username: string; displayUsername: string }>>;
  };
  /**
   * The phone (plan 12i). Every operation answers `not_found` when the server
   * runs without the `phone` config. A phone code is one factor over the
   * phone network: a passkey is the stronger method.
   */
  phone: {
    /**
     * A sign-in code by SMS. `{ sent: true }` for a known and an unknown
     * number. `captchaToken`: the captcha widget's token (plan 12b), sent in
     * the header `x-captcha-response`.
     */
    request(input: {
      phone: string;
      captchaToken?: string | undefined;
    }): Promise<ClientResult<{ sent: true }>>;
    verify(input: {
      phone: string;
      code: string;
      trustDevice?: string | undefined;
    }): Promise<ClientResult<SignInJSON | TwoFactorChallengeJSON>>;
    /** Needs a fresh session. A code to the new number, or a note when another account holds it. */
    add(input: { phone: string }): Promise<ClientResult<{ sent: true }>>;
    /** Needs a fresh session. `phone_taken` when another account set the number first. */
    verifyAdd(input: { code: string }): Promise<ClientResult<{ phone: string }>>;
    /** Needs a fresh session. `last_credential` when the phone is the last way in. */
    remove(): Promise<ClientResult<{ ok: true }>>;
  };
  /**
   * The anonymous sign-in (plan 12i). Every operation answers `not_found`
   * when the server runs without the `anonymous` config. An anonymous user
   * has no way back in: its session is its only key.
   */
  anonymous: {
    /**
     * A new anonymous user and session, or the live anonymous session again.
     * `conflict` when a session of another kind is live. `captchaToken`: the
     * captcha widget's token (plan 12b), sent in the header `x-captcha-response`.
     */
    signIn(input?: {
      captchaToken?: string | undefined;
    }): Promise<ClientResult<{ token: string } & PublicSessionJSON>>;
    /** Deletes the anonymous user of the session. `anonymous_refused` for another session. */
    delete(): Promise<ClientResult<{ ok: true }>>;
  };
  /** The linked identities of the signed-in person (plan 12a). */
  identities: {
    list(): Promise<ClientResult<IdentityListJSON>>;
    /** Needs a fresh session. `last_credential` when the identity is the last way in. */
    unlink(input: { id: string }): Promise<ClientResult<{ ok: true }>>;
    /**
     * Needs a fresh session. Posts the start, then sends the browser to the
     * provider through `navigate`. `invalid_body` with status 0 for a name
     * that core refuses.
     */
    link(input: {
      provider: string;
      next?: string | undefined;
      /** The app payload (plan 12i): the link hook gets it. */
      data?: SocialStateData | undefined;
    }): Promise<ClientResult<{ url: string }>>;
  };
  /**
   * The sessions of this browser (plan 12i). Every operation answers
   * `not_found` when the server runs without `multiSession`. The routes
   * read the browser's cookies only: a bearer token answers `unauthorized`.
   * No answer holds a token.
   */
  multiSession: {
    list(): Promise<ClientResult<BrowserSessionJSON[]>>;
    /** Makes another session of this browser the active one. The store reads again. */
    switch(input: { sessionId: string }): Promise<ClientResult<PublicSessionJSON>>;
    /** Ends one session of this browser. `signOut()` ends every one. */
    signOut(input: { sessionId: string }): Promise<ClientResult<{ ok: true }>>;
  };
  /**
   * The method of the last sign-in in this browser (plan 12i), from the
   * server's last method cookie, or null. It is a hint for the sign-in
   * page only: it names a method, never an account. A value that is not
   * of core's closed set reads as null.
   */
  lastMethod(): LastMethod | null;
  /**
   * Enterprise SSO (plan 12d). The discovery and the start take no session.
   * The domain and connection calls need a fresh session of an owner of the
   * organization with a second factor on, or of a platform operator: wrap
   * a write in `withFresh`.
   */
  sso: {
    /**
     * Finds the connection of an address: `{ sso: true, connectionId, start }`
     * when a verified domain routes it to an enabled connection, else
     * `{ sso: false }`. `start` is an absolute URL on the origin of the
     * server, and it carries `next` when the input names it. Send the
     * browser to `start` as it is, or pass `connectionId` to `signIn`.
     */
    discover(input: {
      email: string;
      next?: string | undefined;
    }): Promise<ClientResult<{ sso: true; connectionId: string; start: string } | { sso: false }>>;
    /** The URL of `GET <basePath>/sso/:connectionId/start`. `invalid_body` with status 0 for an id that the router refuses. */
    startURL(input: { connectionId: string; next?: string | undefined }): ClientResult<string>;
    /** Sends the browser to the start URL through `navigate`, as `social.signIn` does. */
    signIn(input: {
      connectionId: string;
      next?: string | undefined;
    }): ClientResult<{ url: string }>;
    /** The email domains of an organization and their DNS proof. */
    domains: {
      list(input: { organizationId: string }): Promise<ClientResult<SsoDomainJSON[]>>;
      /** Answers the domain with `record`, the TXT record to publish. */
      add(input: { organizationId: string; domain: string }): Promise<ClientResult<SsoDomainJSON>>;
      /** Asks every resolver of the server for the record. */
      verify(input: { id: string }): Promise<ClientResult<SsoDomainJSON>>;
      /** Routes the domain to a connection (`null`: no route) and sets its flags. */
      update(input: {
        id: string;
        connectionId?: string | null | undefined;
        enforce?: boolean | undefined;
        includeSubdomains?: boolean | undefined;
      }): Promise<ClientResult<SsoDomainJSON>>;
      delete(input: { id: string }): Promise<ClientResult<{ ok: true }>>;
    };
    /** The OIDC and SAML connections of an organization. */
    connections: {
      list(input: { organizationId: string }): Promise<ClientResult<SsoConnectionListedJSON[]>>;
      create(input: SsoConnectionInput): Promise<ClientResult<SsoConnectionJSON>>;
      /** `kind` and `organizationId` never change. */
      update(input: { id: string } & ConnectionFields): Promise<ClientResult<SsoConnectionJSON>>;
      delete(input: { id: string }): Promise<ClientResult<{ ok: true }>>;
    };
    /**
     * The setup links of an organization (plan 13a). A manager mints a link and gives it to the
     * IT admin of a customer. The calls need what the connection calls need, and `sso.setup` on
     * the server. A link of another organization answers `forbidden_rank`.
     */
    setupLinks: {
      /** The clear `token` appears once. Give it to the IT admin, never to a log. */
      create(
        input: SetupLinkInput,
      ): Promise<ClientResult<{ id: string; token: string; expiresAt: string }>>;
      list(input: { organizationId: string }): Promise<ClientResult<SetupLinkJSON[]>>;
      /** The link, and what its activation makes live (`null`: no draft yet). */
      get(input: {
        id: string;
      }): Promise<ClientResult<{ link: SetupLinkJSON; preview: SetupPreviewJSON }>>;
      revoke(input: { id: string }): Promise<ClientResult<{ ok: true }>>;
      /**
       * Makes the draft live. Send the `version` of the preview that the owner read. A draft
       * that changed after the preview answers `conflict`: read the preview again.
       * `setup_not_tested` until a test of the current draft has passed.
       */
      activate(input: { id: string; version: number }): Promise<ClientResult<SsoConnectionJSON>>;
    };
    /**
     * The calls of a setup session, for the page of the IT admin (plan 13a). The session is the
     * `__Host-` setup cookie that `open` sets. These calls take no bearer token and no normal
     * session: any other credential answers `unauthorized`. Make the client with no `token`.
     */
    setup: {
      /** Opens the session with the token of the link and sets the cookie. */
      open(input: { token: string }): Promise<ClientResult<{ linkId: string }>>;
      /** The link, the drafts of the session, and the result of a test (`run` names the run). */
      status(input?: { run?: string | undefined }): Promise<ClientResult<SetupStatusJSON>>;
      domains: {
        add(input: { domain: string }): Promise<ClientResult<SsoDomainJSON>>;
        verify(input: { id: string }): Promise<ClientResult<SsoDomainJSON>>;
      };
      /** Saves the draft connection. It is not live until a manager activates the link. */
      connection(input: SetupConnectionInput): Promise<ClientResult<SsoConnectionJSON>>;
      /** The clear SCIM `token` appears once. */
      scimToken(): Promise<ClientResult<{ id: string; token: string; scimBaseUrl: string }>>;
      /** Tells the manager that the setup is ready. */
      handback(): Promise<ClientResult<{ ok: true }>>;
    };
  };
  /**
   * The SCIM tokens of an organization (plan 12d), for its directory. The
   * calls need what the SSO domain calls need. The directory calls the SCIM
   * routes itself with the token: the client has no SCIM call.
   */
  scim: {
    tokens: {
      list(input: { organizationId: string }): Promise<ClientResult<ScimTokenJSON[]>>;
      /** The clear token appears once. At most two live tokens, else `token_limit`. */
      create(input: {
        organizationId: string;
        name: string;
        scopes?: ScimScope[] | undefined;
        expiresInDays?: number | undefined;
      }): Promise<ClientResult<{ token: string; id: string; hint: string }>>;
      revoke(input: { id: string }): Promise<ClientResult<{ ok: true }>>;
    };
  };
  /**
   * Runs `op`. On `session_not_fresh` it runs `reauth`, a prompt of the app's
   * own page, and after its success it runs `op` once more. A second
   * `session_not_fresh` is the answer: the function never loops. A failed
   * `reauth` is the answer, and `op` does not run again. With
   * `reauth.passkey` around `passkeys.delete`, a person can see two passkey
   * prompts: the re-authentication, then the passkey proof of the call.
   * Around `passkey.register` a person can see three: the
   * re-authentication, the proof, and the new passkey.
   */
  withFresh<T>(
    op: () => Promise<ClientResult<T>>,
    reauth: () => Promise<ClientResult<unknown>>,
  ): Promise<ClientResult<T>>;
  errors: typeof ERRORS;
}

/**
 * The header of the captcha token: core's `CAPTCHA_HEADER` (plan 12b). The
 * client does not import core's root, so the name is here, and
 * test/password.test.ts compares it with core's.
 */
const CAPTCHA_HEADER = "x-captcha-response";

function captchaHeader(token: string | undefined): Record<string, string> | undefined {
  return token !== undefined ? { [CAPTCHA_HEADER]: token } : undefined;
}

/** A plain object, not an array and not null. */
function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/**
 * The shape of core's session answer (`PublicSession`): a user and a session,
 * each with a string id. A 200 of another shape (another JSON service at the
 * baseURL, a captive portal) is not a session, as the OAuth client and the
 * verifier already hold (plan 11d Task 13 review, M1).
 */
function isPublicSession(v: unknown): v is PublicSession {
  return (
    isRecord(v) &&
    isRecord(v.user) &&
    typeof v.user.id === "string" &&
    isRecord(v.session) &&
    typeof v.session.id === "string" &&
    // Present with core's session.deferRefresh on only (plan 12a).
    (v.needsRefresh === undefined || typeof v.needsRefresh === "boolean")
  );
}

/**
 * The row with each `:name` of its path filled from `params` (plan 12a). The
 * link start's path names the provider. A name that `params` lacks stays.
 */
function filled(
  row: { method: RouteMethod; path: string },
  params: Readonly<Record<string, string>> | undefined,
): { method: RouteMethod; path: string } {
  if (!params) return row;
  const path = row.path.replace(/:([A-Za-z]+)/g, (name, key: string) => {
    const value = params[key];
    return value === undefined ? name : encodeURIComponent(value);
  });
  return { method: row.method, path };
}

/** A 200 that fails `is` answers `unexpected` with status 200 (the plan 11d rule). */
async function shaped<T>(
  p: Promise<ClientResult<unknown>>,
  is: (v: unknown) => v is T,
): Promise<ClientResult<T>> {
  const r = await p;
  if (!r.ok) return r;
  return is(r.value) ? ok(r.value) : fail("unexpected", 200);
}

const isOkTrue = (v: unknown): v is { ok: true } => isRecord(v) && v.ok === true;
const isSent = (v: unknown): v is { sent: true } => isRecord(v) && v.sent === true;
const isDeleteAnswer = (v: unknown): v is { ok: true } | { sent: true } => isOkTrue(v) || isSent(v);
const isFresh = (v: unknown): v is FreshJSON => isRecord(v) && typeof v.freshUntil === "string";
const isEnded = (v: unknown): v is { ended: number } => isRecord(v) && typeof v.ended === "number";
const isRevoked = (v: unknown): v is { ok: true; current: boolean } =>
  isRecord(v) && v.ok === true && typeof v.current === "boolean";
// A user with no address answers a null email (plan 12i Task 1).
const isUserAnswer = (v: unknown): v is { user: PublicUserJSON } =>
  isRecord(v) &&
  isRecord(v.user) &&
  typeof v.user.id === "string" &&
  (typeof v.user.email === "string" || v.user.email === null);
const isNonceAnswer = (v: unknown): v is IdTokenNonceJSON =>
  isRecord(v) &&
  typeof v.nonce === "string" &&
  typeof v.providerNonce === "string" &&
  typeof v.expiresAt === "string";
const isBrowserSessions = (v: unknown): v is { sessions: BrowserSessionJSON[] } =>
  isRecord(v) &&
  Array.isArray(v.sessions) &&
  v.sessions.every(
    (s) =>
      isRecord(s) &&
      typeof s.sessionId === "string" &&
      typeof s.active === "boolean" &&
      isRecord(s.user) &&
      typeof s.user.id === "string",
  );
/** The inputs of the Signal API on `GET /passkeys` (plan 12i). */
interface SignalInputs {
  passkeys: { credentialId: string }[];
  rpId: string;
  userHandle: string;
  userName: string;
  userDisplayName: string;
}
const isSignalInputs = (v: unknown): v is SignalInputs =>
  isRecord(v) &&
  Array.isArray(v.passkeys) &&
  v.passkeys.every((p) => isRecord(p) && typeof p.credentialId === "string") &&
  typeof v.rpId === "string" &&
  typeof v.userHandle === "string" &&
  typeof v.userName === "string" &&
  typeof v.userDisplayName === "string";

/** The app payload as the start query and the link body carry it: base64url of UTF-8 JSON (plan 12i). */
const encodeStateData = (data: SocialStateData): string =>
  base64UrlEncode(new TextEncoder().encode(JSON.stringify(data)));

/** The value of the cookie `name` in a `document.cookie` string, or null. */
function cookieValue(cookies: string, name: string): string | null {
  for (const part of cookies.split(";")) {
    const at = part.indexOf("=");
    if (at > 0 && part.slice(0, at).trim() === name) return part.slice(at + 1).trim();
  }
  return null;
}
const isSessionList = (v: unknown): v is { sessions: SessionSummaryJSON[] } =>
  isRecord(v) &&
  Array.isArray(v.sessions) &&
  v.sessions.every(
    (s) => isRecord(s) && typeof s.id === "string" && typeof s.current === "boolean",
  );
const isIdentityList = (v: unknown): v is IdentityListJSON =>
  isRecord(v) &&
  Array.isArray(v.identities) &&
  v.identities.every(
    (e) =>
      isRecord(e) &&
      typeof e.id === "string" &&
      typeof e.provider === "string" &&
      typeof e.canUnlink === "boolean",
  ) &&
  typeof v.password === "boolean" &&
  typeof v.passkeys === "number";
const isPasskeyAnswer = (v: unknown): v is { passkey: PasskeySummaryJSON } =>
  isRecord(v) &&
  isRecord(v.passkey) &&
  typeof v.passkey.id === "string" &&
  (typeof v.passkey.name === "string" || v.passkey.name === null) &&
  typeof v.passkey.createdAt === "string";
const isRequestOptions = (v: unknown): v is PublicKeyCredentialRequestOptionsJSON =>
  isRecord(v) && typeof v.challenge === "string";

/** An `http:` or `https:` URL. The client navigates to no other scheme, such as `javascript:`. */
function isWebURL(v: unknown): v is string {
  if (typeof v !== "string") return false;
  try {
    const { protocol } = new URL(v);
    return protocol === "https:" || protocol === "http:";
  } catch {
    return false;
  }
}
const isLinkStart = (v: unknown): v is { url: string } => isRecord(v) && isWebURL(v.url);
/**
 * A page of the organization audit (plan 13b). The export reads `rows` and follows `next`, so
 * a page with no list of rows, or with no `next` of the contract, is not a page: a missing
 * `next` must not end an export early with no failure.
 */
const isAuditPage = (v: unknown): v is { rows: OrganizationAuditView[]; next: string | null } =>
  isRecord(v) && Array.isArray(v.rows) && (typeof v.next === "string" || v.next === null);
/**
 * A page of the receipts of an agent grant (plan 14b). A caller follows `next` and checks
 * `head`, so a page with no list, no cursor, or no head of the contract is not a page.
 */
const isReceiptPage = (
  v: unknown,
): v is { receipts: AgentReceiptJSON[]; next: string | null; head: string | null } =>
  isRecord(v) &&
  Array.isArray(v.receipts) &&
  (typeof v.next === "string" || v.next === null) &&
  (typeof v.head === "string" || v.head === null);

/**
 * A core of an older release sends no `approvals` on a node and no `approvalsTruncated` on a
 * grant. Such a core holds no approval, so the empty list and `false` are the true values. This
 * fills each missing field at each depth, so app code that reads `node.approvals.length` does
 * not throw. A field that the core sends stays as it is.
 */
function withApprovalFields(grants: OAuthGrantJSON[]): OAuthGrantJSON[] {
  const node = (n: AgentGrantNodeJSON): AgentGrantNodeJSON => ({
    ...n,
    approvals: n.approvals ?? [],
    children: (n.children ?? []).map(node),
  });
  // A body that is not a list stays as it is: this step does not check the shape.
  if (!Array.isArray(grants)) return grants;
  return grants.map((g) => ({
    ...g,
    approvalsTruncated: g.approvalsTruncated ?? false,
    agents: (g.agents ?? []).map(node),
  }));
}

export function createClient(options: ClientOptions): Client {
  const call = createRawTransport(options);
  /**
   * One operation of `CLIENT_CALLS`: its method and path come from the table
   * (plan 11d). `params` fills a template path, such as the provider of a link.
   */
  const send = <T>(
    operation: ClientOperation,
    body?: unknown,
    query?: Query,
    headers?: Readonly<Record<string, string>>,
    token?: string | null,
    params?: Readonly<Record<string, string>>,
  ) => sendRow<T>(filled(callOf(operation), params), body, query, headers, token);
  /** The one raw call: `c` is a row of the table, with each `:name` of its path filled. */
  function sendRow<T>(
    c: { method: RouteMethod; path: string },
    body?: unknown,
    query?: Query,
    headers?: Readonly<Record<string, string>>,
    token?: string | null,
  ) {
    return call<T>(c.method, c.path, body, query, headers, token);
  }
  /**
   * One operation whose row names the part of the answer that the method
   * answers (plan 11g): the row's `select`, read by `selected`. `is` guards
   * the whole answer first, as `shaped` does; a 200 that fails it answers
   * `unexpected` with status 200.
   */
  const part = async <T, O extends ClientOperation>(
    operation: O,
    body?: unknown,
    query?: Query,
    is?: (v: unknown) => v is T,
  ) => {
    const c = callOf(operation);
    const r = await sendRow<T>(c, body, query);
    if (!r.ok) return r;
    if (is && !is(r.value)) return fail("unexpected", 200);
    return ok(selected(c, r.value));
  };
  /** `session()` and `session.refresh()`: one read rule for the GET and the POST (plan 12a). */
  async function readSession(
    operation: "session" | "session.refresh",
  ): Promise<ClientResult<PublicSession | null>> {
    // The token this read sends. `options.token` is a function and is always set, so the end
    // handler keys on its answer: after the app clears the token, a 401 runs no handler, and a
    // sign-out or a refetch inside the handler ends (plan 11d Task 5 review, J2).
    // One read of the token for the header and for the handler: two reads could answer two
    // different tokens (plan 11d Task 12 review, J1).
    const sent = options.token ? await options.token() : null;
    const body = operation === "session" ? undefined : {};
    const r = await send<PublicSession>(operation, body, undefined, undefined, sent);
    if (!r.ok && r.code === "unauthorized") {
      // A bearer client's token is dead: the app clears it (the client README rule, plan 11d).
      // A store that fails to clear must not turn an answer into a throw.
      const end = options.onSessionEnd;
      // An empty token sends no header (the transport), so it counts as cleared (plan 11d Task 5 re-review, N1).
      if (sent && end)
        await Promise.resolve()
          .then(() => end(sent))
          .catch(() => {});
      return ok(null);
    }
    if (r.ok && r.value !== null && !isPublicSession(r.value)) return fail("unexpected", 200);
    return r;
  }
  /**
   * The store's read (plan 12a Task 17 review, L1). With core's
   * `session.deferRefresh` on, a due session is refreshed here, so a page
   * that only reads the store keeps an active session alive. A failed
   * refresh keeps the GET answer. Better Auth 1.7.2's session atom does the
   * same (dist/client/session-atom.mjs:66 to :80, read 2026-10-17).
   */
  async function readLive(): Promise<ClientResult<PublicSession | null>> {
    const r = await readSession("session");
    if (!r.ok || r.value?.needsRefresh !== true) return r;
    const refreshed = await readSession("session.refresh");
    return refreshed.ok ? refreshed : r;
  }
  const inner = createSessionStore<PublicSession, ClientFailure>({
    read: async () => {
      const r = await readLive();
      return r.ok ? { data: r.value, error: null } : { data: null, error: r };
    },
    onThrow: () => ({ ok: false, code: "unexpected", status: 0 }),
  });
  const broadcast = (options.broadcast ?? true) && typeof BroadcastChannel !== "undefined";
  // The listening channel and the document listener open at the first subscriber, not here.
  // A client with no subscriber (the compatibility package makes one per call) holds no
  // channel and no listener, so nothing leaks (plan 11d Task 5 review, J1).
  let channel: BroadcastChannel | null = null;
  let listening = false;
  const listen = () => {
    if (listening) return;
    listening = true;
    if (broadcast) {
      channel = new BroadcastChannel(SESSION_CHANNEL);
      // Node keeps the process alive while a channel is open; a browser has no unref.
      (channel as { unref?: () => void }).unref?.();
      channel.addEventListener("message", () => inner.refetchIfStarted());
    }
    if ((options.refetchOnVisible ?? true) && typeof document !== "undefined")
      document.addEventListener("visibilitychange", () => {
        if (document.visibilityState === "visible") inner.refetchIfStarted();
      });
  };
  const store: SessionStore<PublicSession, ClientFailure> = {
    ...inner,
    subscribe(listener) {
      listen();
      return inner.subscribe(listener);
    },
  };
  /** Tells the other tabs. With no listening channel, a short one posts and closes; the message still goes out. */
  const tell = () => {
    if (channel) return channel.postMessage("changed");
    if (!broadcast) return;
    const once = new BroadcastChannel(SESSION_CHANNEL);
    once.postMessage("changed");
    once.close();
  };
  /** After a call that changes the session succeeds: read again, and tell the other tabs. */
  const changes = async <T>(p: Promise<ClientResult<T>>): Promise<ClientResult<T>> => {
    const r = await p;
    if (r.ok) {
      store.refetchIfStarted();
      tell();
    }
    return r;
  };
  // The refresh moves the expiry, so the store reads again and the other tabs hear it.
  const session: Client["session"] = Object.assign(() => readSession("session"), {
    refresh: () => changes(readSession("session.refresh")),
  });
  const webauthn = options.webauthn ?? browserWebAuthn();
  /** Runs one ceremony; a dismissed prompt is `cancelled`, any other throw is `unexpected`. */
  async function ceremony<T>(run: () => Promise<T>): Promise<ClientResult<T>> {
    try {
      return ok(await run());
    } catch (e) {
      return fail(e instanceof WebAuthnCancelled ? "cancelled" : "unexpected", 0);
    }
  }
  /** Answers false when the default finds no `location`, as in a server render: the call then fails. */
  const navigate = (url: string): boolean => {
    if (options.navigate) {
      options.navigate(url);
      return true;
    }
    const location = (globalThis as { location?: { assign?(u: string): void } }).location;
    if (typeof location?.assign !== "function") return false;
    location.assign(url);
    return true;
  };
  function startURL(input: {
    provider: string;
    next?: string | undefined;
    data?: SocialStateData | undefined;
  }): ClientResult<string> {
    if (!PROVIDER_NAME_RE.test(input.provider)) return fail("invalid_body", 0);
    const { path } = callOf("social.start");
    const query = {
      ...(input.next !== undefined ? { next: input.next } : {}),
      ...(input.data !== undefined ? { data: encodeStateData(input.data) } : {}),
    };
    return ok(
      routeURL(
        options,
        path.replace(":provider", input.provider),
        Object.keys(query).length > 0 ? query : undefined,
      ),
    );
  }
  /** The nonce of the ID-token route. The provider's name fills the path; nothing else does. */
  function idTokenNonce(input: { provider: string }): Promise<ClientResult<IdTokenNonceJSON>> {
    if (!PROVIDER_NAME_RE.test(input.provider)) return Promise.resolve(fail("invalid_body", 0));
    return shaped(
      send<unknown>("social.idTokenNonce", {}, undefined, undefined, undefined, {
        provider: input.provider,
      }),
      isNonceAnswer,
    );
  }
  /**
   * The start URL of an SSO connection (plan 12d). The id must pass the
   * router's segment rule, and a segment of dots only would leave the path.
   */
  function ssoStartURL(input: {
    connectionId: string;
    next?: string | undefined;
  }): ClientResult<string> {
    const id = input.connectionId;
    if (!PARAM_SEGMENT_RE.test(id) || /^\.+$/.test(id)) return fail("invalid_body", 0);
    const { path } = callOf("sso.start");
    return ok(
      routeURL(
        options,
        path.replace(":connectionId", id),
        input.next !== undefined ? { next: input.next } : undefined,
      ),
    );
  }
  // One controller for every passkey get (plan 11d Task 6 review, J1 and J2). A browser refuses
  // a second pending get, so a new get ends the waiting one first. The controller exists before
  // the first await, so an abort() during the options request is not lost.
  let pending: AbortController | null = null;
  /** One get ceremony: ends the waiting get, loads the options, and runs the get with the shared signal. */
  async function assertion(
    load: () => Promise<ClientResult<PublicKeyCredentialRequestOptionsJSON>>,
    autofill = false,
  ): Promise<ClientResult<Awaited<ReturnType<BrowserWebAuthn["get"]>>>> {
    pending?.abort();
    const controller = new AbortController();
    pending = controller;
    try {
      // No modal prompt on a page load: without conditional mediation the autofill answers cancelled.
      if (autofill && !(await supportsAutofill())) return fail("cancelled", 0);
      if (controller.signal.aborted) return fail("cancelled", 0);
      const options = await load();
      if (controller.signal.aborted) return fail("cancelled", 0);
      if (!options.ok) return options;
      const ceremonyOptions: CeremonyOptions = autofill
        ? { mediation: "conditional", signal: controller.signal }
        : { signal: controller.signal };
      return await ceremony(() => webauthn.get(options.value, ceremonyOptions));
    } finally {
      // A spent controller is not kept (L4).
      if (pending === controller) pending = null;
    }
  }
  const password: Client["password"] = {
    signUp: ({ name, username, captchaToken, ...rest }) =>
      changes(
        send<
          (SignInJSON | { user: PublicSession["user"]; verifyRequired: true } | { sent: true }) &
            SignUpProof
        >(
          "password.signUp",
          {
            ...rest,
            ...(name !== undefined ? { name } : {}),
            ...(username !== undefined ? { username } : {}),
          },
          undefined,
          captchaHeader(captchaToken),
        ),
      ),
    // `rest` holds the password and exactly one identifier: an address, a username, or a phone.
    signIn: ({ trustDevice, next, captchaToken, ...rest }) =>
      changes(
        send<SignInJSON | TwoFactorChallengeJSON>(
          "password.signIn",
          {
            ...rest,
            ...(trustDevice !== undefined ? { trustDevice } : {}),
            ...(next !== undefined ? { next } : {}),
          },
          undefined,
          captchaHeader(captchaToken),
        ),
      ),
    resendVerification: (input) => send<{ sent: true }>("password.resendVerification", input),
    verifyEmail: (input) =>
      changes(send<{ verified: true } & PasswordKept>("password.verifyEmail", input)),
    verifyCode: (input) =>
      changes(send<(SignInJSON | { verified: true }) & PasswordKept>("password.verifyCode", input)),
    requestReset: ({ next, captchaToken, ...rest }) =>
      send<{ sent: true }>(
        "password.requestReset",
        { ...rest, ...(next !== undefined ? { next } : {}) },
        undefined,
        captchaHeader(captchaToken),
      ),
    reset: ({ trustDevice, ...rest }) =>
      changes(
        send<({ token: string } & PublicSessionJSON) | TwoFactorChallengeJSON>("password.reset", {
          ...rest,
          ...(trustDevice !== undefined ? { trustDevice } : {}),
        }),
      ),
    change: ({ currentPassword, newPassword }) =>
      changes(
        send<{ ok: true }>("password.change", {
          ...(currentPassword !== undefined ? { currentPassword } : {}),
          newPassword,
        }),
      ),
  };
  const totp: Client["totp"] = {
    setup: (input) =>
      send<{ secret: string; uri: string; backupCodes: string[] }>(
        "totp.setup",
        // One proof, and no other key of the input.
        "password" in input ? { password: input.password } : { emailCode: input.emailCode },
      ),
    enable: (input) => changes(send<TotpStatusJSON>("totp.enable", input)),
    verify: ({ code, backupCode, emailCode, trustDevice, ...rest }) =>
      changes(
        send<TwoFactorSessionJSON>("totp.verify", {
          ...rest,
          ...(code !== undefined ? { code } : {}),
          ...(backupCode !== undefined ? { backupCode } : {}),
          ...(emailCode !== undefined ? { emailCode } : {}),
          ...(trustDevice !== undefined ? { trustDevice } : {}),
        }),
      ),
    disable: (input) => send<{ ok: true }>("totp.disable", input),
    regenerateBackupCodes: (input) =>
      send<{ backupCodes: string[] }>("totp.regenerateBackupCodes", input),
    status: () => send<TotpStatusJSON>("totp.status"),
    revokeTrustedDevices: () => send<{ ok: true }>("totp.revokeTrustedDevices", {}),
  };
  const sessions: Client["sessions"] = {
    list: () => part("sessions.list", undefined, undefined, isSessionList),
    // The store reads again: the caller's own revoke ends its session. The answer's
    // `current` tells whose session ended. One read of the token (plan 11d Task 12 review, J1).
    revoke: ({ id }) =>
      changes(
        (async () => {
          const token = options.token ? await options.token() : null;
          return shaped(
            send<unknown>("sessions.revoke", { id }, undefined, undefined, token),
            isRevoked,
          );
        })(),
      ),
    revokeOthers: () => shaped(send<unknown>("sessions.revokeOthers", {}), isEnded),
    // The caller's own session ends, so the store reads again and the other tabs hear it.
    revokeAll: () => changes(shaped(send<unknown>("sessions.revokeAll", {}), isEnded)),
  };
  const reauth: Client["reauth"] = {
    password: ({ password, code }) =>
      shaped(
        send<unknown>("reauth", { password, ...(code !== undefined ? { code } : {}) }),
        isFresh,
      ),
    requestEmailCode: () => shaped(send<unknown>("reauth.email.request", {}), isSent),
    emailCode: ({ emailCode, code }) =>
      shaped(
        send<unknown>("reauth", { emailCode, ...(code !== undefined ? { code } : {}) }),
        isFresh,
      ),
    async passkey() {
      // The shared get ceremony: it ends a waiting autofill first, as a browser refuses two.
      const response = await assertion(() =>
        shaped(send<unknown>("reauth.passkey.options", {}), isRequestOptions),
      );
      if (!response.ok) return response;
      return shaped(send<unknown>("reauth", { passkey: response.value }), isFresh);
    },
  };
  // The profile, the two confirms, and the delete change the session's user or end the
  // session, so the store reads again.
  const user: Client["user"] = {
    update: ({ name, image }) =>
      changes(
        shaped(
          send<unknown>("user.update", {
            ...(name !== undefined ? { name } : {}),
            ...(image !== undefined ? { image } : {}),
          }),
          isUserAnswer,
        ),
      ),
    changeEmail: ({ newEmail, method, next }) =>
      shaped(
        send<unknown>("user.changeEmail", {
          newEmail,
          ...(method !== undefined ? { method } : {}),
          ...(next !== undefined ? { next } : {}),
        }),
        isSent,
      ),
    confirmEmailChange: ({ token }) =>
      changes(shaped(send<unknown>("user.confirmEmailChange", { token }), isUserAnswer)),
    verifyEmailChange: ({ code }) =>
      changes(shaped(send<unknown>("user.verifyEmailChange", { code }), isUserAnswer)),
    async delete() {
      const r = await shaped(send<unknown>("user.delete", {}), isDeleteAnswer);
      // A mailed link changes no session: only a delete tells the store.
      return r.ok && "ok" in r.value ? changes(Promise.resolve(r)) : r;
    },
    confirmDelete: ({ token }) =>
      changes(shaped(send<unknown>("user.confirmDelete", { token }), isOkTrue)),
  };
  // A new name changes no session, so the store does not read again.
  const username: Client["username"] = {
    available: ({ username: name }) =>
      send<{ available: boolean }>("username.available", undefined, { username: name }),
    set: ({ username: name }) =>
      send<{ username: string; displayUsername: string }>("username.set", { username: name }),
  };
  // A verify signs in, so the store reads again; the add, its verify, and the remove change no session.
  const phone: Client["phone"] = {
    request: ({ phone: number, captchaToken }) =>
      send<{ sent: true }>(
        "phone.request",
        { phone: number },
        undefined,
        captchaHeader(captchaToken),
      ),
    verify: ({ phone: number, code, trustDevice }) =>
      changes(
        send<SignInJSON | TwoFactorChallengeJSON>("phone.verify", {
          phone: number,
          code,
          ...(trustDevice !== undefined ? { trustDevice } : {}),
        }),
      ),
    add: ({ phone: number }) => send<{ sent: true }>("phone.add", { phone: number }),
    verifyAdd: ({ code }) => send<{ phone: string }>("phone.verifyAdd", { code }),
    remove: () => shaped(send<unknown>("phone.remove", {}), isOkTrue),
  };
  // A sign-in opens a session, and a delete ends it: the store reads again after each.
  const anonymous: Client["anonymous"] = {
    signIn: ({ captchaToken } = {}) =>
      changes(
        send<{ token: string } & PublicSessionJSON>(
          "anonymous.signIn",
          {},
          undefined,
          captchaHeader(captchaToken),
        ),
      ),
    delete: () => changes(shaped(send<unknown>("anonymous.delete", {}), isOkTrue)),
  };
  const auditList: Client["organizations"]["audit"]["list"] = ({
    organizationId,
    limit,
    after,
    action,
    from,
    to,
  }) =>
    shaped(
      send<unknown>("organizations.audit.list", undefined, {
        organizationId,
        ...(limit !== undefined ? { limit: String(limit) } : {}),
        ...(after !== undefined ? { after } : {}),
        ...(action !== undefined ? { action } : {}),
        ...(from !== undefined ? { from } : {}),
        ...(to !== undefined ? { to } : {}),
      }),
      isAuditPage,
    );
  const audit: Client["organizations"]["audit"] = {
    list: auditList,
    // One request for each page, and only when the caller asks for the next row: a caller
    // that stops early sends no more requests. A page is dropped when its rows are out.
    async *export(input) {
      let after: string | undefined;
      do {
        const page = await auditList({
          ...input,
          limit: 100,
          ...(after !== undefined ? { after } : {}),
        });
        if (!page.ok) throw page;
        yield* page.value.rows;
        after = page.value.next ?? undefined;
      } while (after !== undefined);
    },
  };
  const identities: Client["identities"] = {
    list: () => shaped(send<unknown>("identities.list"), isIdentityList),
    unlink: ({ id }) => shaped(send<unknown>("identities.unlink", { id }), isOkTrue),
    async link({ provider, next, data }) {
      if (!PROVIDER_NAME_RE.test(provider)) return fail("invalid_body", 0);
      const r = await shaped(
        send<unknown>(
          "identities.link",
          {
            ...(next !== undefined ? { next } : {}),
            ...(data !== undefined ? { data: encodeStateData(data) } : {}),
          },
          undefined,
          undefined,
          undefined,
          { provider },
        ),
        isLinkStart,
      );
      if (!r.ok) return r;
      if (!navigate(r.value.url)) return fail("unexpected", 0);
      return ok({ url: r.value.url });
    },
  };
  /**
   * Rule B of core applies while `agents.approval.presence` is "passkey". Then a change of
   * the passkeys of an account with a passkey needs one assertion by one of its passkeys.
   * `run` sends the call with no proof first. On `passkey_proof_required` this runs one get ceremony over
   * the options of the re-authentication, then `run` one more time with that assertion. A
   * second refusal is the answer: the proof runs one time only. A dismissed or aborted prompt
   * is `cancelled`, and `run` does not run again. The proof does not make the session fresh.
   */
  async function withPasskeyProof<T>(
    run: (passkey?: AuthenticationResponseJSON) => Promise<ClientResult<T>>,
  ): Promise<ClientResult<T>> {
    const first = await run();
    if (first.ok || first.code !== "passkey_proof_required") return first;
    // The shared get ceremony of reauth.passkey, so passkey.abort() ends this prompt too.
    const proof = await assertion(() =>
      shaped(send<unknown>("reauth.passkey.options", {}), isRequestOptions),
    );
    if (!proof.ok) return proof;
    // The server writes the options, so it can ask for a PRF output or a large blob. These
    // outputs stay in the browser (plan 12i).
    return run(splitExtensionResults(proof.value).response);
  }
  async function withFresh<T>(
    op: () => Promise<ClientResult<T>>,
    again: () => Promise<ClientResult<unknown>>,
  ): Promise<ClientResult<T>> {
    const first = await op();
    if (first.ok || first.code !== "session_not_fresh") return first;
    const proved = await again();
    if (!proved.ok) return proved;
    return op();
  }
  return {
    session,
    store,
    readRedirectError,
    social: {
      startURL,
      signIn(input) {
        const url = startURL(input);
        if (!url.ok) return url;
        if (!navigate(url.value)) return fail("unexpected", 0);
        return ok({ url: url.value });
      },
      idTokenNonce,
      oneTapNonce: () => idTokenNonce({ provider: "google" }),
      // The token and the nonce go in the JSON body only: no URL and no log line holds them.
      idToken: ({ provider, ...body }) => {
        if (!PROVIDER_NAME_RE.test(provider)) return Promise.resolve(fail("invalid_body", 0));
        return changes(
          send<SignInJSON | TwoFactorChallengeJSON>(
            "social.idToken",
            body,
            undefined,
            undefined,
            undefined,
            { provider },
          ),
        );
      },
    },
    signIn: {
      async password(input) {
        const r = await password.signIn(input);
        if (!r.ok) return r;
        // A 200 of another shape answers unexpected, never a throw (final review, m1).
        const v: unknown = r.value;
        if (!isRecord(v)) return fail("unexpected", 200);
        if (!("twoFactor" in v)) {
          if (!(isPublicSession(v) && typeof (v as { token?: unknown }).token === "string"))
            return fail("unexpected", 200);
          return ok({
            kind: "session",
            session: r.value as { token: string } & PublicSessionJSON,
          });
        }
        const t = v.twoFactor;
        if (
          !isRecord(t) ||
          typeof t.challenge !== "string" ||
          typeof t.expiresAt !== "string" ||
          !Array.isArray(t.methods)
        )
          return fail("unexpected", 200);
        const { challenge, expiresAt, methods } = t as TwoFactorChallengeJSON["twoFactor"];
        return ok({
          kind: "second-factor",
          challenge,
          expiresAt,
          methods,
          verify: (factor, o = {}) =>
            totp.verify({
              challenge,
              ...("code" in factor
                ? { code: factor.code }
                : "backupCode" in factor
                  ? { backupCode: factor.backupCode }
                  : { emailCode: factor.emailCode }),
              ...(o.trustDevice !== undefined ? { trustDevice: o.trustDevice } : {}),
            }),
        });
      },
    },
    // The empty object makes the content type JSON and the body harmless to read; the router's POST Origin rule still applies.
    signOut: () => changes(send<{ ok: true }>("signOut", {})),
    magicLink: {
      request: ({ captchaToken, ...rest }) =>
        send<{ sent: true }>("magicLink.request", rest, undefined, captchaHeader(captchaToken)),
      verify: ({ token, trustDevice }) =>
        changes(
          send<(PublicSessionJSON & Via) | TwoFactorChallengeJSON>("magicLink.verify", {
            token,
            ...(trustDevice !== undefined ? { trustDevice } : {}),
          }),
        ),
    },
    handoff: {
      // The redeem answers the session and its bearer token: another shape is not a sign-in.
      redeem: (input) =>
        changes(
          send<{ token: string } & PublicSessionJSON>("handoff.redeem", input).then((r) =>
            r.ok && !(isPublicSession(r.value) && typeof r.value.token === "string")
              ? fail("unexpected", 200)
              : r,
          ),
        ),
    },
    passkey: {
      async register(input = {}) {
        // A browser refuses a create while a get waits, so end a waiting autofill first (plan 11d Task 6 re-review, N3).
        pending?.abort();
        pending = null;
        // Rule B: the proof prompt, when the server asks for it, comes before the create prompt.
        const options = await withPasskeyProof((passkey) =>
          send<PublicKeyCredentialCreationOptionsJSON>("passkey.register.options", {
            ...(input.hints !== undefined ? { hints: input.hints } : {}),
            ...(passkey !== undefined ? { passkey } : {}),
          }),
        );
        if (!options.ok) return options;
        const response = await ceremony(() => webauthn.create(options.value));
        if (!response.ok) return response;
        // A PRF output or a large blob stays in the browser (plan 12i).
        const sent = splitExtensionResults(response.value).response;
        // The verify answers `passkey_proof_required` when the registration started before the
        // account had a passkey, and the account has one now (P34). The client does not retry
        // here: the app starts the registration again. The authenticator can keep a credential
        // that the server does not know, and the person can remove it there.
        return part<{ passkey: PasskeySummaryJSON }, "passkey.register.verify">(
          "passkey.register.verify",
          { response: sent, ...(input.name !== undefined ? { name: input.name } : {}) },
        );
      },
      async signIn(input = {}) {
        const body = {
          ...(input.hints !== undefined ? { hints: input.hints } : {}),
          ...(input.extensions !== undefined ? { extensions: input.extensions } : {}),
        };
        // The RP ID of the options: the input of signalUnknownCredential below.
        let rpId: string | undefined;
        const response = await assertion(async () => {
          const options = await send<PublicKeyCredentialRequestOptionsJSON>(
            "passkey.signIn.options",
            body,
          );
          if (options.ok) rpId = options.value.rpId;
          return options;
        }, input.autofill === true);
        if (!response.ok) return response;
        // A PRF output or a large blob stays in the browser (plan 12i).
        const split = splitExtensionResults(response.value);
        const signedIn = await changes(
          send<PublicSessionJSON & Via>("passkey.signIn.verify", { response: split.response }),
        );
        if (signedIn.ok && input.onExtensionResults) input.onExtensionResults(split.results);
        // The server holds no such credential: the device may remove it (WebAuthn Level 3).
        if (!signedIn.ok && signedIn.code === "passkey_unknown" && rpId !== undefined)
          await signalPasskeys("signalUnknownCredential", {
            rpId,
            credentialId: response.value.id,
          });
        return signedIn;
      },
      async signUp({ name, hints, captchaToken }) {
        // A browser refuses a create while a get waits, as at the register.
        pending?.abort();
        pending = null;
        const options = await send<PublicKeyCredentialCreationOptionsJSON>(
          "passkey.signUp.options",
          { name, ...(hints !== undefined ? { hints } : {}) },
          undefined,
          captchaHeader(captchaToken),
        );
        if (!options.ok) return options;
        const response = await ceremony(() => webauthn.create(options.value));
        if (!response.ok) return response;
        const sent = splitExtensionResults(response.value).response;
        return changes(send<PublicSessionJSON & Via>("passkey.signUp.verify", { response: sent }));
      },
      signalUnknown: (input) => signalPasskeys("signalUnknownCredential", input),
      abort() {
        pending?.abort();
        pending = null;
      },
    },
    passkeys: {
      list: () => part<{ passkeys: PasskeySummaryJSON[] }, "passkeys.list">("passkeys.list"),
      delete: ({ id }) =>
        withPasskeyProof((passkey) =>
          send<{ ok: true }>("passkeys.delete", passkey !== undefined ? { id, passkey } : { id }),
        ),
      rename: ({ id, name }) => part("passkeys.rename", { id, name }, undefined, isPasskeyAnswer),
      async sync() {
        const r = await shaped(send<unknown>("passkeys.sync"), isSignalInputs);
        if (!r.ok) return r;
        const signaled = await signalPasskeys("signalAllAcceptedCredentials", {
          rpId: r.value.rpId,
          userId: r.value.userHandle,
          allAcceptedCredentialIds: r.value.passkeys.map((p) => p.credentialId),
        });
        return ok({ signaled });
      },
      async signalDetails() {
        const r = await shaped(send<unknown>("passkeys.signalDetails"), isSignalInputs);
        if (!r.ok) return r;
        const signaled = await signalPasskeys("signalCurrentUserDetails", {
          rpId: r.value.rpId,
          userId: r.value.userHandle,
          name: r.value.userName,
          displayName: r.value.userDisplayName,
        });
        return ok({ signaled });
      },
    },
    password,
    emailOtp: {
      request: ({ email, captchaToken }) =>
        send<{ sent: true }>("emailOtp.request", { email }, undefined, captchaHeader(captchaToken)),
      verify: ({ email, code, trustDevice }) =>
        changes(
          send<SignInJSON | TwoFactorChallengeJSON>("emailOtp.verify", {
            email,
            code,
            ...(trustDevice !== undefined ? { trustDevice } : {}),
          }),
        ),
      requestReset: ({ email, captchaToken }) =>
        send<{ sent: true }>(
          "emailOtp.requestReset",
          { email },
          undefined,
          captchaHeader(captchaToken),
        ),
      reset: ({ email, code, password, trustDevice }) =>
        changes(
          send<({ token: string } & PublicSessionJSON) | TwoFactorChallengeJSON>("emailOtp.reset", {
            email,
            code,
            password,
            ...(trustDevice !== undefined ? { trustDevice } : {}),
          }),
        ),
    },
    organizations: {
      create: ({ metadata, ...rest }) =>
        send<{ organization: OrganizationJSON; member: MemberJSON }>("organizations.create", {
          ...rest,
          ...(metadata !== undefined ? { metadata } : {}),
        }),
      list: () =>
        part<
          { organizations: { organization: OrganizationJSON; role: string }[] },
          "organizations.list"
        >("organizations.list"),
      update: ({ metadata, name, slug, organizationId }) =>
        part<{ organization: OrganizationJSON }, "organizations.update">("organizations.update", {
          organizationId,
          ...(name !== undefined ? { name } : {}),
          ...(slug !== undefined ? { slug } : {}),
          ...(metadata !== undefined ? { metadata } : {}),
        }),
      // Core clears the active organization when it is deleted, so the session data changes.
      delete: (input) => changes(send<{ ok: true }>("organizations.delete", input)),
      members: {
        list: (input) =>
          part<{ members: MemberJSON[] }, "organizations.members.list">(
            "organizations.members.list",
            undefined,
            { organizationId: input.organizationId },
          ),
        add: (input) =>
          part<{ member: MemberJSON }, "organizations.members.add">(
            "organizations.members.add",
            input,
          ),
        role: (input) =>
          part<{ member: MemberJSON }, "organizations.members.role">(
            "organizations.members.role",
            input,
          ),
        // A member who leaves the active organization loses it from the session.
        remove: (input) => changes(send<{ ok: true }>("organizations.members.remove", input)),
      },
      invitations: {
        invite: (input) =>
          part<{ invitation: InvitationJSON }, "organizations.invitations.invite">(
            "organizations.invitations.invite",
            input,
          ),
        list: (input) =>
          part<{ invitations: InvitationJSON[] }, "organizations.invitations.list">(
            "organizations.invitations.list",
            undefined,
            { organizationId: input.organizationId },
          ),
        revoke: (input) => send<{ ok: true }>("organizations.invitations.revoke", input),
        accept: (input) =>
          send<{ organization: OrganizationJSON; member: MemberJSON }>(
            "organizations.invitations.accept",
            input,
          ),
        decline: (input) => send<{ ok: true }>("organizations.invitations.decline", input),
      },
      setActive: (input) => changes(send<PublicSessionJSON>("organizations.setActive", input)),
      hasPermission: (input) =>
        part<{ success: boolean }, "organizations.hasPermission">(
          "organizations.hasPermission",
          input,
        ),
      permissions: (input) =>
        send<{ role: string | null; permissions: Record<string, string[]> }>(
          "organizations.permissions",
          undefined,
          { organizationId: input.organizationId },
        ),
      checkSlug: (input) =>
        send<{ slug: string | null; status: "available" | "taken" | "reserved" | "invalid" }>(
          "organizations.checkSlug",
          input,
        ),
      roles: {
        list: (input) =>
          part<{ roles: RoleJSON[] }, "organizations.roles.list">(
            "organizations.roles.list",
            undefined,
            { organizationId: input.organizationId },
          ),
        get: (input) =>
          part<{ role: RoleJSON }, "organizations.roles.get">(
            "organizations.roles.get",
            undefined,
            {
              organizationId: input.organizationId,
              name: input.name,
            },
          ),
        create: (input) =>
          part<{ role: RoleJSON }, "organizations.roles.create">(
            "organizations.roles.create",
            input,
          ),
        update: (input) =>
          part<{ role: RoleJSON }, "organizations.roles.update">(
            "organizations.roles.update",
            input,
          ),
        delete: (input) => send<{ ok: true }>("organizations.roles.delete", input),
      },
      teams: {
        list: (input) =>
          part<{ teams: TeamJSON[] }, "organizations.teams.list">(
            "organizations.teams.list",
            undefined,
            { organizationId: input.organizationId },
          ),
        create: (input) =>
          part<{ team: TeamJSON }, "organizations.teams.create">(
            "organizations.teams.create",
            input,
          ),
        update: (input) =>
          part<{ team: TeamJSON }, "organizations.teams.update">(
            "organizations.teams.update",
            input,
          ),
        // Core clears the active team when its team is deleted, so the session data changes.
        delete: (input) => changes(send<{ ok: true }>("organizations.teams.delete", input)),
        members: {
          list: (input) =>
            part<{ members: TeamMemberJSON[] }, "organizations.teams.members.list">(
              "organizations.teams.members.list",
              undefined,
              { teamId: input.teamId },
            ),
          add: (input) =>
            part<{ member: TeamMemberJSON }, "organizations.teams.members.add">(
              "organizations.teams.members.add",
              input,
            ),
          // A member who leaves the active team loses it from the session.
          remove: (input) =>
            changes(send<{ ok: true }>("organizations.teams.members.remove", input)),
        },
        setActive: (input) =>
          changes(send<PublicSessionJSON>("organizations.teams.setActive", input)),
        mine: () =>
          part<{ teams: TeamJSON[] }, "organizations.teams.mine">("organizations.teams.mine"),
      },
      tokens: {
        create: ({ expiresInDays, metadata, ...rest }) =>
          send<{ token: string; apiToken: OrganizationTokenSummaryJSON }>(
            "organizations.tokens.create",
            {
              ...rest,
              ...(expiresInDays !== undefined ? { expiresInDays } : {}),
              ...(metadata !== undefined ? { metadata } : {}),
            },
          ),
        list: (input) =>
          part<{ tokens: OrganizationTokenSummaryJSON[] }, "organizations.tokens.list">(
            "organizations.tokens.list",
            undefined,
            { organizationId: input.organizationId },
          ),
        update: (input) => send<OrganizationTokenSummaryJSON>("organizations.tokens.update", input),
        revoke: (input) => send<{ ok: true }>("organizations.tokens.revoke", input),
        current: () =>
          send<{ organization: OrganizationJSON; apiToken: OrganizationTokenSummaryJSON }>(
            "organizations.tokens.current",
          ),
      },
      audit,
    },
    tokens: {
      create: ({ expiresInDays, organizationId, permissions, metadata, ...rest }) =>
        send<{ token: string; apiToken: ApiTokenSummaryJSON }>("tokens.create", {
          ...rest,
          ...(expiresInDays !== undefined ? { expiresInDays } : {}),
          ...(organizationId !== undefined ? { organizationId } : {}),
          ...(permissions !== undefined ? { permissions } : {}),
          ...(metadata !== undefined ? { metadata } : {}),
        }),
      list: () => part<{ tokens: ApiTokenSummaryJSON[] }, "tokens.list">("tokens.list"),
      revoke: (input) => send<{ ok: true }>("tokens.revoke", input),
      update: (input) => send<ApiTokenSummaryJSON>("tokens.update", input),
      current: () =>
        send<{ user: PublicSession["user"]; apiToken: ApiTokenSummaryJSON }>("tokens.current"),
    },
    jwt: {
      token: () => send<{ token: string }>("jwt.token"),
    },
    oauth: {
      grants: async () => {
        const r = await part<{ grants: OAuthGrantJSON[] }, "oauth.grants">("oauth.grants");
        return r.ok ? ok(withApprovalFields(r.value)) : r;
      },
      // The two keys only, as given: the server answers invalid_body for both or neither.
      revoke: (input) =>
        send<{ ok: true }>("oauth.revoke", { clientId: input.clientId, grantId: input.grantId }),
      // No `after` key with no cursor: the server reads the start, "0".
      receipts: ({ grantId, after }) =>
        shaped(
          send<unknown>("oauth.receipts", undefined, {
            grantId,
            ...(after !== undefined ? { after } : {}),
          }),
          isReceiptPage,
        ),
      clearTaint: ({ grantId }) => send<{ ok: true }>("oauth.clearTaint", { grantId }),
      async approvalPasskey({ id }) {
        // The shared get ceremony of reauth.passkey: it ends a waiting autofill first.
        const response = await assertion(() =>
          shaped(send<unknown>("oauth.approvalPasskey", { id }), isRequestOptions),
        );
        return response.ok ? ok({ passkey: response.value }) : response;
      },
    },
    totp,
    secondFactor: {
      passkey: {
        async enable({ password }) {
          // The enable's proof is a sign-in assertion by a passkey of this user (plan 12c).
          const response = await assertion(() =>
            send<PublicKeyCredentialRequestOptionsJSON>("secondFactor.passkey.enable.options", {}),
          );
          if (!response.ok) return response;
          // The ended sessions are in other browsers; this origin's tabs share the cookie. The wrap keeps parity with `totp.enable`.
          return changes(
            send<SecondFactorEnableJSON>("secondFactor.passkey.enable.verify", {
              password,
              response: response.value,
            }),
          );
        },
        async verify({ challenge, trustDevice }) {
          const response = await assertion(() =>
            send<PublicKeyCredentialRequestOptionsJSON>("secondFactor.passkey.verify.options", {
              challenge,
            }),
          );
          if (!response.ok) return response;
          // The passkey verify of a challenge opens a session, as `totp.verify` does.
          return changes(
            send<TwoFactorSessionJSON>("secondFactor.passkey.verify.verify", {
              challenge,
              passkey: response.value,
              ...(trustDevice !== undefined ? { trustDevice } : {}),
            }),
          );
        },
      },
      email: {
        enable: ({ password }) =>
          changes(send<SecondFactorEnableJSON>("secondFactor.email.enable", { password })),
        send: ({ challenge }) => send<{ sent: true }>("secondFactor.email.send", { challenge }),
      },
      disable: ({ method, password }) =>
        send<{ ok: true; methods: ("totp" | "passkey" | "email")[] }>("secondFactor.disable", {
          method,
          password,
        }),
    },
    sessions,
    reauth,
    user,
    username,
    phone,
    anonymous,
    identities,
    // A switch and a sign-out change the session of the browser, so the store reads again.
    multiSession: {
      list: () =>
        part<{ sessions: BrowserSessionJSON[] }, "multiSession.list">(
          "multiSession.list",
          undefined,
          undefined,
          isBrowserSessions,
        ),
      switch: ({ sessionId }) =>
        changes(
          shaped(send<unknown>("multiSession.switch", { sessionId }), (v): v is PublicSessionJSON =>
            isPublicSession(v),
          ),
        ),
      signOut: ({ sessionId }) =>
        changes(shaped(send<unknown>("multiSession.signOut", { sessionId }), isOkTrue)),
    },
    lastMethod() {
      const read =
        options.cookies ??
        (() => (globalThis as { document?: { cookie?: unknown } }).document?.cookie);
      const cookies = read();
      if (typeof cookies !== "string") return null;
      const value = cookieValue(cookies, options.lastMethodCookie ?? DEFAULT_LAST_METHOD_COOKIE);
      // The cookie is readable by page script, so its value is checked against the closed set.
      return isLastMethod(value) ? value : null;
    },
    sso: {
      // JSON leaves out a key whose value is undefined, so the body names only the set fields.
      discover: (input) =>
        send<{ sso: true; connectionId: string; start: string } | { sso: false }>(
          "sso.discover",
          input,
        ),
      startURL: ssoStartURL,
      signIn(input) {
        const url = ssoStartURL(input);
        if (!url.ok) return url;
        if (!navigate(url.value)) return fail("unexpected", 0);
        return ok({ url: url.value });
      },
      domains: {
        list: (input) =>
          part<{ domains: SsoDomainJSON[] }, "sso.domains.list">("sso.domains.list", undefined, {
            organizationId: input.organizationId,
          }),
        add: (input) =>
          part<{ domain: SsoDomainJSON }, "sso.domains.add">("sso.domains.add", input),
        verify: (input) =>
          part<{ domain: SsoDomainJSON }, "sso.domains.verify">("sso.domains.verify", input),
        update: (input) =>
          part<{ domain: SsoDomainJSON }, "sso.domains.update">("sso.domains.update", input),
        delete: (input) => send<{ ok: true }>("sso.domains.delete", input),
      },
      connections: {
        list: (input) =>
          part<{ connections: SsoConnectionListedJSON[] }, "sso.connections.list">(
            "sso.connections.list",
            undefined,
            { organizationId: input.organizationId },
          ),
        // Core runs the manager guard before it reads the body. So organizationId
        // travels in the query, not in the body (plan 12l).
        create: ({ organizationId, ...body }) =>
          part<{ connection: SsoConnectionJSON }, "sso.connections.create">(
            "sso.connections.create",
            body,
            { organizationId },
          ),
        // Core runs the manager guard before it reads the body. So the id travels
        // in the query, not in the body (plan 12l).
        update: ({ id, ...body }) =>
          part<{ connection: SsoConnectionJSON }, "sso.connections.update">(
            "sso.connections.update",
            body,
            { id },
          ),
        delete: (input) => send<{ ok: true }>("sso.connections.delete", input),
      },
      setupLinks: {
        // Core runs the manager guard before it reads the body: the organization travels in the query.
        create: ({ organizationId, ...body }) =>
          send<{ id: string; token: string; expiresAt: string }>("sso.setupLinks.create", body, {
            organizationId,
          }),
        list: (input) =>
          part<{ links: SetupLinkJSON[] }, "sso.setupLinks.list">(
            "sso.setupLinks.list",
            undefined,
            { organizationId: input.organizationId },
          ),
        get: (input) =>
          send<{ link: SetupLinkJSON; preview: SetupPreviewJSON }>(
            "sso.setupLinks.get",
            undefined,
            { id: input.id },
          ),
        revoke: (input) => send<{ ok: true }>("sso.setupLinks.revoke", input),
        activate: (input) =>
          part<{ connection: SsoConnectionJSON }, "sso.setupLinks.activate">(
            "sso.setupLinks.activate",
            input,
          ),
      },
      setup: {
        open: (input) => send<{ linkId: string }>("sso.setup.open", input),
        status: (input) =>
          send<SetupStatusJSON>(
            "sso.setup.status",
            undefined,
            input?.run === undefined ? undefined : { run: input.run },
          ),
        domains: {
          add: (input) =>
            part<{ domain: SsoDomainJSON }, "sso.setup.domains.add">(
              "sso.setup.domains.add",
              input,
            ),
          verify: (input) =>
            part<{ domain: SsoDomainJSON }, "sso.setup.domains.verify">(
              "sso.setup.domains.verify",
              input,
            ),
        },
        connection: (input) =>
          part<{ connection: SsoConnectionJSON }, "sso.setup.connection">(
            "sso.setup.connection",
            input,
          ),
        scimToken: () =>
          send<{ id: string; token: string; scimBaseUrl: string }>("sso.setup.scimToken"),
        handback: () => send<{ ok: true }>("sso.setup.handback"),
      },
    },
    scim: {
      tokens: {
        list: (input) =>
          part<{ tokens: ScimTokenJSON[] }, "scim.tokens.list">("scim.tokens.list", undefined, {
            organizationId: input.organizationId,
          }),
        create: (input) =>
          send<{ token: string; id: string; hint: string }>("scim.tokens.create", input),
        revoke: (input) => send<{ ok: true }>("scim.tokens.revoke", input),
      },
    },
    withFresh,
    errors: ERRORS,
  };
}
