import type { ResolvedConfig } from "../config.js";
import { ipKey } from "../limiter/ip-key.js";
import { limit } from "../limiter/limit.js";
import { ACCESS_TOKEN_TYPE, SESSION_JWT_TYPE } from "../primitives/credentials.js";
import {
  constantTimeEqual,
  randomBase64Url,
  randomToken,
  sha256Base64Url,
  sha256Hex,
} from "../primitives/crypto.js";
import type { DpopBinding } from "../primitives/dpop.js";
import { newId } from "../primitives/ids.js";
import { tokenHashClaim } from "../primitives/jwk.js";
import { namedResource, resourceOf } from "../primitives/resource.js";
import { clientRef } from "../redact.js";
import type {
  AgentEndReason,
  AgentGrantRow,
  OAuthClientRow,
  OAuthDeviceRow,
  OAuthTokenRow,
  UserRow,
  VerificationRow,
} from "../schema.js";
import { hasAddress, provedAccount } from "./address.js";
// A cycle of modules: agent-delegate.ts imports this file too. Each side reads the other only inside a function.
import { type ActClaim, actOf } from "./agent-delegate.js";
import { endGrants, endTreesOf, grantLive } from "./agent-grants.js";
import {
  entryOfIssuer,
  issuerOf,
  mintConfig,
  primaryIssuer,
  signToken,
  verifyLocal,
} from "./jwt.js";
import { consentCovers, type OAuthCodeData } from "./oauth-authorize.js";
import type { AuthedClient } from "./oauth-client-auth.js";
import { clientAccessOf, type OAuthClientAccess } from "./oauth-credentials.js";
import { familyEnded, familyStart, revokeFamily } from "./oauth-family.js";
import { ACCESS_TOKEN_URN } from "./oauth-grant-types.js";
import { linkIdToken } from "./oauth-logout.js";
import { type OAuthResult, oauthFail, oauthOf, oauthOk } from "./oauth-result.js";
import { sidFor, subjectFor, userOfSubject } from "./oauth-subject.js";
import { activeBan, bannedFor } from "./operator/ban-rule.js";
import { revokedFor } from "./operator/guards.js";
import { consumeVerification } from "./verification.js";

/**
 * The token endpoint (plan 9g, spec 8.13 item 3): the code exchange with
 * PKCE (RFC 7636 section 4.6), the refresh rotation with family revocation
 * on reuse (draft-ietf-oauth-v2-1-16 section 4.3.1, read 2026-10-13),
 * revocation (RFC 7009, read 2026-10-13), and the access token check of the
 * resource server. An access token is a JWT with `typ: "at+jwt"` and the
 * claims of RFC 9068 section 2.2 (read 2026-10-13); it cannot be revoked and
 * lives `oauth.accessTtlMinutes`.
 */

// Moved to primitives/credentials.ts (plan 11d); still exported here.
export { ACCESS_TOKEN_TYPE };
export const REFRESH_PREFIX = "or_";
const REFRESH_RE = /^or_[A-Za-z0-9_-]{43}$/;
const CODE_RE = /^oc_[A-Za-z0-9_-]{43}$/;
/** RFC 7636 section 4.1: 43 to 128 unreserved characters. */
const VERIFIER_RE = /^[A-Za-z0-9._~-]{43,128}$/;
export const TOKEN_PER_IP = { seconds: 900, max: 60 };
const DAY_MS = 86_400_000;

export interface TokenAnswer {
  access_token: string;
  /** RFC 8693 section 2.2.1: the type of the issued token. Only the answer of a delegation has it (plan 14a). */
  issued_token_type?: string;
  /** `DPoP` for a token bound to the key of a proof (RFC 9449 section 5). */
  token_type: "Bearer" | "DPoP";
  expires_in: number;
  scope: string;
  refresh_token?: string;
  id_token?: string;
}

/** The caller of a valid access token. */
export interface OAuthAccess {
  user: UserRow;
  clientId: string;
  scopes: string[];
  /** The token's `aud`: one of `oauth.resources`. */
  resource: string;
  /** The token's `jti`. */
  tokenId: string;
  expiresAt: Date;
  /** The `cnf.jkt` of a DPoP-bound token (RFC 9449 section 6.1), or null. */
  dpopJkt: string | null;
  /**
   * The agent grant of a token with `gid` (plan 14a): its id and its
   * purpose. Null for each other token. `resolveAccessToken` gives it only
   * while the grant is live.
   */
  agent: { grantId: string; purpose: string } | null;
}

interface Grant {
  user: UserRow;
  /** The client of the grant: its id and its subject type. */
  client: OAuthClientRow;
  /** The scopes of this access token. */
  scopes: string[];
  /** The scopes of the grant, which a new refresh row keeps. */
  grantScopes: string[];
  resource: string;
  nonce: string | null;
  sessionId: string | null;
  /** The `auth_time` of the ID token in seconds, or null: none (plan 12e). */
  authTime: number | null;
  /** The id of the code row at the code exchange; the family of the spent row at a refresh; a new id at a delegation. */
  familyId: string;
  /** The spent refresh row at a refresh; null at the code exchange and the device poll, which alone answer an ID token. */
  spentId: string | null;
  /** The spent device row at a device poll (plan 12e); null for the other grants. */
  deviceId: string | null;
  /** The key of the request's proof: the access token gets `cnf.jkt` (plan 12e). */
  dpop: DpopBinding | null;
  /** The refresh row keeps the key of `dpop`: a public client's (RFC 9449 section 5). */
  bindRefresh: boolean;
  /**
   * The agent grant of a delegation (plan 14a), or null for a grant of a
   * consent. `refresh` is the rule of R21, which the delegation decides.
   * `sub` is the user id, or the pairwise subject of the grant's client: the
   * `sub` of the subject token for the same client, else of the other client (Task 7).
   */
  agent: { row: AgentGrantRow; act: ActClaim; refresh: boolean; sub: string } | null;
}

const strings = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every((x) => typeof x === "string");

/** The data of a code row, or null when a field is missing or of another type. */
function codeData(row: VerificationRow): OAuthCodeData | null {
  const d = row.data;
  if (!d) return null;
  const { clientId, redirectUri, scopes, resource, userId, sessionId } = d;
  const nullable = (v: unknown) => (v === null ? null : typeof v === "string" ? v : undefined);
  const nonce = nullable(d.nonce);
  const codeChallenge = nullable(d.codeChallenge);
  // A code of a core before plan 12e Task 9 has no dpopJkt and binds no key.
  const dpopJkt = d.dpopJkt === undefined ? null : nullable(d.dpopJkt);
  // A code of a core before plan 12e Task 12 has no authTime: its ID token has no auth_time.
  const authTime = d.authTime ?? null;
  // A code of a core before plan 12i Task 18 has no issuer: the primary minted it.
  const issuer = d.issuer === undefined ? null : nullable(d.issuer);
  if (
    typeof clientId !== "string" ||
    typeof redirectUri !== "string" ||
    codeChallenge === undefined ||
    !strings(scopes) ||
    typeof resource !== "string" ||
    typeof userId !== "string" ||
    typeof sessionId !== "string" ||
    nonce === undefined ||
    dpopJkt === undefined ||
    issuer === undefined ||
    (authTime !== null && !Number.isSafeInteger(authTime))
  )
    return null;
  return {
    clientId,
    redirectUri,
    codeChallenge,
    scopes,
    resource,
    userId,
    nonce,
    sessionId,
    dpopJkt,
    authTime: authTime as number | null,
    issuer,
  };
}

/**
 * True when the IP is past `TOKEN_PER_IP` at the token and revoke routes.
 * The route asks before the client auth, so a failed auth counts too.
 */
export const tokenLimited = async (config: ResolvedConfig, ip: string | null) =>
  !(await limit(config, "oauth-token:ip", ipKey(ip), TOKEN_PER_IP));

/**
 * The user, while it exists, its address is verified, and no ban is active
 * (plan 12f). The refresh grant, the code exchange, the device poll, and
 * introspection read it. `issuedAt` is the time of the row that grants the
 * tokens. With it, the call also refuses a row from before the end of the
 * last ban (`bannedFor`, ruling 29). The ban deleted every such row, so it is a row
 * that a race wrote beside the ban. It gives no token after the unban or
 * the end either. The refresh grant and introspection pass the start of
 * the family (ruling 56 of plan 12d).
 */
export async function liveUser(
  config: ResolvedConfig,
  userId: string,
  issuedAt?: Date,
): Promise<UserRow | null> {
  const user = await config.storage.findOne("user", [{ field: "id", op: "eq", value: userId }]);
  return user && userStands(config, user, issuedAt) ? user : null;
}

/**
 * The rule of `liveUser` on a row that the caller read in this request, with
 * no storage call. The delegation reads the user through `resolveAccessToken`
 * (plan 14a), so a second read gives nothing more.
 */
export function userStands(config: ResolvedConfig, user: UserRow, issuedAt?: Date): boolean {
  // No session here: the user row's rule (plan 12p). The grant needed a proved session at the authorize.
  if (!provedAccount({ user }) || activeBan(user, config.clock.now())) return false;
  return !(issuedAt && bannedFor(user, issuedAt));
}

/**
 * True when a SCIM deactivate ended the access of the user after the family
 * of `row` began (ruling 55 of plan 12d). The deactivate ends the families
 * that fit its budget. A pending-end row names the rest until the sweep,
 * and this door refuses them, as `revokedFor` refuses a session. It reads
 * the start of the family, so a race row of an old family is refused too.
 * The refresh grant and introspection read it. After the sweep the record
 * of the act refuses such a family (ruling 56). The code exchange and the
 * device poll read it too, with the code or the device row as the start of
 * the family (ruling 69): the small round of a raced deprovision deletes
 * neither.
 *
 * The cost: a family that began after the last write of the user reads
 * nothing more, +0 D1 queries. A family that began at or before that write
 * reads the rows once, +1 D1 query per refresh, per introspection, per
 * code exchange, and per device poll that gets this far.
 */
export function familyRevoked(
  config: ResolvedConfig,
  user: UserRow,
  row: Pick<OAuthTokenRow, "familyId" | "createdAt">,
): Promise<boolean> {
  return revokedFor(config, user, { createdAt: familyStart(row) });
}

/**
 * The scopes of a refresh grant that this config still serves, or null when
 * none is left but `offline_access` (ruling 30 of plan 12e). That scope only
 * keeps the grant, so a token of it alone serves nothing. The client then
 * starts a new authorization.
 *
 * A row can hold `delegate` from an app scope of that name of the time of
 * `agents: false`. This does not check `oauthConsent.delegateAt` (ruling
 * T19-R1): the refresh reads no consent row, and the string is a consent
 * that the user gave. The capability of `delegate` is a grant for another
 * client, and its gate is the delegation (`consentGives` in
 * `agent-delegate.ts`). That gate reads the consent row and needs the date.
 * The other direction (ruling T19-R5 of plan 14a): with `agents` off and an
 * app scope `delegate`, a row with a date does not cover the app scope, and
 * the gate is the next consent page. A refresh still serves the name, so a
 * token from before holds the app scope until its family ends.
 */
export function servedGrantScopes(
  config: ResolvedConfig,
  scopes: readonly string[],
): string[] | null {
  const served = scopes.filter((s) => oauthOf(config).scopes.has(s));
  return served.some((s) => s !== "offline_access") ? served : null;
}

/**
 * The refresh row of `token`, or null for a token of another form, an
 * unknown one, or one of an ended family. The refresh grant, the revoke,
 * and introspection read rows here, so a row that a failed family delete
 * left behind serves none of them.
 */
export async function refreshRowOf(
  config: ResolvedConfig,
  token: string,
): Promise<OAuthTokenRow | null> {
  if (!REFRESH_RE.test(token)) return null;
  const row = await config.storage.findOne("oauthToken", [
    { field: "tokenHash", op: "eq", value: await sha256Hex(token) },
  ]);
  if (row && (await familyEnded(config, row.familyId))) return null;
  return row;
}

/**
 * The live agent grant of a refresh row with `grantId` (plan 14a Task 8), or
 * null. One read. A grant that is gone, ended, or past its `expiresAt` gives
 * null, and so does a grant whose user, client, or resource is not the row's:
 * core never writes such a row, so it serves nothing. With `agents` off, no
 * grant serves. The refresh grant, introspection, and `stillGranted` read it.
 */
export async function grantOfRefresh(
  config: ResolvedConfig,
  row: Pick<OAuthTokenRow, "grantId" | "userId" | "clientId" | "resource">,
): Promise<AgentGrantRow | null> {
  if (config.agents === null || row.grantId === null) return null;
  const grant = await config.storage.findOne("agentGrant", [
    { field: "id", op: "eq", value: row.grantId },
  ]);
  if (
    !grant ||
    !grantLive(grant, config.clock.now()) ||
    grant.userId !== row.userId ||
    grant.clientId !== row.clientId ||
    grant.resource !== row.resource
  )
    return null;
  return grant;
}

async function writeRefresh(
  config: ResolvedConfig,
  g: Grant,
  now: Date,
): Promise<{ token: string; id: string }> {
  const oauth = oauthOf(config);
  const token = randomToken(REFRESH_PREFIX);
  const id = newId(now);
  const life = now.getTime() + oauth.refreshTtlDays * DAY_MS;
  await config.storage.create("oauthToken", {
    id,
    tokenHash: await sha256Hex(token),
    familyId: g.familyId,
    userId: g.user.id,
    clientId: g.client.id,
    scopes: g.grantScopes,
    resource: g.resource,
    // The refresh row of an agent grant never outlives the grant (plan 14a, R21).
    expiresAt: new Date(g.agent === null ? life : Math.min(life, g.agent.row.expiresAt.getTime())),
    usedAt: null,
    // The spent row of a refresh, so the reuse window finds its child; null at the code exchange.
    parentId: g.spentId,
    // RFC 9449 section 5: a public client's refresh token is bound to the key
    // of its proof. A confidential client's stays unbound: the client auth at
    // each refresh already ties it to the client.
    dpopJkt: g.bindRefresh && g.dpop !== null ? g.dpop.jkt : null,
    // A grant of a consent has no agent grant (plan 14a). An agent grant has one family.
    grantId: g.agent === null ? null : g.agent.row.id,
    createdAt: now,
    updatedAt: now,
  });
  return { token, id };
}

/**
 * True while the grant still stands. At a refresh, the spent row exists.
 * At the code exchange, the code row (its id is the family id) exists, and
 * the consent of the user for the client exists. At a device poll, the
 * device row and the consent exist. A grant revoke deletes the consent, the
 * refresh rows, and the device rows (`revokeGrant`). A reset or a password
 * change deletes the refresh rows, the code rows, and the device rows
 * (`deleteOAuthTokens`). At the refresh of an agent grant, the grant is
 * still live too (plan 14a Task 8): an end of the grant that ran during the
 * refresh reaches the new row here.
 */
async function stillGranted(config: ResolvedConfig, g: Grant): Promise<boolean> {
  // This read runs after the write of the new row. See revokeFamily for why it closes the race.
  if (await familyEnded(config, g.familyId)) return false;
  if (g.spentId !== null) {
    const spent = await config.storage.findOne("oauthToken", [
      { field: "id", op: "eq", value: g.spentId },
    ]);
    return spent !== null && (g.agent === null || (await grantOfRefresh(config, spent)) !== null);
  }
  if (g.deviceId !== null) {
    // The device row stays after its spend, as a code row does. A reset, a
    // change, or a grant revoke that ran during this poll deleted it.
    if (
      !(await config.storage.findOne("oauthDevice", [{ field: "id", op: "eq", value: g.deviceId }]))
    )
      return false;
  } else if (
    // A reset or a password change that ran during this exchange deleted the code row it spent.
    !(await config.storage.findOne("verification", [{ field: "id", op: "eq", value: g.familyId }]))
  )
    return false;
  return (
    (await config.storage.findOne("oauthConsent", [
      { field: "clientId", op: "eq", value: g.client.id },
      { field: "userId", op: "eq", value: g.user.id },
    ])) !== null
  );
}

/**
 * The `exp` of the access token of an agent grant: `agents.accessTtlMinutes`
 * after `iat`, and never after the grant's `expiresAt` (plan 14a).
 */
function agentExp(config: ResolvedConfig, row: AgentGrantRow, iat: number): number {
  if (config.agents === null) throw new Error("authtempo: agents is off");
  return Math.min(
    iat + config.agents.accessTtlMinutes * 60,
    Math.floor(row.expiresAt.getTime() / 1000),
  );
}

/**
 * The tokens of a new agent grant (plan 14a Task 5): the access token with
 * `gid`, `purpose`, and `act`, and a refresh token of a new family when
 * `refresh` is true. The family id is a new id of `newId`, so `familyStart`
 * reads the time of the delegation. The caller wrote the row, and it checks
 * the parent again after this call.
 *
 * `client` is the client of the grant (Task 7): the caller, or the other
 * client of `target_client_id`. `confidential` is true for a client with
 * credentials: the method of the request for the caller, the `authMethod`
 * of the row for another client.
 */
export function issueGrantTokens(
  config: ResolvedConfig,
  input: {
    user: UserRow;
    client: OAuthClientRow;
    confidential: boolean;
    row: AgentGrantRow;
    act: ActClaim;
    refresh: boolean;
    /** The `sub` of the grant's client: the user id, or its pairwise subject. */
    sub: string;
    /** The key of the grant: `cnf.jkt` of the access token. */
    dpop: DpopBinding | null;
  },
): Promise<OAuthResult<TokenAnswer>> {
  const { row } = input;
  return issueTokens(config, {
    user: input.user,
    client: input.client,
    scopes: row.scopes,
    grantScopes: row.scopes,
    resource: row.resource,
    nonce: null,
    sessionId: null,
    authTime: null,
    familyId: newId(config.clock.now()),
    spentId: null,
    deviceId: null,
    dpop: input.dpop,
    bindRefresh: !input.confidential,
    agent: { row, act: input.act, refresh: input.refresh, sub: input.sub },
  });
}

/** The access token, a refresh token with `offline_access`, and an ID token with `openid` at the code exchange. */
async function issueTokens(config: ResolvedConfig, g: Grant): Promise<OAuthResult<TokenAnswer>> {
  const oauth = oauthOf(config);
  const { alg } = mintConfig(config);
  const now = config.clock.now();
  const iat = Math.floor(now.getTime() / 1000);
  const exp =
    g.agent === null ? iat + oauth.accessTtlMinutes * 60 : agentExp(config, g.agent.row, iat);
  // A client without the refresh grant gets no refresh token (review m1 of plan 12e).
  // So its scope names no offline_access (RFC 6749 section 5.1, ruling 58).
  const refreshes = g.client.grantTypes.includes("refresh_token");
  const scope = (refreshes ? g.scopes : g.scopes.filter((s) => s !== "offline_access")).join(" ");
  const issuer = issuerOf(config);
  // The user id, or the pairwise subject of the client's sector (plan 12e). A
  // delegation names the `sub` of the grant's client (T5-R1, Task 7).
  const sub = g.agent !== null ? g.agent.sub : await subjectFor(config, g.user.id, g.client);
  const access = await signToken(config, ACCESS_TOKEN_TYPE, {
    iss: issuer,
    sub,
    aud: g.resource,
    client_id: g.client.id,
    scope,
    iat,
    exp,
    jti: randomBase64Url(16),
    ...(g.dpop !== null ? { cnf: { jkt: g.dpop.jkt } } : {}),
    // Plan 14a: the grant, its purpose, and the chain of actors (RFC 8693 section 4.1).
    ...(g.agent !== null
      ? { gid: g.agent.row.id, purpose: g.agent.row.purpose, act: g.agent.act }
      : {}),
  });
  const answer: TokenAnswer = {
    access_token: access,
    // RFC 8693 section 2.2.1: the answer of the exchange. A refresh of a grant answers as a refresh.
    ...(g.agent !== null && g.spentId === null ? { issued_token_type: ACCESS_TOKEN_URN } : {}),
    token_type: g.dpop !== null ? "DPoP" : "Bearer",
    expires_in: exp - iat,
    scope,
  };
  // A refresh row only for a client of the refresh grant (review m1 of plan 12e).
  // The delegation decides it by R21 of plan 14a: the root of the tree had offline_access.
  if (g.agent === null ? g.grantScopes.includes("offline_access") && refreshes : g.agent.refresh) {
    const fresh = await writeRefresh(config, g, now);
    // The race of refreshGrant: a reuse, a reset, or a grant revoke deleted
    // the family before this write, so the spent row is gone. At the code
    // exchange, a grant revoke deleted the consent. The new row goes too,
    // and the request fails. A delegation is a new family that no other
    // request knows; it checks its parent itself after this call (plan 14a).
    // The refresh of an agent grant (spentId set) runs the check (Task 8).
    if ((g.agent === null || g.spentId !== null) && !(await stillGranted(config, g))) {
      try {
        await config.storage.delete("oauthToken", [{ field: "id", op: "eq", value: fresh.id }]);
      } catch (e) {
        // The row was never answered, so no client holds its token; the sweep
        // deletes it at its `expiresAt`. The answer stays `invalid_grant`.
        config.observe.emit({
          name: "oauth.refresh_delete_failed",
          rowId: fresh.id,
          errorClass: e,
        });
      }
      return oauthFail("invalid_grant");
    }
    answer.refresh_token = fresh.token;
  }
  // OIDC Core 1.0 section 3.1.3.3: an ID token at the code exchange and the device poll.
  // A refresh answers none, and a delegation answers none (plan 14a).
  if (g.agent === null && g.spentId === null && g.scopes.includes("openid")) {
    // The config refuses ML-DSA-44 with `oauth` (plan 17a, decision D2): no rule gives its at_hash.
    if (alg === "ML-DSA-44") throw new Error("authtempo: ML-DSA-44 signs no ID token");
    // Before the ID token: once the client holds its sid, a logout of the session reaches it (Task 16).
    // The link stores the sid, and a second ID token of the pair carries the stored one (ruling 57).
    let sid = g.sessionId === null ? null : await sidFor(config, g.sessionId, g.client);
    if (g.sessionId !== null && sid !== null && g.client.backchannelLogoutUri !== null)
      sid = await linkIdToken(config, {
        sessionId: g.sessionId,
        clientId: g.client.id,
        userId: g.user.id,
        sid,
      });
    const claims: Record<string, unknown> = {
      iss: issuer,
      sub,
      aud: g.client.id,
      iat,
      exp,
      at_hash: await tokenHashClaim(alg, access),
      ...(sid !== null ? { sid } : {}),
      ...(g.nonce !== null ? { nonce: g.nonce } : {}),
      // OIDC Core 1.0 section 2: the time of the sign-in, not of the request.
      ...(g.authTime !== null ? { auth_time: g.authTime } : {}),
    };
    Object.assign(claims, scopeClaims(g.user, g.scopes));
    answer.id_token = await signToken(config, SESSION_JWT_TYPE, claims);
  }
  return oauthOk(answer);
}

/**
 * `grant_type=authorization_code` for an authenticated client (plan 12e:
 * the route runs `authenticateClient` first, so a failed auth spends
 * nothing). Then the consume spends the code, so a second exchange, or one with a wrong
 * client, redirect URI, or verifier, finds it spent: one code, one use.
 * The family id of the grant is the id of the code row, so a spent code
 * presented again deletes the family it gave (draft-ietf-oauth-v2-1-16
 * section 4.1.3, read 2026-10-13: the server SHOULD revoke the tokens of
 * a reused code). Two parallel exchanges can race. The loser's revoke
 * writes the end mark of the family. The winner reads it after its write
 * (`revokeFamily`), so the family ends in each order.
 */
export async function exchangeCode(
  config: ResolvedConfig,
  input: {
    code: string;
    /** Null when the form has no `code_verifier`. */
    codeVerifier: string | null;
    client: AuthedClient;
    redirectUri: string;
    resource: string | null;
    /** The key of the request's DPoP proof, or null (plan 12e). */
    dpop: DpopBinding | null;
  },
): Promise<OAuthResult<TokenAnswer>> {
  const { client } = input.client;
  // RFC 6749 section 5.2: a client without the grant spends no code (review m1 of plan 12e).
  if (!client.grantTypes.includes("authorization_code")) return oauthFail("unauthorized_client");
  if (!CODE_RE.test(input.code)) return oauthFail("invalid_grant");
  const valueHash = await sha256Hex(input.code);
  const consumed = await consumeVerification(config.storage, {
    purpose: "oauth-code",
    valueHash,
    now: config.clock.now(),
  });
  if (!consumed.ok) {
    await revokeReusedCode(config, valueHash, client.id);
    return oauthFail("invalid_grant");
  }
  const data = codeData(consumed.value);
  if (!data || data.clientId !== client.id || data.redirectUri !== input.redirectUri)
    return oauthFail("invalid_grant");
  // RFC 8414: a code of one entry of baseURL is no grant at another (plan 12i Task 18).
  if ((data.issuer ?? primaryIssuer(config)) !== issuerOf(config))
    return oauthFail("invalid_grant");
  // A code with no challenge is a confidential client's (`pkceRequired`).
  // A metadata document can change its method between the authorize step
  // and this exchange, so the client must be confidential here too.
  if (data.codeChallenge === null && !input.client.confidential) return oauthFail("invalid_grant");
  if (!(await verifierMatches(input.codeVerifier, data.codeChallenge)))
    return oauthFail("invalid_grant");
  // RFC 9449 section 10: a code of `dpop_jkt` needs a proof of that key.
  if (data.dpopJkt !== null && input.dpop?.jkt !== data.dpopJkt)
    return oauthFail("invalid_dpop_proof");
  const askedResource = namedResource(input.resource);
  if (askedResource !== null && askedResource !== data.resource) return oauthFail("invalid_target");
  // The code row's time: a code that an authorize wrote beside the ban gives nothing (ruling 29).
  const user = await liveUser(config, data.userId, consumed.value.createdAt);
  if (!user) return oauthFail("invalid_grant");
  // The family of the code starts at the code. A SCIM deprovision that ended the access of
  // the user after it gives nothing (ruling 69 of plan 12d): its small round keeps the codes.
  const code = { familyId: consumed.value.id, createdAt: consumed.value.createdAt };
  if (await familyRevoked(config, user, code)) return oauthFail("invalid_grant");
  // Every code comes from a consent that covers its scopes. A grant revoke
  // after the authorize step deletes the consent, and the code gives nothing.
  if (!(await consentCovers(config, user.id, client.id, data.scopes)))
    return oauthFail("invalid_grant");
  return issueTokens(config, {
    user,
    client,
    scopes: data.scopes,
    grantScopes: data.scopes,
    resource: data.resource,
    nonce: data.nonce,
    sessionId: data.sessionId,
    authTime: data.authTime,
    familyId: consumed.value.id,
    spentId: null,
    deviceId: null,
    dpop: input.dpop,
    bindRefresh: !input.client.confidential,
    agent: null,
  });
}

/**
 * The tokens of a spent device row (plan 12e, RFC 8628 section 3.5): the
 * answer of the code exchange, with an ID token for `openid`. The family id
 * is the id of the device row. `pollDevice` checked the client, the key,
 * and the user, and spent the row.
 */
export async function issueDeviceTokens(
  config: ResolvedConfig,
  input: {
    row: OAuthDeviceRow;
    user: UserRow;
    client: AuthedClient;
    /** `authTimeOf` the session of the approval, or null when it ended. */
    authTime: number | null;
    dpop: DpopBinding | null;
  },
): Promise<OAuthResult<TokenAnswer>> {
  const { row } = input;
  return issueTokens(config, {
    user: input.user,
    client: input.client.client,
    scopes: row.scopes,
    grantScopes: row.scopes,
    resource: row.resource,
    nonce: null,
    sessionId: row.sessionId,
    authTime: input.authTime,
    familyId: row.id,
    spentId: null,
    deviceId: row.id,
    dpop: input.dpop,
    bindRefresh: !input.client.confidential,
    agent: null,
  });
}

/**
 * RFC 7636 section 4.6: the verifier of the code's challenge. A code with no
 * challenge (`pkceRequired`, plan 12e) takes no verifier: the RFC gives one
 * no meaning there, so a verifier is refused.
 */
async function verifierMatches(verifier: string | null, challenge: string | null) {
  if (challenge === null) return verifier === null;
  return (
    verifier !== null &&
    VERIFIER_RE.test(verifier) &&
    constantTimeEqual(await sha256Base64Url(verifier), challenge)
  );
}

/**
 * A code that did not consume: when its row is spent, the family it gave
 * goes. An expired, unspent code gave none. The detection ends when the
 * sweep deletes the consumed code row after its `expiresAt`: a later reuse
 * finds no row and deletes nothing.
 *
 * The agent trees of the user and the client of the code end with `reuse`,
 * as at a reuse of a plain refresh row (ruling T10-R3 of plan 14a): a copy
 * of the code gave a token that can delegate. Only when `clientId`, the
 * client that the request authenticated, is the client of the code: a spent
 * code sent by another client ends no tree of the code's client (review M8).
 * The end runs before and again after the family end, with one `agents.end`
 * for each run that ended rows (final review M3).
 */
async function revokeReusedCode(
  config: ResolvedConfig,
  valueHash: string,
  clientId: string,
): Promise<void> {
  const row = await config.storage.findOne("verification", [
    { field: "valueHash", op: "eq", value: valueHash },
    { field: "purpose", op: "eq", value: "oauth-code" },
  ]);
  if (!row || row.consumedAt === null) return;
  const data = codeData(row);
  const at = { reason: "reuse" as const, at: config.clock.now() };
  const end = () =>
    data === null || data.clientId !== clientId
      ? Promise.resolve(0)
      : endTreesOf(config.storage, { userId: data.userId, rootClientId: data.clientId }, at);
  endedEvent(config, "reuse", await end());
  await revokeFamily(config, row.id);
  endedEvent(config, "reuse", await end());
}

/** One `agents.end` for one committed end that ended rows (final review M3). */
function endedEvent(config: ResolvedConfig, reason: AgentEndReason, count: number): void {
  if (count > 0) config.observe.emit({ name: "agents.end", reason, count });
}

/**
 * A spent refresh token presented again: someone holds a copy. The whole
 * family goes, and the agent grants that hang on it (plan 14a Task 10, R6).
 * A plain row ends each tree of its user and client, the client of the
 * consent. A row of a grant ends that grant and each grant below it. The
 * end runs before and again after the family end (R18), as the holder
 * revoke does, and one `agents.end` holds the count of each run that ended
 * rows (final review M3). No transaction holds two calls here, so no lock
 * order applies (CR16).
 *
 * `trees` false: a refusal at the door (a banned user, a family that an act
 * revoked) ends the family only. The act already ended those trees, and a
 * stale row after an unban must not end the newer trees (review M7).
 */
async function reuse(
  config: ResolvedConfig,
  row: OAuthTokenRow,
  trees = true,
): Promise<OAuthResult<never>> {
  const end = trees ? await reuseEnd(config, row) : () => Promise.resolve(0);
  endedEvent(config, "reuse", await end());
  await revokeFamily(config, row.familyId);
  endedEvent(config, "reuse", await end());
  return oauthFail("invalid_grant");
}

/**
 * The tree end of a reuse of `row`, also with `agents` off (ruling T10-R5). A row of a grant
 * reads its grant (one read). A grant of another user or client than the
 * row's is no grant of this family: core never writes such a row. A grant
 * past its `expiresAt` ended by its life, and each grant below it too, so
 * the end leaves it (review M1 of Task 8).
 */
async function reuseEnd(
  config: ResolvedConfig,
  row: OAuthTokenRow,
): Promise<() => Promise<number>> {
  const none = () => Promise.resolve(0);
  const at = { reason: "reuse" as const, at: config.clock.now() };
  if (row.grantId === null)
    return () => endTreesOf(config.storage, { userId: row.userId, rootClientId: row.clientId }, at);
  const grant = await config.storage.findOne("agentGrant", [
    { field: "id", op: "eq", value: row.grantId },
  ]);
  if (
    !grant ||
    grant.userId !== row.userId ||
    grant.clientId !== row.clientId ||
    !grantLive(grant, at.at)
  )
    return none;
  return () =>
    endGrants(config.storage, { rootId: grant.rootId, path: grant.path }, { ...at, by: null });
}

/**
 * True while `usedAt` is less than `oauth.refreshReuseSeconds` ago. With
 * the window at 0 (the default) this is never true. The odds are on the
 * config key `refreshReuseSeconds`.
 */
function inReuseWindow(config: ResolvedConfig, usedAt: Date, now: Date): boolean {
  return now.getTime() - usedAt.getTime() < oauthOf(config).refreshReuseSeconds * 1000;
}

/**
 * The spend of a retry inside the reuse window (plan 12e Task 13). It
 * spends the one unspent child of `parent` by one conditional update on
 * its `usedAt`, and answers the count of rows spent. Zero means the client
 * already used the child, or a parallel request spent it first: a reuse.
 * Each retry spends the live child, so two parallel retries leave one live
 * branch at most. Both can answer 200 when the second finds the new child
 * of the first. A row of a core before Task 13 has no `parentId`, so its
 * retry finds no child.
 */
async function spendChild(config: ResolvedConfig, parent: OAuthTokenRow, now: Date) {
  const child = await config.storage.findOne("oauthToken", [
    { field: "parentId", op: "eq", value: parent.id },
    { field: "usedAt", op: "eq", value: null },
  ]);
  if (!child) return 0;
  return config.storage.update(
    "oauthToken",
    [
      { field: "id", op: "eq", value: child.id },
      { field: "usedAt", op: "eq", value: null },
    ],
    { usedAt: now, updatedAt: now },
  );
}

/**
 * `grant_type=refresh_token`. Every check that can refuse runs before the
 * spend, so a refused request leaves the token usable. The spend is one
 * conditional update on `usedAt`; zero rows means a parallel request spent
 * it first, which is a reuse too. Two parallel refreshes race: the loser
 * ends the family while the winner writes its new row. So the winner reads
 * the end mark and its spent row after the write. When the mark is there or
 * the row is gone, the winner deletes its new row and answers
 * `invalid_grant`. In each order the family ends with no live row
 * (`revokeFamily`).
 *
 * A spent row inside the reuse window is a retry of its own client, after
 * the client auth and the DPoP check. The retry spends the child of the
 * first use and answers a new child of the spent row. So the family keeps
 * one live branch, and the superseded child, presented later, is a reuse.
 */
export async function refreshGrant(
  config: ResolvedConfig,
  input: {
    refreshToken: string;
    /** The client of the request, which `authenticateClient` checked (plan 12e). */
    client: AuthedClient;
    scope: string | null;
    resource: string | null;
    /** The key of the request's DPoP proof, or null (plan 12e). */
    dpop: DpopBinding | null;
  },
): Promise<OAuthResult<TokenAnswer>> {
  const client = input.client.client;
  // RFC 6749 section 5.2: a client without the grant spends no token (review m1 of plan 12e).
  if (!client.grantTypes.includes("refresh_token")) return oauthFail("unauthorized_client");
  const row = await refreshRowOf(config, input.refreshToken);
  if (!row || row.clientId !== client.id) return oauthFail("invalid_grant");
  // RFC 9449 section 5: a bound token needs a proof of its key. This runs
  // before the reuse check: a copy without the key cannot end the family.
  if (row.dpopJkt !== null && input.dpop?.jkt !== row.dpopJkt)
    return oauthFail("invalid_dpop_proof");
  const now = config.clock.now();
  if (row.usedAt !== null && !inReuseWindow(config, row.usedAt, now)) return reuse(config, row);
  if (row.expiresAt.getTime() <= now.getTime()) return oauthFail("invalid_grant");
  // A refresh row of an agent grant (plan 14a Task 8) needs its grant live.
  // A plain row reads nothing here. A grant that is gone or not live
  // answers `invalid_grant`, and the row stays unspent.
  const grant = row.grantId === null ? null : await grantOfRefresh(config, row);
  if (row.grantId !== null && grant === null) return oauthFail("invalid_grant");
  // Narrow only: a bound grant gives no unbound token and no token of another
  // key, also when the refresh row of a confidential client is unbound.
  if (grant?.dpopJkt != null && input.dpop?.jkt !== grant.dpopJkt)
    return oauthFail("invalid_dpop_proof");
  // A deploy can drop a scope. The new token gets the served scopes only,
  // because resolveAccessToken refuses any other scope. A grant also serves
  // only its own scopes.
  const served = servedGrantScopes(
    config,
    grant === null ? row.scopes : row.scopes.filter((s) => grant.scopes.includes(s)),
  );
  if (!served) return oauthFail("invalid_grant");
  let scopes = served;
  if (input.scope !== null) {
    const asked = [...new Set(input.scope.split(" ").filter((s) => s.length > 0))];
    if (asked.length === 0 || asked.some((s) => !served.includes(s)))
      return oauthFail("invalid_scope");
    scopes = asked;
  }
  const askedResource = namedResource(input.resource);
  if (askedResource !== null && askedResource !== row.resource) return oauthFail("invalid_target");
  // The auth read the client: a CIMD document that did not answer refused this refresh there, and the family stays.
  // The ban rule takes the start of the family (ruling 56 of plan 12d). So a race row of a
  // family from before the ban stays refused after the unban.
  const user = await liveUser(config, row.userId, familyStart(row));
  if (!user || (await familyRevoked(config, user, row))) return reuse(config, row, false);
  // The new token of a grant keeps `gid`, `purpose`, and the chain of actors.
  // Its `sub` is the subject of the grant's client, which is this client (the check above).
  const agent =
    grant === null
      ? null
      : {
          row: grant,
          act: await actOf(config, grant),
          refresh: true,
          sub: await subjectFor(config, user.id, client),
        };
  const spent =
    row.usedAt !== null
      ? await spendChild(config, row, now)
      : await config.storage.update(
          "oauthToken",
          [
            { field: "id", op: "eq", value: row.id },
            { field: "usedAt", op: "eq", value: null },
          ],
          { usedAt: now, updatedAt: now },
        );
  if (spent !== 1) return reuse(config, row);
  return issueTokens(config, {
    user,
    // The same client as the row's: the check at the start compared the ids.
    client,
    scopes,
    grantScopes: row.scopes,
    resource: row.resource,
    nonce: null,
    sessionId: null,
    authTime: null,
    familyId: row.familyId,
    spentId: row.id,
    deviceId: null,
    dpop: input.dpop,
    bindRefresh: !input.client.confidential,
    // The access token takes `agents.accessTtlMinutes` and the cap at the grant's
    // `expiresAt`; the new refresh row keeps the cap (`agentExp`, `writeRefresh`).
    agent,
  });
}

/**
 * RFC 7009 (read 2026-10-14). `client` is the client that
 * `authenticateClient` checked, or null when the request names none. A
 * refresh token's family goes when `client` is its client. With no client,
 * it goes only when its client is public. A confidential client
 * authenticates (section 2.1; plan 12e): with no client the answer is
 * `invalid_client`, and nothing goes. Another client answers `unauthorized_client` and
 * revokes nothing (section 2.1: the server verifies that the token was
 * issued to the client; plan 9h, owner decision 1a). An unknown token
 * answers the same 200 as a revoked one (section 2.2). An access token
 * cannot be revoked: it is a JWT that lives at most `oauth.accessTtlMinutes`.
 *
 * The refresh token of an agent grant (plan 14a Task 8) also ends the grant
 * and each grant below it, with reason `holder` and `endedBy` the grant's
 * client. The refresh row's client is the grant's client, so the check
 * above is the right of the holder. The end runs again after the family
 * delete (R18), and each run that ended rows emits one `agents.end` at once
 * (final review M3).
 */
export async function revokeToken(
  config: ResolvedConfig,
  input: { token: string; client: AuthedClient | null },
): Promise<OAuthResult<{ revoked: true }>> {
  const row = await refreshRowOf(config, input.token);
  if (row) {
    if (input.client === null) {
      const owner = await config.storage.findOne("oauthClient", [
        { field: "id", op: "eq", value: row.clientId },
      ]);
      if (owner !== null && owner.authMethod !== "none") return oauthFail("invalid_client");
    } else if (input.client.client.id !== row.clientId) return oauthFail("unauthorized_client");
    // A plain row reads no grant. A grant of another client than the row's is no grant of this holder.
    // A grant past its expiresAt ended by its life: the holder ends nothing, and each grant
    // below it expired too, so no race is left for the second run (review M1).
    const grant =
      row.grantId === null
        ? null
        : await config.storage.findOne("agentGrant", [
            { field: "id", op: "eq", value: row.grantId },
          ]);
    const holder =
      grant !== null && grant.clientId === row.clientId && grantLive(grant, config.clock.now())
        ? grant
        : null;
    const end = () =>
      holder === null
        ? Promise.resolve(0)
        : endGrants(
            config.storage,
            { rootId: holder.rootId, path: holder.path },
            { reason: "holder", by: holder.clientId, at: config.clock.now() },
          );
    endedEvent(config, "holder", await end());
    await revokeFamily(config, row.familyId);
    endedEvent(config, "holder", await end());
    config.observe.emit({
      name: "oauth.revoke",
      clientRef: await clientRef(row.clientId),
      outcome: "success",
    });
  }
  return oauthOk({ revoked: true });
}

/** A valid access token: of a user (`oauth`), or of a client that acts for no user (`oauth-client`, plan 12e). */
export type ResolvedAccess =
  /**
   * `subject`: the token's `sub`, a pairwise subject for a pairwise client (plan 12e).
   * `grant`: the live agent grant of a token with `gid`, as the resolve read it (plan 14a), else null.
   */
  | { kind: "oauth"; access: OAuthAccess; subject: string; grant: AgentGrantRow | null }
  | { kind: "oauth-client"; access: OAuthClientAccess };

/**
 * The agent claims of a verified access token (plan 14a): null with no
 * `gid`, undefined for claims of another shape. `gid` is a string that is not
 * empty, `purpose` is a string, and the outer actor of `act` is the grant
 * and the token's client (RFC 8693 section 4.1, read 2026-11-27). The claims
 * are signed, so another shape never comes from core: it is no token.
 * Core writes `purpose` and `act` only with `gid`. So either one with no
 * `gid` is no token, never a plain token with no use check (ruling T12-R4,
 * as `@authtempo/verify` reads it). The check reads no storage.
 */
function agentClaims(
  p: Record<string, unknown>,
): { gid: string; purpose: string } | null | undefined {
  if (p.gid === undefined) return p.purpose === undefined && p.act === undefined ? null : undefined;
  const { gid, purpose, act } = p;
  if (typeof gid !== "string" || gid.length === 0 || typeof purpose !== "string") return undefined;
  if (typeof act !== "object" || act === null) return undefined;
  const actor = act as Record<string, unknown>;
  return actor.sub === gid && actor.client_id === p.client_id ? { gid, purpose } : undefined;
}

/**
 * The live grant of an agent token, or null: one read by its id. The row
 * must agree with each claim: the user, the client, the resource, the
 * purpose, each scope, and the key of a bound grant. Core never signs a
 * token that disagrees, so a mismatch answers as no token. The client is
 * the grant's own client (`clientId`), not the client of the root's consent.
 */
async function grantOfToken(
  config: ResolvedConfig,
  claims: { gid: string; purpose: string },
  token: { userId: string; clientId: string; resource: string; scopes: string[] },
  dpopJkt: string | null,
): Promise<AgentGrantRow | null> {
  const row = await config.storage.findOne("agentGrant", [
    { field: "id", op: "eq", value: claims.gid },
  ]);
  if (!row || !grantLive(row, config.clock.now())) return null;
  const agrees =
    row.userId === token.userId &&
    row.clientId === token.clientId &&
    row.resource === token.resource &&
    row.purpose === claims.purpose &&
    token.scopes.every((s) => row.scopes.includes(s)) &&
    (row.dpopJkt === null || row.dpopJkt === dpopJkt);
  return agrees ? row : null;
}

/**
 * The caller of an access token, or null. The token is a JWT that verifies
 * under a key of this instance, with `typ: "at+jwt"` and this issuer. It
 * has an `aud` in `oauth.resources`, a live `exp`, and a number `iat`. Then
 * a user that exists, with no ban window over `iat`, and each scope still
 * in `oauth.scopes`. For a `client_credentials` token, a client
 * that still holds the grant and each scope. A session JWT of `GET /token`
 * and an ID token have `typ: "JWT"` and never pass. A token with `gid`
 * also needs its agent grant live and in agreement with its claims (plan
 * 14a Task 8); a gid with no grant row answers null.
 */
export async function resolveAccessToken(
  config: ResolvedConfig,
  token: string,
  /**
   * The client row that this request read already, or undefined. The
   * delegation passes the row of its client auth, so the resolve does not
   * read it again (ruling T5-R1 of plan 14a). Each other caller passes none.
   */
  known?: OAuthClientRow,
): Promise<ResolvedAccess | null> {
  const r = await resolveAccessTokenWhy(config, token, known);
  return r === "unsigned" ? null : r;
}

/**
 * `resolveAccessToken`, with `"unsigned"` in place of null when the value
 * verifies under no key of this instance (`verifyLocal` answers null). A
 * reader then looks the value up as a canary (plan 14b, ruling P-R2). A
 * value that verifies and then fails a check (an expired or refused real
 * token) answers null and pays no lookup. With oauth off: null.
 */
export async function resolveAccessTokenWhy(
  config: ResolvedConfig,
  token: string,
  known?: OAuthClientRow,
): Promise<ResolvedAccess | "unsigned" | null> {
  const oauth = config.oauth;
  if (!oauth) return null;
  const d = await verifyLocal(config, token);
  if (!d) return "unsigned";
  if (d.header.typ !== ACCESS_TOKEN_TYPE) return null;
  const p = d.payload;
  const now = Math.floor(config.clock.now().getTime() / 1000);
  if (
    entryOfIssuer(config, p.iss) === null ||
    typeof p.aud !== "string" ||
    !oauth.resources.includes(p.aud)
  )
    return null;
  if (typeof p.exp !== "number" || p.exp <= now) return null;
  // The ban window reads the issue time (ruling 28). Core writes iat in each access token.
  if (typeof p.iat !== "number") return null;
  if (
    typeof p.sub !== "string" ||
    typeof p.client_id !== "string" ||
    typeof p.scope !== "string" ||
    typeof p.jti !== "string"
  )
    return null;
  // RFC 9449 section 6.1: a bound token names the thumbprint of its key.
  const dpopJkt = cnfJkt(p.cnf);
  if (dpopJkt === undefined) return null;
  // Plan 14a: a token of an agent grant has `gid`. A client token never has one.
  // With `agents` off, no agent token passes. This check reads no storage.
  const claimed = agentClaims(p);
  if (
    claimed === undefined ||
    (claimed !== null && (config.agents === null || p.sub === p.client_id))
  )
    return null;
  const scopes = p.scope.split(" ").filter((s) => s.length > 0);
  // Core makes a user id as a ULID and a client id as a `cl_` token or an https URL, so core's ids never collide.
  // A compat app can bring its own user ids, and one can equal a client id: the compat docs name that case (ruling 27).
  if (p.sub === p.client_id) {
    const access = await clientAccessOf(config, {
      clientId: p.client_id,
      scopes,
      resource: p.aud,
      jti: p.jti,
      exp: p.exp,
      dpopJkt,
    });
    return access ? { kind: "oauth-client", access } : null;
  }
  // Each scope must still be a scope of this config, as for a client token (ruling 29 of plan 12e).
  if (!scopes.every((s) => oauth.scopes.has(s))) return null;
  // The map back of a pairwise sub needs the client's sector (plan 12e Task 11).
  const client =
    known?.id === p.client_id
      ? known
      : await config.storage.findOne("oauthClient", [
          { field: "id", op: "eq", value: p.client_id },
        ]);
  if (!client) return null;
  const userId = await userOfSubject(config, p.sub, client);
  if (userId === null) return null;
  const user = await config.storage.findOne("user", [{ field: "id", op: "eq", value: userId }]);
  // A token from before the end of the user's last ban answers as no token
  // here (rulings 5, 25, and 28 of plan 12f). This holds also after the
  // unban or the end. A resource server that verifies the JWT alone accepts
  // it to its exp.
  if (!user || bannedFor(user, new Date(p.iat * 1000))) return null;
  // One read of the grant, only for a token with `gid`: a plain token pays nothing (plan 14a).
  // An end of the grant or of a grant above it ends this token here at once.
  const of = { userId: user.id, clientId: p.client_id, resource: p.aud, scopes };
  const grant = claimed === null ? null : await grantOfToken(config, claimed, of, dpopJkt);
  if (claimed !== null && grant === null) return null;
  return {
    kind: "oauth",
    subject: p.sub,
    grant,
    access: {
      user,
      clientId: p.client_id,
      scopes,
      resource: p.aud,
      tokenId: p.jti,
      expiresAt: new Date(p.exp * 1000),
      dpopJkt,
      agent: grant === null ? null : { grantId: grant.id, purpose: grant.purpose },
    },
  };
}

/** The `jkt` of a `cnf` claim: null with no claim, undefined for a claim of another shape. */
function cnfJkt(cnf: unknown): string | null | undefined {
  if (cnf === undefined) return null;
  if (typeof cnf !== "object" || cnf === null) return undefined;
  const jkt = (cnf as Record<string, unknown>).jkt;
  return typeof jkt === "string" ? jkt : undefined;
}

/**
 * The user claims of each scope (OIDC Core 1.0 section 5.4). The ID token,
 * userinfo, and `claims_supported` of the metadata read this one map. A
 * claim whose value is undefined is left out: a user with no address (plan
 * 12i) gets neither `email` nor `email_verified`.
 */
export const SCOPE_CLAIMS: Readonly<
  Record<string, Readonly<Record<string, (u: UserRow) => unknown>>>
> = {
  email: {
    email: (u) => (hasAddress(u) ? u.email : undefined),
    email_verified: (u) => (hasAddress(u) ? u.emailVerified : undefined),
  },
  profile: { name: (u) => u.name, picture: (u) => u.image },
};

/** The claims of an ID token beside the user claims (OIDC Core 1.0 sections 2 and 3.1.3.6). */
export const ID_TOKEN_CLAIMS: readonly string[] = [
  "iss",
  "sub",
  "aud",
  "iat",
  "exp",
  "at_hash",
  "sid",
  "nonce",
  "auth_time",
];

/** The user claims of `scopes`, by `SCOPE_CLAIMS`. */
function scopeClaims(user: UserRow, scopes: readonly string[]): Record<string, unknown> {
  const claims: Record<string, unknown> = {};
  for (const scope of scopes) {
    // An own key only: a scope such as "constructor" names no claims.
    const named = Object.hasOwn(SCOPE_CLAIMS, scope) ? SCOPE_CLAIMS[scope] : undefined;
    for (const [name, value] of Object.entries(named ?? {})) {
      const claim = value(user);
      if (claim !== undefined) claims[name] = claim;
    }
  }
  return claims;
}

/**
 * The userinfo claims by scope (OIDC Core 1.0 section 5.3), or null without
 * `openid`. `subject` is the token's `sub`: the user id, or a pairwise subject.
 */
export function userinfoClaims(
  access: OAuthAccess,
  subject: string,
): Record<string, unknown> | null {
  if (!access.scopes.includes("openid")) return null;
  return { sub: subject, ...scopeClaims(access.user, access.scopes) };
}

/**
 * The configured resource that a request URL falls under, or null: a
 * resource on the request's origin whose path is the request's path or a
 * parent of it at a `/` boundary, the longest first. An access token passes
 * `auth.caller` only for this resource (RFC 8707: the `aud` is the resource).
 */
export function requestResource(
  config: ResolvedConfig,
  request: Pick<Request, "url">,
): string | null {
  const oauth = config.oauth;
  if (!oauth) return null;
  return resourceOf(oauth.resources, request.url);
}
