import type { ResolvedAgents, ResolvedConfig } from "../config.js";
import type { DpopBinding } from "../primitives/dpop.js";
import { decodeJws } from "../primitives/jwk.js";
import { namedResource } from "../primitives/resource.js";
import { agentText } from "../primitives/text.js";
import { clientRef } from "../redact.js";
import {
  AGENT_CANARY_MARK,
  AGENT_CHILDREN_MAX,
  AGENT_DEPTH_MAX,
  AGENT_NAME_MAX,
  AGENT_PURPOSE_MAX,
  AGENT_ROOTS_MAX,
  type AgentGrantRow,
  type OAuthClientRow,
  type UserRow,
} from "../schema.js";
import { reserveUnits } from "./agent-budget.js";
import { canaryOf } from "./agent-canary.js";
import { agentGrantId, childPath, endGrants, grantLive } from "./agent-grants.js";
import { consentScopes, DPOP_JKT_RE } from "./oauth-authorize.js";
import type { AuthedClient } from "./oauth-client-auth.js";
import { ACCESS_TOKEN_URN, EXCHANGE_GRANT } from "./oauth-grant-types.js";
import { DELEGATE_SCOPE, type OAuthResult, oauthFail, oauthOk } from "./oauth-result.js";
import { subjectFor } from "./oauth-subject.js";
import {
  issueGrantTokens,
  liveUser,
  type OAuthAccess,
  resolveAccessTokenWhy,
  type TokenAnswer,
  userStands,
} from "./oauth-token.js";
import { revokedFor } from "./operator/guards.js";
import { COUNT_MAX } from "./token-use.js";

/**
 * The delegation (plan 14a Task 5): a client changes an access token of its
 * own into a narrower agent grant at the token endpoint. The grant type is
 * the token exchange of RFC 8693 (sections 2.1, 2.2.1, 2.2.2, and 4.1, read
 * 2026-11-27 from rfc-editor.org/rfc/rfc8693.txt). Section 2.2.2: a subject
 * token that is not valid answers `invalid_request`.
 *
 * Narrow only. No path here gives the new grant a scope, a resource, a life,
 * a key rule, or a count that its parent does not have. Each check that can
 * refuse runs before `reserveUnits`, so a refused request moves no unit and
 * counts no child. After the insert the call reads its parent again: a
 * parent end that missed the new row then reaches it (R18). There is no
 * transaction: D1 has none, and an error of the insert goes to the caller.
 */

/** The `act` claim of RFC 8693 section 4.1. The outermost actor is the current one. */
export type ActClaim = { sub: string; client_id: string; act?: ActClaim };

/** The top of `per_minute` in a budget (contract of plan 14a). */
export const PER_MINUTE_MAX = 100_000;
/** The shortest life of a grant, in seconds. */
export const LIFE_MIN_S = 60;
const HOUR_MS = 3_600_000;
/**
 * Whole seconds: digits only, no sign, no fraction, no exponent, no leading
 * zero. 12 digits hold more than any life, so a longer value is no number.
 */
const SECONDS_RE = /^[1-9][0-9]{0,11}$/;
/**
 * The budget of R17: one JSON object with `units` and, optional,
 * `per_minute`, in either order. Each value is digits only. So a fraction, an
 * exponent, a sign, a leading zero, an escape in a key, and a third member
 * are each refused, and each match is valid JSON. Whitespace is the JSON set.
 */
const BUDGET_RE =
  /^[ \t\n\r]*\{[ \t\n\r]*"(units|per_minute)"[ \t\n\r]*:[ \t\n\r]*(0|[1-9][0-9]{0,9})[ \t\n\r]*(?:,[ \t\n\r]*"(units|per_minute)"[ \t\n\r]*:[ \t\n\r]*(0|[1-9][0-9]{0,9})[ \t\n\r]*)?\}[ \t\n\r]*$/;

/** The fields that the delegation reads. Each comes at most once. */
export const READ_FIELDS = [
  "subject_token",
  "subject_token_type",
  "requested_token_type",
  "scope",
  "resource",
  "purpose",
  "agent_name",
  "expires_in",
  "budget",
  "target_client_id",
  "dpop_jkt",
] as const;
/**
 * Fields that must be absent. `actor_token_type` is here too: RFC 8693
 * section 2.1 forbids it without `actor_token`.
 */
const ABSENT_FIELDS = ["actor_token", "actor_token_type", "audience"] as const;

interface Budget {
  units: number;
  perMinute: number | null;
}

/** The request as the form states it, before the subject is known. */
interface Asked {
  subjectToken: string;
  scopes: string[];
  resource: string | null;
  purpose: string;
  agentName: string;
  /** Seconds, or null: the largest life. */
  expiresIn: number | null;
  budget: Budget | null;
  /** The client that gets the grant (Task 7, ruling R7), or null: the caller. */
  targetClientId: string | null;
  /** The key that the grant binds to (Task 7, rule D4), or null. */
  dpopJkt: string | null;
}

/** The subject token, checked: its user and access, and the grant it carries, or null for a user grant. */
interface Subject {
  user: UserRow;
  access: OAuthAccess;
  /** The scopes that a new grant may take. */
  scopes: string[];
  iat: Date;
  /** The `sub` of the token: the user id, or the pairwise subject of this client. */
  sub: string;
  parent: AgentGrantRow | null;
  /** The verified `act` claim of a grant token: the chain of `parent`. Null for a user token. */
  act: ActClaim | null;
}

/**
 * The `act` claim of a verified token, or null for a value of another shape.
 * Each level is `{ sub, client_id }` and an optional nested `act`, at most
 * `AGENT_DEPTH_MAX` levels.
 */
function actClaim(value: unknown, levels = AGENT_DEPTH_MAX): ActClaim | null {
  if (levels < 1 || typeof value !== "object" || value === null) return null;
  const { sub, client_id, act } = value as Record<string, unknown>;
  if (typeof sub !== "string" || typeof client_id !== "string") return null;
  if (act === undefined) return { sub, client_id };
  const inner = actClaim(act, levels - 1);
  return inner === null ? null : { sub, client_id, act: inner };
}

/** The value when `agentText` takes it (the one text rule of plan 14a), else null. */
function text(value: string | null, max: number): string | null {
  return agentText(value, max) ? value : null;
}

/** The budget of R17, or null for a value of another form. */
function readBudget(value: string): Budget | null {
  const m = BUDGET_RE.exec(value);
  if (!m) return null;
  const [, k1, v1, k2, v2] = m;
  if (k1 === k2) return null;
  const of = (key: string) =>
    k1 === key ? Number(v1) : k2 === key && v2 !== undefined ? Number(v2) : null;
  const units = of("units");
  const perMinute = of("per_minute");
  if (units === null || units < 1 || units > COUNT_MAX) return null;
  if (perMinute !== null && (perMinute < 1 || perMinute > PER_MINUTE_MAX)) return null;
  return { units, perMinute };
}

/** The checks of the form alone. Each refusal is `invalid_request`, but an empty scope is `invalid_scope`. */
function askedOf(form: URLSearchParams, agents: ResolvedAgents): OAuthResult<Asked> {
  // The route refuses a field that comes twice. The engine holds the rule too: `get` reads the first.
  for (const name of [...READ_FIELDS, ...ABSENT_FIELDS])
    if (form.getAll(name).length > 1) return oauthFail("invalid_request");
  for (const name of ABSENT_FIELDS) if (form.has(name)) return oauthFail("invalid_request");
  const subjectToken = form.get("subject_token");
  if (subjectToken === null || subjectToken.length === 0) return oauthFail("invalid_request");
  if (form.get("subject_token_type") !== ACCESS_TOKEN_URN) return oauthFail("invalid_request");
  const requested = form.get("requested_token_type");
  if (requested !== null && requested !== ACCESS_TOKEN_URN) return oauthFail("invalid_request");
  const purpose = text(form.get("purpose"), AGENT_PURPOSE_MAX);
  const agentName = text(form.get("agent_name"), AGENT_NAME_MAX);
  if (purpose === null || agentName === null) return oauthFail("invalid_request");
  const seconds = form.get("expires_in");
  if (seconds !== null && !SECONDS_RE.test(seconds)) return oauthFail("invalid_request");
  const expiresIn = seconds === null ? null : Number(seconds);
  if (expiresIn !== null && expiresIn < LIFE_MIN_S) return oauthFail("invalid_request");
  const rawBudget = form.get("budget");
  if (rawBudget !== null && !agents.budget) return oauthFail("invalid_request");
  const budget = rawBudget === null ? null : readBudget(rawBudget);
  if (rawBudget !== null && budget === null) return oauthFail("invalid_request");
  // Task 7. `dpop_jkt` is the RFC 7638 thumbprint of the grant's key (DPOP_JKT_RE).
  // R2: a grant for another client is always bound, so `target_client_id` needs it.
  const targetClientId = form.get("target_client_id");
  const dpopJkt = form.get("dpop_jkt");
  if (dpopJkt !== null && !DPOP_JKT_RE.test(dpopJkt)) return oauthFail("invalid_request");
  if (targetClientId !== null && (targetClientId.length === 0 || dpopJkt === null))
    return oauthFail("invalid_request");
  const scopes = [...new Set((form.get("scope") ?? "").split(" ").filter((s) => s.length > 0))];
  if (scopes.length === 0) return oauthFail("invalid_scope");
  return {
    ok: true,
    value: {
      subjectToken,
      scopes,
      resource: namedResource(form.get("resource")),
      purpose,
      agentName,
      expiresIn,
      budget,
      targetClientId,
      dpopJkt,
    },
  };
}

/**
 * The scopes that the consent of the user and the client gives at `iat`
 * (`consentScopes`), or null. Null: no consent, a consent whose stored
 * scopes do not hold `scopes`, or a consent given after `iat`. A consent
 * given again later is a new grant, so an older token does not delegate
 * under it. The compare is in seconds, because `iat` is.
 *
 * `scopes` is checked against the stored scopes, so a token that holds the
 * string `delegate` of an app scope still stands for a grant of its own
 * client (CR5). The answer gives `delegate` only with a `delegateAt` at or
 * before `iat` (ruling T17-R1), and each grant for another client needs it
 * there. This is the gate of the built-in `delegate`. A refresh serves the
 * stored string with no read (ruling T19-R1), so this read is the control.
 */
async function consentGives(
  config: ResolvedConfig,
  userId: string,
  clientId: string,
  scopes: readonly string[],
  iat: Date,
): Promise<string[] | null> {
  const row = await config.storage.findOne("oauthConsent", [
    { field: "userId", op: "eq", value: userId },
    { field: "clientId", op: "eq", value: clientId },
  ]);
  if (
    row === null ||
    !scopes.every((s) => row.scopes.includes(s)) ||
    Math.floor(row.createdAt.getTime() / 1000) > Math.floor(iat.getTime() / 1000)
  )
    return null;
  return consentScopes(config, row, iat);
}

/**
 * The subject token of the caller's own client, or null (RFC 8693 section
 * 2.2.2: `invalid_request`). The token resolves as at a resource. Then the
 * user stands at `iat`, as at the code exchange, and no SCIM deactivate
 * ended its access after the grant began. A user token needs the consent of
 * the user and the client, with its scopes, from at or before `iat`. Its
 * `scopes` are the scopes of the token that the consent gives: a `delegate`
 * with no `delegateAt` is not one of them. A token with `gid` needs that
 * grant live, of this client and this user.
 */
async function subjectOf(
  config: ResolvedConfig,
  client: AuthedClient,
  token: string,
): Promise<Subject | null> {
  // The client row of the auth serves the resolve, so it is not read again (T5-R1).
  const r = await resolveAccessTokenWhy(config, token, client.client);
  // Plan 14b, ruling P-R2: a value that verifies under no key is looked up as a canary.
  // The answer stays the one of an unknown subject token (ruling C8).
  if (r === "unsigned") await canaryOf(config, token, "token");
  if (r === "unsigned" || r?.kind !== "oauth" || r.access.clientId !== client.client.id)
    return null;
  // The payload of the token that verified above: the same bytes, so no second check of the signature.
  const p = decodeJws(token)?.payload;
  if (!p || typeof p.iat !== "number") return null;
  const iat = new Date(p.iat * 1000);
  const { access } = r;
  const { user } = access;
  if (!userStands(config, user, iat)) return null;
  if (p.gid === undefined) {
    if (await revokedFor(config, user, { createdAt: iat })) return null;
    const given = await consentGives(config, user.id, client.client.id, access.scopes, iat);
    if (given === null) return null;
    const scopes = access.scopes.filter((s) => given.includes(s));
    return { user, access, scopes, iat, sub: r.subject, parent: null, act: null };
  }
  // The resolve read the grant of `gid` and found it live and in agreement with
  // the claims (plan 14a Task 8), so its row serves here with no second read.
  // A null is a refusal, as a missing parent is. The checks below cost no call.
  const parent = r.grant;
  if (
    !parent ||
    parent.clientId !== client.client.id ||
    parent.userId !== user.id ||
    parent.resource !== access.resource ||
    !grantLive(parent, config.clock.now())
  )
    return null;
  // The verified `act` of the token is the chain of the parent, as `actOf` reads it.
  // It serves in place of that read (T5-R1). The outer actor must be the parent.
  const act = actClaim(p.act);
  if (act === null || act.sub !== parent.id || act.client_id !== parent.clientId) return null;
  // The grant began at its row. A deactivate after that ended the whole tree.
  if (await revokedFor(config, user, { createdAt: parent.createdAt })) return null;
  return {
    user,
    access,
    scopes: access.scopes.filter((s) => parent.scopes.includes(s)),
    iat,
    sub: r.subject,
    parent,
    act,
  };
}

/**
 * The `act` claim of `row` (RFC 8693 section 4.1): the row as the current
 * actor, with the chain of the grants above it nested inside, the root
 * innermost. One read of the rows of `path` above the row; none for a root.
 * A row that the read does not find leaves its link out: a deleted grant
 * took each grant below it with it. The delegation reads the chain from the
 * verified token of the parent in place of this read (T5-R1); the refresh of
 * a grant (Task 8) has no such token and reads it here.
 */
export async function actOf(config: ResolvedConfig, row: AgentGrantRow): Promise<ActClaim> {
  const above = row.path.split("/").filter((id) => id.length > 0 && id !== row.id);
  const rows =
    above.length === 0
      ? []
      : await config.storage.findMany("agentGrant", [
          { field: "rootId", op: "eq", value: row.rootId },
          { field: "id", op: "in", value: above },
        ]);
  const byId = new Map(rows.map((r) => [r.id, r]));
  let act: ActClaim | undefined;
  for (const id of above) {
    const r = byId.get(id);
    if (r) act = { sub: r.id, client_id: r.clientId, ...(act ? { act } : {}) };
  }
  return { sub: row.id, client_id: row.clientId, ...(act ? { act } : {}) };
}

/**
 * The live roots of a user under the consent of a root client, at most `AGENT_ROOTS_MAX` plus
 * one. A root has depth 1. The index on userId, rootClientId, depth, and expiresAt serves the
 * read (ruling T15-R4). So the rows read are the roots that are not expired: the live ones, and
 * the roots that were ended before their expiry. The endedAt term filters those after the index.
 */
async function liveRoots(
  config: ResolvedConfig,
  userId: string,
  clientId: string,
  now: Date,
): Promise<number> {
  const rows = await config.storage.findMany(
    "agentGrant",
    [
      { field: "userId", op: "eq", value: userId },
      { field: "rootClientId", op: "eq", value: clientId },
      { field: "depth", op: "eq", value: 1 },
      { field: "endedAt", op: "eq", value: null },
      { field: "expiresAt", op: "gt", value: now },
    ],
    { limit: AGENT_ROOTS_MAX + 1 },
  );
  return rows.length;
}

/** Deletes the new row and its refresh rows. The tokens were never answered. */
async function dropOwn(config: ResolvedConfig, row: AgentGrantRow): Promise<void> {
  await config.storage.delete("oauthToken", [{ field: "grantId", op: "eq", value: row.id }]);
  await config.storage.delete("agentGrant", [{ field: "id", op: "eq", value: row.id }]);
}

/**
 * The check after the writes. A child reads its parent again. A parent that
 * is gone, or past its life, reads as gone. A parent that ended makes the
 * call end its own row with the parent's reason, as the end of the parent
 * would have. A parent that a canary trip tainted gives its mark to a clean
 * child that has not ended (ruling C39). A child for another client then
 * reads that client again. A
 * root counts the live roots again, then reads the consent, the client of
 * the row (B for a root of B), and the user again, and runs `revokedFor`
 * with that user row.
 * A root of the long life (`long`) reads its plain refresh family again
 * (ruling T5-R2). A miss reads as gone. Answers true while the grant stands.
 */
async function standsAfterInsert(
  config: ResolvedConfig,
  row: AgentGrantRow,
  subject: Subject,
  long: boolean,
  now: Date,
): Promise<boolean> {
  const { parent } = subject;
  if (parent !== null) {
    const again = await config.storage.findOne("agentGrant", [
      { field: "id", op: "eq", value: parent.id },
    ]);
    if (again !== null && again.endedAt !== null && again.endReason !== null) {
      const count = await endGrants(
        config.storage,
        { rootId: row.rootId, path: row.path },
        { reason: again.endReason, by: again.endedBy, at: now },
      );
      await config.storage.delete("oauthToken", [{ field: "grantId", op: "eq", value: row.id }]);
      if (count > 0) config.observe.emit({ name: "agents.end", reason: again.endReason, count });
      return false;
    }
    // A grant for another client B (Task 7) reads B again: a delete of B that
    // ran after `holderOf` read it missed this row. A `cimd` id can come back
    // with a later fetch, so an orphan row would serve again (fix round 1, M1).
    // The parent's client is the caller, so a row of another client differs.
    if (
      again === null ||
      !grantLive(again, now) ||
      (row.clientId !== parent.clientId &&
        (await config.storage.findOne("oauthClient", [
          { field: "id", op: "eq", value: row.clientId },
        ])) === null)
    ) {
      await dropOwn(config, row);
      return false;
    }
    // Ruling C39: a canary trip that ran between the reserve and the insert
    // tainted the parent, and its two runs missed this row. The child takes the
    // canary mark, as the action reaches each grant below it (spec 6.6, item 3).
    // The trip writes its mark also over a taint of a use, so a child that
    // copied such a taint at the reserve takes the mark too. A taint by a use
    // that came after the reserve is not copied: the reserve committed first
    // (ruling P-R9). One update, and only in this race. The term `taintedAt`
    // equal to the value of the insert keeps a mark that a later trip already
    // put on the child. The `endedAt` term skips a child that an end of the
    // tree reached after the read of the parent, as `taintGrants` skips an
    // ended row: the mark goes to a live child only.
    if (again.taintedBy === AGENT_CANARY_MARK && row.taintedBy !== AGENT_CANARY_MARK)
      await config.storage.update(
        "agentGrant",
        [
          { field: "id", op: "eq", value: row.id },
          { field: "taintedAt", op: "eq", value: row.taintedAt },
          { field: "endedAt", op: "eq", value: null },
        ],
        { taintedAt: now, taintedBy: AGENT_CANARY_MARK, updatedAt: now },
      );
    return true;
  }
  // A `delegateAt` never goes back to null: a consent loses it only by its
  // delete, and a new row is newer than `iat`. So the consent read here needs
  // no `delegate` term for a root of B: the read before the insert decided it.
  const stands =
    (await liveRoots(config, row.userId, row.rootClientId, now)) <= AGENT_ROOTS_MAX &&
    (await consentGives(
      config,
      row.userId,
      row.rootClientId,
      subject.access.scopes,
      subject.iat,
    )) !== null &&
    (await config.storage.findOne("oauthClient", [
      { field: "id", op: "eq", value: row.clientId },
    ])) !== null &&
    (await userStandsAgain(config, row.userId, subject.iat)) &&
    (!long || (await plainFamily(config, row.userId, row.rootClientId, now)));
  if (!stands) await dropOwn(config, row);
  return stands;
}

/** The user again after the insert: `liveUser` at `iat`, then `revokedFor` with the row it read. */
async function userStandsAgain(config: ResolvedConfig, userId: string, iat: Date) {
  const user = await liveUser(config, userId, iat);
  return user !== null && !(await revokedFor(config, user, { createdAt: iat }));
}

/**
 * True while a live plain refresh family of the user and the client exists
 * (ruling T5-R2): a refresh row with no `grantId` that is not expired. Only
 * then does a user grant have a life after its access token (R21). A reset,
 * an access end of an operator or a directory, a grant revoke, and a refresh
 * reuse each delete the rows of the family. A plain access token names no
 * family (no claim holds its family id), so the read takes any such family
 * of the user and the client. One read, by the `[userId]` index.
 */
async function plainFamily(
  config: ResolvedConfig,
  userId: string,
  clientId: string,
  now: Date,
): Promise<boolean> {
  return (
    (await config.storage.findOne("oauthToken", [
      { field: "userId", op: "eq", value: userId },
      { field: "clientId", op: "eq", value: clientId },
      { field: "grantId", op: "eq", value: null },
      { field: "expiresAt", op: "gt", value: now },
    ])) !== null
  );
}

/**
 * The DPoP rules D1 to D3 of a delegation (plan 14a Task 6). True when the
 * request may go on, else the answer is `invalid_dpop_proof`. `input.dpop`
 * is the key of the proof that `tokenDpop` checked for the token route
 * (`htu`, `htm`, `iat`) and spent at the route for this request, or null
 * with no `DPoP` header. So a replay and a proof for another route never
 * reach this code. These rules read and write nothing.
 *
 * RFC 9449 sections 5, 7, and 10 (read 2026-11-27, rfc-editor.org/rfc/rfc9449.txt)
 * define no token exchange. Section 5 makes a proof at the token endpoint
 * hold for each grant type, and the proof there has no `ath`. So D1 ties the
 * subject token to the key, not to the token bytes.
 *
 * - D1. A bound subject token needs a proof of its key. A bound parent
 *   grant needs one too (D4: a bound parent never gives an unbound child).
 *   The control is the term of the subject token. The resolve refuses a
 *   token of a bound grant whose `cnf` is not the key of its row
 *   (`grantOfToken`, plan 14a Task 8), so the term of the parent row cannot
 *   fail today, and no test reaches it. It stays as a defense at no cost: a
 *   later change of the resolve then still gives no unbound child.
 * - D2 (R5). A client with no client auth needs a bound subject token: else
 *   a stolen bearer token becomes a grant (RFC 8693 section 2.1). The rule
 *   reads `confidential`, the method of this request, not the `authMethod`
 *   text of the row. The method `none` passes the client auth only for a row
 *   of `none` exactly, and a row older than version 11 reads `none` by the
 *   default of migration 0011. Each other text gives `invalid_client` first.
 * - D3. With `agents.dpop` `"required"`, each delegation needs a proof.
 *   `oauth.dpop` has no off setting and at least one alg, so a proof can
 *   always come, and the rule is no config error.
 *
 * The form field `dpop_jkt` (Task 7) is no proof, and these rules never read
 * it. It is not the authorization request parameter of RFC 9449 section 10
 * (read 2026-11-27). There, the server refuses a token request whose proof
 * key differs from `dpop_jkt`. Here, `dpop_jkt` names the key that the new
 * grant binds to (rule D4), and that key can be the key of another client.
 * So a `dpop_jkt` that differs from the key of this proof is valid by design.
 * The caller still proves its own right by D1 to D3.
 */
function keyHolds(
  agents: ResolvedAgents,
  input: { client: AuthedClient; dpop: DpopBinding | null },
  access: OAuthAccess,
  parent: AgentGrantRow | null,
): boolean {
  const proof = input.dpop?.jkt ?? null;
  if (agents.dpop === "required" && proof === null) return false;
  if (!input.client.confidential && access.dpopJkt === null) return false;
  // The parent term is a second guard that no request reaches today: grantOfToken (in
  // oauth-token.ts) refuses a token whose cnf differs from the key of its bound grant, so
  // access.dpopJkt already equals the key of a bound parent.
  for (const bound of [access.dpopJkt, parent?.dpopJkt ?? null])
    if (bound !== null && proof !== bound) return false;
  return true;
}

/**
 * The client B of `target_client_id` (Task 7), or a refusal. The caller's own
 * id is `invalid_request`: the field names another client, and the request
 * with no field asks the same grant. Then the subject's scopes must hold
 * `delegate` (`invalid_scope`, no read). B must be a row of `oauthClient` of
 * any kind (`invalid_request`). A client has no state of off: a deleted
 * client has no row. A root's subject scopes come from `consentGives`, so a
 * `delegate` there has its `delegateAt` (ruling T17-R1) with no second read.
 * Below a grant, no consent was read, so this reads the consent of the user
 * and the root client, and it must give `delegate` with its date
 * (`invalid_scope`). A revoke deletes that consent.
 */
async function holderOf(
  config: ResolvedConfig,
  targetId: string,
  caller: OAuthClientRow,
  subject: Subject,
): Promise<OAuthResult<OAuthClientRow>> {
  if (targetId === caller.id) return oauthFail("invalid_request");
  if (!subject.scopes.includes(DELEGATE_SCOPE)) return oauthFail("invalid_scope");
  const row = await config.storage.findOne("oauthClient", [
    { field: "id", op: "eq", value: targetId },
  ]);
  if (row === null) return oauthFail("invalid_request");
  const { parent } = subject;
  if (parent === null) return oauthOk(row);
  const given = await consentGives(config, subject.user.id, parent.rootClientId, [], subject.iat);
  if (given === null) return oauthFail("invalid_scope");
  // A second guard that no request reaches today (review M1 of Task 19). The
  // subject check drops a `delegate` with no date first, so a grant holds it
  // only under a dated consent. A date never goes back to null, and a new
  // consent is newer than each old `iat`. It stays at no cost: it reads the
  // row above, and a later change of the subject check then gives B nothing.
  if (!given.includes(DELEGATE_SCOPE)) return oauthFail("invalid_scope");
  return oauthOk(row);
}

/**
 * `grant_type` of RFC 8693 for an authenticated client. The order: the
 * grant; the form; the subject; the key (`keyHolds`); the narrow rules
 * (scope, resource, the other client, life, budget); the caps (depth,
 * children, roots); the reserve; the insert; the tokens; the check of the
 * parent again.
 *
 * The key (rule D4). The grant binds to `dpop_jkt` when present, else to
 * the key of the proof, else to no key. A public client's refresh row binds
 * to that key too, and a confidential client's stays unbound
 * (`issueGrantTokens`, RFC 9449 section 5).
 *
 * Another client (Task 7, ruling R7, spec 6.2 item 6). With
 * `target_client_id`, the grant belongs to that client B: its row, its
 * tokens, its refresh row, and the `sub` of B. B must be a row of
 * `oauthClient` other than the caller. The grant needs `dpop_jkt` (R2), and
 * the scope `delegate` in the subject's scopes and in the user's consent to
 * the root client, with the `delegateAt` of that consent (ruling T17-R1). A
 * grant for the same client needs no `delegate`, because it only narrows.
 * The caller gets the tokens and gives them to B.
 *
 * Each answer emits one `agents.delegate`: `outcome` `success`, or `failure`
 * with the `code` of the refusal. `depth` is there once the subject is known.
 * No event holds a purpose, an agent name, or a token. An error of a store
 * call emits none; the `request` event holds it.
 */
export async function delegate(
  config: ResolvedConfig,
  input: { client: AuthedClient; form: URLSearchParams; dpop: DpopBinding | null },
): Promise<OAuthResult<TokenAnswer>> {
  if (config.agents === null) return oauthFail("unsupported_grant_type");
  const note: { depth: number | null } = { depth: null };
  const r = await delegateSteps(config, input, note);
  config.observe.emit({
    name: "agents.delegate",
    clientRef: await clientRef(input.client.client.id),
    ...(note.depth !== null ? { depth: note.depth } : {}),
    outcome: r.ok ? "success" : "failure",
    ...(r.ok ? {} : { code: r.error }),
  });
  return r;
}

/** The steps of `delegate`. `note.depth` gets the depth of the new grant once the subject is known. */
async function delegateSteps(
  config: ResolvedConfig,
  input: { client: AuthedClient; form: URLSearchParams; dpop: DpopBinding | null },
  note: { depth: number | null },
): Promise<OAuthResult<TokenAnswer>> {
  const agents = config.agents;
  if (agents === null) return oauthFail("unsupported_grant_type");
  const { client } = input.client;
  // RFC 6749 section 5.2: a client without the grant gets nothing.
  if (!client.grantTypes.includes(EXCHANGE_GRANT)) return oauthFail("unauthorized_client");
  const asked = askedOf(input.form, agents);
  if (!asked.ok) return asked;
  const a = asked.value;
  const subject = await subjectOf(config, input.client, a.subjectToken);
  if (subject === null) return oauthFail("invalid_request");
  const { parent, access } = subject;
  const now = config.clock.now();
  const depth = parent === null ? 1 : parent.depth + 1;
  note.depth = depth;
  // The key rules come first after the subject: a refusal reads nothing more and writes nothing.
  if (!keyHolds(agents, input, access, parent)) return oauthFail("invalid_dpop_proof");

  if (a.scopes.some((s) => !subject.scopes.includes(s))) return oauthFail("invalid_scope");
  if (a.resource !== null && a.resource !== access.resource) return oauthFail("invalid_target");
  // The client of the grant: the caller, or the other client B (Task 7).
  const held =
    a.targetClientId === null
      ? oauthOk(client)
      : await holderOf(config, a.targetClientId, client, subject);
  if (!held.ok) return held;
  const holder = held.value;
  const other = holder.id !== client.id;

  // The largest life (R21). Below a grant: the rest of the parent and maxLifeHours.
  // Below a user grant: maxLifeHours with offline_access, the refresh grant, and a
  // live plain refresh family (ruling T5-R2), else the rest of the subject token.
  // The life comes from the source of the grant: the caller and its family, not B.
  const refreshes = client.grantTypes.includes("refresh_token");
  const long =
    parent === null &&
    subject.scopes.includes("offline_access") &&
    refreshes &&
    (await plainFamily(config, subject.user.id, client.id, now));
  const longest = now.getTime() + agents.maxLifeHours * HOUR_MS;
  const largest =
    parent !== null
      ? Math.min(parent.expiresAt.getTime(), longest)
      : long
        ? longest
        : access.expiresAt.getTime();
  const expiresAt = a.expiresIn === null ? largest : now.getTime() + a.expiresIn * 1000;
  if (expiresAt > largest) return oauthFail("invalid_request");

  // The budget: never more units or a higher rate than the parent.
  if (parent !== null && parent.unitsLeft !== null) {
    if (a.budget === null || a.budget.units > parent.unitsLeft) return oauthFail("invalid_request");
  }
  const perMinute = a.budget?.perMinute ?? parent?.perMinute ?? null;
  if (parent?.perMinute != null && perMinute !== null && perMinute > parent.perMinute)
    return oauthFail("invalid_request");
  const units = a.budget?.units ?? null;

  // The caps (review line 5).
  if (depth > agents.maxDepth) return oauthFail("invalid_request");
  if (parent !== null && parent.children >= AGENT_CHILDREN_MAX) return oauthFail("invalid_request");
  if (
    parent === null &&
    (await liveRoots(config, subject.user.id, client.id, now)) >= AGENT_ROOTS_MAX
  )
    return oauthFail("invalid_request");

  const parentAct = subject.act;
  // R21: a refresh token only when the grant's client refreshes and the root had
  // offline_access. A root has it with its long life (T5-R2), which the caller's
  // family gives. A child: when the root got a refresh family; a root of a short
  // life has none. So B gets a refresh token when B refreshes and the tree's root
  // had a refresh family (Task 7).
  const refresh =
    holder.grantTypes.includes("refresh_token") &&
    (parent === null
      ? long
      : (await config.storage.findOne("oauthToken", [
          { field: "grantId", op: "eq", value: parent.rootId },
        ])) !== null);
  // Review line 12: the `sub` of the grant's client. B gets its own pairwise
  // subject, never the subject of the caller. A pairwise B may write its row here.
  const sub = other ? await subjectFor(config, subject.user.id, holder) : subject.sub;

  // Ruling P-R9 of plan 14b: the parent row that the reserve matched, with its taint. A root is clean.
  let matched: AgentGrantRow | null = null;
  if (parent !== null) {
    const reserved = await reserveUnits(config.storage, parent, units);
    if (reserved === null) return oauthFail("invalid_request");
    // Ruling T4-R2: other writes won each try. A limit answer: the request may come again.
    if (reserved === "busy") return oauthFail("rate_limited");
    matched = reserved;
  }
  const tainted = matched !== null && matched.taintedAt !== null;

  // D4: the key of the grant. The access token gets it as `cnf.jkt`.
  const key: DpopBinding | null = a.dpopJkt !== null ? { jkt: a.dpopJkt } : input.dpop;
  const id = agentGrantId(now);
  const row: AgentGrantRow = {
    id,
    rootId: parent?.rootId ?? id,
    parentId: parent?.id ?? null,
    path: childPath(parent, id),
    depth,
    userId: subject.user.id,
    clientId: holder.id,
    rootClientId: parent?.rootClientId ?? client.id,
    agentName: a.agentName,
    purpose: a.purpose,
    scopes: a.scopes,
    resource: access.resource,
    expiresAt: new Date(expiresAt),
    endedAt: null,
    endReason: null,
    endedBy: null,
    // D4: `dpop_jkt` of the form, else the key of the proof, else no key.
    dpopJkt: key?.jkt ?? null,
    unitsTotal: units,
    unitsLeft: units,
    perMinute,
    children: 0,
    // Schema version 21 (plan 14b): no receipt yet. A child of a tainted parent starts
    // tainted, at the time of the delegation, with the parent's `taintedBy` (ruling P-R9).
    // The copy emits no `agents.taint`: the event of the parent's taint counted it.
    seq: 0,
    taintedAt: tainted ? now : null,
    taintedBy: tainted ? (matched?.taintedBy ?? null) : null,
    // Schema version 22 (plan 14c): no trip signal is owed.
    tripDueAt: null,
    tripOwed: null,
    createdAt: now,
    updatedAt: now,
  };
  // No catch: a failed insert keeps the reserved units of the parent, and no code gives them back.
  await config.storage.create("agentGrant", row);
  // RFC 8693 section 4.1: the grant and its client are the current actor.
  // The contract of plan 14a names the client of each grant above it too.
  const act: ActClaim = {
    sub: id,
    client_id: holder.id,
    ...(parentAct !== null ? { act: parentAct } : {}),
  };
  const issued = await issueGrantTokens(config, {
    user: subject.user,
    client: holder,
    // B has no auth in this request: a row of `none` is public (the rule of `keyHolds`, D2).
    confidential: other ? holder.authMethod !== "none" : input.client.confidential,
    row,
    act,
    refresh,
    sub,
    dpop: key,
  });
  if (!issued.ok) return issued;
  if (!(await standsAfterInsert(config, row, subject, long, now)))
    return oauthFail("invalid_request");
  return issued;
}
