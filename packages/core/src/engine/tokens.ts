import { isSubset, type Statements, statementFault } from "../access.js";
import type { ResolvedConfig } from "../config.js";
import { limit } from "../limiter/limit.js";
import type { LimitWindow } from "../limiter/port.js";
import { API_TOKEN_PREFIX, ORGANIZATION_TOKEN_PREFIX } from "../primitives/credentials.js";
import { randomToken, sha256Hex } from "../primitives/crypto.js";
import { newId } from "../primitives/ids.js";
import { JWS_RE } from "../primitives/jwk.js";
import { hasControlChar } from "../primitives/text.js";
import { fail, ok, type Result } from "../result.js";
import type { ApiTokenRow, CanaryReader, SessionRow, UserRow } from "../schema.js";
import { handleProved, type ProofCaller } from "./address.js";
import { canaryOf } from "./agent-canary.js";
import { hookGuard } from "./hooks.js";
import type { OAuthClientAccess } from "./oauth-credentials.js";
import { readDpopToken, resourceProofHolds } from "./oauth-dpop.js";
import {
  type OAuthAccess,
  type ResolvedAccess,
  requestResource,
  resolveAccessTokenWhy,
} from "./oauth-token.js";
import { activeBan } from "./operator/ban-rule.js";
import {
  authenticateOrganizationToken,
  type ResolvedOrganizationToken,
} from "./organization-tokens.js";
import { membership } from "./organizations.js";
import { effectiveIn } from "./permissions.js";
import {
  type ResolvedSession,
  readBearer,
  readModeOf,
  resolveSession,
  sessionCookieToken,
} from "./sessions.js";
import {
  spendUse,
  type TokenQuota,
  useWindow,
  validQuota,
  validWindow,
  windowOf,
} from "./token-use.js";
import { holdUser, userStays } from "./user-hold.js";

// Moved to primitives/credentials.ts (plan 11d); still exported here.
export { API_TOKEN_PREFIX, ORGANIZATION_TOKEN_PREFIX };

// Built from the prefix, so the pattern and the prefix cannot drift (the prefix has no regex character).
// The mint of a canary of the shape "api-token" makes a value of this form (plan 14b).
export const API_TOKEN_RE = new RegExp(`^${API_TOKEN_PREFIX}[A-Za-z0-9_-]{43}$`);
/** The part of a moved key after its prefix (ruling 4 of plan 12k). */
const MOVED_REST_RE = /^[A-Za-z0-9_-]{1,256}$/;

/** The prefix of `tokens.movedPrefixes` that the bearer starts with, or undefined. */
export function movedPrefixOf(config: ResolvedConfig, bearer: string): string | undefined {
  return config.tokens.movedPrefixes.find((p) => bearer.startsWith(p));
}

/** True when the bearer is its moved prefix and 1 to 256 characters of `[A-Za-z0-9_-]`. */
export function movedFormed(prefix: string, bearer: string): boolean {
  return MOVED_REST_RE.test(bearer.slice(prefix.length));
}
/** The JSON of `metadata`, in UTF-8 bytes. */
const METADATA_MAX_BYTES = 4096;
/** The characters after the prefix that a list shows. */
export const HINT_LENGTH = 8;

/**
 * The hint of a token: the first `HINT_LENGTH` characters after its prefix
 * (plan 8b). A list shows it, so a person tells the tokens apart. The API
 * tokens, the organization tokens, and the SCIM tokens read this one rule.
 */
export function tokenHint(prefix: string, token: string): string {
  return token.slice(prefix.length, prefix.length + HINT_LENGTH);
}
const DAY_MS = 86_400_000;
const NAME_MAX = 80;
const DEFAULT_EXPIRES_IN_DAYS = 90;
const MAX_EXPIRES_IN_DAYS = 3650;
/** A busy script must not write the row on every request. */
const LAST_USED_EVERY_MS = 3_600_000;
/** Per user. More is a list nobody reviews. */
export const API_TOKEN_CAP = 50;
// 20 per hour per user: a person makes a few tokens; a stolen session that mints many is slowed.
// The user tokens and the organization tokens of one user share this key (spec 29 item 14).
const CREATE_PER_USER = { seconds: 3600, max: 20 };

/** What a list shows. Never the hash, never the token. */
export interface ApiTokenSummary {
  id: string;
  name: string;
  hint: string;
  expiresAt: Date | null;
  lastUsedAt: Date | null;
  organizationId: string | null;
  /** The statements the token may use (plan 12k). Null: the rights of its user. */
  permissions: Statements | null;
  /** The app's own data on the token. Core never reads it. */
  metadata: Record<string, unknown> | null;
  /** The per-token window, or null for none. */
  rateLimit: LimitWindow | null;
  /** The calls that the quota still allows, or null for no quota. */
  remaining: number | null;
  /** True for a retired row. A retired row never acts. */
  retired: boolean;
  createdAt: Date;
}

export interface ResolvedApiToken {
  user: UserRow;
  apiToken: ApiTokenSummary;
  /** The token's organization. Null for a token with none. */
  activeOrganizationId: string | null;
}

/**
 * Who called: a person with a session, a script with an API token, or an
 * OAuth client for a person (plan 9g). `oauth-client` is an OAuth client
 * that acts for itself, with no user (`client_credentials`, plan 12e).
 * The `subject` of an `oauth` caller is the token's `sub` (ruling 34 of plan
 * 12e). It is the user id for a public client, and the pairwise subject for
 * a pairwise client. `user` is always the user. `organizationToken` is a
 * `to_` token that acts for its organization, with no user (plan 12k): an
 * app narrows the kind before it reads `caller.user`.
 */
export type Caller =
  | ({ kind: "session" } & ResolvedSession)
  | ({ kind: "token" } & ResolvedApiToken)
  | ({ kind: "organizationToken" } & ResolvedOrganizationToken)
  | ({ kind: "oauth"; subject: string } & OAuthAccess)
  | ({ kind: "oauth-client" } & OAuthClientAccess);

export interface ApiTokenCreate {
  /**
   * The session of the person who makes the token, with its user (plan 12p).
   * Its `proved` flag must hold: a session made before the proof of its
   * address makes no token. A token never mints a token.
   */
  session: ResolvedSession;
  /** 1 to 80 UTF-16 code units, no control character, not trimmed. */
  name: string;
  /** An integer from 1 to 3650. Default 90. `null`: the token never expires. */
  expiresInDays?: number | null | undefined;
  /** An organization the user is a member of. The token then acts in it only. */
  organizationId?: string | null | undefined;
  /**
   * A set that narrows the token, of names that `organizations.statements`
   * knows; `invalid_body` with organizations off. A token bound to an
   * organization holds a subset of its user's set there, else
   * `forbidden_rank`. Null or absent: the user's own rights.
   */
  permissions?: Statements | null | undefined;
  /** The app's own data, at most 4096 bytes as JSON. Core never reads it, and no log line holds it. */
  metadata?: Record<string, unknown> | null | undefined;
  /** In process only. Absent: `tokens.defaultRateLimit`. Null: no window. */
  rateLimit?: LimitWindow | null | undefined;
  /** In process only. Null or absent: no quota. */
  quota?: TokenQuota | null | undefined;
}

/**
 * The token create of a caller with no session (plan 12p): the server call
 * of a compat package, which names its user. It keeps the user row's rule.
 * The app checks the person's session before it calls.
 */
export type ApiTokenCreateFor = Omit<ApiTokenCreate, "session"> & { user: UserRow };

/** The narrow-only change of a token (spec 29 item 11). An absent field stays as it is. */
export interface ApiTokenUpdate {
  user: UserRow;
  /** The caller's session (plan 12p). A route passes it. Absent: the user row's rule. */
  session?: SessionRow | undefined;
  id: string;
  name?: string | undefined;
  /** A subset of the old set. A set over null narrows; null over a set is `invalid_body`. */
  permissions?: Statements | null | undefined;
  /** Earlier than the old expiry. A token with no expiry may get one; null over a date is `invalid_body`. */
  expiresAt?: Date | null | undefined;
  /** In process only. Any window, or null for none; a change starts a new count. */
  rateLimit?: LimitWindow | null | undefined;
  /** In process only. It may lower `remaining` or drop the refill, and never more. */
  quota?: TokenQuota | null | undefined;
}

/** The codes of a failed token or caller resolve (spec 29 item 16). */
export type AuthCode =
  | "unauthorized"
  | "rate_limited"
  | "token_exhausted"
  | "token_retired"
  | "conflict";

/** 1 to 80 UTF-16 code units, with no C0 control character and no DEL. */
export function validTokenName(name: string): boolean {
  return name.length >= 1 && name.length <= NAME_MAX && !hasControlChar(name);
}

export function publicApiToken(row: ApiTokenRow): ApiTokenSummary {
  return {
    id: row.id,
    name: row.name,
    hint: row.hint,
    expiresAt: row.expiresAt,
    lastUsedAt: row.lastUsedAt,
    organizationId: row.organizationId,
    permissions: row.permissions,
    metadata: row.metadata,
    rateLimit: windowOf(row),
    remaining: row.remaining,
    retired: row.retiredAt !== null,
    createdAt: row.createdAt,
  };
}

/** True for a set that `organizations.statements` knows. False with organizations off. */
export function knownSet(config: ResolvedConfig, set: unknown): set is Statements {
  const o = config.organizations;
  return o !== null && statementFault(set, o.statements) === null;
}

/** A plain copy of a valid set, as the row stores it. */
export function copySet(set: Statements): Record<string, string[]> {
  return Object.fromEntries(Object.entries(set).map(([k, v]) => [k, [...v]]));
}

/** True for a plain object whose JSON is at most 4096 bytes of UTF-8. */
export function validMetadata(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  try {
    const text = JSON.stringify(value);
    return new TextEncoder().encode(text).length <= METADATA_MAX_BYTES;
  } catch {
    // A cycle or a BigInt has no JSON.
    return false;
  }
}

/**
 * The life of a new token in days, or `invalid_body`: an integer from 1 to
 * 3650. Absent: 90 days. Null: the token never expires.
 */
export function tokenDays(days: number | null | undefined): Result<number | null> {
  const d = days === undefined ? DEFAULT_EXPIRES_IN_DAYS : days;
  if (d !== null && (!Number.isSafeInteger(d) || d < 1 || d > MAX_EXPIRES_IN_DAYS))
    return fail("invalid_body");
  return ok(d);
}

/** The expiry of a token of `days` made at `now`, or null for none. */
export function expiryOf(days: number | null, now: Date): Date | null {
  return days === null ? null : new Date(now.getTime() + days * DAY_MS);
}

/** One try of the token create limit of a user: 20 per hour for both token kinds. One limiter call. */
export function spendTokenCreate(config: ResolvedConfig, userId: string): Promise<boolean> {
  return limit(config, "token-create:user", userId, CREATE_PER_USER);
}

/** True when `lastUsedAt` is due a write: at most once per hour (plan 8b). */
export function lastUsedDue(lastUsedAt: Date | null, now: Date): boolean {
  return lastUsedAt === null || now.getTime() - lastUsedAt.getTime() >= LAST_USED_EVERY_MS;
}

/**
 * A new token for a proved session of a verified user (plan 12p). The
 * answer holds the clear token, the one time it leaves the server; the row
 * holds its SHA-256. The input takes the session, so a token never mints a
 * token, and a claimant's session mints none.
 *
 * The cap is a limit that the product sells (ruling 43 of plan 12k). So the
 * delete of the expired rows, the count, and the create run in one
 * transaction after the hold of the user row (`holdUser`). The organization
 * token cap runs after its organization lock in the same way. On Postgres a
 * second create of the user waits for the first commit and counts again.
 * D1 runs no isolated transaction, so there two creates at once can pass at
 * 49; the per-user limit of creates bounds that overshoot.
 */
export function createApiToken(
  config: ResolvedConfig,
  input: ApiTokenCreate,
): Promise<Result<{ token: string; apiToken: ApiTokenSummary }>> {
  return mintApiToken(config, input.session, input);
}

/**
 * `createApiToken` for a caller with no session (plan 12p): the server call
 * of a compat package. The user row's rule decides, as for a token caller.
 * Only the compat entry of core exports it.
 */
export function createApiTokenFor(
  config: ResolvedConfig,
  input: ApiTokenCreateFor,
): Promise<Result<{ token: string; apiToken: ApiTokenSummary }>> {
  return mintApiToken(config, { user: input.user }, input);
}

async function mintApiToken(
  config: ResolvedConfig,
  caller: ProofCaller,
  input: Omit<ApiTokenCreate, "session">,
): Promise<Result<{ token: string; apiToken: ApiTokenSummary }>> {
  const { user } = caller;
  // A user with no address needs a verified handle (ruling 15 of plan 12i).
  // The session's flag holds too (plan 12p).
  if (!(await handleProved(config, config.storage, caller))) return fail("email_unverified");
  if (!validTokenName(input.name)) return fail("invalid_body");
  const days = tokenDays(input.expiresInDays);
  if (!days.ok) return days;
  const permissions = input.permissions ?? null;
  if (permissions !== null && !knownSet(config, permissions)) return fail("invalid_body");
  const metadata = input.metadata ?? null;
  if (metadata !== null && !validMetadata(metadata)) return fail("invalid_body");
  const window = input.rateLimit === undefined ? config.tokens.defaultRateLimit : input.rateLimit;
  if (window !== null && !validWindow(window)) return fail("invalid_body");
  const quota = input.quota ?? null;
  if (quota !== null && !validQuota(quota)) return fail("invalid_body");
  // The limiter runs before every storage read, in every flow. So a flood with
  // a wrong organization costs one read per request at most, not one per try.
  if (!(await spendTokenCreate(config, user.id))) return fail("rate_limited");
  const organizationId = input.organizationId ?? null;
  if (organizationId !== null) {
    // `membership` answers null with organizations off, for a missing
    // organization, and for a non-member. The answer is the same for each.
    const m = await membership(config, organizationId, user.id);
    if (!m) return fail("not_found");
    // A token never holds more than its user holds in its organization (spec 29 item 10).
    if (permissions !== null) {
      const { granted } = await effectiveIn(config, config.storage, organizationId, m.member.role);
      if (!isSubset(permissions, granted)) return fail("forbidden_rank");
    }
  }
  const now = config.clock.now();
  const token = randomToken(API_TOKEN_PREFIX);
  const row: ApiTokenRow = {
    id: newId(now),
    userId: user.id,
    name: input.name,
    tokenHash: await sha256Hex(token),
    hint: tokenHint(API_TOKEN_PREFIX, token),
    expiresAt: expiryOf(days.value, now),
    lastUsedAt: null,
    organizationId,
    permissions: permissions === null ? null : copySet(permissions),
    metadata,
    rateLimitSeconds: window === null ? null : window.seconds,
    rateLimitMax: window === null ? null : window.max,
    remaining: quota === null ? null : quota.remaining,
    refillAmount: quota?.refillAmount ?? null,
    refillSeconds: quota?.refillSeconds ?? null,
    lastRefillAt: null,
    retiredAt: null,
    createdAt: now,
    updatedAt: now,
  };
  const made = await hookGuard(() =>
    config.storage.transaction(async (tx): Promise<Result<true>> => {
      // The cap lock: a second create of the user waits here for this commit (ruling 43).
      await holdUser(config.observe, tx, user.id);
      // The user's expired tokens go first, so they do not count against the cap.
      await tx.delete("apiToken", [
        { field: "userId", op: "eq", value: user.id },
        { field: "expiresAt", op: "lte", value: now },
      ]);
      const held = await tx.findMany("apiToken", [{ field: "userId", op: "eq", value: user.id }], {
        limit: API_TOKEN_CAP,
      });
      if (held.length >= API_TOKEN_CAP) return fail("token_limit");
      await tx.create("apiToken", row);
      // An account delete that took the user first: the token must not stay.
      await userStays(tx, user.id);
      return ok(true);
    }),
  );
  if (!made.ok) return made;
  config.observe.emit({
    name: "api_token.create",
    kind: "tk",
    tokenId: row.id,
    ...(organizationId === null ? {} : { organizationId }),
    outcome: "success",
  });
  return ok({ token, apiToken: publicApiToken(row) });
}

/** True when the bearer is a user token form: `tk_`, or a prefix of `tokens.movedPrefixes`. */
export function isApiTokenBearer(config: ResolvedConfig, bearer: string): boolean {
  return (
    bearer.startsWith(API_TOKEN_PREFIX) ||
    config.tokens.movedPrefixes.some((p) => bearer.startsWith(p))
  );
}

/** True when the bearer is a token form of either kind: a user token, or `to_` (plan 12k). */
export function isTokenBearer(config: ResolvedConfig, bearer: string): boolean {
  return bearer.startsWith(ORGANIZATION_TOKEN_PREFIX) || isApiTokenBearer(config, bearer);
}

/**
 * The token of a `tk_` bearer or of a moved key (ruling 4 of plan 12k). The
 * checks run in this order: the form, the hash lookup, the expiry, the retired
 * mark, the user, the ban, the membership, the window, and the spend. So a
 * refused call spends nothing. `unauthorized` for a malformed, unknown, or
 * expired token, a token whose user is gone or banned, and a token whose
 * membership is gone. A moved
 * key with no row answers `token_retired`, and so does a retired row. An
 * expired row is deleted on the way out. A row whose membership is gone
 * stays, so the list still shows it and the person sees why it stopped.
 *
 * Storage calls: none for a malformed bearer. Else one findOne of the hash, one
 * findOne of the user, and two findOne for a bound token (`membership`). Then
 * the spend of `spendUse` (none with no quota), and one update of
 * `lastUsedAt` at most once per hour. One limiter call for a token with a
 * window.
 *
 * With `reader` (plan 14b, ruling P-R2): a `tk_` value with no row is
 * looked up as a canary (`canaryOf`, one more read), and the answer stays
 * `unauthorized` (ruling C8). A row that exists, also an expired or a
 * retired one, pays no lookup.
 */
export async function authenticateApiToken(
  config: ResolvedConfig,
  token: string,
  reader?: CanaryReader,
): Promise<Result<ResolvedApiToken>> {
  const moved = movedPrefixOf(config, token);
  const formed = moved === undefined ? API_TOKEN_RE.test(token) : movedFormed(moved, token);
  if (!formed) return fail("unauthorized");
  const row = await config.storage.findOne("apiToken", [
    { field: "tokenHash", op: "eq", value: await sha256Hex(token) },
  ]);
  if (!row) {
    if (moved !== undefined) return fail("token_retired");
    if (reader !== undefined) await canaryOf(config, token, reader);
    return fail("unauthorized");
  }
  const now = config.clock.now();
  if (row.expiresAt !== null && row.expiresAt.getTime() <= now.getTime()) {
    await config.storage.delete("apiToken", [{ field: "id", op: "eq", value: row.id }]);
    return fail("unauthorized");
  }
  if (row.retiredAt !== null) return fail("token_retired");
  const user = await config.storage.findOne("user", [{ field: "id", op: "eq", value: row.userId }]);
  if (!user) return fail("unauthorized");
  // A banned user's token answers unauthorized, and its row stays: it works
  // again after an unban (plan 12f, spec 26 item 6). The ban check runs before
  // the window and the spend, so a banned call spends nothing (ruling 7 of plan 12k).
  if (activeBan(user, now)) return fail("unauthorized");
  if (row.organizationId !== null && !(await membership(config, row.organizationId, user.id)))
    return fail("unauthorized");
  if (!(await useWindow(config, "tk", row))) return fail("rate_limited");
  const spent = await spendUse(config, "apiToken", row);
  if (!spent.ok) return spent;
  let lastUsedAt = row.lastUsedAt;
  if (lastUsedDue(lastUsedAt, now)) {
    await config.storage.update("apiToken", [{ field: "id", op: "eq", value: row.id }], {
      lastUsedAt: now,
      updatedAt: now,
    });
    lastUsedAt = now;
  }
  return ok({
    user,
    apiToken: publicApiToken({ ...row, lastUsedAt, remaining: spent.value }),
    activeOrganizationId: row.organizationId,
  });
}

/** `authenticateApiToken` with null for each failure. Plan 8b's form. */
export async function resolveApiToken(
  config: ResolvedConfig,
  token: string,
): Promise<ResolvedApiToken | null> {
  const r = await authenticateApiToken(config, token);
  return r.ok ? r.value : null;
}

/** The token's user and summary, or the code of `authenticateApiToken`. It spends one call. */
export function currentApiToken(
  config: ResolvedConfig,
  input: { token: string },
): Promise<Result<ResolvedApiToken>> {
  // A `tk_` value with no row is looked up as a canary of the reader caller (ruling C37).
  return authenticateApiToken(config, input.token, "caller");
}

/** The caller's tokens, newest first. */
export async function listApiTokens(
  config: ResolvedConfig,
  input: { user: UserRow; session?: SessionRow | undefined },
): Promise<Result<ApiTokenSummary[]>> {
  if (!(await handleProved(config, config.storage, input))) return fail("email_unverified");
  const rows = await config.storage.findMany(
    "apiToken",
    [{ field: "userId", op: "eq", value: input.user.id }],
    {
      sort: [
        { field: "createdAt", dir: "desc" },
        { field: "id", dir: "desc" },
      ],
    },
  );
  return ok(rows.map(publicApiToken));
}

/** Deletes the caller's token by id and user id. Another user's id answers not_found. */
export async function revokeApiToken(
  config: ResolvedConfig,
  input: { user: UserRow; session?: SessionRow | undefined; id: string },
): Promise<Result<{ ok: true }>> {
  if (!(await handleProved(config, config.storage, input))) return fail("email_unverified");
  const n = await config.storage.delete("apiToken", [
    { field: "id", op: "eq", value: input.id },
    { field: "userId", op: "eq", value: input.user.id },
  ]);
  if (n === 0) return fail("not_found");
  config.observe.emit({
    name: "api_token.revoke",
    kind: "tk",
    tokenId: input.id,
    outcome: "success",
  });
  return ok({ ok: true });
}

/** The fields of a narrow-only change, as both token models store them. */
export interface TokenNarrow {
  name?: string | undefined;
  permissions?: Statements | null | undefined;
  expiresAt?: Date | null | undefined;
  rateLimit?: LimitWindow | null | undefined;
  quota?: TokenQuota | null | undefined;
}

/** The fields of a token row that a narrow-only change reads. */
type NarrowRow = Pick<
  ApiTokenRow,
  "expiresAt" | "remaining" | "refillAmount" | "refillSeconds" | "lastRefillAt"
> & { permissions: Record<string, string[]> | null };

/** The write of a narrow-only change. Each key fits both token models. */
export interface TokenPatch {
  name?: string;
  permissions?: Record<string, string[]>;
  expiresAt?: Date;
  rateLimitSeconds?: number | null;
  rateLimitMax?: number | null;
  remaining?: number;
  refillAmount?: number | null;
  refillSeconds?: number | null;
  lastRefillAt?: null;
}

/** True when a change is well-formed before any read: a name, known names, a real date, a window, a quota. */
export function narrowFormed(config: ResolvedConfig, input: TokenNarrow): boolean {
  if (input.name !== undefined && !validTokenName(input.name)) return false;
  if (input.permissions != null && !knownSet(config, input.permissions)) return false;
  if (input.expiresAt != null && Number.isNaN(input.expiresAt.getTime())) return false;
  if (input.rateLimit != null && !validWindow(input.rateLimit)) return false;
  return input.quota == null || validQuota(input.quota);
}

/**
 * The write of a narrow-only change of `row` (spec 29 item 11), or
 * `invalid_body` for a change that widens. A set over a smaller one widens,
 * and so does null over a set. A later expiry, or null over an expiry, widens.
 * A dropped quota, a raised quota, and a changed refill also widen. The one copy of the rule: both token models call it.
 */
export function narrowPatch(row: NarrowRow, input: TokenNarrow): Result<TokenPatch> {
  const data: TokenPatch = {};
  if (input.name !== undefined) data.name = input.name;
  const set = input.permissions;
  if (set === null) {
    // A set to null widens the token.
    if (row.permissions !== null) return fail("invalid_body");
  } else if (set !== undefined) {
    if (row.permissions !== null && !isSubset(set, row.permissions)) return fail("invalid_body");
    data.permissions = copySet(set);
  }
  const until = input.expiresAt;
  if (until === null) {
    if (row.expiresAt !== null) return fail("invalid_body");
  } else if (until !== undefined) {
    if (row.expiresAt !== null && until.getTime() >= row.expiresAt.getTime())
      return fail("invalid_body");
    data.expiresAt = new Date(until.getTime());
  }
  if (input.rateLimit !== undefined) {
    data.rateLimitSeconds = input.rateLimit === null ? null : input.rateLimit.seconds;
    data.rateLimitMax = input.rateLimit === null ? null : input.rateLimit.max;
  }
  const quota = input.quota;
  if (quota === null) {
    // Dropping the quota widens the token.
    if (row.remaining !== null) return fail("invalid_body");
  } else if (quota !== undefined) {
    if (row.remaining !== null) {
      if (quota.remaining > row.remaining) return fail("invalid_body");
      // The refill may stay as it is or go, and never change or come back.
      if (
        quota.refillAmount !== undefined &&
        (quota.refillAmount !== row.refillAmount || quota.refillSeconds !== row.refillSeconds)
      )
        return fail("invalid_body");
    }
    data.remaining = quota.remaining;
    data.refillAmount = quota.refillAmount ?? null;
    data.refillSeconds = quota.refillSeconds ?? null;
    if (quota.refillAmount === undefined) data.lastRefillAt = null;
  }
  return ok(data);
}

/**
 * Narrows the caller's token by id and user id (spec 29 item 11). Another
 * user's id answers `not_found`. Each refused change answers
 * `invalid_body` and writes nothing. The route checks the fresh rule; an
 * in-process call is the app's own act (ruling 8 of plan 12k). The write is
 * one update on `updatedAt` as read, and on the quota as read when the quota
 * changes; zero rows answers `conflict`. Storage calls: one findOne and at
 * most one update.
 */
export async function updateApiToken(
  config: ResolvedConfig,
  input: ApiTokenUpdate,
): Promise<Result<ApiTokenSummary>> {
  if (!(await handleProved(config, config.storage, input))) return fail("email_unverified");
  if (!narrowFormed(config, input)) return fail("invalid_body");
  const row = await config.storage.findOne("apiToken", [
    { field: "id", op: "eq", value: input.id },
    { field: "userId", op: "eq", value: input.user.id },
  ]);
  if (!row) return fail("not_found");
  const patch = narrowPatch(row, input);
  if (!patch.ok) return patch;
  const data: Partial<Omit<ApiTokenRow, "id">> = patch.value;
  if (Object.keys(data).length === 0) return ok(publicApiToken(row));
  const now = config.clock.now();
  data.updatedAt = now;
  const n = await config.storage.update(
    "apiToken",
    [
      { field: "id", op: "eq", value: row.id },
      { field: "updatedAt", op: "eq", value: row.updatedAt },
      // A spend between the read and the write changes the count; the change then answers conflict.
      ...(input.quota != null
        ? [
            { field: "remaining", op: "eq", value: row.remaining } as const,
            { field: "lastRefillAt", op: "eq", value: row.lastRefillAt } as const,
          ]
        : []),
    ],
    data,
  );
  if (n === 0) return fail("conflict");
  config.observe.emit({
    name: "api_token.update",
    kind: "tk",
    tokenId: row.id,
    ...(row.organizationId === null ? {} : { organizationId: row.organizationId }),
    outcome: "success",
  });
  return ok(publicApiToken({ ...row, ...data }));
}

/** The caller of a resolved access token. */
const accessCaller = (r: ResolvedAccess): Caller =>
  r.kind === "oauth"
    ? { kind: "oauth", ...r.access, subject: r.subject }
    : { kind: "oauth-client", ...r.access };

/**
 * The answer of each request with `Authorization: DPoP` or a token bearer,
 * by instance. So a second `auth.caller` or `auth.authenticate` of one request
 * answers the same. The first call spends the proof's `jti`. It also spends
 * one call of a token quota (ruling 3 of plan 12k). A replay is another
 * request. The key is the instance first, so two instances never share an
 * answer (ruling 31 of plan 12e). The key is not the config object. The
 * router copies the config for each request (plan 12h). The copy of a route
 * and `auth.caller` must find one answer.
 */
const requestCallers = new WeakMap<object, WeakMap<Request, Promise<Result<Caller>>>>();

/** The answer of `make` for this request and instance, made once. */
function once(
  config: ResolvedConfig,
  request: Request,
  make: () => Promise<Result<Caller>>,
): Promise<Result<Caller>> {
  let mine = requestCallers.get(config.instance);
  if (!mine) {
    mine = new WeakMap();
    requestCallers.set(config.instance, mine);
  }
  const seen = mine.get(request);
  if (seen) return seen;
  const answer = make();
  mine.set(request, answer);
  return answer;
}

/**
 * The token caller of a bearer, once per request: `to_` is an organization
 * token, else a user token. A moved key is in one table or the other, as
 * the move of Better Auth keys wrote it. So a moved key with no user token
 * row is looked up as an organization token next (ruling 28 of plan 12k).
 */
function tokenCaller(config: ResolvedConfig, request: Request, bearer: string) {
  return once(config, request, async () => {
    if (bearer.startsWith(ORGANIZATION_TOKEN_PREFIX)) {
      const o = await authenticateOrganizationToken(config, bearer);
      return o.ok ? ok<Caller>({ kind: "organizationToken", ...o.value }) : o;
    }
    // A `tk_` value with no row is looked up as a canary of `auth.caller` (plan 14b).
    const t = await authenticateApiToken(config, bearer, "caller");
    if (t.ok) return ok<Caller>({ kind: "token", ...t.value });
    if (
      t.code !== "token_retired" ||
      !config.organizations ||
      movedPrefixOf(config, bearer) === undefined
    )
      return t;
    const o = await authenticateOrganizationToken(config, bearer);
    return o.ok ? ok<Caller>({ kind: "organizationToken", ...o.value }) : o;
  });
}

/**
 * The caller of `GET /tokens/current`: a user token bearer only. A cookie or
 * a `ts_` bearer is a person, and a `to_` bearer is an organization. Each
 * answers `unauthorized` with no storage read, so it spends no quota.
 */
export function apiTokenFromRequest(
  config: ResolvedConfig,
  request: Request,
): Promise<Result<Caller>> {
  const bearer = readBearer(request);
  if (bearer === null || !isApiTokenBearer(config, bearer))
    return Promise.resolve(fail("unauthorized"));
  return tokenCaller(config, request, bearer);
}

/**
 * The caller of `GET /organizations/tokens/current`: a `to_` bearer or a
 * moved key only (plan 12k). Any other credential answers `unauthorized`
 * with no storage read. A moved key of a user answers `unauthorized` after
 * its resolve, so it spends one call, as at `GET /tokens/current`.
 */
export function organizationTokenFromRequest(
  config: ResolvedConfig,
  request: Request,
): Promise<Result<Caller>> {
  const bearer = readBearer(request);
  if (
    bearer === null ||
    (!bearer.startsWith(ORGANIZATION_TOKEN_PREFIX) && movedPrefixOf(config, bearer) === undefined)
  )
    return Promise.resolve(fail("unauthorized"));
  return tokenCaller(config, request, bearer);
}

/**
 * A DPoP-bound access token with its proof (RFC 9449 section 7.1), for the
 * resource that this request falls under only. The proof is checked last,
 * so a request that fails another check spends no `jti`. A value that
 * verifies under no key is looked up as a canary (plan 14b, ruling P-R2).
 */
async function dpopCaller(
  config: ResolvedConfig,
  request: Request,
  token: string,
): Promise<Caller | null> {
  if (!config.oauth) return null;
  const r = await resolveAccessTokenWhy(config, token);
  if (r === "unsigned") await canaryOf(config, token, "caller");
  if (!r || r === "unsigned" || r.access.dpopJkt === null) return null;
  if (r.access.resource !== requestResource(config, request)) return null;
  // The resource check above pins the origin, so the request URL is the target here.
  const bound = { token, jkt: r.access.dpopJkt };
  if (!(await resourceProofHolds(config, request, request.url, bound))) return null;
  return accessCaller(r);
}

/**
 * The cookie first, then the bearer header, as `readSessionToken` reads
 * them: both call `sessionCookieToken`, so the cookie is `cookieName`. A
 * present cookie wins and the header is not read. A cookie resolves
 * as a session only. A `tk_` value counts only in the bearer header: a
 * browser sends a cookie on a cross-site request, and a script never has
 * one. A JWT bearer is an OAuth access token (plan 9g). `Authorization:
 * DPoP` carries a DPoP-bound access token with its proof (plan 12e). A `to_`
 * bearer is an organization token (plan 12k).
 *
 * A failure of a token answers its code (spec 29 item 16); any other failure
 * answers `unauthorized`. A token resolve spends one call of its quota in
 * every read mode, once per request (rulings 3 and 17 of plan 12k).
 */
export async function authenticateRequest(
  config: ResolvedConfig,
  request: Request,
): Promise<Result<Caller>> {
  const cookie = sessionCookieToken(config, request);
  if (cookie) {
    const s = await resolveSession(config, cookie, readModeOf(config, request));
    return s ? ok({ kind: "session", ...s }) : fail("unauthorized");
  }
  const dpop = readDpopToken(request);
  if (dpop !== null)
    return once(config, request, async () => {
      const caller = await dpopCaller(config, request, dpop);
      return caller ? ok(caller) : fail("unauthorized");
    });
  const bearer = readBearer(request);
  if (bearer === null) return fail("unauthorized");
  if (isTokenBearer(config, bearer)) return tokenCaller(config, request, bearer);
  // Plan 9g: a JWT bearer is an OAuth access token, for the resource that
  // this request falls under only. No session token has this shape, so a
  // JWT bearer answered null here before; it still does while oauth is off.
  if (JWS_RE.test(bearer)) {
    if (!config.oauth) return fail("unauthorized");
    const r = await resolveAccessTokenWhy(config, bearer);
    // Plan 14b, ruling P-R2: a value that verifies under no key is looked up as a canary.
    if (r === "unsigned") await canaryOf(config, bearer, "caller");
    if (!r || r === "unsigned" || r.access.resource !== requestResource(config, request))
      return fail("unauthorized");
    // RFC 9449 section 7.2: a bound token never passes as a Bearer token.
    if (r.access.dpopJkt !== null) return fail("unauthorized");
    return ok(accessCaller(r));
  }
  const s = await resolveSession(config, bearer, readModeOf(config, request));
  return s ? ok({ kind: "session", ...s }) : fail("unauthorized");
}

/** `authenticateRequest` with null for each failure. */
export async function callerFromRequest(
  config: ResolvedConfig,
  request: Request,
): Promise<Caller | null> {
  const r = await authenticateRequest(config, request);
  return r.ok ? r.value : null;
}
