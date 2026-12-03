import type { ResolvedConfig } from "../config.js";
import { ipKey } from "../limiter/ip-key.js";
import { limit } from "../limiter/limit.js";
import {
  constantTimeEqual,
  randomToken,
  sha256Base64Url,
  sha256Hex,
} from "../primitives/crypto.js";
import { newId } from "../primitives/ids.js";
import { fail, ok, type Result } from "../result.js";
import type { SessionRow, UserRow, VerificationRow } from "../schema.js";
import type { StorageAdapter } from "../storage/port.js";
import { hookGuard } from "./hooks.js";
import { writeLogoutPage } from "./oauth-outbox.js";
import { type ImpersonationStops, impersonationStops, writeStopRow } from "./operator/audit.js";
import { openSession, sessionOpened, sessionsEnded } from "./sessions.js";
import { ClaimRacedError, undoSessionIfClaimed } from "./users.js";

export const HANDOFF_ID_PREFIX = "hs_";
export const HANDOFF_CODE_PREFIX = "hc_";
export const ID_RE = /^hs_[A-Za-z0-9_-]{43}$/;
const CODE_RE = /^hc_[A-Za-z0-9_-]{43}$/;
// RFC 7636 verifier: 43 to 128 characters of the unreserved set (letters, digits, "-", ".", "_", "~").
const VERIFIER_RE = /^[A-Za-z0-9._~-]{43,128}$/;
export const CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;
/**
 * The app's `state` of a start (plan 16a decision D3c). Base64url only, so
 * the location holds it with no escape, and the app compares it byte for byte.
 */
export const HANDOFF_STATE_RE = /^[A-Za-z0-9_-]{16,128}$/;
// A start row lives at least 10 minutes, and at least as long as a magic link, so a person who signs in by the link at its last minute can still continue.
const START_MIN_TTL_MINUTES = 10;
const CODE_TTL_MS = 2 * 60_000;
const START_ID = "start";
const START_LIMIT = { seconds: 15 * 60, max: 30 };
const REDEEM_LIMIT = { seconds: 15 * 60, max: 20 };

export interface HandoffStart {
  /** PKCE S256 challenge, base64url of SHA-256 of the app's verifier. */
  challenge: string;
  /**
   * `<scheme>auth` for a configured scheme, an entry of `handoff.redirects`,
   * or a URL the dev pattern admits.
   */
  redirect: string;
  /**
   * A label of `handoff.clients` (plan 16a). With the map, a start needs one,
   * and the redirect must be in its list. Without the map, a start must not
   * have one. Null and absent are the same.
   */
  client?: string | null;
  /**
   * The app's state, `HANDOFF_STATE_RE` (plan 16a). The continue appends it
   * after the code. Null and absent are the same.
   */
  state?: string | null;
  ip: string | null;
}

interface StartData {
  challenge: string;
  redirect: string;
  client: string | null;
  state: string | null;
}

interface CodeData {
  challenge: string;
  redirect: string;
  /**
   * The label of the start (plan 16a). The redeem gives it to the session.
   * A code without it, or with null, makes a session with no label.
   */
  client: string | null;
  /**
   * The user's flag when the code was minted, with the `proved` flag of the
   * browser session (plan 12p). A code minted for an unverified user runs
   * the claim guard at redeem. So does a code minted by a session made
   * before the proof, whatever a later read of the user says. A code without
   * the flag counts as unverified.
   */
  emailVerified?: boolean;
  /**
   * The `proved` flag of the browser session when the code was minted (plan
   * 12p). The redeemed session copies it, so a claimant's browser session
   * passes on no verified power. A code without the flag counts as false.
   */
  proved?: boolean;
  /**
   * The browser session's last sign-in in epoch ms: its `freshAt`, else its
   * `createdAt` (plan 12e ruling 41). The handoff checks no credential, so
   * the new session keeps this time, not now.
   */
  signedInAt: number;
}

/** The path the browser visits after any sign-in completes. It stays on the API origin. */
export function continuePath(config: ResolvedConfig, handoffId: string): string {
  return `${config.basePath}/handoff/continue?h=${encodeURIComponent(handoffId)}`;
}

/**
 * Whether a browser session counts for a handoff that started at
 * `startedAt` (plan 16a decision D3e, rule 1). Always true with
 * `browserSession: "keep"`. With `"single-use"`, only a sign-in made for this
 * handoff counts: the sign-in time (`freshAt`, else `createdAt`) must be at
 * or after the start. Equal times pass. Both times come from
 * `config.clock.now()`.
 */
export function browserCounts(
  config: ResolvedConfig,
  session: Pick<SessionRow, "freshAt" | "createdAt">,
  startedAt: Date,
): boolean {
  if (config.handoff?.browserSession !== "single-use") return true;
  return (session.freshAt ?? session.createdAt).getTime() >= startedAt.getTime();
}

/**
 * Thrown in the transaction of the continue when the browser session does
 * not count (plan 16a). The throw undoes the consume of the start row.
 */
class BrowserNotFreshError extends Error {}

/**
 * The most OAuth client links of the browser session whose logouts the
 * continue writes (plan 16a, ruling T8-R2). It follows `endSessionPage` of
 * the operator end (ruling 49 of plan 12e): the session ends in its call,
 * whatever its count of links. The links that do not fit stay with no
 * session, and the sweep step `sweepLinks` makes their logouts.
 *
 * The cost on D1: the continue with no link takes 15 statements, the read
 * of the links included. Each link adds 1 statement (its outbox row), and
 * the links add 1 delete together. So K links up to 20 take 15 + K + 1,
 * and any count takes 36 at most of the 50 of D1 Free when nothing throws.
 * The delete binds at most 20 ids, under the 100 bound parameters of a D1
 * query.
 *
 * The undo path (final review of plan 16a, M1): the session delete and its
 * count check come before the link writes, so no throw follows a link
 * write. When another request deletes the session first, the undo has no
 * outbox row to remove: 18 statements with 20 links. All counts are measured
 * in adapter-d1/test/handoff-end-budget.test.ts.
 */
export const HANDOFF_END_LINKS = 20;

/**
 * Ends the browser session of a single-use continue in the caller's
 * transaction (plan 16a decision D3e). The session goes by id first. Then
 * come the outbox rows of at most `HANDOFF_END_LINKS` client links, by link
 * id, and the stop row when it is an impersonation session. Answers the
 * delete count. A count other than 1 writes nothing more, so the caller's
 * throw has no link write to undo (final review of plan 16a, M1).
 */
async function endBrowserSession(
  tx: StorageAdapter,
  session: Pick<SessionRow, "id" | "userId" | "actorId">,
  now: Date,
  stops: ImpersonationStops | null,
): Promise<number> {
  // The unique index (sessionId, clientId) leads with sessionId, so the read is by index.
  const links = await tx.findMany(
    "oauthSessionClient",
    [{ field: "sessionId", op: "eq", value: session.id }],
    { sort: { field: "id", dir: "asc" }, limit: HANDOFF_END_LINKS },
  );
  // The delete before the link writes keeps the lock order: the update of the claim check in the caller already holds the session row.
  const n = await tx.delete("session", [
    { field: "id", op: "eq", value: session.id },
    { field: "userId", op: "eq", value: session.userId },
  ]);
  if (n !== 1) return n;
  // No foreign key ties a link to its session, so the links stay readable after the delete.
  await writeLogoutPage(tx, links, now);
  if (stops) await writeStopRow(tx, stops, session, now);
  return n;
}

export function redirectAllowed(config: ResolvedConfig, redirect: string): boolean {
  const h = config.handoff;
  if (!h) return false;
  // The client refuses every URL with a fragment, so the API must not admit a redirect that has one.
  if (redirect.includes("#")) return false;
  if (h.schemes.some((s) => redirect === `${s}auth`)) return true;
  // An exact entry only (plan 16a decision D3d): a page that the app owns on a trusted origin. A prefix or a parse would admit a longer path or a query.
  if (h.redirects.includes(redirect)) return true;
  if (!h.devRedirectPattern?.test(redirect)) return false;
  // A dev pattern may admit a loopback web URL (RFC 8252 section 7.3) or a non-web scheme; never a remote web origin, which would carry the code to a server that also holds the verifier.
  let url: URL;
  try {
    url = new URL(redirect);
  } catch {
    return false;
  }
  if (url.protocol === "http:" || url.protocol === "https:") {
    return ["127.0.0.1", "[::1]", "::1", "localhost"].includes(url.hostname);
  }
  return true;
}

/**
 * The label rule of a start (plan 16a decision D3a, ruling T7-R1). The
 * caller already checked the redirect with `redirectAllowed`. Answers the
 * label that the rows keep, or `false` for a refusal.
 *
 * With the map, the start needs one label that is a key. Its list must hold
 * the redirect, and the rows keep the label. A redirect that is neither
 * `<scheme>auth` nor an entry of `handoff.redirects` came through the dev
 * pattern. It passes with any key, but the rows keep null: core does not know
 * the environment, so a label is kept only when a listed redirect gets the
 * code. Without the map, a start has no label. So a session never has the
 * label of a redirect that did not receive its code.
 */
function startLabel(
  h: NonNullable<ResolvedConfig["handoff"]>,
  redirect: string,
  client: string | null,
): string | null | false {
  if (h.clients === null) return client === null ? null : false;
  if (client === null) return false;
  const list = h.clients.get(client);
  if (list === undefined) return false;
  if (list.includes(redirect)) return client;
  const devOnly =
    !h.schemes.some((s) => redirect === `${s}auth`) && !h.redirects.includes(redirect);
  return devOnly ? null : false;
}

/**
 * Writes the start row. The app's challenge and redirect live there, so
 * no cookie carries them, and the sign-in page only needs the handoff id.
 */
export async function startHandoff(
  config: ResolvedConfig,
  input: HandoffStart,
): Promise<Result<{ handoffId: string; startedAt: Date }>> {
  if (!config.handoff) return fail("not_found");
  if (!CHALLENGE_RE.test(input.challenge)) return fail("invalid_body");
  if (!redirectAllowed(config, input.redirect)) return fail("invalid_body");
  const client = startLabel(config.handoff, input.redirect, input.client ?? null);
  if (client === false) return fail("invalid_body");
  const state = input.state ?? null;
  if (state !== null && !HANDOFF_STATE_RE.test(state)) return fail("invalid_body");
  if (!(await limit(config, "handoff-start:ip", ipKey(input.ip), START_LIMIT))) {
    return fail("rate_limited");
  }
  const now = config.clock.now();
  const handoffId = randomToken(HANDOFF_ID_PREFIX);
  const data: StartData = {
    challenge: input.challenge,
    redirect: input.redirect,
    client,
    state,
  };
  await config.storage.create("verification", {
    id: newId(now),
    purpose: "handoff-code",
    identifier: START_ID,
    valueHash: await sha256Hex(handoffId),
    expiresAt: new Date(
      now.getTime() + Math.max(START_MIN_TTL_MINUTES, config.magicLink.ttlMinutes) * 60_000,
    ),
    consumedAt: null,
    data: { ...data },
    createdAt: now,
    updatedAt: now,
    secretVersion: config.keyring.current,
  });
  // The `createdAt` of the start row: the time that `browserCounts` compares.
  return ok({ handoffId, startedAt: now });
}

/** The same conditional consume as the magic link. Returns the row when this call consumed it. */
async function consume(
  config: ResolvedConfig,
  valueHash: string,
  storage: StorageAdapter = config.storage,
): Promise<Result<VerificationRow>> {
  const now = config.clock.now();
  const row = await storage.findOne("verification", [
    { field: "valueHash", op: "eq", value: valueHash },
    { field: "purpose", op: "eq", value: "handoff-code" },
  ]);
  if (!row) return fail("invalid_token");
  const consumed = await storage.update(
    "verification",
    [
      { field: "id", op: "eq", value: row.id },
      { field: "consumedAt", op: "eq", value: null },
      { field: "expiresAt", op: "gt", value: now },
    ],
    { consumedAt: now, updatedAt: now },
  );
  if (consumed !== 1) {
    const expired = row.consumedAt === null && row.expiresAt.getTime() <= now.getTime();
    return fail(expired ? "token_expired" : "invalid_token");
  }
  return ok(row);
}

/** The live start row for a handoff id, without consuming it. */
export async function peekHandoff(
  config: ResolvedConfig,
  handoffId: string,
): Promise<Result<{ redirect: string; startedAt: Date }>> {
  if (!config.handoff) return fail("not_found");
  if (!ID_RE.test(handoffId)) return fail("invalid_token");
  const now = config.clock.now();
  const row = await config.storage.findOne("verification", [
    { field: "valueHash", op: "eq", value: await sha256Hex(handoffId) },
    { field: "purpose", op: "eq", value: "handoff-code" },
  ]);
  if (!row || row.identifier !== START_ID) return fail("invalid_token");
  if (row.consumedAt !== null) return fail("invalid_token");
  if (row.expiresAt.getTime() <= now.getTime()) return fail("token_expired");
  const data = row.data as { redirect?: unknown } | null;
  return typeof data?.redirect === "string"
    ? ok({ redirect: data.redirect, startedAt: row.createdAt })
    : fail("invalid_token");
}

/**
 * The signed-in browser continues the handoff: the start row is spent,
 * a code row is written for the user, and the app's redirect gets the code.
 * `sessionId` is the browser session the caller checked. The consume, the
 * user read, the code write, and a re-check of that session run in one
 * transaction.
 *
 * With `browserSession: "single-use"` (plan 16a decision D3e), the
 * transaction checks the sign-in time of the session against the start
 * again, and answers `session_not_fresh` with nothing spent. It also ends
 * the session after the claim check, and `ended` is true. The redeem reads
 * only the code row and the user row, so it needs nothing of the ended row.
 */
export async function continueHandoff(
  config: ResolvedConfig,
  input: { handoffId: string; userId: string; sessionId: string },
): Promise<Result<{ location: string; ended: boolean }>> {
  if (!config.handoff) return fail("not_found");
  if (!ID_RE.test(input.handoffId)) return fail("invalid_token");
  const startHash = await sha256Hex(input.handoffId);
  const now = config.clock.now();
  const code = randomToken(HANDOFF_CODE_PREFIX);
  const codeHash = await sha256Hex(code);
  const singleUse = config.handoff.browserSession === "single-use";
  // The end is a sign-out of the browser: an impersonation session that ends here writes its stop row with that cause.
  const stops = singleUse ? impersonationStops(config, "sign_out") : null;
  const ended: SessionRow[] = [];
  let result: Result<{ location: string; ended: boolean }>;
  try {
    result = await config.storage.transaction(async (tx) => {
      const start = await consume(config, startHash, tx);
      if (!start.ok) return start;
      // Defense in depth: the hs_ and hc_ prefixes already keep a start row and a code row apart, so this branch is unreachable through the public API and has no test.
      if (start.value.identifier !== START_ID) return fail("invalid_token");
      const data = start.value.data as StartData | null;
      if (!data || typeof data.challenge !== "string" || typeof data.redirect !== "string")
        return fail("invalid_token");
      // Read before the code row is written. A claim deletes the codes before
      // its flip and its sessions (plan 12p). So a code written after that
      // delete can pass the session check below. A claimant's browser session
      // has `proved` false, so its code runs the redeem guard. That guard sees
      // the claim's flip, and the claim's session delete comes after the flip.
      const user = await tx.findOne("user", [{ field: "id", op: "eq", value: input.userId }]);
      // The same where as the check below: a session of another user gives no time.
      const browser = await tx.findOne("session", [
        { field: "id", op: "eq", value: input.sessionId },
        { field: "userId", op: "eq", value: input.userId },
      ]);
      if (!browser) throw new ClaimRacedError();
      // The route checked the time already. An api caller may not have, so check it here too, and throw to undo the consume.
      if (!browserCounts(config, browser, start.value.createdAt)) throw new BrowserNotFreshError();
      const codeData: CodeData = {
        challenge: data.challenge,
        redirect: data.redirect,
        // A start row of a core before plan 16a has no label.
        client: typeof data.client === "string" ? data.client : null,
        emailVerified: user?.emailVerified === true && browser.proved,
        proved: browser.proved,
        signedInAt: (browser.freshAt ?? browser.createdAt).getTime(),
      };
      await tx.create("verification", {
        id: newId(now),
        purpose: "handoff-code",
        identifier: input.userId,
        valueHash: codeHash,
        expiresAt: new Date(now.getTime() + CODE_TTL_MS),
        consumedAt: null,
        data: { ...codeData },
        createdAt: now,
        updatedAt: now,
        secretVersion: config.keyring.current,
      });
      // The session was checked before this transaction. A claim in between deleted it and verified the user; the conditional update sees the deletion and undoes the code, which would otherwise skip the redeem guard.
      // The user id is in the where too: an api caller passes the two
      // values apart, and a live session of another user must not pass.
      const n = await tx.update(
        "session",
        [
          { field: "id", op: "eq", value: input.sessionId },
          { field: "userId", op: "eq", value: input.userId },
        ],
        { updatedAt: now },
      );
      if (n === 0) throw new ClaimRacedError();
      // The end of the single-use session (plan 16a), after the claim check, in the transaction of the code write. A count other than 1 means a claim deleted the row in between: undo the code.
      if (singleUse) {
        if ((await endBrowserSession(tx, browser, now, stops)) !== 1) throw new ClaimRacedError();
        ended.push(browser);
      }
      // The handoff package matches this string byte for byte; URL serialization would rewrite the redirect. The code is base64url with the hc_ prefix, so it needs no escape.
      // The state matched HANDOFF_STATE_RE at the start, so it is base64url and needs no escape either (plan 16a).
      const separator = data.redirect.includes("?") ? "&" : "?";
      const stateParam = typeof data.state === "string" ? `&state=${data.state}` : "";
      return ok({
        location: `${data.redirect}${separator}code=${code}${stateParam}`,
        ended: singleUse,
      });
    });
  } catch (err) {
    if (err instanceof ClaimRacedError) return fail("invalid_token");
    if (err instanceof BrowserNotFreshError) return fail("session_not_fresh");
    throw err;
  }
  // After the commit: the hook and the event of the end.
  if (result.ok && ended.length > 0) await sessionsEnded(config, ended, "handoff", stops, 1);
  return result;
}

/**
 * The app proves it started the flow with the verifier, and gets a bearer
 * session. The code row is spent first, so a replay fails before any
 * compare, and a wrong verifier also spends it.
 */
export async function redeemHandoff(
  config: ResolvedConfig,
  input: { code: string; verifier: string; ip: string | null; userAgent: string | null },
): Promise<Result<{ token: string; user: UserRow; session: SessionRow }>> {
  if (!config.handoff) return fail("not_found");
  if (!(await limit(config, "handoff-redeem:ip", ipKey(input.ip), REDEEM_LIMIT))) {
    return fail("rate_limited");
  }
  if (!CODE_RE.test(input.code)) return fail("invalid_token");
  // A malformed verifier cannot match, so refuse it before the consume spends the code.
  if (!VERIFIER_RE.test(input.verifier)) return fail("invalid_token");
  const row = await consume(config, await sha256Hex(input.code));
  if (!row.ok) return row;
  // Defense in depth: the hs_ and hc_ prefixes already keep a start row and a code row apart, so this branch is unreachable through the public API and has no test.
  if (row.value.identifier === START_ID) return fail("invalid_token");
  const data = row.value.data as CodeData | null;
  // A code of a core before ruling 41 has no sign-in time. It lives 2 minutes, and a new code works.
  if (!data || typeof data.challenge !== "string" || !Number.isSafeInteger(data.signedInAt))
    return fail("invalid_token");
  if (!constantTimeEqual(await sha256Base64Url(input.verifier), data.challenge))
    return fail("invalid_token");
  const userId = row.value.identifier;
  const now = config.clock.now();
  let redeemed: Result<{ token: string; user: UserRow; session: SessionRow }>;
  try {
    redeemed = await hookGuard(() =>
      config.storage.transaction(
        async (tx): Promise<Result<{ token: string; user: UserRow; session: SessionRow }>> => {
          const user = await tx.findOne("user", [{ field: "id", op: "eq", value: userId }]);
          if (!user) return fail("invalid_token");
          const { token, session } = await openSession(
            config,
            {
              user,
              ip: input.ip,
              userAgent: input.userAgent,
              via: "handoff",
              signedInAt: new Date(data.signedInAt),
              // The browser session's flag, not the user's state now (plan 12p).
              carriedProved: data.proved === true,
              // The label of the start (plan 16a): the label whose list held the redirect that got this code.
              client: typeof data.client === "string" ? data.client : null,
            },
            tx,
          );
          // The flag from the mint, not this read: a claim can commit between
          // the consume and this read, and this read then sees the user verified.
          if (data.emailVerified !== true) {
            // A claim can land between this insert and the commit; on D1 and on Postgres read committed the delete in claimEmail may miss this row. The conditional update sees the claim's flip, which comes before its session delete (plan 12p), and undoes the insert.
            await undoSessionIfClaimed(tx, user.id, now);
          }
          // The code row, as the last statement, for a verified user too
          // (plan 12p). `claimEmail` deletes the handoff codes before the
          // sessions. One row means that delete has not run, so the claim's
          // session delete still removes this session. Zero rows means the
          // claim took the code: delete the own session by id, commit, and
          // answer the failure. A conditional update, not a read, so that it
          // sees the claim's statements on D1.
          const held = await tx.update(
            "verification",
            [{ field: "id", op: "eq", value: row.value.id }],
            { updatedAt: now },
          );
          if (held === 0) {
            await tx.delete("session", [{ field: "id", op: "eq", value: session.id }]);
            return fail("invalid_token");
          }
          return ok({ token, user, session });
        },
      ),
    );
  } catch (err) {
    if (err instanceof ClaimRacedError) return fail("invalid_token");
    throw err;
  }
  if (redeemed.ok)
    await sessionOpened(config, redeemed.value.session, redeemed.value.user, "handoff");
  return redeemed;
}
