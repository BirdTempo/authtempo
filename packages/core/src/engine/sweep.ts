import type { ResolvedConfig } from "../config.js";
import type { Observer } from "../observe/observer.js";
import { sha256Hex } from "../primitives/crypto.js";
import { RETIRED_KEY_MS } from "../primitives/jwk.js";
import { AGENT_GRANT_KEEP_DAYS, RECEIPT_RETAIN_DAYS, type VerificationRow } from "../schema.js";
import { listChunks } from "../storage/batch.js";
import { type Meter, meterOf } from "../storage/meter.js";
import { type StorageAdapter, StorageError, type Where } from "../storage/port.js";
import { endHeldOf, endTreesOfClient } from "./agent-grants.js";
import { resendTrip } from "./agent-trip.js";
import { ANONYMOUS_PAGE_CALLS, sweepAnonymous } from "./anonymous.js";
import { deliverDueLogouts } from "./oauth-logout.js";
import { writeLogoutPage } from "./oauth-outbox.js";
import {
  endPendingRows,
  PENDING_END_MS,
  PENDING_PAGE_RESERVE,
  readPendingEnds,
} from "./operator/access-end.js";
import {
  ORGANIZATION_REST,
  ORGANIZATION_REST_CALLS,
  sweepOrganizationRest,
} from "./organization-rest.js";
import { recheckDomains } from "./sso/domains.js";
import { expiryKindsOn, sweepExpiry } from "./sso/expiry.js";
import { SETUP_SWEEP_CALLS, sweepSetupRows } from "./sso/setup-retention.js";
import { SETUP_TTL_MS } from "./totp.js";

export interface SweepResult {
  verificationExpired: number;
  verificationConsumed: number;
  invitations: number;
  /** Session rows past `expiresAt`. */
  sessions: number;
  /**
   * Sessions that a ban or a revoke of the platform role left past its call
   * budget, ended with `session.afterEnd` (ruling 44 of plan 12f).
   */
  pendingSessions: number;
  /** API token rows past `expiresAt`. A token with no expiry is never swept. */
  apiTokens: number;
  /** Organization token rows past `expiresAt` (plan 12k). A token with no expiry is never swept. */
  organizationTokens: number;
  /** Trusted device rows past `expiresAt` (plan 9f). */
  trustedDevices: number;
  /** Retired signing keys past their 24 hours of verification (plan 9g). */
  jwks: number;
  /** Refresh tokens past `expiresAt` (plan 9g). A used row stays until then: it detects a reuse. */
  oauthTokens: number;
  /** OAuth clients unseen for 90 days with no consent and no refresh token, at most 100 per sweep (plan 9g). */
  oauthClients: number;
  /** Unconfirmed TOTP setups older than 15 minutes, which no enable can confirm (plan 9f final fix wave). */
  totpSetups: number;
  /** Limiter windows that ended. 0 when the limiter has no sweep. */
  limits: number;
  /** Device grants past `expiresAt` (plan 12e, RFC 8628): pending, decided, and spent alike. */
  oauthDevices: number;
  /** Client links whose session is gone, each made an outbox row: at most 250 per sweep (plan 12e), inside the call budget. */
  oauthSessionLinks: number;
  /** Back-channel logouts delivered, or deleted after their last attempt, at most 50 per sweep (plan 12e), inside the call budget. */
  oauthLogouts: number;
  /** Client secrets of a rotation past their overlap, cleared from the client row (plan 12e). */
  oauthClientSecrets: number;
  /** Verified SSO domains checked again by DNS (plan 12d), inside the call budget. 0 while `sso` is off. */
  ssoDomains: number;
  /** Pending SSO domains past `expiresAt`, which no verify can prove (plan 12d). 0 while `sso` is off. */
  ssoPendingDomains: number;
  /** SCIM tokens past `expiresAt` (plan 12d). A token with no expiry is never swept. 0 while `scim` is off. */
  scimTokens: number;
  /**
   * Setup links and setup sessions that expired more than 30 days ago, and test runs older than
   * 30 days (plan 13a, ruling R30). A link takes its `note` and its pending SCIM token with it.
   * 0 while `sso` is off. It also runs while only `sso.setup` is off.
   */
  ssoSetupRows: number;
  /**
   * The expiry stages that the sweep claimed (plan 13b Task 10): SAML certificates, SCIM tokens,
   * and setup links that end in 30, 7, or 1 days. Each sends the notice to the owners, emits
   * `sso.expiring`, and runs `hooks.sso.expiring`. At most 5 rows of each kind per sweep, inside
   * the call budget. A kind is 0 while its feature is off.
   */
  ssoExpiryNotices: number;
  /**
   * Organizations that an account delete took, whose teams, invitations,
   * tokens, roles, and SCIM rows went now (ruling 78 of plan 12d).
   */
  organizationRows: number;
  /**
   * Anonymous users past `anonymous.ttlDays` with no live session, at most
   * 100 per sweep, inside the call budget (plan 12i Task 6). 0 while
   * `anonymous` is off.
   */
  anonymousUsers: number;
  /**
   * Agent grants whose `expiresAt` is more than 30 days ago, ended or not, with their refresh
   * rows (plan 14a Task 13, ruling T13-R1). At most 100 per sweep, in the calls that stay. 0
   * while `agents` is off.
   */
  agentGrants: number;
  /**
   * True when old agent grants can still wait: the step did not start because its calls did not
   * fit, it read a full page of 100, or a storage fault stopped it (ruling T13-R2). Then run the
   * sweep again. False while `agents` is off.
   */
  agentGrantsLeft: boolean;
  /**
   * Agent grants of deleted users, with their refresh rows (ruling O-R7 of plan 14a). The
   * account delete keeps them. With `agents` on or off.
   */
  goneUserGrants: number;
  /**
   * Ruling I1A-R2: `goneUserGrantsLeft` is true while a round of the cursor over the grant rows
   * is open. It is also true when the step did not run or a storage error stopped it. It is
   * false at the run that ends a round. Each user who was gone when that round began has no
   * grant row left. To erase each user who is gone now, run the sweep until the flag is false
   * two times.
   */
  goneUserGrantsLeft: boolean;
  /**
   * Agent receipts older than `agents.receipts.retainDays` (plan 14b Task 9), or than
   * `RECEIPT_RETAIN_DAYS.default` with `receipts: false` (ruling P-R12), oldest first, at most
   * 1000 per sweep, in the calls that stay. A receipt outlives its grant row (ruling C4). 0 while
   * `agents` is off.
   */
  agentReceipts: number;
  /**
   * True when old receipts can still wait: the step did not start because its calls did not
   * fit, it read a full page of 1000, or a storage fault stopped it. Then run the sweep again.
   * False while `agents` is off.
   */
  agentReceiptsLeft: boolean;
  /**
   * Agent receipts of deleted users (rulings C15 and C40 of plan 14b), also when their grant
   * rows went first, at most 1000 for each page, and as many pages as the calls of the sweep
   * allow (ruling C47). The step also deletes the canaries of those users. The account delete
   * keeps both (ruling C2). With `agents` on or off.
   */
  goneUserReceipts: number;
  /**
   * The flag of the cursor over the receipt rows, in the form of `goneUserGrantsLeft`: true
   * while a round of the cursor is open, while receipts of a gone user stay past the pages of
   * the run, when the step did not run, or when a storage error stopped it. To erase each user
   * who is gone now, run the sweep until `goneUserGrantsLeft` is false two times, and then until
   * this flag is false two times (rulings C40 and C47). The order counts: while a grant row of a
   * gone user stays, a trip or an in-process use can still write a receipt of that user.
   */
  goneUserReceiptsLeft: boolean;
  /**
   * Owed trip signals that the sweep sent again (plan 14c, ruling A14): the trip of each row
   * stopped between its owed write and its clear. At most 5 per sweep, oldest due time first,
   * each in its own calls. A resend that another run took first counts nothing. 0 while `agents`
   * or `agents.canary` is off: then the owed rows stay (ruling A21).
   */
  agentTripSignals: number;
  /**
   * True when owed trip signals can still wait: the step did not start because its calls did
   * not fit, it read a full page of 5, the calls stopped it before a row, or a storage fault
   * stopped it or one resend. Then run the sweep again. False while `agents` or `agents.canary`
   * is off.
   */
  agentTripSignalsLeft: boolean;
  /**
   * The storage calls and the fetches that this sweep sent. With a storage adapter that counts
   * its statements (`statementsSent`, which each shipped adapter has), this is the real count.
   * With an adapter of your own that has no counter, it is the worst case of each step. The
   * expired rows of most kinds go in one statement each, whatever their number, so a quiet sweep
   * sends about 20 calls. Only the steps that work one row at a time use the rest of the budget.
   */
  calls: number;
  /** The `callBudget` of this sweep: `SWEEP_CALL_BUDGET` (50) unless the call set another. */
  callBudget: number;
}

// The first delete removes every verification row past `expiresAt`,
// consumed or not. Every default ttl is 15 minutes or less, so a consumed
// row goes at the first sweep after its expiry. The second delete only
// matters when an app sets `magicLink.ttlMinutes` above one day: it then
// removes a consumed row one day after the consume. A replayed token
// answers `invalid_token` because the row is gone, not because it stays.
const CONSUMED_GRACE_MS = 24 * 60 * 60 * 1000;

// A client that no authorize and no metadata fetch saw for 90 days, and
// that holds no consent and no refresh token, has nothing a user could lose:
// no grant names it. Without this sweep every dynamic registration stays in
// ta_oauth_client forever (spec 8.13 item 7, plan 9g). A client of kind `api`
// stays: an operator made it on purpose through `api.oauth.clients` (plan 12e).
const CLIENT_IDLE_MS = 90 * 24 * 60 * 60 * 1000;
/** One sweep stays short; the next one takes the rest. */
const CLIENT_SWEEP_MAX = 100;

/**
 * The calls of one sweep (ruling 37 of plan 12f). D1 Free allows 50
 * queries per invocation (D1 limits page updated 21 April 2026, read
 * 2026-10-21). Workers Free allows 50 subrequests per invocation (Workers
 * limits page updated 12 October 2026, read 2026-10-21). A subrequest is a
 * fetch or a request to a service such as D1. So the queries
 * and the posts of the outbox share one count of 50. The product runs on
 * Workers Free, so the sweep fits it everywhere; run the sweep more often
 * to send more logouts in an hour.
 */
export const SWEEP_CALL_BUDGET = 50;

/**
 * The largest `callBudget` of `sweepExpired` (ruling 41 item 1 of plan 12f).
 * D1 Paid allows 1000 queries per invocation (D1 limits page, read
 * 2026-10-20). A deployment on Workers Paid, or on Postgres, may raise the
 * budget up to it. Then one sweep sends more logouts and ends more left
 * sessions. A budget below the default is refused: the shares of the steps
 * (`OUTBOX_SHARE`, `LINK_SHARE`, the pending page) assume 50.
 */
export const SWEEP_CALL_BUDGET_MAX = 1000;

/** The options of one sweep. */
export interface SweepOptions {
  /**
   * The calls of this sweep: an integer from `SWEEP_CALL_BUDGET` (50, the
   * default, for Workers Free) to `SWEEP_CALL_BUDGET_MAX` (1000). Another
   * value throws a RangeError before any call.
   */
  callBudget?: number;
}

/** The budget of `options`, or a RangeError for a value outside the bounds. */
function callBudgetOf(options: SweepOptions): number {
  const budget = options.callBudget ?? SWEEP_CALL_BUDGET;
  if (!Number.isInteger(budget) || budget < SWEEP_CALL_BUDGET || budget > SWEEP_CALL_BUDGET_MAX)
    throw new RangeError(
      `authtempo: sweepExpired callBudget must be an integer from ${SWEEP_CALL_BUDGET} to ${SWEEP_CALL_BUDGET_MAX}`,
    );
  return budget;
}

/**
 * The calls that the steps before the outbox step leave for it: the read
 * and one row of `deliverDueLogouts` need 10. The rest sends more rows.
 */
export const OUTBOX_SHARE = 16;

/** The calls that the idle client step leaves for the link step: one page needs 5. */
const LINK_SHARE = 8;

/**
 * The calls that the idle client, link, and outbox steps leave for the
 * recheck of the SSO domains (plan 12d), while `sso` is on. The read of the
 * recheck takes 1 call. One row with two resolvers takes 5 calls at most.
 * Each resolver takes one call. The update and the audit row of a loss take
 * 3 calls on D1. The recheck runs after the links and the outbox. So it also takes
 * the calls that they leave, up to `RECHECK_BATCH` rows.
 */
export const RECHECK_SHARE = 7;

/**
 * The most calls of one idle client before plan 14a: the consent read, the
 * token read, and the update or the delete. With plan 14a (rulings T10-R2,
 * T10-R4, T10-R5, and T10-R6: with `agents` on or off), the D1 count of one
 * idle client:
 * - kept: 1 consent read, 1 token read, and 1 `keep` update. So 3 at most;
 * - not kept: the 2 reads, then 2 reads at most of a live grant row, by
 *   `clientId` and then by `rootClientId`;
 * - no live grant row: 1 delete of the client row, and after a delete that
 *   removed it the second run (`AGAIN_CALLS`: 1 update and a held read with
 *   room for one top). So 9 at most (3 before);
 * - a grant row: the 4 reads; 1 guard read; 1 update of the trees of the
 *   client; the held loop, 1 for each read (the last one empty) and 2 for
 *   each held top; in one transaction the delete (1, RETURNING) and the update
 *   of the trees again with its undo read (2); after the commit the second
 *   run. So 14 at most with no held row;
 * - a held loop that does not fit: the 4 reads, the guard read, the update,
 *   the loop, and 1 `keep` when the loop made no progress.
 * So the step checks 3 at the start of each client, and 7 more before the
 * grant reads (`GONE_CALLS`, review N5). A client with a grant row checks
 * 1 + 1 + `FIXED_END_CALLS` + 1 more before its loop: the step stays at or
 * under `limit` in each case. The held loop gets `limit` - (calls before) -
 * 4 - 10 calls. With a limit of 50 and 1 call before, one sweep ends and
 * deletes a client of 16 held subtrees. A whole D1 sweep
 * gives this step 50 - 24 = 26 calls, and the steps before take 19 (measured
 * 2026-11-27, adapter-d1 agent-sweep-budget): no room is left for the end,
 * so a whole D1 sweep keeps each idle client with a live grant.
 * The grant reads pay for themselves: an idle client seldom holds a grant.
 * A grant that a request writes after the reads hangs on this client row,
 * and the delegation reads its client again after its insert (CR1; Task 7
 * for a grant of another client).
 */
const CLIENT_CALLS = 3;

/**
 * The calls of the second run of a client that goes: the end of the trees (1), and a held read
 * with room for one top, its two runs (3). A held read with less room finds a raced row and
 * cannot end it (review N2).
 */
const AGAIN_CALLS = 4;

/**
 * The calls of an idle client that is not kept, after the consent read and the token read: the
 * 2 reads of a live grant, the delete, and after a plain delete that removed the row, the second
 * run (final review I1, review N2). So 7, with `agents` on or off (T10-R5). The step checks
 * them before the grant reads, not at the start of each client: a kept client sends only its
 * `CLIENT_CALLS` (review N5).
 */
const GONE_CALLS = 2 + 1 + AGAIN_CALLS;

/** The D1 calls of the end after the held loop: the delete and the update in one transaction (3), and the second run. */
const FIXED_END_CALLS = 3 + AGAIN_CALLS;

/**
 * The port has no join, so each idle client costs two reads. The delete
 * repeats the `lastSeenAt` guard: a client that an authorize saw since the
 * read stays. The lookups by client use the consent unique key, which starts
 * with clientId, and the refresh token index on clientId.
 *
 * A grant can outlive both reads: a root that another client gave this one
 * holds no consent of it, and can hold no refresh row. So the step ends each
 * grant of the client first, with `agents` on or off (T10-R5): the update of
 * the trees of the client, then the held loop (`endHeldOf`), each update
 * alone. Only when the loop is done, one transaction deletes the client row
 * and ends the trees again, and after the commit both run again (R18). Each
 * committed step that ended rows emits one `agents.end` at once (review
 * R3-M2). It deletes no grant row: the grant step of the sweep removes the
 * ended rows later (`sweepAgentGrants`).
 *
 * A loop that does not fit the calls left keeps what it ended (T10-R6). When
 * it made progress, the client stays idle and the step stops: the next sweep
 * reads it again and goes on. When it made none, the client stays as a kept
 * client does, out of the idle set for 90 days, so it cannot stop the step of
 * each later sweep. After the 90 days the grants have run out (at most 720
 * hours of `agents.maxLifeHours`), so the plain delete takes such a client
 * then. No client row goes with a live grant. Ruling T10-R7: on D1 with the
 * default sweep budget, the sweep keeps an idle client that holds live grant
 * rows until its grants are not live, and no share of another step changes.
 * Exported for the tests of the end, which give it the room that a whole
 * sweep seldom leaves.
 */
export async function sweepClients(
  config: ResolvedConfig,
  storage: StorageAdapter,
  now: Date,
  meter: Meter,
  limit: number,
): Promise<number> {
  const before = new Date(now.getTime() - CLIENT_IDLE_MS);
  let n = 0;
  if (meter.used + 1 + CLIENT_CALLS > limit) return 0;
  const idle = await storage.findMany(
    "oauthClient",
    [
      { field: "lastSeenAt", op: "lt", value: before },
      { field: "kind", op: "ne", value: "api" },
    ],
    { limit: CLIENT_SWEEP_MAX },
  );
  meter.step(1);
  for (const c of idle) {
    // A client that does not fit waits for the next sweep, with the rest.
    if (meter.used + CLIENT_CALLS > limit) break;
    meter.step(2);
    const kept =
      (await storage.findOne("oauthConsent", [{ field: "clientId", op: "eq", value: c.id }])) ??
      (await storage.findOne("oauthToken", [{ field: "clientId", op: "eq", value: c.id }]));
    // A kept client counts as seen by the sweep. The move takes it out of
    // the idle set for 90 days, so the next read reaches other clients:
    // without it, 100 kept clients fill every read and no client goes.
    // The guard on the read value keeps a newer time that an authorize wrote.
    const keep = () =>
      storage.update(
        "oauthClient",
        [
          { field: "id", op: "eq", value: c.id },
          { field: "lastSeenAt", op: "eq", value: c.lastSeenAt },
        ],
        { lastSeenAt: now },
      );
    if (kept) {
      meter.step(1);
      await keep();
      continue;
    }
    // With no room for the rest of a client that goes, it stays idle for the next sweep.
    if (meter.used + GONE_CALLS > limit) break;
    meter.step(2);
    const guard: Where<"oauthClient">[] = [
      { field: "id", op: "eq", value: c.id },
      { field: "lastSeenAt", op: "lt", value: before },
    ];
    // A live grant row only: a child never outlives its parent, so a client with no live row
    // of its own and no live tree has no grant to end. With `agents` off the grant step does
    // not remove old rows (T13-R3), so a read of any row would keep such a client for ever.
    const live = [
      { field: "endedAt" as const, op: "eq" as const, value: null },
      { field: "expiresAt" as const, op: "gt" as const, value: now },
    ];
    const holds =
      ((await storage.findOne("agentGrant", [
        { field: "clientId", op: "eq", value: c.id },
        ...live,
      ])) ??
        (await storage.findOne("agentGrant", [
          { field: "rootClientId", op: "eq", value: c.id },
          ...live,
        ]))) !== null;
    const end = { reason: "operator" as const, at: now };
    const byId = { clientId: c.id };
    // One `agents.end` for each committed step that ended rows, at once (review R3-M2).
    const emit = (count: number) => {
      if (count > 0) config.observe.emit({ name: "agents.end", reason: "operator", count });
    };
    // The second run (R18): a grant that a request of the client inserted after the reads.
    // Its held loop gets the calls that are left, and at least room for one top (review N2):
    // the reserve counts them in `AGAIN_CALLS`.
    const again = async () => {
      emit(await endTreesOfClient(storage, byId, end));
      await endHeldOf(storage, byId, end, {
        maxCalls: Math.max(AGAIN_CALLS - 1, limit - meter.used),
        committed: emit,
      });
    };
    if (!holds) {
      meter.step(1 + AGAIN_CALLS);
      const gone = await storage.delete("oauthClient", guard);
      n += gone;
      // A delegation can commit a grant for this client between the reads and the delete
      // (final review I1). Its calls are in `GONE_CALLS`.
      if (gone > 0) await again();
      continue;
    }
    // The room of the held loop: the calls left after the guard read, the update of the
    // trees, the fixed end, and a keep. On D1 the meter reads the real count. With no room,
    // the client stays as a kept client does, in the slot of its delete.
    const room = limit - meter.used - 1 - 1 - FIXED_END_CALLS - 1;
    // The meter is always a finite number (review N4: `meterOf` drops a counter that answers
    // no count), so this check needs no NaN case.
    if (room < 1) {
      meter.step(1);
      await keep();
      continue;
    }
    // A request can see the client after the idle read: then it is in use, and its grants
    // stay (final review M1). One read of the guard before the first end.
    meter.step(1);
    if ((await storage.findOne("oauthClient", guard)) === null) continue;
    const first = await endTreesOfClient(storage, byId, end);
    emit(first);
    meter.step(1);
    const held = await endHeldOf(storage, byId, end, { maxCalls: room, committed: emit });
    meter.step(held.calls);
    if (!held.done) {
      // Progress: the next sweep reads this client again and goes on. No progress: a keep.
      if (held.count > 0) break;
      await keep();
      continue;
    }
    meter.step(FIXED_END_CALLS);
    const done = await storage.transaction(async (tx) => {
      const gone = await tx.delete("oauthClient", guard);
      return { gone, ended: gone > 0 ? await endTreesOfClient(tx, byId, end) : 0 };
    });
    n += done.gone;
    emit(done.ended);
    // Also when the guarded delete found no row: the first run ended rows, and a
    // delegation can have raced it (final review I2).
    if (done.gone > 0 || first + held.count > 0) await again();
  }
  return n;
}

/**
 * The client links of one sweep (plan 12e Task 16, rulings 49 and 50). A
 * link whose session is gone means that the session ended. The cause is an
 * expiry, a crash, or a race between a link write and a session end. Each such link
 * gets one `oauthLogout` row in place of a silent delete. The sweep reads
 * the links that it saw longest ago, a page of `LINK_SWEEP_PAGE` at a time,
 * and moves each live link to now. So the reads go round all links.
 *
 * The step stays inside `limit` calls of `meter` (ruling 37 of plan 12f).
 * A page costs the link read, the session read, and the update of the live
 * links. Each link with no session costs 1 more, and one delete removes
 * those links. The rows of a page go in one transaction with their delete.
 * A link that does not fit keeps its time, so the next sweep reads it
 * first. A read of 50 ids and one more term stays under the 100 bound
 * parameters of a D1 query. The source is the D1 limits page (updated 21
 * April 2026, read 2026-10-21).
 */
export const LINK_SWEEP_PAGE = 50;
export const LINK_SWEEP_PAGES = 5;

/** The least calls of a page that ends one link: the two reads, the row, the delete, and the update. */
const LINK_PAGE_LEAST = 5;

async function sweepLinks(
  storage: StorageAdapter,
  now: Date,
  meter: Meter,
  limit: number,
): Promise<number> {
  let n = 0;
  for (let page = 0; page < LINK_SWEEP_PAGES; page++) {
    if (meter.used + LINK_PAGE_LEAST > limit) break;
    // Not yet seen in this sweep: a link that a page moved to now is left out.
    const links = await storage.findMany(
      "oauthSessionClient",
      [{ field: "updatedAt", op: "lt", value: now }],
      {
        sort: [
          { field: "updatedAt", dir: "asc" },
          { field: "id", dir: "asc" },
        ],
        limit: LINK_SWEEP_PAGE,
      },
    );
    meter.step(1);
    if (links.length === 0) break;
    const sessionIds = [...new Set(links.map((l) => l.sessionId))];
    const live = new Set(
      (await storage.findMany("session", [{ field: "id", op: "in", value: sessionIds }])).map(
        (s) => s.id,
      ),
    );
    meter.step(1);
    const orphans = links.filter((l) => !live.has(l.sessionId));
    const kept = links.filter((l) => live.has(l.sessionId)).map((l) => l.id);
    // The calls left after the update of the live links and the delete of the page.
    const room = limit - meter.used - (kept.length > 0 ? 1 : 0) - 1;
    const ending = orphans.slice(0, Math.max(0, room));
    if (ending.length > 0) {
      await storage.transaction((tx) => writeLogoutPage(tx, ending, now));
      meter.step(ending.length + 1);
      n += ending.length;
    }
    if (kept.length > 0) {
      await storage.update("oauthSessionClient", [{ field: "id", op: "in", value: kept }], {
        updatedAt: now,
      });
      meter.step(1);
    }
    if (ending.length < orphans.length || links.length < LINK_SWEEP_PAGE) break;
  }
  return n;
}

/** The most agent grants of one sweep (plan 14a Task 13). A full page sets `agentGrantsLeft`. */
export const AGENT_SWEEP_MAX = 100;

/**
 * The most calls of `sweepAgentGrants`: the read, the delete of the approvals of the grants
 * (plan 14c, rulings A18 and A27), the delete of the refresh rows, the delete of the grants, and
 * the delete of their canaries (plan 14b, ruling C14). At most `AGENT_SWEEP_MAX` ids make one
 * list of `listChunks`. An idle step sends 1 call. Measured on D1 in
 * packages/adapter-d1/test/agent-sweep-budget.test.ts.
 */
export const AGENT_SWEEP_CALLS = 5;

const AGENT_KEEP_MS = AGENT_GRANT_KEEP_DAYS * 24 * 60 * 60 * 1000;

/**
 * The order of the read: oldest expiry first, and the deeper row first among rows of one
 * expiry. A child never expires after its parent, so each row below a grant comes before it.
 */
const OLDEST_DEEPEST = [
  { field: "expiresAt", dir: "asc", notNull: true },
  { field: "depth", dir: "desc", notNull: true },
] as const;

/**
 * Deletes the agent grants whose `expiresAt` is more than `AGENT_GRANT_KEEP_DAYS` ago, ended or
 * not (ruling T13-R1), at most `AGENT_SWEEP_MAX`, and their refresh rows. No flow acts on such
 * a grant: each use, refresh, and delegation refuses an ended or an expired grant. The step
 * reads no user and no client, so a grant of a user or a client that is gone goes too.
 *
 * One read, by `expiresAt`, served by the index `[expiresAt]`. The reason: no index holds
 * `endedAt`, so a read by `endedAt` scans the table in each sweep. The cost: an ended grant
 * stays at most `maxLifeHours` longer than 30 days after its end, so 30 days more at the top.
 *
 * A delegation never gives a child a life past its parent (narrow only). So the read order
 * puts each row below a grant before the grant, and the cap of a page never takes a parent
 * without each row below it. No row loses its parent.
 *
 * The refresh rows, the grants, and the canaries of the grants go in one transaction. A canary
 * has no meaning without its grant row (ruling C14). The receipts stay: a receipt outlives its
 * grant row, and the retention step removes it after `retainDays` (ruling C4). The `in` lists
 * come from `listChunks`, as in `deleteTreesOf` (port.ts, the list rule). `full` is true for a
 * full page: rows can wait.
 *
 * The approvals of the grants go first, by `grantId` (the prefix of the index `[grantId,
 * expiresAt]`, ruling A22), with no transaction (rulings A18 and A27 of plan 14c). Each new ask
 * deletes the dead rows of its grant, so one grant holds about the rows of its last window of
 * `AGENT_APPROVAL_ASKS`. With the default window of the limiter family `agents-approval:grant`
 * and a shared limiter: 11 at `ttlMinutes` 10, and (ceil(60 T / 600) + 1) x 6 - 1 at `ttlMinutes`
 * T (41 at 60). An app can change the window in `limits.windows`, and then these numbers change.
 * The default limiter counts for each isolate, so each isolate can add its own window: no fixed
 * bound holds for one statement. On D1 a delete in a
 * transaction reads each row back for the undo, so its answer grows with those rows. And no
 * transaction deletes an approval, so the lock order of ruling P-R10 does not change. When the
 * transaction then fails, the grants stay for the next run, and their approvals are gone. No
 * person could decide them: each grant is past its expiry.
 */
export async function sweepAgentGrants(
  storage: StorageAdapter,
  now: Date,
  meter: Meter,
): Promise<{ deleted: number; full: boolean }> {
  const before = new Date(now.getTime() - AGENT_KEEP_MS);
  const old = await storage.findMany(
    "agentGrant",
    [{ field: "expiresAt", op: "lt", value: before }],
    { sort: [...OLDEST_DEEPEST], limit: AGENT_SWEEP_MAX },
  );
  meter.step(1);
  const full = old.length >= AGENT_SWEEP_MAX;
  const lists = listChunks(old.map((r) => r.id));
  if (lists.length === 0) return { deleted: 0, full };
  for (const list of lists)
    await storage.delete("agentApproval", [{ field: "grantId", op: "in", value: list }]);
  const deleted = await storage.transaction(async (tx) => {
    // The lock order of ruling P-R10 (CR16 of plan 14a): the refresh rows, the grants, then
    // the canaries.
    for (const list of lists)
      await tx.delete("oauthToken", [{ field: "grantId", op: "in", value: list }]);
    let n = 0;
    for (const list of lists)
      n += await tx.delete("agentGrant", [{ field: "id", op: "in", value: list }]);
    for (const list of lists)
      await tx.delete("agentCanary", [{ field: "grantId", op: "in", value: list }]);
    return n;
  });
  meter.step(4 * lists.length);
  return { deleted, full };
}

/**
 * The most receipts of one run of `sweepAgentReceipts` (plan 14b Task 9). A full page sets
 * `agentReceiptsLeft`. 1000 ids of `ar_` and 26 characters are about 32 000 bytes of JSON: one
 * list of `listChunks` (at most `LIST_MAX`, 2000 values, and 90 000 bytes). Measured on D1
 * 2026-12-09 by Task 12 (head 70bac441a with the fix round of the task, Apple M5 Max, 18 cores,
 * load 9.22): the read of 1000 of the widest receipts (a tool of 128 characters, a summary of
 * 200, 5 actors of 80, and a client id of 2048, the width of the column for a CIMD URL) reads
 * 1000 rows and gives 3 310 001 bytes of JSON; the step sends 2 queries. The D1 limits page
 * (read 2026-12-09) names no limit of the result size. So 1000 stays.
 */
export const AGENT_RECEIPT_SWEEP_MAX = 1000;

/**
 * The most calls of `sweepAgentReceipts`: the read and the delete. An idle step sends 1 call.
 * Measured on D1 in packages/adapter-d1/test/agent-sweep-budget.test.ts.
 */
export const AGENT_RECEIPT_SWEEP_CALLS = 2;

const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * Deletes the agent receipts whose `createdAt` is more than the retain days ago, at most
 * `AGENT_RECEIPT_SWEEP_MAX` (plan 14b Task 9). The days are `agents.receipts.retainDays`, or
 * `RECEIPT_RETAIN_DAYS.default` with `receipts: false`: the rows that a deployment wrote while
 * `receipts` was on still go (ruling P-R12). The step reads no grant and no user: a receipt
 * outlives its grant row (ruling C4), and the step of the gone users takes the receipts of a
 * deleted user before their days.
 *
 * One read by `createdAt`, oldest first, served by the index `[createdAt]`, then one delete by
 * `id` in the list of that read. Each try of a receipt number reads the clock before its update,
 * so a later number almost always has a later `createdAt`. So the first number of a grant moves
 * up, and a page leaves no gap in the middle of a grant. Two receipts of one millisecond, or the
 * clocks of two instances that differ, can let a cap take a higher number before a lower one;
 * the next run takes the other. No transaction: a stop after the read deletes nothing, and a
 * delete by id is safe to run again. `full` is true for a full page: rows can wait.
 */
export async function sweepAgentReceipts(
  config: ResolvedConfig,
  storage: StorageAdapter,
  now: Date,
  meter: Meter,
): Promise<{ deleted: number; full: boolean }> {
  const days = config.agents?.receipts?.retainDays ?? RECEIPT_RETAIN_DAYS.default;
  const before = new Date(now.getTime() - days * DAY_MS);
  const old = await storage.findMany(
    "agentReceipt",
    [{ field: "createdAt", op: "lt", value: before }],
    { sort: [{ field: "createdAt", dir: "asc", notNull: true }], limit: AGENT_RECEIPT_SWEEP_MAX },
  );
  meter.step(1);
  const full = old.length >= AGENT_RECEIPT_SWEEP_MAX;
  // One list: core makes each receipt id, so the ids of a page fit one list (the comment of
  // `AGENT_RECEIPT_SWEEP_MAX`).
  let deleted = 0;
  for (const list of listChunks(old.map((r) => r.id))) {
    deleted += await storage.delete("agentReceipt", [{ field: "id", op: "in", value: list }]);
    meter.step(1);
  }
  return { deleted, full };
}

/**
 * The grant rows of one page of `sweepGoneUserGrants` (ruling O-R7 of plan 14a; 1000 by ruling
 * I1A-R1, 2026-11-29). The bounds of one run:
 * - The user read and the two deletes bind one JSON list of the user ids, 1 bound parameter of
 *   the 100 of a D1 query. `listChunks` holds at most `LIST_MAX` (2000) values and 90 000
 *   bytes. 1000 ids of 64 characters (the MySQL width of a user id) are 67 002 bytes: one list.
 *   Longer ids of a compat app make more lists, and a run takes the users of the first list
 *   only, so the calls stay `GONE_USER_CALLS`.
 * - The page is 1000 rows read and their result. Measured on the D1 binding 2026-11-29: 1000
 *   rows with a purpose of 200 characters, an agent name of 80, and user ids of 64 are 792 001
 *   bytes of JSON and 1000 rows read (adapter-d1 agent-sweep-budget.test.ts). Measured again
 *   2026-12-09 at schema version 21 (plan 14b Task 12, head 16cd88421, Apple M5 Max, 18 cores,
 *   load 17.42; again at head 70bac441a with the fix round, load 9.22): 836 001 bytes for clean
 *   rows, and 971 001 bytes for tainted rows with a mark (`taintedBy`) of 128 characters.
 *   Measured again 2026-12-10 at schema version 22 (plan 14c Task 1, base ddcf0c19d, load
 *   19.12; the pins held again 2026-12-10 14:11 UTC+8, base 455235233 with the change of this
 *   commit, Apple M5 Max, 18 cores, load 7.15): 872 001 and 1 007 001 bytes, 36
 *   more for each row (`trip_due_at` and `trip_owed` null; MEASURED_PAGE and
 *   MEASURED_TAINTED_PAGE). Those
 *   seeds have short client ids; a CIMD URL of up to 2048 characters in `clientId` and in
 *   `rootClientId` makes a page longer. The D1 limits page (read 2026-12-09) names no limit of
 *   the result size; the limit of one row is 2 MB. Read again 2026-12-10 (last updated
 *   2026-11-30): a query result has a limit of 50 MB from 2026-11-04, and 1 007 001 bytes is
 *   about 2% of it. `LIST_MAX`
 *   would allow 2000 rows, but each run reads the whole page also when no user is gone, so
 *   1000 keeps the rows read of one run at 1000.
 */
export const GONE_USER_PAGE = 1000;

/** The purpose and the id of the one verification row that holds the cursor of `sweepGoneUserGrants`. */
export const GONE_USER_CURSOR = "agent-user-cursor";

/**
 * The most calls of `sweepGoneUserGrants`: the cursor read, the page read, the user read, the
 * delete of the canaries, of the approvals (plan 14c, ruling A18), of the refresh rows, and of the
 * grants (plan 14b, rulings C14, C40, and C47), and the cursor write. An idle step sends 2: the
 * cursor read and an empty page. Measured on D1 2026-11-29 with a page of 1000
 * (packages/adapter-d1/test/agent-sweep-budget.test.ts): a full page 6, the last row 6, idle 2.
 * Measured again 2026-12-09 with the canary delete of plan 14b (ruling C40 took the receipt
 * delete out): a full page 7, the last row 7, idle 2. Measured again 2026-12-09 by lane FB of the
 * final fix wave (ruling C47 (c), the canary delete before the transaction): a full page 7, and
 * one gone user with 100 grants and 10 canaries each 7. Plan 14c Task 10 adds the approval
 * delete: 8. Task 12 measures it on D1.
 */
export const GONE_USER_CALLS = 8;

/**
 * Deletes the agent grants of the users that are gone, with their refresh rows (ruling O-R7
 * of plan 14a) and their canaries (plan 14b, ruling C14). The account delete and the operator
 * delete keep these rows: on D1 their delete was 1 statement too many. No door gives access with
 * such a row: each door reads the user row or the refresh row, and the act deleted both
 * (agent-gone-user.test.ts). This step removes the purpose, the agent name, and the tree of the
 * person. It runs with `agents` on or off: an app that had `agents` on keeps rows.
 *
 * It deletes no receipt (ruling C40). A user can own millions of receipts, and on D1 a delete in
 * a transaction sends each row back for the undo. A failed delete then stopped this page at each
 * later sweep. `sweepGoneUserReceipts` deletes the receipts of a gone user by pages.
 *
 * A cursor walks the rows by `userId`, one page for each sweep, by the index `[userId, id]`.
 * The page reads up to `GONE_USER_PAGE` rows with a `userId` after the cursor, and one read
 * takes their user rows. For each user that is gone, one delete takes each canary of the user
 * by `userId`, with no transaction (ruling C47 (c)), and one delete takes each approval of the
 * user by `userId`, the prefix of the index `[userId, expiresAt]`, with no transaction (rulings
 * A18, A22, and A27 of plan 14c). Then one transaction deletes each refresh
 * row and each grant row of the user by `userId`, also rows past the page. A user can hold 10
 * canaries for each grant row (`AGENT_CANARIES_MAX`), and on D1 a delete in a transaction sends
 * each row back for the undo. A failed delete then stopped this page at each later sweep (the
 * reason of ruling C40). A canary with no grant row never trips, so the canaries go first: a stop
 * after their delete leaves grants that the next run takes. A tree holds rows of one user only,
 * so no row loses its parent. The order in the transaction is the lock order of ruling P-R10:
 * `oauthToken`, then `agentGrant`. The refresh rows of the user go by `userId`, not by
 * `grantId`: the act deleted them, and a delegation that inserts a child after the delete writes
 * one more (its user is the user of the grant). The canaries go by `userId` too (ruling C14), so
 * a canary whose grant row went first goes while its user has a grant row.
 *
 * The next cursor is the last user of a full page, so the next page starts after each row of
 * that user, and each run moves the cursor past at least one page of rows. A page that is not
 * full reached the end: the cursor goes back to the start, the round ends, and `full` is false.
 * The step reads 1000 grant rows in each run. With R grant rows, the rows of a deleted user go
 * within at most R / 1000 + 1 runs of the step. A sweep with fewer than 8 free calls does not
 * run the step, and that sweep does not count as a run. The bound holds while the user ids of
 * a page fit one list (64 characters each); a run with a cut list moves the cursor less far.
 *
 * `full` is the flag `goneUserGrantsLeft` (ruling I1A-R2, the text of `SweepResult`). A user
 * who goes behind the cursor in a round waits for the next round, so one false does not show
 * that each user who is gone now has no row. One verification row holds the cursor between
 * sweeps. Its expiry is far, as for a
 * pending-end row, so the sweep of expired rows keeps it. Its identifier is no user id, so an
 * account delete does not take it. A fault before the cursor write leaves the cursor, so the
 * next run reads the same page again: no row is skipped.
 */
export function sweepGoneUserGrants(
  config: ResolvedConfig,
  storage: StorageAdapter,
  now: Date,
  meter: Meter,
): Promise<{ deleted: number; full: boolean }> {
  return walkGoneUsers(config, storage, now, meter, {
    cursor: GONE_USER_CURSOR,
    page: GONE_USER_PAGE,
    // Every user id is after the empty text, so the start needs no other form of the read.
    read: (after) =>
      storage.findMany("agentGrant", [{ field: "userId", op: "gt", value: after }], {
        sort: [
          { field: "userId", dir: "asc", notNull: true },
          { field: "id", dir: "asc", notNull: true },
        ],
        limit: GONE_USER_PAGE,
      }),
    removeCalls: 4,
    pageRowsOnly: false,
    remove: async (gone) => {
      // Ruling C47 (c): before the transaction, with no transaction, so no undo log holds them.
      await storage.delete("agentCanary", [{ field: "userId", op: "in", value: gone }]);
      // Rulings A18 and A27 of plan 14c: the approvals by the same key, with no transaction.
      await storage.delete("agentApproval", [{ field: "userId", op: "in", value: gone }]);
      return {
        deleted: await storage.transaction(async (tx) => {
          await tx.delete("oauthToken", [{ field: "userId", op: "in", value: gone }]);
          return tx.delete("agentGrant", [{ field: "userId", op: "in", value: gone }]);
        }),
        complete: true,
      };
    },
    more: () => false,
    stopped: SOFT_STEPS["gone user grants"],
  });
}

/**
 * The receipt rows of one page of `sweepGoneUserReceipts` (rulings C15 and C40 of plan 14b),
 * with the bounds of `GONE_USER_PAGE`: the user read and the canary delete bind one list of the
 * user ids, and a run reads 1000 rows also when no user is gone. The receipt delete binds one
 * list of at most 1000 receipt ids: `ar_` and 26 characters each, about 32 000 bytes, so one
 * list of `listChunks` (2000 values and 90 000 bytes at most). So one run deletes at most 1000
 * receipts. Measured on D1 2026-12-09 by Task 12 (head 70bac441a with the fix round of the task,
 * Apple M5 Max, 18 cores, load 9.22): the page of 1000 of the widest receipts, with a client id
 * of 2048 characters, reads 1000 rows and gives 3 310 001 bytes of JSON; the step sends 6
 * queries, and the worst sweep 37. So 1000 stays.
 */
export const GONE_RECEIPT_PAGE = 1000;

/** The purpose and the id of the one verification row that holds the cursor of `sweepGoneUserReceipts`. */
export const GONE_RECEIPT_CURSOR = "agent-receipt-user-cursor";

/**
 * The most calls of the first page of `sweepGoneUserReceipts`: the cursor read, the page read,
 * the user read, the delete of the canaries, the delete of the approvals (plan 14c, ruling A18),
 * the delete of the receipts, and the cursor write (ruling C40). The step starts only while these
 * fit. An idle step sends 2: the cursor read and an empty page. Measured on D1 2026-12-09
 * (packages/adapter-d1/test/agent-sweep-budget.test.ts): a full page 6, the last row 6, idle 2.
 * Plan 14c Task 10 adds the approval delete: 7. Task 12 measures it on D1.
 */
export const GONE_RECEIPT_CALLS = 7;

/**
 * The most calls of each later page of `sweepGoneUserReceipts` in one run (ruling C47 (a)): the
 * page read, the user read, the delete of the canaries, the delete of the approvals (plan 14c),
 * and the delete of the receipts. The cursor read and the cursor write come one time in a run,
 * in `GONE_RECEIPT_CALLS`. So with F free calls at the start of the step, one run reads at most
 * 1 + floor((F - 7) / 5) pages of `GONE_RECEIPT_PAGE` rows. Measured on D1 in
 * packages/adapter-d1/test/agent-sweep-budget.test.ts.
 */
export const GONE_RECEIPT_MORE_CALLS = 5;

/**
 * The floor of one run of `sweepGoneUserReceipts`: the pages that it is sure to read with `free`
 * calls at its start (its `limit` less the calls used), when each page costs its most calls:
 * 1 + floor((free - GONE_RECEIPT_CALLS) / GONE_RECEIPT_MORE_CALLS), at least 1. The delete guide
 * states this count as the bound of the erase: on D1 a sweep of 50 calls with no other work reads
 * 4 pages with `anonymous` off (free 23) and 3 with `anonymous` on (free 18). So the walk never
 * reads fewer pages than the floor to leave calls for the step of the owed trip signals.
 */
export function goneReceiptFloor(free: number): number {
  return Math.max(1, 1 + Math.floor((free - GONE_RECEIPT_CALLS) / GONE_RECEIPT_MORE_CALLS));
}

/**
 * Deletes the agent receipts and the canaries of the users that are gone (rulings C15 and C40
 * of plan 14b). The account delete keeps them (ruling C2), and a receipt outlives its grant row
 * (ruling C4). So the step of `sweepGoneUserGrants` cannot find a user whose grant rows the step
 * of old grants removed first: without this step such receipts stay to `retainDays`, up to ten
 * years. It is the only step that deletes the receipts of a gone user. It runs with `agents` on
 * or off.
 *
 * The walk of `sweepGoneUserGrants` over the receipt rows, by the index `[userId, id]`, with a
 * cursor row of its own (`GONE_RECEIPT_CURSOR`): neither step moves the cursor of the other.
 * For the users that are gone, one delete by `userId` takes their canaries, one delete by
 * `userId` takes their approvals (rulings A18 and A22 of plan 14c), and one delete by
 * `id` takes the receipts of the page: at most `GONE_RECEIPT_PAGE` rows for each page. No
 * transaction, so D1 sends no row back for an undo. A user who exists never loses a row here:
 * each delete names only the users that the user read did not find.
 *
 * Ruling C47 (a): one run reads page after page while the calls of one more page
 * (`GONE_RECEIPT_MORE_CALLS`) and the cursor write fit under `limit`, so a larger `callBudget`
 * walks more rows. The first page needs no room past the start rule of the step, so one page is
 * the least. The run ends at the end of a round, and `full` (the flag `goneUserReceiptsLeft`)
 * then is false. A user with more receipts than the pages of one run loses them over several
 * runs, and `full` stays true until the last page. Without `limit` a run reads one page.
 *
 * `room`: the calls that a later step needs after the walk (one resend of the owed trip signals
 * while that step is on, else 0). The walk reads the pages of its floor (`goneReceiptFloor`) by
 * the rule above. Past the floor it takes a further page only while `room` still fits after that
 * page. A page with no gone user sends 2 calls, not 5, so without `room` the routine walk over
 * the receipts of users who exist took each call of the sweep, and the step of the owed trip
 * signals never started. With a backlog each page costs its most calls, so the floor pages fill
 * the walk as before, and the owed signal waits until the backlog ends.
 *
 * One limit stays (ruling C40). A canary whose grant row is gone, of a gone user with no grant
 * row and no receipt, stays: no step reads it. `dropOwn` (agent-delegate.ts) of a failed
 * delegation, or a mint that races a client delete, can leave such a canary. It never trips: a
 * reader that finds it (`canaryOf`, by its hash) finds no grant and answers as for an unknown
 * value (final review 4, M3). An approval of such a user stays too (plan 14c): an ask that races
 * the delete of its grant can write one. No use and no decide acts on it: each needs a live
 * grant, and its `expiresAt` passes within `ttlMinutes`.
 */
export function sweepGoneUserReceipts(
  config: ResolvedConfig,
  storage: StorageAdapter,
  now: Date,
  meter: Meter,
  limit?: number,
  room = 0,
): Promise<{ deleted: number; full: boolean }> {
  const floor = limit === undefined ? 1 : goneReceiptFloor(limit - meter.used);
  // The pages that the run read: `more` runs after each page and before the next.
  let pages = 1;
  return walkGoneUsers(config, storage, now, meter, {
    cursor: GONE_RECEIPT_CURSOR,
    page: GONE_RECEIPT_PAGE,
    read: (after) =>
      storage.findMany("agentReceipt", [{ field: "userId", op: "gt", value: after }], {
        sort: [
          { field: "userId", dir: "asc", notNull: true },
          { field: "id", dir: "asc", notNull: true },
        ],
        limit: GONE_RECEIPT_PAGE,
      }),
    removeCalls: 3,
    pageRowsOnly: true,
    remove: async (gone, page) => {
      const goneSet = new Set(gone);
      // Core makes each receipt id (`ar_` and 26 characters), so the ids of a page fit one list.
      // Ids past one list wait for the next run: `complete` false keeps the cursor.
      const lists = listChunks(page.filter((r) => goneSet.has(r.userId)).map((r) => r.id));
      await storage.delete("agentCanary", [{ field: "userId", op: "in", value: gone }]);
      // Ruling A18 of plan 14c: the approvals by the same key as the canaries. An approval whose
      // grant row went first stays to here: an ask that raced the delete of its grant wrote it.
      await storage.delete("agentApproval", [{ field: "userId", op: "in", value: gone }]);
      const ids = lists[0] ?? [];
      const deleted =
        ids.length > 0
          ? await storage.delete("agentReceipt", [{ field: "id", op: "in", value: ids }])
          : 0;
      return { deleted, complete: lists.length <= 1 };
    },
    // One more page, the cursor write that the run still owes, and past the floor `room`.
    more: () => {
      const after = pages >= floor ? room : 0;
      if (limit === undefined || meter.used + GONE_RECEIPT_MORE_CALLS + 1 + after > limit)
        return false;
      pages++;
      return true;
    },
    stopped: SOFT_STEPS["gone user receipts"],
  });
}

/**
 * The cursor walk of the two gone-user steps (ruling O-R7 of plan 14a, rulings C15 and C40 of
 * plan 14b): the cursor read, the page read (`read`, rows with a `userId` after the cursor), one
 * read of the user rows of the page, `remove` of the users that are gone, and the cursor write.
 * The users of a run are one list of `listChunks`, so each read and delete is one statement.
 * Ids of more bytes than one list holds leave the users past it to the next run, and the cursor
 * stops at the last user of the list. Else the next cursor is the last user of a full page, or
 * the empty text after a page that is not full: the round ends. Answers the count of `remove`,
 * and `full` true while the round is open.
 *
 * With `pageRowsOnly`, `remove` deletes only the rows of the page. Then a gone last user of a
 * full page can own rows past the page, so the cursor stops at the user before it, and the next
 * run reads that user again. Its deleted rows are gone, so each run makes progress. A last user
 * who exists keeps the rest of its rows, so the cursor goes past that user (ruling C47 (b)): the
 * rest of its rows cost no page. A `remove` that answers `complete` false keeps the cursor, and
 * `full` is true.
 *
 * After a full page, the walk reads the next page from the next cursor while `more` answers
 * true (ruling C47 (a)), the cursor moved or the page deleted rows, and the ids fit one list.
 * It holds the cursor in memory and writes it one time at the end. A throw in a later page ends
 * the run: the event `stopped` comes, the count of the pages before it stays, `full` is true,
 * and the cursor of the last whole page is written. A throw in the first page goes to the caller,
 * as before.
 *
 * One limit stays (M2 of the review of Task 9). On D1 and SQLite a transaction has no
 * isolation. An account delete deletes the user row first in its transaction. When the act then
 * fails and its undo puts the user row back, a sweep of another invocation that read the users in
 * that window found the user gone. It deletes the grants, the canaries, the approvals, and the
 * receipts of a user who stays. Plan 14a accepted this window for the grant rows (ruling O-R7);
 * the canaries, the approvals, and the receipts share it.
 */
async function walkGoneUsers<R extends { id: string; userId: string }>(
  config: ResolvedConfig,
  storage: StorageAdapter,
  now: Date,
  meter: Meter,
  walk: GoneWalk<R>,
): Promise<{ deleted: number; full: boolean }> {
  const cursorRow = await storage.findOne("verification", [
    { field: "id", op: "eq", value: walk.cursor },
  ]);
  meter.step(1);
  const at = cursorRow?.data?.userId;
  const start = typeof at === "string" ? at : "";
  let after = start;
  let deleted = 0;
  let full = true;
  for (let first = true; ; first = false) {
    let page: PageEnd;
    try {
      page = await walkPage(storage, meter, walk, after);
    } catch (e) {
      if (first) throw e;
      config.observe.emit({ name: walk.stopped, errorClass: e });
      full = true;
      break;
    }
    deleted += page.deleted;
    full = page.full;
    const moved = page.next !== after;
    after = page.next;
    if (!full || !page.whole || !(moved || page.deleted > 0) || !walk.more()) break;
  }
  if (after === start) return { deleted, full };
  const write = { data: { userId: after }, expiresAt: new Date(now.getTime() + PENDING_END_MS) };
  if (cursorRow)
    await storage.update("verification", [{ field: "id", op: "eq", value: walk.cursor }], {
      ...write,
      updatedAt: now,
    });
  else
    try {
      await storage.create("verification", {
        id: walk.cursor,
        purpose: walk.cursor,
        identifier: walk.cursor,
        // No code: the hash of the id fills the unique key.
        valueHash: await sha256Hex(`${walk.cursor}:${walk.cursor}`),
        consumedAt: null,
        secretVersion: config.keyring.current,
        createdAt: now,
        updatedAt: now,
        ...write,
      });
    } catch (err) {
      // A parallel sweep made the row first (finding M3 of the review): its cursor stands, and
      // the deletes of this run committed. A normal end, with the count of this run.
      if (!(err instanceof StorageError && err.code === "unique_violation")) throw err;
    }
  meter.step(1);
  return { deleted, full };
}

/** One gone-user step for `walkGoneUsers`. */
interface GoneWalk<R extends { id: string; userId: string }> {
  cursor: typeof GONE_USER_CURSOR | typeof GONE_RECEIPT_CURSOR;
  page: number;
  read: (after: string) => Promise<readonly R[]>;
  removeCalls: number;
  pageRowsOnly: boolean;
  remove: (gone: string[], page: readonly R[]) => Promise<{ deleted: number; complete: boolean }>;
  /** True while one more page fits; it reads the meter after each page. */
  more: () => boolean;
  /** The fault event of the step, for a throw in a later page. */
  stopped: (typeof SOFT_STEPS)[keyof typeof SOFT_STEPS];
}

/**
 * The end of one page: the count, `full`, the next cursor, and `whole`: false when the ids did
 * not fit one list or `remove` did not complete, so the walk stops.
 */
interface PageEnd {
  deleted: number;
  full: boolean;
  next: string;
  whole: boolean;
}

/**
 * One page of `walkGoneUsers` from the cursor `after`: the page read, the user read, and
 * `remove` of the users that are gone.
 */
async function walkPage<R extends { id: string; userId: string }>(
  storage: StorageAdapter,
  meter: Meter,
  walk: GoneWalk<R>,
  after: string,
): Promise<PageEnd> {
  const page = await walk.read(after);
  meter.step(1);
  const lists = listChunks([...new Set(page.map((r) => r.userId))]);
  const users = lists[0] ?? [];
  const cut = lists.length > 1;
  let full = cut || page.length >= walk.page;
  let deleted = 0;
  let gone: string[] = [];
  let complete = true;
  if (users.length > 0) {
    const live = new Set(
      (await storage.findMany("user", [{ field: "id", op: "in", value: users }])).map((u) => u.id),
    );
    meter.step(1);
    // Only the users that the read did not find: a user who exists keeps each row.
    gone = users.filter((id) => !live.has(id));
    if (gone.length > 0) {
      ({ deleted, complete } = await walk.remove(gone, page));
      meter.step(walk.removeCalls);
    }
  }
  let next = cut ? (users.at(-1) ?? "") : full ? (page.at(-1)?.userId ?? "") : "";
  // A gone last user can own rows past the page: stop before it. A last user who exists keeps
  // its rows, so the cursor goes past it (ruling C47 (b)).
  if (walk.pageRowsOnly && full && !cut && gone.includes(next)) next = users.at(-2) ?? after;
  if (!complete) {
    next = after;
    full = true;
  }
  return { deleted, full, next, whole: !cut && complete };
}

/**
 * The most owed rows of one run of `sweepTripSignals` (plan 14c, plan ruling P-R10). A full page
 * sets `agentTripSignalsLeft`. A row is due only when its trip stopped between the owed write and
 * the clear, so few rows wait.
 *
 * Keep (plan 14c Task 12; MEASURED_TRIP_PAGE of adapter-d1 agent-sweep-budget.test.ts, pinned by
 * Task 9, measured again 2026-12-10 14:11 UTC+8 on D1 (Miniflare), base 455235233 with the change
 * of this commit, Apple M5 Max, 18 cores, load 7.15): with a full page of 5 owed rows, a sweep at
 * the call budget of 50 sends the read and one resend, and sets the flag. At 1000 the next sweep
 * sends the read and the 4 rows left, 10 each: 41, and clears the flag. The page bounds the read
 * only; the call budget bounds the resends.
 */
export const AGENT_TRIP_SIGNALS_MAX = 5;

/**
 * The most calls of one resend (`resendTrip`, ruling A20; review M1 of plan 14c Task 8), by the
 * count rule of `TRIP_RECEIPT_TRIES`: the lease 1, the action 1, the mark 1, the second run 1,
 * `actorsOf` 1, the receipt tries 2 x 3 = 6 (`RESEND_RECEIPT_TRIES`), the undo of a failed insert
 * 1, the user read 1, and the clear 1 are 14 storage statements. The limiter `agents-trip:user`
 * and the notice `fetch` are 2 more, outside the storage counter. A broken row (ruling A34 (2))
 * sends 1. The hook of the app can send its own fetch calls; the sweep does not count them, as
 * a trip does not. Derived 2026-12-10 from `resendTrip`. Measured 2026-12-10 on D1 with no rival
 * (adapter-d1 agent-sweep-budget.test.ts, MEASURED_WORST_TRIPS): 10 queries for a child grant with
 * a receipt at its first try. Plan 14c Task 12 measures the worst case with a rival.
 * Measured 2026-12-10 13:14 UTC+8 by plan 14c Task 12 on D1 (Miniflare) before the landing of
 * this commit, base da4973c0a with the change of plan 14c Task 12, Apple M5 Max, 18 cores, load
 * 7.33 (MEASURED_RESEND): a lost receipt try and a failed insert with its
 * undo. The resend sends 14 storage statements, the limiter (a D1 query with the owned limiter),
 * and the mail of the notice: 16. Keep.
 * 2026-12-10, base 907bdc9f8 with the change of this commit: a `"read-only"` resend sends 2 more
 * (each run of its action is two updates), 18 at 2 tries. `RESEND_RECEIPT_TRIES` goes to 1, so
 * the worst resend with a failed insert is 13 for `"end"` and 15 for `"read-only"` (derived in
 * agent-trip.ts and measured in MEASURED_RESEND). Keep 16.
 */
export const AGENT_TRIP_RESEND_CALLS = 16;

/**
 * The calls that the step needs to start: the read and one resend (`AGENT_TRIP_RESEND_CALLS`).
 * Measured by plan 14c Task 12 (the conditions of `AGENT_TRIP_RESEND_CALLS`): the step of the
 * worst resend sends the read and 15 statements, and the mail: 17. Keep.
 * 2026-12-10, base 907bdc9f8 with the change of this commit (`RESEND_RECEIPT_TRIES` 1): the step
 * of the worst resend sends the read, 12 statements for `"end"` or 14 for `"read-only"` (the
 * limiter is one of them), and the mail: 14 and 16, at or under 17. The resend alone is 13 and 15
 * calls (`AGENT_TRIP_RESEND_CALLS`); the D1 pin MEASURED_RESEND counts 13 and 15 statements with
 * the read and without the mail. Keep.
 */
export const AGENT_TRIP_SIGNAL_CALLS = 17;

/**
 * Sends each owed trip signal that is due (plan 14c, ruling A14): one read of the grant rows with
 * `tripDueAt` at or before `now`, oldest due time first, at most `AGENT_TRIP_SIGNALS_MAX`, and
 * `resendTrip` for each row. The index `[tripDueAt]` serves the read. A row with `tripDueAt` null
 * never matches `lte` (the null rules of port.ts), so the read reaches the owed rows only. The
 * grant row can be ended or expired: its owed signal still goes (ruling A33).
 *
 * The caller starts the step only while the read and one resend fit (`AGENT_TRIP_SIGNAL_CALLS`),
 * so the first row needs no other room. Each later row starts only while one more resend
 * (`AGENT_TRIP_RESEND_CALLS`) fits under `limit`. `meter.step` counts the storage statements of a
 * resend, and `meter.add` the limiter and the notice `fetch`.
 *
 * A resend that answers `"lost"` counts no signal: another run took the lease, the trip cleared
 * the fields first, or the row was broken (ruling A34 (2)). A resend that rejects emits
 * `sweep.agent_trip_signals_stopped`, and the step goes on with the next row. A throw of the
 * action or of the mark comes after the lease, which moved `tripDueAt` to the time of the resend
 * plus `AGENT_TRIP_RESEND_SECONDS`. So the read does not take that row again before then, and a
 * row that always throws there cannot hold the front of the read. The resend after the lease runs
 * the trip again from the action (ruling C45). A throw of the lease itself changed no row: the
 * storage failed, and the next sweep reads the row again.
 *
 * `full` is the flag `agentTripSignalsLeft`: a full page, a row that the calls left, or a resend
 * that rejected.
 */
export async function sweepTripSignals(
  config: ResolvedConfig,
  storage: StorageAdapter,
  now: Date,
  meter: Meter,
  limit: number,
): Promise<{ sent: number; full: boolean }> {
  const due = await storage.findMany(
    "agentGrant",
    [{ field: "tripDueAt", op: "lte", value: now }],
    { sort: [{ field: "tripDueAt", dir: "asc" }], limit: AGENT_TRIP_SIGNALS_MAX },
  );
  meter.step(1);
  let sent = 0;
  let taken = 0;
  let stopped = false;
  for (const row of due) {
    if (taken > 0 && meter.used + AGENT_TRIP_RESEND_CALLS > limit) break;
    taken++;
    try {
      if ((await resendTrip(config, row)) === "sent") sent++;
    } catch (e) {
      config.observe.emit({ name: SOFT_STEPS["agent trip signals"], errorClass: e });
      stopped = true;
    }
    meter.step(AGENT_TRIP_RESEND_CALLS - 2);
    meter.add(2);
  }
  return { sent, full: stopped || taken < due.length || due.length >= AGENT_TRIP_SIGNALS_MAX };
}

/** The fault event of each last step: its log line names the step. */
const SOFT_STEPS = {
  link: "sweep.link_stopped",
  outbox: "sweep.outbox_stopped",
  "pending end": "sweep.pending_end_stopped",
  // The two last steps of plan 12d: the recheck of the verified domains, and the rows that a
  // solo organization of an account delete leaves.
  "sso recheck": "sweep.sso_recheck_stopped",
  "organization rest": "sweep.organization_rest_stopped",
  // The anonymous users of plan 12i Task 6.
  anonymous: "sweep.anonymous_stopped",
  // The expiry notices of plan 13b Task 10, one step for each kind.
  "sso expiry": "sweep.sso_expiry_stopped",
  // The old agent grants of plan 14a Task 13.
  "agent grants": "sweep.agent_grants_stopped",
  // The agent grants of deleted users (ruling O-R7 of plan 14a).
  "gone user grants": "sweep.gone_user_grants_stopped",
  // The two receipt steps of plan 14b Task 9: the receipts of deleted users (ruling C15), and
  // the receipts past their retain days.
  "gone user receipts": "sweep.gone_user_receipts_stopped",
  "agent receipts": "sweep.agent_receipts_stopped",
  // The owed trip signals of plan 14c (ruling A14).
  "agent trip signals": "sweep.agent_trip_signals_stopped",
} as const;

/**
 * The count of a last step, or 0 with one log line when the storage throws.
 * Each step stays inside its calls, but a storage error can still stop it.
 * The counts above stay, and the next sweep goes on.
 */
async function softStep(
  observe: Observer,
  name: keyof typeof SOFT_STEPS,
  step: Promise<number>,
): Promise<number> {
  try {
    return await step;
  } catch (e) {
    observe.emit({ name: SOFT_STEPS[name], errorClass: e });
    return 0;
  }
}

/**
 * Deletes rows that no flow can use any more. Call it from a scheduled
 * handler. Safe to run at any time. The whole sweep fits
 * `options.callBudget`, 50 calls by default.
 */
export async function sweepExpired(
  config: ResolvedConfig,
  options: SweepOptions = {},
): Promise<SweepResult> {
  const budget = callBudgetOf(options);
  const { storage } = config;
  const now = config.clock.now();
  // Each step counts its calls, so the whole sweep fits `budget`.
  const meter = meterOf(storage, 0);
  const graceEnd = new Date(now.getTime() - CONSUMED_GRACE_MS);
  // The port has no OR, so each condition is one statement. The order does
  // not change which rows go. It sets the counts: a row that matches two
  // statements goes in the first, so a consumed and expired verification
  // row counts as expired, and an accepted and expired invitation counts
  // once in `invitations`.
  const verificationExpired = await storage.delete("verification", [
    { field: "expiresAt", op: "lt", value: now },
  ]);
  meter.step(1);
  const verificationConsumed = await storage.delete("verification", [
    { field: "consumedAt", op: "lt", value: graceEnd },
  ]);
  meter.step(1);
  const accepted = await storage.delete("invitation", [
    { field: "acceptedAt", op: "ne", value: null },
  ]);
  meter.step(1);
  const expired = await storage.delete("invitation", [
    { field: "expiresAt", op: "lt", value: now },
  ]);
  meter.step(1);
  // A session row goes on its own only when someone presents its token
  // after the expiry. A row that nobody presents again keeps its IP address
  // and user agent with no limit (final review M-2, 2026-10-10).
  const expiredSessions: Where<"session">[] = [{ field: "expiresAt", op: "lt", value: now }];
  // The row locks first, by id, in a transaction, as every multi-row
  // session delete takes them (rulings 36 and 37 of plan 12f). One DELETE
  // locks rows in the order of its scan, so it and endAll can wait on each
  // other. An adapter with no row lock deletes in one statement.
  const sessions = storage.lockInOrder
    ? await storage.transaction(async (tx) => {
        await tx.lockInOrder?.("session", expiredSessions);
        return tx.delete("session", expiredSessions);
      })
    : await storage.delete("session", expiredSessions);
  meter.step(storage.lockInOrder ? 2 : 1);
  // An expired token goes on its own only when a script presents it again.
  // A null expiry never matches lt (port.ts null rules), so it stays.
  // A row at exactly `expiresAt` is refused by `resolveApiToken` (`<=`) and goes at the next sweep.
  const apiTokens = await storage.delete("apiToken", [
    { field: "expiresAt", op: "lt", value: now },
  ]);
  meter.step(1);
  // The same rule for the tokens of an organization (plan 12k).
  const organizationTokens = await storage.delete("organizationToken", [
    { field: "expiresAt", op: "lt", value: now },
  ]);
  meter.step(1);
  // No flow deletes an expired trusted device: each trust read refuses it
  // (`liveTrust`), and only this sweep deletes it.
  const trustedDevices = await storage.delete("trustedDevice", [
    { field: "expiresAt", op: "lt", value: now },
  ]);
  meter.step(1);
  // A retired key verifies for 24 hours; after that no token it signed may pass.
  const jwks = await storage.delete("jwk", [
    { field: "retiredAt", op: "lt", value: new Date(now.getTime() - RETIRED_KEY_MS) },
  ]);
  meter.step(1);
  const oauthTokens = await storage.delete("oauthToken", [
    { field: "expiresAt", op: "lt", value: now },
  ]);
  meter.step(1);
  // The check of a client secret refuses an old secret past its time
  // (`secretMatches`). This clear keeps no dead hash in the row.
  const oauthClientSecrets = await storage.update(
    "oauthClient",
    [{ field: "previousSecretUntil", op: "lt", value: now }],
    { previousSecretHash: null, previousSecretUntil: null, updatedAt: now },
  );
  meter.step(1);
  // A poll of an expired device row answers expired_token. After the
  // expiry the row holds hashes that no flow reads, so it goes.
  const oauthDevices = await storage.delete("oauthDevice", [
    { field: "expiresAt", op: "lt", value: now },
  ]);
  meter.step(1);
  // A setup that no enable confirmed stays until the user's next setup.
  // After 15 minutes the enable refuses it, so it holds a sealed secret that
  // no flow uses. `createdAt` is the setup time: a new setup rewrites it.
  const totpSetups = await storage.delete("totp", [
    { field: "enabledAt", op: "eq", value: null },
    { field: "createdAt", op: "lt", value: new Date(now.getTime() - SETUP_TTL_MS) },
  ]);
  meter.step(1);
  // The owned limiters keep one row per key and window. Without this sweep
  // every address and IP that reached a limiter stays in ta_limit forever.
  // A limiter on the database sends its delete outside the storage counter.
  if (config.limiter.sweep) meter.add(1);
  const limits = (await config.limiter.sweep?.(now)) ?? 0;
  // The pending-end rows of a ban or a revoke are read here, before the
  // idle clients. So the read takes its 1 call from the clients and the
  // links, not from the outbox. While a row waits, the outbox leaves the calls of
  // one page for it (ruling 50 of plan 12f), so a backlog cannot hold it.
  // The pending rows of the solo organizations of an account delete come in the same read
  // (ruling 78 of plan 12d).
  const pending: VerificationRow[] = [];
  await softStep(
    config.observe,
    "pending end",
    readPendingEnds(storage, meter, budget, [ORGANIZATION_REST]).then((rows) =>
      pending.push(...rows),
    ),
  );
  const rests = pending.filter((row) => row.purpose === ORGANIZATION_REST);
  const ends = pending.filter((row) => row.purpose !== ORGANIZATION_REST);
  // After the refresh tokens, so a client whose last token just expired can go.
  // After the four single-statement steps too: the client step may use the
  // calls up to its limit, and the link step must still get `LINK_SHARE`.
  // A page of links needs 5 calls (review m1 of the 12f Task 7 fix 2).
  // A pending domain past its expiry can never verify, and a verify of it
  // answers token_expired. A claimed row has no expiry, so it never matches.
  const ssoPendingDomains = config.sso
    ? await storage.delete("ssoDomain", [
        { field: "expiresAt", op: "lt", value: now },
        { field: "claimedDomain", op: "eq", value: null },
      ])
    : 0;
  if (config.sso) meter.step(1);
  // An expired SCIM token answers 401 (`authenticateScim`), and its row holds a
  // hash that no flow reads. A null expiry never matches lt, so it stays.
  const scimTokens = config.scim
    ? await storage.delete("scimToken", [{ field: "expiresAt", op: "lt", value: now }])
    : 0;
  if (config.scim) meter.step(1);
  // The share of the anonymous step (plan 12i Task 6, the lane ruling): one page. Each step
  // before it stops that many calls earlier, so each share above stays as it was.
  const anonymousShare = config.anonymous ? ANONYMOUS_PAGE_CALLS : 0;
  const recheckShare = config.sso ? RECHECK_SHARE : 0;
  // While a row waits, the outbox and the recheck leave the calls of one row for its step.
  const pendingReserve =
    (ends.length > 0 ? PENDING_PAGE_RESERVE : 0) + (rests.length > 0 ? ORGANIZATION_REST_CALLS : 0);
  const oauthClients = await sweepClients(
    config,
    storage,
    now,
    meter,
    budget - LINK_SHARE - OUTBOX_SHARE - recheckShare - anonymousShare,
  );
  // Then the steps that may fail on a storage limit, so each count above is
  // done. The links of the sessions that ended become outbox rows, and the
  // outbox sends its due rows (plan 12e Task 16). Each stops short of the
  // share of the recheck.
  const oauthSessionLinks = await softStep(
    config.observe,
    "link",
    sweepLinks(storage, now, meter, budget - OUTBOX_SHARE - recheckShare - anonymousShare),
  );
  const oauthLogouts = await softStep(
    config.observe,
    "outbox",
    deliverDueLogouts(config, meter, budget - recheckShare - pendingReserve - anonymousShare),
  );
  // The recheck of the verified domains comes after the logouts, which
  // reach another party. It takes its share and every call that the links
  // and the outbox left (review m4 of plan 12d Task 2b). With an idle outbox
  // a sweep of 50 calls rechecks several domains, not one.
  const ssoDomains = config.sso
    ? await softStep(
        config.observe,
        "sso recheck",
        recheckDomains(config, now, { meter, limit: budget - pendingReserve - anonymousShare }),
      )
    : 0;
  // The rows of the solo organizations of an account delete. No flow reaches them: each read
  // needs the organization row or a member row, which the act deleted.
  const organizationRows = await softStep(
    config.observe,
    "organization rest",
    sweepOrganizationRest(
      config,
      rests,
      meter,
      budget - anonymousShare - (ends.length > 0 ? PENDING_PAGE_RESERVE : 0),
    ),
  );
  // Last, in the calls that stay. Every door already refuses such a
  // session: `bannedFor` for a ban, and the live role read of each operator
  // check for a revoke. So a logout, which reaches another party, comes first.
  // A row of a cascading account delete owes the stop rows of the
  // impersonation sessions that the cascade took. The step writes them in
  // the same calls, one call each (decision 5 of plan 12o). One read of the
  // user's stop rows comes first: the rows from `ACCESS_END_SKEW_MS` (5 s)
  // before the delete, at most the newest `STOPPED_READ_LIMIT` (200). The step
  // writes no second row for a session that one of them names (ruling 19 of
  // plan 12o).
  const pendingSessions = await softStep(
    config.observe,
    "pending end",
    endPendingRows(config, ends, meter, budget - anonymousShare),
  );
  // The setup links, sessions and test runs past their retention (plan 13a, ruling R30). It
  // runs when `sso` is on, not only `sso.setup`: an app that turned `sso.setup` off keeps the
  // rows of the links that it minted before (ruling R33). It comes after every step that a
  // user waits for: a row past 30 days waits for no flow, so it takes only the calls that stay
  // (5 at most), and the next sweep does it when no call stays. It keeps the share of the
  // anonymous step.
  const setupFits = config.sso && meter.used + SETUP_SWEEP_CALLS <= budget - anonymousShare;
  const setupSwept = setupFits ? await sweepSetupRows(storage, now) : { rows: 0, calls: 0 };
  const ssoSetupRows = setupSwept.rows;
  meter.step(setupSwept.calls);
  // The expiry notices (plan 13b Task 10), in the calls that stay, and it keeps the share of the
  // anonymous step. A due row waits for no flow: the next sweep takes the rows that wait. Each
  // kind is its own step, so a storage fault of one kind does not stop the others.
  let ssoExpiryNotices = 0;
  for (const kind of expiryKindsOn(config))
    ssoExpiryNotices += await softStep(
      config.observe,
      "sso expiry",
      sweepExpiry(config, kind, now, meter, budget - anonymousShare),
    );
  // The agent steps, in this order. Each keeps the share of the anonymous step, starts only while
  // its most calls fit, and takes no calls from the steps before it. A skip or a stop counts as
  // rows left, so the caller runs the sweep again.
  // 1. Gone user grants, and 2. gone user receipts: the erase of the rows of deleted users, the
  //    promise of an account erasure. They come first, so no later agent step takes a call from
  //    them. They run with `agents` on or off. Each later page of the receipt walk leaves the
  //    most calls of steps 4 and 5, so a backlog of receipts never stops the old rows.
  // 3. Owed trip signals: a security notice that a person waits for. A trip sends its own signal
  //    in the normal case; this step only covers a trip that stopped before its clear. It uses
  //    the calls that steps 1 and 2 really left, with no reserve for them: a reserve of both
  //    erase steps (15 calls) left no start on a call budget of 50 with `anonymous` on, because
  //    the steps before the agent steps send at least 18 on D1. The first resend reserves no
  //    call of steps 4 and 5; each later row leaves their most calls.
  // 4. Old grants, and 5. old receipts: retention. No person waits for them.
  // The walk of step 2 reads the pages of its floor (`goneReceiptFloor`, the erase bound that the
  // delete guide states) for no other step. It cannot know whether a row is due, so room for step
  // 3 inside the floor would cut its pages in each sweep, also with no owed row. Past the floor it
  // takes a page only while one resend (`AGENT_TRIP_SIGNAL_CALLS`) still fits, while step 3 is on
  // (config only, no query). A larger `callBudget` loses at most the calls of one resend. The
  // walk leaves room only past its floor, so step 3 can miss a sweep, and many in a row:
  // - With an erase backlog each floor page costs its most calls, and the walk ends above the
  //   start limit of step 3.
  // - A walk over the receipts of users who exist can end above it too. On D1 at a budget of 50
  //   with `anonymous` on, 18 calls before the agent steps and 3 of an idle grant step, the floor
  //   of 3 pages ends at 29, and the start limit is 45 - 17 = 28.
  // While new account deletes keep the erase steps busy, no bound holds for the wait.
  // `agentTripSignalsLeft` shows it. A larger `callBudget` sends the signal, or a later sweep
  // whose erase steps leave the calls.
  //
  // The agent grants of deleted users (ruling O-R7 of plan 14a), in the calls that stay. A person
  // asked to erase these rows. A busy sweep can skip it: then `goneUserGrantsLeft` is true, and
  // the caller runs the sweep again.
  const goneFit = meter.used + GONE_USER_CALLS <= budget - anonymousShare;
  let goneUserGrantsLeft = true;
  const goneUserGrants = goneFit
    ? await softStep(
        config.observe,
        "gone user grants",
        sweepGoneUserGrants(config, storage, now, meter).then(({ deleted, full }) => {
          goneUserGrantsLeft = full;
          return deleted;
        }),
      )
    : 0;
  // The receipts of deleted users whose grant rows went first (ruling C15 of plan 14b), with
  // `agents` on or off, by the same rule: after the step of the grant rows, in the calls that
  // stay, only while its first page fits, and it keeps the share of the anonymous step. Ruling
  // C47 (a): it then reads more pages while they fit, so a larger `callBudget` walks more rows.
  // The later pages leave the most calls of the two later agent steps, so a backlog of receipts
  // never stops the old grants and the old receipts. Past its floor the walk also leaves one
  // resend while the step of the owed trip signals is on.
  const agentsOn = config.agents !== null;
  const tripsOn = config.agents !== null && config.agents.canary !== null;
  const goneReceiptsFit = meter.used + GONE_RECEIPT_CALLS <= budget - anonymousShare;
  const laterAgentCalls = agentsOn ? AGENT_SWEEP_CALLS + AGENT_RECEIPT_SWEEP_CALLS : 0;
  let goneUserReceiptsLeft = true;
  const goneUserReceipts = goneReceiptsFit
    ? await softStep(
        config.observe,
        "gone user receipts",
        sweepGoneUserReceipts(
          config,
          storage,
          now,
          meter,
          budget - anonymousShare - laterAgentCalls,
          tripsOn ? AGENT_TRIP_SIGNAL_CALLS : 0,
        ).then(({ deleted, full }) => {
          goneUserReceiptsLeft = full;
          return deleted;
        }),
      )
    : 0;
  // The owed trip signals. The step runs while `agents` is on and `agents.canary` is not null;
  // else the owed rows stay until their grant rows go. It starts while the read and one resend
  // fit (`AGENT_TRIP_SIGNAL_CALLS`), in the calls that the erase steps left. Each later row leaves
  // the most calls of the old grants and the old receipts. A row that a lease took leaves the due
  // set for `AGENT_TRIP_RESEND_SECONDS`.
  const tripsFit = tripsOn && meter.used + AGENT_TRIP_SIGNAL_CALLS <= budget - anonymousShare;
  let agentTripSignalsLeft = tripsOn;
  const agentTripSignals = tripsFit
    ? await softStep(
        config.observe,
        "agent trip signals",
        sweepTripSignals(
          config,
          storage,
          now,
          meter,
          budget - anonymousShare - laterAgentCalls,
        ).then(({ sent, full }) => {
          agentTripSignalsLeft = full;
          return sent;
        }),
      )
    : 0;
  // The old agent grants (plan 14a Task 13), in the calls that stay, and it keeps the share of
  // the anonymous step. An old grant waits for no flow, and an expiry notice has a date. So the
  // step comes after the notices, and it starts only while its most calls fit. It takes no
  // calls from the steps before it, so a busy sweep can skip it: then `agentGrantsLeft` is
  // true, and the caller runs the sweep again (ruling T13-R2). A stop counts as rows left too.
  const agentsFit = agentsOn && meter.used + AGENT_SWEEP_CALLS <= budget - anonymousShare;
  let agentGrantsLeft = agentsOn;
  const agentGrants = agentsFit
    ? await softStep(
        config.observe,
        "agent grants",
        sweepAgentGrants(storage, now, meter).then(({ deleted, full }) => {
          agentGrantsLeft = full;
          return deleted;
        }),
      )
    : 0;
  // The receipts past their retain days (plan 14b Task 9), while `agents` is on, after the old
  // grants, by the same rule (ruling T13-R2): only while its most calls fit, and a skip or a
  // stop counts as rows left. With `agents` off it does not run (ruling P-R12).
  const receiptsFit = agentsOn && meter.used + AGENT_RECEIPT_SWEEP_CALLS <= budget - anonymousShare;
  let agentReceiptsLeft = agentsOn;
  const agentReceipts = receiptsFit
    ? await softStep(
        config.observe,
        "agent receipts",
        sweepAgentReceipts(config, storage, now, meter).then(({ deleted, full }) => {
          agentReceiptsLeft = full;
          return deleted;
        }),
      )
    : 0;
  // Last, in its share and every call that the steps above left. An anonymous user past its
  // days has no live session, so it waits for no other step.
  const anonymousUsers = config.anonymous
    ? await softStep(config.observe, "anonymous", sweepAnonymous(config, now, meter, budget))
    : 0;
  const result: SweepResult = {
    verificationExpired,
    verificationConsumed,
    invitations: accepted + expired,
    sessions,
    pendingSessions,
    apiTokens,
    organizationTokens,
    trustedDevices,
    jwks,
    oauthTokens,
    oauthClients,
    totpSetups,
    limits,
    oauthDevices,
    oauthSessionLinks,
    oauthLogouts,
    oauthClientSecrets,
    ssoDomains,
    ssoPendingDomains,
    scimTokens,
    ssoSetupRows,
    ssoExpiryNotices,
    organizationRows,
    anonymousUsers,
    agentGrants,
    agentGrantsLeft,
    goneUserGrants,
    goneUserGrantsLeft,
    agentReceipts,
    agentReceiptsLeft,
    goneUserReceipts,
    goneUserReceiptsLeft,
    agentTripSignals,
    agentTripSignalsLeft,
    calls: meter.used,
    callBudget: budget,
  };
  // One event with every count of the result (plan 12h Task 6). The api flushes it (spec 31 item 4).
  config.observe.emit({
    name: "sweep",
    ...result,
    durationMs: Math.max(0, config.clock.now().getTime() - now.getTime()),
  });
  return result;
}
