import type { ResolvedConfig } from "../config.js";
import { AGENT_CANARY_MARK, AGENT_CHILDREN_MAX, type AgentGrantRow } from "../schema.js";
import type { StorageAdapter, Where } from "../storage/port.js";
import { actorsOf, insertReceipt, type ReceiptDraft } from "./agent-receipts.js";
import { COUNT_MAX } from "./token-use.js";

/**
 * The budget of an agent grant (plan 14a Task 4). The units and the count of
 * the children are limits that the product sells. So the `where` terms of
 * core's own updates keep them, never a supplier. No code of this module adds
 * to `unitsLeft`: the units of a tree never go up. A reserve whose child
 * insert fails later does not give its units back.
 */

/**
 * The most tries of one spend. A try loses only when another call wrote the
 * row first. So in a burst of k writes on one grant, each call needs at most
 * k tries. A spend that loses each try answers `"busy"` (R22).
 *
 * It is not `SPEND_TRIES` of token-use.ts: that value fits the D1 sum of a
 * token resolve. Ruling T9-R2 of plan 14a: one call of the use route never
 * sends more than 50 queries on D1, the queries of one Workers Free
 * invocation. Each `limit` call is one query there: the D1 limiter sends one
 * upsert. The worst call has each optional part on: a `private_key_jwt`
 * resource server with its lastSeenAt write, a pairwise token client, and a
 * grant with `perMinute`. Its calls outside the spend (the pin "the worst use
 * route call on D1" of test/agent-use-route.test.ts holds the list), 11:
 *
 * - the limit `agents-use:ip`;
 * - the client auth: the client, its lastSeenAt write, the assertion `jti` row;
 * - the limit `agents-use:client`;
 * - the token resolve: the key, the token client, its pairwise subject, the
 *   user, and the grant;
 * - the limit `agents-rate:grant`.
 *
 * The bound (rulings T15-R1 and T15-R2 of plan 14a) counts each subrequest
 * of one invocation, in the worst combination: the D1 queries of the storage
 * port, the D1 limiter upserts, the schema check of a cold adapter (`SELECT
 * ta_meta`, one for each new adapter), and each `fetch`. The bound counts the
 * queries of core. A hook or an event sink of the app that writes to the
 * same binding adds its own.
 *
 * The Cloudflare pages, read 2026-11-28. "D1 limits" (last updated
 * 2026-11-20) has the row "Queries per Worker invocation (read subrequest
 * limits)": "1000 (Workers Paid) / 50 (Free)". It also says: "a db.batch()
 * call counts as a single query against it, not one query per statement."
 * The counting views of this repo count each statement of a batch, so they
 * never count less than D1 does. "Workers limits" (last updated 2026-11-25)
 * says: "A subrequest is any request a Worker makes using the Fetch API or
 * to Cloudflare services like R2, KV, or D1." It gives "Subrequests per
 * invocation" as 50 on Workers Free. So a D1 query and a `fetch` count on
 * one counter of 50, and a `fetch` counts here.
 *
 * So the use route counts 2 more than the 11 above: +1 schema check of a
 * cold adapter, and +1 fetch of the `jwks_uri` of a `private_key_jwt`
 * resource server on a cold isolate (one fetch, `redirect: "manual"`). The
 * use route signs nothing, so no key rotation and no key that does not open
 * counts, and BUDGET_TRIES stays 18 under ruling T15-R5. That is 13 outside the
 * spend. A spend of k tries that loses each try sends 2k calls, and one that
 * wins at the last try sends 2k - 1. So 13 + 2k <= 50 gives k = 18, and 49
 * subrequests. adapter-d1/test/agent-grants-budget.test.ts counts the D1
 * queries and the fetches, and holds the bound of 50. The core pin holds
 * 11 + 2k <= 48. The in-process use sends the schema check, 1 read, 1 limit,
 * and the spend: 39.
 */
export const BUDGET_TRIES = 18;

/**
 * The most tries of one write with a receipt at the use check (ruling C23 of
 * plan 14b): a spend with a receipt (`spendUnits` with a step), and an append
 * of the receipt of a deny (`appendReceipt`). A spend that writes no receipt
 * keeps `BUDGET_TRIES`, so its path does not change. A value under 8 needs a
 * ruling (T15-R2 of plan 14a). The receipt of a trip has its own count,
 * `TRIP_RECEIPT_TRIES` (agent-trip.ts): with 11 tries the worst trip sent 52
 * subrequests, so ruling C41 gave it 10, and the limiter of ruling C44 then 9.
 *
 * Measured on D1 (Miniflare) 2026-12-09 by Task 12 of plan 14b, head
 * 16cd88421, Apple M5 Max, 18 cores, one-minute load 4.73 to 9.58, and again
 * at head 70bac441a with the fix round of Task 12, load 13.30
 * (adapter-d1/test/agent-receipts-budget.test.ts): a recorded write that wins
 * at the 11th try sends 46 queries and 1 fetch, 47 subrequests, as derived. So
 * 11 stays. That view counts each statement of a batch; D1 counts one
 * `db.batch()` as one query (Cloudflare "D1 limits" page, read 2026-12-09).
 *
 * The derivation counts as the comment of `BUDGET_TRIES` does. The D1
 * subrequests of the worst use route call outside the tries: the 13 of plan
 * 14a, +1 for the read of `actorsOf` (ruling P-R11), and +1 for the limiter
 * `agents-deny:grant` of a deny receipt (ruling C20, Task 5). So 15. Each try
 * runs in a D1 transaction and sends 3: the undo read, the update, and the
 * read after a loss or the insert after a win. The bound is 49, not 50, so
 * that the undo of a failed insert still fits in 50. 15 + 3k <= 49 gives
 * k = 11.
 *
 * One use has one set of tries (rulings C32 and C38): the tries of its spend
 * and of the deny receipt that can follow it share `USE_TRY_QUERIES`. So 11
 * is the most tries of one spend with a receipt, not a second full set after a
 * lost spend.
 */
export const RECEIPT_TRIES = 11;

/**
 * The D1 queries that the tries of one use can send (ruling C38 of plan
 * 14b): the spend tries and the append tries of a deny receipt after them.
 * A spend try with no receipt costs 2 (the update, and the read after a
 * loss), a spend try with a receipt costs 3 (the undo read of the D1
 * transaction, the update, and the read or the insert), and an append try of
 * a deny receipt costs 3 (the undo read, the update of `seq`, and the read or
 * the insert). The spend answers the queries that its tries used (`used` of
 * `spendOfUse`); the deny receipt gets `floor((USE_TRY_QUERIES - used) / 3)`
 * tries, at most `RECEIPT_TRIES`. With none left, the use writes no receipt
 * and emits `agents.receipt_failed`.
 *
 * The derivation: the bound is 49 subrequests (the comment of
 * `RECEIPT_TRIES`). The fixed queries of the worst recorded use are 15: the
 * 13 of plan 14a outside the spend, +1 `actorsOf`, +1 the limiter
 * `agents-deny:grant`. 49 - 15 = 34. The worst cases, with the core pins of
 * test/agent-use-route.test.ts (port calls; D1 adds the schema check of a
 * cold adapter and a `jwks_uri` fetch):
 *
 * - a recorded write that loses u tries and then denies: 11 + 1 + 3u + 1 +
 *   3(11 - u) = 46 port calls, 48 subrequests, for each u;
 * - a read under `"writes"` (no receipt) that loses u tries and then denies:
 *   11 + 2u + 1 (the limiter) + 1 (`actorsOf` of a child) + 3 x floor((34 -
 *   2u) / 3). With 34 - 2u a multiple of 3 (u = 2, 5, 8, 11, 14) no query is
 *   left over: 47 port calls, 49 subrequests. The pin: u = 11, 11 + 22 + 1 +
 *   1 + 3 x 4 = 47;
 * - a read that loses 18 tries, the last to an end: 11 + 36 = 47 port calls,
 *   49 subrequests, and no receipt (floor((34 - 36) / 3) < 1 try left);
 * - a read that loses 17 tries and then denies: 11 + 34 = 45, no receipt.
 *
 * So the worst use of this bound is a read deny at 47 port calls and 49
 * subrequests; the worst recorded use is 46 port calls.
 *
 * Measured on D1 2026-12-09 by Task 12 of plan 14b (head 16cd88421, Apple M5
 * Max, 18 cores, one-minute load 4.73 to 9.58,
 * adapter-d1/test/agent-receipts-budget.test.ts): 47, 48, 49, 47, and 49
 * subrequests for the recorded write that allows, the recorded write that
 * denies with a receipt, the read deny with a receipt, and the two denies
 * with no try left. Each is the derived count, so 34 stays.
 *
 * Before this bound, a read that lost 18 tries and then denied sent 52 to 82
 * queries, and a second full set after a recorded spend sent up to 80: above
 * the 50 of one Workers Free invocation, where a failed undo can leave a
 * number with no row. The cost: a deny after a long contention can have no
 * receipt; the event counts it.
 */
export const USE_TRY_QUERIES = 34;

/**
 * The most tries of one reserve (ruling T5-R1 of plan 14a, tightened by
 * T15-R1 and T15-R2): one delegation never sends more than 50 subrequests,
 * the limit of one Workers Free invocation. The bound counts as the comment
 * of `BUDGET_TRIES` says. The worst child delegation has each optional part on: a
 * pairwise `private_key_jwt` client, its lastSeenAt write, a DPoP proof, the
 * depth at the maximum, and a parent end after the insert. Its calls outside
 * the reserve (the pin "the worst child delegation" of
 * test/agent-delegate.test.ts holds the list):
 *
 * - before, 10: the client read, its lastSeenAt write, the assertion `jti`
 *   row, the proof `jti` row, the key of the subject token, the pairwise
 *   subject, the user, the parent, revokedFor, and the root's refresh family;
 * - after, 6: the insert, the signing key, the refresh row, the parent again,
 *   the end of the own row, and the delete of its refresh rows.
 *
 * A grant for another client B (plan 14a Task 7) reads 4 more before the
 * reserve: the client B, the consent of the user and the root client, and
 * the pairwise subject of B (a read and a write). After the insert, a live
 * parent makes it read B again; B gone: the delete of the refresh rows and of
 * the own row. That is 7 after: the insert, the signing key, the refresh row,
 * the parent, B, and the two deletes. A parent end stops at 6. The pin "the
 * worst delegation to another client" of test/agent-delegate-other.test.ts
 * holds that list. So 14 before and 7 after.
 *
 * Twelve subrequests come on top of these port calls in the worst combination:
 *
 * - +1 limiter upsert of the token route (`oauth-token:ip`) on D1;
 * - +1 schema check of a cold adapter (`SELECT ta_meta`);
 * - +3 for a signing key rotation that is due (`jwtMint.rotateEvery`,
 *   jwt.ts `signingKey`): the old key, its retire, the empty slot, and the
 *   new key, 4 queries in place of the 1 read;
 * - +1 for a lost race on the new key: the create meets the key W of another
 *   isolate (`unique_violation`), and one read takes it;
 * - +2 when W does not open (ruling T15-R5): an isolate with a newer secret
 *   version wrote it, in the middle of a deploy. jwt.ts `signWithKid` retires
 *   W, reads the empty slot, and creates a key. The other branch, a reseal of
 *   W under an older version (`resealKey`), sends 1 query less;
 * - +1 for a second lost race (fix wave, lane BUDGET): an isolate of this
 *   version that also retired W writes its key W2 first. One read takes W2,
 *   which opens: 9 key queries in all;
 * - +1 for a lost race on the pairwise subject of B (ruling T15-R6):
 *   `subjectFor` (oauth-subject.ts) reads, meets the row of a parallel first
 *   write (`unique_violation`), and reads the winner: 3 calls, not 2;
 * - +1 fetch of the `jwks_uri` of a `private_key_jwt` caller on a cold isolate.
 *
 * A reserve of k tries that wins at the last try sends 2k - 1 calls. So
 * 21 + 2k - 1 + 12 <= 50 gives k = 9: 38 port calls and 50 subrequests. The
 * same client has no subject of B, so 11 come on top: 16 + 17 = 33 calls, 44
 * subrequests. A reserve that loses each try sends 2k calls and stops before
 * the insert and the signature: 14 + 18 = 32 calls, 36 subrequests with the
 * subject race. The core pins hold at most 38 calls for another client and at
 * most 39 for the same client; adapter-d1/test/agent-grants-budget.test.ts
 * measures the D1 queries and the fetches of the worst cases, and holds 50.
 *
 * Each other call of the path sends one statement and no retry: the client
 * read and its lastSeenAt write (`findClient`), the assertion `jti` and the
 * proof `jti` (a `unique_violation` refuses the request), each limiter
 * upsert (one statement), the resolve reads, the reserve (counted above),
 * the insert, the refresh row (`writeRefresh`, no catch), and the reads and
 * deletes of `standsAfterInsert`. Outside the bound (ruling T15-R7): a
 * signature in which more than two isolates race on the signing key, or a
 * third secret version is live at once. The loops of jwt.ts then allow up
 * to 22 key queries, and the call can meet the query limit. It is safe then
 * (ruling T15-R8, test/agent-delegate-stop.test.ts): no token is answered
 * before the checks after the insert pass, so a call that the query limit
 * stops after its insert answers an error. It can leave one grant row and
 * one refresh row whose token was never answered: the row holds only the
 * hash. They end with the tree, and the sweep removes them.
 *
 * A CIMD client goes above no bound (review of Task 15, round 2, point 3). A
 * CIMD caller refreshes its document in `authenticateClient`
 * (oauth-client-auth.ts) and is refused after about 10 subrequests. A CIMD
 * target B is only read, by `holderOf` and by `standsAfterInsert`
 * (agent-delegate.ts), and no read starts a refresh.
 */
export const RESERVE_TRIES = 9;

/** True for a whole number from `min` to `COUNT_MAX`, the top of the Postgres `integer` column. */
function whole(n: unknown, min: number): n is number {
  return typeof n === "number" && Number.isSafeInteger(n) && n >= min && n <= COUNT_MAX;
}

/**
 * Counts one child of `parent`, the row as the caller read it, and takes
 * `units` from its budget. It answers the parent row after the write, or null
 * for a refusal: an ended or gone parent, a parent at `AGENT_CHILDREN_MAX`,
 * `units` above `unitsLeft`, or `units` null below a parent with a budget. A
 * parent with no budget gives no unit, so its `unitsLeft` stays null. `units`
 * is a whole number from 1 to 2147483647 or null; another value answers null
 * with no write. `"busy"` (ruling T4-R2) is no refusal: the request was
 * valid, and other writes won each try. The caller answers a retry for it.
 *
 * Each try is one `update` with `where` on `id`, `unitsLeft`, `children`, and
 * `taintedAt` as read, and `endedAt` null. The answer carries the taint of the
 * row that the update matched, so the caller copies it to the child (ruling
 * P-R9 of plan 14b). Zero rows means that the row changed: read it
 * again and try again with the new row. After `RESERVE_TRIES` lost tries, or a
 * loss with no change of the row, it answers `"busy"`. So a lost update never
 * gives a child, and the count never goes below 0.
 */
export async function reserveUnits(
  tx: StorageAdapter,
  parent: AgentGrantRow,
  units: number | null,
): Promise<AgentGrantRow | "busy" | null> {
  if (units !== null && !whole(units, 1)) return null;
  let current = parent;
  for (let tries = 0; tries < RESERVE_TRIES; tries++) {
    if (current.endedAt !== null) return null;
    if (current.children >= AGENT_CHILDREN_MAX) return null;
    const left = current.unitsLeft;
    // A child of a parent with a budget needs a budget of its own (review line 5).
    if (left !== null && units === null) return null;
    if (left !== null && units !== null && units > left) return null;
    const next =
      left === null || units === null
        ? { children: current.children + 1 }
        : { children: current.children + 1, unitsLeft: left - units };
    const n = await tx.update(
      "agentGrant",
      [
        { field: "id", op: "eq", value: current.id },
        { field: "unitsLeft", op: "eq", value: left },
        { field: "children", op: "eq", value: current.children },
        { field: "endedAt", op: "eq", value: null },
        // Ruling P-R9 of plan 14b: the taint as read. A taint that commits after the read
        // makes the try lose, so the child copies it, or the reserve committed first.
        { field: "taintedAt", op: "eq", value: current.taintedAt },
      ],
      next,
    );
    if (n === 1) return { ...current, ...next };
    const again = await tx.findOne("agentGrant", [{ field: "id", op: "eq", value: current.id }]);
    if (!again) return null;
    // A loss with no change of the row is no rival write, so a new try would lose again.
    if (
      again.unitsLeft === left &&
      again.children === current.children &&
      again.endedAt === null &&
      again.taintedAt?.getTime() === current.taintedAt?.getTime()
    )
      return "busy";
    current = again;
  }
  return "busy";
}

/**
 * Spends `units` of the budget of `row`, the row as the caller read it.
 * First it checks the row as read, with no storage call (ruling T4-R1): a
 * row that is ended or at or past `expiresAt` answers `"ended"`. So the
 * function is safe alone, also for `units` 0 and a grant with no budget.
 * Then `"spent"` with no storage call for `units` 0 or a grant with no
 * budget. `"exhausted"` for `unitsLeft` below `units`, with no write.
 * `"ended"` for a row that is gone at a lost try. `"busy"` after
 * `BUDGET_TRIES` lost tries, or for a loss with no change of the row (ruling
 * R22). So a lost update never allows a use, and the count never goes below 0.
 *
 * `units` is a whole number from 0 to 2147483647. Another value throws a
 * `RangeError`: it is a fault of the caller, and each answer has a meaning
 * at the use check, so no answer may stand for it.
 *
 * Each try is one `update` with `where` on `id`, `unitsLeft` as read,
 * `endedAt` null, and `expiresAt` after now. Zero rows means that the row
 * changed: read it again and try again with the new row.
 *
 * With a `step` (plan 14b), see `spendStep`. With no `step`, each behavior
 * of plan 14a stays.
 *
 * The two overloads: a call with no `step` never answers `"tainted"`, and
 * `ReturnType` reads the last overload. So the use check of plan 14a
 * (`SPEND_DENY` of agent-use.ts) keeps its four answers until plan 14b Task 5
 * passes a step.
 */
export function spendUnits(
  config: ResolvedConfig,
  row: AgentGrantRow,
  units: number,
  step: SpendStep,
): Promise<"spent" | "exhausted" | "ended" | "tainted" | "busy">;
export function spendUnits(
  config: ResolvedConfig,
  row: AgentGrantRow,
  units: number,
): Promise<"spent" | "exhausted" | "ended" | "busy">;
export async function spendUnits(
  config: ResolvedConfig,
  row: AgentGrantRow,
  units: number,
  step?: SpendStep,
): Promise<"spent" | "exhausted" | "ended" | "tainted" | "busy"> {
  if (!whole(units, 0))
    throw new RangeError("spendUnits takes a whole number of units from 0 to 2147483647");
  if (step !== undefined) return (await spendStep(config, row, units, step)).answer;
  let current = row;
  for (let tries = 0; tries < BUDGET_TRIES; tries++) {
    const now = config.clock.now();
    if (current.endedAt !== null) return "ended";
    if (current.expiresAt.getTime() <= now.getTime()) return "ended";
    if (units === 0) return "spent";
    const left = current.unitsLeft;
    if (left === null) return "spent";
    if (left < units) return "exhausted";
    const n = await config.storage.update(
      "agentGrant",
      [
        { field: "id", op: "eq", value: current.id },
        { field: "unitsLeft", op: "eq", value: left },
        { field: "endedAt", op: "eq", value: null },
        // No test can make this term decide alone: the check above uses the
        // same `now`, and no code changes `expiresAt`. It stays so that the
        // store itself refuses a spend on an expired grant.
        { field: "expiresAt", op: "gt", value: now },
      ],
      { unitsLeft: left - units },
    );
    if (n === 1) return "spent";
    const again = await config.storage.findOne("agentGrant", [
      { field: "id", op: "eq", value: current.id },
    ]);
    if (!again) return "ended";
    // A loss with no change of the row is no rival spend, so a new try would lose again.
    if (again.unitsLeft === left && again.endedAt === null) return "busy";
    current = again;
  }
  return "busy";
}

/**
 * The step of one use (plan 14b, ruling C6). `receipt`: the draft of the
 * receipt of this use, or null for no receipt. `taint`: the tool that sets
 * the taint of a clean grant (`source: "untrusted"`), or null. `clean`: the
 * use needs a clean grant (a write while `agents.taint` is on).
 */
export interface SpendStep {
  receipt: ReceiptDraft | null;
  taint: string | null;
  clean: boolean;
  /**
   * Plan 14c Task 4: the use holds an approved row, which it used before the spend. The spend
   * then sends its update also with nothing else to write (`updatedAt` only), so that the store
   * checks `endedAt` null and `expiresAt` after now before the allow. Else an end of the grant
   * after the read lets an approval allow on an ended grant while `agents.receipts` is off.
   */
  approved?: true;
  /**
   * A write that holds an approved row while `agents.taint` is on. An approval covers a grant
   * that an untrusted read tainted, but never a grant with the canary mark. So the update has the
   * terms `taintedAt` and `taintedBy` equal to the values as read: a taint that comes after the
   * read, also in the same millisecond as an earlier taint, makes the try
   * lose, with no extra query on the path that wins. The read again then answers `"tainted"` for
   * the canary mark, and tries again with the new row for a taint by a use.
   */
  noCanary?: true;
}

/** One try of a step, the update and, with a receipt, the insert. Null: the try won. */
type StepTry = (s: StorageAdapter) => Promise<{ again: AgentGrantRow | null } | null>;

/**
 * The spend of one use with its costs (ruling C38). `answer`: as `spendUnits`
 * with a step. `used`: the D1 queries that the tries used, 2 for a try with no
 * receipt and 3 for a try with a receipt (a try that sends no storage call
 * costs 0). `row`: the grant row as the spend read it last. `actors`: the
 * actors that the spend read for its receipt, or null when it read none. A
 * deny receipt that follows takes the tries that stay, the row, and the
 * actors, so it reads `actorsOf` one time and starts from a fresh `seq`.
 */
export interface UseSpend {
  answer: "spent" | "exhausted" | "ended" | "tainted" | "busy";
  used: number;
  row: AgentGrantRow;
  actors: string[] | null;
}

/** The D1 queries of one spend try with no receipt: the update, and the read after a loss. */
const TRY_QUERIES = 2;
/** The D1 queries of one try with a receipt: the undo read, the update, and the read or the insert. */
export const RECEIPT_TRY_QUERIES = 3;

/**
 * `spendUnits` with a step, for the use check: the answer and the costs.
 * `units` is a whole number from 0 to 2147483647; another value throws a
 * `RangeError`, as `spendUnits` does.
 *
 * `opts.used` (plan 14c, ruling P-R5): the queries that the use sent before
 * the spend, from the one budget `USE_TRY_QUERIES` (the reads of the rule
 * `approval` and the consume). With `used` above 0 the spend takes at most
 * `floor((USE_TRY_QUERIES - used) / cost)` tries, cost 2 or 3. With `used` 0
 * each count of 0.6.0 stays, so a use that needs no approval sends no new
 * query.
 */
export async function spendOfUse(
  config: ResolvedConfig,
  row: AgentGrantRow,
  units: number,
  step: SpendStep,
  opts: { used?: number } = {},
): Promise<UseSpend> {
  if (!whole(units, 0))
    throw new RangeError("spendUnits takes a whole number of units from 0 to 2147483647");
  return spendStep(config, row, units, step, opts.used ?? 0);
}

/**
 * `spendUnits` with a step. First it checks the row as read, with no
 * storage call: `"ended"` for an ended or expired row, `"tainted"` for a
 * tainted row and a step that needs a clean grant, and `"exhausted"` for
 * `unitsLeft` below `units`. A step that spends no unit, takes no receipt,
 * sets no taint, and holds no approval answers `"spent"` with no storage
 * call: it checks the row as read (ruling P-R6). A step with `approved`
 * writes `updatedAt` only, so the store checks the end (plan 14c Task 4).
 *
 * Else it sends one update. The `where`: `id`; `endedAt` null; `expiresAt`
 * after now; `unitsLeft` as read (a spend); `seq` as read (a receipt);
 * `taintedAt` null (a clean step, or a step that sets the taint, so the
 * first mark stays); else `taintedAt` and `taintedBy` as read (a step with
 * `noCanary`). The
 * write: `unitsLeft - units`; `seq + 1`; `taintedAt`
 * now and `taintedBy` `step.taint` (a clean row only). With a receipt, the
 * update and `insertReceipt` run in one transaction, so a failed insert
 * undoes the spend and the number, and the error goes to the caller. The
 * read of `actorsOf` goes before the first transaction (ruling P-R11).
 *
 * Zero rows: read the row again (in the transaction, with a receipt). Gone,
 * ended, or expired answers `"ended"`; tainted with a clean step, or the
 * canary mark with a `noCanary` step, answers `"tainted"`; a row with no
 * change of a `where` term answers `"busy"`; else
 * the next try checks the new row. At most `RECEIPT_TRIES` tries with a
 * receipt, else `BUDGET_TRIES` (ruling C23). So a lost update never allows a
 * use, never takes a number with no row, and never sets a second mark.
 *
 * The try that wins with the mark emits `agents.taint` `set`: only the use
 * whose update wrote the mark, so a use that lost to a rival mark emits none.
 */
async function spendStep(
  config: ResolvedConfig,
  row: AgentGrantRow,
  units: number,
  step: SpendStep,
  before = 0,
): Promise<UseSpend> {
  const { receipt } = step;
  const cost = receipt === null ? TRY_QUERIES : RECEIPT_TRY_QUERIES;
  const full = receipt === null ? BUDGET_TRIES : RECEIPT_TRIES;
  // Ruling P-R5: the queries of the use before the spend come out of the one budget.
  const most = before > 0 ? Math.min(full, Math.floor((USE_TRY_QUERIES - before) / cost)) : full;
  let actors: string[] | null = null;
  let current = row;
  let used = 0;
  const done = (answer: UseSpend["answer"]): UseSpend => ({ answer, used, row: current, actors });
  for (let tries = 0; tries < most; tries++) {
    const now = config.clock.now();
    if (current.endedAt !== null) return done("ended");
    if (current.expiresAt.getTime() <= now.getTime()) return done("ended");
    if (step.clean && current.taintedAt !== null) return done("tainted");
    const left = current.unitsLeft;
    const spend = units > 0 && left !== null;
    if (left !== null && left < units) return done("exhausted");
    const mark = step.taint !== null && current.taintedAt === null;
    if (!spend && receipt === null && !mark && step.approved !== true) return done("spent");
    const where: Where<"agentGrant">[] = [
      { field: "id", op: "eq", value: current.id },
      { field: "endedAt", op: "eq", value: null },
      { field: "expiresAt", op: "gt", value: now },
    ];
    const data: Partial<Omit<AgentGrantRow, "id">> = {};
    if (spend) {
      where.push({ field: "unitsLeft", op: "eq", value: left });
      data.unitsLeft = (left ?? 0) - units;
    }
    if (receipt !== null) {
      where.push({ field: "seq", op: "eq", value: current.seq });
      data.seq = current.seq + 1;
    }
    // Ruling P-R6: a step that needs a clean grant writes only while the row is clean. A step
    // that sets the taint writes it only on a clean row, so a rival's first mark stays.
    const taintTerm = step.clean || mark;
    if (taintTerm) where.push({ field: "taintedAt", op: "eq", value: null });
    // An approved write: the taint as read, so a canary trip after the read makes the try lose.
    // Both fields: a trip in the same millisecond as a taint by a use writes the same
    // `taintedAt`, and only `taintedBy` changes. `eq null` matches a null field.
    const seenTerm = step.noCanary === true && !taintTerm;
    if (seenTerm) {
      where.push({ field: "taintedAt", op: "eq", value: current.taintedAt });
      where.push({ field: "taintedBy", op: "eq", value: current.taintedBy });
    }
    if (mark) {
      data.taintedAt = now;
      data.taintedBy = step.taint;
    }
    // An approved use with nothing else to write still checks the end in the store.
    if (Object.keys(data).length === 0) data.updatedAt = now;
    const seen = current;
    const attempt: StepTry = async (s) => {
      const n = await s.update("agentGrant", where, data);
      if (n === 1) {
        if (receipt !== null)
          await insertReceipt(s, seen, seen.seq + 1, actors ?? [], receipt, now);
        return null;
      }
      return { again: await s.findOne("agentGrant", [{ field: "id", op: "eq", value: seen.id }]) };
    };
    if (receipt !== null) actors ??= await actorsOf(config, current);
    used += cost;
    const lost =
      receipt === null ? await attempt(config.storage) : await config.storage.transaction(attempt);
    if (lost === null) {
      if (mark) config.observe.emit({ name: "agents.taint", change: "set" });
      return done("spent");
    }
    const { again } = lost;
    // A gone row keeps `current`: the deny receipt then finds no row ("gone").
    if (again === null) return done("ended");
    current = again;
    if (again.endedAt !== null) return done("ended");
    if (again.expiresAt.getTime() <= now.getTime()) return done("ended");
    if (step.clean && again.taintedAt !== null) return done("tainted");
    // The rule `taint` denied a row as read with the mark, so only a read again can find it.
    if (step.noCanary === true && again.taintedBy === AGENT_CANARY_MARK) return done("tainted");
    // A loss with no change of a `where` term is no rival write, so a new try would lose again.
    if (
      (!spend || again.unitsLeft === left) &&
      (receipt === null || again.seq === seen.seq) &&
      (!taintTerm || again.taintedAt === null) &&
      (!seenTerm ||
        (again.taintedAt?.getTime() === seen.taintedAt?.getTime() &&
          again.taintedBy === seen.taintedBy))
    )
      return done("busy");
  }
  return done("busy");
}
