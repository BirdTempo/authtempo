import type { MailMessage, ResolvedConfig } from "../config.js";
import { limit } from "../limiter/limit.js";
import { agentText } from "../primitives/text.js";
import {
  AGENT_CANARY_MARK,
  AGENT_SUMMARY_MAX,
  AGENT_TOOL_MAX,
  AGENT_TRIP_RESEND_SECONDS,
  type AgentGrantRow,
  CANARY_READERS,
  CANARY_SHAPES,
  CANARY_TRIP_ACTIONS,
  type CanaryReader,
  type CanaryShape,
  type CanaryTripAction,
  RECEIPT_DECISIONS,
  type TripOwed,
  USE_DENY_REASONS,
  USE_EFFECTS,
  USE_SOURCES,
} from "../schema.js";
import type { StorageAdapter } from "../storage/port.js";
import { APPROVAL_ID_RE } from "./agent-approval.js";
import { endGrants, taintGrants } from "./agent-grants.js";
import { appendOrReport, type ReceiptDraft, receiptFailed } from "./agent-receipts.js";
import { runAfter } from "./hooks.js";
import { sendNotice } from "./notices.js";
import { COUNT_MAX } from "./token-use.js";

/**
 * The trip of an agent grant (plan 14b, spec 6.6). A canary credential that
 * a reader finds after the real check fails, or a call of a decoy tool at
 * the use check, applies `agents.canary.onTrip` to the grant and each grant
 * below it. This file keeps the promise "a canary trip ends the grant": the
 * end is written before the mark, the receipt, the event, the hook, and the
 * notice, and none of them can undo it (rulings C27 and C45).
 *
 * It also keeps the promise "a trip signal is sent at least one time" (plan
 * 14c, ruling A14): a trip writes the owed signal on its grant row before its
 * action and clears it after its last signal step. When the process stops
 * between the two writes, the sweep calls `resendTrip` after the due time.
 */

/**
 * One trip (ruling C29). A credential: the reader that found it, the form of
 * the value, and its canary row; a credential trip with no canary row would
 * have no bound of ruling P-R1, so the type does not allow it. A tool: the
 * use check, and the draft of the use of the decoy tool.
 */
export type Trip =
  | { via: "credential"; reader: CanaryReader; shape: CanaryShape; canaryId: string }
  | { via: "tool"; reader: "use"; use: ReceiptDraft };

/**
 * The receipt of a trip (ruling P-R14). A credential: the tool
 * `AGENT_CANARY_MARK`, and no effect, source, summary, or hash. A tool: the
 * tool, effect, source, summary, and hash of the use. Both: units 0, the
 * decision `"trip"`, and the action as the reason.
 */
function tripReceipt(trip: Trip, action: CanaryTripAction): ReceiptDraft {
  const use = trip.via === "tool" ? trip.use : null;
  return {
    tool: use === null ? AGENT_CANARY_MARK : use.tool,
    effect: use === null ? null : use.effect,
    source: use === null ? null : use.source,
    summary: use === null ? null : use.summary,
    detailsHash: use === null ? null : use.detailsHash,
    units: 0,
    decision: "trip",
    reason: action,
    // A trip uses no approval (plan 14c).
    approvalId: null,
  };
}

/**
 * The most number tries of the receipt of a trip (ruling C41 of plan 14b), fewer than the
 * `RECEIPT_TRIES` (11) of a use. A trip sends its action, the canary mark, the second run of the
 * action, and `actorsOf` before the receipt, and the limiter `agents-trip:user`, the user read,
 * and the notice `fetch` after it. So 11 tries did not fit one Workers Free invocation in the
 * worst trips.
 *
 * The worst trips (adapter-d1/test/agent-receipts-budget.test.ts, MEASURED_TRIP_WORST), with the
 * count rule of the repository (each statement of a batch counts): a credential trip at the
 * token endpoint, introspection, or the use route with a `private_key_jwt` caller by `jwks_uri`,
 * and the decoy tool with `"end"` on a child grant. Each try costs 3: the undo read, the update
 * of `seq`, and the read or the insert. The history, all on D1 (Miniflare), Apple M5 Max, 18
 * cores:
 * - 11 tries: 52 subrequests, the insert at 50 (2026-12-09 17:15 UTC+8, head 16cd88421, load
 *   4.73). The bound is 49, so that the undo of a failed insert fits in 50: so 10 (ruling C41).
 * - 10 tries: 49, the insert at 47 (17:47, head 0d77f6a92 with the change, load 14.21).
 * - Ruling C44 added the limiter, one query before the user read. 10 tries then sent 50, so 9.
 * - 9 tries, at the head of the limiter (measured again 2026-12-09 18:22 UTC+8, head 70bac441a
 *   with the fix round of Task 12, load 13.30): the credential trip sends 47 subrequests, and
 *   the decoy trip 46. A run where each try loses sends the same.
 * - Ruling C45 removed the transaction of the action and the mark. On D1 an update in a
 *   transaction sends 2 statements (the undo read and the update), and an update alone sends 1.
 *   With 9 tries (measured 2026-12-09 19:03 UTC+8, head 7fc445c22 with the change of lane FA of
 *   the final fix wave, load 15.10): the credential trip and the decoy trip each send 45. This
 *   round keeps 9.
 * - Ruling A14 of plan 14c adds two updates of the grant row with no transaction, 1 statement
 *   each: the owed write before the action, and the clear after the notice. Derived by hand by
 *   Task 8 of plan 14c (2026-12-10; the D1 tests could not run before the migration of Task 1):
 *   the worst trips send 47, the insert at 43. So 9 stays. Task 12 measures it.
 * - Measured 2026-12-10 by Task 12 of plan 14c, before the landing of this commit (base
 *   da4973c0a with the change of plan 14c Task 12, Apple M5 Max, 18 cores): each worst trip
 *   sends 47, the insert at 43 (13:09 UTC+8, load 7.80), and 48 when its insert fails at the last
 *   try (13:12 UTC+8, load 7.66). As the hand count. With 10 tries each sends 50 (51 with a
 *   failed insert), past the bound. So 9 stays. D1's own count is 38, as derived below.
 * - 2026-12-10, base 907bdc9f8 with the change of this commit: a trip with `"read-only"` now
 *   sends two updates in each run of its action (it marks a grant that an untrusted read tainted
 *   too), so 2 more. At 9 tries its worst trip measured 49, and 50 with a failed insert: no call
 *   to spare for a hook. So 8. Measured 16:12 UTC+8 on D1 (Miniflare), Apple M5 Max, 18 cores,
 *   load 3.00: the worst trip with `"end"` 44, the insert at 40, 45 with a failed insert; with
 *   `"read-only"` 46, the insert at 42, 47 with a failed insert. The notice `fetch` is then at 43
 *   (`"end"`) and 45 (`"read-only"`), so 7 and 5 calls of a hook or an event sink stay free
 *   before the notice is lost (6 and 4 after a failed insert).
 *
 * Where the end of the worst trip falls at 8 tries (the measure of 2026-12-10 above; adapter-d1
 * agent-receipts-budget.test.ts, MEASURED_TRIP_WORST and MEASURED_TRIP_READ_ONLY). With `"end"`
 * and an insert that succeeds: the insert at 40, the limiter at 41, the user read at 42, the
 * notice `fetch` at 43, and the clear at 44. When the insert fails: its undo at 41, the limiter at
 * 42, the user read at 43, the notice at 44, and the clear at 45. With `"read-only"` each comes 2
 * later. So 6 subrequests of a hook or an event sink stay free before the clear passes 50, and 7
 * before the notice is lost (5 and 6 after a failed insert). With `"read-only"`: 4 and 5 (3 and
 * 4). Before the insert 9 stay free (7 with `"read-only"`), so that its undo still fits in 50. A
 * clear past the limit leaves the owed fields, and the sweep sends the signal again. The values
 * before 2026-12-10, at 9 tries with the updates of ruling A14 (derived): the insert at 43, the
 * notice at 46, and the clear at 47; 4 free before the notice was lost (3 after a failed insert).
 *
 * D1's own count is lower: one `db.batch()` counts as one query (Cloudflare "D1 limits" page,
 * read 2026-12-09). By that count the worst trips at 8 tries send 36 subrequests with `"end"`
 * and 38 with `"read-only"` (the `d1Count` of the pins above). At 9 tries, before 2026-12-10: 36,
 * and 38 with the two updates of ruling A14 (derived). The repository keeps the stricter rule.
 *
 * With no try left the trip stands with no receipt and emits `agents.receipt_failed` (rulings
 * C27 and C33). The rivals of a trip receipt are few: after an `"end"` no spend takes a number,
 * so only deny receipts of other calls race it, and `agents-deny:grant` bounds them.
 * `AGENT_TOOL_TRIPS` (ruling C48) bounds the receipts of the tool trips that changed no row.
 */
export const TRIP_RECEIPT_TRIES = 8;

/**
 * The most number tries of the receipt of a resend (plan 14c, ruling A20, plan ruling P-R8). A
 * start value: Task 12 measures it. The count rule is the one of `TRIP_RECEIPT_TRIES`. The worst
 * resend, a credential trip of a child grant with `"end"` whose last receipt insert fails: the
 * lease 1, the action 1, the mark 1, the second run 1, `actorsOf` 1, the receipt tries 2 x 3 = 6,
 * the undo of the failed insert 1, the limiter `agents-trip:user` 1, the user read 1, the notice
 * `fetch` 1, and the clear 1. That is 16 (review M1 of Task 8; 15 when the insert succeeds). So
 * the sweep step gives each resend 16 subrequests. With the 9 tries of a trip one resend sends
 * 37 and never fits a sweep. The rivals of the receipt of a resend are few: after an `"end"` no
 * spend takes a number. A resend under contention has no receipt, and `agents.receipt_failed`
 * counts it.
 *
 * Keep (plan 14c Task 12, measured 2026-12-10 13:14 UTC+8 on D1 (Miniflare) before the landing
 * of this commit, base da4973c0a with the change of plan 14c Task 12, Apple M5 Max, 18 cores, load
 * 7.33; adapter-d1 agent-sweep-budget.test.ts, MEASURED_RESEND):
 * the worst resend, a lost try and a failed insert, sends 14 storage statements, the limiter,
 * and the notice `fetch`: 16, as derived, and `AGENT_TRIP_RESEND_CALLS` holds it. Each more try
 * adds 3 calls to each resend of a sweep for a rival that only a deny receipt can be.
 *
 * 2026-12-10, base 907bdc9f8 with the change of this commit: 2 to 1. A resend of a `"read-only"`
 * trip runs its action two times, and each run is now two updates (it marks a grant that an
 * untrusted read tainted too). At 2 tries its worst resend sent 18 calls, past the 16 that the
 * sweep keeps for one resend. The worst resend with 1 try, derived from `resendTrip`, a
 * credential trip of a child grant whose one receipt insert fails: the lease 1, the action
 * (`"end"` 1, `"read-only"` 2), the mark 1, the second run (1 or 2), `actorsOf` 1, the receipt
 * try at 3 (the update of `seq` in a transaction, 2 on D1, and the insert), the undo of the
 * failed insert 1, the limiter `agents-trip:user` 1, the user read 1, the notice `fetch` 1, and
 * the clear 1. That is 13 for `"end"` and 15 for `"read-only"`, at or under
 * `AGENT_TRIP_RESEND_CALLS` (16). A lost try (3) costs less than a failed insert (4). Core
 * test agent-trip-signal-sweep.test.ts counts both at the D1 rule; adapter-d1
 * agent-sweep-budget.test.ts measures them (MEASURED_RESEND). A resend whose one try loses to a
 * rival writes no receipt, and `agents.receipt_failed` counts it.
 */
export const RESEND_RECEIPT_TRIES = 1;

/**
 * The wait bound of the hook and of each step of the notice in a resend (ruling A34 (1)). The
 * sweep runs the resends of many grants one after another in one invocation. A hook or a mail
 * port of the app that never settles held the sweep at each run and starved the steps after it.
 * Past the bound the step counts as a fault with its fault event (`hook.after_failed`,
 * `agents.trip_failed`, or `notice.mail_failed`), its late throw stays caught, and the resend
 * goes on to the clear. 10 s is far above a normal hook or mail send. The trip of a reader keeps
 * its wait as in release a2: the caller of that request waits for it.
 *
 * Keep (plan 14c Task 12, 2026-12-10, before the landing of this commit, base da4973c0a with the
 * change of plan 14c Task 12): the bound is on code of the app, so no measurement of core decides
 * it. The core part of a resend is 16 calls of one sweep, and at the default call budget a sweep
 * sends one resend (MEASURED_TRIP_PAGE, measured again 2026-12-10 14:11 UTC+8, base 455235233
 * with the change of this commit, Apple M5 Max, 18 cores, load 7.15), so one sweep waits for at
 * most one hook and one notice of a resend. On Workers a wait for a network call is not CPU time
 * (Workers limits page, read 2026-12-10).
 */
export const AGENT_TRIP_STEP_MS = 10000;

/** A step of a resend did not settle inside `AGENT_TRIP_STEP_MS`. Its name goes to the fault event. */
class TripStepTimeoutError extends Error {
  constructor() {
    super("the step of the resend did not settle in time");
    this.name = "TripStepTimeoutError";
  }
}

/** The owed fields of a grant row are null or of an unknown form (ruling A34 (2)). */
class TripOwedBrokenError extends Error {
  constructor() {
    super("the owed fields of the grant row have an unknown form");
    this.name = "TripOwedBrokenError";
  }
}

/**
 * The window of the limiter family `agents-trip:user`, keyed by the user id (ruling C44 of plan
 * 14b): at most 5 trip mails to one user in one hour. A client with the refresh token of the user
 * can make a grant, call a decoy tool, and so end the grant, in a loop. Without this bound each
 * loop sent one mail, and only the limits of the token route bounded the loop. Past the cap a
 * trip sends no mail. The action, the receipt, the event, and the hook do not change, so the
 * events and the tree view still show each trip. The hook is code of the app and has no bound.
 */
export const AGENT_TRIP_NOTICES = { seconds: 3600, max: 5 };

/**
 * The window of the limiter family `agents-trip:grant`, keyed by the grant id (ruling C48 of plan
 * 14b): at most 60 signals in one minute of the tool trips of one grant whose action changed no
 * grant row (each trip with `"report"`, a `"read-only"` trip of a grant with the canary mark, an
 * `"end"` trip of an ended grant). Such a trip has no mark that bounds it. Inside the cap it writes its
 * receipt and runs the hook, with no mail; past the cap it emits the event only. The deny
 * receipts count on `agents-deny:grant`: when the trips counted there too, a hijacked agent
 * filled that cap with 60 denied writes of its own and then called the decoy tool, and the trip
 * sent no receipt, no hook call, and no mail. So the agent chose when the alert was silent.
 */
export const AGENT_TOOL_TRIPS = { seconds: 60, max: 60 };

/** The event of each trip: also of a trip that does not signal (ruling P-R1). No `shape` for a tool (ruling C22). */
function emitTripped(config: ResolvedConfig, trip: Trip, action: CanaryTripAction): void {
  config.observe.emit({
    name: "agents.canary_tripped",
    via: trip.via,
    reader: trip.reader,
    action,
    ...(trip.via === "credential" ? { shape: trip.shape } : {}),
  });
}

/** The event of one written run of the action that changed rows (final review M3 of plan 14a). */
function emitChanged(config: ResolvedConfig, action: CanaryTripAction, count: number): void {
  if (count === 0) return;
  if (action === "end") config.observe.emit({ name: "agents.end", reason: "canary", count });
  else if (action === "read-only") config.observe.emit({ name: "agents.taint", change: "set" });
}

/**
 * Applies a trip to `row`, the grant row that the reader read, and answers
 * whether it signalled and the action (rulings C27, C45, and P-R1):
 *
 * 1. A credential trip reads its canary row. A row with `trippedAt` set, or
 *    no row, is a repeat: the event only, and no write. So a flood of a
 *    stolen value writes no row and sends no mail.
 * 2. The owed write (plan 14c, ruling A14), for a trip that owes its
 *    signal (`owes`, plan ruling P-R9): one update of the grant row that
 *    sets `tripDueAt` (now plus `AGENT_TRIP_RESEND_SECONDS`) and `tripOwed`
 *    (the facts of the trip and the action that it applies, ruling A21),
 *    where `id` is the row and `tripDueAt` is null. A throw rejects before
 *    the action: nothing changed, and the next use trips again. An update
 *    that changes 0 rows means that another trip owns the fields (ruling
 *    A15): this trip owes nothing and clears nothing, and signals at most
 *    one time, as before plan 14c.
 * 3. The action (`endGrants` with the reason `"canary"` and `endedBy` null,
 *    `taintGrants` with the mark `AGENT_CANARY_MARK`, or nothing for
 *    `"report"`), then the mark of `trippedAt` (where null) of a credential:
 *    the order of ruling P-R10. They are two writes with no transaction
 *    (ruling C45). Each is a conditional update that is safe to run two
 *    times. `agents.end` or `agents.taint` follows the action when it
 *    changed rows. A throw of the action rejects with no mark. A throw of
 *    the mark rejects with the action done: the canary has no mark, so the
 *    next use of the value runs the action again, takes the mark, and
 *    signals. A lost mark (a parallel trip marked the canary first) keeps
 *    the action and answers `signal: false`. On D1 and SQLite a transaction
 *    has no isolation, so an undo of a lost trip could undo an end that the
 *    winner needs (review C1, final review 2 I1).
 * 4. After the mark: the second run of the action (ruling R18 of plan
 *    14a), and `agents.end` or `agents.taint` when it changed rows, also
 *    for a trip that does not signal. For a signal: the receipt
 *    (`appendOrReport`, with `agents.receipts` on), the event
 *    `agents.canary_tripped`, the hook `agents.tripped`, and the notice.
 *    Else the event only. Each of these steps runs alone (ruling C42): a
 *    throw of one step writes its fault event, and the steps after it still
 *    run. A fault of the second run, of the limiter, or of the user read
 *    emits `agents.trip_failed`. A limiter fault counts as past the cap.
 *    The call then answers as with no fault, and it never rejects after the
 *    mark. A throw before the mark rejects, and the canary has no mark, so
 *    the next use trips again. The owed fields stay: the sweep runs the
 *    trip again from the action after the due time (`resendTrip`).
 *    Ruling A33: each signal step runs at least one time. A step that runs
 *    and faults is reported by its fault event and is not run again: the
 *    clear follows. The owed fields guard a stop of the process and a
 *    fault of the storage between the steps, not a fault of a port of the
 *    app.
 * 5. The clear (ruling A14), for the trip that wrote the owed fields: one
 *    update to null and null, where `id` is the row and `tripDueAt` still
 *    has the value that this trip wrote. It runs alone, after the last
 *    step of 4, also for a trip that does not signal. A process that stops
 *    before it leaves the fields, so the sweep signals (it closes ruling
 *    C43). A clear that changes 0 rows means that the sweep took a lease:
 *    the resend then signals again. No transaction joins the owed write,
 *    the action, the mark, and the clear (ruling C45).
 *
 * A tool trip has no mark (ruling C28). One whose action changed a grant
 * row (in either run) signals with the notice. One whose action changed no
 * row (each trip with `"report"`, a `"read-only"` trip of a grant with the
 * canary mark, an `"end"` trip of an ended grant) passes the limiter `agents-trip:grant`
 * of the grant (`AGENT_TOOL_TRIPS`, ruling C48): inside the cap it signals
 * with no notice; past the cap it emits the event only. A credential trip passes no
 * limiter: its mark bounds it. A throw of the hook writes one line and does
 * not change the answer. The notice first passes the limiter
 * `agents-trip:user` of the user (`AGENT_TRIP_NOTICES`, ruling C44): past
 * the cap no mail goes. It then reads the user once; a user that the
 * account delete removed gets no mail (ruling C24), and
 * `account.notices: false` sends none.
 *
 * With `agents.canary` false (or `agents` off), no reader looks a value up,
 * and the use check applies no action (ruling P-R15). A call here then
 * writes nothing, emits nothing, and answers no signal with the action
 * `"report"`, the action that changes no grant.
 */
export async function tripGrant(
  config: ResolvedConfig,
  row: AgentGrantRow,
  trip: Trip,
): Promise<{ signal: boolean; action: CanaryTripAction }> {
  const agents = config.agents;
  if (agents === null || agents.canary === null) return { signal: false, action: "report" };
  const action = agents.canary.onTrip;
  const canaryId = trip.via === "credential" ? trip.canaryId : null;
  if (canaryId !== null) {
    const canary = await config.storage.findOne("agentCanary", [
      { field: "id", op: "eq", value: canaryId },
    ]);
    if (canary === null || canary.trippedAt !== null) {
      emitTripped(config, trip, action);
      return { signal: false, action };
    }
  }
  const now = config.clock.now();
  const act = actOf(row, action, now);
  const tripFailed = tripFailedOf(config, row, canaryId);
  // Ruling A14: the owed write comes before the action, so a stop at any later step leaves a
  // signal for the sweep. `owned` is the `tripDueAt` that this trip wrote, or null: the trip owes
  // nothing (plan ruling P-R9), or another trip owns the fields (ruling A15). A throw rejects
  // before the action, and the canary has no mark, so the next use trips again.
  const owned = owes(row, trip, action)
    ? await oweTrip(config, row, owedOf(trip, action, now), now)
    : null;
  // Ruling C45: the action and the mark are two writes with no transaction, the action first.
  // On D1 and SQLite a transaction gives no isolation, and its undo was the defect: the loser of
  // two trips ended the tree, the winner signalled, a store fault at the loser's mark undid the
  // end, and the grant stayed live with the canary marked and the mail sent. Now a throw of the
  // action rejects with no mark. A throw of the mark rejects with the action done: the canary has
  // no mark, so the next use of the value runs the action again (no row changes), takes the
  // mark, and signals.
  const first = await act(config.storage);
  await alone(() => emitChanged(config, action, first), tripFailed);
  const marked =
    canaryId === null ||
    (await config.storage.update(
      "agentCanary",
      [
        { field: "id", op: "eq", value: canaryId },
        { field: "trippedAt", op: "eq", value: null },
      ],
      { trippedAt: now, updatedAt: now },
    )) === 1;
  // Ruling C42: from here on the action and the mark are done. Each step runs alone, so a throw
  // of one step does not stop the steps after it, and nothing here makes the call reject. A store
  // fault here once lost the hook, the receipt, and the notice for good: the mark was set, so
  // each later use of the value was a repeat that only emits the event.
  // Ruling R18: on Postgres one update does not see a child that commits while it runs. A child
  // that a fault here leaves live stays so until the next end of the tree; the event says so.
  const second =
    action === "report" ? 0 : ((await alone(() => act(config.storage), tripFailed)) ?? 0);
  await alone(() => emitChanged(config, action, second), tripFailed);
  const changed = first + second > 0;
  // Rulings C28 and C48: a tool trip whose action changed no grant row has no mark that bounds
  // it, so it passes the limiter of the tool trips of one grant first. Past the cap: the event
  // only. A fault of the limiter counts as past the cap, so that a store fault cannot unbound the
  // signals.
  const capped =
    trip.via === "tool" &&
    !changed &&
    !(
      (await alone(
        () => limit(config, "agents-trip:grant", row.id, AGENT_TOOL_TRIPS),
        tripFailed,
      )) ?? false
    );
  if (!marked || capped) {
    await alone(() => emitTripped(config, trip, action), tripFailed);
    // A lost mark: a parallel trip marked the canary first, and it signals. Only one trip owns
    // the fields (ruling A15), so the owner clears them here, and the race signals one time.
    if (owned !== null) await clearOwed(config, row.id, owned, tripFailed);
    return { signal: false, action };
  }
  await signalTrip(config, row, trip, action, {
    at: now,
    tries: TRIP_RECEIPT_TRIES,
    notice: trip.via === "credential" || changed,
    failed: tripFailed,
  });
  if (owned !== null) await clearOwed(config, row.id, owned, tripFailed);
  return { signal: true, action };
}

/**
 * Runs an owed trip again for the sweep (plan 14c, ruling A14, contract section 7). `row` is the
 * grant row as the sweep read it, with `tripDueAt` at or before now. The steps:
 *
 * 1. The lease: one update of `tripDueAt` to now plus `AGENT_TRIP_RESEND_SECONDS`, where `id` is
 *    the row and `tripDueAt` is the value as read. 0 rows: another run took the lease, the clear
 *    of the trip came first, or the grant row is gone. The answer is then `"lost"`, with no
 *    other write.
 * 2. The action of `tripOwed.action`, the action that the trip applied, and not the `onTrip` of
 *    the config at the resend (ruling A21): a trip with `"report"` must not end a grant days
 *    later because the config changed.
 * 3. The mark of the canary of a credential trip, where `trippedAt` is null, with the time `at`
 *    of `tripOwed` (ruling A34 (3)): the canary was used at the trip, not at the resend. A mark
 *    that is set does not stop the resend: the trip that set it did not signal.
 * 4. As in `tripGrant`: the second run of the action, the receipt with `RESEND_RECEIPT_TRIES`
 *    tries (ruling A20), the event, the hook with the time `at` of `tripOwed`, and the notice.
 *    Each owed trip gets the notice, also a tool trip (plan ruling P-R13): a trip owes a signal
 *    only when its action could change a row. The hook and each step of the notice have the
 *    wait bound `AGENT_TRIP_STEP_MS` (ruling A34 (1)); past it the step is a fault.
 * 5. The clear, where `tripDueAt` is the value of the lease. The answer is then `"sent"`.
 *
 * A throw of the lease, the action, or the mark rejects, as a throw before the mark of a trip
 * does (ruling C45). The row then keeps the value of the lease, so a later sweep runs the resend
 * again from the action, and the promise "a canary trip ends the grant" holds. The steps after
 * the mark each run alone (ruling C42), and a fault of one of them does not reject.
 *
 * Ruling A33: "at least one time" means that each signal step runs at least one time. A step
 * that runs and faults is reported by its fault event and is not run again: the clear follows.
 * The owed fields guard a stop of the process and a fault of the storage between the steps, not
 * a fault of a port of the app. A resend with `"read-only"` taints the grant again when the user
 * cleared the taint before the signal came: that clear was made without the notice of the trip.
 *
 * A row with `tripDueAt` set and a `tripOwed` that is null or of an unknown form (ruling A34
 * (2)): one update clears both fields, where `tripDueAt` is the value as read, with the event
 * `agents.trip_failed`, and the answer is `"lost"`. Else such a row stays at the front of the
 * read of the sweep step with no end.
 *
 * With `agents` or `agents.canary` off the sweep does not call it (ruling A21). A call then, or
 * with a row that owes nothing, writes nothing and answers `"lost"`.
 */
export async function resendTrip(
  config: ResolvedConfig,
  row: AgentGrantRow,
): Promise<"sent" | "lost"> {
  const agents = config.agents;
  if (agents === null || agents.canary === null || row.tripDueAt === null) return "lost";
  const owed = owedForm(row.tripOwed);
  if (owed === null) {
    const failed = tripFailedOf(config, row, null);
    await alone(
      () =>
        config.storage.update(
          "agentGrant",
          [
            { field: "id", op: "eq", value: row.id },
            { field: "tripDueAt", op: "eq", value: row.tripDueAt },
          ],
          { tripDueAt: null, tripOwed: null },
        ),
      failed,
    );
    await alone(
      () => failed(new TripOwedBrokenError()),
      () => {},
    );
    return "lost";
  }
  const now = config.clock.now();
  const lease = new Date(now.getTime() + AGENT_TRIP_RESEND_SECONDS * 1000);
  const leased = await config.storage.update(
    "agentGrant",
    [
      { field: "id", op: "eq", value: row.id },
      { field: "tripDueAt", op: "eq", value: row.tripDueAt },
    ],
    { tripDueAt: lease },
  );
  if (leased !== 1) return "lost";
  const trip = tripOf(owed);
  const action = owed.action;
  const canaryId = trip.via === "credential" ? trip.canaryId : null;
  const act = actOf(row, action, now);
  const tripFailed = tripFailedOf(config, row, canaryId);
  const first = await act(config.storage);
  await alone(() => emitChanged(config, action, first), tripFailed);
  const at = new Date(owed.at);
  // A mark that is set does not stop the resend: the trip that set it did not signal. The mark
  // has the time of the trip (ruling A34 (3)).
  if (canaryId !== null)
    await config.storage.update(
      "agentCanary",
      [
        { field: "id", op: "eq", value: canaryId },
        { field: "trippedAt", op: "eq", value: null },
      ],
      { trippedAt: at, updatedAt: now },
    );
  const second =
    action === "report" ? 0 : ((await alone(() => act(config.storage), tripFailed)) ?? 0);
  await alone(() => emitChanged(config, action, second), tripFailed);
  await signalTrip(config, row, trip, action, {
    at,
    tries: RESEND_RECEIPT_TRIES,
    notice: true,
    failed: tripFailed,
    bound: AGENT_TRIP_STEP_MS,
  });
  await clearOwed(config, row.id, lease, tripFailed);
  return "sent";
}

/**
 * The action of a trip on the tree of `row`, at `now`: `endGrants` with the reason `"canary"` and
 * `endedBy` null, `taintGrants` with the mark `AGENT_CANARY_MARK`, or nothing for `"report"`.
 * Answers the count of rows that it changed. It is safe to run two times.
 */
function actOf(
  row: AgentGrantRow,
  action: CanaryTripAction,
  now: Date,
): (s: StorageAdapter) => Promise<number> {
  const tree = { rootId: row.rootId, path: row.path };
  return (s) =>
    action === "end"
      ? endGrants(s, tree, { reason: "canary", by: null, at: now })
      : action === "read-only"
        ? taintGrants(s, tree, { at: now, by: AGENT_CANARY_MARK })
        : Promise.resolve(0);
}

/**
 * The fault event `agents.trip_failed` of a trip. `rowId`: the canary of a credential trip, else
 * the grant of the decoy call, so that an operator can find the tree (a fault of the second run
 * can leave a child live).
 */
function tripFailedOf(
  config: ResolvedConfig,
  row: AgentGrantRow,
  canaryId: string | null,
): (e: unknown) => void {
  return (e) =>
    config.observe.emit({ name: "agents.trip_failed", rowId: canaryId ?? row.id, errorName: e });
}

/**
 * Plan ruling P-R9 (ruling A14): whether a trip owes its signal. A credential trip that is not a
 * repeat (the caller read the canary first): its mark ends each later signal. A tool trip whose
 * action can still change `row` as the caller read it: `"end"` on a row with no end, and
 * `"read-only"` on a row with no end whose `taintedBy` is not the canary mark (`taintGrants`
 * skips an ended row, and it writes the mark also over a taint of an untrusted read). Each other
 * tool trip changes no row and keeps ruling C48: at most one signal, under its limiter.
 */
function owes(row: AgentGrantRow, trip: Trip, action: CanaryTripAction): boolean {
  if (trip.via === "credential") return true;
  if (action === "end") return row.endedAt === null;
  if (action === "read-only") return row.endedAt === null && row.taintedBy !== AGENT_CANARY_MARK;
  return false;
}

/**
 * The facts of `trip` at `at` for `tripOwed` (contract section 3.2). Each field of a use draft is
 * copied by its name, so another key of the caller's object never reaches the row.
 */
function owedOf(trip: Trip, action: CanaryTripAction, at: Date): TripOwed {
  if (trip.via === "credential")
    return {
      at: at.toISOString(),
      action,
      via: "credential",
      reader: trip.reader,
      shape: trip.shape,
      canaryId: trip.canaryId,
    };
  const u = trip.use;
  return {
    at: at.toISOString(),
    action,
    via: "tool",
    reader: "use",
    use: {
      tool: u.tool,
      effect: u.effect,
      source: u.source,
      units: u.units,
      detailsHash: u.detailsHash,
      summary: u.summary,
      decision: u.decision,
      reason: u.reason,
      approvalId: u.approvalId,
    },
  };
}

/**
 * `owed` when it has a form that `owedOf` writes, else null (ruling A34 (2)). The product writes
 * both owed fields in one update, so a null or an unknown form comes only from a broken row.
 */
function owedForm(owed: unknown): TripOwed | null {
  if (typeof owed !== "object" || owed === null) return null;
  const o = owed as Record<string, unknown>;
  const text = (v: unknown): v is string => typeof v === "string";
  if (!text(o.at) || Number.isNaN(Date.parse(o.at))) return null;
  if (!(CANARY_TRIP_ACTIONS as readonly unknown[]).includes(o.action)) return null;
  if (o.via === "credential")
    return (CANARY_READERS as readonly unknown[]).includes(o.reader) &&
      (CANARY_SHAPES as readonly unknown[]).includes(o.shape) &&
      text(o.canaryId)
      ? (owed as TripOwed)
      : null;
  if (o.via === "tool" && o.reader === "use")
    return useDraftForm(o.use) ? (owed as TripOwed) : null;
  return null;
}

/** True when `v` is one of `values`. */
const oneOf = (values: readonly unknown[], v: unknown): boolean => values.includes(v);

/**
 * True when `use` has the form of a `ReceiptDraft` of a use: each field with its type and its
 * values, as the use check of agent-use.ts accepts them and `draftOf` writes them. A draft that
 * fails would make the receipt of the resend fail or hold a wrong value, so the row is broken.
 */
function useDraftForm(use: unknown): boolean {
  if (typeof use !== "object" || use === null) return false;
  const u = use as Record<string, unknown>;
  return (
    agentText(u.tool, AGENT_TOOL_MAX) &&
    oneOf(USE_EFFECTS, u.effect) &&
    oneOf(USE_SOURCES, u.source) &&
    typeof u.units === "number" &&
    Number.isSafeInteger(u.units) &&
    u.units >= 0 &&
    u.units <= COUNT_MAX &&
    (u.detailsHash === null ||
      (typeof u.detailsHash === "string" && HASH_RE.test(u.detailsHash))) &&
    (u.summary === null || agentText(u.summary, AGENT_SUMMARY_MAX)) &&
    oneOf(RECEIPT_DECISIONS, u.decision) &&
    (u.reason === null ||
      oneOf(USE_DENY_REASONS, u.reason) ||
      oneOf(CANARY_TRIP_ACTIONS, u.reason)) &&
    (u.approvalId === null ||
      (typeof u.approvalId === "string" && APPROVAL_ID_RE.test(u.approvalId)))
  );
}

/** The form of `detailsHash`: SHA-256 as lower-case hex. */
const HASH_RE = /^[0-9a-f]{64}$/;

/** The trip of the owed facts `owed`, for a resend. */
function tripOf(owed: TripOwed): Trip {
  return owed.via === "credential"
    ? { via: "credential", reader: owed.reader, shape: owed.shape, canaryId: owed.canaryId }
    : { via: "tool", reader: "use", use: owed.use };
}

/**
 * The owed write of ruling A14: one update of the grant row, where `tripDueAt` is null. Answers
 * the `tripDueAt` that it wrote, or null when another trip owns the fields (ruling A15).
 */
async function oweTrip(
  config: ResolvedConfig,
  row: AgentGrantRow,
  owed: TripOwed,
  now: Date,
): Promise<Date | null> {
  const due = new Date(now.getTime() + AGENT_TRIP_RESEND_SECONDS * 1000);
  const n = await config.storage.update(
    "agentGrant",
    [
      { field: "id", op: "eq", value: row.id },
      { field: "tripDueAt", op: "eq", value: null },
    ],
    { tripDueAt: due, tripOwed: owed },
  );
  return n === 1 ? due : null;
}

/**
 * The clear of ruling A14: one update of the grant row to null and null, where `tripDueAt` is
 * `due`, the value that this run wrote. It runs alone: a throw emits `agents.trip_failed` and
 * leaves the fields, so the sweep signals again. 0 rows: the sweep took a lease, and the fields
 * stay for that resend.
 */
async function clearOwed(
  config: ResolvedConfig,
  grantId: string,
  due: Date,
  failed: (e: unknown) => void,
): Promise<void> {
  await alone(
    () =>
      config.storage.update(
        "agentGrant",
        [
          { field: "id", op: "eq", value: grantId },
          { field: "tripDueAt", op: "eq", value: due },
        ],
        { tripDueAt: null, tripOwed: null },
      ),
    failed,
  );
}

/**
 * The signal steps of a trip and of a resend, each alone (ruling C42): the receipt (with
 * `agents.receipts` on), the event `agents.canary_tripped`, the hook `agents.tripped` with the
 * time `opts.at`, and the notice when `opts.notice` is true. Ruling C27: a receipt that cannot be
 * written leaves the trip as it is, and writes the line `agents.receipt_failed`. A storage limit
 * never decides whether a trip ends a grant. `opts.bound`: the wait bound of the hook and of each
 * step of the notice, for a resend only (ruling A34 (1)); a trip of a reader has none.
 */
async function signalTrip(
  config: ResolvedConfig,
  row: AgentGrantRow,
  trip: Trip,
  action: CanaryTripAction,
  opts: { at: Date; tries: number; notice: boolean; failed: (e: unknown) => void; bound?: number },
): Promise<void> {
  if (config.agents?.receipts) {
    const draft = tripReceipt(trip, action);
    await alone(
      () => appendOrReport(config, row, draft, { tries: opts.tries }),
      (e) => receiptFailed(config, row.id, e),
    );
  }
  await alone(() => emitTripped(config, trip, action), opts.failed);
  const hook = config.hooks.agents.tripped;
  // `runAfter` catches a throw of the hook and emits `hook.after_failed`. So the bound goes on the
  // hook itself: past it `runAfter` gets `TripStepTimeoutError`, and a late throw stays caught.
  // In a resend (`opts.bound` set) the sweep runs the hook. The calls of the app's hook are not on
  // the meter of the sweep (`AGENT_TRIP_RESEND_CALLS` counts core's calls only). So a hook with
  // `fetch` calls can take a sweep on Workers Free past its 50 subrequests.
  type TripHook = NonNullable<typeof hook>;
  const tripped =
    hook === undefined || opts.bound === undefined
      ? hook
      : (e: Parameters<TripHook>[0]) => within(() => hook(e), opts.bound);
  await alone(
    () =>
      runAfter(
        config.observe,
        "agents.tripped",
        tripped,
        {
          grantId: row.id,
          rootId: row.rootId,
          userId: row.userId,
          clientId: row.clientId,
          via: trip.via,
          reader: trip.reader,
          action,
          at: opts.at,
        },
        row.id,
      ),
    (e) =>
      config.observe.emit({
        name: "hook.after_failed",
        hook: "agents.tripped",
        rowId: row.id,
        errorName: e,
      }),
  );
  if (opts.notice) await noticeOf(config, row.userId, opts.failed, opts.bound);
}

/**
 * Runs `step` with the wait bound `ms` (ruling A34 (1)); with no bound it waits as long as
 * `step` does. Past the bound it rejects with `TripStepTimeoutError`. A throw of `step` after the
 * bound stays caught, so it makes no unhandled rejection. The timer is cleared in each case.
 */
async function within<T>(step: () => T | Promise<T>, ms: number | undefined): Promise<T> {
  if (ms === undefined) return step();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const run = Promise.resolve().then(step);
  run.catch(() => {});
  const late = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new TripStepTimeoutError()), ms);
  });
  try {
    return await Promise.race([run, late]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Runs one step of a trip after its action (rulings C42 and C45), and answers its value. A throw
 * of `step` goes to `fault`, the fault event of that step, and the answer is `undefined`. A throw
 * of `fault` itself has no other place to go, so it stops here: no step after the mark can make
 * the trip reject.
 */
async function alone<T>(
  step: () => T | Promise<T>,
  fault: (e: unknown) => void,
): Promise<T | undefined> {
  try {
    return await step();
  } catch (e) {
    try {
      fault(e);
    } catch {
      // The fault event did not go out. The trip stands, and the steps after it still run.
    }
    return undefined;
  }
}

/**
 * The notice `agent_tripped`. First the limiter `agents-trip:user` of the user (ruling C44): past
 * its cap, no mail and no user read. Then one read of the user: no user row, no mail (ruling
 * C24). A throw of the limiter or of the read sends no mail and goes to `failed` (ruling C42);
 * `sendNotice` emits `notice.mail_failed`. `bound`: the wait bound of each step in a resend
 * (ruling A34 (1)); the mail port gets it inside `sendNotice`, so that its fault event stays
 * `notice.mail_failed`.
 */
async function noticeOf(
  config: ResolvedConfig,
  userId: string,
  failed: (e: unknown) => void,
  bound?: number,
): Promise<void> {
  if (config.account.notices === null) return;
  const allowed = await alone(
    () => within(() => limit(config, "agents-trip:user", userId, AGENT_TRIP_NOTICES), bound),
    failed,
  );
  if (allowed !== true) return;
  const user = await alone(
    () =>
      within(
        () => config.storage.findOne("user", [{ field: "id", op: "eq", value: userId }]),
        bound,
      ),
    failed,
  );
  if (!user) return;
  const port = config.mail;
  const mailer =
    bound === undefined
      ? config
      : {
          ...config,
          mail: { ...port, send: (m: MailMessage) => within(() => port.send(m), bound) },
        };
  await alone(
    () =>
      sendNotice(mailer, { event: "agent_tripped", email: user.email, ip: null, userAgent: null }),
    (e) =>
      config.observe.emit({ name: "notice.mail_failed", event: "agent_tripped", errorName: e }),
  );
}
