import type { ResolvedConfig } from "../config.js";
import { limit } from "../limiter/limit.js";
import {
  AGENT_CANARY_MARK,
  type AgentGrantRow,
  type CanaryReader,
  type CanaryShape,
  type CanaryTripAction,
} from "../schema.js";
import type { StorageAdapter } from "../storage/port.js";
import { endGrants, taintGrants } from "./agent-grants.js";
import { appendOrReport, type ReceiptDraft, receiptFailed } from "./agent-receipts.js";
import { runAfter } from "./hooks.js";
import { sendNotice } from "./notices.js";

/**
 * The trip of an agent grant (plan 14b, spec 6.6). A canary credential that
 * a reader finds after the real check fails, or a call of a decoy tool at
 * the use check, applies `agents.canary.onTrip` to the grant and each grant
 * below it. This file keeps the promise "a canary trip ends the grant": the
 * end is written before the mark, the receipt, the event, the hook, and the
 * notice, and none of them can undo it (rulings C27 and C45).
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
 *
 * Where the end of the worst trip falls (after ruling C45). When the insert succeeds: the insert
 * at 42, the limiter at 43, the user read at 44, and the notice `fetch` at 45. When the insert
 * fails: its undo at 43, the limiter at 44, the user read at 45, and the notice at 46. So 5
 * subrequests of a hook or an event sink stay free before the notice is lost (4 after a failed
 * insert), and 7 before the insert, so that its undo still fits in 50.
 *
 * D1's own count is lower: one `db.batch()` counts as one query (Cloudflare "D1 limits" page,
 * read 2026-12-09). By that count the worst trips send 36 subrequests. The repository keeps the
 * stricter rule.
 *
 * With no try left the trip stands with no receipt and emits `agents.receipt_failed` (rulings
 * C27 and C33). The rivals of a trip receipt are few: after an `"end"` no spend takes a number,
 * so only deny receipts of other calls race it, and `agents-deny:grant` bounds them.
 * `AGENT_TOOL_TRIPS` (ruling C48) bounds the receipts of the tool trips that changed no row.
 */
export const TRIP_RECEIPT_TRIES = 9;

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
 * grant row (each trip with `"report"`, a `"read-only"` trip of a tainted grant, an `"end"` trip
 * of an ended grant). Such a trip has no mark that bounds it. Inside the cap it writes its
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
 * 2. The action (`endGrants` with the reason `"canary"` and `endedBy` null,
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
 * 3. After the mark: the second run of the action (ruling R18 of plan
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
 *    the next use trips again.
 *
 * A tool trip has no mark (ruling C28). One whose action changed a grant
 * row (in either run) signals with the notice. One whose action changed no
 * row (each trip with `"report"`, a `"read-only"` trip of a tainted grant,
 * an `"end"` trip of an ended grant) passes the limiter `agents-trip:grant`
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
  const tree = { rootId: row.rootId, path: row.path };
  const act = (s: StorageAdapter): Promise<number> =>
    action === "end"
      ? endGrants(s, tree, { reason: "canary", by: null, at: now })
      : action === "read-only"
        ? taintGrants(s, tree, { at: now, by: AGENT_CANARY_MARK })
        : Promise.resolve(0);
  // `rowId`: the canary of a credential trip, else the grant of the decoy call, so that an
  // operator can find the tree (a fault of the second run can leave a child live).
  const tripFailed = (e: unknown) =>
    config.observe.emit({ name: "agents.trip_failed", rowId: canaryId ?? row.id, errorName: e });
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
    return { signal: false, action };
  }
  // Ruling C27: a receipt that cannot be written leaves the trip as it is, and writes the line
  // `agents.receipt_failed`. A storage limit never decides whether a trip ends a grant.
  if (agents.receipts !== null) {
    const draft = tripReceipt(trip, action);
    await alone(
      () => appendOrReport(config, row, draft, { tries: TRIP_RECEIPT_TRIES }),
      (e) => receiptFailed(config, row.id, e),
    );
  }
  await alone(() => emitTripped(config, trip, action), tripFailed);
  await alone(
    () =>
      runAfter(
        config.observe,
        "agents.tripped",
        config.hooks.agents.tripped,
        {
          grantId: row.id,
          rootId: row.rootId,
          userId: row.userId,
          clientId: row.clientId,
          via: trip.via,
          reader: trip.reader,
          action,
          at: now,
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
  if (trip.via === "credential" || changed) await noticeOf(config, row.userId, tripFailed);
  return { signal: true, action };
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
 * `sendNotice` emits `notice.mail_failed`.
 */
async function noticeOf(
  config: ResolvedConfig,
  userId: string,
  failed: (e: unknown) => void,
): Promise<void> {
  if (config.account.notices === null) return;
  const allowed = await alone(
    () => limit(config, "agents-trip:user", userId, AGENT_TRIP_NOTICES),
    failed,
  );
  if (allowed !== true) return;
  const user = await alone(
    () => config.storage.findOne("user", [{ field: "id", op: "eq", value: userId }]),
    failed,
  );
  if (!user) return;
  await alone(
    () =>
      sendNotice(config, { event: "agent_tripped", email: user.email, ip: null, userAgent: null }),
    (e) =>
      config.observe.emit({ name: "notice.mail_failed", event: "agent_tripped", errorName: e }),
  );
}
