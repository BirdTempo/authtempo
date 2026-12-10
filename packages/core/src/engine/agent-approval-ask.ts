import type { ResolvedConfig } from "../config.js";
import { limit } from "../limiter/limit.js";
import { newId } from "../primitives/ids.js";
import {
  AGENT_APPROVAL_PREFIX,
  AGENT_APPROVAL_RENOTIFY_SECONDS,
  AGENT_APPROVALS_PENDING_MAX,
  type AgentApprovalRow,
  type AgentGrantRow,
} from "../schema.js";
import { AGENT_APPROVAL_ASKS } from "./agent-approval.js";
import { noticeAllowed, sendApprovalNotice } from "./agent-approval-notice.js";
import { USE_TRY_QUERIES } from "./agent-budget.js";
import { appendOrReport, type ReceiptDraft } from "./agent-receipts.js";

/**
 * The approval of one action at the use check (plan 14c Task 4, contract section 5). The rule
 * `approval` of agent-use.ts finds the live row of the action (`liveApproval`) and asks for a new
 * one (`askApproval`). The rule `budget` uses an approved row one time (`consumeApproval`), as the
 * last step before the spend (ruling A7).
 *
 * The promise "one approval allows exactly one use of exactly one action" is kept here and in
 * the storage adapter, never by a supplier. The bind is the action: the grant, the tool, the
 * hash of `details`, and the summary (`ApprovalAction`). An `approvalId` only names the row that
 * the caller waits for.
 * The one conditional update from `approved` to `used` has one winner (ruling A8).
 */

/**
 * The most append tries of the receipt `wait` of one ask. A start value: Task 12 measures it on
 * D1. The derivation (ruling P-R5, the bound of 49 subrequests of ruling C38): the worst wait is
 * a child grant at the use route with each optional part on. Before the rule `approval`: 10 port
 * calls (the 11 of the comment of `BUDGET_TRIES` less the limiter of the rule `rate`, which runs
 * after this rule), +1 schema check of a cold adapter, +1 `jwks_uri` fetch: 12. The rule reads 2
 * (the live rows, and the row of an `approvalId` that the first read does not hold). The ask
 * sends the limiters `agents-approval:grant` and `agents-approval:user`, the insert, the read of
 * the grant after the insert (ruling A36), the delete of the dead rows of the grant (ruling A40),
 * and `actorsOf`: 6. The notice sends the user read, the port (a `fetch` of the app counts), and
 * the clear: 3. With 1 read: 12 + 1 + 6 + 3 + 3k <= 49 gives k = 9, 49 subrequests. With 2 reads
 * the cap of the use (`floor((USE_TRY_QUERIES - used - WAIT_FIXED_QUERIES) / 3)`) gives 8: 47.
 *
 * Keep: measured on D1 (Miniflare) by Task 4 at 49 subrequests, as derived (2026-12-10 12:38
 * UTC+8, base d6a358f6b with the change of plan 14c Task 4, Apple M5 Max, 18 cores, load 19.71),
 * and again by Task 12 (2026-12-10 13:12 to 13:29 UTC+8 before the landing of this commit, base
 * da4973c0a with the change of plan 14c Task 12, load 7 to 18). Task 12b (ruling A40) adds the
 * delete, and the cap of the use takes it (`WAIT_FIXED_QUERIES`). The pins of adapter-d1
 * agent-receipts-budget.test.ts hold the counts: MEASURED_APPROVAL.wait 47 and waitOneRead 49,
 * measured again 2026-12-10 14:11 UTC+8, base 455235233 with the change of this commit, Apple M5
 * Max, 18 cores, load 7.15.
 */
export const WAIT_RECEIPT_TRIES = 9;

/**
 * The action of one use: an approval binds to these four values. The summary is the text that
 * the person saw on the page and in the notice, so an approval binds to that text too. Null is a
 * value: a use with no summary matches only a row with no summary. So a resource server that
 * gives another summary for the same call gets a new ask, and never the approval that the person
 * gave for the text of another caller.
 */
export interface ApprovalAction {
  grantId: string;
  tool: string;
  detailsHash: string;
  summary: string | null;
}

/** True when `row` is an approval of `action`. */
function ofAction(row: AgentApprovalRow, action: ApprovalAction): boolean {
  return (
    row.grantId === action.grantId &&
    row.tool === action.tool &&
    row.detailsHash === action.detailsHash &&
    row.summary === action.summary
  );
}

/** The order of two rows by `createdAt`, then by `id`: a negative number when `a` is older. */
function age(a: AgentApprovalRow, b: AgentApprovalRow): number {
  const d = a.createdAt.getTime() - b.createdAt.getTime();
  return d !== 0 ? d : a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

/**
 * The live row of `action` and the facts of the ask (rulings A22, A23, P-R1, P-R4).
 *
 * One `findMany` of the rows of the grant where `expiresAt` is after now, by the index
 * `[grantId, expiresAt]`. The `where` has no other term: the asks of ruling A11 (2) in
 * `ttlMinutes` bound the rows, and the same read gives the count of A11 (1). A row past its end
 * stays `pending` (ruling A9), so a term on the state would still scan each old row.
 *
 * From the rows of the action with a state other than `used`, the live row is the first of: a
 * `denied` row; the row that `approvalId` names; the oldest `approved` row; the newest `pending`
 * row. Two asks in a race can make two rows, and a client of MCP revision 2025-11-25 retries
 * with no id. A deny of one row wins over each other row of the action, also the named row: else
 * an agent that raced two asks names the second row after the user denied the first, and the
 * user gets the same action again.
 *
 * One `findOne` by the primary key only when `approvalId` is set and names no row of the read.
 * A named row of another grant or of another action is ignored, as if no id came. `stale`: the
 * named row when it is a row of the action and `used` or at or past `expiresAt`. `pending`: the
 * count of `pending` rows of the read, of each action of the grant. `queries`: the storage calls.
 */
export async function liveApproval(
  config: ResolvedConfig,
  action: ApprovalAction,
  approvalId: string | null,
): Promise<{
  live: AgentApprovalRow | null;
  stale: AgentApprovalRow | null;
  pending: number;
  queries: number;
}> {
  const now = config.clock.now();
  const rows = await config.storage.findMany("agentApproval", [
    { field: "grantId", op: "eq", value: action.grantId },
    { field: "expiresAt", op: "gt", value: now },
  ]);
  let queries = 1;
  let named: AgentApprovalRow | null = null;
  if (approvalId !== null) {
    named = rows.find((r) => r.id === approvalId) ?? null;
    if (named === null) {
      named = await config.storage.findOne("agentApproval", [
        { field: "id", op: "eq", value: approvalId },
      ]);
      queries += 1;
    }
    // Ruling P-R4: an id of the form that names no row of this action is ignored.
    if (named !== null && !ofAction(named, action)) named = null;
  }
  const pending = rows.filter((r) => r.state === "pending").length;
  const stale =
    named !== null && (named.state === "used" || named.expiresAt.getTime() <= now.getTime())
      ? named
      : null;
  const mine = rows.filter((r) => ofAction(r, action) && r.state !== "used");
  const approved = mine.filter((r) => r.state === "approved").sort(age);
  const waiting = mine.filter((r) => r.state === "pending").sort(age);
  const live =
    mine.find((r) => r.state === "denied") ??
    (stale === null ? named : null) ??
    approved[0] ??
    waiting.at(-1) ??
    null;
  return { live, stale, pending, queries };
}

/**
 * A new approval of `action` on the grant `row`, the row as the rule `live` read it, in the order
 * of ruling P-R3 with ruling A32:
 *
 * 1. the count of ruling A11 (1): `wait.pending`, from the read of `liveApproval`. The ask sends
 *    no count read, and a refused ask spends no window of the limiter;
 * 2. the limiter `agents-approval:grant` of ruling A11 (2). A throw goes to the caller;
 * 3. `noticeAllowed`: the limiter `agents-approval:user` of ruling A11 (3), only with a port;
 * 4. the insert: `pending`, the end at the earlier of now plus `ttlMinutes` and the `expiresAt`
 *    of the grant row, and `notifyDueAt` now plus `AGENT_APPROVAL_RENOTIFY_SECONDS`, or null
 *    when `noticeAllowed` refused;
 * 4a. the read of the grant by its id (ruling A36, `grantStands`). A gone or ended grant: the
 *    ask deletes its own row and answers `"ended"`, with no event, no receipt, and no notice;
 * 4b. the delete of the dead rows of the grant (ruling A40, `deleteDead`), only after 4a found
 *    the grant standing, with the time of the insert;
 * 5. the event `agents.approval` `asked`;
 * 6. the receipt `wait` while `agents.receipts` is on, under each record mode, by
 *    `appendOrReport`: a receipt that cannot be written leaves the wait (ruling C33). Its tries:
 *    `min(WAIT_RECEIPT_TRIES, floor((USE_TRY_QUERIES - wait.used - WAIT_FIXED_QUERIES) / 3))`;
 * 7. the notice, when `noticeAllowed` allowed it. It never rejects, and its wait has the bound
 *    of ruling A31.
 *
 * `"bounded"`: past A11 (1) or (2). Then no row and no receipt; the use denies `rate_limited`.
 * Past A11 (3) the row exists, and no notice goes: the tree view shows it (ruling A12).
 * `"ended"`: step 4a found the grant gone or ended, or the end of the approval (step 4) is at or
 * before now because the grant reached its `expiresAt` after the rule `live` (then after step 2,
 * with no insert); the use denies `grant_ended`. That path sends at most `ASK_ENDED_QUERIES`
 * queries in the ask, and the caller counts them in its budget.
 */
export async function askApproval(
  config: ResolvedConfig,
  row: AgentGrantRow,
  action: ApprovalAction,
  wait: { draft: ReceiptDraft; used: number; pending: number },
): Promise<AgentApprovalRow | "bounded" | "ended"> {
  const approval = config.agents?.approval;
  if (!approval) throw new Error("askApproval needs agents.approval");
  if (wait.pending >= AGENT_APPROVALS_PENDING_MAX) return "bounded";
  if (!(await limit(config, "agents-approval:grant", row.id, AGENT_APPROVAL_ASKS)))
    return "bounded";
  const now = config.clock.now();
  // An approval ends no later than its grant: after the grant ends, no person can decide it and
  // no use can run it, so a later end would give the person a false time. The rule `live` read
  // an earlier clock, so the grant can reach its end before this read. An approval that ends at
  // or before now can never be decided, and the delete of the dead rows would remove it after
  // its insert. So the ask answers "ended" with no insert, and the use denies `grant_ended`.
  const end = Math.min(now.getTime() + approval.ttlMinutes * 60_000, row.expiresAt.getTime());
  if (end <= now.getTime()) return "ended";
  const draft: AgentApprovalRow = {
    id: AGENT_APPROVAL_PREFIX + newId(now),
    grantId: row.id,
    userId: row.userId,
    clientId: row.clientId,
    tool: action.tool,
    summary: action.summary,
    detailsHash: action.detailsHash,
    state: "pending",
    expiresAt: new Date(end),
    decidedAt: null,
    notifyDueAt: new Date(now.getTime() + AGENT_APPROVAL_RENOTIFY_SECONDS * 1000),
    createdAt: now,
    updatedAt: now,
  };
  // Ruling A32: a limiter fault keeps the notice owed, so a poll asks the limiter again.
  const notice = await noticeAllowed(config, draft);
  const asked = await config.storage.create(
    "agentApproval",
    notice === "refused" ? { ...draft, notifyDueAt: null } : draft,
  );
  if (!(await grantStands(config, asked))) return "ended";
  await deleteDead(config, row.id, now);
  // A window that no cheap step closes: a delete of the approval rows of the grant (a client
  // delete, for one) that runs after the read of `grantStands` removes this new row. The use
  // still answers `wait` with its id, and the port gets that id. The receipt `wait` then fails
  // with `agents.receipt_failed`, the page of the id shows `gone`, and nothing is allowed.
  config.observe.emit({ name: "agents.approval", change: "asked" });
  if (config.agents?.receipts) {
    const tries = Math.min(
      WAIT_RECEIPT_TRIES,
      Math.floor((USE_TRY_QUERIES - wait.used - WAIT_FIXED_QUERIES) / 3),
    );
    await appendOrReport(config, row, { ...wait.draft, approvalId: asked.id }, { tries });
  }
  if (notice === "allowed") await sendApprovalNotice(config, asked, row);
  return asked;
}

/**
 * The queries of a new ask that the floor rule of the receipt `wait` takes out of
 * `USE_TRY_QUERIES` beside the reads of the rule (`wait.used`): the user read, the port `fetch`,
 * and the clear of the notice (3); the read of the grant (ruling A36) and the delete of the dead
 * rows (ruling A40) (2); and 1 because the ask sends 3 (two limiters and the insert) where the
 * derivation of `USE_TRY_QUERIES` counts 2 (the rate limiter and the deny limiter). So the
 * receipt has 49 - 12 (the head of a wait) - 1 (`actorsOf`) - 3 (two limiters and the insert) -
 * used - 2 (the grant read and the delete) - 3 (the notice) = 28 - used = 34 - used - 6 queries.
 * With 1 read: 9 tries and 49 subrequests; with 2 reads: 8 tries and 47. With 3 in place of 6 the
 * cap gave 9 tries with 2 reads too, and that wait sent 50 with the delete (Task 12b).
 *
 * Measured on D1 (Miniflare), the worst wait with a rival on each try but the last: 2 approval
 * reads 47 subrequests (MEASURED_APPROVAL.wait), 1 approval read 49 (waitOneRead) in adapter-d1
 * agent-receipts-budget.test.ts. Task 12b measured them 2026-12-10 13:53 UTC+8 before the landing
 * of this commit (load 11.80); measured again 2026-12-10 14:11 UTC+8, base 455235233 with the
 * change of this commit, Apple M5 Max, 18 cores, load 7.15.
 */
const WAIT_FIXED_QUERIES = 6;

/**
 * Ruling A40: deletes each approval row of the grant `grantId` whose `expiresAt` is at or before
 * `now`, the time of the insert, in one statement with no transaction, by the index
 * `[grantId, expiresAt]`. The row that the ask just inserted ends after `now` (an ask whose end
 * is at or before `now` inserts no row), so it stays, also when the clock moves past its end
 * before this delete. So one grant holds only the rows of
 * about the last `ttlMinutes` at the ask cap, and each delete of the approvals of a page of
 * grants stays small. A throw does not change the answer, and it emits no event: no event of core
 * fits this fault (`agents.approval_notify_failed` names the notice, and `agents.receipt_failed`
 * a receipt). The dead rows then stay. The next ask of the grant deletes them; with no next ask,
 * the delete of the approvals with the grant rows removes them (the sweep of old grants, the
 * client delete, or the sweep of a deleted user). Each read of live rows skips them by the end.
 */
async function deleteDead(config: ResolvedConfig, grantId: string, now: Date): Promise<void> {
  try {
    await config.storage.delete("agentApproval", [
      { field: "grantId", op: "eq", value: grantId },
      { field: "expiresAt", op: "lte", value: now },
    ]);
  } catch {
    // No event. The dead rows stay until the next ask of the grant, or until the delete of the
    // approvals with the grant rows. The answer of this ask does not change.
  }
}

/**
 * The most queries of an ask that answers `"ended"` (ruling A36): the limiters
 * `agents-approval:grant` and `agents-approval:user`, the insert, the read of the grant, and the
 * delete of the own row. The deny receipt of `grant_ended` that follows takes its tries from the
 * rest of the budget of the use: with them 10 + 2 + 5 + 1 + 1 + 3 x 9 = 46 port calls, 48
 * subrequests on D1. Without them the receipt took 10 tries: 51 subrequests.
 */
export const ASK_ENDED_QUERIES = 5;

/**
 * Ruling A36: true when the grant of `asked`, the row that the ask just inserted, is still there
 * and not ended. A client delete or an end of the grant can run between the read of the rule
 * `live` and the insert. Each delete path ends the grant before it deletes its approval rows, so
 * this read after the insert sees the end. Then the ask deletes its own row by id: else no step
 * removes a row of a gone grant while the user lives. A throw of the read also deletes the row
 * first (a throw of that delete is lost), and then the first throw goes to the caller: the
 * grant can be gone, and no later use reads that row. A throw of the delete after a read that
 * found the grant gone or ended is lost too, so the use still denies `grant_ended`.
 */
async function grantStands(config: ResolvedConfig, asked: AgentApprovalRow): Promise<boolean> {
  const drop = () =>
    config.storage.delete("agentApproval", [{ field: "id", op: "eq", value: asked.id }]);
  let grant: AgentGrantRow | null;
  try {
    grant = await config.storage.findOne("agentGrant", [
      { field: "id", op: "eq", value: asked.grantId },
    ]);
  } catch (e) {
    await drop().catch(() => 0);
    throw e;
  }
  if (grant !== null && grant.endedAt === null) return true;
  // A throw of this delete does not change the deny `grant_ended`: the row then stays `pending`
  // to its end, and its grant is ended or gone, so no decide and no use can take it. The sweep
  // of old grants, or of a deleted user, removes it with the grant rows.
  await drop().catch(() => 0);
  return false;
}

/**
 * Uses the approved row `approval` one time (rulings A7 and A8): one update to `used` where `id`,
 * `state` `approved`, and `expiresAt` after now. Of two uses at one time only one changes the row;
 * the other gets false and denies `approval_expired`. A row at its end also gives false. True
 * emits `agents.approval` `used`. No other code writes `used`.
 */
export async function consumeApproval(
  config: ResolvedConfig,
  approval: AgentApprovalRow,
): Promise<boolean> {
  const now = config.clock.now();
  const n = await config.storage.update(
    "agentApproval",
    [
      { field: "id", op: "eq", value: approval.id },
      { field: "state", op: "eq", value: "approved" },
      { field: "expiresAt", op: "gt", value: now },
    ],
    { state: "used", updatedAt: now },
  );
  if (n !== 1) return false;
  config.observe.emit({ name: "agents.approval", change: "used" });
  return true;
}
