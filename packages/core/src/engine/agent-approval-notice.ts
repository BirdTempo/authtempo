import type { ApprovalNotice, ResolvedConfig } from "../config.js";
import { limit } from "../limiter/limit.js";
import {
  AGENT_APPROVAL_RENOTIFY_SECONDS,
  type AgentApprovalRow,
  type AgentGrantRow,
} from "../schema.js";
import { AGENT_APPROVAL_NOTICES, AGENT_APPROVAL_NOTIFY_MS, approvalUrl } from "./agent-approval.js";

/**
 * The notice of an approval (plan 14c, rulings A11 (3), A12, A13, A31, A32, and P-R3). Core
 * sends the notice only through the notify port of the app (`agents.approval.notify`). With no
 * port, core sends nothing: the tree view shows each pending approval (ruling A12).
 *
 * The promise "a notice is sent at least one time" is kept here, not by the port. The ask writes
 * `notifyDueAt` before it calls the port. Only a port that resolves inside
 * `AGENT_APPROVAL_NOTIFY_MS` clears it. A port that throws, or that does not end inside the
 * bound, leaves it set. The next poll of the agent at or after that time takes a lease (one
 * conditional update) and calls the port again. So the port can get one approval two times, and
 * the app keys its send on `approvalId`. A fault here never changes the answer of the use: each
 * fault emits `agents.approval_notify_failed`, and no call rejects.
 */

/**
 * The answer of the limiter `agents-approval:user` for one notice (ruling A32). The ask of the
 * use check writes `notifyDueAt` by it:
 * - `"allowed"`: send now; `notifyDueAt` is the creation time plus the renotify time.
 * - `"refused"`: no port, or past the cap of ruling A11 (3). No send; `notifyDueAt` null.
 * - `"fault"`: the limiter threw. No send now; `notifyDueAt` as for `"allowed"`, so that a poll
 *   asks the limiter again. With null, a limiter fault lost the notice for good.
 */
export type NoticeAnswer = "allowed" | "refused" | "fault";

/** The fault of a port call that did not end inside `AGENT_APPROVAL_NOTIFY_MS` (ruling A31). */
class ApprovalNotifyTimeoutError extends Error {
  override name = "ApprovalNotifyTimeoutError";
}

/** The fault of a call whose row is not an approval of its grant (review M4 of Task 3). */
class ApprovalGrantMismatchError extends Error {
  override name = "ApprovalGrantMismatchError";
}

/** The port of the app, or null while `agents.approval` or its `notify` is off. */
function portOf(config: ResolvedConfig) {
  return config.agents?.approval?.notify ?? null;
}

/**
 * Emits `agents.approval_notify_failed` for the approval `rowId`. A throw of the emit itself has
 * no other place to go, so it stops here: the notice must not change the answer of the use.
 */
function notifyFailed(config: ResolvedConfig, rowId: string, e: unknown): void {
  try {
    config.observe.emit({ name: "agents.approval_notify_failed", rowId, errorName: e });
  } catch {
    // The fault event did not go out. The answer of the use does not change.
  }
}

/**
 * Whether `row` is an approval of `grant`, of the user of `grant`. Else the call is a fault of
 * the caller: without this check a wrong pair sends one person the agent name and the purpose of
 * a grant of another user. The fault event names `row`.
 */
function matches(config: ResolvedConfig, row: AgentApprovalRow, grant: AgentGrantRow): boolean {
  if (row.grantId === grant.id && row.userId === grant.userId) return true;
  notifyFailed(config, row.id, new ApprovalGrantMismatchError());
  return false;
}

/**
 * Whether core may call the port for `row` (rulings A11 (3) and A32). `"refused"` with no
 * storage call and no limiter call while `agents.approval` or its `notify` is null. Else the
 * limiter `agents-approval:user` of the user (`AGENT_APPROVAL_NOTICES`): without it a hijacked
 * agent that asks in a loop sends one notice to a person for each ask. A throw of the limiter is
 * `"fault"`, with the fault event: no send now, and the notice stays owed.
 */
export async function noticeAllowed(
  config: ResolvedConfig,
  row: AgentApprovalRow,
): Promise<NoticeAnswer> {
  if (portOf(config) === null) return "refused";
  try {
    return (await limit(config, "agents-approval:user", row.userId, AGENT_APPROVAL_NOTICES))
      ? "allowed"
      : "refused";
  } catch (e) {
    notifyFailed(config, row.id, e);
    return "fault";
  }
}

/**
 * The clear of the notice of `row`: one update of `notifyDueAt` to null where `id` and
 * `notifyDueAt` equal the values of `row`. When a poll took a lease while this call ran, the
 * value moved, and the clear changes 0 rows: the lease of the poll stays, so the notice of the
 * poll is still owed until its own port call resolves.
 */
async function clearDue(config: ResolvedConfig, row: AgentApprovalRow): Promise<void> {
  try {
    await config.storage.update(
      "agentApproval",
      [
        { field: "id", op: "eq", value: row.id },
        { field: "notifyDueAt", op: "eq", value: row.notifyDueAt },
      ],
      { notifyDueAt: null, updatedAt: config.clock.now() },
    );
  } catch (e) {
    notifyFailed(config, row.id, e);
  }
}

/**
 * One call of the port, with the bound `AGENT_APPROVAL_NOTIFY_MS` (ruling A31), in the form of
 * the sink wait of the observer: a race with a timer, and the timer cleared when the port ends
 * first. Answers null when the port resolved inside the bound, else the fault. The promise of the
 * port has its handlers from the start: a throw after the bound is no unhandled rejection, and a
 * late resolve or throw does nothing. The lease owns the next send.
 */
async function sendBounded(
  send: (notice: ApprovalNotice) => Promise<void>,
  notice: ApprovalNotice,
): Promise<{ fault: unknown } | null> {
  // A port that throws before it gives a promise is a fault of the same kind.
  const sent = new Promise<void>((resolve) => resolve(send(notice))).then(
    () => null,
    (e: unknown) => ({ fault: e }),
  );
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<{ fault: unknown }>((resolve) => {
    timer = setTimeout(
      () => resolve({ fault: new ApprovalNotifyTimeoutError() }),
      AGENT_APPROVAL_NOTIFY_MS,
    );
  });
  try {
    return await Promise.race([sent, late]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Sends the notice of `row`, an approval of the grant `grant`, through the port (rulings A13 and
 * A31). The caller first asks `noticeAllowed`. A `row` that is not an approval of `grant` gets no
 * call and no storage call. One read of the user: a user that the account delete removed gets no
 * notice, and the clear runs. Else the port gets the eleven fields of `ApprovalNotice` (contract
 * section 4), and the clear runs after the port resolves inside `AGENT_APPROVAL_NOTIFY_MS`. A
 * throw of the read, the port, or the clear, and a port past the bound, emit
 * `agents.approval_notify_failed`, and the due value stays for the next poll. The call never
 * rejects, and it ends at most `AGENT_APPROVAL_NOTIFY_MS` after the port call. With no port, it
 * does nothing.
 */
export async function sendApprovalNotice(
  config: ResolvedConfig,
  row: AgentApprovalRow,
  grant: AgentGrantRow,
): Promise<void> {
  const port = portOf(config);
  if (port === null) return;
  if (!matches(config, row, grant)) return;
  let user: { id: string; email: string | null } | null;
  try {
    user = await config.storage.findOne("user", [{ field: "id", op: "eq", value: row.userId }]);
  } catch (e) {
    notifyFailed(config, row.id, e);
    return;
  }
  if (user !== null) {
    const failed = await sendBounded((n) => port.send(n), {
      approvalId: row.id,
      url: approvalUrl(config, row.id),
      user: { id: user.id, email: user.email },
      grantId: grant.id,
      clientId: grant.clientId,
      agentName: grant.agentName,
      purpose: grant.purpose,
      tool: row.tool,
      summary: row.summary,
      expiresAt: row.expiresAt,
    });
    if (failed !== null) {
      // The due value stays: the next poll at or after it sends again.
      notifyFailed(config, row.id, failed.fault);
      return;
    }
  }
  await clearDue(config, row);
}

/**
 * Sends the notice of `row` again on a poll of the agent (ruling A13), when an earlier send threw
 * or did not end. A `row` that is not an approval of `grant` gets no storage call. No storage
 * call unless `row` is `pending`, `expiresAt` is after now, and `notifyDueAt` is set and at or
 * before now. Then the lease: one update of `notifyDueAt` to now plus
 * `AGENT_APPROVAL_RENOTIFY_SECONDS` where `id`, `state` `pending`, and `notifyDueAt` are as read.
 * Of two polls at one time only one changes the row; the other changes 0 rows and returns. A
 * decide between the read and the lease also gives 0 rows. The winner asks `noticeAllowed`
 * (ruling A32): `"allowed"` sends; `"refused"` sends nothing and clears the due time, as the ask
 * does; `"fault"` sends nothing and keeps the due time of the lease, so a later poll asks again.
 * A throw of the lease emits `agents.approval_notify_failed`. The call never rejects.
 */
export async function renoticeApproval(
  config: ResolvedConfig,
  row: AgentApprovalRow,
  grant: AgentGrantRow,
): Promise<void> {
  const now = config.clock.now();
  if (row.state !== "pending") return;
  if (row.expiresAt.getTime() <= now.getTime()) return;
  if (row.notifyDueAt === null || row.notifyDueAt.getTime() > now.getTime()) return;
  if (!matches(config, row, grant)) return;
  const due = new Date(now.getTime() + AGENT_APPROVAL_RENOTIFY_SECONDS * 1000);
  let leased: number;
  try {
    leased = await config.storage.update(
      "agentApproval",
      [
        { field: "id", op: "eq", value: row.id },
        { field: "state", op: "eq", value: "pending" },
        { field: "notifyDueAt", op: "eq", value: row.notifyDueAt },
      ],
      { notifyDueAt: due, updatedAt: now },
    );
  } catch (e) {
    notifyFailed(config, row.id, e);
    return;
  }
  if (leased === 0) return;
  const mine: AgentApprovalRow = { ...row, notifyDueAt: due, updatedAt: now };
  const answer = await noticeAllowed(config, mine);
  if (answer === "refused") await clearDue(config, mine);
  if (answer !== "allowed") return;
  await sendApprovalNotice(config, mine, grant);
}
