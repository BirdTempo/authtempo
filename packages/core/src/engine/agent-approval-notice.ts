import type { ResolvedConfig } from "../config.js";
import { limit } from "../limiter/limit.js";
import {
  AGENT_APPROVAL_RENOTIFY_SECONDS,
  type AgentApprovalRow,
  type AgentGrantRow,
} from "../schema.js";
import { AGENT_APPROVAL_NOTICES, approvalUrl } from "./agent-approval.js";

/**
 * The notice of an approval (plan 14c, rulings A11 (3), A12, A13, and P-R3). Core sends the
 * notice only through the notify port of the app (`agents.approval.notify`). With no port, core
 * sends nothing: the tree view shows each pending approval (ruling A12).
 *
 * The promise "a notice is sent at least one time" is kept here, not by the port. The ask writes
 * `notifyDueAt` before it calls the port. Only a port that resolves clears it. A port that throws,
 * or a call that does not end, leaves it set. The next poll of the agent at or after that time
 * takes a lease (one conditional update) and calls the port again. So the port can get one
 * approval two times, and the app keys its send on `approvalId`. A fault here never changes the
 * answer of the use: each fault emits `agents.approval_notify_failed`, and no call rejects.
 */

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
 * Whether core may call the port for `row` (ruling A11 (3)). False with no storage call and no
 * limiter call while `agents.approval` or its `notify` is null. Else the limiter
 * `agents-approval:user` of the user (`AGENT_APPROVAL_NOTICES`): without it a hijacked agent
 * that asks in a loop sends one notice to a person for each ask. A throw of the limiter counts as
 * past the cap, so that a store fault cannot unbound the notices, and emits the fault event.
 */
export async function noticeAllowed(
  config: ResolvedConfig,
  row: AgentApprovalRow,
): Promise<boolean> {
  if (portOf(config) === null) return false;
  try {
    return await limit(config, "agents-approval:user", row.userId, AGENT_APPROVAL_NOTICES);
  } catch (e) {
    notifyFailed(config, row.id, e);
    return false;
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
 * Sends the notice of `row`, an approval of the grant `grant`, through the port (ruling A13). The
 * caller first asks `noticeAllowed`. One read of the user: a user that the account delete
 * removed gets no notice, and the clear runs. Else the port gets the eleven fields of
 * `ApprovalNotice` (contract section 4), and the clear runs after the port resolves. A throw of
 * the read, the port, or the clear emits `agents.approval_notify_failed`, and the due value stays
 * for the next poll. The call never rejects. With no port, it does nothing.
 */
export async function sendApprovalNotice(
  config: ResolvedConfig,
  row: AgentApprovalRow,
  grant: AgentGrantRow,
): Promise<void> {
  const port = portOf(config);
  if (port === null) return;
  let user: { id: string; email: string | null } | null;
  try {
    user = await config.storage.findOne("user", [{ field: "id", op: "eq", value: row.userId }]);
  } catch (e) {
    notifyFailed(config, row.id, e);
    return;
  }
  if (user !== null) {
    try {
      await port.send({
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
    } catch (e) {
      // The due value stays: the next poll at or after it sends again.
      notifyFailed(config, row.id, e);
      return;
    }
  }
  await clearDue(config, row);
}

/**
 * Sends the notice of `row` again on a poll of the agent (ruling A13), when an earlier send threw
 * or did not end. No storage call unless `row` is `pending`, `expiresAt` is after now, and
 * `notifyDueAt` is set and at or before now. Then the lease: one update of `notifyDueAt` to now
 * plus `AGENT_APPROVAL_RENOTIFY_SECONDS` where `id`, `state` `pending`, and `notifyDueAt` are as
 * read. Of two polls at one time only one changes the row; the other changes 0 rows and returns.
 * The winner asks `noticeAllowed` and sends. Past the cap of ruling A11 (3) the lease stays, so a
 * poll after it tries again when the window of the user has room. A throw of the lease emits
 * `agents.approval_notify_failed`. The call never rejects.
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
  if (!(await noticeAllowed(config, mine))) return;
  await sendApprovalNotice(config, mine, grant);
}
