import type { ApprovalPresence, ResolvedConfig } from "../config.js";
import { fail, ok, type Result } from "../result.js";
import {
  AGENT_APPROVAL_FRESH_SKEW_SECONDS,
  AGENT_APPROVAL_PREFIX,
  type AgentApprovalRow,
  type AgentGrantRow,
  type SessionRow,
} from "../schema.js";
import { grantLive } from "./agent-grants.js";
import { proveApprovalPasskey } from "./passkeys.js";

/**
 * The approval of one agent action (plan 14c, spec 6.8). A use that needs an
 * approval answers `wait` with the url of the approve page, and the user
 * allows or denies the action there, or the app calls `decideApproval`.
 */

/** The form of an approval id: `aa_` and an id of `newId`, as `GRANT_ID_RE` (oauth-grants.ts). */
export const APPROVAL_ID_RE = new RegExp(`^${AGENT_APPROVAL_PREFIX}[0-9A-HJKMNP-TV-Z]{26}$`);

/** The approve page of the approval `id`: `${baseURL}${basePath}/oauth/approve?id=<id>`. */
export function approvalUrl(
  config: Pick<ResolvedConfig, "baseURL" | "basePath">,
  id: string,
): string {
  return `${config.baseURL}${config.basePath}/oauth/approve?id=${id}`;
}

/**
 * The window of the limiter family `agents-approval:grant`, keyed by the grant id (ruling
 * A11 (2)): at most 6 new approvals of one grant in 10 minutes. A start value: Task 12
 * measures it. Past it a use that needs a new approval denies `rate_limited` and writes no row.
 * Without it a hijacked agent could ask in a loop, and each ask is a row, a receipt, and a
 * notice to a person.
 *
 * Keep (plan 14c Task 12, measured 2026-12-10 13:18 to 13:24 UTC+8 on D1 (Miniflare) before the
 * landing of this commit, base da4973c0a with the change of plan 14c Task 12, Apple M5 Max, 18
 * cores, load 16 to 18; adapter-d1 agent-approval-budget.test.ts and agent-sweep-budget.test.ts):
 * at the cap one grant made 864 rows in a day. The live read then read the 3 live rows only. Past
 * the cap a use sends 14 subrequests and writes no row. A page of 100 old grants deleted 86 400
 * approvals in one statement (243 to 331 ms on Miniflare), and 100 grants of 720 hours would
 * hold 2 592 000. An approved write takes p50 3 ms and p95 5 ms on D1 (Miniflare) and p50 4.12 ms
 * and p95 6.76 ms on Postgres (test-servers.mjs), against 3 and 4 ms and 3.47 and 5.68 ms for a
 * plain write (200 each; 2026-12-10 13:38 to 13:39 UTC+8, the same base, load 10.73 to 9.93; a
 * record only).
 *
 * Ruling A40 (plan 14c Task 12b) bounds those rows: each new ask deletes the rows of its grant
 * that are past their end (`deleteDead` of agent-approval-ask.ts). So with a shared limiter one
 * grant holds at most 2 x `max` - 1 = 11 rows at `ttlMinutes` 10, and a page of 100 old grants
 * deletes at most 1100. Measured again 2026-12-10 14:11 UTC+8 on D1 (Miniflare), base 455235233
 * with the change of this commit, Apple M5 Max, 18 cores, load 7.15 (MEASURED_APPROVAL_ROWS and
 * MEASURED_OLD_PAGE). The default limiter counts for each isolate, so each isolate can add its
 * own window. A larger `max` makes each of these numbers larger in step.
 */
export const AGENT_APPROVAL_ASKS = { seconds: 600, max: 6 };

/**
 * The window of the limiter family `agents-approval:user`, keyed by the user id (ruling
 * A11 (3)): at most 10 calls of the notify port for one user in one hour. A start value: Task
 * 12 measures it. Past it the approval exists, and no notice goes; the tree view shows it.
 *
 * Keep (Task 12, the conditions of `AGENT_APPROVAL_ASKS`): the limiter is one query of an ask
 * and of a renotice (18 subrequests in the worst world with the port call). No count depends on
 * `max`. 10 notices in one hour is the bound of one person's mail, not of a storage limit.
 */
export const AGENT_APPROVAL_NOTICES = { seconds: 3600, max: 10 };

/**
 * The longest wait for one call of the notify port, in milliseconds (ruling A31). The port is
 * code of the app. With no bound, a port that never resolves held the answer of the use check
 * with no end. Past the bound the call counts as a fault: the event
 * `agents.approval_notify_failed`, and `notifyDueAt` stays, so the next poll after the due time
 * sends again. A port slower than 5 s can so get one approval two times; it keys its send on
 * `approvalId`.
 *
 * Keep (plan 14c Task 12, 2026-12-10, before the landing of this commit, base da4973c0a with the
 * change of plan 14c Task 12): the bound is on code of the app, so no measurement of core decides
 * it. An approved write takes p50 3 ms on D1 (Miniflare) with no port (the record of
 * `AGENT_APPROVAL_ASKS`). The bound is above a normal mail or push send, and under the 30 s that
 * `ctx.waitUntil()` can keep a Worker after its response: the Cloudflare page "Context (ctx)"
 * (developers.cloudflare.com/workers/runtime-apis/context/, last modified 2026-11-18, read
 * 2026-12-10 14:12 UTC+8 with curl) says "`waitUntil` has a 30-second time limit after invocation
 * end", shared by each `waitUntil()` call of one request.
 */
export const AGENT_APPROVAL_NOTIFY_MS = 5000;

/** A pending approval that the user can decide, its grant, and the claimed name of its client. */
export interface ApprovalView {
  approval: AgentApprovalRow;
  grant: AgentGrantRow;
  clientName: string | null;
}

/**
 * The proof of presence of an allow (plan 14d contract section 3). Exactly one key.
 *
 * `session`: the session of the request, for `agents.approval.presence` `"fresh"`. Core
 * compares the `userId` and the `freshAt` of the object that the caller gives. It does not
 * read the session row again. The approve route gives the session of its request. An
 * in-process caller is trusted for this object, as it is for `userId` (ruling P6): pass the
 * session that your own session check gave for this request.
 *
 * `passkey`: the JSON of one passkey assertion over the challenge of this approval, for
 * `"passkey"`. Core checks this value in full: the challenge, the flags, the signature, and
 * the counter.
 */
export type ApprovalProof =
  | { session: Pick<SessionRow, "id" | "userId" | "freshAt"> }
  | { passkey: unknown };

/**
 * The input of `decideApproval`: the user of the app's session, the approval, and the
 * decision. A named type: the limiter source rule (no-direct-limiter.test.ts) reads an inline
 * object type with the word allow, before an arrow, as a destructure of the limiter call.
 */
export interface DecideApprovalInput {
  userId: string;
  approvalId: string;
  decision: "allow" | "deny";
  /** The proof of presence of an allow. A deny ignores it. */
  proof?: ApprovalProof;
  /**
   * The IP of the request, for the limiter of a passkey proof (ruling P11). An in-process
   * caller that gives none is not counted.
   */
  ip?: string | null;
}

/** True when `input` has a string `userId` and a string `approvalId`. */
function idsOf(input: unknown): input is { userId: string; approvalId: string } {
  const i = input as { userId?: unknown; approvalId?: unknown } | null | undefined;
  return typeof i?.userId === "string" && typeof i.approvalId === "string";
}

/**
 * The proof of a decide, read one time (review M1). Each later step reads only this value, so
 * no step sees a key that the form check did not see.
 */
type ParsedProof =
  | { kind: "none" }
  | { kind: "session"; userId: string; freshAt: unknown }
  | { kind: "passkey"; response: unknown };

/** True when `value` is an object whose prototype is `Object.prototype` or null. */
function plainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * The parsed `proof`, or null for a proof of another form (plan 14d ruling D-R1). Absent is
 * `none`. Else the proof must be a plain object with exactly one own key, `session` or
 * `passkey`, and that key must be enumerable: a key on the prototype, a hidden key, or a
 * symbol key is another form. Each key is read one time, with `Object.hasOwn`. A `session`
 * must be an object with an own string `userId`; its own `freshAt` is read one time. A
 * `passkey` can hold any value: `proveApprovalPasskey` checks it. A proof of another form is a
 * fault of the caller, in each mode and for each decision.
 */
function parsedProof(proof: unknown): ParsedProof | null {
  if (proof === undefined) return { kind: "none" };
  if (!plainObject(proof)) return null;
  const keys = Reflect.ownKeys(proof);
  if (keys.length !== 1 || Object.keys(proof).length !== 1) return null;
  if (Object.hasOwn(proof, "passkey")) return { kind: "passkey", response: proof.passkey };
  if (!Object.hasOwn(proof, "session")) return null;
  const session: unknown = proof.session;
  if (typeof session !== "object" || session === null) return null;
  const userId: unknown = Object.hasOwn(session, "userId")
    ? (session as { userId: unknown }).userId
    : undefined;
  if (typeof userId !== "string") return null;
  const freshAt: unknown = Object.hasOwn(session, "freshAt")
    ? (session as { freshAt: unknown }).freshAt
    : null;
  return { kind: "session", userId, freshAt };
}

/**
 * The end of the fresh window of a session for an allow in mode `"fresh"` (plan 14d contract
 * section 3, ruling P17), or null when the session is not fresh now. The one rule of the window:
 * `decidedApproval` refuses an allow when it is null, and the approve page shows the Allow
 * button and this end only when it is not null.
 *
 * Fresh: `freshAt` is a Date, less than `presenceMinutes` minutes before `now`, and at most
 * `AGENT_APPROVAL_FRESH_SKEW_SECONDS` after `now` (the clock of another server of the app can
 * stand ahead). The end is `freshAt` plus `presenceMinutes`.
 */
export function presenceFreshUntil(
  config: ResolvedConfig,
  freshAt: Date | null,
  now: Date,
): Date | null {
  if (!(freshAt instanceof Date)) return null;
  const windowMs = (config.agents?.approval?.presenceMinutes ?? 0) * 60_000;
  const age = now.getTime() - freshAt.getTime();
  const fresh = age >= -AGENT_APPROVAL_FRESH_SKEW_SECONDS * 1000 && age < windowMs;
  return fresh ? new Date(freshAt.getTime() + windowMs) : null;
}

/**
 * The check of the proof of presence of an allow, by `agents.approval.presence` (plan 14d
 * contract section 3, step 3). Null when the allow can count. It reads only `proof`, the value
 * of `parsedProof`.
 *
 * - `"none"`: no check. A given proof is ignored.
 * - `"fresh"`: the `session` form, of the user of the decide, with a `freshAt` that
 *   `presenceFreshUntil` calls fresh (ruling P17). Else `session_not_fresh`.
 * - `"passkey"`: the `passkey` form, else `approval_presence_required`. Then
 *   `proveApprovalPasskey`. Each of its failures, also `rate_limited`, is
 *   `approval_presence_failed`.
 * - Any other value: `approval_presence_required` (review M2). The check fails closed.
 */
async function presenceRefusal(
  config: ResolvedConfig,
  mode: ApprovalPresence,
  proof: ParsedProof,
  input: DecideApprovalInput,
): Promise<Result<never> | null> {
  switch (mode) {
    case "none":
      return null;
    case "fresh": {
      const freshAt =
        proof.kind === "session" && proof.userId === input.userId ? proof.freshAt : null;
      const until = presenceFreshUntil(
        config,
        freshAt instanceof Date ? freshAt : null,
        config.clock.now(),
      );
      return until !== null ? null : fail("session_not_fresh");
    }
    case "passkey": {
      if (proof.kind !== "passkey") return fail("approval_presence_required");
      const proved = await proveApprovalPasskey(config, {
        userId: input.userId,
        approvalId: input.approvalId,
        response: proof.response,
        ip: input.ip ?? null,
      });
      return proved.ok ? null : fail("approval_presence_failed");
    }
    default:
      return unknownMode(mode);
  }
}

/**
 * The answer for a mode that `presenceRefusal` does not name: a mutation of the resolved
 * config, or a later member of `ApprovalPresence`. The type `never` makes a new member a
 * compile error here; at run time the allow fails closed.
 */
function unknownMode(_mode: never): Result<never> {
  return fail("approval_presence_required");
}

/**
 * The approval `approvalId` and its grant, while the user `userId` can decide it; else null.
 * An id of another form reads nothing: no row can hold it. Else one read by id. An unknown
 * row, a row of another user, a row that is not `pending`, and a row at or past `expiresAt`
 * (ruling A9) stop after that read, so a row of another user costs the calls of an unknown
 * id. Else one read of the grant: a gone grant, and a grant that is not live (`grantLive`),
 * give null too. All these cases are one failure (contract section 6).
 */
async function decidable(
  config: ResolvedConfig,
  input: { userId: string; approvalId: string },
): Promise<{ approval: AgentApprovalRow; grant: AgentGrantRow } | null> {
  if (!APPROVAL_ID_RE.test(input.approvalId)) return null;
  const approval = await config.storage.findOne("agentApproval", [
    { field: "id", op: "eq", value: input.approvalId },
  ]);
  const now = config.clock.now();
  if (
    approval === null ||
    approval.userId !== input.userId ||
    approval.state !== "pending" ||
    approval.expiresAt.getTime() <= now.getTime()
  )
    return null;
  const grant = await config.storage.findOne("agentGrant", [
    { field: "id", op: "eq", value: approval.grantId },
  ]);
  if (grant === null || grant.userId !== input.userId || !grantLive(grant, now)) return null;
  return { approval, grant };
}

/**
 * The decision of the user on one pending approval (plan 14c Task 5, contract sections 3.1
 * and 6). `"allow"` changes the row to `approved`, `"deny"` to `denied`. The answer is the
 * new state. `auth.api.oauth.decideApproval` calls it. The rules below are those of
 * `decidedApproval`, which holds the one update; the approve page calls it for the end time.
 *
 * A user id or an approval id that is not a string, or a decision other than `"allow"` and
 * `"deny"`, or a `proof` of another form (plan 14d ruling D-R1), is a fault of the caller:
 * `invalid_body`, with no read. Each case of `decidable` answers `not_found`. Then, for an
 * allow only, the proof of presence of `agents.approval.presence` (plan 14d contract section
 * 3, `presenceRefusal`): a refusal leaves the row `pending`. A deny needs no proof. A refused
 * passkey proof has spent its challenge row when the row was found. Else one update to the
 * state, with `decidedAt` and `updatedAt` now,
 * where `id`, `userId`, `state` `pending`, and `expiresAt` after now. So of two decides at
 * one time only one changes the row, and a decide that reaches the update at `expiresAt`
 * changes nothing. Zero rows answers `not_found`; a proof spent before it stays spent (ruling
 * P5). A changed row emits `agents.approval` with `approved` or `denied` and the mode as
 * `presence`.
 *
 * No transaction joins the read of the grant and the update (rulings C45 and A27). So an end
 * of the grant between them can leave an `approved` row on an ended grant. No use consumes
 * it: each use reads the grant first (the rule `live`), and the spend of an approved use
 * writes the grant only where `endedAt` is null and `expiresAt` is after now (Task 4).
 *
 * It applies no session rule. The in-process caller checks its own session first.
 */
export async function decideApproval(
  config: ResolvedConfig,
  input: DecideApprovalInput,
): Promise<Result<{ state: "approved" | "denied" }>> {
  const r = await decidedApproval(config, input);
  return r.ok ? ok({ state: r.value.state }) : r;
}

/**
 * `decideApproval`, with the end of the approval as the row holds it (the read of
 * `decidable`; the update does not change it). The approve page shows that end on its `done`
 * step: the time to which an allow can run and a deny holds.
 */
export async function decidedApproval(
  config: ResolvedConfig,
  input: DecideApprovalInput,
): Promise<Result<{ state: "approved" | "denied"; expiresAt: Date }>> {
  if (!idsOf(input) || (input.decision !== "allow" && input.decision !== "deny"))
    return fail("invalid_body");
  const proof = parsedProof(input.proof);
  if (proof === null) return fail("invalid_body");
  const found = await decidable(config, input);
  if (found === null) return fail("not_found");
  // After `decidable` (ruling P5): no answer for an id that the user cannot decide depends on
  // the proof, and no challenge is spent for it. A deny needs no proof (ruling P2).
  const presence = config.agents?.approval?.presence ?? "none";
  if (input.decision === "allow") {
    const refused = await presenceRefusal(config, presence, proof, input);
    if (refused !== null) return refused;
  }
  const state = input.decision === "allow" ? "approved" : "denied";
  // A new read of the clock: the time of the write, so a decide held past the end changes nothing.
  const now = config.clock.now();
  const n = await config.storage.update(
    "agentApproval",
    [
      { field: "id", op: "eq", value: input.approvalId },
      { field: "userId", op: "eq", value: input.userId },
      { field: "state", op: "eq", value: "pending" },
      { field: "expiresAt", op: "gt", value: now },
    ],
    { state, decidedAt: now, updatedAt: now },
  );
  if (n === 0) return fail("not_found");
  config.observe.emit({ name: "agents.approval", change: state, presence });
  return ok({ state, expiresAt: found.approval.expiresAt });
}

/**
 * The facts of one pending approval for the approve page (plan 14c Task 5): the row, its
 * grant, and the claimed name of the client that holds the grant (null when no client row
 * has the id). The reads and the refusals of `decideApproval`, then one read of the client by
 * the grant's `clientId`. It writes nothing. Each refusal answers `not_found`.
 */
export async function approvalView(
  config: ResolvedConfig,
  input: { userId: string; approvalId: string },
): Promise<Result<ApprovalView>> {
  if (!idsOf(input)) return fail("invalid_body");
  const found = await decidable(config, input);
  if (found === null) return fail("not_found");
  const client = await config.storage.findOne("oauthClient", [
    { field: "id", op: "eq", value: found.grant.clientId },
  ]);
  return ok({ ...found, clientName: client?.name ?? null });
}
