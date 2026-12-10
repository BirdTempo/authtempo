import type { ResolvedConfig } from "../config.js";
import { limit } from "../limiter/limit.js";
import { detailsHashOf } from "../primitives/canonical-json.js";
import { agentText } from "../primitives/text.js";
import { fail, ok, type Result } from "../result.js";
import {
  AGENT_APPROVAL_INTERVAL_SECONDS,
  AGENT_CANARY_MARK,
  AGENT_DETAILS_MAX_BYTES,
  AGENT_SUMMARY_MAX,
  AGENT_TOOL_MAX,
  type AgentApprovalRow,
  type AgentGrantRow,
  type ReceiptDecision,
  USE_APPROVALS,
  USE_EFFECTS,
  USE_SOURCES,
  type UseApproval,
  type UseDenyReason,
  type UseEffect,
  type UseSource,
} from "../schema.js";
import { APPROVAL_ID_RE, approvalUrl } from "./agent-approval.js";
import {
  ASK_ENDED_QUERIES,
  askApproval,
  consumeApproval,
  liveApproval,
} from "./agent-approval-ask.js";
import { renoticeApproval } from "./agent-approval-notice.js";
import {
  RECEIPT_TRIES,
  RECEIPT_TRY_QUERIES,
  type SpendStep,
  spendOfUse,
  USE_TRY_QUERIES,
  type UseSpend,
} from "./agent-budget.js";
import { canaryOf } from "./agent-canary.js";
import { grantLive } from "./agent-grants.js";
import {
  AGENT_DENY_RECEIPTS,
  appendOrReport,
  ReceiptBusyError,
  type ReceiptDraft,
  receiptFailed,
} from "./agent-receipts.js";
import { tripGrant } from "./agent-trip.js";
import { visibleResources } from "./oauth-introspect.js";
import { oauthOf } from "./oauth-result.js";
import { resolveAccessTokenWhy } from "./oauth-token.js";
import { COUNT_MAX } from "./token-use.js";
import type { Caller } from "./tokens.js";

/**
 * The use check of an agent grant (plan 14a Task 9). A resource asks core
 * at each tool call, and one answer decides the call. In process the app
 * calls `auth.api.agents.use` with the caller of `auth.caller` (ruling R12).
 * Over HTTP a resource server posts the token to `POST /oauth/agents/use`.
 *
 * Promise (2) of the plan lives here and in agent-budget.ts: a budget
 * refuses at zero. The count of units is in core's storage, and the update
 * of `spendUnits` keeps it. The count of uses of `perMinute` is in the
 * limiter (ruling R16). The default limiter counts for each isolate, so that
 * cap is exact only with a shared limiter.
 */

export type { UseDenyReason };

/**
 * The rules of one use, in this order. The first rule that denies decides,
 * and no later rule runs. So a rate deny moves no unit, takes no receipt
 * number, and sets no taint (ruling C5 of plan 14b). Plan 14b adds `canary`
 * and `taint` after `live`; plan 14c adds `approval` before `rate` (ruling
 * A7): it finds the approval, and the rule `budget` uses it, so a rate deny
 * leaves the approval for the next try. A new rule is one entry here and one
 * entry of `USE_RULES`.
 */
export const USE_RULE_ORDER = ["live", "canary", "taint", "approval", "rate", "budget"] as const;
export type UseRule = (typeof USE_RULE_ORDER)[number];

/**
 * The answer of one use. THE SEAM RULE (ruling T12-R2 of plan 14a, for
 * plans 14b and 14c): no key of an allow answer narrows the allow. A new
 * condition is a new decision value. `@authtempo/verify` ignores an extra
 * key and reads an unknown decision as a deny, so a resource server can run
 * an older verifier than core. The test "seam T12-R2" of
 * `test/agent-use.test.ts` pins the key set of each answer.
 *
 * Plan 14c (contract section 5): an allow that used an approval carries
 * `approval_id`, which does not narrow the allow. A `wait` waits for the
 * user's approval at `approval_url`: the agent asks again after `interval`
 * seconds, and the approval ends in `expires_in` whole seconds, at least 1.
 */
export type UseAnswer =
  | { decision: "allow"; approval_id?: string }
  | { decision: "deny"; reason: UseDenyReason }
  | {
      decision: "wait";
      approval_id: string;
      approval_url: string;
      interval: number;
      expires_in: number;
    };

/**
 * One tool call. `units` is a whole number from 0 to 2147483647, default 1.
 * Plan 14b adds the last four fields (contract section 5). A wrong field is
 * a wrong input, as a wrong `units` is.
 */
export interface UseInput {
  tool: string;
  effect: UseEffect;
  units?: number;
  /**
   * Where the content of the call comes from. Default `"trusted"` (spec 6.7).
   * With `agents.taint` on, an allowed use with `"untrusted"` taints a clean
   * grant, and a tainted grant denies each write with `grant_tainted`.
   */
  source?: UseSource;
  /**
   * A short text for the receipt: 1 to `AGENT_SUMMARY_MAX` (200) UTF-16 code units, the text rule
   * of `purpose`. It is part of the action of an approval: a use with another summary, or with
   * none, does not use the approval of this one. So give the same text for the same arguments.
   */
  summary?: string;
  /**
   * The arguments of the call: a JSON value whose canonical JSON (RFC 8785)
   * has at most `AGENT_DETAILS_MAX_BYTES` UTF-8 bytes. Core stores the
   * SHA-256 hex of that text only.
   */
  details?: unknown;
  /** Marks a call of a decoy tool (ruling C7). The use answers deny `canary`. */
  canary?: true;
  /**
   * Plan 14c (contract section 5). Absent: an approval only for a write on
   * a tainted grant. `"always"`: each use waits for an approval. `"never"`:
   * no approval, and a write on a tainted grant denies `grant_tainted`.
   */
  approval?: UseApproval;
  /** The approval that the caller waits for, from an earlier `wait` (ruling A3). */
  approvalId?: string;
}

/** A use with each field checked, `units` and `source` set, and the hash of `details`. */
interface CheckedUse {
  tool: string;
  effect: UseEffect;
  units: number;
  source: UseSource;
  /** Null: no summary. */
  summary: string | null;
  /** The SHA-256 hex of the canonical JSON of `details`. Null: no `details`. */
  detailsHash: string | null;
  canary: boolean;
  /** Null: no `approval` field (plan 14c). */
  approval: UseApproval | null;
  /** Null: no `approvalId`. Else of the form `APPROVAL_ID_RE` (ruling P-R4). */
  approvalId: string | null;
}

/** The window length of the `perMinute` cap of a grant: one minute (ruling R16). */
export const AGENT_RATE_SECONDS = 60;
// The start numbers are those of the introspection limits (plan 14a contract). The route
// counts the IP before the client auth, so a failed auth counts too, and the client after it.
//
// The final numbers (plan 14a Task 15): no change, and this is why. Measured on D1 on
// 2026-11-28 by adapter-d1/test/agent-grants-budget.test.ts, with the D1 limiter:
// - one use of a grant with units sends 9 queries and reads 11 rows;
// - one introspection of a plain token sends 8 queries;
// - one failed client auth at the use route sends 3 queries.
// A resource server asks the use check in place of introspection for an agent token. So the
// window of introspection keeps the load of one resource server about the same. 600 uses in
// one minute from one resource server send 5400 queries and read 6600 rows. 600 failed auths
// in one minute from one IP send 1800 queries. A lower number refuses a resource server that
// introspection serves today. A higher number lets one client load one database more.
export const AGENT_USE_PER_IP = { seconds: 60, max: 600 };
export const AGENT_USE_PER_CLIENT = { seconds: 60, max: 600 };

/**
 * The state of one run of the rules. `spend`: the spend of the rule `budget`, once it ran
 * (ruling C38). Plan 14c: `approval`, the approved row that the rule `approval` found and the
 * rule `budget` uses; `wait`, the pending row of a `wait` answer; `approvalId`, the id that each
 * receipt of the use carries; `used`, the queries of the rules `approval` and `budget` before the
 * spend, from the one budget `USE_TRY_QUERIES` (ruling P-R5).
 */
interface UseRun {
  spend: UseSpend | null;
  approval: AgentApprovalRow | null;
  wait: AgentApprovalRow | null;
  approvalId: string | null;
  used: number;
}

type UseRuleCheck = (
  config: ResolvedConfig,
  row: AgentGrantRow,
  use: CheckedUse,
  run: UseRun,
) => Promise<UseDenyReason | null>;

/**
 * The deny of each answer of the spend. `"busy"` is no empty budget, so it is
 * `rate_limited` (ruling R22). `"tainted"`: the grant became tainted after the
 * read, and the use is a write (ruling P-R6).
 */
const SPEND_DENY: Readonly<Record<UseSpend["answer"], UseDenyReason | null>> = {
  spent: null,
  exhausted: "budget_exhausted",
  ended: "grant_ended",
  tainted: "grant_tainted",
  busy: "rate_limited",
};

/** The receipt fields of `use`, with the decision, the reason, and the units of the receipt. */
function draftOf(
  use: CheckedUse,
  decision: ReceiptDecision,
  reason: ReceiptDraft["reason"],
  units: number,
  approvalId: string | null = null,
): ReceiptDraft {
  return {
    tool: use.tool,
    effect: use.effect,
    source: use.source,
    units,
    detailsHash: use.detailsHash,
    summary: use.summary,
    decision,
    reason,
    approvalId,
  };
}

/** True while `agents.taint` is on: the rule `taint` runs, and an untrusted use taints. */
const taintOn = (config: ResolvedConfig): boolean => config.agents?.taint === true;

/**
 * True when the use needs an approval (contract section 5): `agents.approval` is on, the use has
 * `details`, and `approval` is `"always"`, or the use is a write on a tainted grant while
 * `agents.taint` is on and `approval` is not `"never"`. No `details`, no approval (ruling A4).
 *
 * A write on a grant that a canary trip tainted (`taintedBy` is `AGENT_CANARY_MARK`, also on a
 * child that copied the mark) never needs an approval, also with `"always"`: the rule `taint`
 * denies it with `grant_tainted`. A trip is a sign that an attacker can hold the agent or its
 * credential. An approval would then ask the user to pass the attacker's writes one by one. Only
 * the clear of the taint by the user opens the writes again.
 */
function needsApproval(config: ResolvedConfig, row: AgentGrantRow, use: CheckedUse): boolean {
  if (!config.agents?.approval || use.detailsHash === null) return false;
  if (use.effect === "write" && taintOn(config) && row.taintedBy === AGENT_CANARY_MARK)
    return false;
  if (use.approval === "always") return true;
  return (
    use.approval !== "never" && taintOn(config) && use.effect === "write" && row.taintedAt !== null
  );
}

/**
 * The step of the spend of one use (ruling C6). `receipt`: the receipt of
 * the allow, for each use under `"all"` and for a write under `"writes"`.
 * `taint`: the tool, for an untrusted use of a clean row while the taint is
 * on. `clean`: a write while the taint is on, so a taint after the read
 * denies it.
 *
 * Plan 14c: a use that holds an approved row has a receipt under each record
 * mode, with the id (ruling A24), and no clean check: the approved write runs
 * on a grant that an untrusted read tainted, and the grant stays tainted
 * (spec 6.7 item 4). Its step has `approved`, so the spend always checks the
 * end in the store. An approved write while the taint is on also has
 * `noCanary`: a canary trip after the read denies it with `grant_tainted`.
 */
function stepOf(
  config: ResolvedConfig,
  row: AgentGrantRow,
  use: CheckedUse,
  run: UseRun,
): SpendStep {
  const receipts = config.agents?.receipts ?? null;
  const approved = run.approval !== null;
  const recorded =
    receipts !== null && (receipts.record === "all" || use.effect === "write" || approved);
  const taint = taintOn(config);
  return {
    receipt: recorded ? draftOf(use, "allow", null, use.units, run.approvalId) : null,
    taint: taint && use.source === "untrusted" && row.taintedAt === null ? use.tool : null,
    clean: taint && use.effect === "write" && !approved,
    ...(approved ? { approved: true as const } : {}),
    ...(approved && taint && use.effect === "write" ? { noCanary: true as const } : {}),
  };
}

/**
 * The rule `approval` (contract section 5, rulings A3, A10, A23, P-R1). It
 * returns null and changes nothing for a use that needs no approval: no
 * storage call. Else one read of the live rows (`liveApproval`), and then:
 * a named row of the action that is used or past its end denies
 * `approval_expired`; a `denied` live row denies `approval_denied` and asks
 * nothing (ruling A10); an `approved` live row passes to the rules `rate`
 * and `budget`, which use it; a `pending` live row answers `wait` with its
 * id, and its notice goes again by the lease (ruling A13); no live row asks
 * for a new one (`askApproval`), or denies `rate_limited` past a bound of
 * ruling A11. A `wait` sets `run.wait` and returns null. A use whose units
 * are above the units left of the row as read denies `budget_exhausted`
 * first (ruling A38). An ask whose grant ended after the rule `live` denies
 * `grant_ended` (ruling A36).
 */
async function approvalRule(
  config: ResolvedConfig,
  row: AgentGrantRow,
  use: CheckedUse,
  run: UseRun,
): Promise<UseDenyReason | null> {
  if (!needsApproval(config, row, use) || use.detailsHash === null) return null;
  // Ruling A38: a use that the budget refuses by the row as read never asks the user and never
  // uses an approval, with no query. A budget never grows, so such an approval could never run.
  if (row.unitsLeft !== null && row.unitsLeft < use.units) return "budget_exhausted";
  const action = {
    grantId: row.id,
    tool: use.tool,
    detailsHash: use.detailsHash,
    summary: use.summary,
  };
  const found = await liveApproval(config, action, use.approvalId);
  run.used = found.queries;
  if (found.stale !== null) {
    run.approvalId = found.stale.id;
    return "approval_expired";
  }
  const live = found.live;
  if (live !== null) run.approvalId = live.id;
  if (live?.state === "denied") return "approval_denied";
  if (live?.state === "approved") {
    run.approval = live;
    return null;
  }
  if (live?.state === "pending") {
    // Hand-off 5 of Task 3: the row comes from the read by the grant, so it is of this grant.
    await renoticeApproval(config, live, row);
    run.wait = live;
    return null;
  }
  const asked = await askApproval(config, row, action, {
    draft: draftOf(use, "wait", null, 0),
    used: run.used,
    pending: found.pending,
  });
  if (asked === "bounded") return "rate_limited";
  if (asked === "ended") {
    // Ruling A36: the grant ended in a race with the ask. The deny receipt gets the rest of the
    // budget after the queries of the ask.
    run.used += ASK_ENDED_QUERIES;
    return "grant_ended";
  }
  run.approvalId = asked.id;
  run.wait = asked;
  return null;
}

/** Each rule of `USE_RULE_ORDER`. The type needs one entry for each name of the order. */
const USE_RULES: { readonly [R in UseRule]: UseRuleCheck } = {
  live: async (config, row) => (grantLive(row, config.clock.now()) ? null : "grant_ended"),
  // Ruling C7: a decoy tool has no real function, so each mode denies, also "report". With
  // `agents.canary` false no action runs (ruling P-R15). Else `tripGrant` applies `onTrip`, and
  // it writes the trip receipt and bounds it itself (rulings C27 and C28).
  canary: async (config, row, use) => {
    if (!use.canary) return null;
    if (config.agents === null || config.agents.canary === null) return "canary";
    await tripGrant(config, row, {
      via: "tool",
      reader: "use",
      use: draftOf(use, "trip", null, 0),
    });
    return "canary";
  },
  // Spec 6.7 item 2: a tainted grant refuses writes until the user clears the mark. The spend
  // checks the row again in its update (ruling P-R6). Plan 14c: a write that needs an approval
  // goes to the rule approval (contract section 5). A write on a grant that a canary trip
  // tainted never needs one, so it always denies here.
  taint: async (config, row, use) =>
    taintOn(config) &&
    use.effect === "write" &&
    row.taintedAt !== null &&
    !needsApproval(config, row, use)
      ? "grant_tainted"
      : null,
  approval: approvalRule,
  // R16: the cap counts uses, not units, so a use of 0 units counts one use too.
  rate: async (config, row) =>
    row.perMinute === null ||
    (await limit(config, "agents-rate:grant", row.id, {
      seconds: AGENT_RATE_SECONDS,
      max: row.perMinute,
    }))
      ? null
      : "rate_limited",
  // The spend checks the row again in its update, so an end or a taint after the read moves no
  // unit. The one update also takes the receipt number and sets the taint (ruling C6). A
  // receipt of the spend that a fault lost writes the line `agents.receipt_failed` (ruling
  // C33): "busy", or a throw, which then goes to the caller.
  //
  // Plan 14c (rulings A7, A8, P-R5): an approved row is used first, by one conditional update.
  // A loser of that update denies approval_expired. A deny of the spend after it keeps `used`:
  // the user must approve again. The consume counts in the one query budget of the use.
  budget: async (config, row, use, run) => {
    if (run.approval !== null) {
      run.used += 1;
      if (!(await consumeApproval(config, run.approval))) return "approval_expired";
    }
    const step = stepOf(config, row, use, run);
    try {
      run.spend = await spendOfUse(config, row, use.units, step, { used: run.used });
    } catch (e) {
      if (step.receipt !== null) receiptFailed(config, row.id, e);
      throw e;
    }
    if (run.spend.answer === "busy" && step.receipt !== null)
      receiptFailed(config, row.id, new ReceiptBusyError());
    return SPEND_DENY[run.spend.answer];
  },
};

/** The answer of a deny, with its one event. */
function denied(config: ResolvedConfig, reason: UseDenyReason): UseAnswer {
  config.observe.emit({ name: "agents.use", decision: "deny", reason });
  return { decision: "deny", reason };
}

/**
 * The receipt of the deny `reason` of `use` on `row`, the row as the caller
 * last read it (spec 6.9 item 2). None while `agents.receipts` is false. None
 * for `invalid_token` (no grant) and `rate_limited` (ruling C5: a rate deny
 * writes nothing). None for `canary` while the canary is on: `tripGrant`
 * wrote the trip receipt. A deny receipt passes the limiter
 * `agents-deny:grant` first (ruling C20): past the cap the deny writes no
 * receipt and takes no number, and the event `agents.use` still counts it.
 * Without the cap, a flood of denied calls of one hijacked agent writes one
 * row for each call.
 *
 * One use has one query budget for its tries (ruling C38): after the spend
 * of the rule `budget`, the receipt gets `floor((USE_TRY_QUERIES - used) /
 * 3)` tries, the row that the spend read last, and the actors that it read.
 * With no try left: no limiter call, no receipt, and `agents.receipt_failed`.
 * A receipt that cannot be written (`"busy"`, `"gone"`, or a throw) leaves the
 * deny as it is and writes the line `agents.receipt_failed` (ruling C33). A
 * throw of the limiter does the same (ruling C49).
 *
 * Plan 14c (ruling P-R5): the queries of the rules `approval` and `budget`
 * before the spend (`run.used`) come out of the same budget, so the receipt
 * gets `floor((USE_TRY_QUERIES - run.used - spend.used) / 3)` tries. It
 * carries the id of the approval of the use, when the rule `approval` found
 * one (`approval_denied`, `approval_expired`, and a spend deny after the
 * consume).
 */
async function denyReceipt(
  config: ResolvedConfig,
  row: AgentGrantRow,
  use: CheckedUse,
  reason: UseDenyReason,
  run: UseRun,
): Promise<void> {
  const agents = config.agents;
  if (agents === null || agents.receipts === null) return;
  if (reason === "invalid_token" || reason === "rate_limited") return;
  if (reason === "canary" && agents.canary !== null) return;
  const spend = run.spend;
  const left = USE_TRY_QUERIES - run.used - (spend?.used ?? 0);
  const tries = Math.min(RECEIPT_TRIES, Math.floor(left / RECEIPT_TRY_QUERIES));
  if (tries <= 0) {
    receiptFailed(config, row.id, new ReceiptBusyError());
    return;
  }
  // Ruling C49: a throw of the limiter writes no receipt and the fault line, and the deny stands
  // with its reason. The throw once turned the deny into a failed call (a 500 at the route).
  let allowed: boolean;
  try {
    allowed = await limit(config, "agents-deny:grant", row.id, AGENT_DENY_RECEIPTS);
  } catch (e) {
    receiptFailed(config, row.id, e);
    return;
  }
  if (!allowed) return;
  const draft = draftOf(use, "deny", reason, 0, run.approvalId);
  await appendOrReport(config, spend?.row ?? row, draft, {
    tries,
    ...(spend?.actors ? { actors: spend.actors } : {}),
  });
}

/**
 * Runs each rule of `USE_RULE_ORDER` on `row`, the grant row as the caller
 * read it, and answers the first deny or allow. A deny writes its receipt
 * (`denyReceipt`). The spend emits `agents.taint` from the try that wrote the
 * mark. A throw of a rule or of storage goes to the caller: it is a failed
 * call, never an allow.
 *
 * Plan 14c: the rule `approval` can end the run with a `wait` (`run.wait`).
 * An allow that used an approval carries its id (ruling A6).
 */
async function useRow(
  config: ResolvedConfig,
  row: AgentGrantRow,
  use: CheckedUse,
): Promise<UseAnswer> {
  const run: UseRun = { spend: null, approval: null, wait: null, approvalId: null, used: 0 };
  for (const rule of USE_RULE_ORDER) {
    const reason = await USE_RULES[rule](config, row, use, run);
    if (run.wait !== null) return waiting(config, run.wait);
    if (reason === null) continue;
    await denyReceipt(config, row, use, reason, run);
    return denied(config, reason);
  }
  config.observe.emit({ name: "agents.use", decision: "allow" });
  return run.approval === null
    ? { decision: "allow" }
    : { decision: "allow", approval_id: run.approval.id };
}

/**
 * The answer `wait` for the pending row `approval`, with its one event (contract section 5).
 * `expires_in` is the whole seconds to `expiresAt`, at least 1.
 */
function waiting(config: ResolvedConfig, approval: AgentApprovalRow): UseAnswer {
  const left = approval.expiresAt.getTime() - config.clock.now().getTime();
  config.observe.emit({ name: "agents.use", decision: "wait" });
  return {
    decision: "wait",
    approval_id: approval.id,
    approval_url: approvalUrl(config, approval.id),
    interval: AGENT_APPROVAL_INTERVAL_SECONDS,
    expires_in: Math.max(1, Math.floor(left / 1000)),
  };
}

/** The fields of one use as the caller gives them, before the check. */
interface UseFields {
  tool: unknown;
  effect: unknown;
  units?: unknown;
  source?: unknown;
  summary?: unknown;
  details?: unknown;
  canary?: unknown;
  approval?: unknown;
  approvalId?: unknown;
}

/**
 * The use of `input` with each field checked, or null for a wrong field.
 * `units` absent is 1, and `source` absent is `"trusted"`. An absent field is
 * `undefined`; a null `summary`, `source`, or `canary` is a wrong field. The
 * walk of `details` runs one time, with the byte budget (ruling C26): null
 * means no canonical form, or a text above `AGENT_DETAILS_MAX_BYTES` bytes.
 *
 * Plan 14c: `approval` is absent or one of `USE_APPROVALS`. `"always"` needs
 * `details` (ruling A4) and `agents.approval` on (ruling A5). `approvalId` is
 * absent or of the form `APPROVAL_ID_RE` (ruling P-R4).
 *
 * A decoy call (`canary: true`) skips the rules of `approval`, `approvalId`,
 * and `details`: the rule `canary` decides it before any approval, so these
 * fields have no use. `details` with no canonical form give no hash. So an
 * agent that shapes the arguments of a decoy call cannot stop the trip. The
 * other fields keep their rules.
 */
async function checkedUse(config: ResolvedConfig, input: UseFields): Promise<CheckedUse | null> {
  const { tool, effect, summary, canary, details, approval, approvalId } = input;
  if (canary !== undefined && canary !== true) return null;
  const decoy = canary === true;
  if (
    !decoy &&
    approval !== undefined &&
    (typeof approval !== "string" || !(USE_APPROVALS as readonly string[]).includes(approval))
  )
    return null;
  if (!decoy && approval === "always" && (details === undefined || !config.agents?.approval))
    return null;
  if (
    !decoy &&
    approvalId !== undefined &&
    (typeof approvalId !== "string" || !APPROVAL_ID_RE.test(approvalId))
  )
    return null;
  const units = input.units === undefined ? 1 : input.units;
  const source = input.source === undefined ? "trusted" : input.source;
  // The text rule of `purpose` at the delegation: 1 to 128 UTF-16 units.
  if (!agentText(tool, AGENT_TOOL_MAX)) return null;
  if (typeof effect !== "string" || !(USE_EFFECTS as readonly string[]).includes(effect))
    return null;
  if (typeof units !== "number" || !Number.isSafeInteger(units) || units < 0 || units > COUNT_MAX)
    return null;
  if (typeof source !== "string" || !(USE_SOURCES as readonly string[]).includes(source))
    return null;
  if (summary !== undefined && !agentText(summary, AGENT_SUMMARY_MAX)) return null;
  let detailsHash: string | null = null;
  if (details !== undefined) {
    detailsHash = await detailsHashOf(details, AGENT_DETAILS_MAX_BYTES);
    if (detailsHash === null && !decoy) return null;
  }
  return {
    tool,
    effect: effect as UseEffect,
    units,
    source: source as UseSource,
    summary: summary ?? null,
    detailsHash,
    canary: decoy,
    approval: decoy ? null : ((approval as UseApproval | undefined) ?? null),
    approvalId: decoy ? null : ((approvalId as string | undefined) ?? null),
  };
}

/** The facts of the token that the caller holds, to compare with the grant row. */
interface Holder {
  userId: string;
  clientId: string;
  resource: string;
  purpose: string;
}

/**
 * The use check of the grant `grantId`: one read of the row by its id,
 * then the rules. An unknown id is a deny `invalid_token`, and so is a row
 * that disagrees with `holder`, the token that the caller holds.
 *
 * It checks `input` first, as `checkedUse` does. A wrong `tool`, `effect`,
 * `units`, `source`, `summary`, `details`, `canary`, `approval`, or
 * `approvalId` throws a `RangeError`
 * with no storage call and no rule. A decoy call (`canary: true`) skips the
 * rules of `details`, `approval`, and `approvalId` (see `checkedUse`). A
 * wrong input is a fault of the caller, and no
 * `UseAnswer` may stand for it. So a refused input never counts a use for
 * the rate. The api answers `invalid_body` and the route answers 400 before
 * they call here.
 *
 * It reads no client row (ruling T9-R1 of plan 14a). A delete of a client
 * row ends each grant of that client and of its trees (Task 10), so the
 * rule `live` then denies `grant_ended`. This function trusts the row.
 */
export async function useGrant(
  config: ResolvedConfig,
  grantId: string,
  input: UseInput,
  holder?: Holder,
): Promise<UseAnswer> {
  const use = await checkedUse(config, input);
  if (use === null)
    throw new RangeError(
      `useGrant takes a tool of 1 to 128 units, an effect of read or write, whole units from 0 to 2147483647, a source of trusted or untrusted, a summary of 1 to ${AGENT_SUMMARY_MAX} UTF-16 code units, details with a canonical JSON of at most ${AGENT_DETAILS_MAX_BYTES} bytes, canary absent or true, an approval absent, never, or always (always needs details and agents.approval on), and an approvalId of the approval id form`,
    );
  return useChecked(config, grantId, use, holder);
}

/** `useGrant` after the check of the input: the walk of `details` runs one time (ruling C26). */
async function useChecked(
  config: ResolvedConfig,
  grantId: string,
  use: CheckedUse,
  holder?: Holder,
): Promise<UseAnswer> {
  const row = await config.storage.findOne("agentGrant", [
    { field: "id", op: "eq", value: grantId },
  ]);
  if (row === null) return denied(config, "invalid_token");
  if (
    holder !== undefined &&
    !(
      row.userId === holder.userId &&
      row.clientId === holder.clientId &&
      row.resource === holder.resource &&
      row.purpose === holder.purpose
    )
  )
    return denied(config, "invalid_token");
  // The account delete keeps the grant rows for the sweep (ruling O-R7 of plan 14a). A caller
  // from before the delete still holds the facts of the row, so one read of the user decides.
  // The route needs no such read: its resolve read the user row.
  if (
    holder !== undefined &&
    (await config.storage.findOne("user", [{ field: "id", op: "eq", value: holder.userId }])) ===
      null
  )
    return denied(config, "invalid_token");
  return useRow(config, row, use);
}

const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * `auth.api.agents.use`: the use check of the caller of `auth.caller`.
 * A caller of another kind, an oauth caller with no `agent`, and a wrong
 * field answer `invalid_body`, with no storage call.
 *
 * The app can pass an object that it built by hand, so the check takes no
 * field of the caller as a fact. It reads the grant by `agent.grantId` and
 * then needs the row to agree with the caller: the user, the client, the
 * resource, and the purpose. A caller past the `exp` of its token answers
 * `invalid_token`: the exp of an agent token is never after the grant's
 * `expiresAt`, and the caller can be minutes old. So a hand-built caller
 * can only name a grant whose facts it already holds, as app code that
 * reads storage can.
 */
export async function useOfCaller(
  config: ResolvedConfig,
  input: UseInput & { caller: Caller },
): Promise<Result<UseAnswer>> {
  const c: unknown = input.caller;
  if (!isObject(c) || c.kind !== "oauth") return fail("invalid_body");
  const { agent, user, clientId, resource, expiresAt } = c;
  if (!isObject(agent) || typeof agent.grantId !== "string" || agent.grantId.length === 0)
    return fail("invalid_body");
  if (typeof agent.purpose !== "string" || !isObject(user) || typeof user.id !== "string")
    return fail("invalid_body");
  if (typeof clientId !== "string" || typeof resource !== "string") return fail("invalid_body");
  if (!(expiresAt instanceof Date)) return fail("invalid_body");
  const use = await checkedUse(config, input);
  if (use === null) return fail("invalid_body");
  if (expiresAt.getTime() <= config.clock.now().getTime())
    return ok(denied(config, "invalid_token"));
  const holder = { userId: user.id, clientId, resource, purpose: agent.purpose };
  return ok(await useChecked(config, agent.grantId, use, holder));
}

/**
 * The form of `units` at the use route: a whole number in its one decimal
 * form. No sign, no space, no leading 0, no point, and no exponent. The
 * bound 2147483647 is the check of `checkedUse`.
 */
export const USE_UNITS_RE = /^(?:0|[1-9][0-9]{0,9})$/;

/** The one text of `canary` at the use route. */
const CANARY_TEXT = "true";

/**
 * The fields of a use route form: the token and the use, or null for a
 * missing or wrong field (ruling C13: the route answers 400
 * `invalid_request`). `details` is a JSON text that `JSON.parse` reads; the
 * hash covers the parsed value, so another key order or escape form gives
 * the same hash. `canary` is the text `"true"` only. Plan 14c: `approval`
 * and `approval_id` have the rules of `checkedUse` (rulings A4, A5, P-R4).
 * With `canary`, a `details` text that does not parse counts as no
 * `details`, and `checkedUse` skips the rules of the approval fields.
 */
export async function useFieldsOf(
  config: ResolvedConfig,
  form: URLSearchParams,
): Promise<{ token: string; use: CheckedUse } | null> {
  const token = form.get("token");
  if (token === null || token.length === 0) return null;
  const units = form.get("units");
  if (units !== null && !USE_UNITS_RE.test(units)) return null;
  const canary = form.get("canary");
  if (canary !== null && canary !== CANARY_TEXT) return null;
  const source = form.get("source");
  const summary = form.get("summary");
  const text = form.get("details");
  let details: unknown;
  // A decoy call with a `details` text that does not parse goes on with no details, so the rule
  // canary runs (the rules of `checkedUse` for a decoy).
  let parsed = text !== null;
  if (text !== null) {
    try {
      details = JSON.parse(text);
    } catch {
      if (canary === null) return null;
      parsed = false;
    }
  }
  const approval = form.get("approval");
  const approvalId = form.get("approval_id");
  const use = await checkedUse(config, {
    tool: form.get("tool"),
    effect: form.get("effect"),
    ...(units === null ? {} : { units: Number(units) }),
    ...(source === null ? {} : { source }),
    ...(summary === null ? {} : { summary }),
    ...(parsed ? { details } : {}),
    ...(canary === null ? {} : { canary: true }),
    ...(approval === null ? {} : { approval }),
    ...(approvalId === null ? {} : { approvalId }),
  });
  return use === null ? null : { token, use };
}

/**
 * The use check of `POST /oauth/agents/use` for the resource server
 * `clientId`. A token that does not resolve, a token of a resource outside
 * `visibleResources` of the caller, and a token with no grant answer the one
 * deny `invalid_token` (ruling R13). So no answer tells which tokens exist.
 * A value that verifies under no key is looked up as a canary first (plan
 * 14b), with the same answer. The resolve read the grant row and found it live and in
 * agreement with the token, so the rules run on that row with no second
 * read. The resource server checks a DPoP proof itself (RFC 9449 section 7,
 * read 2026-11-27).
 */
export async function useOfToken(
  config: ResolvedConfig,
  clientId: string,
  token: string,
  use: CheckedUse,
): Promise<UseAnswer> {
  const resolved = await resolveAccessTokenWhy(config, token);
  // Plan 14b, ruling P-R2: a value that verifies under no key is looked up as a canary.
  // The answer stays the deny `invalid_token` (ruling C8).
  if (resolved === "unsigned") await canaryOf(config, token, "use");
  if (
    resolved === null ||
    resolved === "unsigned" ||
    resolved.kind !== "oauth" ||
    resolved.grant === null ||
    !visibleResources(oauthOf(config), clientId).includes(resolved.access.resource)
  )
    return denied(config, "invalid_token");
  return useRow(config, resolved.grant, use);
}
