import { z } from "zod";
import { APPROVAL_ID_RE } from "../../engine/agent-approval.js";
import { USE_UNITS_RE } from "../../engine/agent-use.js";
import { GRANT_ID_RE } from "../../engine/oauth-grants.js";
import {
  AGENT_SUMMARY_MAX,
  AGENT_TOOL_MAX,
  CANARY_TRIP_ACTIONS,
  RECEIPT_DECISIONS,
  USE_APPROVALS,
  USE_DENY_REASONS,
  USE_EFFECTS,
  USE_SOURCES,
} from "../../schema.js";
import type { RouteKey } from "../route-list.js";
import { OkAnswer, RequestOptionsJson } from "./shapes.js";
import type { RouteContract } from "./types.js";

/**
 * The use request of plan 14a Task 9, read by hand as a form. The caller
 * authenticates as at the introspection route. `tool` is 1 to 128 UTF-16
 * units with no control character. `units` is a whole number from 0 to
 * 2147483647 in its one decimal form, default 1. Plan 14b Task 5 adds
 * `source` (default `trusted`), `summary` (the text rule of `tool`, 1 to 200
 * UTF-16 code units), `details` (a JSON text whose canonical JSON has at most 8192
 * UTF-8 bytes), and `canary` (the text `true` only). A wrong field answers
 * 400 `invalid_request`. The engine rules on each value.
 *
 * Plan 14c Task 4 (contract section 5) adds `approval` (`never` or `always`;
 * `always` needs `details` and `agents.approval` on, rulings A4 and A5) and
 * `approval_id` (the approval id form, ruling P-R4).
 *
 * A decoy call (`canary=true`) is never refused for `details`, `approval`, or
 * `approval_id`: the engine skips their rules, and a `details` text with no
 * canonical form gives no hash. So the trip of the decoy always runs. The
 * schema below gives the form of an honest call.
 */
export const agentUseBody = z.object({
  token: z.string().min(1),
  tool: z.string().min(1).max(AGENT_TOOL_MAX),
  effect: z.enum(USE_EFFECTS),
  units: z.string().regex(USE_UNITS_RE).optional(),
  source: z.enum(USE_SOURCES).optional(),
  summary: z.string().min(1).max(AGENT_SUMMARY_MAX).optional(),
  details: z.string().optional(),
  canary: z.literal("true").optional(),
  approval: z.enum(USE_APPROVALS).optional(),
  approval_id: z.string().regex(APPROVAL_ID_RE).optional(),
  client_id: z.string().optional(),
  client_secret: z.string().optional(),
  client_assertion_type: z.string().optional(),
  client_assertion: z.string().optional(),
});

/**
 * The answer of one use: allow, deny with its reason, or wait (plan 14c Task 4,
 * contract section 5). An allow that used an approval carries `approval_id`,
 * which does not narrow the allow (ruling A6). A wait waits for the user at
 * `approval_url`; `interval` and `expires_in` are whole seconds, at least 1.
 */
export const UseAnswerJson = z.union([
  z.strictObject({ decision: z.literal("allow"), approval_id: z.string().optional() }),
  z.strictObject({ decision: z.literal("deny"), reason: z.enum(USE_DENY_REASONS) }),
  z.strictObject({
    decision: z.literal("wait"),
    approval_id: z.string(),
    approval_url: z.string(),
    interval: z.number().int().min(1),
    expires_in: z.number().int().min(1),
  }),
]);

/**
 * The query of the receipt read (plan 14b Task 8, ruling P-R13). `grantId`
 * has the grant id form. `after` is a `seq` in its one decimal form,
 * default `"0"`. Each other key, a repeated key, and a wrong form answer
 * `invalid_body`. The engine holds the same rules for the in-process api.
 */
export const receiptsQuery = z.strictObject({
  grantId: z.string().regex(GRANT_ID_RE),
  after: z.string().regex(USE_UNITS_RE).optional(),
});

/** One receipt of the read: the fields of `AgentReceiptJson`, never `userId`. */
const ReceiptJson = z.strictObject({
  id: z.string(),
  grantId: z.string(),
  seq: z.number().int().min(1),
  rootId: z.string(),
  clientId: z.string(),
  actors: z.array(z.string()),
  tool: z.string(),
  effect: z.enum(USE_EFFECTS).nullable(),
  source: z.enum(USE_SOURCES).nullable(),
  units: z.number().int().min(0),
  detailsHash: z.string().nullable(),
  summary: z.string().nullable(),
  decision: z.enum(RECEIPT_DECISIONS),
  reason: z.union([z.enum(USE_DENY_REASONS), z.enum(CANARY_TRIP_ACTIONS)]).nullable(),
  approvalId: z.string().nullable(),
  createdAt: z.string(),
});

/** One page of the receipt read: the rows, the cursor, and the signed head (null with no row). */
export const ReceiptPageJson = z.strictObject({
  receipts: z.array(ReceiptJson),
  next: z.string().nullable(),
  head: z.string().nullable(),
});

/**
 * The clear of a taint (plan 14b Task 7): the id of one agent grant, and no
 * other key. The engine answers `{ ok: true }` with no read for an id of
 * another form. The body cap of the route bounds its length.
 */
export const clearTaintBody = z.strictObject({ grantId: z.string() });

/**
 * The query of the approve page (plan 14c Task 6), read by hand. `id` is an
 * approval id (`APPROVAL_ID_RE`): an id of another form, two ids, and no id
 * show the page `gone`. The route ignores each other key.
 */
export const approveQuery = z.object({ id: z.string().regex(APPROVAL_ID_RE) });

/**
 * A post of the approve page (plan 14c Task 6), read by hand from the form.
 * Each field comes once. No `id`, or a `decision` other than `allow` and
 * `deny`, answers 400 `invalid_request`. An `id` of another form, and an id
 * that the user cannot decide, show the page `gone`.
 *
 * Plan 14d (contract a3d section 5) adds `passkey`: the JSON text of one passkey assertion, at
 * most 16 384 bytes. A longer text, or a text that is not JSON, answers 400 `invalid_request`.
 * The page form posts it empty with a deny (ruling D-R4).
 */
export const approveBody = z.object({
  id: z.string().regex(APPROVAL_ID_RE),
  decision: z.enum(["allow", "deny"]),
  passkey: z.string().optional(),
});

/**
 * The body of the passkey options of the approve step (plan 14d, ruling P13): the approval
 * id (`APPROVAL_ID_RE`), and no other key.
 */
export const approvePasskeyOptionsBody = z.strictObject({ id: z.string().regex(APPROVAL_ID_RE) });

/** The contract of `routes/agents.ts` (plan 14a). */
export const AGENTS_CONTRACT = {
  "POST /oauth/agents/use": {
    body: { schema: agentUseBody, media: ["form"], parsedBy: "hand" },
    answer: { kind: "json", schema: UseAnswerJson },
  },
  "GET /oauth/grants/receipts": {
    query: { schema: receiptsQuery, parsedBy: "zod" },
    answer: { kind: "json", schema: ReceiptPageJson },
  },
  "POST /oauth/grants/clear-taint": {
    body: { schema: clearTaintBody, media: ["json"], parsedBy: "zod" },
    answer: { kind: "json", schema: OkAnswer },
  },
  // The approve page of plan 14c Task 6, in the form of the device page. Each id that the
  // user cannot decide gets the page `gone` with 404 (contract section 6).
  "GET /oauth/approve": {
    query: { schema: approveQuery, parsedBy: "hand" },
    // The page with a session; else the sign-in step.
    answer: { kind: "html" },
    alt: [{ kind: "redirect" }, { kind: "html", status: 404 }],
  },
  // Plan 14d adds the page `prove` with 403: an allow with no valid proof of presence.
  "POST /oauth/approve": {
    body: { schema: approveBody, media: ["form"], parsedBy: "hand" },
    answer: { kind: "html" },
    alt: [
      { kind: "html", status: 404 },
      { kind: "html", status: 403 },
    ],
  },
  // Plan 14d: the options of one passkey assertion for one approval of the session's user.
  "POST /oauth/approve/passkey/options": {
    body: { schema: approvePasskeyOptionsBody, media: ["json"], parsedBy: "zod" },
    answer: { kind: "json", schema: RequestOptionsJson },
  },
} as const satisfies Partial<Record<RouteKey, RouteContract>>;
