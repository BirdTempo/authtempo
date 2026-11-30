import { z } from "zod";
import { USE_UNITS_RE } from "../../engine/agent-use.js";
import { AGENT_TOOL_MAX, USE_DENY_REASONS, USE_EFFECTS } from "../../schema.js";
import type { RouteKey } from "../route-list.js";
import type { RouteContract } from "./types.js";

/**
 * The use request of plan 14a Task 9, read by hand as a form. The caller
 * authenticates as at the introspection route. `tool` is 1 to 128 UTF-16
 * units with no control character. `units` is a whole number from 0 to
 * 2147483647 in its one decimal form, default 1. The engine rules on each value.
 */
export const agentUseBody = z.object({
  token: z.string().min(1),
  tool: z.string().min(1).max(AGENT_TOOL_MAX),
  effect: z.enum(USE_EFFECTS),
  units: z.string().regex(USE_UNITS_RE).optional(),
  client_id: z.string().optional(),
  client_secret: z.string().optional(),
  client_assertion_type: z.string().optional(),
  client_assertion: z.string().optional(),
});

/** The answer of one use: allow, or deny with its reason. */
export const UseAnswerJson = z.union([
  z.strictObject({ decision: z.literal("allow") }),
  z.strictObject({ decision: z.literal("deny"), reason: z.enum(USE_DENY_REASONS) }),
]);

/** The contract of `routes/agents.ts` (plan 14a). */
export const AGENTS_CONTRACT = {
  "POST /oauth/agents/use": {
    body: { schema: agentUseBody, media: ["form"], parsedBy: "hand" },
    answer: { kind: "json", schema: UseAnswerJson },
  },
} as const satisfies Partial<Record<RouteKey, RouteContract>>;
