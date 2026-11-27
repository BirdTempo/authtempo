import type { ClientFailure } from "@authtempo/client";
import type { UseAnswer, UseDenyReason, UseInput } from "@authtempo/core";
import { cappedText, type FetchLike } from "./fetch.js";
import { basicAuth, type IntrospectOptions } from "./introspect.js";

/**
 * The use check of an agent grant over HTTP (plan 14a Task 12). A resource
 * server posts the agent token and one tool call to `POST /oauth/agents/use`
 * as the confidential client of introspection, and one answer decides the
 * call. The route takes the token only: the resource server checks a DPoP
 * proof itself before it asks (ruling R12, RFC 9449 section 7, read
 * 2026-11-27). A token and the client secret are credentials: no code here
 * logs one.
 */

/** The longest answer of the use route. Core's longest answer is under 64 bytes. */
export const USE_ANSWER_MAX_BYTES = 1024;

/**
 * The deny reasons that this package knows: a copy of `USE_DENY_REASONS` of
 * core's schema.ts. Core exports no runtime list from its main entry, and
 * this package imports no runtime code of it. `test/agent-use.test.ts` holds
 * the two lists equal, and the type below fails the compile for a reason of
 * core that is missing here. Plans 14b and 14c add reasons in both places.
 */
export const AGENT_DENY_REASONS = [
  "invalid_token",
  "grant_ended",
  "budget_exhausted",
  "rate_limited",
] as const satisfies readonly UseDenyReason[];
type MissingReason = Exclude<UseDenyReason, (typeof AGENT_DENY_REASONS)[number]>;
const everyReason: [MissingReason] extends [never] ? true : never = true;
void everyReason;

/** The answer of `Verifier.agentUse`: a decision, or a failure when the use route did not answer one. */
export type AgentUseResult = { ok: true; value: UseAnswer } | ClientFailure;

/** The deny of each answer that this package does not know (ruling R13, review focus 11). */
const UNKNOWN: UseAnswer = { decision: "deny", reason: "invalid_token" };

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/**
 * The strict read of a use answer. Only `{ "decision": "allow" }` is an
 * allow, and only `{ "decision": "deny", "reason": <a known reason> }` is
 * that deny. Each other value, also one with an extra key, is a deny
 * `invalid_token`. So a decision of a newer core never reads as an allow.
 */
export function readUseAnswer(value: unknown): UseAnswer {
  if (!isObject(value)) return UNKNOWN;
  const keys = Object.keys(value).length;
  if (value.decision === "allow" && keys === 1) return { decision: "allow" };
  const reason = AGENT_DENY_REASONS.find((r) => r === value.reason);
  if (value.decision === "deny" && keys === 2 && reason !== undefined)
    return { decision: "deny", reason };
  return UNKNOWN;
}

/**
 * One use check at `url`. A fetch that throws, and a body read that fails,
 * are `network`. A status other than 200 is `unexpected` with that status:
 * core answers 400, 401, 403 `hook_refused`, 429, and 500 with no decision.
 * A 200 body is read by `readUseAnswer`: a body that is not JSON or is
 * longer than `USE_ANSWER_MAX_BYTES` is a deny `invalid_token`.
 */
export async function agentUseCall(
  fetch: FetchLike,
  url: string,
  client: IntrospectOptions,
  input: { token: string } & UseInput,
): Promise<AgentUseResult> {
  const form = new URLSearchParams({ token: input.token, tool: input.tool, effect: input.effect });
  // No units: core counts its default, 1.
  if (input.units !== undefined) form.set("units", String(input.units));
  let res: Response;
  try {
    res = await fetch(url, {
      method: "POST",
      headers: {
        accept: "application/json",
        authorization: basicAuth(client),
        "content-type": "application/x-www-form-urlencoded",
      },
      body: form.toString(),
    });
  } catch {
    return { ok: false, code: "network", status: 0 };
  }
  if (res.status !== 200) {
    await res.body?.cancel().catch(() => {});
    return { ok: false, code: "unexpected", status: res.status };
  }
  let text: string | null;
  try {
    text = await cappedText(res, USE_ANSWER_MAX_BYTES);
  } catch {
    return { ok: false, code: "network", status: 0 };
  }
  let body: unknown;
  try {
    body = text === null ? null : JSON.parse(text);
  } catch {
    body = null;
  }
  return { ok: true, value: readUseAnswer(body) };
}

/** The longest tool name of a use check: `AGENT_TOOL_MAX` of core's schema.ts. */
export const TOOL_NAME_MAX = 128;
/**
 * The refused class of core's `hasRefusedChar` (primitives/text.ts): a
 * control, a lone surrogate, a line or paragraph separator, and a format
 * character other than U+200C and U+200D.
 */
const REFUSED_RE = /[\p{Cc}\p{Cs}\p{Zl}\p{Zp}]|(?![‌‍])\p{Cf}/u;

/**
 * The tool rule of the use check: a copy of `agentText(tool, AGENT_TOOL_MAX)`
 * of core's primitives/text.ts. A string of 1 to 128 UTF-16 code units with
 * no refused character and no U+FFFD. THE COPIES MUST STAY EQUAL:
 * `test/engine-parity.test.ts` asks both about the same names. The guard
 * checks each name of `tools` with it, so a name that core refuses throws
 * when the guard is built, and not at each call.
 */
export function toolNameHolds(value: unknown): value is string {
  if (typeof value !== "string" || value.length < 1 || value.length > TOOL_NAME_MAX) return false;
  return !REFUSED_RE.test(value) && !value.includes("�");
}
