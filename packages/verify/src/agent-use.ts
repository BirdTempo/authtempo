import type { ClientFailure } from "@authtempo/client";
import type { UseAnswer, UseDenyReason, UseInput } from "@authtempo/core";
import { canonicalJson } from "@authtempo/core/credentials";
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

/**
 * The longest answer of the use route, in bytes (ruling A26, P-R14). The
 * longest answer is a `wait`. Its `approval_url` is
 * `${baseURL}${basePath}/oauth/approve?id=<id>` (contract section 5). With a
 * `baseURL` of 2048 characters, the default `basePath` `/auth`, an id of 29
 * characters, and `expires_in` 3600 (the top of `ttlMinutes`), the answer
 * has 2214 bytes (`test/agent-use.test.ts`, "cap"). 4096 leaves 1882 bytes
 * for a longer `basePath`. Before plan 14c the cap was 1024.
 */
export const USE_ANSWER_MAX_BYTES = 4096;

/**
 * The longest `approval_id` of a `wait` that this package reads. Core's id
 * has 29 characters (`APPROVAL_ID_RE` below).
 */
export const APPROVAL_ID_MAX = 64;

/**
 * The form of an approval id: a copy of `APPROVAL_ID_RE` of core's
 * `engine/agent-approval.ts` (`aa_` and 26 characters of the id alphabet of
 * `newId`). Core exports it from no entry that this package imports.
 * `test/agent-use.test.ts` holds the two patterns equal. The guard sends
 * the approval id of a retry only when it has this form: core refuses an id
 * of another form as a wrong input, so the call answered 503. A value of
 * another form names no approval, so the guard ignores it.
 */
export const APPROVAL_ID_RE = /^aa_[0-9A-HJKMNP-TV-Z]{26}$/;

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
  // Plan 14b: a write on a tainted grant, and a decoy tool (ruling C7).
  "grant_tainted",
  "canary",
  // Plan 14c: the user denied the action, and the approval is used or past its end.
  "approval_denied",
  "approval_expired",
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

/** A whole number from 1 to the top of a safe integer. */
const wholeFromOne = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 1;

/**
 * True for an absolute URL of the origin `origin` (scheme, host, and port)
 * with no user info (ruling A35 (3)). The guard gives this URL to a person,
 * so it must be the page of the issuer and of no other host. A relative
 * URL does not parse, and a URL of another scheme has another origin.
 */
function urlOfOrigin(value: unknown, origin: string | null): value is string {
  if (origin === null || typeof value !== "string" || !URL.canParse(value)) return false;
  const url = new URL(value);
  return url.origin === origin && url.username === "" && url.password === "";
}

/**
 * The read of a use answer (ruling T12-R2). `decision` `"allow"` is an
 * allow, and `"deny"` with a known reason is that deny; an extra key of
 * either is ignored. A deny with an unknown or no reason, an unknown or no
 * decision, and a value that is not one object are deny `invalid_token`.
 * So a decision of a newer core never reads as an allow.
 *
 * Plan 14c (contract section 9): an allow keeps `approval_id` when it is a
 * string. A `wait` needs `approval_id` (1 to `APPROVAL_ID_MAX` characters),
 * `approval_url` (an absolute URL of `issuerOrigin`, with no user info,
 * ruling A35 (3)), and `interval` and `expires_in` (whole numbers from 1).
 * A wait with a key missing or of a wrong type is deny `invalid_token`, so
 * the guard never runs a tool on it. With `issuerOrigin` null (no origin is
 * known) a wait is deny `invalid_token` too.
 *
 * THE SEAM RULE (plans 14b and 14c): core never adds a key to an allow
 * answer that narrows the allow. A new condition is a new decision value.
 * An older verifier reads a new decision as a deny, and it ignores a new
 * key, so a resource server can run an older verifier than core.
 * `UseAnswer` in core's `engine/agent-use.ts` holds the same rule.
 */
export function readUseAnswer(value: unknown, issuerOrigin: string | null): UseAnswer {
  if (!isObject(value)) return UNKNOWN;
  if (value.decision === "allow")
    return typeof value.approval_id === "string"
      ? { decision: "allow", approval_id: value.approval_id }
      : { decision: "allow" };
  if (value.decision === "wait") {
    const { approval_id, approval_url, interval, expires_in } = value;
    if (
      typeof approval_id !== "string" ||
      approval_id.length < 1 ||
      approval_id.length > APPROVAL_ID_MAX ||
      !urlOfOrigin(approval_url, issuerOrigin) ||
      !wholeFromOne(interval) ||
      !wholeFromOne(expires_in)
    )
      return UNKNOWN;
    return { decision: "wait", approval_id, approval_url, interval, expires_in };
  }
  const reason = AGENT_DENY_REASONS.find((r) => r === value.reason);
  if (value.decision === "deny" && reason !== undefined) return { decision: "deny", reason };
  return UNKNOWN;
}

/**
 * The most UTF-8 bytes of the canonical JSON of the `details` of a use: a
 * copy of `AGENT_DETAILS_MAX_BYTES` of core's schema.ts, which core exports
 * from no entry that this package may import. `test/agent-use.test.ts`
 * holds the two equal.
 */
export const AGENT_DETAILS_MAX_BYTES = 8192;

/** True when `value`, a value of `JSON.parse`, holds a number that is an integer outside the safe range. */
function holdsUnsafeInteger(value: unknown): boolean {
  if (typeof value === "number") return Number.isInteger(value) && !Number.isSafeInteger(value);
  if (Array.isArray(value)) return value.some(holdsUnsafeInteger);
  if (isObject(value)) return Object.values(value).some(holdsUnsafeInteger);
  return false;
}

/**
 * The `details` text of the arguments of a call, or null when they cannot
 * bind (ruling A35). The one place that decides "bound or not", for the
 * guard and for `agentUseCall`. Null when the value has no canonical JSON
 * (RFC 8785) of at most `AGENT_DETAILS_MAX_BYTES` UTF-8 bytes: too large, a
 * lone surrogate, a depth above the limit of `canonicalJson`, a cycle, a
 * value of no JSON form. Null too when it holds an integer outside the safe
 * range of a double, such as 2^53, -2^53, or 1e21 (A35 (2)): `JSON.parse`
 * reads 9007199254740992 and 9007199254740993 as one number, so two bodies
 * would share one hash, and a handler with another number parser would run
 * a value that the approval did not cover.
 *
 * The walk for (2) reads the parse of the canonical text: at most
 * `AGENT_DETAILS_MAX_BYTES` bytes and the depth limit of `canonicalJson`,
 * with no getter of an in-process value. The canonical form of a number
 * parses to the same number.
 */
export function detailsText(value: unknown): string | null {
  const text = canonicalJson(value, AGENT_DETAILS_MAX_BYTES);
  if (text === null) return null;
  return holdsUnsafeInteger(JSON.parse(text)) ? null : text;
}

/**
 * One use check at `url`. A fetch that throws, and a body read that fails,
 * are `network`. `details` goes as `detailsText` gives it, and only when
 * that is not null. A status other than 200 is `unexpected` with that status:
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
  // Plan 14b. A field that is not set does not go: core takes its default. Core 0.5.0 reads
  // token, tool, effect, and units only, and ignores each other field of the form.
  if (input.source !== undefined) form.set("source", input.source);
  if (input.summary !== undefined) form.set("summary", input.summary);
  if (input.details !== undefined) {
    // One walk with the byte limit (ruling C26). Null: arguments that cannot bind (A35).
    // Then no details go, and the use goes on with no detailsHash (P-R4).
    const text = detailsText(input.details);
    if (text !== null) form.set("details", text);
  }
  if (input.canary === true) form.set("canary", "true");
  // Plan 14c (contract section 5). Core 0.6.0 ignores both fields, so the guard denies an
  // allow with no `approval_id` for a tool with `approval: "always"` (ruling A6).
  if (input.approval !== undefined) form.set("approval", input.approval);
  if (input.approvalId !== undefined) form.set("approval_id", input.approvalId);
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
  // `url` is the use route of the issuer, so its origin is the origin of the issuer.
  return { ok: true, value: readUseAnswer(body, new URL(url).origin) };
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
 * The longest `summary` of a use, in UTF-16 code units: a copy of
 * `AGENT_SUMMARY_MAX` of core's schema.ts. `test/mcp-agent-a2.test.ts`
 * holds the two equal.
 */
export const SUMMARY_MAX = 200;

/**
 * The text rule of the use check: a copy of `agentText(value, max)` of
 * core's primitives/text.ts. A string of 1 to `max` UTF-16 code units with
 * no refused character and no U+FFFD. THE COPIES MUST STAY EQUAL:
 * `test/engine-parity.test.ts` asks both about the same tool names, and
 * `test/mcp-agent-a2.test.ts` about the same summaries.
 */
function agentTextHolds(value: unknown, max: number): value is string {
  if (typeof value !== "string" || value.length < 1 || value.length > max) return false;
  return !REFUSED_RE.test(value) && !value.includes("�");
}

/**
 * The tool rule of the use check: `agentText(tool, AGENT_TOOL_MAX)`. The
 * guard checks each name of `tools` with it, so a name that core refuses
 * throws when the guard is built, and not at each call.
 */
export function toolNameHolds(value: unknown): value is string {
  return agentTextHolds(value, TOOL_NAME_MAX);
}

/** The summary rule of the use check (plan 14b): `agentText(summary, AGENT_SUMMARY_MAX)`. */
export function summaryHolds(value: unknown): value is string {
  return agentTextHolds(value, SUMMARY_MAX);
}
