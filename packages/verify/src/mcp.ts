/**
 * `requireMcpAuth`: the guard of an app's own MCP server (plan 11e, spec 21).
 * The name follows Better Auth 1.7.7, read 2026-10-14; `withMcpAuth` is its pre-1.7 name.
 * The 401 and the 403 come from `unauthorized.ts`, so the challenge has one source.
 * DPoP and token introspection come through the `Verifier` (plan 12e), with no new option.
 * For an agent token, the `tools` option asks the use check at each tool call (plan 14a).
 */
import type { UseAnswer } from "@authtempo/core";
import { isResourceUrl, readBearer, readDpopToken } from "@authtempo/core/credentials";
import {
  APPROVAL_ID_RE,
  detailsText,
  readUseAnswer,
  SUMMARY_MAX,
  summaryHolds,
  TOOL_NAME_MAX,
  toolNameHolds,
} from "./agent-use.js";
import { cappedBytes } from "./fetch.js";
import {
  bearerChallenge,
  dpopChallenge,
  insufficientScopeResponse,
  insufficientScopeWith,
  unauthorizedResponse,
  unauthorizedWith,
} from "./unauthorized.js";
import { issuerOriginOf, type Verifier } from "./verifier.js";

/** The caller of an MCP request: an OAuth access token for the resource of the route. */
export interface McpCaller {
  /**
   * The token's subject: the user id for a public client, the pairwise
   * subject for a pairwise client (ruling 34 of plan 12e). Both sources
   * answer this one value, so a server that moves between them keeps its
   * data keys. It gives no separation from a client that made an agent
   * grant for this client (plan 14a): that client got this token first and
   * can act with it. For a root grant no claim names that client.
   */
  userId: string;
  clientId: string;
  scopes: string[];
  resource: string;
  tokenId: string;
  expiresAt: Date;
  /**
   * The agent grant of the token (plan 14a), or null for a token of no
   * grant. The guard asks the use check at each tool call of such a caller.
   */
  agent: { grantId: string; purpose: string } | null;
}

/**
 * Core's `auth` by its structure: `caller`, and `api.agents.use` for the
 * `tools` option. So this file imports no runtime code of core's main entry.
 */
export interface McpCoreSource {
  caller(request: Request): Promise<unknown>;
  api?: { agents?: { use(input: unknown): Promise<unknown> } | undefined } | undefined;
  /**
   * Core's `auth.baseURL` (plan 14c, ruling A35 (3)). The guard reads a
   * `wait` of the use check only when its `approval_url` has this origin.
   * With no `baseURL`, a wait reads as the deny `invalid_token`.
   */
  baseURL?: string | undefined;
}

/** A `Verifier` of this package, or core's `auth`. */
export type McpSource = Verifier | McpCoreSource;

/**
 * The rule of one tool for an agent token (plan 14a): the `effect` and the
 * `units` that the use check counts. `units` is a whole number from 1 to
 * 2147483647, default 1. Plans 14b and 14c add optional fields; no field
 * here changes its meaning.
 *
 * Plan 14b adds three fields. They need core 0.6: core 0.5.0 ignores them,
 * so it sets no taint, writes no receipt, and trips no decoy. The guard
 * sends `units` 0 for a decoy, so a decoy call spends no unit on 0.5.0
 * either. It still counts one use on the `perMinute` cap of the grant: that
 * cap counts uses, not units (ruling R16 of plan 14a).
 */
export interface McpTool {
  effect: "read" | "write";
  units?: number;
  /**
   * Where the content that the tool reads comes from (spec 6.7). Default
   * `"trusted"`. A use with `"untrusted"` marks the grant, and a marked
   * grant refuses each write until the user clears the mark.
   */
  source?: "trusted" | "untrusted";
  /**
   * A short text for the receipt of the call: 1 to 200 UTF-16 code units
   * with no control or format character, as the use check of core takes it.
   * An emoji of the astral planes counts 2. Core shows it on the approve
   * page as the one description of the call (ruling A37).
   *
   * Plan 14c (ruling A37 (2)): a function makes the summary of each call
   * from its arguments. The guard calls it one time for each `tools/call`
   * that goes to the use check, with the parsed `params.arguments` (`{}` for
   * a call with no `arguments`). When the arguments bind, the function gets
   * its own parse of them, so a change to that value changes no `details`.
   * The result must keep the text rule above. A throw or a wrong result
   * answers 503 and the handler does not run. The guard does not cut a long
   * result: a cut text can hide the part that the person must check.
   *
   * The function must be pure and synchronous: the guard calls it again at
   * each retry, and a result that is a Promise is a wrong result. A native
   * async function throws when the guard is built. The parameter is
   * `unknown`: check each field, and throw for arguments that the tool
   * would refuse. The arguments come from the agent, so treat them as
   * untrusted input. Build
   * the summary only from the fields that the tool acts on, such as the
   * recipient of a mail or the amount and the payee of a payment. Never
   * copy a field that the tool ignores: an agent can fill it with a false
   * description. Keep other personal data out of it: core stores the
   * summary in the approval row and in the receipt.
   */
  summary?: string | ((args: unknown) => string);
  /**
   * A decoy tool (spec 6.6, ruling C7): no real tool has this name. For an
   * agent token the guard asks the use check with `units` 0, so core trips
   * the grant, and then answers the 403 of an unknown tool for each answer:
   * the handler never runs. For a token of no grant the guard reads no body
   * and asks no use check, so the handler runs: make the handler of a decoy
   * name do nothing (final review 2, M1). Any `units` of the entry is not
   * sent. A decoy takes no `approval` key: the guard throws when it is built
   * for an entry with both. So each call of a decoy reaches the canary rule
   * of core, also with arguments that cannot bind.
   */
  canary?: true;
  /**
   * Plan 14c (spec 6.8, contract section 9). `"always"`: each call waits
   * for the user's approval of that exact call. The approval binds to the
   * arguments, so a call whose arguments cannot bind is a deny
   * `approval_unbound`, with no use check (rulings A4, A35 (1)): arguments
   * with no canonical JSON of at most 8192 bytes (too large, a lone
   * surrogate, a depth above 64), or with an integer outside the safe range
   * of a double, such as 2^53 or 1e21 (A35 (2)). Send such an integer as a
   * string. `"never"`: no approval, also on a tainted grant. Absent: core asks
   * for an approval only for a write on a tainted grant. Needs core 0.7:
   * core 0.6.0 ignores the key and answers an allow with no `approval_id`,
   * and the guard then denies `approval_unsupported` (ruling A6).
   */
  approval?: "never" | "always";
}

/**
 * The longest JSON-RPC body that the guard reads for an agent token, in
 * bytes: 1 MiB (plan 14a). A larger body is a deny, and the guard stops its
 * read at the first byte above it.
 */
export const AGENT_BODY_MAX_BYTES = 1_048_576;

/** The tags of `Object.prototype.toString` of a native async function and an async generator function. */
const ASYNC_TAGS: readonly string[] = ["[object AsyncFunction]", "[object AsyncGeneratorFunction]"];

/** The top of `units`: core's `COUNT_MAX` of the use check. */
const UNITS_MAX = 2_147_483_647;
/** The keys of a `McpTool`. A key of no meaning throws, so a typo such as `unit` is not a silent default. */
const TOOL_KEYS: readonly string[] = ["effect", "units", "source", "summary", "canary", "approval"];

/**
 * The reasons of the 403 of the guard itself; the use check adds its own
 * reasons. Plan 14c: `approval_required` (a wait in the 403 form, and a
 * retry that the user declined), `approval_unbound` (ruling A4), and
 * `approval_unsupported` (ruling A6).
 */
type GuardReason =
  | "tool_not_listed"
  | "unreadable_request"
  | "approval_required"
  | "approval_unbound"
  | "approval_unsupported";

/** A handler throws this when the operation needs more scopes. The wrapper answers 403 for them. */
export class McpScopeError extends Error {
  readonly scopes: readonly string[];
  constructor(scopes: readonly string[]) {
    // The challenge rule checks the list here, so a wrong scope fails where the code names it.
    bearerChallenge({ scope: scopes });
    super(`authtempo verify: the operation needs the scopes ${scopes.join(" ")}`);
    this.name = "McpScopeError";
    this.scopes = [...scopes];
  }
}

/** Better Auth's `mcp()` rule: https, or http on the loopback names only. */
const LOOPBACK = new Set(["127.0.0.1", "localhost"]);

/**
 * Core's resource rule (`isResourceUrl`, its one copy), plus https or a loopback http.
 * A value that core refuses as `oauth.resources` then throws here, not at each request.
 */
function checkResource(resource: string): void {
  const url = isResourceUrl(resource) ? new URL(resource) : null;
  if (
    url === null ||
    !(url.protocol === "https:" || (url.protocol === "http:" && LOOPBACK.has(url.hostname)))
  )
    throw new Error(
      "authtempo verify: the MCP resource must be a resource URL of core: https, or http on 127.0.0.1 or localhost only, with no query, fragment, or user info",
    );
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The `agent` of a core caller: null, the grant, or undefined for a value of another shape. */
function agentOf(value: unknown): McpCaller["agent"] | undefined {
  if (value === null) return null;
  if (!isObject(value) || typeof value.grantId !== "string" || typeof value.purpose !== "string")
    return undefined;
  return { grantId: value.grantId, purpose: value.purpose };
}

/** The caller of core's `auth.caller` when it is an OAuth caller with core's shape, else null. */
function fromCore(c: unknown): McpCaller | null {
  // Defence in depth: core's session and API token callers have no `clientId`, so the
  // shape check below refuses them too. No test can make this kind check alone decide.
  // It stays so that a future core caller with these fields is never taken for an OAuth caller.
  if (!isObject(c) || c.kind !== "oauth" || !isObject(c.user)) return null;
  const { clientId, scopes, resource, tokenId, expiresAt } = c;
  // The token subject, as the Verifier answers it. A pairwise client must never see `user.id`.
  const userId = c.subject;
  // A caller with no `agent` field is refused, not taken for a plain token: else an agent
  // token of such a source would run each tool with no use check (ruling R9 of plan 14a).
  const agent = agentOf(c.agent);
  if (
    typeof userId !== "string" ||
    typeof clientId !== "string" ||
    !Array.isArray(scopes) ||
    !scopes.every((s) => typeof s === "string") ||
    typeof resource !== "string" ||
    typeof tokenId !== "string" ||
    !(expiresAt instanceof Date) ||
    agent === undefined
  )
    return null;
  return { userId, clientId, scopes: [...scopes], resource, tokenId, expiresAt, agent };
}

/** An OAuth caller, and the caller of the source as it answered it, for the use check of core. */
interface Called {
  caller: McpCaller;
  raw: unknown;
}

/** The caller of a request: a caller, null for no OAuth caller, or "failed" when the source failed. */
async function callerOf(source: McpSource, request: Request): Promise<Called | null | "failed"> {
  try {
    if ("verifyRequest" in source && typeof source.verifyRequest === "function") {
      const r = await source.verifyRequest(request);
      if (!r.ok) return "failed";
      if (r.value?.kind !== "oauth") return null;
      const { userId, clientId, scopes, resource, tokenId, expiresAt } = r.value;
      const agent = agentOf(r.value.agent);
      if (agent === undefined) return null;
      return {
        caller: { userId, clientId, scopes, resource, tokenId, expiresAt, agent },
        raw: r.value,
      };
    }
    if ("caller" in source && typeof source.caller === "function") {
      // Core's caller reads the session cookie first and then never reads the bearer.
      // A client in a page of the auth app's origin sends the cookie with each fetch.
      // So core gets a copy with no cookie, and the bearer alone decides.
      // The copy keeps the DPoP header. Core spends the proof once for this one call,
      // so a second request with the same proof is a replay (ruling 31 of plan 12e).
      const headers = new Headers(request.headers);
      headers.delete("cookie");
      const bare = new Request(request.url, { method: request.method, headers });
      const raw = await source.caller(bare);
      const caller = fromCore(raw);
      return caller === null ? null : { caller, raw };
    }
  } catch {
    return "failed";
  }
  return "failed";
}

/** A checked `tools` entry: `units` is set. The fields of plan 14b are present only when set. */
interface ToolRule {
  effect: "read" | "write";
  units: number;
  source?: "trusted" | "untrusted";
  summary?: string | ((args: unknown) => string);
  canary?: true;
  approval?: "never" | "always";
}

/**
 * The `tools` option as a Map, so a name such as `toString`, `__proto__`,
 * or `constructor` finds only an own entry of the option. Throws for a
 * wrong name or entry: units 0, below 0, or a fraction among them; a
 * `source` that is not `"trusted"` or `"untrusted"`; a `summary` that is
 * not a function and not a text that core takes; a `canary` that is not
 * `true`; an `approval` that is not `"never"` or `"always"`; an `approval`
 * key on a decoy (`canary: true`). Each message names the entry.
 */
function toolsOf(input: unknown): Map<string, ToolRule> {
  if (!isObject(input))
    throw new Error("authtempo verify: tools must be an object of tool names to { effect, units }");
  const tools = new Map<string, ToolRule>();
  for (const [name, entry] of Object.entries(input)) {
    if (!toolNameHolds(name))
      throw new Error(
        `authtempo verify: the tools name ${JSON.stringify(name)} must be 1 to ${TOOL_NAME_MAX} UTF-16 code units with no control or format character, as the use check of core takes it`,
      );
    if (!isObject(entry) || Object.keys(entry).some((k) => !TOOL_KEYS.includes(k)))
      throw new Error(
        `authtempo verify: the tools entry ${name} takes effect, units, source, summary, canary, and approval only`,
      );
    const { effect, units, source, summary, canary, approval } = entry;
    if (approval !== undefined && approval !== "never" && approval !== "always")
      throw new Error(
        `authtempo verify: the tools entry ${name} needs approval "never" or "always"`,
      );
    if (source !== undefined && source !== "trusted" && source !== "untrusted")
      throw new Error(
        `authtempo verify: the tools entry ${name} needs source "trusted" or "untrusted"`,
      );
    // A function is checked at each call: its result has the same rule (ruling A37 (2)).
    if (summary !== undefined && typeof summary !== "function" && !summaryHolds(summary))
      throw new Error(
        `authtempo verify: the tools entry ${name} needs summary as 1 to ${SUMMARY_MAX} UTF-16 code units with no control or format character, as the use check of core takes it, or as a function of the arguments`,
      );
    // A native async function always answers a Promise, so each call would answer 503. The
    // module rule is "a wrong option throws here". A transpiled async function looks plain:
    // its Promise is still a wrong result at each call.
    if (
      typeof summary === "function" &&
      ASYNC_TAGS.includes(Object.prototype.toString.call(summary))
    )
      throw new Error(
        `authtempo verify: the tools entry ${name} needs a synchronous summary function, not an async one`,
      );
    // Only true: a false would read as "a real tool" to a person and as a key to a typo check.
    if (canary !== undefined && canary !== true)
      throw new Error(
        `authtempo verify: the tools entry ${name} takes canary true only; leave it out for a real tool`,
      );
    // A decoy takes no approval: each call of it must reach the canary rule of core. With
    // "always", the guard refused arguments that cannot bind, and core refused "always" with no
    // details before that rule, so the trap did not trip. Each value of the key throws. The read
    // above also gets a value from the prototype, so an inherited value throws too.
    if (canary === true && (approval !== undefined || Object.hasOwn(entry, "approval")))
      throw new Error(
        `authtempo verify: the tools entry ${name} is a decoy (canary true) and takes no approval key`,
      );
    if (effect !== "read" && effect !== "write")
      throw new Error(`authtempo verify: the tools entry ${name} needs effect "read" or "write"`);
    // Units 0 would make a tool that the budget never counts, so it needs no entry.
    if (
      units !== undefined &&
      !(
        typeof units === "number" &&
        Number.isSafeInteger(units) &&
        units >= 1 &&
        units <= UNITS_MAX
      )
    )
      throw new Error(
        `authtempo verify: the tools entry ${name} needs units as a whole number from 1 to ${UNITS_MAX}`,
      );
    tools.set(name, {
      effect,
      // A decoy sends 0 (final review 1, finding 4): core 0.6 spends nothing for a decoy, and
      // core 0.5.0 reads no canary, so with 1 each decoy call spent a unit. With 0 it spends no
      // unit, but on 0.5.0 it still counts one use on `perMinute` (ruling R16: uses, not units).
      units: canary === true ? 0 : (units ?? 1),
      ...(source === undefined ? {} : { source }),
      ...(summary === undefined ? {} : { summary: summary as NonNullable<ToolRule["summary"]> }),
      ...(canary === undefined ? {} : { canary }),
      ...(approval === undefined ? {} : { approval }),
    });
  }
  return tools;
}

/**
 * The bytes of the request body `body`, or null for a body above
 * `AGENT_BODY_MAX_BYTES` or a read that failed. A `content-length` above
 * the cap refuses before the read. The read counts each chunk and stops at
 * the first byte above the cap, so a chunked body is never held whole.
 */
async function bodyBytes(
  headers: Headers,
  body: ReadableStream<Uint8Array> | null,
): Promise<Uint8Array<ArrayBuffer> | null> {
  const length = headers.get("content-length");
  if (length !== null && /^[0-9]+$/.test(length) && Number(length) > AGENT_BODY_MAX_BYTES) {
    await body?.cancel().catch(() => {});
    return null;
  }
  try {
    return await cappedBytes(body, AGENT_BODY_MAX_BYTES);
  } catch {
    return null;
  }
}

/**
 * True when one object of `text` holds one key twice, also when one copy
 * spells the key with an escape. `text` is JSON that `JSON.parse` read.
 * Parsers differ on a duplicate: `JSON.parse` keeps the last value, and
 * others keep the first. So the guard and a handler with its own parser
 * could read two tool names from one body. RFC 8259 section 4 leaves the
 * answer to each parser, and I-JSON (RFC 7493 section 2.3) forbids the
 * duplicate (both read 2026-11-27).
 */
function hasDuplicateKey(text: string): boolean {
  // One entry for each open object (its keys) or array (null).
  const open: (Set<string> | null)[] = [];
  let atKey = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"') {
      let end = i + 1;
      while (text[end] !== '"') end += text[end] === "\\" ? 2 : 1;
      const keys = open.at(-1);
      if (atKey && keys) {
        const key = JSON.parse(text.slice(i, end + 1)) as string;
        if (keys.has(key)) return true;
        keys.add(key);
        atKey = false;
      }
      i = end;
    } else if (c === "{") {
      open.push(new Set());
      atKey = true;
    } else if (c === "[") {
      open.push(null);
      atKey = false;
    } else if (c === "}" || c === "]") {
      open.pop();
      atKey = false;
    } else if (c === ",") {
      atKey = open.at(-1) instanceof Set;
    } else if (c === ":") {
      atKey = false;
    }
  }
  return false;
}

/*
 * The wait of an approval (plan 14c, contract section 9, rulings A16 and
 * A30). The MCP specification, read 2026-12-10 (the `.md` pages of
 * modelcontextprotocol.io):
 * - 2026-07-28, "Base Protocol", "_meta": each request carries
 *   `io.modelcontextprotocol/protocolVersion` (a string) and
 *   `io.modelcontextprotocol/clientCapabilities` in `params._meta`. A key
 *   such as `com.authtempo/approval-id` has a prefix that is not reserved.
 *   "Requests MUST include a string or integer ID", never null.
 * - 2026-07-28, "Streamable HTTP", "Protocol Version Header": each POST has
 *   `MCP-Protocol-Version`, and it "MUST match" the `_meta` revision.
 * - 2026-07-28, "Client Features", "Elicitation", "Capabilities": URL mode
 *   needs `elicitation.url`; "Servers MUST NOT send elicitation requests
 *   with modes that are not supported by the client".
 * - 2026-07-28, "Multi Round-Trip Requests": the result `{ resultType:
 *   "input_required", inputRequests }`; keys of `inputRequests` are
 *   "server-assigned string identifiers"; the retry has a new `id` and
 *   `params.inputResponses`; a server "MUST treat requestState as an
 *   attacker-controlled input". The guard sends no `requestState` and
 *   reads none (ruling A30 (1)): core finds the approval by the action.
 * - 2026-07-28, "Elicitation", "Response Actions": `accept`, `decline`,
 *   `cancel`; accept "does not mean that the interaction is complete".
 * - 2026-07-28, "Base Protocol", "Error Codes": `-32042` is "URL
 *   elicitation required (2025-11-25 only)".
 * - 2025-11-25, "Elicitation", "Capabilities": the capability is declared
 *   at `initialize`, so the guard, which keeps no session, cannot see it:
 *   the option `urlElicitation2025` states it (ruling A30 (3)).
 *   "URL Elicitation Required Error": the error `-32042` with
 *   `data.elicitations` of URL mode, each with an `elicitationId`.
 * - 2025-11-25, "Transports", "Protocol Version Header": the client sends
 *   `MCP-Protocol-Version` on each request after `initialize`.
 */

/** The `_meta` key of the revision of a request (MCP 2026-07-28). */
const META_VERSION = "io.modelcontextprotocol/protocolVersion";
/** The `_meta` key of the client capabilities of a request (MCP 2026-07-28). */
const META_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities";
/** The `_meta` key of the approval id of a retry (contract section 9). */
const META_APPROVAL_ID = "com.authtempo/approval-id";
/** The key of the guard in `inputRequests` and `inputResponses` (ruling A30). */
const INPUT_KEY = "authtempo-approval";

/** The own value of `key` of an object, else undefined. A key of the prototype never counts. */
const own = (value: unknown, key: string): unknown =>
  isObject(value) && Object.hasOwn(value, key) ? value[key] : undefined;

/** One JSON-RPC message as the guard reads it. Each value comes from the client. */
interface Message {
  method: string;
  name: unknown;
  /** `params.arguments` as parsed, or undefined when `params` has no own key `arguments`. */
  args: unknown;
  /** The `id`: a string or a safe integer, else null (no `id`, null, a fraction, another type). */
  id: string | number | null;
  /** `params._meta` protocolVersion as sent, or undefined when there is none. */
  revision: unknown;
  /** True when `clientCapabilities.elicitation.url` of `params._meta` is an object. */
  urlElicitation: boolean;
  /**
   * The approval id of `params._meta` when it has the id form of core
   * (`APPROVAL_ID_RE`), else null: a value of another form names no
   * approval, so the call goes on as a call with no id.
   */
  approvalId: string | null;
  /** `params.inputResponses["authtempo-approval"].action` as sent, or undefined. */
  inputAction: unknown;
}

/**
 * One JSON-RPC message, or null for a body that is not one JSON object
 * with a string `method`. A batch array, a body that is not UTF-8, and a
 * duplicate key are null. MCP revision 2026-07-28 (read 2026-11-27): a
 * message is UTF-8 ("Transports", "Messages"), and the body of a POST is a
 * single JSON-RPC request or notification ("Streamable HTTP", "Sending
 * Messages" item 4), so it is never a batch. A tool call has `method`
 * `tools/call` and the tool in `params.name` ("Tools", "Calling Tools"),
 * and its arguments in `params.arguments`. Plan 14c adds the `id` and the
 * reads of `_meta` and `inputResponses` (the comment above). A value of a
 * wrong type reads as absent; no read throws.
 */
function readMessage(bytes: Uint8Array): Message | null {
  let text: string;
  let value: unknown;
  try {
    // `fatal`: a byte that is not UTF-8 throws. `Request.json()` reads it as U+FFFD instead.
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    value = JSON.parse(text);
  } catch {
    return null;
  }
  if (!isObject(value) || typeof value.method !== "string" || hasDuplicateKey(text)) return null;
  const params = isObject(value.params) ? value.params : null;
  const id = own(value, "id");
  const meta = own(params, "_meta");
  const approvalId = own(meta, META_APPROVAL_ID);
  return {
    method: value.method,
    name: params?.name,
    args: params !== null && Object.hasOwn(params, "arguments") ? params.arguments : undefined,
    id: typeof id === "string" || Number.isSafeInteger(id) ? (id as string | number) : null,
    revision: own(meta, META_VERSION),
    urlElicitation: isObject(own(own(own(meta, META_CAPABILITIES), "elicitation"), "url")),
    approvalId:
      typeof approvalId === "string" && APPROVAL_ID_RE.test(approvalId) ? approvalId : null,
    inputAction: own(own(own(params, "inputResponses"), INPUT_KEY), "action"),
  };
}

/**
 * The HTTP methods of an agent token that carry no tool call, so the
 * handler runs with no use check (ruling T12-R3). POST takes the body rule.
 * Each other method is a deny: a handler that ignores the HTTP method must
 * not run a tool call of a PUT body with no use check. For the same reason,
 * one of these methods with a body that is not empty is a deny too (ruling
 * T12-R6): a Fetch `Request` can carry a body on DELETE and OPTIONS.
 */
const NO_CALL_METHODS: readonly string[] = ["GET", "HEAD", "DELETE", "OPTIONS"];

/**
 * The value of an `Mcp-Name` header as the client meant it, or null for a
 * Base64 sentinel that does not decode as Base64 of UTF-8. MCP revision
 * 2026-07-28, "Streamable HTTP", "Value Encoding" (read 2026-11-27): a name
 * that is not plain ASCII, or that has a space at an end, comes as
 * `=?base64?<Base64 of UTF-8>?=`, and a server MUST decode it before the
 * compare. The markers are case-sensitive. The decode keeps a leading BOM
 * (`ignoreBOM`), so the value is the exact text of the bytes. A value
 * shorter than the two markers holds no encoded text, so it is the literal
 * name.
 */
function headerName(value: string): string | null {
  if (!(value.startsWith("=?base64?") && value.endsWith("?=") && value.length >= 11)) return value;
  try {
    const binary = atob(value.slice(9, -2));
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return null;
  }
}

/**
 * True when an MCP header of the request differs from the body (ruling
 * T12-R1). MCP revision 2026-07-28, "Streamable HTTP", read 2026-11-27:
 * `Mcp-Method` mirrors `method` for all requests, and `Mcp-Name` mirrors
 * `params.name` or `params.uri` for `tools/call`, `resources/read`, and
 * `prompts/get`. "These headers are REQUIRED for compliance." "Servers that
 * process the request body MUST reject requests where the values specified
 * in the headers do not match", with `400 Bad Request` and the JSON-RPC
 * error code -32020. The guard answers its one deny form for an agent token
 * in place of that 400: 403 `unreadable_request`.
 *
 * An absent header changes nothing: a client of an older revision sends
 * none. The compare is exact, so case counts ("Header values ... are
 * case-sensitive"). The Fetch `Headers` object strips the white space at
 * each end of a value, as the HTTP layer does, so the guard compares that
 * stripped value; a name with a space at an end comes Base64-encoded. The
 * guard checks `Mcp-Name` only for `tools/call`: for another method the
 * guard checks no name and asks no use check, and `Mcp-Method` must still
 * agree with the body. So a router that reads both headers sees the method
 * of the body.
 *
 * `Headers` joins two field lines of one name with ", ". No MCP method name
 * holds a comma, so an `Mcp-Method` with a comma is a mismatch: a router
 * that reads one of the lines could see `tools/call` where the guard saw
 * another method.
 */
function headersDiffer(request: Request, message: { method: string; name: unknown }): boolean {
  const method = request.headers.get("mcp-method");
  if (method !== null && (method.includes(",") || method !== message.method)) return true;
  const name = request.headers.get("mcp-name");
  if (name === null || message.method !== "tools/call") return false;
  return headerName(name) !== message.name;
}

/**
 * True for a body `method` that is not `tools/call` but reads as it after a
 * Unicode NFKC normalize, a trim, and a case change in either direction
 * (ruling T12-R3). So `"Tools/Call"`, `"toolſ/call"` (U+017F), and
 * `"ｔools/call"` (U+FF54) are near. A handler that folds the name would run
 * a tool call that the guard did not check.
 */
const nearToolCall = (method: string): boolean => {
  if (method === "tools/call") return false;
  const folded = method.normalize("NFKC").trim();
  return folded.toLowerCase() === "tools/call" || folded.toUpperCase() === "TOOLS/CALL";
};

/**
 * The 403 of an agent token that the guard refuses. No `WWW-Authenticate`:
 * a scope challenge makes a client start a new authorization, and that does
 * not help. Plans 14b and 14c add body fields; `error` and `reason` keep
 * their meaning.
 */
function agentDenied(
  reason: GuardReason | (UseAnswer & { decision: "deny" })["reason"],
  more: Record<string, string | number> = {},
): Response {
  return new Response(JSON.stringify({ error: "agent_denied", reason, ...more }), {
    status: 403,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
}

type Wait = UseAnswer & { decision: "wait" };

/** The forms of the answer to a wait. */
type WaitForm = "input_required" | "-32021" | "-32042" | "403";

/**
 * The form of the answer to a wait (contract section 9, ruling A30):
 * - `input_required`: the header `MCP-Protocol-Version` and the `_meta`
 *   revision are both `2026-07-28`, and the client supports URL mode.
 * - `-32021`: the header and the `_meta` revision are both `2026-07-28`,
 *   and the client does not declare URL mode. The guard must not send a
 *   URL elicitation to it, and the specification gives this error for a
 *   capability that the client did not declare (the comment below).
 * - `-32042`: the header is `2025-11-25` and the app set
 *   `urlElicitation2025`.
 * - `403`: each other request. Also a request with no usable `id`, and a
 *   `_meta` revision that differs from the header: an MCP server refuses
 *   such a request (400, `-32020`), so a JSON-RPC answer has no reader.
 */
function waitFormOf(request: Request, message: Message, urlElicitation2025: boolean): WaitForm {
  if (message.id === null) return "403";
  const header = request.headers.get("mcp-protocol-version");
  if (message.revision !== undefined && message.revision !== header) return "403";
  if (header === "2026-07-28" && message.revision === "2026-07-28")
    return message.urlElicitation ? "input_required" : "-32021";
  if (header === "2025-11-25" && urlElicitation2025) return "-32042";
  return "403";
}

/*
 * The error of a missing client capability. MCP specification 2026-07-28,
 * read 2026-12-10 (the `.md` pages of modelcontextprotocol.io):
 * - "Base Protocol" (`/specification/2026-07-28/basic`), "Per-request
 *   protocol fields": "If processing a request requires a capability the
 *   client did not include in io.modelcontextprotocol/clientCapabilities,
 *   the server MUST return a MissingRequiredClientCapabilityError (-32021)
 *   whose data.requiredCapabilities lists the missing capabilities. On
 *   HTTP, the response status MUST be 400 Bad Request."
 * - "Base Protocol", "Error Codes": `-32020` HeaderMismatch, `-32021`
 *   MissingRequiredClientCapability, `-32022` UnsupportedProtocolVersion.
 *   "Error responses MAY include a data member with additional information
 *   of any type." The schema gives `data: { requiredCapabilities:
 *   ClientCapabilities }` and no rule against other keys, and the `data` of
 *   the base `Error` is "defined by the sender". So the four approval
 *   fields stand beside `requiredCapabilities`: a client that shows the
 *   error can still give the person the URL.
 * - "Client Features", "Elicitation" (`/specification/2026-07-28/client/
 *   elicitation`), "Capabilities": URL mode needs `elicitation.url`; an
 *   empty `elicitation` object is form mode only; "Servers MUST NOT send
 *   elicitation requests with modes that are not supported by the client".
 * - The schema example of the error has the message "Server requires the
 *   elicitation capability for this request". The message below names the
 *   mode too.
 */

/** The `requiredCapabilities` of the error `-32021` of a wait: URL elicitation. */
const URL_ELICITATION = { elicitation: { url: {} } };

/**
 * The answer to a wait in the form of `waitFormOf`. The JSON-RPC forms have
 * the `id` of the request, with its type: `input_required` and `-32042`
 * with status 200, and `-32021` with status 400. The URL elicitation sends
 * the user to `approval_url`, the page of core that checks the user's
 * session (MCP 2026-07-28, "Elicitation", "Phishing").
 */
function waitAnswer(
  form: WaitForm,
  id: string | number | null,
  wait: Wait,
  message: string,
): Response {
  const fields = {
    approval_id: wait.approval_id,
    approval_url: wait.approval_url,
    interval: wait.interval,
    expires_in: wait.expires_in,
  };
  if (form === "403" || id === null) return agentDenied("approval_required", fields);
  const url = wait.approval_url;
  const body =
    form === "input_required"
      ? {
          jsonrpc: "2.0",
          id,
          result: {
            resultType: "input_required",
            inputRequests: {
              [INPUT_KEY]: { method: "elicitation/create", params: { mode: "url", url, message } },
            },
          },
        }
      : form === "-32021"
        ? {
            jsonrpc: "2.0",
            id,
            error: {
              code: -32021,
              message: "Server requires the elicitation capability with URL mode for this request",
              data: { requiredCapabilities: URL_ELICITATION, ...fields },
            },
          }
        : {
            jsonrpc: "2.0",
            id,
            error: {
              code: -32042,
              message: "This request requires more information.",
              data: {
                elicitations: [{ mode: "url", elicitationId: wait.approval_id, url, message }],
              },
            },
          };
  return new Response(JSON.stringify(body), {
    status: form === "-32021" ? 400 : 200,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
}

/**
 * True for a retry of revision 2026-07-28 where the user declined or
 * cancelled the URL elicitation of the guard. The guard then asks no use
 * check: "Servers MUST handle cases where the user declines or cancels".
 */
function declined(request: Request, message: Message): boolean {
  const header = request.headers.get("mcp-protocol-version");
  return (
    header === "2026-07-28" &&
    message.revision === "2026-07-28" &&
    (message.inputAction === "decline" || message.inputAction === "cancel")
  );
}

/**
 * The text of a wait for the user: the tool name and the summary of this
 * call, and no more (ruling A37 (2)). The resource server wrote the
 * summary, as a text or from the arguments by its function, so the agent
 * does not write it. The guard copies no other value of the arguments: a
 * client shows the text, and an argument can hold a secret or a text that
 * misleads.
 */
function waitMessage(tool: string, summary: string | undefined): string {
  const tail = summary === undefined ? "" : `: ${summary}`;
  return `Approve the call of the tool ${JSON.stringify(tool)}${tail}.`;
}

/**
 * The summary of one call (ruling A37 (2)): the text of the rule, the
 * result of its function for `args`, or undefined when the rule has none.
 * Null for a throw and for a result that breaks the text rule of
 * `summaryHolds`: not a string (a Promise too), empty, above `SUMMARY_MAX`,
 * or with a refused character. A long result is null, never cut: a cut
 * text can hide the part that the person must check.
 */
function summaryOf(rule: ToolRule, args: unknown): string | undefined | null {
  if (typeof rule.summary !== "function") return rule.summary;
  let result: unknown;
  try {
    result = rule.summary(args);
  } catch {
    return null;
  }
  // A Promise (a transpiled async function, or a plain function that answers one) is a wrong
  // result. Its rejection must not be an unhandled one.
  if (result instanceof Promise) result.catch(() => {});
  return summaryHolds(result) ? result : null;
}

/**
 * Wraps the handler of an MCP route. The handler runs only for an OAuth access token
 * of `options.resource` that holds every entry of `options.scopes`.
 * A wrong option throws here, not at each request.
 *
 * For an agent token (`caller.agent` not null, plan 14a, rulings R8 and R9):
 * 1. With no `tools` option: 403, reason `tool_not_listed`.
 * 2. GET, HEAD, DELETE, and OPTIONS: the handler runs. Each other method
 *    but POST: 403, reason `unreadable_request` (ruling T12-R3).
 * 3. The body must be one JSON object of at most `AGENT_BODY_MAX_BYTES`
 *    with a string `method`. A `method` that is `tools/call` only after a
 *    trim and a lower case, and an `Mcp-Method` or `Mcp-Name` header that
 *    differs from the body (ruling T12-R1), are refused too. Else 403,
 *    reason `unreadable_request`.
 * 4. A `method` other than `tools/call`: the handler runs, with the same body.
 * 5. A `params.name` that is not a key of `tools`: 403, reason `tool_not_listed`.
 * 6. The use check decides: allow runs the handler with the same body, deny
 *    is 403 with its reason, and a failed call is 503. A deny `canary` is the
 *    403 of rule 5 (ruling C7).
 * 7. A tool with `canary: true` (plan 14b, P-R3): the use check runs, and
 *    then each answer and a failed call give the 403 of rule 5. The handler
 *    never runs.
 * 8. Plan 14c. A retry of revision 2026-07-28 that declined or cancelled the
 *    approval: 403 `approval_required`, with no use check. A tool with
 *    `approval: "always"` and arguments above 8192 canonical bytes: 403
 *    `approval_unbound`, with no use check. An allow with no `approval_id`
 *    for such a tool: 403 `approval_unsupported` (core 0.6.0). A wait: the
 *    form of the client's MCP revision (`waitFormOf`); a 2026-07-28 request
 *    with no URL elicitation gets 400 and the JSON-RPC error `-32021`. The
 *    handler never runs on a wait.
 * 9. Ruling A37 (2). A `summary` function runs one time for each call that
 *    goes to the use check, after the rules above. A throw or a wrong
 *    result: 503, with no use check. For a decoy the use check still runs,
 *    with no summary.
 * The guard reads the body one time and gives the handler a new request
 * with the same bytes. A token of no grant takes the path of before: no
 * body read and no use check.
 */
export function requireMcpAuth(
  source: McpSource,
  handler: (request: Request, caller: McpCaller) => Response | Promise<Response>,
  options: {
    /** The resource of this MCP server: an `oauth.resources` entry of the auth app. */
    resource: string;
    /** The scopes that every request needs. A caller without one of them gets 403. */
    scopes?: readonly string[];
    /** The scopes that the 401 names, so a client asks for them. Default: `scopes`. */
    challengeScopes?: readonly string[];
    /**
     * The tools that an agent token may call on this route, by the name of
     * `tools/call`, each with the effect and the units of the use check
     * (plan 14a). Without it an agent token gets 403. A token of no grant
     * does not read it. A Verifier source needs the `agentUse` option.
     */
    tools?: Readonly<Record<string, McpTool>>;
    /**
     * Plan 14c (ruling A30 (3)). True: each client of MCP revision
     * 2025-11-25 of this route supports URL elicitation, so a wait answers
     * the JSON-RPC error `-32042` to a request with that revision. A client
     * of that revision declares the capability at `initialize`, and the
     * guard keeps no session, so the app states it here. Default false:
     * such a request gets the 403 form, which holds the URL too.
     */
    urlElicitation2025?: boolean;
  },
): (request: Request) => Promise<Response> {
  const { resource } = options;
  checkResource(resource);
  if (options.urlElicitation2025 !== undefined && typeof options.urlElicitation2025 !== "boolean")
    throw new Error("authtempo verify: the option urlElicitation2025 takes true or false only");
  const urlElicitation2025 = options.urlElicitation2025 === true;
  const scopes = options.scopes ? [...options.scopes] : undefined;
  const challengeScopes = options.challengeScopes ? [...options.challengeScopes] : scopes;
  // The challenge rule refuses offline_access, a quote, and an empty list. Check both lists now.
  if (scopes !== undefined) bearerChallenge({ resource, scope: scopes });
  if (challengeScopes !== undefined) bearerChallenge({ resource, scope: challengeScopes });
  const challenge = { resource, scope: challengeScopes };
  // A Verifier writes its own 401 and 403: it knows the scheme of the request and its DPoP algs.
  const verifier = "verifyRequest" in source ? source : null;
  // Ruling A35 (3): the origin of the issuer, so the guard reads a wait only with an
  // `approval_url` of it. A Verifier of `createVerifier` knows its issuer; core's `auth` has
  // `baseURL`. Null (another maker, or no `baseURL`): each wait reads as `invalid_token`.
  const coreBaseURL = verifier ? undefined : (source as McpCoreSource).baseURL;
  const issuerOrigin = verifier
    ? issuerOriginOf(verifier)
    : typeof coreBaseURL === "string" && URL.canParse(coreBaseURL)
      ? new URL(coreBaseURL).origin
      : null;
  const tools = options.tools === undefined ? null : toolsOf(options.tools);
  // Each tool call of an agent token needs a use check, so a source with none throws now.
  if (tools !== null && verifier && typeof verifier.agentUse !== "function")
    throw new Error(
      "authtempo verify: tools needs a Verifier with the agentUse option, so each tool call of an agent token asks the use check",
    );
  if (
    tools !== null &&
    !verifier &&
    typeof (source as McpCoreSource).api?.agents?.use !== "function"
  )
    throw new Error(
      "authtempo verify: tools needs core's auth.api.agents.use; it is there while agents is on",
    );
  // Core's auth gives the wrapper no algs, and RFC 9449 makes `algs` a SHOULD. So for a
  // DPoP request, the core source writes the DPoP challenge with no `algs` (section 7.2).
  const refused = (request: Request): Response => {
    if (verifier) return verifier.unauthorized({ ...challenge, request });
    if (readDpopToken(request) === null)
      return unauthorizedResponse({ ...challenge, invalidToken: true });
    return unauthorizedWith(
      `${bearerChallenge(challenge)}, ${dpopChallenge({ ...challenge, error: "invalid_token" })}`,
    );
  };
  const tooFew = (request: Request, scope: readonly string[]): Response => {
    if (verifier) return verifier.insufficientScope({ resource, scope, request });
    if (readDpopToken(request) === null) return insufficientScopeResponse({ resource, scope });
    return insufficientScopeWith(dpopChallenge({ resource, scope, error: "insufficient_scope" }));
  };

  /**
   * The use check of one tool call: the answer, or "failed" for a call that
   * got no decision. Core takes the caller that `auth.caller` answered, and
   * the use route takes the token only (ruling R12): the proof was checked.
   *
   * `details` is the arguments of the call when they can bind (`agentGate`
   * checks it with `detailsText`), else undefined: then no `details` go, and the
   * use goes on with no `detailsHash` (P-R4). `approvalId` is the approval
   * id of the retry, or null. The fields of `rule` go as they are, with
   * `approval` among them (plan 14c), but `summary`: `summary` is the
   * summary of this call (`summaryOf`), or undefined for none.
   */
  const askUse = async (
    request: Request,
    raw: unknown,
    tool: string,
    rule: ToolRule,
    summary: string | undefined,
    details: unknown,
    approvalId: string | null,
  ): Promise<UseAnswer | "failed"> => {
    const { summary: _ofRule, ...fields } = rule;
    const input = {
      tool,
      ...fields,
      ...(summary === undefined ? {} : { summary }),
      ...(details === undefined ? {} : { details }),
      ...(approvalId === null ? {} : { approvalId }),
    };
    try {
      if (verifier) {
        const token = readDpopToken(request) ?? readBearer(request);
        if (token === null || !verifier.agentUse) return "failed";
        const r = await verifier.agentUse({ token, ...input });
        return r.ok ? readUseAnswer(r.value, issuerOrigin) : "failed";
      }
      const agents = (source as McpCoreSource).api?.agents;
      if (!agents) return "failed";
      const r: unknown = await agents.use({ caller: raw, ...input });
      // Core answers a Result. A failed Result (such as invalid_body) is a failed call.
      if (!isObject(r) || r.ok !== true) return "failed";
      return readUseAnswer(r.value, issuerOrigin);
    } catch {
      return "failed";
    }
  };

  /** The rule of an agent token: the response to send, or the request for the handler. */
  const agentGate = async (request: Request, raw: unknown): Promise<Request | Response> => {
    // Rule 1 (R9): a route that lists no tool lists none for this token.
    if (tools === null) return agentDenied("tool_not_listed");
    // The one raw read of a request body in this package (core's test/body-reads.test.ts).
    const body = request.body;
    if (NO_CALL_METHODS.includes(request.method)) {
      if (body === null) return request;
      // T12-R6: a body on such a method is a deny. A server adapter can give an empty
      // stream to each DELETE, so an empty body is no body.
      const empty = await bodyBytes(request.headers, body);
      return empty?.byteLength === 0
        ? new Request(request, { body: empty })
        : agentDenied("unreadable_request");
    }
    if (request.method !== "POST") return agentDenied("unreadable_request");
    const bytes = await bodyBytes(request.headers, body);
    const message = bytes === null ? null : readMessage(bytes);
    if (bytes === null || message === null) return agentDenied("unreadable_request");
    if (nearToolCall(message.method) || headersDiffer(request, message))
      return agentDenied("unreadable_request");
    // The body is read, so the handler gets a new request with the same bytes.
    const same = new Request(request, { body: bytes });
    if (message.method !== "tools/call") return same;
    const rule = typeof message.name === "string" ? tools.get(message.name) : undefined;
    if (typeof message.name !== "string" || rule === undefined)
      return agentDenied("tool_not_listed");
    // Ruling A25: a call with no arguments is an exact action, the empty object, for each tool.
    const args = message.args === undefined ? {} : message.args;
    // The one check of "bound or not" (ruling A35): no canonical JSON inside the byte budget,
    // or an integer outside the safe range, cannot bind. The walk stops at the byte budget
    // (ruling C26), so a later walk, in `agentUseCall` or in core, reads at most that many bytes.
    const text = detailsText(args);
    const fits = text !== null;
    // A decoy skips the two rules of plan 14c below: the use check must run, so core trips
    // the grant. For the same reason it sends no approval id: core refuses a wrong id before
    // its rules, so an agent could stop the trip with one. A decoy has no `approval` (toolsOf
    // refuses the key), so it never gets `approval_unbound` and sends no `approval`.
    if (rule.canary !== true) {
      // The user declined or cancelled the approval: no use check, and so no new approval.
      if (declined(request, message)) return agentDenied("approval_required");
      // Rulings A4 and A35 (1): an approval binds to the arguments. Arguments that cannot
      // bind (no canonical JSON inside 8192 bytes, or an unsafe integer) cannot get one.
      if (rule.approval === "always" && !fits) return agentDenied("approval_unbound");
    }
    // Ruling A37 (2): the summary of this call. The function runs only here, so only for a
    // call that goes to the use check. For bound arguments it gets its own parse of the
    // details text: a function that changes its input cannot change the details that bind.
    // Unbound arguments go with no details, so it gets the parse of the body.
    const summary = summaryOf(rule, text === null ? args : JSON.parse(text));
    // A throw or a wrong result: 503, as for a use check with no decision, and no handler.
    // A decoy goes on with no summary, so core still trips the grant, and the answer stays
    // the 403 of an unknown tool: an agent that shapes the arguments cannot stop the trip.
    if (summary === null && rule.canary !== true) return new Response(null, { status: 503 });
    const approvalId = rule.canary === true ? null : message.approvalId;
    const answer = await askUse(
      request,
      raw,
      message.name,
      rule,
      summary ?? undefined,
      fits ? args : undefined,
      approvalId,
    );
    // A decoy (P-R3, ruling C7): the use check ran, so core trips the grant. Each answer,
    // an allow of core 0.5.0 and a failed call too, gives the 403 of a tool that is not
    // listed. So the agent cannot tell a decoy from a name of no tool, and the handler
    // never runs the decoy.
    if (rule.canary === true) return agentDenied("tool_not_listed");
    // No decision: 503, as for a source that did not answer. Never the handler.
    if (answer === "failed") return new Response(null, { status: 503 });
    if (answer.decision === "allow") {
      // Ruling A6: core 0.6.0 ignores `approval` and allows with no approval. An allow
      // after an approval carries its id, so an allow with none ran no approval.
      if (rule.approval === "always" && answer.approval_id === undefined)
        return agentDenied("approval_unsupported");
      return same;
    }
    if (answer.decision === "wait")
      return waitAnswer(
        waitFormOf(request, message, urlElicitation2025),
        message.id,
        answer,
        waitMessage(message.name, summary ?? undefined),
      );
    // Core answers `canary` only for a call with `canary: true`. A core that answers it for
    // another tool gets the same 403, so the reason never tells the agent of a trap.
    return agentDenied(answer.reason === "canary" ? "tool_not_listed" : answer.reason);
  };

  return async (request) => {
    // No bearer and no DPoP token: the plain 401. A session cookie is no credential here.
    if (readBearer(request) === null && readDpopToken(request) === null)
      return verifier ? verifier.unauthorized(challenge) : unauthorizedResponse(challenge);
    const called = await callerOf(source, request);
    // The auth app or its database did not answer: 503, never 401, and no detail.
    if (called === "failed") return new Response(null, { status: 503 });
    if (called === null) return refused(request);
    const { caller } = called;
    // A token for another resource of the same issuer.
    if (caller.resource !== resource) return refused(request);
    // Spec 20 item 17: the 403 names every scope of the operation, not only the missing ones.
    if (scopes !== undefined && !scopes.every((s) => caller.scopes.includes(s)))
      return tooFew(request, scopes);
    let forHandler = request;
    if (caller.agent !== null) {
      const gate = await agentGate(request, called.raw);
      if (gate instanceof Response) return gate;
      forHandler = gate;
    }
    try {
      return await handler(forHandler, caller);
    } catch (e) {
      if (e instanceof McpScopeError) return tooFew(request, e.scopes);
      throw e;
    }
  };
}
