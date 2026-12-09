import type { AuthConfig } from "@authtempo/core";
import { canonicalJson } from "@authtempo/core/credentials";
import { describe, expect, it } from "vitest";
import { agentText } from "../../core/src/primitives/text.js";
import { AGENT_DETAILS_MAX_BYTES, AGENT_SUMMARY_MAX } from "../../core/src/schema.js";
import { AGENT_DETAILS_MAX_BYTES as GUARD_DETAILS_MAX, SUMMARY_MAX } from "../src/agent-use.js";
import { createVerifier } from "../src/index.js";
import { type McpSource, type McpTool, requireMcpAuth } from "../src/mcp.js";
import {
  agentToken,
  ISSUER,
  type MadeClient,
  MCP,
  makeServer,
  type Server,
  signedIn,
  useClient,
} from "./harness.js";

/**
 * The guard and the tool keys of plan 14b (Task 10, rulings C7, C26, P-R3,
 * P-R4). A tool can name the `source` of its content, a `summary` for the
 * receipt, and `canary: true` for a decoy. For an agent token the guard
 * sends the call arguments as `details`, maps the deny `grant_tainted`, and
 * answers each call of a decoy tool as a call of an unknown tool.
 */

const SCOPES = { "mcp:tools": "Use the tools" };
const TOOLS = {
  save: { effect: "write" },
  fetch: { effect: "read", source: "untrusted", summary: "fetch a page" },
  export: { effect: "read", canary: true },
} satisfies Record<string, McpTool>;
const USE_PATH = `${ISSUER}/oauth/agents/use`;

/**
 * The world of a test. `agents` is the agents config of the server; absent, the defaults of
 * this release. A stand-in of core 0.5.0 passes `CORE_050_AGENTS`.
 */
async function world(agents?: AuthConfig["agents"]) {
  const server = makeServer({
    oauth: { resources: [MCP], scopes: SCOPES, registration: { cimd: false, dynamic: true } },
    ...(agents === undefined ? {} : { agents }),
  });
  const s = await signedIn(server);
  const agent = await agentToken(server, s.cookie, {
    scope: "mcp:tools",
    budget: { units: 10 },
  });
  const rs = await useClient(server, "mcp:tools");
  return { server, agent, rs };
}
type World = Awaited<ReturnType<typeof world>>;

/**
 * The agents config of a stand-in of core 0.5.0: it has no receipts, no taint, and no canary
 * (plan 14b). A server of this release with only the new form fields removed still records
 * each write under the default `record: "writes"` (plan 14b Task 5), and 0.5.0 never did.
 */
const CORE_050_AGENTS = { receipts: false, taint: false, canary: false } as const;

/** The input of one use check as the source got it, with no caller and no token. */
type Seen = Record<string, unknown>;

/**
 * Core's auth in process, read by structure. `use` replaces the answer of
 * core's `api.agents.use`. Each input is recorded without its caller.
 */
function coreSource(server: Server, use?: (input: Seen) => Promise<unknown>) {
  const agents = server.auth.api.agents;
  if (!agents) throw new Error("agents is off");
  const seen: Seen[] = [];
  const source: McpSource = {
    caller: (r: Request) => server.auth.caller(r),
    api: {
      agents: {
        async use(input: unknown) {
          const { caller: _caller, ...rest } = input as Seen;
          seen.push(rest);
          return use ? use(input as Seen) : agents.use(input as Parameters<typeof agents.use>[0]);
        },
      },
    },
  };
  return { source, seen };
}

/**
 * Core 0.5.0 in process. `useOfCaller` (`v0.5.0:packages/core/src/engine/agent-use.ts:230`)
 * gives its input to `checkedUse` (`:141` to `:151`), which reads `tool`, `effect`, and
 * `units` only, and `useGrant` (`:176`) runs the rules of `USE_RULE_ORDER` (`:41`): `live`,
 * `rate`, `budget`. So the double passes those three fields and the caller to core.
 */
function core050(server: Server) {
  const agents = server.auth.api.agents;
  if (!agents) throw new Error("agents is off");
  return coreSource(server, async (input) =>
    agents.use({
      caller: input.caller,
      tool: input.tool,
      effect: input.effect,
      units: input.units,
    } as Parameters<typeof agents.use>[0]),
  );
}

/** A Verifier with `agentUse`. `answer` replaces the answer of the use route. */
function verifierSource(
  server: Server,
  rs: MadeClient,
  answer?: (form: URLSearchParams, request: Request) => Response | Promise<Response>,
) {
  const seen: Seen[] = [];
  const forms: URLSearchParams[] = [];
  const fetch: Server["fetch"] = async (input, init) => {
    const r = new Request(input, init);
    if (r.url === USE_PATH) {
      const form = new URLSearchParams(await r.clone().text());
      forms.push(form);
      const { token: _token, ...rest } = Object.fromEntries(form);
      seen.push(rest);
      if (answer) return answer(form, r);
    }
    return server.fetch(input, init);
  };
  const source = createVerifier({
    issuer: ISSUER,
    resources: [MCP],
    accept: ["oauth"],
    fetch,
    clock: server.clock,
    agentUse: { clientId: rs.id, clientSecret: rs.secret },
  });
  return { source, seen, forms };
}

/**
 * The use route of core 0.5.0 over HTTP (`v0.5.0:packages/core/src/http/routes/agents.ts`).
 * - `:38` reads the form with `formParams` (`v0.5.0:.../http/routes/oauth.ts:112` to `:119`):
 *   the form type, each key once, and no NUL or lone surrogate. Else `:39` answers 400
 *   `invalid_request`.
 * - `:55` reads the fields with `useFieldsOf` (`v0.5.0:.../engine/agent-use.ts:259` to
 *   `:269`): `token`, `tool`, `effect`, and `units` only. It ignores each other field.
 * - `:57` answers `useOfToken` (`:282`): the rules `live`, `rate`, `budget` on the grant.
 * The double checks the form as `formParams` does, and then gives core a form with the four
 * fields only, so core decides as 0.5.0 does.
 */
function http050(server: Server, rs: MadeClient) {
  return verifierSource(server, rs, async (form, request) => {
    const type = request.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();
    const keys = [...form.keys()];
    const bad = [...form].some(
      ([k, v]) => `${k}${v}`.includes("\u0000") || /\p{Cs}/u.test(`${k}${v}`),
    );
    if (type !== "application/x-www-form-urlencoded" || new Set(keys).size !== keys.length || bad)
      return Response.json({ error: "invalid_request" }, { status: 400 });
    const read = new URLSearchParams();
    for (const key of ["token", "tool", "effect", "units"]) {
      const value = form.get(key);
      if (value !== null) read.set(key, value);
    }
    return server.fetch(USE_PATH, {
      method: "POST",
      headers: request.headers,
      body: read.toString(),
    });
  });
}

type SourceName = "core" | "verifier";
const sourceOf = (name: SourceName, w: World, answer?: Seen) =>
  name === "core"
    ? coreSource(w.server, answer ? async () => ({ ok: true, value: answer }) : undefined)
    : verifierSource(w.server, w.rs, answer ? () => Response.json(answer) : undefined);
const source050 = (name: SourceName, w: World) =>
  name === "core" ? core050(w.server) : http050(w.server, w.rs);

/** A handler that counts its runs. */
function recorder() {
  const seen: Request[] = [];
  return {
    seen,
    handler: async (request: Request) => {
      seen.push(request);
      return new Response("tools", { status: 200 });
    },
  };
}

/** A tools/call body; `args` undefined gives a call with no `arguments`. */
const callBody = (name: string, args?: unknown) =>
  JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: args === undefined ? { name } : { name, arguments: args },
  });

function post(token: string, body: string): Request {
  return new Request(MCP, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body,
  });
}

/** Each fact of a response that an agent can read: the status, each header, and the body. */
async function factsOf(res: Response) {
  return { status: res.status, headers: [...res.headers], body: await res.text() };
}

const UNKNOWN_TOOL = {
  status: 403,
  headers: [
    ["cache-control", "no-store"],
    ["content-type", "application/json"],
  ],
  body: '{"error":"agent_denied","reason":"tool_not_listed"}',
};

/** Arguments whose canonical JSON has exactly `bytes` UTF-8 bytes: `{"text":"aaa..."}`. */
function argsOf(bytes: number): { text: string } {
  return { text: "a".repeat(bytes - '{"text":""}'.length) };
}

describe("the tool keys of plan 14b (Task 10)", () => {
  const handler = () => new Response();
  const core = { caller: async () => null, api: { agents: { use: async () => null } } };
  const build = (tools: unknown) =>
    requireMcpAuth(core, handler, { resource: MCP, tools: tools as Record<string, McpTool> });

  it("builds a guard with source, summary, and canary", () => {
    expect(typeof build(TOOLS)).toBe("function");
    expect(
      typeof build({
        save: { effect: "write", units: 3, source: "trusted", summary: "a".repeat(200) },
      }),
    ).toBe("function");
  });

  it("tool keys: a wrong source, summary, or canary, or a key of no meaning, throws with the entry name", () => {
    const wrong: unknown[] = [
      // The four rows of the case table.
      { save: { effect: "write", source: "x" } },
      { save: { effect: "write", summary: "" } },
      { save: { effect: "write", canary: false } },
      { save: { effect: "write", unit: 1 } },
      // More wrong values.
      { save: { effect: "write", source: "Untrusted" } },
      { save: { effect: "write", source: null } },
      { save: { effect: "write", summary: "a".repeat(AGENT_SUMMARY_MAX + 1) } },
      { save: { effect: "write", summary: "a\u0000b" } },
      { save: { effect: "write", summary: "a‮b" } },
      { save: { effect: "write", summary: 7 } },
      { save: { effect: "write", canary: "true" } },
      { save: { effect: "write", canary: 1 } },
      { save: { effect: "write", canary: null } },
      { save: { effect: "write", details: {} } },
    ];
    for (const tools of wrong) expect(() => build(tools), JSON.stringify(tools)).toThrow(/ save /);
  });

  it("the summary rule of the guard equals the text rule of core with AGENT_SUMMARY_MAX", () => {
    expect(SUMMARY_MAX).toBe(AGENT_SUMMARY_MAX);
    const texts: unknown[] = [
      "fetch a page",
      "a".repeat(AGENT_SUMMARY_MAX),
      "a".repeat(AGENT_SUMMARY_MAX + 1),
      "",
      "a\u0000b",
      "a\u007fb",
      "a b",
      "a‌b",
      "a​b",
      "\ud800",
      "a�b",
      "Grüße 🙂",
      7,
      null,
    ];
    for (const summary of texts) {
      let built = true;
      try {
        build({ save: { effect: "write", summary } });
      } catch {
        built = false;
      }
      expect({ summary, built }).toEqual({
        summary,
        built: agentText(summary, AGENT_SUMMARY_MAX),
      });
    }
  });

  it("the summary counts UTF-16 code units (final review 1, finding 2): 100 emoji build, 101 throw, and the text says so", () => {
    const emoji = "\u{1F642}";
    expect(emoji.length).toBe(2);
    expect(typeof build({ save: { effect: "write", summary: emoji.repeat(100) } })).toBe(
      "function",
    );
    // 101 characters are 202 code units: over the cap of core, so the guard throws at the build.
    expect(() => build({ save: { effect: "write", summary: emoji.repeat(101) } })).toThrow(
      `needs summary as 1 to ${AGENT_SUMMARY_MAX} UTF-16 code units`,
    );
    expect(agentText(emoji.repeat(101), AGENT_SUMMARY_MAX)).toBe(false);
  });
});

describe.each(["core", "verifier"] as const)("the guard of plan 14b with the %s source", (name) => {
  it("fields sent: fetch sends source, summary, and the canonical JSON of its arguments as details", async () => {
    const w = await world();
    const { source, seen } = sourceOf(name, w);
    const r = recorder();
    const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
    const res = await route(post(w.agent.token, callBody("fetch", { url: "https://a.test" })));
    expect(res.status).toBe(200);
    // Other key order: the text is the canonical JSON (RFC 8785), so the keys sort.
    const other = { b: 1, a: [2, "x"] };
    expect((await route(post(w.agent.token, callBody("fetch", other)))).status).toBe(200);
    expect(r.seen).toHaveLength(2);
    if (name === "verifier") {
      expect(seen).toEqual([
        {
          tool: "fetch",
          effect: "read",
          units: "1",
          source: "untrusted",
          summary: "fetch a page",
          details: '{"url":"https://a.test"}',
        },
        {
          tool: "fetch",
          effect: "read",
          units: "1",
          source: "untrusted",
          summary: "fetch a page",
          details: '{"a":[2,"x"],"b":1}',
        },
      ]);
    } else {
      expect(seen).toEqual([
        {
          tool: "fetch",
          effect: "read",
          units: 1,
          source: "untrusted",
          summary: "fetch a page",
          details: { url: "https://a.test" },
        },
        {
          tool: "fetch",
          effect: "read",
          units: 1,
          source: "untrusted",
          summary: "fetch a page",
          details: other,
        },
      ]);
    }
  });

  it("no arguments: save with no arguments sends no details field", async () => {
    const w = await world();
    const { source, seen } = sourceOf(name, w);
    const r = recorder();
    const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
    expect((await route(post(w.agent.token, callBody("save")))).status).toBe(200);
    expect(seen).toEqual([{ tool: "save", effect: "write", units: name === "core" ? 1 : "1" }]);
    // No key at all: a key with the value undefined is not "no details field".
    expect(Object.keys(seen[0] ?? {})).toEqual(["tool", "effect", "units"]);
    expect(r.seen).toHaveLength(1);
  });

  it("large arguments: 9000 canonical bytes send no details; the use goes on and the handler runs", async () => {
    const w = await world();
    const { source, seen } = sourceOf(name, w);
    const r = recorder();
    const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
    expect([AGENT_DETAILS_MAX_BYTES, GUARD_DETAILS_MAX]).toEqual([8192, 8192]);
    const large = argsOf(9000);
    expect(canonicalJson(large)?.length).toBe(9000);
    expect((await route(post(w.agent.token, callBody("save", large)))).status).toBe(200);
    // At the limit exactly, the details go.
    const edge = argsOf(AGENT_DETAILS_MAX_BYTES);
    expect((await route(post(w.agent.token, callBody("save", edge)))).status).toBe(200);
    const units = name === "core" ? 1 : "1";
    expect(seen).toEqual([
      { tool: "save", effect: "write", units },
      {
        tool: "save",
        effect: "write",
        units,
        details: name === "core" ? edge : canonicalJson(edge),
      },
    ]);
    expect(r.seen).toHaveLength(2);
  });

  it("tainted: core answers deny grant_tainted, and the guard answers 403 grant_tainted", async () => {
    const w = await world();
    const { source, seen } = sourceOf(name, w, { decision: "deny", reason: "grant_tainted" });
    const r = recorder();
    const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
    expect(await factsOf(await route(post(w.agent.token, callBody("save", {}))))).toEqual({
      ...UNKNOWN_TOOL,
      body: '{"error":"agent_denied","reason":"grant_tainted"}',
    });
    expect(seen).toHaveLength(1);
    expect(r.seen).toEqual([]);
  });

  it("decoy: core answers deny canary, and the guard answers the bytes of an unknown tool", async () => {
    const w = await world();
    const { source, seen } = sourceOf(name, w, { decision: "deny", reason: "canary" });
    const r = recorder();
    const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
    const unknown = await factsOf(await route(post(w.agent.token, callBody("nope", {}))));
    expect(unknown).toEqual(UNKNOWN_TOOL);
    expect(await factsOf(await route(post(w.agent.token, callBody("export", {}))))).toEqual(
      unknown,
    );
    // The use check ran for the decoy, with the mark of ruling C7 and units 0 (final review 1,
    // finding 4).
    expect(seen).toEqual([
      {
        tool: "export",
        effect: "read",
        units: name === "core" ? 0 : "0",
        canary: name === "core" ? true : "true",
        details: name === "core" ? {} : "{}",
      },
    ]);
    expect(r.seen).toEqual([]);
  });

  it("decoy: a deny canary for a tool with no canary key also gives the 403 of an unknown tool", async () => {
    const w = await world();
    const { source } = sourceOf(name, w, { decision: "deny", reason: "canary" });
    const r = recorder();
    const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
    expect(await factsOf(await route(post(w.agent.token, callBody("save"))))).toEqual(UNKNOWN_TOOL);
    expect(r.seen).toEqual([]);
  });

  it("decoy allow: core 0.5.0 answers allow for export, and the guard still answers 403 tool_not_listed", async () => {
    const w = await world(CORE_050_AGENTS);
    const { source, seen } = source050(name, w);
    const r = recorder();
    const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
    expect(await factsOf(await route(post(w.agent.token, callBody("export"))))).toEqual(
      UNKNOWN_TOOL,
    );
    expect(seen).toHaveLength(1);
    expect(r.seen).toEqual([]);
    // Core 0.5.0 answered allow, and spent no unit: the guard sends units 0 for a decoy (final
    // review 1, finding 4). Before, this pin held 9.
    const row = await w.server.storage.findOne("agentGrant", [
      { field: "id", op: "eq", value: w.agent.grantId },
    ]);
    expect(row?.unitsLeft).toBe(10);
  });

  it("decoy: each answer of the use check, and a failed call, give the 403 of an unknown tool", async () => {
    const w = await world();
    const answers: unknown[] = [
      { decision: "allow" },
      { decision: "deny", reason: "grant_ended" },
      { decision: "deny", reason: "grant_tainted" },
      { decision: "wait" },
    ];
    for (const answer of answers) {
      const { source } = sourceOf(name, w, answer as Seen);
      const r = recorder();
      const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
      expect({
        answer,
        facts: await factsOf(await route(post(w.agent.token, callBody("export")))),
      }).toEqual({ answer, facts: UNKNOWN_TOOL });
      expect(r.seen).toEqual([]);
    }
    // A failed call: a real tool answers 503, and a decoy still answers as an unknown tool.
    const failed =
      name === "core"
        ? coreSource(w.server, async () => {
            throw new Error("the database does not answer");
          })
        : verifierSource(w.server, w.rs, () => new Response(null, { status: 500 }));
    const r = recorder();
    const route = requireMcpAuth(failed.source, r.handler, { resource: MCP, tools: TOOLS });
    expect((await route(post(w.agent.token, callBody("save")))).status).toBe(503);
    expect(await factsOf(await route(post(w.agent.token, callBody("export"))))).toEqual(
      UNKNOWN_TOOL,
    );
    expect(r.seen).toEqual([]);
  });

  it("0.5.0 row: core 0.5.0 reads token, tool, effect, units; fetch and save both allow with no taint, no receipt, no trip", async () => {
    const w = await world(CORE_050_AGENTS);
    const { source, seen } = source050(name, w);
    const r = recorder();
    const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
    expect(
      (await route(post(w.agent.token, callBody("fetch", { url: "https://a.test" })))).status,
    ).toBe(200);
    expect((await route(post(w.agent.token, callBody("save", { n: 1 })))).status).toBe(200);
    expect(r.seen).toHaveLength(2);
    // The guard sent the new fields; core 0.5.0 ignored them.
    expect(seen.map((s) => s.source)).toEqual(["untrusted", undefined]);
    const row = await w.server.storage.findOne("agentGrant", [
      { field: "id", op: "eq", value: w.agent.grantId },
    ]);
    expect({
      unitsLeft: row?.unitsLeft,
      seq: row?.seq,
      taintedAt: row?.taintedAt,
      taintedBy: row?.taintedBy,
      endedAt: row?.endedAt,
    }).toEqual({ unitsLeft: 8, seq: 0, taintedAt: null, taintedBy: null, endedAt: null });
    expect(
      await w.server.storage.findMany("agentReceipt", [
        { field: "grantId", op: "eq", value: w.agent.grantId },
      ]),
    ).toEqual([]);
  });

  it("0.5.0 row, decoy (final review 1, finding 4): three decoy calls answer the 403 of an unknown tool and spend no unit", async () => {
    const w = await world(CORE_050_AGENTS);
    const { source, seen } = source050(name, w);
    const r = recorder();
    const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
    for (let i = 0; i < 3; i++)
      expect(await factsOf(await route(post(w.agent.token, callBody("export", {}))))).toEqual(
        UNKNOWN_TOOL,
      );
    expect(r.seen).toEqual([]);
    // The guard sends units 0 for a decoy, so core 0.5.0, which reads no canary, spends nothing.
    expect(seen.map((s) => s.units)).toEqual(name === "core" ? [0, 0, 0] : ["0", "0", "0"]);
    const row = await w.server.storage.findOne("agentGrant", [
      { field: "id", op: "eq", value: w.agent.grantId },
    ]);
    expect({ unitsLeft: row?.unitsLeft, endedAt: row?.endedAt }).toEqual({
      unitsLeft: 10,
      endedAt: null,
    });
  });
});
