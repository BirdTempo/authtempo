import { canonicalJson } from "@authtempo/core/credentials";
import { describe, expect, it } from "vitest";
import { AGENT_DETAILS_MAX_BYTES } from "../../core/src/schema.js";
import { createVerifier } from "../src/index.js";
import { type McpSource, type McpTool, requireMcpAuth } from "../src/mcp.js";
import {
  accessToken,
  agentToken,
  ISSUER,
  MCP,
  makeServer,
  type Server,
  signedIn,
  useClient,
} from "./harness.js";

/**
 * The guard of plan 14c (Task 11): the key `approval`, the read of a retry,
 * and the three forms of a wait (contract section 9, rulings A4, A6, A16,
 * A25, A26, A30). Core is a double here: the rule `approval` of core is
 * Task 4. The guard sees each answer of the use check as core sends it.
 */

const SCOPES = { "mcp:tools": "Use the tools" };
const TOOLS = {
  send: { effect: "write", approval: "always", summary: "send a mail" },
  save: { effect: "write" },
  peek: { effect: "read", approval: "never" },
  export: { effect: "read", canary: true },
} satisfies Record<string, McpTool>;
const USE_PATH = `${ISSUER}/oauth/agents/use`;

/** An approval id of core's form (`APPROVAL_ID_RE`): `aa_` and 26 Crockford base32 characters. */
const ID = "aa_0123456789ABCDEFGHJKMNPQRS";
const URL_OF_ID = `${ISSUER}/oauth/approve?id=${ID}`;
const WAIT = {
  decision: "wait",
  approval_id: ID,
  approval_url: URL_OF_ID,
  interval: 5,
  expires_in: 600,
};
const MESSAGE = 'Approve the call of the tool "send": send a mail.';
/** Arguments with values that no answer of the guard may hold. */
const A = { to: "zq-secret-recipient@example.test", body: "zq-secret-body-91" };

const META_KEYS = {
  version: "io.modelcontextprotocol/protocolVersion",
  capabilities: "io.modelcontextprotocol/clientCapabilities",
  approvalId: "com.authtempo/approval-id",
} as const;
/** The `_meta` of a request of revision 2026-07-28 that supports URL elicitation. */
const META_2026 = {
  [META_KEYS.version]: "2026-07-28",
  [META_KEYS.capabilities]: { elicitation: { form: {}, url: {} } },
};
const H_2026 = { "mcp-protocol-version": "2026-07-28" };
const H_2025 = { "mcp-protocol-version": "2025-11-25" };

async function world() {
  const server = makeServer({
    oauth: { resources: [MCP], scopes: SCOPES, registration: { cimd: false, dynamic: true } },
  });
  const s = await signedIn(server);
  const agent = await agentToken(server, s.cookie, { scope: "mcp:tools", budget: { units: 10 } });
  const rs = await useClient(server, "mcp:tools");
  return { server, s, agent, rs };
}
type World = Awaited<ReturnType<typeof world>>;

/** The input of one use check, as the fields of the use route form. */
type Form = Record<string, string>;

/** The form of the use route that an in-process input stands for. */
function formOf(input: Record<string, unknown>): Form {
  const form: Form = {};
  for (const [key, value] of Object.entries(input)) {
    if (key === "caller") continue;
    if (key === "details") form.details = canonicalJson(value) ?? "(no JSON)";
    else if (key === "approvalId") form.approval_id = String(value);
    else form[key] = String(value);
  }
  return form;
}

type SourceName = "core" | "verifier";

/**
 * A source whose use check answers the next entry of `answers`, or, for a
 * function, its answer to the input. Each input is recorded as a form, with
 * no caller and no token. A use check with no answer left throws.
 */
function doubleOf(
  name: SourceName,
  w: World,
  answers: (unknown | ((form: Form) => Promise<unknown>))[],
): { source: McpSource; forms: Form[] } {
  const forms: Form[] = [];
  const next = async (form: Form): Promise<unknown> => {
    forms.push(form);
    if (answers.length === 0) throw new Error("the double has no answer left");
    const a = answers.shift();
    return typeof a === "function" ? (a as (f: Form) => Promise<unknown>)(form) : a;
  };
  if (name === "core") {
    const source: McpSource = {
      caller: (r: Request) => w.server.auth.caller(r),
      // Core's `auth.baseURL`: the guard reads a wait only of that origin (ruling A35 (3)).
      baseURL: w.server.auth.baseURL,
      api: {
        agents: {
          async use(input: unknown) {
            return { ok: true, value: await next(formOf(input as Record<string, unknown>)) };
          },
        },
      },
    };
    return { source, forms };
  }
  const fetch: Server["fetch"] = async (input, init) => {
    const r = new Request(input, init);
    if (r.url !== USE_PATH) return w.server.fetch(input, init);
    const { token: _token, ...form } = Object.fromEntries(
      new URLSearchParams(await r.clone().text()),
    );
    return Response.json(await next(form));
  };
  const source = createVerifier({
    issuer: ISSUER,
    resources: [MCP],
    accept: ["oauth"],
    fetch,
    clock: w.server.clock,
    agentUse: { clientId: w.rs.id, clientSecret: w.rs.secret },
  });
  return { source, forms };
}

/**
 * Core 0.6.0, which reads no `approval` and no `approval_id`. In process,
 * `useOfCaller` (`v0.6.0:packages/core/src/engine/agent-use.ts:465` to
 * `:484`) gives its input to `checkedUse` (`:347` to `:375`), which reads
 * `tool`, `effect`, `units`, `source`, `summary`, `canary`, and `details`
 * only. Over HTTP, `useFieldsOf` (`:503` to `:533`) reads `token`, `tool`,
 * `effect`, `units`, `canary`, `source`, `summary`, and `details` only, and
 * ignores each other form field. So the double gives the core of this tree
 * those fields only.
 */
function core060(name: SourceName, w: World): { source: McpSource; forms: Form[] } {
  const read060 = ["tool", "effect", "units", "source", "summary", "details", "canary"];
  const forms: Form[] = [];
  if (name === "core") {
    const agents = w.server.auth.api.agents;
    if (!agents) throw new Error("agents is off");
    const source: McpSource = {
      caller: (r: Request) => w.server.auth.caller(r),
      // Core's `auth.baseURL`: the guard reads a wait only of that origin (ruling A35 (3)).
      baseURL: w.server.auth.baseURL,
      api: {
        agents: {
          async use(input: unknown) {
            const all = input as Record<string, unknown>;
            forms.push(formOf(all));
            const kept: Record<string, unknown> = { caller: all.caller };
            for (const key of read060) if (Object.hasOwn(all, key)) kept[key] = all[key];
            return agents.use(kept as unknown as Parameters<typeof agents.use>[0]);
          },
        },
      },
    };
    return { source, forms };
  }
  const fetch: Server["fetch"] = async (input, init) => {
    const r = new Request(input, init);
    if (r.url !== USE_PATH) return w.server.fetch(input, init);
    const form = new URLSearchParams(await r.clone().text());
    const { token: _token, ...seen } = Object.fromEntries(form);
    forms.push(seen);
    const read = new URLSearchParams();
    for (const key of ["token", ...read060]) {
      const value = form.get(key);
      if (value !== null) read.set(key, value);
    }
    return w.server.fetch(USE_PATH, { method: "POST", headers: r.headers, body: read.toString() });
  };
  const source = createVerifier({
    issuer: ISSUER,
    resources: [MCP],
    accept: ["oauth"],
    fetch,
    clock: w.server.clock,
    agentUse: { clientId: w.rs.id, clientSecret: w.rs.secret },
  });
  return { source, forms };
}

/** A handler that records each request that it gets. */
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

interface CallInput {
  /** The JSON-RPC `id`. Default 1. `NO_ID` gives a body with no `id`. */
  id?: unknown;
  args?: unknown;
  meta?: unknown;
  headers?: Record<string, string>;
  /** More members of `params`, such as `inputResponses`. */
  params?: Record<string, unknown>;
}
const NO_ID = Symbol("no id");

function bodyOf(name: string, input: CallInput = {}): string {
  const params: Record<string, unknown> = { name };
  if (input.args !== undefined) params.arguments = input.args;
  if (input.meta !== undefined) params._meta = input.meta;
  Object.assign(params, input.params ?? {});
  const id = input.id === undefined ? 1 : input.id;
  return JSON.stringify({
    jsonrpc: "2.0",
    ...(id === NO_ID ? {} : { id }),
    method: "tools/call",
    params,
  });
}

function call(token: string, name: string, input: CallInput = {}): Request {
  return rawCall(token, bodyOf(name, input), input.headers);
}

function rawCall(token: string, body: string, headers: Record<string, string> = {}): Request {
  return new Request(MCP, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json", ...headers },
    body,
  });
}

/** A body whose `params.arguments` is the JSON text `args`, as a client wrote it. */
function rawBody(name: string, args: string): string {
  return bodyOf(name, { args: "@ARGS@" }).replace('"@ARGS@"', args);
}

const JSON_HEADERS = [
  ["cache-control", "no-store"],
  ["content-type", "application/json"],
];

async function factsOf(res: Response) {
  return { status: res.status, headers: [...res.headers], body: JSON.parse(await res.text()) };
}

const result2026 = (id: unknown, message = MESSAGE) => ({
  status: 200,
  headers: JSON_HEADERS,
  body: {
    jsonrpc: "2.0",
    id,
    result: {
      resultType: "input_required",
      inputRequests: {
        "authtempo-approval": {
          method: "elicitation/create",
          params: { mode: "url", url: URL_OF_ID, message },
        },
      },
    },
  },
});

const error2025 = (id: unknown, message = MESSAGE) => ({
  status: 200,
  headers: JSON_HEADERS,
  body: {
    jsonrpc: "2.0",
    id,
    error: {
      code: -32042,
      message: "This request requires more information.",
      data: { elicitations: [{ mode: "url", elicitationId: ID, url: URL_OF_ID, message }] },
    },
  },
});

/**
 * The wait for a 2026-07-28 request with no URL elicitation (ruling A46): the
 * `MissingRequiredClientCapabilityError` of the 2026-07-28 schema, read
 * 2026-12-10, with the approval fields beside `requiredCapabilities`.
 */
const missing2026 = (id: unknown) => ({
  status: 400,
  headers: JSON_HEADERS,
  body: {
    jsonrpc: "2.0",
    id,
    error: {
      code: -32021,
      message: "Server requires the elicitation capability with URL mode for this request",
      data: {
        requiredCapabilities: { elicitation: { url: {} } },
        approval_id: ID,
        approval_url: URL_OF_ID,
        interval: 5,
        expires_in: 600,
      },
    },
  },
});

const PLAIN_WAIT = {
  status: 403,
  headers: JSON_HEADERS,
  body: {
    error: "agent_denied",
    reason: "approval_required",
    approval_id: ID,
    approval_url: URL_OF_ID,
    interval: 5,
    expires_in: 600,
  },
};

const denied = (reason: string) => ({
  status: 403,
  headers: JSON_HEADERS,
  body: { error: "agent_denied", reason },
});

/** Arguments whose canonical JSON has exactly `bytes` UTF-8 bytes: `{"text":"aaa..."}`. */
const argsOf = (bytes: number) => ({ text: "a".repeat(bytes - '{"text":""}'.length) });

describe("the key approval and the option urlElicitation2025 (Task 11)", () => {
  const handler = () => new Response();
  const core = { caller: async () => null, api: { agents: { use: async () => null } } };
  const build = (tools: unknown, more: Record<string, unknown> = {}) =>
    requireMcpAuth(core, handler, {
      resource: MCP,
      tools: tools as Record<string, McpTool>,
      ...more,
    });

  it("tool key: approval never and always build; another value throws with the entry name", () => {
    expect(typeof build(TOOLS)).toBe("function");
    for (const approval of ["sometimes", true, "Always", null, 1, ""])
      expect(
        () => build({ send: { effect: "write", approval } }),
        JSON.stringify(approval),
      ).toThrow(/ send /);
  });

  it("decoy (final review 5, I-1, ruling A44): an entry with canary true and an approval key throws with the entry name, for each value of the key; the decoy with no key builds", () => {
    expect(typeof build({ trap: { effect: "read", canary: true } })).toBe("function");
    for (const approval of ["always", "never", undefined])
      expect(
        () => build({ trap: { effect: "read", canary: true, approval } }),
        String(approval),
      ).toThrow(/ trap .*approval/);
  });

  it("decoy with an inherited approval (re-review of lane FD, M-1): an entry that gets approval from its prototype throws; an instance with no approval builds", () => {
    // A class instance: `Object.keys` and `Object.hasOwn` see no approval key, but a read of the
    // entry gets the value of the prototype. The guard reads the entry so, and it sent that value
    // to core for a decoy.
    class Decoy {
      effect = "read";
      canary = true as const;
    }
    for (const approval of ["always", "never"]) {
      const proto = class extends Decoy {};
      Object.defineProperty(proto.prototype, "approval", { get: () => approval });
      expect(() => build({ trap: new proto() }), approval).toThrow(/ trap .*approval/);
    }
    // A prototype with no approval value is a decoy with no approval key.
    expect(typeof build({ trap: new Decoy() })).toBe("function");
  });

  it("build (Task 11b): a summary of text or a function builds; 5, an empty text, null, and an object throw with the entry name", () => {
    expect(typeof build({ send: { effect: "write", summary: "send a mail" } })).toBe("function");
    expect(typeof build({ send: { effect: "write", summary: () => "send a mail" } })).toBe(
      "function",
    );
    for (const summary of [5, "", null, {}, ["send a mail"]])
      expect(() => build({ send: { effect: "write", summary } }), JSON.stringify(summary)).toThrow(
        / send /,
      );
  });

  it("build (fix round 1, M2): a native async function and an async generator function throw with the entry name; a plain function that answers a Promise builds", () => {
    const refused: [string, unknown][] = [
      ["async", async () => "x"],
      [
        "async generator",
        async function* () {
          yield "x";
        },
      ],
    ];
    for (const [label, summary] of refused)
      expect(() => build({ send: { effect: "write", summary } }), label).toThrow(/ send .*async/);
    expect(typeof build({ send: { effect: "write", summary: () => Promise.resolve("x") } })).toBe(
      "function",
    );
  });

  it("option: urlElicitation2025 is true or false, default false; another type throws at construction", () => {
    expect(typeof build(TOOLS, { urlElicitation2025: true })).toBe("function");
    expect(typeof build(TOOLS, { urlElicitation2025: false })).toBe("function");
    for (const value of ["true", 1, null, {}, []])
      expect(() => build(TOOLS, { urlElicitation2025: value }), JSON.stringify(value)).toThrow(
        /urlElicitation2025/,
      );
  });
});

describe.each(["core", "verifier"] as const)("the guard of plan 14c with the %s source", (name) => {
  const route = (w: World, answers: unknown[], more: { urlElicitation2025?: boolean } = {}) => {
    const d = doubleOf(name, w, answers);
    const r = recorder();
    return {
      ...d,
      r,
      route: requireMcpAuth(d.source, r.handler, { resource: MCP, tools: TOOLS, ...more }),
    };
  };

  it("sent: send with arguments A sends approval=always and the canonical JSON of A as details", async () => {
    const w = await world();
    const g = route(w, [{ decision: "allow", approval_id: ID }, { decision: "allow" }]);
    expect((await g.route(call(w.agent.token, "send", { args: A }))).status).toBe(200);
    // A tool with approval never sends it too; core accepts never in each state (ruling A5).
    expect((await g.route(call(w.agent.token, "peek", { args: {} }))).status).toBe(200);
    expect(g.forms).toEqual([
      {
        tool: "send",
        effect: "write",
        units: "1",
        summary: "send a mail",
        details: canonicalJson(A),
        approval: "always",
      },
      { tool: "peek", effect: "read", units: "1", details: "{}", approval: "never" },
    ]);
  });

  it("wait, 2026-07-28: the result input_required with the id of the request; the handler does not run", async () => {
    const w = await world();
    for (const id of [7, "r-7", 0, ""]) {
      const g = route(w, [WAIT]);
      const res = await g.route(
        call(w.agent.token, "send", { id, args: A, meta: META_2026, headers: H_2026 }),
      );
      expect({ id, facts: await factsOf(res) }).toEqual({ id, facts: result2026(id) });
      expect(g.r.seen).toEqual([]);
    }
  });

  it("wait, 2025-11-25: with the option, the error -32042 with the id of the request", async () => {
    const w = await world();
    for (const id of [7, "r-7"]) {
      const g = route(w, [WAIT], { urlElicitation2025: true });
      const res = await g.route(call(w.agent.token, "send", { id, args: A, headers: H_2025 }));
      expect({ id, facts: await factsOf(res) }).toEqual({ id, facts: error2025(id) });
      expect(g.r.seen).toEqual([]);
    }
  });

  it("wait, 2026-07-28 with no URL capability (final review 4, M1, ruling A46): HTTP 400 and the error -32021 with the id of the request and the approval fields in data; the handler does not run", async () => {
    const w = await world();
    const capabilities: unknown[] = [
      // The capability absent: no clientCapabilities, no elicitation.
      undefined,
      {},
      // `elicitation: {}` is form mode only (the 2026-07-28 elicitation page).
      { elicitation: {} },
      { elicitation: { form: {} } },
      // `elicitation.url` of a wrong type, and an elicitation of a wrong type.
      { elicitation: { url: "yes" } },
      { elicitation: { url: [] } },
      { elicitation: { url: null } },
      { elicitation: { url: true } },
      { elicitation: [] },
      [],
    ];
    for (const id of [7, "r-7"])
      for (const capability of capabilities) {
        const meta: Record<string, unknown> = { [META_KEYS.version]: "2026-07-28" };
        if (capability !== undefined) meta[META_KEYS.capabilities] = capability;
        const g = route(w, [WAIT], { urlElicitation2025: true });
        const res = await g.route(
          call(w.agent.token, "send", { id, args: A, meta, headers: H_2026 }),
        );
        expect({ id, capability, facts: await factsOf(res) }).toEqual({
          id,
          capability,
          facts: missing2026(id),
        });
        expect(g.r.seen).toEqual([]);
        expect(g.forms).toHaveLength(1);
      }
  });

  it("wait, other: no revision, 2025-06-18, 2025-03-26, 2025-11-25 with the option off, and a header that differs from the _meta revision give the 403 form", async () => {
    const w = await world();
    const others: CallInput[] = [
      {},
      { headers: { "mcp-protocol-version": "2025-06-18" } },
      { headers: { "mcp-protocol-version": "2025-03-26" } },
      // A 2026-07-28 header with no _meta revision, and a _meta revision with no URL capability
      // under another header: the header and the _meta revision do not agree (ruling A46).
      { headers: H_2026 },
      { headers: H_2026, meta: { [META_KEYS.capabilities]: { elicitation: {} } } },
      {
        headers: H_2025,
        meta: { ...META_2026, [META_KEYS.capabilities]: { elicitation: { form: {} } } },
      },
      {
        headers: { "mcp-protocol-version": "2026-07-28, 2026-07-28" },
        meta: { ...META_2026, [META_KEYS.capabilities]: {} },
      },
      { meta: { [META_KEYS.version]: "2026-07-28" } },
      // 2025-11-25 with the option off (the default).
      { headers: H_2025 },
      { headers: H_2025, meta: META_2026 },
      // A header that differs from the _meta revision, or no header.
      { headers: H_2025, meta: META_2026, id: 3 },
      { meta: META_2026 },
      { headers: { "mcp-protocol-version": "2026-07-28, 2026-07-28" }, meta: META_2026 },
    ];
    for (const input of others) {
      const g = route(w, [WAIT]);
      const res = await g.route(call(w.agent.token, "send", { args: A, ...input }));
      expect({ input, facts: await factsOf(res) }).toEqual({ input, facts: PLAIN_WAIT });
      expect(g.r.seen).toEqual([]);
    }
    // With the option on, a header of 2025-11-25 and a _meta revision of 2026-07-28 differ.
    const g = route(w, [WAIT], { urlElicitation2025: true });
    const res = await g.route(
      call(w.agent.token, "send", { args: A, headers: H_2025, meta: META_2026 }),
    );
    expect(await factsOf(res)).toEqual(PLAIN_WAIT);
  });

  it("message: each wait form holds only the tool name and the summary that the resource server computed; a text summary holds no value of the arguments", async () => {
    const w = await world();
    const forms: [CallInput, { urlElicitation2025?: boolean }][] = [
      [{ meta: META_2026, headers: H_2026 }, {}],
      [{ headers: H_2025 }, { urlElicitation2025: true }],
      [{}, {}],
    ];
    const texts: string[] = [];
    for (const [input, more] of forms) {
      const g = route(w, [WAIT], more);
      const text = await (await g.route(call(w.agent.token, "send", { args: A, ...input }))).text();
      texts.push(text);
      for (const value of Object.values(A)) expect(text).not.toContain(value);
    }
    const messages = [
      JSON.parse(texts[0] ?? "").result.inputRequests["authtempo-approval"].params.message,
      JSON.parse(texts[1] ?? "").error.data.elicitations[0].message,
    ];
    // Ruling A37 (2): the message is the tool name and the summary of the call, and no more.
    expect(messages).toEqual([MESSAGE, MESSAGE]);
    // The 403 form has no message: its keys are those of contract section 9.
    expect(Object.keys(JSON.parse(texts[2] ?? ""))).toEqual(Object.keys(PLAIN_WAIT.body));
  });

  it("retry meta: the _meta key com.authtempo/approval-id goes as the approval id; requestState is not read", async () => {
    const w = await world();
    const g = route(w, [WAIT, WAIT, WAIT]);
    await g.route(call(w.agent.token, "send", { args: A, meta: { [META_KEYS.approvalId]: ID } }));
    // Ruling A30 (1): the guard reads no requestState, also with a value of the id form.
    await g.route(call(w.agent.token, "send", { args: A, params: { requestState: ID } }));
    const res = await g.route(
      call(w.agent.token, "send", {
        args: A,
        meta: { ...META_2026, [META_KEYS.approvalId]: ID },
        headers: H_2026,
        params: { requestState: "aa_ZZZZZZZZZZZZZZZZZZZZZZZZZZ" },
      }),
    );
    expect(await factsOf(res)).toEqual(result2026(1));
    expect(g.forms.map((f) => f.approval_id)).toEqual([ID, undefined, ID]);
  });

  // Parked item 8: before the fix a string of 1 to 64 characters went to core, which refused a
  // value of another form (400), and the guard answered 503. The guard now checks the id form of
  // core and ignores a value of another form, as a call with no id.
  it("retry meta: an approval id that is not of the id form of core is not sent; the call goes on as a call with no id", async () => {
    const w = await world();
    const wrong: unknown[] = [
      7,
      [ID],
      { id: ID },
      null,
      true,
      "",
      "a".repeat(65),
      `aa_${"A".repeat(61)}`,
      "abc",
      "not-an-id",
      `aa_${ID.slice(3).toLowerCase()}`,
      // I, L, O, and U are not in the id alphabet.
      "aa_0123456789ABCDEFGHIJKLMNOU",
      `AA_${ID.slice(3)}`,
      `${ID}0`,
      ID.slice(0, -1),
      `${ID}\n`,
      ` ${ID}`,
      `ag_${ID.slice(3)}`,
    ];
    const g = route(w, [...wrong.map(() => WAIT), WAIT]);
    for (const value of wrong) {
      const res = await g.route(
        call(w.agent.token, "send", { args: A, meta: { [META_KEYS.approvalId]: value } }),
      );
      expect({ value, facts: await factsOf(res) }).toEqual({ value, facts: PLAIN_WAIT });
    }
    await g.route(call(w.agent.token, "send", { args: A, meta: { [META_KEYS.approvalId]: ID } }));
    expect(g.forms.map((f) => f.approval_id)).toEqual([...wrong.map(() => undefined), ID]);
  });

  it("unbound (A4): send with arguments of 9000 canonical bytes answers 403 approval_unbound with no call to core", async () => {
    const w = await world();
    const g = route(w, [{ decision: "allow", approval_id: ID }, { decision: "allow" }]);
    const large = argsOf(9000);
    expect(canonicalJson(large)?.length).toBe(9000);
    for (const input of [{}, { meta: META_2026, headers: H_2026 }])
      expect(
        await factsOf(await g.route(call(w.agent.token, "send", { args: large, ...input }))),
      ).toEqual(denied("approval_unbound"));
    expect(g.forms).toEqual([]);
    // At the limit exactly, the call goes with the details.
    const edge = argsOf(AGENT_DETAILS_MAX_BYTES);
    expect((await g.route(call(w.agent.token, "send", { args: edge }))).status).toBe(200);
    // A tool with no approval key and large arguments goes on with no details (P-R4).
    expect((await g.route(call(w.agent.token, "save", { args: large }))).status).toBe(200);
    expect(g.forms.map((f) => [f.tool, f.details?.length])).toEqual([
      ["send", AGENT_DETAILS_MAX_BYTES],
      ["save", undefined],
    ]);
    expect(g.r.seen).toHaveLength(2);
  });

  it("no arguments (A25): a wait and then a retry with the _meta id both send details {}, and the handler runs one time", async () => {
    const w = await world();
    const g = route(w, [WAIT, { decision: "allow", approval_id: ID }]);
    expect(await factsOf(await g.route(call(w.agent.token, "send")))).toEqual(PLAIN_WAIT);
    expect(g.r.seen).toEqual([]);
    const retry = await g.route(
      call(w.agent.token, "send", { id: 2, meta: { [META_KEYS.approvalId]: ID } }),
    );
    expect(retry.status).toBe(200);
    const first = {
      tool: "send",
      effect: "write",
      units: "1",
      summary: "send a mail",
      details: "{}",
      approval: "always",
    };
    expect(g.forms).toEqual([first, { ...first, approval_id: ID }]);
    expect(g.r.seen).toHaveLength(1);
  });

  it("no key, no arguments (A25): save with no arguments sends details {} and no field approval", async () => {
    const w = await world();
    const g = route(w, [{ decision: "allow" }]);
    expect((await g.route(call(w.agent.token, "save"))).status).toBe(200);
    expect(g.forms).toEqual([{ tool: "save", effect: "write", units: "1", details: "{}" }]);
    expect(Object.keys(g.forms[0] ?? {})).not.toContain("approval");
  });

  it("A6: core 0.6.0 answers allow with no approval_id, so send answers 403 approval_unsupported and the handler does not run", async () => {
    const w = await world();
    const d = core060(name, w);
    const r = recorder();
    const guard = requireMcpAuth(d.source, r.handler, { resource: MCP, tools: TOOLS });
    expect(await factsOf(await guard(call(w.agent.token, "send", { args: A })))).toEqual(
      denied("approval_unsupported"),
    );
    expect(r.seen).toEqual([]);
    // The guard sent the key; 0.6.0 read no approval, so core allowed and spent the unit.
    expect(d.forms.map((f) => f.approval)).toEqual(["always"]);
    // A tool with no approval key keeps the allow of 0.6.0.
    expect((await guard(call(w.agent.token, "save", { args: A }))).status).toBe(200);
    expect(r.seen).toHaveLength(1);
  });

  it("allow with id: core answers allow with approval_id, and the handler runs one time with the same bytes", async () => {
    const w = await world();
    const g = route(w, [{ decision: "allow", approval_id: ID }]);
    // A retry of 2026-07-28 holds inputResponses with the key of the guard (ruling A30).
    const input: CallInput = {
      id: 9,
      args: A,
      meta: META_2026,
      headers: H_2026,
      params: { inputResponses: { "authtempo-approval": { action: "accept" } } },
    };
    const res = await g.route(call(w.agent.token, "send", input));
    expect(res.status).toBe(200);
    expect(g.r.seen).toHaveLength(1);
    expect(await g.r.seen[0]?.text()).toBe(bodyOf("send", input));
  });

  it("decline and cancel: a 2026-07-28 retry answers 403 approval_required with no call to core; accept asks core again", async () => {
    const w = await world();
    for (const action of ["decline", "cancel"]) {
      const g = route(w, []);
      const res = await g.route(
        call(w.agent.token, "send", {
          args: A,
          meta: META_2026,
          headers: H_2026,
          params: { inputResponses: { "authtempo-approval": { action } } },
        }),
      );
      expect({ action, facts: await factsOf(res) }).toEqual({
        action,
        facts: denied("approval_required"),
      });
      expect(g.forms).toEqual([]);
      expect(g.r.seen).toEqual([]);
    }
    const g = route(w, [WAIT]);
    const res = await g.route(
      call(w.agent.token, "send", {
        args: A,
        meta: META_2026,
        headers: H_2026,
        params: { inputResponses: { "authtempo-approval": { action: "accept" } } },
      }),
    );
    expect(await factsOf(res)).toEqual(result2026(1));
    expect(g.forms).toHaveLength(1);
  });

  it("decline and an approval id on a decoy: the use check still runs with no approval id, so core trips the grant, and the answer is the 403 of an unknown tool", async () => {
    const w = await world();
    const g = route(w, [{ decision: "deny", reason: "canary" }]);
    const res = await g.route(
      call(w.agent.token, "export", {
        // Core refuses an id of a wrong form before its rules, so the id would stop the trip.
        meta: { ...META_2026, [META_KEYS.approvalId]: "not-an-id" },
        headers: H_2026,
        params: { inputResponses: { "authtempo-approval": { action: "decline" } } },
      }),
    );
    expect(await factsOf(res)).toEqual(denied("tool_not_listed"));
    expect(g.forms).toEqual([
      { tool: "export", effect: "read", units: "0", details: "{}", canary: "true" },
    ]);
  });

  it("decoy, arguments that cannot bind (ruling A44): too large, an unsafe integer, and a lone surrogate each go to core with no details, no approval, and no approval id; the answer is the 403 of an unknown tool", async () => {
    const w = await world();
    const unbound = [
      JSON.stringify(argsOf(9000)),
      '{"n":9007199254740993}',
      '{"n":1e21}',
      '{"s":"\\ud800"}',
    ];
    const g = route(
      w,
      unbound.map(() => ({ decision: "deny", reason: "canary" })),
    );
    for (const args of unbound) {
      const body = rawBody("export", args).replace(
        '"params":{',
        `"params":{"_meta":${JSON.stringify({ ...META_2026, [META_KEYS.approvalId]: ID })},`,
      );
      const res = await g.route(rawCall(w.agent.token, body, H_2026));
      expect({ args, facts: await factsOf(res) }).toEqual({
        args,
        facts: denied("tool_not_listed"),
      });
    }
    // The decoy goes to core for each value, so core reaches its canary rule and trips the grant.
    expect(g.forms).toEqual(
      unbound.map(() => ({ tool: "export", effect: "read", units: "0", canary: "true" })),
    );
    expect(g.r.seen).toEqual([]);
  });

  it("tainted wait: save, core answers wait; the guard answers the wait form of the revision", async () => {
    const w = await world();
    const save = 'Approve the call of the tool "save".';
    const g = route(w, [WAIT, WAIT]);
    expect(
      await factsOf(
        await g.route(call(w.agent.token, "save", { args: A, meta: META_2026, headers: H_2026 })),
      ),
    ).toEqual(result2026(1, save));
    expect(await factsOf(await g.route(call(w.agent.token, "save", { args: A })))).toEqual(
      PLAIN_WAIT,
    );
    expect(g.r.seen).toEqual([]);
  });

  it("reasons: deny approval_denied and approval_expired answer 403 with that reason", async () => {
    const w = await world();
    for (const reason of ["approval_denied", "approval_expired"]) {
      const g = route(w, [{ decision: "deny", reason }]);
      expect(await factsOf(await g.route(call(w.agent.token, "send", { args: A })))).toEqual(
        denied(reason),
      );
      expect(g.r.seen).toEqual([]);
    }
  });

  it("no run: an unknown decision, a wait with a wrong key, and an allow with no id for send never run the handler", async () => {
    const w = await world();
    const answers: [unknown, unknown][] = [
      [{ decision: "maybe" }, denied("invalid_token")],
      [{ ...WAIT, approval_url: 5 }, denied("invalid_token")],
      [{ ...WAIT, interval: "5" }, denied("invalid_token")],
      [{ ...WAIT, approval_id: undefined }, denied("invalid_token")],
      [{ decision: "allow" }, denied("approval_unsupported")],
      [{ decision: "allow", approval_id: 7 }, denied("approval_unsupported")],
    ];
    for (const [answer, facts] of answers) {
      const g = route(w, [answer]);
      const res = await g.route(
        call(w.agent.token, "send", { args: A, meta: META_2026, headers: H_2026 }),
      );
      expect({ answer, facts: await factsOf(res) }).toEqual({ answer, facts });
      expect(g.r.seen).toEqual([]);
    }
  });

  it("id: a request with no usable id gets the 403 form in each revision", async () => {
    const w = await world();
    for (const id of [NO_ID, null, 1.5, true, {}, [], 2 ** 53]) {
      for (const [input, more] of [
        [{ meta: META_2026, headers: H_2026 }, {}],
        [{ headers: H_2025 }, { urlElicitation2025: true }],
      ] as const) {
        const g = route(w, [WAIT], more);
        const res = await g.route(call(w.agent.token, "send", { args: A, id, ...input }));
        expect({ id: String(id), facts: await factsOf(res) }).toEqual({
          id: String(id),
          facts: PLAIN_WAIT,
        });
        expect(g.r.seen).toEqual([]);
      }
    }
  });

  it("_meta of a wrong type falls to the 403 form, or is ignored, and never throws", async () => {
    const w = await world();
    // A revision of a wrong type, or a _meta of a wrong type, gives no _meta revision that
    // agrees with the header: the 403 form. A capability of a wrong type under an agreed
    // 2026-07-28 revision gets the error -32021 (ruling A46; the test of -32021 above).
    const plain: unknown[] = [
      { ...META_2026, [META_KEYS.version]: 20260728 },
      [META_2026],
      "2026-07-28",
      null,
    ];
    for (const meta of plain) {
      const g = route(w, [WAIT]);
      const res = await g.route(call(w.agent.token, "send", { args: A, meta, headers: H_2026 }));
      expect({ meta, facts: await factsOf(res) }).toEqual({ meta, facts: PLAIN_WAIT });
    }
    // An input response of a wrong type is ignored: the guard asks core.
    const ignored: unknown[] = [
      [{ action: "decline" }],
      { "authtempo-approval": [{ action: "decline" }] },
      { "authtempo-approval": { action: 1 } },
      { "authtempo-approval": { action: "Decline" } },
      { "authtempo-approval": "decline" },
      { other: { action: "decline" } },
      "decline",
    ];
    for (const inputResponses of ignored) {
      const g = route(w, [WAIT]);
      const res = await g.route(
        call(w.agent.token, "send", {
          args: A,
          meta: META_2026,
          headers: H_2026,
          params: { inputResponses },
        }),
      );
      expect({ inputResponses, facts: await factsOf(res) }).toEqual({
        inputResponses,
        facts: result2026(1),
      });
      expect(g.forms).toHaveLength(1);
    }
  });

  it("unsafe integers (A35 (2)): 2^53 and 2^53 + 1 parse to one value, so send answers approval_unbound for each with no call to core", async () => {
    const w = await world();
    const allow = { decision: "allow", approval_id: ID };
    const g = route(w, [allow, allow]);
    const responses: Response[] = [];
    for (const n of ["9007199254740992", "9007199254740993"])
      responses.push(await g.route(rawCall(w.agent.token, rawBody("send", `{"n":${n}}`))));
    // Before rule (2) both bodies sent the one details text {"n":9007199254740992}.
    expect(g.forms).toEqual([]);
    expect(await Promise.all(responses.map(factsOf))).toEqual([
      denied("approval_unbound"),
      denied("approval_unbound"),
    ]);
    expect(g.r.seen).toEqual([]);
  });

  it("unsafe integers (A35 (2)): the edges of the safe range and a float bind; a nested big integer and 1e21 do not", async () => {
    const w = await world();
    const bound = [
      '{"n":9007199254740991}',
      '{"n":-9007199254740991}',
      '{"n":1.5}',
      '{"a":[{"b":[0.5,-0,9007199254740991]}]}',
    ];
    const unbound = [
      '{"a":[{"b":9007199254740992}]}',
      '{"a":[[[{"b":[-9007199254740992]}]]]}',
      // 1e21 is an integer value outside the safe range (Number.isInteger is true).
      '{"n":1e21}',
      "[9007199254740993]",
      "18446744073709551616",
    ];
    const allow = { decision: "allow", approval_id: ID };
    const g = route(
      w,
      bound.map(() => allow),
    );
    for (const args of bound)
      expect({
        args,
        status: (await g.route(rawCall(w.agent.token, rawBody("send", args)))).status,
      }).toEqual({
        args,
        status: 200,
      });
    for (const args of unbound)
      expect({
        args,
        facts: await factsOf(await g.route(rawCall(w.agent.token, rawBody("send", args)))),
      }).toEqual({ args, facts: denied("approval_unbound") });
    expect(g.forms.map((f) => f.details)).toEqual(
      bound.map((args) => canonicalJson(JSON.parse(args))),
    );
  });

  it("unsafe integers (A35 (2)): a tool with no approval key sends the call with no details", async () => {
    const w = await world();
    const g = route(w, [{ decision: "allow" }]);
    const res = await g.route(rawCall(w.agent.token, rawBody("save", '{"n":9007199254740993}')));
    expect(res.status).toBe(200);
    expect(g.forms).toEqual([{ tool: "save", effect: "write", units: "1" }]);
    expect(g.r.seen).toHaveLength(1);
  });

  it("wait origin (A35 (3)): a wait whose approval_url is not of the issuer origin reads as deny invalid_token", async () => {
    const w = await world();
    const path = `/auth/oauth/approve?id=${ID}`;
    const wrong = [
      `https://evil.example${path}`,
      `http://api.example.com${path}`,
      `https://api.example.com@evil.example${path}`,
      `https://api.example.com:8443${path}`,
      path,
      "not a url",
    ];
    for (const approval_url of wrong) {
      const g = route(w, [{ ...WAIT, approval_url }]);
      const res = await g.route(call(w.agent.token, "send", { args: A }));
      expect({ approval_url, facts: await factsOf(res) }).toEqual({
        approval_url,
        facts: denied("invalid_token"),
      });
      expect(g.r.seen).toEqual([]);
    }
    const g = route(w, [WAIT]);
    expect(await factsOf(await g.route(call(w.agent.token, "send", { args: A })))).toEqual(
      PLAIN_WAIT,
    );
  });
});

/**
 * A summary function that records each input that it gets, and answers
 * `make` of the input. The cast lets a test give a result of a wrong type.
 */
function summarizer(make: (args: unknown) => unknown) {
  const seen: unknown[] = [];
  const fn = (args: unknown): string => {
    seen.push(args);
    return make(args) as string;
  };
  return { seen, fn };
}

/** The summary of a mail tool: the recipient, the value that the person must check. */
const mailTo = (args: unknown) => `Send a mail to ${String((args as { to?: unknown }).to)}`;
const BOSS = { to: "boss@a.test" };
const EVE = { to: "eve@b.test" };
const ALLOW_ID = { decision: "allow", approval_id: ID };
/** A `summary` of a `McpTool`: a text or a function. */
type Summary = NonNullable<McpTool["summary"]>;

describe.each(["core", "verifier"] as const)(
  "the summary of a tool call (Task 11b, ruling A37 (2)) with the %s source",
  (name) => {
    /**
     * A guard whose three tools share the summary `summary`: `mail` with an
     * approval, `note` with no approval key, and the decoy `export`.
     */
    const route = (
      w: World,
      answers: unknown[],
      summary: Summary,
      more: { urlElicitation2025?: boolean } = {},
    ) => {
      const d = doubleOf(name, w, answers);
      const r = recorder();
      const tools: Record<string, McpTool> = {
        mail: { effect: "write", approval: "always", summary },
        note: { effect: "write", summary },
        export: { effect: "read", canary: true, summary },
      };
      return {
        ...d,
        r,
        route: requireMcpAuth(d.source, r.handler, { resource: MCP, tools, ...more }),
      };
    };
    const mailForm = (args: unknown, summary: string) => ({
      tool: "mail",
      effect: "write",
      units: "1",
      summary,
      details: canonicalJson(args),
      approval: "always",
    });

    it("text: a summary of text goes as it is", async () => {
      const w = await world();
      const g = route(w, [ALLOW_ID], "send a mail");
      expect((await g.route(call(w.agent.token, "mail", { args: BOSS }))).status).toBe(200);
      expect(g.forms).toEqual([mailForm(BOSS, "send a mail")]);
    });

    it("function: the form holds the summary of the arguments; the function ran 1 time with the parsed arguments", async () => {
      const w = await world();
      const s = summarizer(mailTo);
      const g = route(w, [ALLOW_ID], s.fn);
      expect((await g.route(call(w.agent.token, "mail", { args: BOSS }))).status).toBe(200);
      expect(g.forms).toEqual([mailForm(BOSS, "Send a mail to boss@a.test")]);
      expect(s.seen).toEqual([BOSS]);
      expect(g.r.seen).toHaveLength(1);
    });

    it("two calls: other recipients give two different summaries and two different details", async () => {
      const w = await world();
      const s = summarizer(mailTo);
      const g = route(w, [ALLOW_ID, ALLOW_ID], s.fn);
      for (const args of [BOSS, EVE])
        expect((await g.route(call(w.agent.token, "mail", { args }))).status).toBe(200);
      expect(g.forms).toEqual([
        mailForm(BOSS, "Send a mail to boss@a.test"),
        mailForm(EVE, "Send a mail to eve@b.test"),
      ]);
      expect(s.seen).toEqual([BOSS, EVE]);
    });

    it("retry: the first call and the retry send the same summary; the guard computes it again", async () => {
      const w = await world();
      const s = summarizer(mailTo);
      const g = route(w, [WAIT, ALLOW_ID], s.fn);
      expect(await factsOf(await g.route(call(w.agent.token, "mail", { args: BOSS })))).toEqual(
        PLAIN_WAIT,
      );
      const retry = call(w.agent.token, "mail", {
        id: 2,
        args: BOSS,
        meta: { [META_KEYS.approvalId]: ID },
      });
      expect((await g.route(retry)).status).toBe(200);
      const first = mailForm(BOSS, "Send a mail to boss@a.test");
      expect(g.forms).toEqual([first, { ...first, approval_id: ID }]);
      expect(s.seen).toEqual([BOSS, BOSS]);
      expect(g.r.seen).toHaveLength(1);
    });

    it("wait message: each wait form with a message holds the tool name and the computed summary; the 403 form holds neither", async () => {
      const w = await world();
      const message = 'Approve the call of the tool "mail": Send a mail to boss@a.test.';
      const cases: [CallInput, { urlElicitation2025?: boolean }, unknown][] = [
        [{ meta: META_2026, headers: H_2026 }, {}, result2026(1, message)],
        [{ headers: H_2025 }, { urlElicitation2025: true }, error2025(1, message)],
        [{}, {}, PLAIN_WAIT],
      ];
      for (const [input, more, facts] of cases) {
        const g = route(w, [WAIT], mailTo, more);
        const res = await g.route(call(w.agent.token, "mail", { args: BOSS, ...input }));
        expect({ input, facts: await factsOf(res) }).toEqual({ input, facts });
        expect(g.r.seen).toEqual([]);
      }
    });

    it("no arguments (A25): the function gets {}", async () => {
      const w = await world();
      const s = summarizer(() => "Send a mail");
      const g = route(w, [ALLOW_ID], s.fn);
      expect((await g.route(call(w.agent.token, "mail"))).status).toBe(200);
      expect(s.seen).toEqual([{}]);
      expect(g.forms).toEqual([mailForm({}, "Send a mail")]);
    });

    it("throw: the function throws; 503, 0 calls to core, and the handler does not run", async () => {
      const w = await world();
      for (const tool of ["mail", "note"]) {
        const s = summarizer(() => {
          throw new Error("no recipient");
        });
        const g = route(w, [ALLOW_ID], s.fn);
        const res = await g.route(call(w.agent.token, tool, { args: BOSS }));
        expect({ tool, status: res.status, body: await res.text() }).toEqual({
          tool,
          status: 503,
          body: "",
        });
        expect(s.seen).toEqual([BOSS]);
        expect(g.forms).toEqual([]);
        expect(g.r.seen).toEqual([]);
      }
    });

    it("wrong result: an empty text, 201 characters, a number, a Promise, a rejected Promise, U+202E, and a newline each give 503 with 0 calls to core", async () => {
      const w = await world();
      const results: [string, Summary][] = [
        ["empty", () => ""],
        ["201", () => "a".repeat(201)],
        ["number", (() => 5) as unknown as () => string],
        ["Promise", (() => Promise.resolve("Send a mail")) as unknown as () => string],
        // A plain function that answers a Promise passes the build (fix round 1, M2).
        ["Promise of x", (() => Promise.resolve("x")) as unknown as () => string],
        // A rejected Promise must not become an unhandled rejection of the process.
        [
          "rejected Promise",
          (() => Promise.reject(new Error("no recipient"))) as unknown as () => string,
        ],
        ["U+202E", () => "Send a mail to ‮gro.live@ssob"],
        ["newline", () => "Send a mail\nto boss@a.test"],
        ["String object", (() => new String("Send a mail")) as unknown as () => string],
      ];
      for (const [label, summary] of results) {
        const g = route(w, [ALLOW_ID], summary);
        const res = await g.route(call(w.agent.token, "mail", { args: BOSS }));
        expect({ label, status: res.status }).toEqual({ label, status: 503 });
        expect({ label, forms: g.forms }).toEqual({ label, forms: [] });
        expect(g.r.seen).toEqual([]);
      }
    });

    it("at the limit: a result of 200 characters is sent as it is", async () => {
      const w = await world();
      const long = `${"a".repeat(199)}z`;
      const g = route(w, [ALLOW_ID], () => long);
      expect((await g.route(call(w.agent.token, "mail", { args: BOSS }))).status).toBe(200);
      expect(g.forms).toEqual([mailForm(BOSS, long)]);
    });

    it("unbound, always: arguments of 9000 canonical bytes or an unsafe integer answer 403 approval_unbound; the function ran 0 times", async () => {
      const w = await world();
      const s = summarizer(mailTo);
      const g = route(w, [], s.fn);
      expect(
        await factsOf(await g.route(call(w.agent.token, "mail", { args: argsOf(9000) }))),
      ).toEqual(denied("approval_unbound"));
      expect(
        await factsOf(
          await g.route(rawCall(w.agent.token, rawBody("mail", '{"n":9007199254740993}'))),
        ),
      ).toEqual(denied("approval_unbound"));
      expect(s.seen).toEqual([]);
      expect(g.forms).toEqual([]);
    });

    it("unbound, other: a tool with no approval key and an unsafe integer sends the summary and no details; the function ran 1 time", async () => {
      const w = await world();
      const s = summarizer(mailTo);
      const g = route(w, [{ decision: "allow" }, { decision: "allow" }], s.fn);
      const big = '{"to":"boss@a.test","n":9007199254740993}';
      expect((await g.route(rawCall(w.agent.token, rawBody("note", big)))).status).toBe(200);
      // Large arguments go on with no details too, and the receipt still gets the summary.
      const large = { ...argsOf(9000), to: "eve@b.test" };
      expect((await g.route(call(w.agent.token, "note", { args: large }))).status).toBe(200);
      expect(g.forms).toEqual([
        { tool: "note", effect: "write", units: "1", summary: "Send a mail to boss@a.test" },
        { tool: "note", effect: "write", units: "1", summary: "Send a mail to eve@b.test" },
      ]);
      expect(s.seen).toEqual([JSON.parse(big), large]);
      expect(g.r.seen).toHaveLength(2);
    });

    it("copy: a function that changes its input does not change the details that bind", async () => {
      const w = await world();
      const g = route(w, [ALLOW_ID], (args) => {
        delete (args as { to?: unknown }).to;
        return "Send a mail";
      });
      expect((await g.route(call(w.agent.token, "mail", { args: BOSS }))).status).toBe(200);
      expect(g.forms).toEqual([mailForm(BOSS, "Send a mail")]);
    });

    it("decoy: the function runs; a wrong result still sends the use check, with no summary, and the answer is the 403 of an unknown tool", async () => {
      const w = await world();
      const s = summarizer(mailTo);
      const g = route(w, [{ decision: "deny", reason: "canary" }], s.fn);
      expect(await factsOf(await g.route(call(w.agent.token, "export", { args: BOSS })))).toEqual(
        denied("tool_not_listed"),
      );
      const decoy = {
        tool: "export",
        effect: "read",
        units: "0",
        details: canonicalJson(BOSS),
        canary: "true",
      };
      expect(g.forms).toEqual([{ ...decoy, summary: "Send a mail to boss@a.test" }]);
      // A wrong result must not stop the trip, and must not tell a decoy from a tool of no name.
      for (const summary of [
        () => {
          throw new Error("no recipient");
        },
        () => "",
      ]) {
        const t = route(w, [{ decision: "deny", reason: "canary" }], summary);
        expect(await factsOf(await t.route(call(w.agent.token, "export", { args: BOSS })))).toEqual(
          denied("tool_not_listed"),
        );
        expect(t.forms).toEqual([decoy]);
      }
    });

    it("no agent: a token of no grant, a declined retry, a tool that is not listed, and another method run the function 0 times", async () => {
      const w = await world();
      const s = summarizer(mailTo);
      const g = route(w, [], s.fn);
      const plain = await accessToken(w.server, w.s.cookie, "mcp:tools");
      expect((await g.route(call(plain, "mail", { args: BOSS }))).status).toBe(200);
      const declined = call(w.agent.token, "mail", {
        args: BOSS,
        meta: META_2026,
        headers: H_2026,
        params: { inputResponses: { "authtempo-approval": { action: "decline" } } },
      });
      expect(await factsOf(await g.route(declined))).toEqual(denied("approval_required"));
      expect(await factsOf(await g.route(call(w.agent.token, "other", { args: BOSS })))).toEqual(
        denied("tool_not_listed"),
      );
      const list = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" });
      expect((await g.route(rawCall(w.agent.token, list))).status).toBe(200);
      expect(s.seen).toEqual([]);
      expect(g.forms).toEqual([]);
    });
  },
);

describe("the summary of a tool call with core's auth in process (Task 11b)", () => {
  it("the computed summary goes through api.agents.use to the receipt", async () => {
    const w = await world();
    const r = recorder();
    const route = requireMcpAuth(w.server.auth, r.handler, {
      resource: MCP,
      tools: { note: { effect: "write", summary: mailTo } },
    });
    for (const args of [BOSS, EVE])
      expect((await route(call(w.agent.token, "note", { args }))).status).toBe(200);
    const rows = await w.server.storage.findMany(
      "agentReceipt",
      [{ field: "grantId", op: "eq", value: w.agent.grantId }],
      { sort: { field: "seq", dir: "asc" } },
    );
    expect(rows.map((row) => row.summary)).toEqual([
      "Send a mail to boss@a.test",
      "Send a mail to eve@b.test",
    ]);
    expect(r.seen).toHaveLength(2);
  });
});

describe("wait origin (A35 (3)) with a core source of no baseURL", () => {
  it("a wait reads as deny invalid_token; an allow still runs", async () => {
    const w = await world();
    const answers: unknown[] = [WAIT, { decision: "allow", approval_id: ID }];
    const source: McpSource = {
      caller: (r: Request) => w.server.auth.caller(r),
      api: { agents: { use: async () => ({ ok: true, value: answers.shift() }) } },
    };
    const r = recorder();
    const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
    expect(await factsOf(await route(call(w.agent.token, "send", { args: A })))).toEqual(
      denied("invalid_token"),
    );
    expect((await route(call(w.agent.token, "send", { args: A }))).status).toBe(200);
    expect(r.seen).toHaveLength(1);
  });
});
