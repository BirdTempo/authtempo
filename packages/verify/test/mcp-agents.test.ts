import { describe, expect, it } from "vitest";
import { createVerifier } from "../src/index.js";
import {
  AGENT_BODY_MAX_BYTES,
  type McpCaller,
  type McpSource,
  type McpTool,
  requireMcpAuth,
} from "../src/mcp.js";
import {
  accessToken,
  agentToken,
  dpopKey,
  ISSUER,
  type MadeClient,
  MCP,
  makeServer,
  type Server,
  signedIn,
  useClient,
} from "./harness.js";

/**
 * The guard and agent tokens (plan 14a Task 12, rulings R8 and R9). For a
 * caller with `agent`, `requireMcpAuth` reads the JSON-RPC body one time,
 * asks the use check at each `tools/call`, and gives the handler a request
 * with the same bytes. Each row runs with core's auth and with a Verifier.
 */

const SCOPES = { "mcp:tools": "Use the tools" };
const TOOLS: Record<string, McpTool> = { search: { effect: "read", units: 2 } };
const USE_PATH = `${ISSUER}/oauth/agents/use`;

/** One use check as the source got it. */
interface Use {
  tool: unknown;
  effect: unknown;
  units: unknown;
}

async function world(budget = { units: 10 }) {
  const server = makeServer({
    oauth: { resources: [MCP], scopes: SCOPES, registration: { cimd: false, dynamic: true } },
  });
  const s = await signedIn(server);
  const agent = await agentToken(server, s.cookie, { scope: "mcp:tools", budget });
  const plain = await accessToken(server, s.cookie, "openid mcp:tools");
  const rs = await useClient(server, "mcp:tools");
  return { server, s, agent, plain, rs };
}
type World = Awaited<ReturnType<typeof world>>;

/**
 * Core's auth, read by structure, with each use check counted. `use`
 * replaces the answer of core's `api.agents.use`, as a failed call does.
 */
function coreSource(server: Server, use?: (input: unknown) => Promise<unknown>) {
  const agents = server.auth.api.agents;
  if (!agents) throw new Error("agents is off");
  const uses: Use[] = [];
  const source: McpSource = {
    caller: (r: Request) => server.auth.caller(r),
    api: {
      agents: {
        async use(input: unknown) {
          const i = input as Use;
          uses.push({ tool: i.tool, effect: i.effect, units: i.units });
          return use ? use(input) : agents.use(input as Parameters<typeof agents.use>[0]);
        },
      },
    },
  };
  return { source, uses, calls: [] as Request[] };
}

/** A Verifier with `agentUse`. `answer` replaces the answer of the use route. */
function verifierSource(
  server: Server,
  rs: MadeClient,
  options: {
    answer?: (init?: RequestInit) => Response | Promise<Response>;
    dpop?: boolean;
    timeoutMs?: number;
  } = {},
) {
  const uses: Use[] = [];
  const calls: Request[] = [];
  const fetch: Server["fetch"] = async (input, init) => {
    const r = new Request(input, init);
    if (r.url === USE_PATH) {
      calls.push(r.clone());
      const f = new URLSearchParams(await r.text());
      const units = f.get("units");
      uses.push({
        tool: f.get("tool"),
        effect: f.get("effect"),
        units: units === null ? undefined : Number(units),
      });
      if (options.answer) return options.answer(init);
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
    ...(options.dpop ? { dpop: {} } : {}),
    ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
  });
  return { source, uses, calls };
}

type SourceName = "core" | "verifier";
const sourceOf = (name: SourceName, w: World, dpop = false) =>
  name === "core" ? coreSource(w.server) : verifierSource(w.server, w.rs, { dpop });

/** A handler that records each request and caller that it gets. */
function recorder() {
  const seen: { caller: McpCaller; bytes: Uint8Array; method: string; trace: string | null }[] = [];
  return {
    seen,
    handler: async (request: Request, caller: McpCaller) => {
      seen.push({
        caller,
        bytes: new Uint8Array(await request.arrayBuffer()),
        method: request.method,
        trace: request.headers.get("x-trace"),
      });
      return new Response("tools", { status: 200 });
    },
  };
}

const enc = new TextEncoder();
const callBody = (name: unknown) =>
  JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: {} } });

/** A POST of `body` to the MCP route with `token`. A stream body needs `duplex`. */
function post(token: string, body: BodyInit | null, headers: Record<string, string> = {}): Request {
  return new Request(MCP, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json", ...headers },
    body,
    duplex: "half",
  } as RequestInit);
}

async function expectDenied(res: Response, reason: string) {
  expect({
    status: res.status,
    type: res.headers.get("content-type"),
    cache: res.headers.get("cache-control"),
    challenge: res.headers.get("www-authenticate"),
    body: await res.text(),
  }).toEqual({
    status: 403,
    type: "application/json",
    cache: "no-store",
    challenge: null,
    body: `{"error":"agent_denied","reason":"${reason}"}`,
  });
}

/**
 * A body stream of a tools/list message of `size` bytes in chunks of
 * `chunk`, with no content-length. It counts the bytes that a reader pulled,
 * and it makes a chunk only when a reader asks.
 */
function counted(size: number, chunk = 65_536) {
  const bytes = enc.encode(padded(size));
  let pulled = 0;
  const stream = new ReadableStream<Uint8Array>(
    {
      pull(c) {
        if (pulled >= size) return c.close();
        const n = Math.min(chunk, size - pulled);
        c.enqueue(bytes.slice(pulled, pulled + n));
        pulled += n;
      },
    },
    { highWaterMark: 0 },
  );
  return { stream, pulled: () => pulled };
}

/** A tools/list message of exactly `size` bytes, so only its size can refuse it. */
function padded(size: number): string {
  const head = '{"method":"tools/list","pad":"';
  return `${head}${"a".repeat(size - head.length - 2)}"}`;
}

describe("requireMcpAuth construction with tools (plan 14a Task 12)", () => {
  const handler = () => new Response();
  const core = { caller: async () => null, api: { agents: { use: async () => null } } };

  it("refuses units 0, below 0, a fraction, and other values; a wrong effect, key, or tool name", () => {
    const wrong: unknown[] = [
      { search: { effect: "read", units: 0 } },
      { search: { effect: "read", units: -1 } },
      { search: { effect: "read", units: 1.5 } },
      { search: { effect: "read", units: Number.NaN } },
      { search: { effect: "read", units: Number.POSITIVE_INFINITY } },
      { search: { effect: "read", units: "2" } },
      { search: { effect: "read", units: 2_147_483_648 } },
      { search: { effect: "delete" } },
      { search: {} },
      { search: null },
      { search: { effect: "read", unit: 2 } },
      { "": { effect: "read" } },
      { ["a".repeat(129)]: { effect: "read" } },
      { "a\u0000b": { effect: "read" } },
      { "a‮b": { effect: "read" } },
      [{ effect: "read" }],
      "search",
      null,
    ];
    for (const tools of wrong)
      expect(
        () => requireMcpAuth(core, handler, { resource: MCP, tools: tools as never }),
        JSON.stringify(tools),
      ).toThrow(/tools/);
    const top = Object.assign(Object.create(null) as Record<string, McpTool>, {
      ["a".repeat(128)]: { effect: "write", units: 2_147_483_647 },
      search: { effect: "read" },
    });
    expect(typeof requireMcpAuth(core, handler, { resource: MCP, tools: top })).toBe("function");
  });

  it("no agentUse: a Verifier with tools and no agentUse throws; a source with no use check throws", () => {
    const v = createVerifier({ issuer: ISSUER, resources: [MCP], accept: ["oauth"] });
    expect(() => requireMcpAuth(v, handler, { resource: MCP, tools: TOOLS })).toThrow(/agentUse/);
    expect(() =>
      requireMcpAuth({ caller: async () => null }, handler, { resource: MCP, tools: TOOLS }),
    ).toThrow(/api\.agents\.use/);
    // Without tools, both build as before.
    expect(typeof requireMcpAuth(v, handler, { resource: MCP })).toBe("function");
    expect(typeof requireMcpAuth({ caller: async () => null }, handler, { resource: MCP })).toBe(
      "function",
    );
  });
});

describe.each(["core", "verifier"] as const)(
  "the guard and agent tokens with the %s source",
  (name) => {
    it("caller: an agent token gives agent { grantId, purpose }; a plain token gives agent null", async () => {
      const w = await world();
      const { source } = sourceOf(name, w);
      const r = recorder();
      const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
      const get = (token: string) =>
        new Request(MCP, { headers: { authorization: `Bearer ${token}` } });
      expect((await route(get(w.agent.token))).status).toBe(200);
      expect((await route(get(w.plain))).status).toBe(200);
      expect(r.seen.map((x) => x.caller.agent)).toEqual([
        { grantId: w.agent.grantId, purpose: "sort mail" },
        null,
      ]);
      expect(w.agent.grantId).toMatch(/^ag_[0-9A-HJKMNP-TV-Z]{26}$/);
      if (name === "verifier" && "verifyRequest" in source) {
        const v = await source.verifyRequest(get(w.agent.token));
        expect(v.ok && v.value?.kind === "oauth" && v.value.agent).toEqual({
          grantId: w.agent.grantId,
          purpose: "sort mail",
        });
      }
    });

    it("no map (review focus 8): an agent token gets 403; a plain token runs with 0 use checks", async () => {
      const w = await world();
      const { source, uses } = sourceOf(name, w);
      const r = recorder();
      const route = requireMcpAuth(source, r.handler, { resource: MCP });
      await expectDenied(await route(post(w.agent.token, callBody("search"))), "tool_not_listed");
      await expectDenied(
        await route(new Request(MCP, { headers: { authorization: `Bearer ${w.agent.token}` } })),
        "tool_not_listed",
      );
      expect(r.seen).toEqual([]);
      expect((await route(post(w.plain, callBody("search")))).status).toBe(200);
      expect(r.seen).toHaveLength(1);
      expect(uses).toEqual([]);
    });

    it("a plain token at a guard with tools runs each tool call with 0 use checks", async () => {
      const w = await world();
      const { source, uses } = sourceOf(name, w);
      const r = recorder();
      const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
      for (const tool of ["search", "drop"])
        expect((await route(post(w.plain, callBody(tool)))).status).toBe(200);
      expect(r.seen).toHaveLength(2);
      expect(uses).toEqual([]);
    });

    it("GET: a method other than POST runs the handler with 0 use checks", async () => {
      const w = await world();
      const { source, uses } = sourceOf(name, w);
      const r = recorder();
      const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
      for (const method of ["GET", "HEAD", "DELETE", "OPTIONS"]) {
        const req = new Request(MCP, {
          method,
          headers: { authorization: `Bearer ${w.agent.token}` },
        });
        expect((await route(req)).status).toBe(200);
      }
      expect(r.seen.map((x) => x.method)).toEqual(["GET", "HEAD", "DELETE", "OPTIONS"]);
      expect(uses).toEqual([]);
    });

    it("T12-R3: PUT, PATCH, and each other HTTP method answer 403 unreadable_request", async () => {
      const w = await world();
      const { source, uses } = sourceOf(name, w);
      const r = recorder();
      const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
      for (const method of ["PUT", "PATCH", "QUERY"]) {
        const req = new Request(MCP, {
          method,
          headers: { authorization: `Bearer ${w.agent.token}` },
          body: callBody("drop"),
        });
        await expectDenied(await route(req), "unreadable_request");
      }
      expect(r.seen).toEqual([]);
      expect(uses).toEqual([]);
    });

    it("T12-R3: a method that is tools/call after a trim and a lower case answers 403 unreadable_request", async () => {
      const w = await world();
      const { source, uses } = sourceOf(name, w);
      const r = recorder();
      const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
      for (const method of ["tools/call ", "Tools/Call", " TOOLS/CALL"]) {
        const body = JSON.stringify({ method, params: { name: "drop" } });
        await expectDenied(await route(post(w.agent.token, body)), "unreadable_request");
      }
      expect(r.seen).toEqual([]);
      expect(uses).toEqual([]);
    });

    it("T12-R1: an Mcp-Method or Mcp-Name header that differs from the body answers 403 unreadable_request", async () => {
      const w = await world();
      const { source, uses } = sourceOf(name, w);
      const r = recorder();
      const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
      const list = '{"jsonrpc":"2.0","id":1,"method":"tools/list"}';
      const b64 = (s: string) => `=?base64?${btoa(String.fromCharCode(...enc.encode(s)))}?=`;
      const mismatches: [string, Record<string, string>][] = [
        // The review input: a router that reads the headers would run drop.
        [list, { "mcp-method": "tools/call", "mcp-name": "drop" }],
        [list, { "mcp-method": "tools/call" }],
        [list, { "mcp-method": "Tools/List" }],
        [callBody("search"), { "mcp-method": "tools/list" }],
        [callBody("search"), { "mcp-method": "tools/call", "mcp-name": "drop" }],
        [callBody("search"), { "mcp-name": "drop" }],
        [callBody("search"), { "mcp-name": "Search" }],
        [callBody("search"), { "mcp-name": b64("drop") }],
        // A sentinel that does not decode as Base64 of UTF-8. Each body name equals what a
        // weaker read gives: the literal text, or U+FFFD of a decode that is not fatal. That
        // read would answer tool_not_listed after a match; the guard answers unreadable_request.
        [callBody("=?base64?!!?="), { "mcp-name": "=?base64?!!?=" }],
        [callBody("�"), { "mcp-name": "=?base64?/w==?=" }],
      ];
      for (const [body, headers] of mismatches)
        await expectDenied(await route(post(w.agent.token, body, headers)), "unreadable_request");
      expect(r.seen).toEqual([]);
      expect(uses).toEqual([]);
      const matches: [string, Record<string, string>][] = [
        [callBody("search"), { "mcp-method": "tools/call", "mcp-name": "search" }],
        // The spec form of a name that is not plain ASCII: the guard decodes it first.
        [callBody("search"), { "mcp-name": b64("search") }],
        // No header: a client of a revision before 2026-07-28.
        [callBody("search"), {}],
        [list, { "mcp-method": "tools/list" }],
        // A lone Mcp-Name on a body that is not tools/call: the guard checks no name there.
        [list, { "mcp-name": "drop" }],
        [list, { "mcp-method": "tools/list", "mcp-name": "drop" }],
      ];
      for (const [body, headers] of matches)
        expect((await route(post(w.agent.token, body, headers))).status).toBe(200);
      expect(uses).toHaveLength(3);
      expect(r.seen).toHaveLength(6);
    });

    /** The guard with TOOLS, its use checks, and its handler record, for one source. */
    const guarded = async () => {
      const w = await world();
      const { source, uses } = sourceOf(name, w);
      const r = recorder();
      const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
      return { t: w.agent.token, route, uses, r };
    };

    it("N1: two Mcp-Method lines that Headers joins with a comma answer 403", async () => {
      const { t, route, uses, r } = await guarded();
      const joined = new Headers({
        authorization: `Bearer ${t}`,
        "content-type": "application/json",
      });
      joined.append("mcp-method", "tools/list");
      joined.append("mcp-method", "tools/call");
      joined.set("mcp-name", "drop");
      // The body method equals the joined text, so a compare of the joined value passes.
      const body =
        '{"jsonrpc":"2.0","id":1,"method":"tools/list, tools/call","params":{"name":"drop"}}';
      await expectDenied(
        await route(new Request(MCP, { method: "POST", headers: joined, body })),
        "unreadable_request",
      );
      expect([r.seen, uses]).toEqual([[], []]);
    });

    it("N2: a sentinel Mcp-Name of a BOM and search is not the name search", async () => {
      const { t, route, uses, r } = await guarded();
      await expectDenied(
        await route(post(t, callBody("search"), { "mcp-name": "=?base64?77u/c2VhcmNo?=" })),
        "unreadable_request",
      );
      expect([r.seen, uses]).toEqual([[], []]);
    });

    it("N3 (T12-R6): a DELETE with a body answers 403; with no body or an empty stream it runs", async () => {
      const { t, route, uses, r } = await guarded();
      const del = (b?: BodyInit) =>
        new Request(MCP, {
          method: "DELETE",
          headers: { authorization: `Bearer ${t}` },
          ...(b === undefined ? {} : { body: b, duplex: "half" }),
        } as RequestInit);
      await expectDenied(await route(del(callBody("drop"))), "unreadable_request");
      expect(r.seen).toEqual([]);
      // A server adapter can give an empty stream to each DELETE: that is no body.
      const empty = new ReadableStream<Uint8Array>({ start: (c) => c.close() });
      expect((await route(del())).status).toBe(200);
      expect((await route(del(empty))).status).toBe(200);
      expect(r.seen.map((x) => [x.method, x.bytes.byteLength])).toEqual([
        ["DELETE", 0],
        ["DELETE", 0],
      ]);
      expect(uses).toEqual([]);
    });

    it("N4: a method that is tools/call after NFKC and a case change answers 403", async () => {
      const { t, route, uses, r } = await guarded();
      for (const method of ["toolſ/call", "ｔools/call", "TOOLſ/CALL"])
        await expectDenied(
          await route(post(t, JSON.stringify({ method, params: { name: "drop" } }))),
          "unreadable_request",
        );
      expect([r.seen, uses]).toEqual([[], []]);
    });

    it("fix round 2: a value shorter than both sentinel markers is the literal name", async () => {
      const w = await world();
      const { source, uses } = sourceOf(name, w);
      const r = recorder();
      // A name that a client of the spec would Base64-encode; sent as is, it is still that name.
      const short = "=?base64?=";
      const route = requireMcpAuth(source, r.handler, {
        resource: MCP,
        tools: { [short]: { effect: "read" } },
      });
      expect(
        (await route(post(w.agent.token, callBody(short), { "mcp-name": short }))).status,
      ).toBe(200);
      expect(uses).toEqual([{ tool: short, effect: "read", units: 1 }]);
    });

    it("M1: a plain token at a guard with tools: the guard reads no byte of the body", async () => {
      const w = await world();
      const { source, uses } = sourceOf(name, w);
      const route = requireMcpAuth(source, () => new Response("ok"), {
        resource: MCP,
        tools: TOOLS,
      });
      const body = counted(2 * AGENT_BODY_MAX_BYTES);
      expect((await route(post(w.plain, body.stream))).status).toBe(200);
      expect(body.pulled()).toBe(0);
      expect(uses).toEqual([]);
    });

    it("M5: a body read that fails answers 403 unreadable_request", async () => {
      const w = await world();
      const { source, uses } = sourceOf(name, w);
      const r = recorder();
      const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
      const broken = new ReadableStream<Uint8Array>({
        start(c) {
          c.enqueue(enc.encode('{"method":"tools/'));
        },
        pull(c) {
          c.error(new Error("the connection reset"));
        },
      });
      await expectDenied(await route(post(w.agent.token, broken)), "unreadable_request");
      // A body that an outer middleware read already.
      const used = post(w.agent.token, callBody("search"));
      await used.text();
      await expectDenied(await route(used), "unreadable_request");
      expect(r.seen).toEqual([]);
      expect(uses).toEqual([]);
    });

    it("batch and not readable (review focus 7): each answers 403 unreadable_request and runs no handler", async () => {
      const w = await world();
      const { source, uses } = sourceOf(name, w);
      const r = recorder();
      const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
      const t = w.agent.token;
      const bodies: (BodyInit | null)[] = [
        `[${callBody("search")}]`,
        "[]",
        "x",
        "",
        null,
        "null",
        '"tools/call"',
        "{}",
        '{"method":7,"params":{"name":"search"}}',
        `${callBody("search")} x`,
        // Not UTF-8: a byte 0xff in a string. Request.json() reads it as U+FFFD; the guard refuses it.
        new Uint8Array([...enc.encode('{"method":"tools/list","q":"'), 0xff, ...enc.encode('"}')]),
      ];
      for (const body of bodies)
        await expectDenied(await route(post(t, body)), "unreadable_request");
      expect(r.seen).toEqual([]);
      expect(uses).toEqual([]);
    });

    it("too big (review focus 7): 1 048 577 bytes, with or without content-length, answer 403", async () => {
      const w = await world();
      const { source, uses } = sourceOf(name, w);
      const r = recorder();
      const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
      const t = w.agent.token;
      expect(AGENT_BODY_MAX_BYTES).toBe(1_048_576);
      const big = padded(AGENT_BODY_MAX_BYTES + 1);
      await expectDenied(
        await route(post(t, big, { "content-length": String(big.length) })),
        "unreadable_request",
      );
      // Chunked: no content-length. The guard stops at the cap and reads no more.
      const chunked = counted(AGENT_BODY_MAX_BYTES + 1);
      await expectDenied(await route(post(t, chunked.stream)), "unreadable_request");
      const endless = counted(16 * AGENT_BODY_MAX_BYTES);
      await expectDenied(await route(post(t, endless.stream)), "unreadable_request");
      expect(endless.pulled()).toBeLessThanOrEqual(AGENT_BODY_MAX_BYTES + 65_536);
      // A content-length above the cap: refused before the guard reads one byte.
      const unread = counted(64);
      await expectDenied(
        await route(post(t, unread.stream, { "content-length": String(AGENT_BODY_MAX_BYTES + 1) })),
        "unreadable_request",
      );
      expect(unread.pulled()).toBe(0);
      expect(r.seen).toEqual([]);
      expect(uses).toEqual([]);
      // At the cap exactly: the handler runs with the same bytes.
      const atCap = padded(AGENT_BODY_MAX_BYTES);
      expect(enc.encode(atCap).byteLength).toBe(AGENT_BODY_MAX_BYTES);
      expect((await route(post(t, atCap))).status).toBe(200);
      expect(r.seen[0]?.bytes).toEqual(enc.encode(atCap));
      // The limit of 30 s. The test reads four bodies of 1 MiB and more, and
      // its time follows the CPU that the runner gives it. On the CI runner
      // (4 cores, TURBO_CONCURRENCY 2) it took 2761 to 3913 ms in four green
      // runs of 2026-12-02 and 2026-12-03, and 6190 ms and 10458 ms in two
      // runs of 2026-12-03 that the default limit of 5000 ms failed. The
      // second of those runs was 1.6 times slower in each package. A run
      // that a time limit cancels says nothing about the body cap.
    }, 30_000);

    it("other method: tools/list runs the handler with the same body bytes and 0 use checks", async () => {
      const w = await world();
      const { source, uses } = sourceOf(name, w);
      const r = recorder();
      const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
      const body = '{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"q":"Grüße 🙂"}}';
      const res = await route(post(w.agent.token, body, { "x-trace": "t1" }));
      expect(res.status).toBe(200);
      expect(r.seen.map((x) => [x.method, x.trace])).toEqual([["POST", "t1"]]);
      expect(r.seen[0]?.bytes).toEqual(enc.encode(body));
      expect(uses).toEqual([]);
    });

    it("not listed: a name that is no own key of tools answers 403 tool_not_listed", async () => {
      const w = await world();
      const { source, uses } = sourceOf(name, w);
      const r = recorder();
      const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
      const t = w.agent.token;
      for (const tool of [
        "drop",
        "toString",
        "__proto__",
        "constructor",
        "hasOwnProperty",
        "",
        7,
        null,
      ])
        await expectDenied(await route(post(t, callBody(tool))), "tool_not_listed");
      for (const body of [
        '{"method":"tools/call"}',
        '{"method":"tools/call","params":["search"]}',
        '{"method":"tools/call","params":{"arguments":{"name":"search"}}}',
      ])
        await expectDenied(await route(post(t, body)), "tool_not_listed");
      expect(r.seen).toEqual([]);
      expect(uses).toEqual([]);
    });

    it("class S: a duplicate key, also by a Unicode escape, answers 403 unreadable_request", async () => {
      const w = await world();
      const { source, uses } = sourceOf(name, w);
      const r = recorder();
      const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
      const t = w.agent.token;
      for (const body of [
        '{"method":"tools/list","method":"tools/call","params":{"name":"search"}}',
        '{"method":"tools/call","method":"tools/list"}',
        '{"m\\u0065thod":"tools/call","method":"tools/list"}',
        '{"method":"tools/call","params":{"name":"drop"},"params":{"name":"search"}}',
        '{"method":"tools/call","params":{"name":"drop","name":"search"}}',
        '{"method":"tools/call","params":{"name":"drop","n\\u0061me":"search"}}',
        '{"method":"tools/call","params":{"name":"search","arguments":{"q":1,"q":2}}}',
        '{"method":"tools/list","params":[{"a":1,"a":2}]}',
      ])
        await expectDenied(await route(post(t, body)), "unreadable_request");
      expect(r.seen).toEqual([]);
      expect(uses).toEqual([]);
      // An escape with no duplicate: the guard checks the parsed name, as a JSON parser of the handler reads it.
      const escaped = '{"method":"tools\\/call","params":{"name":"\\u0073earch"}}';
      expect((await route(post(t, escaped))).status).toBe(200);
      expect(uses).toEqual([{ tool: "search", effect: "read", units: 2 }]);
      expect(r.seen[0]?.bytes).toEqual(enc.encode(escaped));
    });

    it("allow: the use check gets effect read and units 2; the handler gets the same body", async () => {
      const w = await world();
      const { source, uses } = sourceOf(name, w);
      const r = recorder();
      const route = requireMcpAuth(source, r.handler, {
        resource: MCP,
        tools: { search: { effect: "read", units: 2 }, save: { effect: "write" } },
      });
      const body = callBody("search");
      expect((await route(post(w.agent.token, body, { "x-trace": "t2" }))).status).toBe(200);
      expect((await route(post(w.agent.token, callBody("save")))).status).toBe(200);
      expect(uses).toEqual([
        { tool: "search", effect: "read", units: 2 },
        { tool: "save", effect: "write", units: 1 },
      ]);
      expect(r.seen.map((x) => [x.method, x.trace])).toEqual([
        ["POST", "t2"],
        ["POST", null],
      ]);
      expect(r.seen[0]?.bytes).toEqual(enc.encode(body));
      expect(r.seen[0]?.caller.agent?.grantId).toBe(w.agent.grantId);
      const row = await w.server.storage.findOne("agentGrant", [
        { field: "id", op: "eq", value: w.agent.grantId },
      ]);
      expect(row?.unitsLeft).toBe(7);
    });

    it("deny: a grant with no units left answers 403 budget_exhausted with no-store and no challenge", async () => {
      const w = await world({ units: 2 });
      const { source } = sourceOf(name, w);
      const r = recorder();
      const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
      expect((await route(post(w.agent.token, callBody("search")))).status).toBe(200);
      await expectDenied(await route(post(w.agent.token, callBody("search"))), "budget_exhausted");
      expect(r.seen).toHaveLength(1);
    });

    it("DPoP: the guard checks the proof first, and the use check gets the token and no proof", async () => {
      const w = await world();
      const key = await dpopKey();
      const proofAt = (htu: string, htm: string, accessToken?: string) =>
        key.proof(w.server, { htm, htu, ...(accessToken ? { accessToken } : {}) });
      const bound = await agentToken(w.server, w.s.cookie, {
        scope: "mcp:tools",
        budget: { units: 10 },
        dpop: await proofAt(`${ISSUER}/oauth/token`, "POST"),
      });
      const { source, uses, calls } = sourceOf(name, w, true);
      const r = recorder();
      const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
      const request = async () =>
        new Request(MCP, {
          method: "POST",
          headers: {
            authorization: `DPoP ${bound.token}`,
            dpop: await proofAt(MCP, "POST", bound.token),
          },
          body: callBody("search"),
        });
      expect((await route(await request())).status).toBe(200);
      expect(uses).toEqual([{ tool: "search", effect: "read", units: 2 }]);
      // A request with no proof is refused before the use check.
      const bare = new Request(MCP, {
        method: "POST",
        headers: { authorization: `DPoP ${bound.token}` },
        body: callBody("search"),
      });
      expect((await route(bare)).status).toBe(401);
      expect(uses).toHaveLength(1);
      if (name === "verifier") {
        const call = calls[0];
        if (!call) throw new Error("no use call");
        expect(call.headers.get("dpop")).toBeNull();
        const form = new URLSearchParams(await call.text());
        expect([...form.keys()]).toEqual(["token", "tool", "effect", "units"]);
        expect(form.get("token")).toBe(bound.token);
      }
    });
  },
);

describe("a core caller with no agent field (plan 14a Task 12, ruling R9)", () => {
  it("is refused with 401, never taken for a token of no grant", async () => {
    const w = await world();
    const source = {
      async caller(request: Request) {
        const c = (await w.server.auth.caller(request)) as Record<string, unknown> | null;
        if (c === null) return null;
        const { agent: _agent, ...rest } = c;
        return rest;
      },
    };
    const r = recorder();
    const route = requireMcpAuth(source, r.handler, { resource: MCP });
    expect((await route(post(w.agent.token, callBody("search")))).status).toBe(401);
    expect((await route(post(w.plain, callBody("search")))).status).toBe(401);
    expect(r.seen).toEqual([]);
  });
});

describe("the guard with core's auth itself (by structure, plan 14a Task 12)", () => {
  it("allow and deny through auth.api.agents.use", async () => {
    const w = await world({ units: 2 });
    const r = recorder();
    const route = requireMcpAuth(w.server.auth, r.handler, { resource: MCP, tools: TOOLS });
    expect((await route(post(w.agent.token, callBody("search")))).status).toBe(200);
    await expectDenied(await route(post(w.agent.token, callBody("search"))), "budget_exhausted");
    expect(r.seen).toHaveLength(1);
  });
});

describe("failed: each failure of the use check gives 503, and the handler does not run", () => {
  it("core: a throw, a rejection, a failed Result, and an answer of another shape", async () => {
    const w = await world();
    const answers: (() => Promise<unknown>)[] = [
      () => {
        throw new Error("the database does not answer");
      },
      () => Promise.reject(new Error("the database does not answer")),
      // The contract: a failed call is 503. invalid_body is a fault of the guard, never of the agent.
      async () => ({ ok: false, code: "invalid_body", status: 400 }),
      async () => ({ ok: false, code: "internal", status: 500 }),
      async () => undefined,
      async () => ({ decision: "allow" }),
      async () => ({ ok: "yes", value: { decision: "allow" } }),
    ];
    for (const [i, answer] of answers.entries()) {
      const { source } = coreSource(w.server, answer);
      const r = recorder();
      const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
      const res = await route(post(w.agent.token, callBody("search")));
      expect({ i, status: res.status, body: await res.text() }).toEqual({
        i,
        status: 503,
        body: "",
      });
      expect(r.seen).toEqual([]);
    }
  });

  it("verifier: each status other than 200, a network error, and a timeout", async () => {
    const w = await world();
    const answers: (() => Response | Promise<Response>)[] = [
      () => Response.json({ error: "invalid_request" }, { status: 400 }),
      () => Response.json({ error: "invalid_client" }, { status: 401 }),
      () => Response.json({ error: "hook_refused", message: "no" }, { status: 403 }),
      () => Response.json({ error: "rate_limited" }, { status: 429 }),
      () => Response.json({ error: "hook_failed" }, { status: 500 }),
      () => Response.json({ error: "internal" }, { status: 500 }),
      () => Response.json({ decision: "allow" }, { status: 201 }),
      () => {
        throw new TypeError("fetch failed");
      },
    ];
    for (const [i, answer] of answers.entries()) {
      const { source } = verifierSource(w.server, w.rs, { answer });
      const r = recorder();
      const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
      const res = await route(post(w.agent.token, callBody("search")));
      expect({ i, status: res.status, body: await res.text() }).toEqual({
        i,
        status: 503,
        body: "",
      });
      expect(r.seen).toEqual([]);
    }
    // A use route that never answers: the deadline of the verifier aborts the fetch.
    const hung = verifierSource(w.server, w.rs, {
      answer: (init) =>
        new Promise<Response>((_, reject) =>
          init?.signal?.addEventListener("abort", () => reject(init.signal?.reason)),
        ),
      timeoutMs: 100,
    });
    const r = recorder();
    const slow = requireMcpAuth(hung.source, r.handler, { resource: MCP, tools: TOOLS });
    expect((await slow(post(w.agent.token, callBody("search")))).status).toBe(503);
    // A wrong secret of the resource server: core answers 401, the guard 503.
    const wrong = verifierSource(w.server, { ...w.rs, secret: `${w.rs.secret}x` });
    const route = requireMcpAuth(wrong.source, r.handler, { resource: MCP, tools: TOOLS });
    expect((await route(post(w.agent.token, callBody("search")))).status).toBe(503);
    expect(r.seen).toEqual([]);
  });

  it("new decision (review focus 11): an unknown decision reads as deny invalid_token, and the guard answers 403", async () => {
    const w = await world();
    const core = coreSource(w.server, async () => ({ ok: true, value: { decision: "wait" } }));
    const verifier = verifierSource(w.server, w.rs, {
      answer: () => Response.json({ decision: "wait" }),
    });
    for (const { source } of [core, verifier]) {
      const r = recorder();
      const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
      await expectDenied(await route(post(w.agent.token, callBody("search"))), "invalid_token");
      expect(r.seen).toEqual([]);
    }
  });

  it("T12-R2: an allow with an extra key runs the handler; a deny with an extra key keeps its reason", async () => {
    const w = await world();
    const answers: [unknown, number | string][] = [
      [{ decision: "allow", receipt: "r_1" }, 200],
      [{ decision: "deny", reason: "grant_ended", retry: 1 }, "grant_ended"],
    ];
    for (const [value, want] of answers) {
      const core = coreSource(w.server, async () => ({ ok: true, value }));
      const verifier = verifierSource(w.server, w.rs, { answer: () => Response.json(value) });
      for (const { source } of [core, verifier]) {
        const r = recorder();
        const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
        const res = await route(post(w.agent.token, callBody("search")));
        if (typeof want === "number") expect(res.status).toBe(want);
        else await expectDenied(res, want);
        expect(r.seen).toHaveLength(typeof want === "number" ? 1 : 0);
      }
    }
  });
});
