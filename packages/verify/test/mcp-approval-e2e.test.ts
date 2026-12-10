import type { AuthConfig } from "@authtempo/core";
import { canonicalJson } from "@authtempo/core/credentials";
import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
import { describe, expect, it } from "vitest";
import { agentUseCall, USE_ANSWER_MAX_BYTES } from "../src/agent-use.js";
import { createVerifier } from "../src/index.js";
import { type McpSource, type McpTool, requireMcpAuth } from "../src/mcp.js";
import {
  agentToken,
  BASE,
  ISSUER,
  MCP,
  makeServer,
  type Server,
  signedIn,
  useClient,
} from "./harness.js";

/**
 * Plan 14c Task 16: the guard against the real core of this tree, end to
 * end (rulings A6, A25, A30, A35, A37). Core runs in process (`auth` as the
 * source) and over HTTP (a Verifier that posts to the use route of the same
 * core). Each approval comes from a real ask, and each decision from the
 * real page: `GET /oauth/approve?id=` and then the POST of its form with the
 * session cookie and the `Origin` of `baseURL`. A double of core appears only
 * where a row names a core that differs from this tree (core 0.6.0, or a
 * core that sends a URL of another origin).
 */

const SCOPES = { "mcp:tools": "Use the tools" };
const USE_PATH = `${ISSUER}/oauth/agents/use`;
const INPUT_KEY = "authtempo-approval";

/** The summary function of "send": it names the one field that the person must check. */
function sendSummary(args: unknown): string {
  const to = (args as { to?: unknown } | null)?.to;
  if (typeof to !== "string") throw new Error("send needs a recipient");
  return `send a mail to ${to}`;
}

const TOOLS = {
  send: { effect: "write", approval: "always", summary: sendSummary },
  note: { effect: "write", approval: "always", summary: "write a note" },
  ping: { effect: "read", approval: "always", summary: "ping" },
  boom: {
    effect: "write",
    approval: "always",
    summary: () => {
      throw new Error("the summary function fails");
    },
  },
} satisfies Record<string, McpTool>;

type SourceName = "core" | "verifier";
const SOURCES: SourceName[] = ["core", "verifier"];

/** A real core with agents on, U with a session, an agent token of U, and the resource server I. */
async function world(extra: Partial<AuthConfig> = {}) {
  const server = makeServer({
    oauth: { resources: [MCP], scopes: SCOPES, registration: { cimd: false, dynamic: true } },
    ...extra,
  });
  const s = await signedIn(server);
  const agent = await agentToken(server, s.cookie, { scope: "mcp:tools" });
  const rs = await useClient(server, "mcp:tools");
  return { server, s, agent, rs };
}
type World = Awaited<ReturnType<typeof world>>;

/** Each answer of the use check, as core gave it to the guard: the value, or the HTTP status. */
type Seen = { status: number; value: unknown };

/**
 * The source `name` on the real core of `w`, with a spy that keeps each answer of the use check.
 * In process: core's own `api.agents.use`. Over HTTP: a Verifier whose fetch reaches the use
 * route of the same core.
 */
function sourceOf(name: SourceName, w: World): { source: McpSource; seen: Seen[] } {
  const seen: Seen[] = [];
  if (name === "core") {
    const agents = w.server.auth.api.agents;
    if (!agents) throw new Error("agents is off");
    const source: McpSource = {
      caller: (r: Request) => w.server.auth.caller(r),
      baseURL: w.server.auth.baseURL,
      api: {
        agents: {
          async use(input: unknown) {
            const r = await agents.use(input as Parameters<typeof agents.use>[0]);
            seen.push({ status: r.ok ? 200 : 400, value: r.ok ? r.value : r });
            return r;
          },
        },
      },
    };
    return { source, seen };
  }
  const fetch: Server["fetch"] = async (input, init) => {
    const res = await w.server.fetch(input, init);
    if (new Request(input, init).url === USE_PATH)
      seen.push({ status: res.status, value: await res.clone().json() });
    return res;
  };
  const source = createVerifier({
    issuer: ISSUER,
    resources: [MCP],
    accept: ["oauth"],
    fetch,
    clock: w.server.clock,
    agentUse: { clientId: w.rs.id, clientSecret: w.rs.secret },
  });
  return { source, seen };
}

/** A guard of `tools` on `source`, with a handler that keeps each request that it gets. */
function guarded(
  source: McpSource,
  more: { urlElicitation2025?: boolean; tools?: Record<string, McpTool> } = {},
) {
  const ran: Request[] = [];
  const route = requireMcpAuth(
    source,
    async (request) => {
      ran.push(request);
      return new Response("tools", { status: 200 });
    },
    {
      resource: MCP,
      tools: more.tools ?? TOOLS,
      ...(more.urlElicitation2025 === undefined
        ? {}
        : { urlElicitation2025: more.urlElicitation2025 }),
    },
  );
  return { route, ran };
}

const META_VERSION = "io.modelcontextprotocol/protocolVersion";
const META_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities";
const META_APPROVAL_ID = "com.authtempo/approval-id";
const META_2026 = {
  [META_VERSION]: "2026-07-28",
  [META_CAPABILITIES]: { elicitation: { url: {} } },
};

interface Call {
  id?: number;
  args?: unknown;
  meta?: Record<string, unknown>;
  params?: Record<string, unknown>;
  headers?: Record<string, string>;
}

/** A `tools/call` body of the tool `name`. */
function bodyOf(name: string, c: Call = {}): string {
  const params: Record<string, unknown> = { name };
  if (c.args !== undefined) params.arguments = c.args;
  if (c.meta !== undefined) params._meta = c.meta;
  Object.assign(params, c.params ?? {});
  return JSON.stringify({ jsonrpc: "2.0", id: c.id ?? 1, method: "tools/call", params });
}

function post(token: string, body: string, headers: Record<string, string> = {}): Request {
  return new Request(MCP, {
    method: "POST",
    headers: {
      authorization: `Bearer ${token}`,
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      ...headers,
    },
    body,
  });
}

const call = (w: World, name: string, c: Call = {}) =>
  post(w.agent.token, bodyOf(name, c), c.headers);

// biome-ignore lint/suspicious/noExplicitAny: test reads loose JSON
type Loose = Record<string, any>;

async function factsOf(res: Response) {
  const text = await res.text();
  return { status: res.status, body: text === "" ? null : (JSON.parse(text) as Loose) };
}

/**
 * The decision of the person through the real page of core: the GET of `url` with the session
 * cookie, the id of the hidden field, and the POST of the form with the `Origin` of `baseURL`.
 */
async function decide(w: World, url: string, decision: "allow" | "deny" = "allow") {
  const page = await w.server.auth.handle(new Request(url, { headers: { cookie: w.s.cookie } }));
  expect(page.status).toBe(200);
  const text = await page.text();
  const id = /<input type="hidden" name="id" value="([^"]+)">/.exec(text)?.[1];
  if (id === undefined) throw new Error("the page has no id field");
  const res = await w.server.auth.handle(
    new Request(`${ISSUER}/oauth/approve`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        origin: BASE,
        cookie: w.s.cookie,
      },
      body: new URLSearchParams({ id, decision }).toString(),
    }),
  );
  expect(res.status).toBe(200);
  return { id, text };
}

/** The approval rows of the grant of the agent of `w`. */
const approvals = (w: World) =>
  w.server.storage.findMany("agentApproval", [
    { field: "grantId", op: "eq", value: w.agent.grantId },
  ]);

/** The page of the approval `url` for the person, as text. */
async function pageText(w: World, url: string) {
  const res = await w.server.auth.handle(new Request(url, { headers: { cookie: w.s.cookie } }));
  expect(res.status).toBe(200);
  return res.text();
}

/** The URL of a wait in each of the four forms of the guard. */
function waitUrl(facts: { status: number; body: Loose | null }): string {
  const b = facts.body ?? {};
  if (facts.status === 403) return String(b.approval_url);
  if (b.result) return String(b.result.inputRequests[INPUT_KEY].params.url);
  if (b.error.code === -32021) return String(b.error.data.approval_url);
  return String(b.error.data.elicitations[0].url);
}

describe.each(SOURCES)("guard end to end with the real core, source %s (ruling A30)", (name) => {
  it("revision 2026-07-28 with elicitation.url: input_required; the person allows on the page; the retry with inputResponses accept runs the handler one time with the same bytes; the next retry waits again", async () => {
    const w = await world();
    const { source } = sourceOf(name, w);
    const g = guarded(source);
    const h2026 = { "mcp-protocol-version": "2026-07-28" };
    const args = { to: "a@example.com" };
    const first = await factsOf(
      await g.route(call(w, "send", { args, meta: META_2026, headers: h2026 })),
    );
    expect(first.status).toBe(200);
    expect(first.body?.result.resultType).toBe("input_required");
    expect(first.body?.result.inputRequests[INPUT_KEY].params.message).toBe(
      'Approve the call of the tool "send": send a mail to a@example.com.',
    );
    expect(g.ran).toEqual([]);
    const url = waitUrl(first);
    const { id } = await decide(w, url);
    const retry = bodyOf("send", {
      id: 2,
      args,
      meta: META_2026,
      params: { inputResponses: { [INPUT_KEY]: { action: "accept" } } },
    });
    const ran = await g.route(post(w.agent.token, retry, h2026));
    expect([ran.status, await ran.text()]).toEqual([200, "tools"]);
    expect(g.ran).toHaveLength(1);
    expect(await g.ran[0]?.text()).toBe(retry);
    expect((await approvals(w)).find((r) => r.id === id)?.state).toBe("used");
    const again = await factsOf(await g.route(post(w.agent.token, retry, h2026)));
    expect(again.body?.result.resultType).toBe("input_required");
    expect(waitUrl(again)).not.toBe(url);
    expect(g.ran).toHaveLength(1);
  });

  it("revision 2025-11-25 with urlElicitation2025: the error -32042; allow on the page; the same call runs the handler one time; the next call waits again", async () => {
    const w = await world();
    const { source } = sourceOf(name, w);
    const g = guarded(source, { urlElicitation2025: true });
    const headers = { "mcp-protocol-version": "2025-11-25" };
    const body = bodyOf("send", { args: { to: "a@example.com" } });
    const first = await factsOf(await g.route(post(w.agent.token, body, headers)));
    expect([first.status, first.body?.error.code]).toEqual([200, -32042]);
    const url = waitUrl(first);
    expect(first.body?.error.data.elicitations[0].elicitationId).toBe(
      new URL(url).searchParams.get("id"),
    );
    await decide(w, url);
    const ran = await g.route(post(w.agent.token, body, headers));
    expect(ran.status).toBe(200);
    expect(g.ran).toHaveLength(1);
    expect(await g.ran[0]?.text()).toBe(body);
    const again = await factsOf(await g.route(post(w.agent.token, body, headers)));
    expect(again.body?.error.code).toBe(-32042);
    expect(waitUrl(again)).not.toBe(url);
    expect(g.ran).toHaveLength(1);
  });

  it("revision 2026-07-28 with no elicitation.url (ruling A46): HTTP 400 and the error -32021 with the approval fields; allow on the page; the same call, and the call with the _meta id, each run the handler one time", async () => {
    const w = await world();
    const { source, seen } = sourceOf(name, w);
    const g = guarded(source);
    const formOnly: Call = {
      args: { to: "b@example.com" },
      meta: { [META_VERSION]: "2026-07-28", [META_CAPABILITIES]: { elicitation: { form: {} } } },
      headers: { "mcp-protocol-version": "2026-07-28" },
    };
    for (const withId of [false, true]) {
      const before = g.ran.length;
      const first = await factsOf(await g.route(call(w, "send", { ...formOnly, id: 4 })));
      const wait = seen.at(-1)?.value as Loose;
      expect(first).toEqual({
        status: 400,
        body: {
          jsonrpc: "2.0",
          id: 4,
          error: {
            code: -32021,
            message: "Server requires the elicitation capability with URL mode for this request",
            data: {
              requiredCapabilities: { elicitation: { url: {} } },
              approval_id: wait.approval_id,
              approval_url: wait.approval_url,
              interval: 5,
              expires_in: 600,
            },
          },
        },
      });
      expect(g.ran).toHaveLength(before);
      await decide(w, waitUrl(first));
      // The retry of such a client goes to core, which finds the approval by the action.
      const meta = withId
        ? { ...formOnly.meta, [META_APPROVAL_ID]: String(first.body?.error.data.approval_id) }
        : formOnly.meta;
      const retry = await g.route(
        call(w, "send", { ...formOnly, ...(meta ? { meta } : {}), id: 5 }),
      );
      expect(retry.status).toBe(200);
      expect(g.ran).toHaveLength(before + 1);
      expect(seen.at(-1)?.value).toEqual({
        decision: "allow",
        approval_id: first.body?.error.data.approval_id,
      });
    }
  });

  it("each other request (no revision): the 403 form; allow on the page; the retry runs the handler one time; the next waits again", async () => {
    const w = await world();
    const { source } = sourceOf(name, w);
    const g = guarded(source);
    const forms: Call[] = [{ args: { to: "a@example.com" } }];
    for (const c of forms) {
      const before = g.ran.length;
      const first = await factsOf(await g.route(call(w, "send", c)));
      expect(first.status).toBe(403);
      expect(Object.keys(first.body ?? {})).toEqual([
        "error",
        "reason",
        "approval_id",
        "approval_url",
        "interval",
        "expires_in",
      ]);
      expect(first.body?.reason).toBe("approval_required");
      await decide(w, waitUrl(first));
      expect((await g.route(call(w, "send", c))).status).toBe(200);
      expect(g.ran).toHaveLength(before + 1);
      const again = await factsOf(await g.route(call(w, "send", c)));
      expect(again.body?.reason).toBe("approval_required");
      expect(again.body?.approval_id).not.toBe(first.body?.approval_id);
    }
  });

  it("a declined retry of 2026-07-28 asks no use check and runs no handler; the deny of the person on the page denies approval_denied", async () => {
    const w = await world();
    const { source, seen } = sourceOf(name, w);
    const g = guarded(source);
    const h2026 = { "mcp-protocol-version": "2026-07-28" };
    const args = { to: "a@example.com" };
    const first = await factsOf(
      await g.route(call(w, "send", { args, meta: META_2026, headers: h2026 })),
    );
    await decide(w, waitUrl(first), "deny");
    const asked = seen.length;
    const declined = await factsOf(
      await g.route(
        call(w, "send", {
          id: 2,
          args,
          meta: META_2026,
          headers: h2026,
          params: { inputResponses: { [INPUT_KEY]: { action: "decline" } } },
        }),
      ),
    );
    expect(declined).toEqual({
      status: 403,
      body: { error: "agent_denied", reason: "approval_required" },
    });
    expect(seen).toHaveLength(asked);
    const accepted = await factsOf(
      await g.route(
        call(w, "send", {
          id: 3,
          args,
          meta: META_2026,
          headers: h2026,
          params: { inputResponses: { [INPUT_KEY]: { action: "accept" } } },
        }),
      ),
    );
    expect(accepted).toEqual({
      status: 403,
      body: { error: "agent_denied", reason: "approval_denied" },
    });
    expect(g.ran).toEqual([]);
  });
});

describe.each(SOURCES)(
  "hand-off 5: the answers of the real core to the guard, source %s",
  (name) => {
    it("a wait has exactly five keys; an allow after an approval carries approval_id", async () => {
      const w = await world();
      const { source, seen } = sourceOf(name, w);
      const g = guarded(source);
      const first = await factsOf(
        await g.route(call(w, "send", { args: { to: "a@example.com" } })),
      );
      const id = String(first.body?.approval_id);
      expect(seen.at(-1)?.status).toBe(200);
      expect(Object.keys(seen.at(-1)?.value as object)).toEqual([
        "decision",
        "approval_id",
        "approval_url",
        "interval",
        "expires_in",
      ]);
      await decide(w, String(first.body?.approval_url));
      expect((await g.route(call(w, "send", { args: { to: "a@example.com" } }))).status).toBe(200);
      expect(seen.at(-1)).toEqual({ status: 200, value: { decision: "allow", approval_id: id } });
    });

    // Parked item 8: before the fix the guard sent the value, core refused the input (in process
    // invalid_body, over HTTP 400), and the guard answered 503 with no body. The guard now
    // ignores a value of another form, so the call is a call with no id.
    it("an approval_id of a wrong form is ignored: the call goes to core with no id and asks; the answer has the form of a call with no id; the handler does not run", async () => {
      const w = await world();
      const { source, seen } = sourceOf(name, w);
      const g = guarded(source);
      const args = { to: "a@example.com" };
      for (const wrong of ["abc", `aa_${"A".repeat(61)}`, "aa_0123456789abcdefghjkmnpqrs"]) {
        const res = await factsOf(
          await g.route(call(w, "send", { args, meta: { [META_APPROVAL_ID]: wrong } })),
        );
        expect(res.status).toBe(403);
        expect(res.body?.reason).toBe("approval_required");
      }
      expect(seen.map((s) => [s.status, (s.value as Loose).decision])).toEqual([
        [200, "wait"],
        [200, "wait"],
        [200, "wait"],
      ]);
      // One action, so the three calls name one pending row (the newest live row of the action).
      const rows = await approvals(w);
      expect(rows.map((r) => r.state)).toEqual(["pending"]);
      expect(g.ran).toEqual([]);
    });

    it("an approval_id of another action is ignored: the answer equals the answer with no id", async () => {
      const w = await world();
      const { source } = sourceOf(name, w);
      const g = guarded(source);
      const a = await factsOf(await g.route(call(w, "send", { args: { to: "a@example.com" } })));
      await decide(w, String(a.body?.approval_url));
      const foreign = await factsOf(
        await g.route(
          call(w, "send", {
            args: { to: "b@example.com" },
            meta: { [META_APPROVAL_ID]: String(a.body?.approval_id) },
          }),
        ),
      );
      const plain = await factsOf(
        await g.route(call(w, "send", { args: { to: "b@example.com" } })),
      );
      expect(foreign.body?.reason).toBe("approval_required");
      expect(foreign).toEqual(plain);
      expect(foreign.body?.approval_id).not.toBe(a.body?.approval_id);
      expect(g.ran).toEqual([]);
    });
  },
);

describe.each(SOURCES)(
  "binds and summaries with the real core, source %s (rulings A25, A35, A37)",
  (name) => {
    it("A35 (2): bodies with 9007199254740992 and 9007199254740993 never share an approval: each answers 403 approval_unbound with no use check", async () => {
      const w = await world();
      const { source, seen } = sourceOf(name, w);
      const g = guarded(source);
      for (const n of ["9007199254740992", "9007199254740993"]) {
        const body = bodyOf("note", { args: { n: "@N@" } }).replace('"@N@"', n);
        expect(await factsOf(await g.route(post(w.agent.token, body)))).toEqual({
          status: 403,
          body: { error: "agent_denied", reason: "approval_unbound" },
        });
      }
      expect(seen).toEqual([]);
      expect(await approvals(w)).toEqual([]);
      expect(g.ran).toEqual([]);
    });

    it('A25: a call with no arguments gets an approval that binds to {}; its retry runs the handler; the same tool with {"x":1} waits again', async () => {
      const w = await world();
      const { source } = sourceOf(name, w);
      const g = guarded(source);
      const first = await factsOf(await g.route(call(w, "ping")));
      expect(first.body?.reason).toBe("approval_required");
      const rows = await approvals(w);
      expect(rows).toHaveLength(1);
      const empty = canonicalJson({}) ?? "";
      const hash = Array.from(
        new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(empty))),
        (b) => b.toString(16).padStart(2, "0"),
      ).join("");
      expect(rows[0]?.detailsHash).toBe(hash);
      await decide(w, String(first.body?.approval_url));
      const x = await factsOf(await g.route(call(w, "ping", { args: { x: 1 } })));
      expect(x.body?.reason).toBe("approval_required");
      expect((await g.route(call(w, "ping"))).status).toBe(200);
      expect(g.ran).toHaveLength(1);
    });

    it("A37: two calls of a tool with a summary function and other arguments give pages that differ in the summary; a tool with a fixed text gives pages equal but for the id", async () => {
      const w = await world();
      const { source } = sourceOf(name, w);
      const g = guarded(source);
      const urlOf = async (tool: string, args: unknown) =>
        String((await factsOf(await g.route(call(w, tool, { args })))).body?.approval_url);
      const pageOf = async (url: string) => {
        const id = new URL(url).searchParams.get("id") ?? "";
        return (await pageText(w, url)).replaceAll(id, "ID");
      };
      const urlA = await urlOf("send", { to: "a@example.com" });
      const urlB = await urlOf("send", { to: "b@example.com" });
      const a = await pageOf(urlA);
      const b = await pageOf(urlB);
      expect(a).toContain("send a mail to a@example.com");
      expect(b).toContain("send a mail to b@example.com");
      expect(a).not.toBe(b);
      // The deny of both frees the count of pending approvals (ruling A11 (1)) for the next two.
      await decide(w, urlA, "deny");
      await decide(w, urlB, "deny");
      const n1 = await pageOf(await urlOf("note", { n: 1 }));
      const n2 = await pageOf(await urlOf("note", { n: 2 }));
      expect(n1).toBe(n2);
      expect(n1).toContain("write a note");
      expect(g.ran).toEqual([]);
    });

    it("A37 (2): a summary function that throws answers 503; no use check, no row in core, no handler", async () => {
      const w = await world();
      const { source, seen } = sourceOf(name, w);
      const g = guarded(source);
      const res = await g.route(call(w, "boom", { args: { n: 1 } }));
      expect([res.status, await res.text()]).toEqual([503, ""]);
      // A function that throws for arguments that the tool refuses: the same answer.
      const bad = await g.route(call(w, "send", { args: { to: 7 } }));
      expect(bad.status).toBe(503);
      expect(seen).toEqual([]);
      expect(await w.server.storage.findMany("agentApproval", [])).toEqual([]);
      expect(g.ran).toEqual([]);
    });
  },
);

describe.each(SOURCES)("doubles of another core, source %s (rulings A6, A35 (3))", (name) => {
  /** The guard on a source whose use check answers `answer`, over the core of `w` for the caller. */
  function withAnswer(w: World, answer: (input: Record<string, unknown>) => Promise<unknown>) {
    if (name === "core") {
      const source: McpSource = {
        caller: (r: Request) => w.server.auth.caller(r),
        baseURL: w.server.auth.baseURL,
        api: {
          agents: { use: async (input: unknown) => answer(input as Record<string, unknown>) },
        },
      };
      return guarded(source);
    }
    const fetch: Server["fetch"] = async (input, init) => {
      const r = new Request(input, init);
      if (r.url !== USE_PATH) return w.server.fetch(input, init);
      const form = Object.fromEntries(new URLSearchParams(await r.text()));
      const value = (await answer(form)) as { ok: boolean; value?: unknown; status?: number };
      return value.ok
        ? Response.json(value.value)
        : new Response(null, { status: value.status ?? 400 });
    };
    return guarded(
      createVerifier({
        issuer: ISSUER,
        resources: [MCP],
        accept: ["oauth"],
        fetch,
        clock: w.server.clock,
        agentUse: { clientId: w.rs.id, clientSecret: w.rs.secret },
      }),
    );
  }

  it("A35 (3): a wait whose approval_url has another origin, or user info, reads as the deny invalid_token; the handler does not run; the URL of the issuer reads as a wait", async () => {
    const w = await world();
    const id = "aa_0123456789ABCDEFGHJKMNPQRS";
    const urls = [
      `https://evil.example/auth/oauth/approve?id=${id}`,
      `https://user@api.example.com/auth/oauth/approve?id=${id}`,
      `http://api.example.com/auth/oauth/approve?id=${id}`,
    ];
    for (const url of [...urls, `${ISSUER}/oauth/approve?id=${id}`]) {
      const g = withAnswer(w, async () => ({
        ok: true,
        value: {
          decision: "wait",
          approval_id: id,
          approval_url: url,
          interval: 5,
          expires_in: 600,
        },
      }));
      const facts = await factsOf(
        await g.route(call(w, "send", { args: { to: "a@example.com" } })),
      );
      if (urls.includes(url))
        expect(facts, url).toEqual({
          status: 403,
          body: { error: "agent_denied", reason: "invalid_token" },
        });
      else expect(facts.body?.approval_url).toBe(url);
      expect(g.ran).toEqual([]);
    }
  });

  it("A6: the guard against core 0.6.0, which ignores the fields approval and approval_id: 403 approval_unsupported; the handler does not run", async () => {
    const w = await world();
    const agents = w.server.auth.api.agents;
    if (!agents) throw new Error("agents is off");
    const read060 = ["tool", "effect", "units", "source", "summary", "details", "canary"];
    const g =
      name === "core"
        ? withAnswer(w, async (input) => {
            const kept: Record<string, unknown> = { caller: input.caller };
            for (const key of read060) if (Object.hasOwn(input, key)) kept[key] = input[key];
            return agents.use(kept as unknown as Parameters<typeof agents.use>[0]);
          })
        : withAnswer(w, async (form) => {
            const read = new URLSearchParams();
            for (const key of ["token", ...read060]) {
              const value = form[key];
              if (typeof value === "string") read.set(key, value);
            }
            const res = await w.server.fetch(USE_PATH, {
              method: "POST",
              headers: {
                "content-type": "application/x-www-form-urlencoded",
                authorization: `Basic ${btoa(`${w.rs.id}:${w.rs.secret}`)}`,
              },
              body: read.toString(),
            });
            return { ok: res.status === 200, value: await res.json(), status: res.status };
          });
    for (const tool of ["send", "note", "ping"])
      expect(
        await factsOf(await g.route(call(w, tool, { args: { to: "a@example.com" } }))),
      ).toEqual({ status: 403, body: { error: "agent_denied", reason: "approval_unsupported" } });
    expect(g.ran).toEqual([]);
  });
});

describe("hand-off 6: a tool of the MCP server SDK behind the guard (@modelcontextprotocol/server 2.3.1)", () => {
  it("the retry of revision 2026-07-28 reaches the SDK tool, which runs and gets inputResponses with the key authtempo-approval", async () => {
    const w = await world();
    const inputs: unknown[] = [];
    const sdk = createMcpHandler(
      () => {
        const server = new McpServer(
          { name: "t16", version: "0.0.0" },
          { capabilities: { tools: {} } },
        );
        server.registerTool("send", { description: "Sends a mail." }, async (ctx) => {
          inputs.push(ctx.mcpReq.inputResponses);
          return { content: [{ type: "text" as const, text: "sent" }] };
        });
        return server;
      },
      { legacy: "stateless" },
    );
    const route = requireMcpAuth(w.server.auth, (request) => sdk.fetch(request), {
      resource: MCP,
      tools: TOOLS,
    });
    const headers = {
      "mcp-protocol-version": "2026-07-28",
      "mcp-method": "tools/call",
      "mcp-name": "send",
    };
    const meta = {
      ...META_2026,
      "io.modelcontextprotocol/clientInfo": { name: "c", version: "1" },
    };
    const args = { to: "a@example.com" };
    const first = await factsOf(await route(call(w, "send", { args, meta, headers })));
    expect(first.body?.result.resultType).toBe("input_required");
    await decide(w, waitUrl(first));
    const answer = await route(
      call(w, "send", {
        id: 2,
        args,
        meta,
        headers,
        params: { inputResponses: { [INPUT_KEY]: { action: "accept" } } },
      }),
    );
    expect(answer.status).toBe(200);
    expect(await answer.json()).toMatchObject({
      jsonrpc: "2.0",
      id: 2,
      result: { content: [{ type: "text", text: "sent" }] },
    });
    expect(inputs).toEqual([{ [INPUT_KEY]: { action: "accept" } }]);
  });
});

describe("hand-off 7: the longest wait answer of core at the config bound is under USE_ANSWER_MAX_BYTES", () => {
  it("a baseURL of 2048 characters, basePath /auth, ttlMinutes 60: the wait fits the cap and reads as a wait; the margin is stated", async () => {
    // Parked item 6 (ruling A26): the start check of core's config bounds the byte length of
    // the approval URL (`${baseURL}${basePath}/oauth/approve?id=<id>`). That bound keeps the
    // longest wait answer under USE_ANSWER_MAX_BYTES, so a wait never reads as invalid_token for
    // its length. This row measures the answer at a baseURL of 2048 characters, the measure of
    // Task 16 (2214 bytes). The bound of core and this number are tied after the core change
    // lands: the URL at the bound must give an answer at most USE_ANSWER_MAX_BYTES bytes. A list
    // keeps the harness origin for the flows; the first entry is primary.
    const label = "a".repeat(63);
    let host = "";
    while (`https://${host}${label}.example`.length <= 2048) host += `${label}.`;
    host += `${"b".repeat(2048 - `https://${host}example`.length - 1)}.example`;
    const long = `https://${host}`;
    expect(long.length).toBe(2048);
    const w = await world({
      baseURL: [long, BASE],
      // The default appName comes from the host, and a host of this length is too long for it.
      appName: "Mail",
      agents: { approval: { ttlMinutes: 60 } },
      // An approval ends no later than its grant, and the grant of the agent ends with its
      // subject token. With the default token life of 15 minutes the wait had expires_in 900,
      // and the answer had 2 bytes fewer than the longest wait. A token of 60 minutes gives a
      // grant of 60 minutes, so expires_in is 3600 and the bytes below are those of the longest
      // wait.
      oauth: {
        resources: [MCP],
        scopes: SCOPES,
        registration: { cimd: false, dynamic: true },
        accessTtlMinutes: 60,
      },
    });
    const form = new URLSearchParams({
      token: w.agent.token,
      tool: "send",
      effect: "write",
      approval: "always",
      details: "{}",
    });
    const res = await w.server.fetch(`${long}/auth/oauth/agents/use`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        authorization: `Basic ${btoa(`${w.rs.id}:${w.rs.secret}`)}`,
      },
      body: form.toString(),
    });
    expect(res.status).toBe(200);
    const text = await res.text();
    expect(JSON.parse(text)).toMatchObject({ decision: "wait", expires_in: 3600 });
    const bytes = new TextEncoder().encode(text).byteLength;
    expect(bytes).toBe(2214);
    expect(bytes).toBeLessThanOrEqual(USE_ANSWER_MAX_BYTES);
    expect(USE_ANSWER_MAX_BYTES - bytes).toBe(1882);
    // The verifier reads the same answer as a wait: the cap and the origin rule hold.
    const read = await agentUseCall(
      w.server.fetch,
      `${long}/auth/oauth/agents/use`,
      { clientId: w.rs.id, clientSecret: w.rs.secret },
      { token: w.agent.token, tool: "send", effect: "write", approval: "always", details: {} },
    );
    expect(read.ok && read.value.decision).toBe("wait");
  });
});
