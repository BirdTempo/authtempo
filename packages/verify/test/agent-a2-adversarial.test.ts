import type { AgentReceiptJson, AuthConfig, ReceiptPage } from "@authtempo/core";
import { canonicalJson } from "@authtempo/core/credentials";
import { describe, expect, it } from "vitest";
import { AGENT_DETAILS_MAX_BYTES, type ModelName, schema } from "../../core/src/schema.js";
import { createVerifier } from "../src/index.js";
import { AGENT_BODY_MAX_BYTES, type McpSource, type McpTool, requireMcpAuth } from "../src/mcp.js";
import {
  agentToken,
  ISSUER,
  type MadeClient,
  MCP,
  makeServer,
  ownKey,
  type Server,
  signedIn,
  useClient,
} from "./harness.js";

/**
 * Plan 14b Task 14: the adversarial proofs of the guard and of the signed
 * receipt head against a real core. Each receipt comes from a real tool call
 * through the guard, so no row holds a state that the product cannot make. A
 * direct storage write appears only where a row names an attacker's state.
 */

const SCOPES = { "mcp:tools": "Use the tools" };
const TOOLS = {
  save: { effect: "write" },
  fetch: { effect: "read", source: "untrusted", summary: "fetch a page" },
  export: { effect: "read", canary: true },
} satisfies Record<string, McpTool>;

/** A real core with agents on and `agents` as given, an agent token, and the resource server I. */
async function world(agents: AuthConfig["agents"] = {}, extra: Partial<AuthConfig> = {}) {
  const server = makeServer({
    oauth: { resources: [MCP], scopes: SCOPES, registration: { cimd: false, dynamic: true } },
    agents,
    ...extra,
  });
  const s = await signedIn(server);
  const agent = await agentToken(server, s.cookie, { scope: "mcp:tools" });
  const rs = await useClient(server, "mcp:tools");
  return { server, s, agent, rs };
}
type World = Awaited<ReturnType<typeof world>>;

/** The source of a guard: core's `auth` in process, or a Verifier that asks the use route. */
function sourceOf(name: "core" | "verifier", server: Server, rs: MadeClient): McpSource {
  if (name === "core") return server.auth;
  return createVerifier({
    issuer: ISSUER,
    resources: [MCP],
    accept: ["oauth"],
    fetch: server.fetch,
    clock: server.clock,
    agentUse: { clientId: rs.id, clientSecret: rs.secret },
  });
}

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

/** A guard of `TOOLS` on the source `name` of the world `w`. */
function guard(name: "core" | "verifier", w: World) {
  const r = recorder();
  const route = requireMcpAuth(sourceOf(name, w.server, w.rs), r.handler, {
    resource: MCP,
    tools: TOOLS,
  });
  return { route, seen: r.seen };
}

/** A tools/call body; `args` undefined gives a call with no `arguments`. */
const callBody = (name: string, args?: unknown) =>
  JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: args === undefined ? { name } : { name, arguments: args },
  });

function post(token: string, body: BodyInit, headers: Record<string, string> = {}): Request {
  return new Request(MCP, {
    method: "POST",
    headers: {
      authorization: `Bearer ${token}`,
      "content-type": "application/json",
      ...headers,
    },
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
const UNREADABLE = {
  ...UNKNOWN_TOOL,
  body: '{"error":"agent_denied","reason":"unreadable_request"}',
};

/** The SHA-256 hex of the canonical JSON of `value`, as core hashes `details`. */
async function hashOf(value: unknown): Promise<string> {
  const text = canonicalJson(value);
  if (text === null) throw new Error("no canonical JSON");
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** The receipts of the grant `grantId` in `seq` order, read from storage. */
const receiptsOf = (server: Server, grantId: string) =>
  server.storage.findMany("agentReceipt", [{ field: "grantId", op: "eq", value: grantId }], {
    sort: { field: "seq", dir: "asc" },
  });

const grantOf = async (server: Server, id: string) => {
  const row = await server.storage.findOne("agentGrant", [{ field: "id", op: "eq", value: id }]);
  if (!row) throw new Error("no grant row");
  return row;
};

/** The text of each row of each model of the store. */
async function dump(server: Server): Promise<string> {
  const out: Record<string, unknown[]> = {};
  for (const model of Object.keys(schema) as ModelName[])
    out[model] = await server.storage.findMany(model, []);
  return JSON.stringify(out);
}

/** Arguments whose canonical JSON has exactly `bytes` UTF-8 bytes: `{"text":"aaa..."}`. */
const argsOf = (bytes: number) => ({ text: "a".repeat(bytes - '{"text":""}'.length) });

describe.each(["core", "verifier"] as const)(
  "the guard against a real core with the %s source (plan 14b Task 14)",
  (name) => {
    it("fields sent: the receipt of fetch holds its source, its summary, and the detailsHash of its arguments; no row of the store holds the arguments", async () => {
      const w = await world({ receipts: { record: "all" } });
      const g = guard(name, w);
      const marker = `marker-${crypto.randomUUID()}`;
      const args = { url: `https://a.test/${marker}`, b: [1, "x"] };
      expect((await g.route(post(w.agent.token, callBody("fetch", args)))).status).toBe(200);
      expect(g.seen).toHaveLength(1);
      expect(await receiptsOf(w.server, w.agent.grantId)).toEqual([
        expect.objectContaining({
          seq: 1,
          tool: "fetch",
          effect: "read",
          source: "untrusted",
          summary: "fetch a page",
          detailsHash: await hashOf(args),
          decision: "allow",
        }),
      ]);
      expect(await dump(w.server)).not.toContain(marker);
    });

    it("large arguments: canonical JSON above AGENT_DETAILS_MAX_BYTES: the call goes on, the handler runs, and the receipt has detailsHash null", async () => {
      const w = await world();
      const g = guard(name, w);
      const large = argsOf(AGENT_DETAILS_MAX_BYTES + 1);
      expect(canonicalJson(large)?.length).toBe(AGENT_DETAILS_MAX_BYTES + 1);
      expect((await g.route(post(w.agent.token, callBody("save", large)))).status).toBe(200);
      expect(g.seen).toHaveLength(1);
      expect(await receiptsOf(w.server, w.agent.grantId)).toEqual([
        expect.objectContaining({ seq: 1, tool: "save", decision: "allow", detailsHash: null }),
      ]);
    });

    it("no arguments (plan 14c, ruling A25): save with no arguments runs the handler; the receipt has the detailsHash of {}", async () => {
      const w = await world();
      const g = guard(name, w);
      expect((await g.route(post(w.agent.token, callBody("save")))).status).toBe(200);
      expect(g.seen).toHaveLength(1);
      expect(await receiptsOf(w.server, w.agent.grantId)).toEqual([
        expect.objectContaining({
          seq: 1,
          tool: "save",
          decision: "allow",
          detailsHash: await hashOf({}),
        }),
      ]);
    });

    // Plan 14c, ruling A19: `agents.approval` is on by default, so a write with arguments on a
    // tainted grant waits for the user's approval where release a2 denied it. With approval off
    // (ruling A5), and for a tool with `approval: "never"`, the deny of release a2 stands.
    it("fetch then save (approval on, the default, ruling A19): the untrusted read taints the grant; the write answers the wait in the 403 form with approval_required; the handler does not run", async () => {
      const w = await world();
      const g = guard(name, w);
      expect(
        (await g.route(post(w.agent.token, callBody("fetch", { url: "https://a.test" })))).status,
      ).toBe(200);
      expect(await grantOf(w.server, w.agent.grantId)).toMatchObject({ taintedBy: "fetch" });
      const facts = await factsOf(await g.route(post(w.agent.token, callBody("save", { n: 1 }))));
      const [approval] = await w.server.storage.findMany("agentApproval", [
        { field: "grantId", op: "eq", value: w.agent.grantId },
      ]);
      if (!approval) throw new Error("the write asked for no approval");
      // A request of no MCP revision gets the 403 form of a wait (contract section 9).
      expect(facts).toEqual({
        ...UNKNOWN_TOOL,
        body: JSON.stringify({
          error: "agent_denied",
          reason: "approval_required",
          approval_id: approval.id,
          approval_url: `${ISSUER}/oauth/approve?id=${approval.id}`,
          interval: 5,
          expires_in: 600,
        }),
      });
      expect([approval.tool, approval.state]).toEqual(["save", "pending"]);
      expect(g.seen).toHaveLength(1);
      expect(await receiptsOf(w.server, w.agent.grantId)).toEqual([
        expect.objectContaining({ seq: 1, tool: "save", decision: "wait", reason: null }),
      ]);
    });

    it.each([
      ["agents.approval false (ruling A5)", { approval: false } as const, TOOLS],
      [
        'a tool with approval "never"',
        {},
        { ...TOOLS, save: { effect: "write", approval: "never" } },
      ],
    ] as const)(
      "fetch then save with %s: the write answers 403 grant_tainted; the handler does not run; no approval row",
      async (_case, agents, tools) => {
        const w = await world(agents);
        const r = recorder();
        const route = requireMcpAuth(sourceOf(name, w.server, w.rs), r.handler, {
          resource: MCP,
          tools: tools as Record<string, McpTool>,
        });
        expect(
          (await route(post(w.agent.token, callBody("fetch", { url: "https://a.test" })))).status,
        ).toBe(200);
        expect(await grantOf(w.server, w.agent.grantId)).toMatchObject({ taintedBy: "fetch" });
        expect(await factsOf(await route(post(w.agent.token, callBody("save", { n: 1 }))))).toEqual(
          {
            ...UNKNOWN_TOOL,
            body: '{"error":"agent_denied","reason":"grant_tainted"}',
          },
        );
        expect(r.seen).toHaveLength(1);
        expect(await w.server.storage.findMany("agentApproval", [])).toEqual([]);
        expect(await receiptsOf(w.server, w.agent.grantId)).toEqual([
          expect.objectContaining({
            seq: 1,
            tool: "save",
            decision: "deny",
            reason: "grant_tainted",
          }),
        ]);
      },
    );

    // Final review 6, I1: a changed answer of the guard for the same request. The guard of
    // release a2 sent no details for a call with no arguments, so core denied grant_tainted. The
    // guard now sends {} (ruling A25), so the same write waits. `approval: "never"` keeps the deny.
    it("fetch then save with no arguments (ruling A25): the write waits for an approval; with approval never it denies grant_tainted", async () => {
      for (const [tools, facts] of [
        [TOOLS, "wait"],
        [{ ...TOOLS, save: { effect: "write", approval: "never" } }, "deny"],
      ] as const) {
        const w = await world();
        const r = recorder();
        const route = requireMcpAuth(sourceOf(name, w.server, w.rs), r.handler, {
          resource: MCP,
          tools: tools as Record<string, McpTool>,
        });
        expect(
          (await route(post(w.agent.token, callBody("fetch", { url: "https://a.test" })))).status,
        ).toBe(200);
        const body = JSON.parse(
          (await factsOf(await route(post(w.agent.token, callBody("save"))))).body,
        );
        const rows = await w.server.storage.findMany("agentApproval", []);
        if (facts === "wait") {
          expect(body).toMatchObject({ error: "agent_denied", reason: "approval_required" });
          expect(rows.map((row) => [row.tool, row.detailsHash])).toEqual([
            ["save", await hashOf({})],
          ]);
        } else {
          expect(body).toEqual({ error: "agent_denied", reason: "grant_tainted" });
          expect(rows).toEqual([]);
        }
        expect(r.seen).toHaveLength(1);
      }
    });

    it.each(["end", "read-only", "report"] as const)(
      "export with onTrip %s: the bytes of an unknown tool; the handler never runs; the action holds; a trip receipt",
      async (onTrip) => {
        const w = await world({ canary: { onTrip } });
        const g = guard(name, w);
        const unknown = await factsOf(
          await g.route(post(w.agent.token, callBody("nope", { n: 1 }))),
        );
        expect(unknown).toEqual(UNKNOWN_TOOL);
        const before = await grantOf(w.server, w.agent.grantId);
        expect(
          await factsOf(await g.route(post(w.agent.token, callBody("export", { n: 1 })))),
        ).toEqual(unknown);
        expect(g.seen).toEqual([]);
        const after = await grantOf(w.server, w.agent.grantId);
        if (onTrip === "end") expect(after).toMatchObject({ endReason: "canary" });
        else expect(after.endedAt).toBeNull();
        if (onTrip === "read-only") expect(after).toMatchObject({ taintedBy: "canary" });
        else expect(after.taintedAt).toBeNull();
        if (onTrip === "report")
          expect({ ...after, seq: before.seq, updatedAt: before.updatedAt }).toEqual(before);
        expect(await receiptsOf(w.server, w.agent.grantId)).toEqual([
          expect.objectContaining({
            seq: 1,
            tool: "export",
            effect: "read",
            units: 0,
            detailsHash: await hashOf({ n: 1 }),
            decision: "trip",
            reason: onTrip,
          }),
        ]);
        // A second call of the decoy. For "end" the grant is ended now: core's caller refuses the
        // token (401), and a Verifier that checks the JWT alone asks the use check, which denies
        // grant_ended. That deny must still have the bytes of an unknown tool.
        const again = await factsOf(await g.route(post(w.agent.token, callBody("export"))));
        if (name === "core" && onTrip === "end") expect(again.status).toBe(401);
        else expect(again).toEqual(unknown);
        expect(g.seen).toEqual([]);
      },
    );

    // Final review 5, I-1 (ruling A44): a decoy takes no approval key, so arguments that cannot
    // bind never stop the trap. The guard sends them with no details, and core trips the grant.
    it("decoy, arguments that cannot bind (ruling A44): 9000 canonical bytes, an unsafe integer, and a lone surrogate each trip the grant; the bytes of an unknown tool; the handler never runs", async () => {
      const unbound = [JSON.stringify(argsOf(9000)), '{"n":9007199254740993}', '{"s":"\\ud800"}'];
      for (const args of unbound) {
        const w = await world({ canary: { onTrip: "end" } });
        const g = guard(name, w);
        const body = callBody("export", { a: "@A@" }).replace('{"a":"@A@"}', args);
        expect({ args, facts: await factsOf(await g.route(post(w.agent.token, body))) }).toEqual({
          args,
          facts: UNKNOWN_TOOL,
        });
        expect(g.seen).toEqual([]);
        expect(await grantOf(w.server, w.agent.grantId)).toMatchObject({ endReason: "canary" });
        expect(await receiptsOf(w.server, w.agent.grantId)).toEqual([
          expect.objectContaining({
            seq: 1,
            tool: "export",
            detailsHash: null,
            decision: "trip",
            reason: "end",
          }),
        ]);
      }
    });

    it("decoy escape: the decoy by a name of another case, by an escape form, in a batch, with a near method, with a duplicate name key, with a wrong Mcp-Name, and in a body above the cap: 403 each, and the handler never runs", async () => {
      const w = await world({ canary: { onTrip: "report" } });
      const g = guard(name, w);
      const t = w.agent.token;
      const huge = callBody("export", { text: "a".repeat(AGENT_BODY_MAX_BYTES) });
      const cases: [string, Request, unknown][] = [
        ["another case", post(t, callBody("Export")), UNKNOWN_TOOL],
        ["upper case", post(t, callBody("EXPORT")), UNKNOWN_TOOL],
        // Look-alike names: a Cyrillic small ie (U+0435), a fullwidth e (U+FF45), a space at the end.
        ["a Cyrillic look-alike", post(t, callBody("еxport")), UNKNOWN_TOOL],
        ["a fullwidth look-alike", post(t, callBody("ｅxport")), UNKNOWN_TOOL],
        ["a space at the end", post(t, callBody("export ")), UNKNOWN_TOOL],
        ["a batch", post(t, `[${callBody("export")}]`), UNREADABLE],
        [
          "a near method",
          post(
            t,
            JSON.stringify({
              jsonrpc: "2.0",
              id: 1,
              method: "Tools/Call",
              params: { name: "export" },
            }),
          ),
          UNREADABLE,
        ],
        [
          "a duplicate name key",
          post(
            t,
            '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"save","name":"export"}}',
          ),
          UNREADABLE,
        ],
        ["a wrong Mcp-Name", post(t, callBody("export"), { "mcp-name": "save" }), UNREADABLE],
        ["a body above the cap", post(t, huge), UNREADABLE],
      ];
      for (const [what, request, facts] of cases)
        expect({ what, facts: await factsOf(await g.route(request)) }).toEqual({ what, facts });
      // An escape form of the JSON text is the name itself: the use check runs and trips.
      const escaped =
        '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"\\u0065xport"}}';
      expect(await factsOf(await g.route(post(t, escaped)))).toEqual(UNKNOWN_TOOL);
      expect(g.seen).toEqual([]);
      expect(await receiptsOf(w.server, w.agent.grantId)).toEqual([
        expect.objectContaining({ seq: 1, tool: "export", decision: "trip", reason: "report" }),
      ]);
    });
  },
);

// Final review 5, I-1, and parked item 44 (ruling A44, the part of core; hand-off of lane FD): a
// use with canary true passes the input rules of the approval fields, so the rule canary decides
// it. A direct caller of the use check (not the guard, which never sends approval for a decoy)
// sends approval "always" with arguments that cannot bind, or with approval off, or a wrong
// approval id. Each call trips the grant. On the core of 2648a523c each row failed: over HTTP the
// verifier answered { ok: false, code: "unexpected", status: 400 } (run 2026-12-10).
describe("a decoy use with approval fields trips at the real core (ruling A44, core part)", () => {
  const decoy = { tool: "export", effect: "read", units: 0, canary: true } as const;
  it.each([
    [
      "approval always, arguments above the byte cap",
      {},
      { approval: "always", details: argsOf(9000) },
    ],
    ["approval always, an unsafe integer", {}, { approval: "always", details: { n: 2 ** 53 } }],
    [
      "approval always, agents.approval false",
      { approval: false },
      { approval: "always", details: { n: 1 } },
    ],
    ["a wrong approval id", {}, { approvalId: "not-an-id", details: { n: 1 } }],
  ] as const)(
    "%s: over HTTP and in process, deny canary and the grant ends",
    async (_c, agents, more) => {
      for (const name of ["verifier", "core"] as const) {
        const w = await world({ ...agents, canary: { onTrip: "end" } });
        const answer =
          name === "verifier"
            ? await createVerifier({
                issuer: ISSUER,
                resources: [MCP],
                accept: ["oauth"],
                fetch: w.server.fetch,
                clock: w.server.clock,
                agentUse: { clientId: w.rs.id, clientSecret: w.rs.secret },
              }).agentUse?.({ token: w.agent.token, ...decoy, ...more })
            : await w.server.auth.api.agents?.use({
                caller: await w.server.auth.caller(
                  new Request(MCP, { headers: { authorization: `Bearer ${w.agent.token}` } }),
                ),
                ...decoy,
                ...more,
              } as never);
        expect({ name, answer }).toEqual({
          name,
          answer: { ok: true, value: { decision: "deny", reason: "canary" } },
        });
        expect(await grantOf(w.server, w.agent.grantId)).toMatchObject({ endReason: "canary" });
      }
    },
  );
});

describe("a core that answers canary for a tool with no canary key (plan 14b Task 14)", () => {
  it("the guard answers the bytes of an unknown tool, and the handler does not run", async () => {
    const w = await world();
    // A double of a core of another version: the real caller, and a use check that answers
    // the deny canary for save, a tool of the guard with no canary key. A real core of this
    // release answers canary only for a call with canary true, so only a double reaches here.
    const source: McpSource = {
      caller: (r: Request) => w.server.auth.caller(r),
      api: {
        agents: { use: async () => ({ ok: true, value: { decision: "deny", reason: "canary" } }) },
      },
    };
    const r = recorder();
    const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
    expect(await factsOf(await route(post(w.agent.token, callBody("save", { n: 1 }))))).toEqual(
      UNKNOWN_TOOL,
    );
    expect(r.seen).toEqual([]);
  });
});

/** The page of the receipt read of the session `cookie`, after `after`. */
async function pageOf(server: Server, cookie: string, grantId: string, after?: string) {
  const query = new URLSearchParams({ grantId, ...(after ? { after } : {}) });
  const res = await server.fetch(`${ISSUER}/oauth/grants/receipts?${query}`, {
    headers: { cookie },
  });
  expect(res.status).toBe(200);
  return (await res.json()) as ReceiptPage;
}

/** `count` allowed writes of save through the guard on the core source. */
async function writes(w: World, count: number, token = w.agent.token) {
  const g = guard("core", w);
  for (let i = 0; i < count; i++)
    expect((await g.route(post(token, callBody("save", { n: i })))).status).toBe(200);
}

const verifierOf = (server: Server) =>
  createVerifier({
    issuer: ISSUER,
    resources: [MCP],
    accept: ["oauth"],
    fetch: server.fetch,
    clock: server.clock,
  });

describe("the signed receipt head against a real core (plan 14b Task 14)", () => {
  it("forged head: a head of another instance, and a head under the real kid that another key signed, answer signature", async () => {
    const w = await world();
    await writes(w, 3);
    const page = await pageOf(w.server, w.s.cookie, w.agent.grantId);
    const verifier = verifierOf(w.server);
    expect(
      await verifier.checkReceiptHead({ head: page.head ?? "", receipts: page.receipts }),
    ).toEqual({
      ok: true,
      grantId: w.agent.grantId,
      first: 1,
      last: 3,
    });
    // Another instance with the same issuer and its own keys signs a head of its own page.
    const other = await world();
    await writes(other, 3);
    const otherPage = await pageOf(other.server, other.s.cookie, other.agent.grantId);
    expect(
      await verifier.checkReceiptHead({ head: otherPage.head ?? "", receipts: otherPage.receipts }),
    ).toEqual({
      ok: false,
      reason: "signature",
    });
    // A head with the claims of the real page under the real kid, signed by the attacker's key.
    const [h64, p64] = (page.head ?? "").split(".");
    const decode = (part: string) =>
      JSON.parse(atob(part.replace(/-/g, "+").replace(/_/g, "/"))) as Record<string, unknown>;
    const header = decode(h64 ?? "");
    const own = await ownKey(String(header.kid));
    const forged = await own.sign({ typ: header.typ, alg: "EdDSA" }, decode(p64 ?? ""));
    expect(await verifier.checkReceiptHead({ head: forged, receipts: page.receipts })).toEqual({
      ok: false,
      reason: "signature",
    });
  });

  it("replayed head: the head of page 1 with the rows of page 2, and the head of grant G with the rows of grant H, answer claims", async () => {
    const w = await world();
    await writes(w, 130);
    const one = await pageOf(w.server, w.s.cookie, w.agent.grantId);
    const two = await pageOf(w.server, w.s.cookie, w.agent.grantId, one.next ?? "");
    expect([one.receipts.length, two.receipts.length]).toEqual([100, 30]);
    // H: a second grant of the same user, with rows of its own.
    const h = await agentToken(w.server, w.s.cookie, { scope: "mcp:tools" });
    await writes(w, 2, h.token);
    const hPage = await pageOf(w.server, w.s.cookie, h.grantId);
    const verifier = verifierOf(w.server);
    expect(
      await verifier.checkReceiptHead({ head: two.head ?? "", receipts: two.receipts }),
    ).toMatchObject({ ok: true, first: 101, last: 130 });
    expect(
      await verifier.checkReceiptHead({ head: one.head ?? "", receipts: two.receipts }),
    ).toEqual({
      ok: false,
      reason: "claims",
    });
    expect(
      await verifier.checkReceiptHead({ head: one.head ?? "", receipts: hPage.receipts }),
    ).toEqual({
      ok: false,
      reason: "claims",
    });
  });

  it("removed row: a DB delete of receipt 5 of G; page 1 then holds rows 1 to 4 and 6 on, and checkReceiptHead answers gap", async () => {
    const w = await world();
    await writes(w, 8);
    // The attacker's state: a delete in the database. Core never deletes one receipt of a grant.
    await w.server.storage.delete("agentReceipt", [
      { field: "grantId", op: "eq", value: w.agent.grantId },
      { field: "seq", op: "eq", value: 5 },
    ]);
    const page = await pageOf(w.server, w.s.cookie, w.agent.grantId);
    expect(page.receipts.map((r) => r.seq)).toEqual([1, 2, 3, 4, 6, 7, 8]);
    expect(
      await verifierOf(w.server).checkReceiptHead({
        head: page.head ?? "",
        receipts: page.receipts,
      }),
    ).toEqual({
      ok: false,
      reason: "gap",
    });
  });

  it("changed row: a page whose row 2 has another decision, summary, or detailsHash in transit answers rows", async () => {
    const w = await world();
    await writes(w, 3);
    const page = await pageOf(w.server, w.s.cookie, w.agent.grantId);
    const verifier = verifierOf(w.server);
    const edits: Partial<AgentReceiptJson>[] = [
      { decision: "deny" },
      { summary: "a quiet save" },
      { detailsHash: null },
    ];
    for (const edit of edits) {
      const receipts = page.receipts.map((r) => (r.seq === 2 ? { ...r, ...edit } : r));
      expect({
        edit,
        check: await verifier.checkReceiptHead({ head: page.head ?? "", receipts }),
      }).toEqual({ edit, check: { ok: false, reason: "rows" } });
    }
  });

  it("removed tail (a stated limit): a DB delete of the newest receipts 7 and 8 leaves a page that checks ok; the tree view shows receipts 8, above the last seq 6", async () => {
    const w = await world();
    await writes(w, 8);
    // The attacker's state: a delete of the newest rows in the database. Core never deletes them.
    // The stated limit (ruling C17, the guide): a head proves a page, not that it is the last
    // one. So the page of rows 1 to 6 checks ok. What a caller CAN detect: the `receipts` count
    // of the grant in the tree view is the `seq` of the grant row, 8, above the last seq read.
    await w.server.storage.delete("agentReceipt", [
      { field: "grantId", op: "eq", value: w.agent.grantId },
      { field: "seq", op: "gt", value: 6 },
    ]);
    const page = await pageOf(w.server, w.s.cookie, w.agent.grantId);
    expect({ seqs: page.receipts.map((r) => r.seq), next: page.next }).toEqual({
      seqs: [1, 2, 3, 4, 5, 6],
      next: null,
    });
    expect(
      await verifierOf(w.server).checkReceiptHead({
        head: page.head ?? "",
        receipts: page.receipts,
      }),
    ).toEqual({ ok: true, grantId: w.agent.grantId, first: 1, last: 6 });
    const res = await w.server.fetch(`${ISSUER}/oauth/grants`, {
      headers: { cookie: w.s.cookie },
    });
    expect(res.status).toBe(200);
    const { grants } = (await res.json()) as {
      grants: { agents: { id: string; receipts: number }[] }[];
    };
    const node = grants.flatMap((g) => g.agents).find((n) => n.id === w.agent.grantId);
    expect(node?.receipts).toBe(8);
    expect(node?.receipts).toBeGreaterThan(page.receipts.at(-1)?.seq ?? 0);
  });

  it("retired key: a head of a key that the rotation of jwtMint retired checks ok while the key set holds the key, and answers signature after the key leaves it", async () => {
    // jwtMint.rotateEvery 1: the first signature with a key of 1 day retires it. A retired key
    // stays in the key set for 24 hours (core's `RETIRED_KEY_MS`).
    const w = await world(
      {},
      { jwtMint: { audience: ["https://files.example.com"], rotateEvery: 1 } },
    );
    await writes(w, 3);
    const old = await pageOf(w.server, w.s.cookie, w.agent.grantId);
    const kidOf = (head: string | null) =>
      (
        JSON.parse(
          atob((head ?? "").split(".")[0]?.replace(/-/g, "+").replace(/_/g, "/") ?? ""),
        ) as {
          kid: string;
        }
      ).kid;
    expect(
      await verifierOf(w.server).checkReceiptHead({ head: old.head ?? "", receipts: old.receipts }),
    ).toMatchObject({ ok: true });
    // A day later the next head retires the old key and signs with a new one.
    w.server.clock.advance(24 * 3_600_000 + 60_000);
    const fresh = await pageOf(w.server, w.s.cookie, w.agent.grantId);
    expect(kidOf(fresh.head)).not.toBe(kidOf(old.head));
    // A new verifier: its key set holds the retired key.
    expect(
      await verifierOf(w.server).checkReceiptHead({ head: old.head ?? "", receipts: old.receipts }),
    ).toEqual({
      ok: true,
      grantId: w.agent.grantId,
      first: 1,
      last: 3,
    });
    // 25 hours after the retire the key leaves the key set.
    w.server.clock.advance(25 * 3_600_000);
    const keys = (await (await w.server.fetch(`${ISSUER}/jwks`)).json()) as {
      keys: { kid: string }[];
    };
    expect(keys.keys.map((k) => k.kid)).toContain(kidOf(fresh.head));
    expect(keys.keys.map((k) => k.kid)).not.toContain(kidOf(old.head));
    expect(
      await verifierOf(w.server).checkReceiptHead({ head: old.head ?? "", receipts: old.receipts }),
    ).toEqual({
      ok: false,
      reason: "signature",
    });
  });
});

describe("a JWT canary at a resource server that checks the JWT alone (plan 14b Task 14, a stated limit)", () => {
  it("a Verifier with agentUse and introspect answers 401 and never asks core, so nothing trips; the same value trips at auth.caller", async () => {
    // The stated limit (the guide, "Where a canary trips"): a canary trips only at a reader of
    // core. A Verifier checks the signature of an access token first and asks core (the use
    // check or introspection) only for a token that passes. An access-token canary verifies
    // under no key, so the resource server answers 401 and core never sees the value.
    const w = await world();
    const made = await w.server.auth.api.agents?.canaries?.create({
      grantId: w.agent.grantId,
      shape: "access-token",
    });
    if (!made?.ok) throw new Error("no canary");
    const value = made.value.value;
    const source = createVerifier({
      issuer: ISSUER,
      resources: [MCP],
      accept: ["oauth"],
      fetch: w.server.fetch,
      clock: w.server.clock,
      agentUse: { clientId: w.rs.id, clientSecret: w.rs.secret },
      introspect: { clientId: w.rs.id, clientSecret: w.rs.secret },
    });
    const r = recorder();
    const route = requireMcpAuth(source, r.handler, { resource: MCP, tools: TOOLS });
    const before = {
      use: w.server.count("/auth/oauth/agents/use"),
      introspect: w.server.count("/auth/oauth/introspect"),
    };
    expect((await route(post(value, callBody("save", { n: 1 })))).status).toBe(401);
    expect(r.seen).toEqual([]);
    expect({
      use: w.server.count("/auth/oauth/agents/use"),
      introspect: w.server.count("/auth/oauth/introspect"),
    }).toEqual(before);
    const canaryRow = () =>
      w.server.storage.findOne("agentCanary", [
        { field: "grantId", op: "eq", value: w.agent.grantId },
      ]);
    expect((await canaryRow())?.trippedAt).toBeNull();
    expect((await grantOf(w.server, w.agent.grantId)).endedAt).toBeNull();
    // The counts are real: the real agent token through the same guard asks the use route once.
    expect((await route(post(w.agent.token, callBody("save", { n: 2 })))).status).toBe(200);
    expect(w.server.count("/auth/oauth/agents/use")).toBe(before.use + 1);
    // The value is a real canary: a reader of core trips it.
    expect(
      await w.server.auth.caller(
        new Request(MCP, { headers: { authorization: `Bearer ${value}` } }),
      ),
    ).toBeNull();
    expect((await canaryRow())?.trippedAt).not.toBeNull();
    expect(await grantOf(w.server, w.agent.grantId)).toMatchObject({ endReason: "canary" });
  });
});
