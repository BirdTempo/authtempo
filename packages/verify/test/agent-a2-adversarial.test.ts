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
async function world(agents: AuthConfig["agents"] = {}) {
  const server = makeServer({
    oauth: { resources: [MCP], scopes: SCOPES, registration: { cimd: false, dynamic: true } },
    agents,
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

    it("no arguments: save with no arguments runs the handler; the receipt has detailsHash null", async () => {
      const w = await world();
      const g = guard(name, w);
      expect((await g.route(post(w.agent.token, callBody("save")))).status).toBe(200);
      expect(g.seen).toHaveLength(1);
      expect(await receiptsOf(w.server, w.agent.grantId)).toEqual([
        expect.objectContaining({ seq: 1, tool: "save", decision: "allow", detailsHash: null }),
      ]);
    });

    it("fetch then save: the untrusted read runs and taints the grant; the write answers 403 grant_tainted and the handler does not run", async () => {
      const w = await world();
      const g = guard(name, w);
      expect(
        (await g.route(post(w.agent.token, callBody("fetch", { url: "https://a.test" })))).status,
      ).toBe(200);
      expect(await grantOf(w.server, w.agent.grantId)).toMatchObject({ taintedBy: "fetch" });
      expect(await factsOf(await g.route(post(w.agent.token, callBody("save", { n: 1 }))))).toEqual(
        {
          ...UNKNOWN_TOOL,
          body: '{"error":"agent_denied","reason":"grant_tainted"}',
        },
      );
      expect(g.seen).toHaveLength(1);
      expect(await receiptsOf(w.server, w.agent.grantId)).toEqual([
        expect.objectContaining({
          seq: 1,
          tool: "save",
          decision: "deny",
          reason: "grant_tainted",
        }),
      ]);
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

    it("decoy escape: the decoy by a name of another case, by an escape form, in a batch, with a near method, with a duplicate name key, with a wrong Mcp-Name, and in a body above the cap: 403 each, and the handler never runs", async () => {
      const w = await world({ canary: { onTrip: "report" } });
      const g = guard(name, w);
      const t = w.agent.token;
      const huge = callBody("export", { text: "a".repeat(AGENT_BODY_MAX_BYTES) });
      const cases: [string, Request, unknown][] = [
        ["another case", post(t, callBody("Export")), UNKNOWN_TOOL],
        ["upper case", post(t, callBody("EXPORT")), UNKNOWN_TOOL],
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
});
