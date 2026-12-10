import { APPROVAL_URL_MAX_BYTES } from "@authtempo/core";
import { describe, expect, it } from "vitest";
import { APPROVAL_ID_RE as CORE_APPROVAL_ID_RE } from "../../core/src/engine/agent-approval.js";
import {
  AGENT_DETAILS_MAX_BYTES as CORE_DETAILS_MAX_BYTES,
  USE_DENY_REASONS,
} from "../../core/src/schema.js";
import {
  AGENT_DENY_REASONS,
  AGENT_DETAILS_MAX_BYTES,
  APPROVAL_ID_RE,
  detailsText,
  readUseAnswer,
  USE_ANSWER_MAX_BYTES,
} from "../src/agent-use.js";
import { VERIFY_CALLS } from "../src/calls.js";
import { createVerifier } from "../src/index.js";
import {
  agentToken,
  ISSUER,
  MCP,
  makeServer,
  type Server,
  signedIn,
  useClient,
} from "./harness.js";

/**
 * `Verifier.agentUse` (plan 14a Task 12): the use check of an agent grant
 * over HTTP. It posts the token and the tool call to `POST /oauth/agents/use`
 * with the client auth of introspection, and it reads the answer strictly.
 */

const SCOPES = { "mcp:tools": "Use the tools" };
const USE = { tool: "search", effect: "read", units: 2 } as const;

function setup() {
  return makeServer({
    oauth: { resources: [MCP], scopes: SCOPES, registration: { cimd: false, dynamic: true } },
  });
}

async function world(budget = { units: 10 }) {
  const server = setup();
  const s = await signedIn(server);
  const agent = await agentToken(server, s.cookie, { scope: "mcp:tools", budget });
  const rs = await useClient(server, "mcp:tools");
  return { server, agent, rs };
}

const verifierOf = (
  server: Server,
  rs: { id: string; secret: string },
  fetch: Server["fetch"] = server.fetch,
  timeoutMs?: number,
) =>
  createVerifier({
    issuer: ISSUER,
    resources: [MCP],
    accept: ["oauth"],
    fetch,
    clock: server.clock,
    agentUse: { clientId: rs.id, clientSecret: rs.secret },
    ...(timeoutMs !== undefined ? { timeoutMs } : {}),
  });

/** A fetch that answers `answer` for the use route and passes each other call to core. */
const answering =
  (server: Server, answer: () => Response | Promise<Response>): Server["fetch"] =>
  async (input, init) => {
    const url = new Request(input, init).url;
    if (url === `${ISSUER}/oauth/agents/use`) return answer();
    return server.fetch(input, init);
  };

describe("Verifier.agentUse (plan 14a Task 12)", () => {
  it("wire: one call posts token, tool, effect, units with the Basic auth of introspection", async () => {
    const { server, agent, rs } = await world();
    const seen: Request[] = [];
    const fetch: Server["fetch"] = async (input, init) => {
      seen.push(new Request(input, init));
      return server.fetch(input, init);
    };
    const v = verifierOf(server, rs, fetch);
    expect(await v.agentUse?.({ token: agent.token, ...USE })).toEqual({
      ok: true,
      value: { decision: "allow" },
    });
    expect(seen).toHaveLength(1);
    const call = seen[0];
    if (!call) throw new Error("no call");
    expect([call.method, call.url]).toEqual(["POST", `${ISSUER}/oauth/agents/use`]);
    expect(VERIFY_CALLS).toContainEqual({
      operation: "verify.agentUse",
      method: "POST",
      path: "/oauth/agents/use",
    });
    expect(call.headers.get("authorization")).toBe(rs.basic);
    expect(call.headers.get("content-type")).toBe("application/x-www-form-urlencoded");
    expect(call.headers.get("dpop")).toBeNull();
    const form = new URLSearchParams(await call.text());
    expect([...form.keys()]).toEqual(["token", "tool", "effect", "units"]);
    expect(Object.fromEntries(form)).toEqual({
      token: agent.token,
      tool: "search",
      effect: "read",
      units: "2",
    });
    // Core spent the 2 units of the use.
    const row = await server.storage.findOne("agentGrant", [
      { field: "id", op: "eq", value: agent.grantId },
    ]);
    expect(row?.unitsLeft).toBe(8);
  });

  it("wire: no units sends no units field, so core counts its default 1", async () => {
    const { server, agent, rs } = await world();
    const forms: URLSearchParams[] = [];
    const fetch: Server["fetch"] = async (input, init) => {
      const r = new Request(input, init);
      if (r.url.endsWith("/oauth/agents/use"))
        forms.push(new URLSearchParams(await r.clone().text()));
      return server.fetch(input, init);
    };
    const v = verifierOf(server, rs, fetch);
    const answer = await v.agentUse?.({ token: agent.token, tool: "search", effect: "write" });
    expect(answer).toEqual({ ok: true, value: { decision: "allow" } });
    expect(forms.map((f) => [...f.keys()])).toEqual([["token", "tool", "effect"]]);
  });

  it("deny: a grant with no units left answers deny budget_exhausted", async () => {
    const { server, agent, rs } = await world({ units: 2 });
    const v = verifierOf(server, rs);
    expect(await v.agentUse?.({ token: agent.token, ...USE })).toEqual({
      ok: true,
      value: { decision: "allow" },
    });
    expect(await v.agentUse?.({ token: agent.token, ...USE })).toEqual({
      ok: true,
      value: { decision: "deny", reason: "budget_exhausted" },
    });
  });

  it("T12-R2 read: a known decision passes, an extra key is ignored; each other 200 body reads as deny invalid_token", async () => {
    const { server, agent, rs } = await world();
    const known: [string, unknown][] = [
      ['{"decision":"allow"}', { decision: "allow" }],
      ...AGENT_DENY_REASONS.map((reason): [string, unknown] => [
        JSON.stringify({ decision: "deny", reason }),
        { decision: "deny", reason },
      ]),
      // An extra key of a newer core: no key of an allow narrows the allow.
      ['{"decision":"allow","receipt":"r_1"}', { decision: "allow" }],
      ['{"decision":"allow","reason":"budget_exhausted"}', { decision: "allow" }],
      [
        '{"decision":"deny","reason":"rate_limited","retry":1}',
        { decision: "deny", reason: "rate_limited" },
      ],
    ];
    const invalid = { decision: "deny", reason: "invalid_token" };
    const other: string[] = [
      // Review focus 11: a newer core answers a decision that this package does not know.
      '{"decision":"wait"}',
      '{"decision":"wait","reason":"budget_exhausted"}',
      '{"decision":"deny","reason":"approval_needed"}',
      '{"decision":"deny","reason":"approval_needed","units":3}',
      '{"decision":"deny"}',
      '{"decision":"ALLOW"}',
      '{"decision":true}',
      '{"decision":["allow"]}',
      '{"reason":"allow"}',
      "{}",
      '[{"decision":"allow"}]',
      "null",
      '"allow"',
      "x",
      "",
      // M4: valid JSON of a known allow above the cap, so only the cap refuses it.
      `{"decision":"allow"}${" ".repeat(USE_ANSWER_MAX_BYTES)}`,
    ];
    for (const [body, value] of known) {
      const v = verifierOf(
        server,
        rs,
        answering(server, () => new Response(body)),
      );
      expect({ body, r: await v.agentUse?.({ token: agent.token, ...USE }) }).toEqual({
        body,
        r: { ok: true, value },
      });
    }
    for (const body of other) {
      const v = verifierOf(
        server,
        rs,
        answering(server, () => new Response(body)),
      );
      expect({
        body: body.slice(0, 60),
        r: await v.agentUse?.({ token: agent.token, ...USE }),
      }).toEqual({
        body: body.slice(0, 60),
        r: { ok: true, value: invalid },
      });
    }
  });

  it("failed: each status other than 200, a network error, and a timeout answer a failure, never a decision", async () => {
    const { server, agent, rs } = await world();
    for (const status of [400, 401, 403, 404, 429, 500, 502, 503]) {
      const v = verifierOf(
        server,
        rs,
        answering(server, () => Response.json({ decision: "allow" }, { status })),
      );
      expect(await v.agentUse?.({ token: agent.token, ...USE })).toEqual({
        ok: false,
        code: "unexpected",
        status,
      });
    }
    const down = verifierOf(
      server,
      rs,
      answering(server, () => {
        throw new TypeError("fetch failed");
      }),
    );
    expect(await down.agentUse?.({ token: agent.token, ...USE })).toEqual({
      ok: false,
      code: "network",
      status: 0,
    });
    // M5: a 200 whose body stream fails in the read is network, never a decision.
    const torn = verifierOf(
      server,
      rs,
      answering(
        server,
        () =>
          new Response(
            new ReadableStream<Uint8Array>({
              start(c) {
                c.enqueue(new TextEncoder().encode('{"decision":'));
              },
              pull(c) {
                c.error(new Error("the connection reset"));
              },
            }),
          ),
      ),
    );
    expect(await torn.agentUse?.({ token: agent.token, ...USE })).toEqual({
      ok: false,
      code: "network",
      status: 0,
    });
    // A use route that never answers: the deadline of the verifier ends the call.
    const hung: Server["fetch"] = (input, init) => {
      if (new Request(input, init).url.endsWith("/oauth/agents/use"))
        return new Promise((_, reject) =>
          init?.signal?.addEventListener("abort", () => reject(init.signal?.reason)),
        );
      return server.fetch(input, init);
    };
    const slow = verifierOf(server, rs, hung, 100);
    expect(await slow.agentUse?.({ token: agent.token, ...USE })).toEqual({
      ok: false,
      code: "network",
      status: 0,
    });
    // A wrong secret: core answers 401 invalid_client.
    const wrong = verifierOf(server, { id: rs.id, secret: `${rs.secret}x` });
    expect(await wrong.agentUse?.({ token: agent.token, ...USE })).toEqual({
      ok: false,
      code: "unexpected",
      status: 401,
    });
  });

  it("options: agentUse needs a clientId, a clientSecret, and oauth in accept; without it the verifier has no agentUse", () => {
    const base = { issuer: ISSUER, resources: [MCP] };
    for (const agentUse of [
      { clientId: "", clientSecret: "s" },
      { clientId: "c", clientSecret: "" },
    ])
      expect(() => createVerifier({ ...base, accept: ["oauth"], agentUse })).toThrow(/agentUse/);
    expect(() =>
      createVerifier({
        ...base,
        accept: ["oauth-client"],
        agentUse: { clientId: "c", clientSecret: "s" },
      }),
    ).toThrow(/agentUse needs oauth/);
    expect(createVerifier({ ...base, accept: ["oauth"] }).agentUse).toBeUndefined();
  });

  it("the deny reasons of this package equal the reasons of core", () => {
    expect([...AGENT_DENY_REASONS]).toEqual([...USE_DENY_REASONS]);
  });
});

describe("Verifier.agentUse, the fields of plan 14b (Task 10)", () => {
  /** A use route that records each form and answers allow, so the core of this tree does not decide. */
  async function recording() {
    const { server, agent, rs } = await world();
    const forms: URLSearchParams[] = [];
    const allow = answering(server, () => Response.json({ decision: "allow" }));
    const fetch: Server["fetch"] = async (input, init) => {
      const r = new Request(input, init);
      if (r.url === `${ISSUER}/oauth/agents/use`)
        forms.push(new URLSearchParams(await r.clone().text()));
      return allow(input, init);
    };
    return { agent, forms, v: verifierOf(server, rs, fetch) };
  }

  it("wire: source, summary, details as canonical JSON, and canary=true go as form fields", async () => {
    const { agent, forms, v } = await recording();
    const answer = await v.agentUse?.({
      token: agent.token,
      tool: "fetch",
      effect: "read",
      source: "untrusted",
      summary: "fetch a page",
      details: { url: "https://a.test", a: [1, "\u0000"] },
      canary: true,
    });
    expect(answer).toEqual({ ok: true, value: { decision: "allow" } });
    expect(forms.map((f) => [...f])).toEqual([
      [
        ["token", agent.token],
        ["tool", "fetch"],
        ["effect", "read"],
        ["source", "untrusted"],
        ["summary", "fetch a page"],
        ["details", '{"a":[1,"\\u0000"],"url":"https://a.test"}'],
        ["canary", "true"],
      ],
    ]);
  });

  it("wire: details above AGENT_DETAILS_MAX_BYTES, or with no JSON form, send no details field (P-R4)", async () => {
    const { agent, forms, v } = await recording();
    expect(AGENT_DETAILS_MAX_BYTES).toBe(CORE_DETAILS_MAX_BYTES);
    const at = { t: "a".repeat(AGENT_DETAILS_MAX_BYTES - '{"t":""}'.length) };
    const over = { t: `${at.t}a` };
    const cycle: Record<string, unknown> = {};
    cycle.self = cycle;
    for (const details of [over, cycle, undefined, () => 1])
      await v.agentUse?.({ token: agent.token, tool: "save", effect: "write", details });
    await v.agentUse?.({ token: agent.token, tool: "save", effect: "write", details: at });
    expect(forms.map((f) => [...f.keys()])).toEqual([
      ["token", "tool", "effect"],
      ["token", "tool", "effect"],
      ["token", "tool", "effect"],
      ["token", "tool", "effect"],
      ["token", "tool", "effect", "details"],
    ]);
    expect(forms[4]?.get("details")).toBe(JSON.stringify(at));
  });

  it("old reasons: a reason of no release, such as approval_needed, reads as deny invalid_token (T12-R2)", () => {
    const origin = new URL(ISSUER).origin;
    // Plan 14c makes approval_denied a reason of core, so the row below reads it as itself.
    for (const reason of ["approval_needed", "approval_required", "tainted", "Canary"])
      expect(readUseAnswer({ decision: "deny", reason }, origin)).toEqual({
        decision: "deny",
        reason: "invalid_token",
      });
    expect(readUseAnswer({ decision: "deny", reason: "grant_tainted" }, origin)).toEqual({
      decision: "deny",
      reason: "grant_tainted",
    });
    expect(readUseAnswer({ decision: "deny", reason: "canary" }, origin)).toEqual({
      decision: "deny",
      reason: "canary",
    });
    expect(readUseAnswer({ decision: "deny", reason: "approval_denied" }, origin)).toEqual({
      decision: "deny",
      reason: "approval_denied",
    });
  });

  it("list: AGENT_DENY_REASONS equals core's list, with the two reasons of plan 14c at the end", () => {
    expect([...AGENT_DENY_REASONS]).toEqual([...USE_DENY_REASONS]);
    expect(AGENT_DENY_REASONS).toHaveLength(8);
    expect(AGENT_DENY_REASONS.slice(4, 6)).toEqual(["grant_tainted", "canary"]);
    expect(AGENT_DENY_REASONS.slice(-2)).toEqual(["approval_denied", "approval_expired"]);
  });
});

describe("Verifier.agentUse, the approval of plan 14c (Task 11)", () => {
  const ID = "aa_0123456789ABCDEFGHJKMNPQRS";
  const WAIT = {
    decision: "wait",
    approval_id: ID,
    approval_url: `${ISSUER}/oauth/approve?id=${ID}`,
    interval: 5,
    expires_in: 600,
  } as const;
  const invalid = { decision: "deny", reason: "invalid_token" };
  const ORIGIN = new URL(ISSUER).origin;

  it("wait: a wait with each key of the right type reads as that wait; an extra key is dropped", () => {
    expect(readUseAnswer(WAIT, ORIGIN)).toEqual(WAIT);
    expect(readUseAnswer({ ...WAIT, reason: "budget_exhausted", extra: 1 }, ORIGIN)).toEqual(WAIT);
    expect(readUseAnswer({ ...WAIT, interval: 1, expires_in: 1 }, ORIGIN)).toEqual({
      ...WAIT,
      interval: 1,
      expires_in: 1,
    });
  });

  it("wrong wait: a key missing or of a wrong type reads as deny invalid_token", () => {
    const { approval_url: _url, ...noUrl } = WAIT;
    const wrong: unknown[] = [
      // The row of the case table: no approval_url, and interval "5".
      { ...noUrl, interval: "5" },
      noUrl,
      { ...WAIT, interval: "5" },
      { ...WAIT, approval_id: undefined },
      { ...WAIT, approval_id: 7 },
      { ...WAIT, approval_id: "" },
      { ...WAIT, approval_id: "a".repeat(65) },
      { ...WAIT, approval_url: 5 },
      { ...WAIT, approval_url: "not a url" },
      { ...WAIT, approval_url: "javascript:alert(1)" },
      { ...WAIT, interval: 0 },
      { ...WAIT, interval: 1.5 },
      { ...WAIT, interval: null },
      { ...WAIT, expires_in: 0 },
      { ...WAIT, expires_in: -1 },
      { ...WAIT, expires_in: "600" },
      { ...WAIT, decision: "WAIT" },
    ];
    for (const value of wrong)
      expect({ value, r: readUseAnswer(value, ORIGIN) }).toEqual({ value, r: invalid });
  });

  it("origin (A35 (3)): a wait reads only when approval_url has the origin of the issuer", () => {
    const path = `/auth/oauth/approve?id=${ID}`;
    const wrong = [
      `https://evil.example${path}`,
      `http://api.example.com${path}`,
      `https://api.example.com@evil.example${path}`,
      `https://user@api.example.com${path}`,
      `https://api.example.com:8443${path}`,
      `https://sub.api.example.com${path}`,
      path,
      `//evil.example${path}`,
    ];
    for (const approval_url of wrong)
      expect({ approval_url, r: readUseAnswer({ ...WAIT, approval_url }, ORIGIN) }).toEqual({
        approval_url,
        r: invalid,
      });
    // The correct URL, also with the default port written out.
    expect(readUseAnswer(WAIT, ORIGIN)).toEqual(WAIT);
    const port = `https://api.example.com:443${path}`;
    expect(readUseAnswer({ ...WAIT, approval_url: port }, ORIGIN)).toEqual({
      ...WAIT,
      approval_url: port,
    });
    // No origin to compare: a wait never reads; the other decisions still do.
    expect(readUseAnswer(WAIT, null)).toEqual(invalid);
    expect(readUseAnswer({ decision: "allow" }, null)).toEqual({ decision: "allow" });
  });

  it("origin (A35 (3)): Verifier.agentUse reads a wait of another origin as deny invalid_token", async () => {
    const { server, agent, rs } = await world();
    const other = { ...WAIT, approval_url: `https://evil.example/auth/oauth/approve?id=${ID}` };
    for (const [body, value] of [
      [other, invalid],
      [WAIT, WAIT],
    ] as const) {
      const v = verifierOf(
        server,
        rs,
        answering(server, () => Response.json(body)),
      );
      expect(await v.agentUse?.({ token: agent.token, ...USE })).toEqual({ ok: true, value });
    }
  });

  it("unsafe integers (A35 (2)): details with an integer outside the safe range go as no field", async () => {
    const { server, agent, rs } = await world();
    const forms: URLSearchParams[] = [];
    const v = verifierOf(server, rs, async (input, init) => {
      const r = new Request(input, init);
      if (r.url !== `${ISSUER}/oauth/agents/use`) return server.fetch(input, init);
      forms.push(new URLSearchParams(await r.text()));
      return Response.json({ decision: "allow" });
    });
    for (const details of [{ n: 2 ** 53 }, [[{ n: -(2 ** 53) }]], 1e21, { n: 2 ** 53 - 1 }])
      await v.agentUse?.({ token: agent.token, tool: "save", effect: "write", details });
    expect(forms.map((f) => f.get("details"))).toEqual([
      null,
      null,
      null,
      '{"n":9007199254740991}',
    ]);
  });

  // Parked item 8: the guard checks the form of the `_meta` approval id with a copy of core's
  // pattern. Core exports it from no entry that verify imports, so this test holds the two equal.
  it("id form: APPROVAL_ID_RE equals core's APPROVAL_ID_RE; it takes an id of core's form and refuses each other form", () => {
    expect([APPROVAL_ID_RE.source, APPROVAL_ID_RE.flags]).toEqual([
      CORE_APPROVAL_ID_RE.source,
      CORE_APPROVAL_ID_RE.flags,
    ]);
    expect(APPROVAL_ID_RE.test(ID)).toBe(true);
    for (const value of [
      "abc",
      `aa_${"A".repeat(27)}`,
      `aa_${ID.slice(3).toLowerCase()}`,
      `${ID}\n`,
    ])
      expect({ value, ok: APPROVAL_ID_RE.test(value) }).toEqual({ value, ok: false });
  });

  // Ruling A47 (final review 4, M2): a stated limit of the bind. On Node 24.21.0 and 26.10.0
  // (read 2026-12-10), after `JSON.parse('{"":1,"\\\\":2}')` a later parse of
  // `{"":1,"\\u0000":3}` reads its second key as a backslash. So two bodies can parse to one
  // value, and so to one hash; the docs state it. The fault is in the parse, before the bind.
  // This test asserts no behaviour of the parse: it holds the part that this package owns. Two
  // values that differ in one key, the backslash or U+0000, give two different details texts.
  it("bind (A47, a stated limit): the details texts of values with the key backslash and the key U+0000 differ; the limit is in the parse of the engine, not here", () => {
    const backslash = { "": 1, "\\": 3 };
    const nul = { "": 1, "\u0000": 3 };
    expect([detailsText(backslash), detailsText(nul)]).toEqual([
      '{"":1,"\\\\":3}',
      '{"":1,"\\u0000":3}',
    ]);
  });

  it("allow: approval_id is kept when it is a string, and dropped for another type", () => {
    expect(readUseAnswer({ decision: "allow", approval_id: ID }, ORIGIN)).toEqual({
      decision: "allow",
      approval_id: ID,
    });
    for (const approval_id of [7, null, [ID], { id: ID }])
      expect(readUseAnswer({ decision: "allow", approval_id }, ORIGIN)).toEqual({
        decision: "allow",
      });
  });

  it("wire: approval and approval_id go as form fields, after the fields of plan 14b", async () => {
    const { server, agent, rs } = await world();
    const forms: URLSearchParams[] = [];
    const fetch: Server["fetch"] = async (input, init) => {
      const r = new Request(input, init);
      if (r.url === `${ISSUER}/oauth/agents/use`) {
        forms.push(new URLSearchParams(await r.clone().text()));
        return Response.json(WAIT);
      }
      return server.fetch(input, init);
    };
    const v = verifierOf(server, rs, fetch);
    const answer = await v.agentUse?.({
      token: agent.token,
      tool: "send",
      effect: "write",
      details: {},
      approval: "always",
      approvalId: ID,
    });
    expect(answer).toEqual({ ok: true, value: WAIT });
    await v.agentUse?.({ token: agent.token, tool: "peek", effect: "read", approval: "never" });
    expect(forms.map((f) => [...f])).toEqual([
      [
        ["token", agent.token],
        ["tool", "send"],
        ["effect", "write"],
        ["details", "{}"],
        ["approval", "always"],
        ["approval_id", ID],
      ],
      [
        ["token", agent.token],
        ["tool", "peek"],
        ["effect", "read"],
        ["approval", "never"],
      ],
    ]);
  });

  it("cap (A26): a wait answer with a baseURL of 2048 characters reads as wait", async () => {
    const { server, agent, rs } = await world();
    // The longest wait: a baseURL of 2048 characters, the default basePath, an id of core's form,
    // and expires_in of 60 minutes, the top of ttlMinutes.
    const baseURL = `https://${"a".repeat(2048 - "https://".length - ".test".length)}.test`;
    expect(baseURL).toHaveLength(2048);
    const longest = {
      decision: "wait",
      approval_id: ID,
      approval_url: `${baseURL}/auth/oauth/approve?id=${ID}`,
      interval: 5,
      expires_in: 3600,
    };
    const body = JSON.stringify(longest);
    expect(body.length).toBe(2214);
    expect(USE_ANSWER_MAX_BYTES).toBeGreaterThan(body.length);
    // The issuer of that app is `${baseURL}/auth`: a wait reads only of the issuer origin
    // (ruling A35 (3)). The use route of this double answers the longest wait.
    const v = createVerifier({
      issuer: `${baseURL}/auth`,
      resources: [MCP],
      accept: ["oauth"],
      fetch: async (input, init) =>
        new Request(input, init).url === `${baseURL}/auth/oauth/agents/use`
          ? new Response(body)
          : server.fetch(input, init),
      clock: server.clock,
      agentUse: { clientId: rs.id, clientSecret: rs.secret },
    });
    expect(await v.agentUse?.({ token: agent.token, ...USE })).toEqual({
      ok: true,
      value: longest,
    });
  });

  it("cap at the config bound of core (final fix wave, item 52): an approval URL of APPROVAL_URL_MAX_BYTES bytes gives a wait of that many bytes plus 114, under the cap, and it reads as wait", async () => {
    const { server, agent, rs } = await world();
    // Core refuses at start a baseURL and basePath whose approval URL of the longest id has more
    // than APPROVAL_URL_MAX_BYTES bytes. This is the longest URL that core takes, with the
    // default basePath. A bound of core that lets a wait pass USE_ANSWER_MAX_BYTES makes each
    // wait of such a deploy read as invalid_token here.
    const bytes = (s: string) => new TextEncoder().encode(s).byteLength;
    const tail = `.test/auth/oauth/approve?id=${ID}`;
    const host = `${"a".repeat(APPROVAL_URL_MAX_BYTES - "https://".length - bytes(tail))}.test`;
    const baseURL = `https://${host}`;
    const url = `${baseURL}/auth/oauth/approve?id=${ID}`;
    expect(bytes(url)).toBe(APPROVAL_URL_MAX_BYTES);
    const longest = {
      decision: "wait",
      approval_id: ID,
      approval_url: url,
      interval: 5,
      expires_in: 3600,
    };
    const body = JSON.stringify(longest);
    expect(bytes(body)).toBe(APPROVAL_URL_MAX_BYTES + 114);
    expect(bytes(body)).toBeLessThanOrEqual(USE_ANSWER_MAX_BYTES);
    const v = createVerifier({
      issuer: `${baseURL}/auth`,
      resources: [MCP],
      accept: ["oauth"],
      fetch: async (input, init) =>
        new Request(input, init).url === `${baseURL}/auth/oauth/agents/use`
          ? new Response(body)
          : server.fetch(input, init),
      clock: server.clock,
      agentUse: { clientId: rs.id, clientSecret: rs.secret },
    });
    expect(await v.agentUse?.({ token: agent.token, ...USE })).toEqual({
      ok: true,
      value: longest,
    });
  });
});
