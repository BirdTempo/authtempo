import { describe, expect, it } from "vitest";
import { AGENT_USE_PER_CLIENT, AGENT_USE_PER_IP } from "../src/engine/agent-use.js";
import { HookRefusal } from "../src/engine/hooks.js";
import { IMPERSONATION_ALLOWED } from "../src/http/impersonation-rules.js";
import { ROUTES } from "../src/http/route-list.js";
import {
  answerOf,
  callsOf,
  delegated,
  ended,
  G_BUDGET,
  gidOf,
  grantOf,
  grantWorld,
  IP,
  introspectPost,
  resourceServer,
  useEvents,
  usePost,
  userToken,
  world,
} from "./agent-use-world.js";
import { LONG_TEST_MS, recordCredential } from "./helpers.js";
import { basicHeader, OTHER_RESOURCE, REDIRECT, RESOURCE, tokenPost } from "./oauth-helpers.js";

/**
 * The use route (plan 14a Task 9): `POST /oauth/agents/use`. I is a
 * resource server with `introspect: true`. It sends the agent token of a
 * tool call, the tool, the effect, and the units. One answer decides the call.
 */

const ALLOW = { decision: "allow" };
const deny = (reason: string) => ({ decision: "deny", reason });
const asked = (token: string, extra: Record<string, string> = {}) => ({
  token,
  tool: "search",
  effect: "read",
  ...extra,
});

describe("the use route (plan 14a Task 9)", () => {
  it("route: I posts token, tool, effect and gets 200 allow with no-store", async () => {
    const { h, rs, t, gid } = await grantWorld();
    const res = await h.auth.handle(usePost(asked(t.access_token), { authorization: rs.auth }));
    expect(res.status).toBe(200);
    expect(await res.text()).toBe('{"decision":"allow"}');
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.get("pragma")).toBe("no-cache");
    expect((await grantOf(h, gid)).unitsLeft).toBe(9);
    const units = await h.auth.handle(
      usePost(asked(t.access_token, { units: "3", effect: "write" }), { authorization: rs.auth }),
    );
    expect((await answerOf(units)).body).toEqual(ALLOW);
    expect((await grantOf(h, gid)).unitsLeft).toBe(6);
  });

  it("route: the answers of the engine come through: exhausted, rate, and ended", async () => {
    const { h, rs, t, gid } = await grantWorld({ units: 1, per_minute: 2 });
    const ask = async () =>
      (
        await answerOf(
          await h.auth.handle(usePost(asked(t.access_token), { authorization: rs.auth })),
        )
      ).body;
    expect([await ask(), await ask(), await ask()]).toEqual([
      ALLOW,
      deny("budget_exhausted"),
      deny("rate_limited"),
    ]);
    await ended(h, gid);
    expect(await ask()).toEqual(deny("invalid_token"));
  });

  it("route: the use reads the grant row that the resolve read, and no second time", async () => {
    const none = await grantWorld(null);
    const units = await grantWorld({ units: 10 });
    const rate = await grantWorld({ units: 10, per_minute: 2 });
    const counted = async (w: Awaited<ReturnType<typeof grantWorld>>) => {
      const r = await callsOf(w.h, () =>
        w.h.auth.handle(usePost(asked(w.t.access_token), { authorization: w.rs.auth })),
      );
      expect((await answerOf(r.value)).body).toEqual(ALLOW);
      return r.calls;
    };
    const resolve = ["findOne:oauthClient", "findOne:jwk", "findOne:oauthClient", "findOne:user"];
    expect({
      none: await counted(none),
      units: await counted(units),
      rate: await counted(rate),
    }).toEqual({
      none: [...resolve, "findOne:agentGrant"],
      units: [...resolve, "findOne:agentGrant", "update:agentGrant"],
      rate: [...resolve, "findOne:agentGrant", "update:agentGrant"],
    });
  });

  it("route auth: no client auth, a public client, a client without introspect, and a wrong secret answer invalid_client as introspection does", async () => {
    const { h, rs, t, gid } = await grantWorld();
    const plain = await resourceServer(h, false, "Plain server");
    // A public client with `introspect: true`: the flag alone does not pass, it needs a credential.
    const created = await h.auth.api.oauth?.clients.create({
      name: "Public app",
      authMethod: "none",
      redirectUris: [REDIRECT],
      grantTypes: ["authorization_code"],
      introspect: true,
    });
    if (!created?.ok) throw new Error("no public client");
    const publicClient = { id: created.value.client.id };
    const wrongSecret = basicHeader(rs.id, "not-the-secret");
    const cases: { body: Record<string, string>; headers: Record<string, string> }[] = [
      { body: {}, headers: {} },
      { body: { client_id: publicClient.id }, headers: {} },
      { body: {}, headers: { authorization: plain.auth } },
      { body: {}, headers: { authorization: wrongSecret } },
    ];
    const seen = [];
    for (const c of cases) {
      const body = { ...asked(t.access_token), ...c.body };
      const use = await answerOf(await h.auth.handle(usePost(body, c.headers)));
      const ref = await answerOf(await h.auth.handle(introspectPost(body, c.headers)));
      expect(use.body).toEqual({ error: "invalid_client" });
      expect([use.status, use.headers["www-authenticate"]]).toEqual([
        ref.status,
        ref.headers["www-authenticate"],
      ]);
      seen.push([use.status, use.headers["www-authenticate"] ?? null]);
    }
    const realm = 'Basic realm="https://api.example.com/auth"';
    expect(seen).toEqual([
      [400, null],
      [400, null],
      [401, realm],
      [401, realm],
    ]);
    expect((await grantOf(h, gid)).unitsLeft).toBe(10);
  });

  it("route fields: a missing or wrong field answers 400 invalid_request and spends nothing", async () => {
    const { h, rs, t, gid } = await grantWorld();
    const token = t.access_token;
    const bodies: (string | Record<string, string>)[] = [
      { token, effect: "read" },
      { tool: "search", effect: "read" },
      { token: "", tool: "search", effect: "read" },
      { token, tool: "search" },
      asked(token, { effect: "x" }),
      asked(token, { effect: "READ" }),
      asked(token, { tool: "" }),
      asked(token, { tool: "a".repeat(129) }),
      asked(token, { tool: `${"\u{1F600}".repeat(64)}a` }),
      asked(token, { tool: "a\u0007" }),
      asked(token, { tool: "a\u0085" }),
      asked(token, { tool: "a " }),
      asked(token, { tool: "a�" }),
      // The UTF-8 bytes of a lone surrogate reach the form as U+FFFD.
      new URLSearchParams(asked(token)).toString().replace("tool=search", "tool=a%ED%A0%80"),
      asked(token, { units: "abc" }),
      asked(token, { units: "1.0" }),
      asked(token, { units: "1e3" }),
      asked(token, { units: "+1" }),
      asked(token, { units: " 1" }),
      asked(token, { units: "01" }),
      asked(token, { units: "" }),
      asked(token, { units: "-1" }),
      asked(token, { units: "2147483648" }),
      `${new URLSearchParams(asked(token)).toString()}&units=1&units=2`,
      `${new URLSearchParams(asked(token)).toString()}&tool=other`,
    ];
    for (const body of bodies) {
      const r = await answerOf(await h.auth.handle(usePost(body, { authorization: rs.auth })));
      expect([r.status, r.body], JSON.stringify(body)).toEqual([400, { error: "invalid_request" }]);
    }
    // A JSON body is no form.
    const json = await h.auth.handle(
      new Request(usePost("", {}).url, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: rs.auth,
          "cf-connecting-ip": IP,
        },
        body: JSON.stringify(asked(token)),
      }),
    );
    expect([json.status, await json.json()]).toEqual([400, { error: "invalid_request" }]);
    expect((await grantOf(h, gid)).unitsLeft).toBe(10);
    // The bounds pass: 128 UTF-16 units, units 0, and the top of units below the left count.
    for (const extra of [{ tool: "\u{1F600}".repeat(64) }, { units: "0" }]) {
      const r = await answerOf(
        await h.auth.handle(usePost(asked(token, extra), { authorization: rs.auth })),
      );
      expect(r.body).toEqual(ALLOW);
    }
    expect((await grantOf(h, gid)).unitsLeft).toBe(9);
  });

  it("route token: a plain token, a client token, x, and a token of a resource outside the set of I answer the same 200 deny invalid_token", async () => {
    const { h, c, rs, s, u, t } = await grantWorld();
    // A twin with two resources, whose map shows I the resource RESOURCE only.
    const twin = h.twin({ [rs.id]: [RESOURCE] });
    const other = await userToken(twin, c, s.cookie, OTHER_RESOURCE);
    const outside = await delegated(twin, c, other.access_token, { units: 10 });
    // A token of I itself, of the client_credentials grant: a client acts for no user.
    const own = await twin.auth.handle(
      tokenPost(
        { grant_type: "client_credentials", resource: RESOURCE, scope: "read" },
        { authorization: rs.auth },
      ),
    );
    const clientToken = recordCredential(
      ((await own.json()) as { access_token: string }).access_token,
    );
    const answers = [];
    for (const token of [u.access_token, clientToken, "x", outside.access_token]) {
      const res = await twin.auth.handle(usePost(asked(token), { authorization: rs.auth }));
      // The trace id is new for each request, whatever the token.
      const { "x-authtempo-trace": trace, ...headers } = Object.fromEntries(res.headers);
      expect(trace).toMatch(/^[0-9a-f]{32}$/);
      answers.push({ status: res.status, text: await res.text(), headers });
    }
    expect(answers[0]).toMatchObject({
      status: 200,
      text: '{"decision":"deny","reason":"invalid_token"}',
    });
    expect(answers[1]).toEqual(answers[0]);
    expect(answers[2]).toEqual(answers[0]);
    expect(answers[3]).toEqual(answers[0]);
    for (const a of answers) expect(JSON.stringify(a)).not.toContain(outside.access_token);
    // The same twin allows an agent token of RESOURCE: the set decides, not the token.
    const inside = await twin.auth.handle(
      usePost(asked(t.access_token), { authorization: rs.auth }),
    );
    expect(await inside.json()).toEqual(ALLOW);
    expect((await grantOf(h, gidOf(outside.access_token))).unitsLeft).toBe(10);
  });

  it("two uses at one time on one unit through the route: one allow, one budget_exhausted", async () => {
    const { h, rs, t, gid } = await grantWorld({ units: 1 });
    const ask = () => h.auth.handle(usePost(asked(t.access_token), { authorization: rs.auth }));
    const [a, b] = await Promise.all([ask(), ask()]);
    const bodies = [(await answerOf(a)).body, (await answerOf(b)).body];
    expect(bodies).toContainEqual(ALLOW);
    expect(bodies).toContainEqual(deny("budget_exhausted"));
    expect((await grantOf(h, gid)).unitsLeft).toBe(0);
  });

  it("the grant ends between the resolve and the spend: deny grant_ended, no unit moved", async () => {
    const { h, rs, t, gid } = await grantWorld();
    h.meter.before = async (call) => {
      if (call !== "update:agentGrant") return;
      h.meter.before = undefined;
      await ended(h, gid);
    };
    const r = await answerOf(
      await h.auth.handle(usePost(asked(t.access_token), { authorization: rs.auth })),
    );
    expect(r.body).toEqual(deny("grant_ended"));
    expect((await grantOf(h, gid)).unitsLeft).toBe(10);
  });

  it("a throw of storage at the spend answers 500, never an allow", async () => {
    const { h, rs, t } = await grantWorld();
    h.meter.before = async (call) => {
      if (call === "update:agentGrant") throw new Error("storage is down");
    };
    const r = await answerOf(
      await h.auth.handle(usePost(asked(t.access_token), { authorization: rs.auth })),
    );
    expect([r.status, r.body]).toEqual([500, { error: "internal" }]);
  });

  it("route limits: 601 calls in 60 s from one IP answer 429 before the client auth", {
    timeout: LONG_TEST_MS,
  }, async () => {
    expect([AGENT_USE_PER_IP, AGENT_USE_PER_CLIENT]).toEqual([
      { seconds: 60, max: 600 },
      { seconds: 60, max: 600 },
    ]);
    const { h, rs } = await grantWorld(null);
    const wrong = { authorization: basicHeader(rs.id, "not-the-secret") };
    for (let i = 0; i < 600; i += 1) {
      const res = await h.auth.handle(usePost(asked("x"), wrong));
      if (res.status !== 401) throw new Error(`request ${i + 1} answered ${res.status}`);
    }
    const over = await answerOf(
      await h.auth.handle(usePost(asked("x"), { authorization: rs.auth })),
    );
    expect([over.status, over.body]).toEqual([429, { error: "rate_limited" }]);
    expect(over.headers["cache-control"]).toBe("no-store");
    h.clock.advance(60_000);
    expect((await h.auth.handle(usePost(asked("x"), { authorization: rs.auth }))).status).toBe(200);
  });

  it("route limits: 601 calls in 60 s from one client answer 429 after the client auth", {
    timeout: LONG_TEST_MS,
  }, async () => {
    const { h, rs } = await grantWorld(null);
    const second = await resourceServer(h, true, "Second server");
    const from = (i: number) => ({
      authorization: rs.auth,
      "cf-connecting-ip": `198.51.100.${30 + (i % 3)}`,
    });
    for (let i = 0; i < 600; i += 1) {
      const res = await h.auth.handle(usePost(asked("x"), from(i)));
      if (res.status !== 200) throw new Error(`request ${i + 1} answered ${res.status}`);
    }
    const over = await answerOf(await h.auth.handle(usePost(asked("x"), from(0))));
    expect([over.status, over.body]).toEqual([429, { error: "rate_limited" }]);
    const fresh = { authorization: second.auth, "cf-connecting-ip": "198.51.100.40" };
    expect((await h.auth.handle(usePost(asked("x"), fresh))).status).toBe(200);
  });

  it("a request hook answers 403 hook_refused or 500 hook_failed on the route; neither is a UseAnswer", async () => {
    let mode: "refuse" | "throw" = "refuse";
    const { h, rs, t, gid } = await grantWorld(G_BUDGET, {
      hooks: {
        request: {
          before(e) {
            if (e.route !== "POST /oauth/agents/use") return;
            if (mode === "refuse") throw new HookRefusal("closed");
            throw new TypeError("a detail");
          },
        },
      },
    });
    const ask = async () =>
      answerOf(await h.auth.handle(usePost(asked(t.access_token), { authorization: rs.auth })));
    const refused = await ask();
    expect([refused.status, refused.body.error]).toEqual([403, "hook_refused"]);
    expect(refused.body.decision).toBeUndefined();
    mode = "throw";
    const failed = await ask();
    expect([failed.status, failed.body]).toEqual([500, { error: "hook_failed" }]);
    expect(useEvents(await h.events())).toEqual([]);
    expect((await grantOf(h, gid)).unitsLeft).toBe(10);
  });

  it("event: each answer of the route emits one agents.use, and no token", async () => {
    const { h, rs, t } = await grantWorld();
    await h.auth.handle(
      usePost(asked(t.access_token, { tool: "search-the-inbox" }), { authorization: rs.auth }),
    );
    await h.auth.handle(usePost(asked("x"), { authorization: rs.auth }));
    await h.auth.handle(usePost(asked("x", { effect: "x" }), { authorization: rs.auth }));
    const events = await h.events();
    expect(useEvents(events).map((e) => [e.decision, e.reason])).toEqual([
      ["allow", undefined],
      ["deny", "invalid_token"],
    ]);
    const text = JSON.stringify(events);
    expect(text).not.toContain(t.access_token);
    expect(text).not.toContain("search-the-inbox");
  });

  it("off: with agents false the route answers 404 not_found", async () => {
    const h = world({ agents: false });
    const rs = await resourceServer(h);
    const res = await h.auth.handle(usePost(asked("x"), { authorization: rs.auth }));
    expect([res.status, await res.json()]).toEqual([404, { error: "not_found" }]);
  });

  it("impersonation and the entry: the route key takes no session, of the feature agents", () => {
    expect(IMPERSONATION_ALLOWED["POST /oauth/agents/use"]).toBe("It takes no session.");
    expect(ROUTES.find((r) => r.path === "/oauth/agents/use")).toMatchObject({
      method: "POST",
      feature: "agents",
      oauthCodes: ["invalid_request", "rate_limited", "invalid_client"],
    });
  });
});
