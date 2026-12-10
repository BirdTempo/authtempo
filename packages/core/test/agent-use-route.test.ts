import { describe, expect, it } from "vitest";
import type { AuthConfig } from "../src/config.js";
import { decideApproval } from "../src/engine/agent-approval.js";
import { WAIT_RECEIPT_TRIES } from "../src/engine/agent-approval-ask.js";
import { BUDGET_TRIES, RECEIPT_TRIES, USE_TRY_QUERIES } from "../src/engine/agent-budget.js";
import { insertReceipt } from "../src/engine/agent-receipts.js";
import { AGENT_USE_PER_CLIENT, AGENT_USE_PER_IP } from "../src/engine/agent-use.js";
import { HookRefusal } from "../src/engine/hooks.js";
import { EXCHANGE_GRANT } from "../src/engine/oauth-grant-types.js";
import { IMPERSONATION_ALLOWED } from "../src/http/impersonation-rules.js";
import { ROUTES } from "../src/http/route-list.js";
import { detailsHashOf } from "../src/primitives/canonical-json.js";
import { newId } from "../src/primitives/ids.js";
import { AGENT_APPROVAL_PREFIX } from "../src/schema.js";
import { RIVAL_DENY } from "./agent-receipts-world.js";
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
  made,
  receiptsOf,
  resourceServer,
  useEvents,
  usePost,
  userToken,
  type World,
  world,
} from "./agent-use-world.js";
import { LONG_TEST_MS, recordCredential } from "./helpers.js";
import {
  basicHeader,
  ISSUER,
  OTHER_RESOURCE,
  REDIRECT,
  RESOURCE,
  signedIn,
  tokenPost,
} from "./oauth-helpers.js";
import { dpopKey } from "./support/dpop-key.js";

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
      asked(token, { units: "NaN" }),
      asked(token, { units: "Infinity" }),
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

  it("route fields (plan 14b Task 5): I posts source, summary, details, and canary, and gets the answers of the engine", async () => {
    const { h, rs, t, gid } = await grantWorld(null);
    const post = async (extra: Record<string, string>) => {
      const r = await answerOf(
        await h.auth.handle(usePost(asked(t.access_token, extra), { authorization: rs.auth })),
      );
      return [r.status, r.body];
    };
    // Another key order and another escape form of the same value give the same hash.
    const sent = '{"b":[1,"\\u0041"],"a":1}';
    expect(await post({ effect: "write", summary: "save a.txt", details: sent })).toEqual([
      200,
      ALLOW,
    ]);
    expect(await post({ source: "untrusted", details: '{"a":1}' })).toEqual([200, ALLOW]);
    expect((await grantOf(h, gid)).taintedBy).toBe("search");
    expect(await post({ effect: "write" })).toEqual([200, deny("grant_tainted")]);
    expect(await post({ canary: "true" })).toEqual([200, deny("canary")]);
    expect((await grantOf(h, gid)).endReason).toBe("canary");
    const receipts = await receiptsOf(h, gid);
    expect(receipts).toMatchObject([
      {
        seq: 1,
        decision: "allow",
        source: "trusted",
        summary: "save a.txt",
        detailsHash: await detailsHashOf({ a: 1, b: [1, "A"] }),
      },
      { seq: 2, decision: "deny", reason: "grant_tainted", units: 0, detailsHash: null },
      { seq: 3, decision: "trip", reason: "end" },
    ]);
  });

  it("route wrong (C13): a wrong source, summary, details, or canary answers 400 invalid_request and writes nothing", async () => {
    const { h, rs, t, gid } = await grantWorld();
    const bodies: Record<string, string>[] = [
      { source: "x" },
      { source: "" },
      { source: "Untrusted" },
      { summary: "" },
      { summary: "a".repeat(201) },
      { summary: "a\u0007" },
      { details: "{" },
      { details: "" },
      { details: "NaN" },
      { details: "{'a':1}" },
      // The canonical text {"a":"..."} has 8 bytes around the string: 8193 bytes in all.
      { details: JSON.stringify({ a: "x".repeat(8185) }) },
      { canary: "1" },
      { canary: "false" },
      { canary: "TRUE" },
      { canary: "" },
    ];
    // A repeated key of a new field (review M7): `formParams` refuses each repeated key.
    const form = new URLSearchParams(asked(t.access_token)).toString();
    const repeated = [
      `${form}&canary=true&canary=true`,
      `${form}&details=%7B%7D&details=%7B%22a%22%3A1%7D`,
      `${form}&source=trusted&source=untrusted`,
      `${form}&summary=a&summary=b`,
    ];
    for (const body of [...bodies.map((extra) => asked(t.access_token, extra)), ...repeated]) {
      const r = await answerOf(await h.auth.handle(usePost(body, { authorization: rs.auth })));
      expect([r.status, r.body], JSON.stringify(body)).toEqual([400, { error: "invalid_request" }]);
    }
    const row = await grantOf(h, gid);
    expect([row.unitsLeft, row.seq, row.taintedAt, row.endedAt]).toEqual([10, 0, null, null]);
    expect(useEvents(await h.events())).toEqual([]);
    // The edge passes: 8192 canonical bytes.
    const edge = await answerOf(
      await h.auth.handle(
        usePost(asked(t.access_token, { details: JSON.stringify({ a: "x".repeat(8184) }) }), {
          authorization: rs.auth,
        }),
      ),
    );
    expect(edge.body).toEqual(ALLOW);
  });

  // Ruling A44 (final review 5, I-1, and final review 4 on agents.approval false): a decoy call
  // always reaches the rule canary. Before, each of these forms answered 400 with no trip, so an
  // agent that shaped the arguments of a decoy could stop the trap.
  it("decoy inputs (A44): a canary use with approval always and no details, details with no canonical form, approval off, or a wrong approval field trips: deny canary, the grant ends, one trip receipt", async () => {
    const big = JSON.stringify({ a: "x".repeat(8185) });
    const cases: [string, Partial<AuthConfig>, Record<string, string>][] = [
      ["always, no details", {}, { approval: "always" }],
      ["always, details above the cap", {}, { approval: "always", details: big }],
      ["always, a lone surrogate", {}, { approval: "always", details: '{"a":"\\ud800"}' }],
      ["always, details that do not parse", {}, { approval: "always", details: "{" }],
      ["details above the cap, no approval", {}, { details: big }],
      [
        "always with approval off",
        { agents: { approval: false } },
        { approval: "always", details: "{}" },
      ],
      ["a wrong approval", {}, { approval: "x" }],
      ["a wrong approval_id", {}, { approval_id: "abc" }],
    ];
    for (const [name, extra, form] of cases) {
      const { h, rs, t, gid } = await grantWorld(null, extra);
      const r = await answerOf(
        await h.auth.handle(
          usePost(asked(t.access_token, { canary: "true", ...form }), { authorization: rs.auth }),
        ),
      );
      // Soft: a failure names each case that does not trip, not only the first.
      expect.soft([r.status, r.body], name).toEqual([200, deny("canary")]);
      expect.soft((await grantOf(h, gid)).endReason, name).toBe("canary");
      // Details with a canonical form keep their hash; the others give none.
      const hash = form.details === "{}" ? await detailsHashOf({}) : null;
      expect
        .soft(
          (await receiptsOf(h, gid)).map((x) => [x.decision, x.reason, x.detailsHash]),
          name,
        )
        .toEqual([["trip", "end", hash]]);
    }
  });

  it("decoy inputs (A44): the other wrong fields of a canary use stay wrong inputs: 400 and no trip", async () => {
    const { h, rs, t, gid } = await grantWorld(null);
    const wrong: Record<string, string>[] = [
      { tool: "" },
      { effect: "delete" },
      { units: "-1" },
      { source: "x" },
      { summary: "" },
    ];
    for (const extra of wrong) {
      const r = await answerOf(
        await h.auth.handle(
          usePost(asked(t.access_token, { canary: "true", ...extra }), {
            authorization: rs.auth,
          }),
        ),
      );
      expect([r.status, r.body], JSON.stringify(extra)).toEqual([
        400,
        { error: "invalid_request" },
      ]);
    }
    expect((await grantOf(h, gid)).endedAt).toBeNull();
    expect(await receiptsOf(h, gid)).toEqual([]);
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

  it("route token: a token whose client row is gone answers 200 deny invalid_token, and spends no unit", async () => {
    const { h, c, rs, t, gid } = await grantWorld();
    const gone = await h.auth.api.oauth?.clients.delete({ clientId: c.id });
    expect(gone?.ok).toBe(true);
    expect(await h.storage.findOne("oauthClient", [{ field: "id", op: "eq", value: c.id }])).toBe(
      null,
    );
    // The resolve reads the client of the token, so the grant row decides nothing here.
    const r = await answerOf(
      await h.auth.handle(usePost(asked(t.access_token), { authorization: rs.auth })),
    );
    expect([r.status, r.body]).toEqual([200, deny("invalid_token")]);
    // The delete took the tree of C (plan 14a Task 10), so no row is left that a use could spend.
    // agent-grants-adversarial.test.ts holds a delete that stops with the row ended and unspent.
    expect(
      await h.storage.findOne("agentGrant", [{ field: "id", op: "eq", value: gid }]),
    ).toBeNull();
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

/**
 * The worst call of the use route on D1 (ruling T9-R2 of plan 14a): each
 * optional part on. I is a `private_key_jwt` resource server last seen a day
 * ago, C is a pairwise client, and the grant has `per_minute`. Rivals win
 * the spend at each try. The count holds the storage calls and the limiter
 * calls: on D1 each `limit` call is one query of the D1 limiter.
 *
 * Plan 14b: `child` puts the use on a child grant, so the read of `actorsOf`
 * runs too; `units` is the budget of the grant of the use; `form` adds to the
 * use form (for example a write, or `canary`).
 */
async function worstWorld(
  opts: {
    child?: boolean;
    units?: number;
    form?: Record<string, string>;
    agents?: AuthConfig["agents"];
  } = {},
) {
  const { child = false, units = child ? 500 : 1000, form = {} } = opts;
  const h = world(opts.agents === undefined ? {} : { agents: opts.agents });
  const key = await dpopKey();
  const made = await h.auth.api.oauth?.clients.create({
    name: "Key server",
    authMethod: "private_key_jwt",
    grantTypes: ["client_credentials"],
    credentialsScopes: ["read"],
    introspect: true,
    jwks: { keys: [{ ...key.jwk, kid: "k1", alg: "ES256", use: "sig" }] },
  });
  if (!made?.ok) throw new Error("no key server");
  const rsId = made.value.client.id;
  const c = await pairwiseDelegator(h);
  const s = await signedIn(h);
  const u = await userToken(h, c, s.cookie);
  const root = await delegated(h, c, u.access_token, {
    units: child ? 1000 : units,
    per_minute: 1000,
  });
  const t = child ? await delegated(h, c, root.access_token, { units, per_minute: 1000 }) : root;
  const gid = gidOf(t.access_token);
  const nowS = () => Math.floor(h.clock.now().getTime() / 1000);
  // `extra`: more fields of the use form for this call only.
  const ask = async (extra: Record<string, string> = {}) => {
    // I was last seen a day ago, so its client auth writes lastSeenAt once more.
    await h.storage.update("oauthClient", [{ field: "id", op: "eq", value: rsId }], {
      lastSeenAt: new Date(h.clock.now().getTime() - 86_400_000),
    });
    const assertion = await key.sign(
      { alg: "ES256", kid: "k1", typ: "client-authentication+jwt" },
      {
        iss: rsId,
        sub: rsId,
        aud: ISSUER,
        exp: nowS() + 60,
        iat: nowS(),
        jti: crypto.randomUUID(),
      },
    );
    const body = {
      ...asked(t.access_token, { ...form, ...extra }),
      client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
      client_assertion: assertion,
    };
    h.meter.limits = true;
    const r = await callsOf(h, () => h.auth.handle(usePost(body, {})));
    h.meter.limits = false;
    return { ...r, body: (await r.value.json()) as Record<string, unknown> };
  };
  return { h, gid, ask };
}

/** A pairwise confidential client that delegates. */
const pairwiseDelegator = (h: World) =>
  made(h, {
    name: "Pairwise app",
    authMethod: "client_secret_basic",
    redirectUris: [REDIRECT],
    grantTypes: ["authorization_code", "refresh_token", EXCHANGE_GRANT],
    subjectType: "pairwise",
  });

// The calls of the worst route call before the spend: 8 storage calls and 3 limiter calls.
const WORST_BEFORE_SPEND = [
  "limit:agents-use:ip",
  // The client auth of private_key_jwt: the client, its lastSeenAt, and the jti of the assertion.
  "findOne:oauthClient",
  "update:oauthClient",
  "create:verification",
  "limit:agents-use:client",
  // resolveAccessToken: the key, the client of the token, its pairwise subject, the user, the grant.
  "findOne:jwk",
  "findOne:oauthClient",
  "findOne:oauthSubject",
  "findOne:user",
  "findOne:agentGrant",
  "limit:agents-rate:grant",
];

describe("the worst use route call on D1 (ruling T9-R2 of plan 14a)", () => {
  /** Rivals spend one unit before each try of the spend while `lose` answers true. */
  const rivals = (w: Awaited<ReturnType<typeof worstWorld>>, lose: (n: number) => boolean) => {
    let tries = 0;
    w.h.meter.before = async (call) => {
      if (call !== "update:agentGrant" || !lose(tries++)) return;
      const row = await grantOf(w.h, w.gid);
      await w.h.storage.update("agentGrant", [{ field: "id", op: "eq", value: w.gid }], {
        unitsLeft: (row.unitsLeft ?? 0) - 1,
      });
    };
  };

  it("a spend that loses each try answers deny rate_limited in at most 50 queries", async () => {
    const w = await worstWorld();
    rivals(w, () => true);
    const r = await w.ask();
    expect(r.body).toEqual(deny("rate_limited"));
    const spend = Array.from({ length: BUDGET_TRIES }, () => [
      "update:agentGrant",
      "findOne:agentGrant",
    ]).flat();
    expect(r.calls).toEqual([...WORST_BEFORE_SPEND, ...spend]);
    // 11 + 2 * BUDGET_TRIES, with BUDGET_TRIES 18 (ruling T15-R2).
    expect(r.calls.length).toBe(47);
    // At most 48: D1 adds the schema check of a cold adapter, and a jwks_uri fetch counts on the
    // same limit (ruling T15-R2). adapter-d1/test/agent-grants-budget.test.ts holds the 50.
    expect(r.calls.length).toBeLessThanOrEqual(48);
  });

  it("a spend that wins at the last try allows in at most 50 queries", async () => {
    const w = await worstWorld();
    rivals(w, (n) => n < BUDGET_TRIES - 1);
    const r = await w.ask();
    expect(r.body).toEqual(ALLOW);
    expect(r.calls.slice(0, WORST_BEFORE_SPEND.length)).toEqual(WORST_BEFORE_SPEND);
    expect(r.calls.length).toBe(46);
    expect(r.calls.length).toBeLessThanOrEqual(48);
  });

  // Plan 14b Task 5 (rulings C6 and C23): a recorded write of a child grant. Each try of the
  // spend is one transaction: the update, then the read after a loss or the receipt insert after
  // a win. On D1 the transaction sends the undo read, so "transaction" stands for that query.
  it("a recorded write that wins at the last of RECEIPT_TRIES allows in at most 48 port calls", async () => {
    const w = await worstWorld({ child: true, form: { effect: "write" } });
    rivals(w, (n) => n < RECEIPT_TRIES - 1);
    const r = await w.ask();
    expect(r.body).toEqual(ALLOW);
    const lost = Array.from({ length: RECEIPT_TRIES - 1 }, () => [
      "transaction",
      "update:agentGrant",
      "findOne:agentGrant",
    ]).flat();
    expect(r.calls).toEqual([
      ...WORST_BEFORE_SPEND,
      // actorsOf: the rows above the child (ruling P-R11).
      "findMany:agentGrant",
      ...lost,
      "transaction",
      "update:agentGrant",
      "create:agentReceipt",
    ]);
    // 11 + 1 + 3 * RECEIPT_TRIES, with RECEIPT_TRIES 11.
    expect(r.calls.length).toBe(45);
    expect((await receiptsOf(w.h, w.gid)).map((x) => x.seq)).toEqual([1]);
    // D1 adds the schema check of a cold adapter and a jwks_uri fetch: 47 subrequests.
    expect(r.calls.length + 2).toBeLessThanOrEqual(49);
  });

  // Plan 14b fix round 1 of Task 5 (ruling C38): one use has one query budget for its tries,
  // USE_TRY_QUERIES. A spend try costs 2 with no receipt and 3 with one; an append try of a deny
  // receipt costs 3. The count rule: the port calls, +1 schema check of a cold adapter, +1
  // jwks_uri fetch, at most 49 subrequests (the comment of USE_TRY_QUERIES).
  const SPEND_LOST = (n: number) =>
    Array.from({ length: n }, () => [
      "transaction",
      "update:agentGrant",
      "findOne:agentGrant",
    ]).flat();
  const READ_LOST = (n: number) =>
    Array.from({ length: n }, () => ["update:agentGrant", "findOne:agentGrant"]).flat();
  const APPEND_LOST = SPEND_LOST;
  const WON = ["transaction", "update:agentGrant", "create:agentReceipt"];

  /** Runs `act(n)` before the n-th update of the grant (from 0); `act` answers nothing to pass. */
  const onUpdate = (
    w: Awaited<ReturnType<typeof worstWorld>>,
    act: (n: number) => Promise<unknown> | undefined,
  ) => {
    let n = 0;
    w.h.meter.before = async (call) => {
      if (call === "update:agentGrant") await act(n++);
    };
  };
  const byGid = (w: Awaited<ReturnType<typeof worstWorld>>) => [
    { field: "id" as const, op: "eq" as const, value: w.gid },
  ];
  /** A rival read of one unit: the spend try loses. */
  const rivalSpend = async (w: Awaited<ReturnType<typeof worstWorld>>) => {
    const row = await grantOf(w.h, w.gid);
    await w.h.storage.update("agentGrant", byGid(w), { unitsLeft: (row.unitsLeft ?? 0) - 1 });
  };
  /** A rival untrusted read that taints the grant first. */
  const rivalTaint = (w: Awaited<ReturnType<typeof worstWorld>>) =>
    w.h.storage.update("agentGrant", byGid(w), {
      taintedAt: w.h.clock.now(),
      taintedBy: "fetch",
    });
  /** A rival receipt: the number and its row, as another use writes them. */
  const rivalNumber = async (w: Awaited<ReturnType<typeof worstWorld>>) => {
    const row = await grantOf(w.h, w.gid);
    await w.h.storage.update("agentGrant", byGid(w), { seq: row.seq + 1 });
    await insertReceipt(w.h.storage, row, row.seq + 1, ["rival"], RIVAL_DENY, w.h.clock.now());
  };
  const failed = async (w: Awaited<ReturnType<typeof worstWorld>>) =>
    (await w.h.events()).filter((e) => e.name === "agents.receipt_failed");

  it("a recorded write that loses u tries, answers grant_tainted, and appends with 11 - u tries: at most 47 port calls", async () => {
    expect(USE_TRY_QUERIES).toBe(34);
    const u = 4;
    const w = await worstWorld({ child: true, form: { effect: "write" } });
    // Tries 0 to u - 2 lose to rival spends, try u - 1 loses to a rival taint. Then the append
    // loses each of its 11 - u tries but the last to rival numbers.
    onUpdate(w, (n) =>
      n < u - 1
        ? rivalSpend(w)
        : n === u - 1
          ? rivalTaint(w)
          : n < RECEIPT_TRIES - 1
            ? rivalNumber(w)
            : undefined,
    );
    const r = await w.ask();
    w.h.meter.before = undefined;
    expect(r.body).toEqual(deny("grant_tainted"));
    expect(r.calls).toEqual([
      ...WORST_BEFORE_SPEND,
      // actorsOf, one time: the deny receipt takes the actors of the spend (ruling C38).
      "findMany:agentGrant",
      ...SPEND_LOST(u),
      "limit:agents-deny:grant",
      ...APPEND_LOST(RECEIPT_TRIES - u - 1),
      ...WON,
    ]);
    // 11 + 1 + 3u + 1 + 3 (11 - u) = 46.
    expect(r.calls.length).toBe(46);
    expect(r.calls.length + 2).toBeLessThanOrEqual(49);
    const rows = await receiptsOf(w.h, w.gid);
    expect(rows.at(-1)).toMatchObject({
      seq: RECEIPT_TRIES - u,
      decision: "deny",
      reason: "grant_tainted",
      actors: ["sorter", "sorter"],
    });
    expect(await failed(w)).toEqual([]);
  });

  it("a recorded write that loses u tries and then each of its 11 - u append tries emits agents.receipt_failed", async () => {
    const u = 4;
    const w = await worstWorld({ child: true, form: { effect: "write" } });
    onUpdate(w, (n) => (n < u - 1 ? rivalSpend(w) : n === u - 1 ? rivalTaint(w) : rivalNumber(w)));
    const r = await w.ask();
    w.h.meter.before = undefined;
    expect(r.body).toEqual(deny("grant_tainted"));
    expect(r.calls).toEqual([
      ...WORST_BEFORE_SPEND,
      "findMany:agentGrant",
      ...SPEND_LOST(u),
      "limit:agents-deny:grant",
      ...APPEND_LOST(RECEIPT_TRIES - u),
    ]);
    expect(r.calls.length).toBe(46);
    expect((await receiptsOf(w.h, w.gid)).map((x) => x.tool)).toEqual(
      Array.from({ length: RECEIPT_TRIES - u }, () => "rival"),
    );
    expect(await failed(w)).toMatchObject([{ rowId: w.gid, errorName: "ReceiptBusyError" }]);
  });

  it("the deny receipt starts from the row that the spend read last, not a stale seq (review M3)", async () => {
    const w = await worstWorld({ child: true, form: { effect: "write" } });
    // Two spend tries lose to rival receipts (seq 1, then 2), the third to a rival taint.
    onUpdate(w, (n) => (n < 2 ? rivalNumber(w) : n === 2 ? rivalTaint(w) : undefined));
    const r = await w.ask();
    w.h.meter.before = undefined;
    expect(r.body).toEqual(deny("grant_tainted"));
    // The first append try wins: it starts at seq 2, as the spend read it last.
    expect(r.calls).toEqual([
      ...WORST_BEFORE_SPEND,
      "findMany:agentGrant",
      ...SPEND_LOST(3),
      "limit:agents-deny:grant",
      ...WON,
    ]);
    expect((await receiptsOf(w.h, w.gid)).map((x) => [x.seq, x.tool])).toEqual([
      [1, "rival"],
      [2, "rival"],
      [3, "search"],
    ]);
  });

  it("no tries left: a recorded write that loses 11 tries and then denies writes no receipt, calls no deny limiter, and emits agents.receipt_failed", async () => {
    const w = await worstWorld({ child: true, form: { effect: "write" } });
    onUpdate(w, (n) => (n < RECEIPT_TRIES - 1 ? rivalSpend(w) : rivalTaint(w)));
    const r = await w.ask();
    w.h.meter.before = undefined;
    expect(r.body).toEqual(deny("grant_tainted"));
    expect(r.calls).toEqual([...WORST_BEFORE_SPEND, "findMany:agentGrant", ...SPEND_LOST(11)]);
    expect(r.calls.length).toBe(45);
    expect(await receiptsOf(w.h, w.gid)).toEqual([]);
    expect((await grantOf(w.h, w.gid)).seq).toBe(0);
    expect(await failed(w)).toMatchObject([{ rowId: w.gid, errorName: "ReceiptBusyError" }]);
  });

  // Re-review N1: the worst read deny. With 34 - 2u a multiple of 3 (u = 2, 5, 8, 11, 14) no
  // query of the budget is left over: 11 + 2u + 1 + 1 + 3 x (34 - 2u) / 3 = 47 port calls.
  it("the worst read deny with a receipt: a read that loses 11 tries, then budget_exhausted, appends with 4 tries: 47 port calls", async () => {
    const w = await worstWorld({ child: true, units: 11 });
    // 11 spend tries lose to rival reads; then 3 of the 4 append tries lose to rival numbers.
    onUpdate(w, (n) => (n < 11 ? rivalSpend(w) : n < 14 ? rivalNumber(w) : undefined));
    const r = await w.ask();
    w.h.meter.before = undefined;
    expect(r.body).toEqual(deny("budget_exhausted"));
    // 22 queries, so floor((34 - 22) / 3) = 4 append tries, and 0 queries left over.
    expect(r.calls).toEqual([
      ...WORST_BEFORE_SPEND,
      ...READ_LOST(11),
      "limit:agents-deny:grant",
      "findMany:agentGrant",
      ...APPEND_LOST(3),
      ...WON,
    ]);
    expect(r.calls.length).toBe(47);
    expect(r.calls.length + 2).toBeLessThanOrEqual(49);
    expect((await receiptsOf(w.h, w.gid)).at(-1)).toMatchObject({
      seq: 4,
      decision: "deny",
      reason: "budget_exhausted",
    });
  });

  it("the worst read deny with no receipt: a read that loses 18 tries, the last to an end, sends 47 port calls", async () => {
    const w = await worstWorld({ child: true, units: 100 });
    // 17 spend tries lose to rival reads; the 18th loses to an end of the grant by the user.
    onUpdate(w, (n) =>
      n < BUDGET_TRIES - 1
        ? rivalSpend(w)
        : w.h.storage.update("agentGrant", byGid(w), {
            endedAt: w.h.clock.now(),
            endReason: "user",
            endedBy: null,
          }),
    );
    const r = await w.ask();
    w.h.meter.before = undefined;
    expect(r.body).toEqual(deny("grant_ended"));
    // 36 queries: floor((34 - 36) / 3) < 1, so no limiter call and no append.
    expect(r.calls).toEqual([...WORST_BEFORE_SPEND, ...READ_LOST(BUDGET_TRIES)]);
    expect(r.calls.length).toBe(47);
    expect(r.calls.length + 2).toBeLessThanOrEqual(49);
    expect(await receiptsOf(w.h, w.gid)).toEqual([]);
    expect(await failed(w)).toMatchObject([{ rowId: w.gid, errorName: "ReceiptBusyError" }]);
  });

  it("a read under writes that loses 17 tries and answers budget_exhausted has no try left for its receipt", async () => {
    const w = await worstWorld({ child: true, units: 17 });
    onUpdate(w, () => rivalSpend(w));
    const r = await w.ask();
    w.h.meter.before = undefined;
    expect(r.body).toEqual(deny("budget_exhausted"));
    // 17 lost tries of 2: 34 queries, so floor((34 - 34) / 3) = 0 append tries.
    expect(r.calls).toEqual([...WORST_BEFORE_SPEND, ...READ_LOST(17)]);
    expect(r.calls.length).toBe(45);
    expect(r.calls.length + 2).toBeLessThanOrEqual(49);
    expect(await receiptsOf(w.h, w.gid)).toEqual([]);
    expect(await failed(w)).toMatchObject([{ rowId: w.gid, errorName: "ReceiptBusyError" }]);
  });

  it("a read under writes that loses 10 tries and answers budget_exhausted appends with 4 tries", async () => {
    const w = await worstWorld({ child: true, units: 10 });
    // The 10 spend tries lose to rival spends; then 3 of the 4 append tries lose to rival numbers.
    onUpdate(w, (n) => (n < 10 ? rivalSpend(w) : n < 13 ? rivalNumber(w) : undefined));
    const r = await w.ask();
    w.h.meter.before = undefined;
    expect(r.body).toEqual(deny("budget_exhausted"));
    // 20 queries, so floor((34 - 20) / 3) = 4 append tries.
    expect(r.calls).toEqual([
      ...WORST_BEFORE_SPEND,
      ...READ_LOST(10),
      "limit:agents-deny:grant",
      // actorsOf: the spend wrote no receipt, so the append reads it, one time.
      "findMany:agentGrant",
      ...APPEND_LOST(3),
      ...WON,
    ]);
    expect(r.calls.length).toBe(45);
    expect(r.calls.length + 2).toBeLessThanOrEqual(49);
    expect((await receiptsOf(w.h, w.gid)).at(-1)).toMatchObject({
      seq: 4,
      decision: "deny",
      reason: "budget_exhausted",
    });
  });

  it("a read under writes that loses 10 tries and then each of its 4 append tries emits agents.receipt_failed", async () => {
    const w = await worstWorld({ child: true, units: 10 });
    onUpdate(w, (n) => (n < 10 ? rivalSpend(w) : rivalNumber(w)));
    const r = await w.ask();
    w.h.meter.before = undefined;
    expect(r.body).toEqual(deny("budget_exhausted"));
    expect(r.calls.slice(-APPEND_LOST(4).length)).toEqual(APPEND_LOST(4));
    expect(r.calls.length).toBe(11 + 20 + 1 + 1 + 12);
    expect(await failed(w)).toMatchObject([{ rowId: w.gid, errorName: "ReceiptBusyError" }]);
  });

  // M4 of the review: the decoy path of a child grant with onTrip "end" (the default).
  it("the decoy tool on a child grant at the route: the call list of the trip", async () => {
    const w = await worstWorld({ child: true, form: { canary: "true" } });
    const r = await w.ask();
    expect(r.body).toEqual(deny("canary"));
    expect(r.calls).toEqual([
      // The rule canary runs before rate, so no limit:agents-rate:grant.
      ...WORST_BEFORE_SPEND.slice(0, -1),
      // The owed write of the trip signal (plan 14c Task 8, ruling A14).
      "update:agentGrant",
      // tripGrant: the end with no transaction (ruling C45), then its second run (ruling R18).
      "update:agentGrant",
      "update:agentGrant",
      // The trip receipt: actorsOf, then one append try.
      "findMany:agentGrant",
      ...WON,
      // The notice passes the limiter of the trip mails of the user (ruling C44), then reads the user.
      "limit:agents-trip:user",
      "findOne:user",
      // The clear of the owed signal after the last signal step (ruling A14).
      "update:agentGrant",
    ]);
    // Ruling C45: 1 fewer, the transaction of the trip (19 before). Plan 14c Task 8: 2 more, the
    // owed write and its clear (18 before).
    expect(r.calls.length).toBe(20);
    expect((await receiptsOf(w.h, w.gid)).map((x) => [x.seq, x.decision, x.reason])).toEqual([
      [1, "trip", "end"],
    ]);
  });

  // Plan 14c Task 4 (ruling P-R5): the queries of the rule approval come out of the one query
  // budget of the use (ruling C38). The worst approval read: an approval_id of the id form that
  // names no row of the read, so a read by the id follows the read of the live rows. A use that
  // needs no approval sends none of these: each pin above stays as it was.
  const APPROVE_FORM = { effect: "write", approval: "always", details: '{"path":"a.txt"}' };
  const BEFORE_APPROVAL = WORST_BEFORE_SPEND.slice(0, -1);

  // The derivation of the worst approved write. The rule approval reads 2, and the consume
  // writes 1: run.used = 3. The spend with a receipt then takes floor((34 - 3) / 3) = 10 tries.
  // Port calls: 10 before the rule + 2 reads + 1 limiter of the rate + 1 consume + 1 actorsOf
  // + 3 x 10 = 45. D1 adds the schema check of a cold adapter and a jwks_uri fetch: 47
  // subrequests, at most 49.
  it("the worst approved write: a child grant, two approval reads, the consume, and a spend that wins at the 10th try: 45 port calls", async () => {
    const w = await worstWorld({ child: true, form: APPROVE_FORM });
    const first = await w.ask();
    const id = String(first.body.approval_id);
    const userId = (await grantOf(w.h, w.gid)).userId;
    const decided = await decideApproval(w.h.config, { userId, approvalId: id, decision: "allow" });
    expect(decided.ok).toBe(true);
    const spendTries = Math.floor((USE_TRY_QUERIES - 3) / 3);
    expect(spendTries).toBe(10);
    onUpdate(w, (n) => (n < spendTries - 1 ? rivalSpend(w) : undefined));
    const none = AGENT_APPROVAL_PREFIX + newId(w.h.clock.now());
    const r = await w.ask({ approval_id: none });
    w.h.meter.before = undefined;
    expect(r.body).toEqual({ decision: "allow", approval_id: id });
    expect(r.calls).toEqual([
      ...BEFORE_APPROVAL,
      "findMany:agentApproval",
      "findOne:agentApproval",
      "limit:agents-rate:grant",
      "update:agentApproval",
      "findMany:agentGrant",
      ...SPEND_LOST(spendTries - 1),
      ...WON,
    ]);
    expect(r.calls.length).toBe(45);
    expect(r.calls.length + 2).toBeLessThanOrEqual(47);
  });

  // The derivation of the worst approved write that denies after the consume: the spend loses
  // u tries, the last to an end of the grant, and the deny receipt takes the rest of the budget:
  // floor((34 - 3 - 3u) / 3) = 10 - u tries. Port calls: 10 + 2 + 1 + 1 + 1 + 3u + 1 (the
  // limiter agents-deny:grant) + 3 (10 - u) = 46, 48 subrequests on D1, for each u.
  it("the worst approved write that denies after the consume: grant_ended after u lost tries, then the deny receipt with 10 - u tries: 46 port calls", async () => {
    const u = 4;
    const w = await worstWorld({ child: true, form: APPROVE_FORM });
    const id = String((await w.ask()).body.approval_id);
    const userId = (await grantOf(w.h, w.gid)).userId;
    expect(
      (await decideApproval(w.h.config, { userId, approvalId: id, decision: "allow" })).ok,
    ).toBe(true);
    // Tries 0 to u - 2 lose to rival spends, try u - 1 loses to an end of the grant. Then the
    // append loses each of its 10 - u tries but the last to rival numbers.
    onUpdate(w, (n) =>
      n < u - 1
        ? rivalSpend(w)
        : n === u - 1
          ? w.h.storage.update("agentGrant", byGid(w), {
              endedAt: w.h.clock.now(),
              endReason: "user",
              endedBy: null,
            })
          : n < 9
            ? rivalNumber(w)
            : undefined,
    );
    const r = await w.ask({ approval_id: AGENT_APPROVAL_PREFIX + newId(w.h.clock.now()) });
    w.h.meter.before = undefined;
    expect(r.body).toEqual(deny("grant_ended"));
    expect(r.calls).toEqual([
      ...BEFORE_APPROVAL,
      "findMany:agentApproval",
      "findOne:agentApproval",
      "limit:agents-rate:grant",
      "update:agentApproval",
      "findMany:agentGrant",
      ...SPEND_LOST(u),
      "limit:agents-deny:grant",
      ...APPEND_LOST(10 - u - 1),
      ...WON,
    ]);
    expect(r.calls.length).toBe(46);
    expect(r.calls.length + 2).toBeLessThanOrEqual(49);
    expect((await receiptsOf(w.h, w.gid)).at(-1)).toMatchObject({
      decision: "deny",
      reason: "grant_ended",
      approvalId: id,
    });
  });

  // Ruling P-R5 at its edges: the queries of the rule approval and of the consume shorten the
  // spend and the deny receipt. Without them, the spend takes 11 tries and the receipt 7.
  it("an approved write whose spend loses each try, and whose deny receipt loses each try: 10 spend tries, then 0, and 4 lost spend tries, then 6 append tries", async () => {
    const w = await worstWorld({ child: true, form: APPROVE_FORM });
    const userId = (await grantOf(w.h, w.gid)).userId;
    const approved = async () => {
      const id = String((await w.ask()).body.approval_id);
      const r = await decideApproval(w.h.config, { userId, approvalId: id, decision: "allow" });
      expect(r.ok).toBe(true);
    };
    // Each spend try loses. The rule read 1 and the consume wrote 1: floor((34 - 2) / 3) = 10
    // tries. A spend that loses each try is busy, so the use denies rate_limited, with no receipt.
    await approved();
    onUpdate(w, () => rivalSpend(w));
    const all = await w.ask();
    w.h.meter.before = undefined;
    expect(all.body).toEqual(deny("rate_limited"));
    expect(all.calls).toEqual([
      ...BEFORE_APPROVAL,
      "findMany:agentApproval",
      "limit:agents-rate:grant",
      "update:agentApproval",
      "findMany:agentGrant",
      ...SPEND_LOST(10),
    ]);
    // A second approval. 4 spend tries lose, the 4th to an end of the grant. The rule read 1 and
    // the consume wrote 1, and the spend used 12: floor((34 - 2 - 12) / 3) = 6 append tries, and
    // each of them loses to a rival number.
    await approved();
    const u = 4;
    onUpdate(w, (n) =>
      n < u - 1
        ? rivalSpend(w)
        : n === u - 1
          ? w.h.storage.update("agentGrant", byGid(w), {
              endedAt: w.h.clock.now(),
              endReason: "user",
              endedBy: null,
            })
          : rivalNumber(w),
    );
    const lost = await w.ask();
    w.h.meter.before = undefined;
    expect(lost.body).toEqual(deny("grant_ended"));
    expect(lost.calls).toEqual([
      ...BEFORE_APPROVAL,
      "findMany:agentApproval",
      "limit:agents-rate:grant",
      "update:agentApproval",
      "findMany:agentGrant",
      ...SPEND_LOST(u),
      "limit:agents-deny:grant",
      ...APPEND_LOST(10 - u),
    ]);
  });

  // The derivation of the worst wait (ruling A40 adds the delete of the dead rows): the rule
  // approval reads 1, or 2 with an approval_id that names no row of the read; the ask sends the
  // limiters agents-approval:grant and agents-approval:user, the insert, the read of the grant
  // after the insert (ruling A36), the delete of the dead rows, actorsOf, and the receipt wait
  // with min(WAIT_RECEIPT_TRIES, floor((34 - used - 6) / 3)) tries: 9 with 1 read, 8 with 2.
  // Then the notice: the user read, the port, and the clear. Port calls: 10 + 1 + 2 + 1 + 1 + 1
  // + 1 + 3 x 9 + 2 = 46 with 1 read; 10 + 2 + ... + 3 x 8 + 2 = 44 with 2. D1 adds the schema
  // check, the jwks_uri fetch, and the fetch of a port that sends by fetch: 49 and 47
  // subrequests, at most 49.
  it.each([
    { reads: 1, tries: 9, calls: 46 },
    { reads: 2, tries: 8, calls: 44 },
  ])(
    "the worst wait with $reads approval reads: both limiters, the insert, the read of the grant, the delete of dead rows, a receipt that wins at try $tries, and the notice: $calls port calls",
    async ({ reads, tries, calls }) => {
      const w = await worstWorld({
        child: true,
        form: APPROVE_FORM,
        agents: { approval: { notify: { send: async () => {} } } },
      });
      expect(WAIT_RECEIPT_TRIES).toBe(9);
      onUpdate(w, (n) => (n < tries - 1 ? rivalNumber(w) : undefined));
      const named =
        reads === 2 ? { approval_id: AGENT_APPROVAL_PREFIX + newId(w.h.clock.now()) } : {};
      const r = await w.ask(named);
      w.h.meter.before = undefined;
      expect(r.body.decision).toBe("wait");
      expect(r.calls).toEqual([
        ...BEFORE_APPROVAL,
        "findMany:agentApproval",
        ...(reads === 2 ? ["findOne:agentApproval"] : []),
        "limit:agents-approval:grant",
        "limit:agents-approval:user",
        "create:agentApproval",
        "findOne:agentGrant",
        "delete:agentApproval",
        "findMany:agentGrant",
        ...APPEND_LOST(tries - 1),
        ...WON,
        "findOne:user",
        "update:agentApproval",
      ]);
      expect(r.calls.length).toBe(calls);
      expect(r.calls.length + 3).toBeLessThanOrEqual(49);
      expect((await receiptsOf(w.h, w.gid)).at(-1)).toMatchObject({
        decision: "wait",
        approvalId: r.body.approval_id,
      });
    },
  );

  // The same with each try of the receipt lost: the tries of the floor rule, and no more.
  it.each([
    { reads: 1, tries: 9 },
    { reads: 2, tries: 8 },
  ])(
    "a wait with $reads approval reads whose receipt loses each try sends $tries tries",
    async ({ reads, tries }) => {
      const w = await worstWorld({
        child: true,
        form: APPROVE_FORM,
        agents: { approval: { notify: { send: async () => {} } } },
      });
      onUpdate(w, () => rivalNumber(w));
      const named =
        reads === 2 ? { approval_id: AGENT_APPROVAL_PREFIX + newId(w.h.clock.now()) } : {};
      const r = await w.ask(named);
      w.h.meter.before = undefined;
      expect(r.body.decision).toBe("wait");
      expect(r.calls.filter((c) => c === "update:agentGrant")).toHaveLength(tries);
    },
  );

  // Ruling A36 and its budget: the grant ends between the insert and the read. The ask counts
  // ASK_ENDED_QUERIES (5: two limiters, the insert, the read, the delete) in run.used, so the
  // deny receipt of grant_ended gets floor((34 - 2 - 5) / 3) = 9 tries. Port calls: 10 + 2 + 5 +
  // 1 (agents-deny:grant) + 1 (actorsOf) + 3 x 9 = 46, 48 subrequests. Without the 5 the receipt
  // took 10 tries: 49 port calls, 51 subrequests.
  it("the worst ask on a grant that ends after the insert: the delete, then the deny receipt with 9 tries, each lost: 46 port calls", async () => {
    const w = await worstWorld({
      child: true,
      form: APPROVE_FORM,
      agents: { approval: { notify: { send: async () => {} } } },
    });
    let inserted = false;
    let n = 0;
    w.h.meter.before = async (call) => {
      if (call === "create:agentApproval") inserted = true;
      if (call === "findOne:agentGrant" && inserted && n === 0) {
        n += 1;
        await w.h.storage.update("agentGrant", byGid(w), {
          endedAt: w.h.clock.now(),
          endReason: "user",
          endedBy: null,
        });
      }
      if (call === "update:agentGrant") await rivalNumber(w);
    };
    const r = await w.ask({ approval_id: AGENT_APPROVAL_PREFIX + newId(w.h.clock.now()) });
    w.h.meter.before = undefined;
    expect(r.body).toEqual(deny("grant_ended"));
    expect(r.calls).toEqual([
      ...BEFORE_APPROVAL,
      "findMany:agentApproval",
      "findOne:agentApproval",
      "limit:agents-approval:grant",
      "limit:agents-approval:user",
      "create:agentApproval",
      "findOne:agentGrant",
      "delete:agentApproval",
      "limit:agents-deny:grant",
      "findMany:agentGrant",
      ...APPEND_LOST(9),
    ]);
    expect(r.calls.length).toBe(46);
    expect(r.calls.length + 2).toBeLessThanOrEqual(49);
    expect(
      await w.h.storage.findMany("agentApproval", [{ field: "grantId", op: "eq", value: w.gid }]),
    ).toEqual([]);
  });
});

describe("a limiter store that throws (plan 14a Task 9 fix round 1)", () => {
  // Plan 14c Task 4 (review M2): a throw of agents-approval:grant at a new ask is a failed call,
  // as a throw of agents-rate:grant in the rule rate is. The bound of ruling A11 (2) answers
  // rate_limited only when the limiter refuses; a throw is no answer of the limiter.
  it.each(["agents-use:ip", "agents-use:client", "agents-rate:grant", "agents-approval:grant"])(
    "a throw at %s answers 500 internal, never an allow, spends no unit, and writes no approval row",
    async (family) => {
      const { h, rs, t, gid } = await grantWorld();
      h.meter.limiterFails = family;
      // The rule rate runs after the rule approval, so only the approval family asks.
      const form =
        family === "agents-approval:grant"
          ? asked(t.access_token, {
              effect: "write",
              approval: "always",
              details: '{"path":"a.txt"}',
            })
          : asked(t.access_token);
      const r = await answerOf(await h.auth.handle(usePost(form, { authorization: rs.auth })));
      expect([r.status, r.body]).toEqual([500, { error: "internal" }]);
      expect((await grantOf(h, gid)).unitsLeft).toBe(10);
      expect(useEvents(await h.events())).toEqual([]);
      expect(
        await h.storage.findMany("agentApproval", [{ field: "grantId", op: "eq", value: gid }]),
      ).toEqual([]);
      expect(await receiptsOf(h, gid)).toEqual([]);
    },
  );
});
