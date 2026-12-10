import { describe, expect, it } from "vitest";
import { ConfigError } from "../src/config.js";
import { decideApproval } from "../src/engine/agent-approval.js";
import { BUDGET_TRIES } from "../src/engine/agent-budget.js";
import {
  AGENT_RATE_SECONDS,
  USE_RULE_ORDER,
  type UseInput,
  useGrant,
} from "../src/engine/agent-use.js";
import type { Caller } from "../src/engine/tokens.js";
import { LIMITS_FROM_SETTINGS } from "../src/limiter/limits-config.js";
import { STAMP_FIELDS } from "../src/observe/port.js";
import { USE_DECISIONS, USE_DENY_REASONS } from "../src/schema.js";
import {
  answerOf,
  atResource,
  callsOf,
  delegated,
  ended,
  G_BUDGET,
  gidOf,
  grantOf,
  grantWorld,
  useEvents,
  usePost,
  userToken,
  type World,
  world,
} from "./agent-use-world.js";
import { BASE_URL } from "./helpers.js";
import { oauthHandle, signedIn } from "./oauth-helpers.js";

/**
 * The use check in process (plan 14a Task 9): `auth.api.agents.use` takes
 * the caller of `auth.caller` and one tool call. G has `unitsLeft` 10 and
 * `perMinute` 2, from a real delegation.
 */

/** The oauth caller of the agent token `token`, as `auth.caller` answers it. */
async function callerOf(h: World, token: string): Promise<Caller> {
  const caller = await h.auth.caller(atResource(token));
  if (caller?.kind !== "oauth" || caller.agent === null) throw new Error("no agent caller");
  return caller;
}

/** One call of `auth.api.agents.use`. */
function use(h: World, caller: unknown, input: Partial<Record<keyof UseInput, unknown>> = {}) {
  const agents = h.auth.api.agents;
  if (!agents) throw new Error("agents is off");
  return agents.use({ caller, tool: "search", effect: "read", ...input } as UseInput & {
    caller: Caller;
  });
}

const ALLOW = { ok: true, value: { decision: "allow" } };
const deny = (reason: string) => ({ ok: true, value: { decision: "deny", reason } });
const INVALID_BODY = { ok: false, code: "invalid_body", status: 400 };

describe("the use check in process (plan 14a Task 9)", () => {
  it("allow: one use spends one unit", async () => {
    const { h, t, gid } = await grantWorld();
    const caller = await callerOf(h, t.access_token);
    expect(await use(h, caller)).toEqual(ALLOW);
    expect((await grantOf(h, gid)).unitsLeft).toBe(9);
  });

  it("units: a use of 3 units spends 3", async () => {
    const { h, t, gid } = await grantWorld();
    expect(await use(h, await callerOf(h, t.access_token), { units: 3 })).toEqual(ALLOW);
    expect((await grantOf(h, gid)).unitsLeft).toBe(7);
  });

  it("zero: a use of 0 units allows and writes nothing", async () => {
    const { h, t, gid } = await grantWorld();
    const caller = await callerOf(h, t.access_token);
    const r = await callsOf(h, () => use(h, caller, { units: 0 }));
    expect(r.value).toEqual(ALLOW);
    // The user read of a caller: the account delete keeps the grant rows (ruling O-R7).
    expect(r.calls).toEqual(["findOne:agentGrant", "findOne:user"]);
    expect((await grantOf(h, gid)).unitsLeft).toBe(10);
  });

  it("exhausted: a grant with no unit left denies budget_exhausted and stays live", async () => {
    const { h, t, gid } = await grantWorld({ units: 1 });
    const caller = await callerOf(h, t.access_token);
    expect(await use(h, caller)).toEqual(ALLOW);
    expect(await use(h, caller)).toEqual(deny("budget_exhausted"));
    const row = await grantOf(h, gid);
    expect([row.unitsLeft, row.endedAt]).toEqual([0, null]);
    // A use above the units left denies too, and moves no unit.
    const two = await grantWorld({ units: 2 });
    expect(await use(two.h, await callerOf(two.h, two.t.access_token), { units: 3 })).toEqual(
      deny("budget_exhausted"),
    );
    expect((await grantOf(two.h, two.gid)).unitsLeft).toBe(2);
  });

  it("unbudgeted: a grant with no budget allows and writes nothing", async () => {
    const { h, t, gid } = await grantWorld(null);
    const caller = await callerOf(h, t.access_token);
    const r = await callsOf(h, () => use(h, caller, { units: 5 }));
    expect(r.value).toEqual(ALLOW);
    // The user read of a caller: the account delete keeps the grant rows (ruling O-R7).
    expect(r.calls).toEqual(["findOne:agentGrant", "findOne:user"]);
    expect((await grantOf(h, gid)).unitsTotal).toBeNull();
  });

  it("ended: a use after the end of G denies grant_ended", async () => {
    const { h, t, gid } = await grantWorld();
    const caller = await callerOf(h, t.access_token);
    await ended(h, gid);
    expect(await use(h, caller)).toEqual(deny("grant_ended"));
    expect((await grantOf(h, gid)).unitsLeft).toBe(10);
  });

  it("ended: useGrant at the expiry of G denies grant_ended; a caller past its token's exp is invalid_token", async () => {
    const { h, t, gid } = await grantWorld();
    const caller = await callerOf(h, t.access_token);
    const row = await grantOf(h, gid);
    h.clock.advance(row.expiresAt.getTime() - h.clock.now().getTime());
    expect(await useGrant(h.config, gid, { tool: "search", effect: "read" })).toEqual({
      decision: "deny",
      reason: "grant_ended",
    });
    // The exp of an agent token is never after the grant's expiresAt, so the caller ends first.
    expect(await use(h, caller)).toEqual(deny("invalid_token"));
    expect((await grantOf(h, gid)).unitsLeft).toBe(10);
  });

  it("order: G ended and over its rate denies grant_ended", async () => {
    const { h, t, gid } = await grantWorld();
    const caller = await callerOf(h, t.access_token);
    expect([await use(h, caller), await use(h, caller)]).toEqual([ALLOW, ALLOW]);
    await ended(h, gid);
    expect(await use(h, caller)).toEqual(deny("grant_ended"));
    // Plan 14b Task 5 adds canary and taint after live (contract section 2). Plan 14c Task 4 adds
    // approval before rate (ruling A7).
    expect(USE_RULE_ORDER).toEqual(["live", "canary", "taint", "approval", "rate", "budget"]);
  });

  it("rate: a third use in 60 s denies rate_limited and moves no unit; the next window allows", async () => {
    const { h, t, gid } = await grantWorld();
    const caller = await callerOf(h, t.access_token);
    expect([await use(h, caller), await use(h, caller)]).toEqual([ALLOW, ALLOW]);
    expect(await use(h, caller)).toEqual(deny("rate_limited"));
    expect((await grantOf(h, gid)).unitsLeft).toBe(8);
    const events = await h.events();
    expect(events.filter((e) => e.name === "limit.hit")).toMatchObject([
      { family: "agents-rate:grant" },
    ]);
    h.clock.advance(AGENT_RATE_SECONDS * 1000);
    expect(await use(h, await callerOf(h, t.access_token))).toEqual(ALLOW);
    expect((await grantOf(h, gid)).unitsLeft).toBe(7);
  });

  it("rate (R16): a use of 0 units counts one use", async () => {
    const { h, t } = await grantWorld();
    const caller = await callerOf(h, t.access_token);
    expect([await use(h, caller, { units: 0 }), await use(h, caller, { units: 0 })]).toEqual([
      ALLOW,
      ALLOW,
    ]);
    expect(await use(h, caller, { units: 0 })).toEqual(deny("rate_limited"));
  });

  it("rate: limits.windows cannot change the cap that the grant sells", () => {
    expect(LIMITS_FROM_SETTINGS["agents-rate:grant"]).toBe("the per_minute of the grant budget");
    const config = (windows: Record<string, unknown>) => {
      try {
        oauthHandle({ limits: { windows } });
      } catch (e) {
        return e instanceof ConfigError ? e.message : `not a ConfigError: ${String(e)}`;
      }
      return "no refusal";
    };
    expect(config({ "agents-rate:grant": { max: 100_000 } })).toBe(
      'limits.windows["agents-rate:grant"] takes its window from the per_minute of the grant budget; change that setting',
    );
  });

  it("busy (R22): a spend that loses each try denies rate_limited, never allow", async () => {
    const { h, t, gid } = await grantWorld({ units: 100 });
    const caller = await callerOf(h, t.access_token);
    // A rival spend of one unit lands before each update of the grant, so each try loses.
    h.meter.before = async (call) => {
      if (call !== "update:agentGrant") return;
      const row = await grantOf(h, gid);
      await h.storage.update("agentGrant", [{ field: "id", op: "eq", value: gid }], {
        unitsLeft: (row.unitsLeft ?? 0) - 1,
      });
    };
    expect(await use(h, caller)).toEqual(deny("rate_limited"));
    h.meter.before = undefined;
    // Only the BUDGET_TRIES rival spends moved units; the use itself moved none.
    expect((await grantOf(h, gid)).unitsLeft).toBe(100 - BUDGET_TRIES);
    // BUDGET_TRIES is 18 since ruling T15-R2 (agent-budget.ts): 18 rival spends.
    expect((await grantOf(h, gid)).unitsLeft).toBe(82);
  });

  it("a limiter store that throws at agents-rate:grant rejects the use, never an allow, and spends no unit", async () => {
    const { h, t, gid } = await grantWorld();
    const caller = await callerOf(h, t.access_token);
    h.meter.limiterFails = "agents-rate:grant";
    await expect(use(h, caller)).rejects.toThrow("the limiter store is down");
    expect((await grantOf(h, gid)).unitsLeft).toBe(10);
    expect(useEvents(await h.events())).toEqual([]);
  });

  it("ended between the read and the spend: deny grant_ended, no unit moved", async () => {
    const { h, t, gid } = await grantWorld();
    const caller = await callerOf(h, t.access_token);
    h.meter.before = async (call) => {
      if (call !== "update:agentGrant") return;
      h.meter.before = undefined;
      await ended(h, gid);
    };
    expect(await use(h, caller)).toEqual(deny("grant_ended"));
    expect((await grantOf(h, gid)).unitsLeft).toBe(10);
  });

  it("a throw of storage is a failed call, never an allow", async () => {
    const { h, t } = await grantWorld();
    const caller = await callerOf(h, t.access_token);
    h.meter.before = async (call) => {
      if (call === "update:agentGrant") throw new Error("storage is down");
    };
    await expect(use(h, caller)).rejects.toThrow("storage is down");
    expect(useEvents(await h.events())).toEqual([]);
  });

  it("input: each wrong tool, effect, and units answers invalid_body and reads nothing", async () => {
    const { h, t, gid } = await grantWorld();
    const caller = await callerOf(h, t.access_token);
    const wrong: Partial<Record<keyof UseInput, unknown>>[] = [
      { tool: "" },
      { tool: "a".repeat(129) },
      // 64 emoji are 128 UTF-16 units; one more unit is 129. The bound counts UTF-16 units.
      { tool: `${"\u{1F600}".repeat(64)}a` },
      { tool: "a\u0007" },
      { tool: "a\u0085" },
      { tool: "a " },
      { tool: "a�" },
      { tool: "a\uD800" },
      { tool: "a‮" },
      { tool: 7 },
      { effect: "delete" },
      { effect: "READ" },
      { effect: "Read" },
      { units: -1 },
      { units: 1.5 },
      { units: 2_147_483_648 },
      { units: Number.NaN },
      { units: "1" },
      { units: null },
      // Plan 14b Task 5: source, summary, details, and canary.
      { source: "x" },
      { source: "Untrusted" },
      { source: null },
      { summary: "" },
      { summary: "a".repeat(201) },
      { summary: "a\u0007" },
      { summary: 7 },
      { summary: null },
      // The canonical text {"a":"..."} has 8 bytes around the string: 8193 bytes in all.
      { details: { a: "x".repeat(8185) } },
      { details: Number.NaN },
      { details: { a: Number.POSITIVE_INFINITY } },
      { details: { a: undefined } },
      { details: () => 1 },
      { details: new Date(0) },
      { canary: false },
      { canary: "true" },
      { canary: null },
    ];
    for (const input of wrong) {
      const r = await callsOf(h, () => use(h, caller, input));
      expect(r.value, JSON.stringify(input)).toEqual(INVALID_BODY);
      expect(r.calls, JSON.stringify(input)).toEqual([]);
    }
    expect((await grantOf(h, gid)).unitsLeft).toBe(10);
    // The bounds pass: 128 UTF-16 units, emoji too, and units at the top.
    const top = await grantWorld({ units: 2_147_483_647 });
    const topCaller = await callerOf(top.h, top.t.access_token);
    expect(await use(top.h, topCaller, { tool: "a".repeat(128) })).toEqual(ALLOW);
    expect(await use(top.h, topCaller, { tool: "\u{1F600}".repeat(64), effect: "write" })).toEqual(
      ALLOW,
    );
    top.h.clock.advance(60_000);
    expect(await use(top.h, topCaller, { units: 2_147_483_645 })).toEqual(ALLOW);
    expect((await grantOf(top.h, top.gid)).unitsLeft).toBe(0);
  });

  it("details edge: details of exactly 8192 canonical bytes allow, and a summary of 200 characters", async () => {
    const { h, t } = await grantWorld(null);
    const caller = await callerOf(h, t.access_token);
    const details = { a: "x".repeat(8184) };
    expect(new TextEncoder().encode(JSON.stringify(details)).length).toBe(8192);
    expect(await use(h, caller, { details, summary: "a".repeat(200) })).toEqual(ALLOW);
    // A details value of JSON null is a value: it has the canonical form "null".
    expect(await use(h, caller, { details: null, source: "trusted" })).toEqual(ALLOW);
  });

  it("no agent: a caller of another kind, and an oauth caller with agent null, answer invalid_body", async () => {
    const { h, s, u } = await grantWorld();
    const plain = await h.auth.caller(atResource(u.access_token));
    expect(plain).toMatchObject({ kind: "oauth", agent: null });
    const session = await h.auth.caller(
      new Request(`${BASE_URL}/app`, { headers: { cookie: s.cookie } }),
    );
    expect(session?.kind).toBe("session");
    const resolved = await h.auth.session(
      new Request(`${BASE_URL}/app`, { headers: { cookie: s.cookie } }),
    );
    if (!resolved) throw new Error("no session");
    const made = await h.auth.api.tokens.create({ session: resolved, name: "script" });
    if (!made.ok) throw new Error(made.code);
    const token = await h.auth.caller(
      new Request(`${BASE_URL}/app`, { headers: { authorization: `Bearer ${made.value.token}` } }),
    );
    expect(token?.kind).toBe("token");
    for (const caller of [plain, session, token, null, undefined, "ag_x", {}]) {
      const r = await callsOf(h, () => use(h, caller));
      expect(r.value).toEqual(INVALID_BODY);
      expect(r.calls).toEqual([]);
    }
  });

  it("a caller that the app built by hand: the grant row decides, and a caller that disagrees with it is invalid_token", async () => {
    const { h, c: client, t, gid } = await grantWorld();
    // A grant of another user, of the same client, resource, and purpose.
    const grace = await signedIn(h, "grace@example.com");
    const theirs = await delegated(
      h,
      client,
      (await userToken(h, client, grace.cookie)).access_token,
      G_BUDGET,
    );
    const caller = await callerOf(h, t.access_token);
    if (caller.kind !== "oauth" || caller.agent === null) throw new Error("no agent caller");
    const now = h.clock.now();
    const refused = [
      { ...caller, agent: { ...caller.agent, grantId: "ag_none" } },
      { ...caller, agent: { ...caller.agent, grantId: gidOf(theirs.access_token) } },
      { ...caller, agent: { ...caller.agent, purpose: "send mail" } },
      { ...caller, user: { ...caller.user, id: "01HZZZZZZZZZZZZZZZZZZZZZZZ" } },
      { ...caller, clientId: "cl_other" },
      { ...caller, resource: `${BASE_URL}/files` },
      { ...caller, expiresAt: new Date(now.getTime() - 1) },
    ];
    for (const c of refused) expect(await use(h, c)).toEqual(deny("invalid_token"));
    // A wrong shape of the agent fields is a wrong input.
    for (const c of [
      { ...caller, agent: { grantId: 7, purpose: "sort mail" } },
      { ...caller, agent: { grantId: "", purpose: "sort mail" } },
      { ...caller, agent: "ag_x" },
      { ...caller, user: null },
      { ...caller, expiresAt: "tomorrow" },
    ])
      expect(await use(h, c)).toEqual(INVALID_BODY);
    expect((await grantOf(h, gid)).unitsLeft).toBe(10);
    // A copy with each fact of the grant is the same caller: it allows.
    expect(await use(h, { ...caller })).toEqual(ALLOW);
  });

  it("event: each answer emits one agents.use with decision and reason, and no tool name or token", async () => {
    const { h, t, gid } = await grantWorld({ units: 1, per_minute: 2 });
    const caller = await callerOf(h, t.access_token);
    await use(h, caller, { tool: "search-the-inbox" });
    await use(h, caller, { tool: "search-the-inbox" });
    await use(h, caller, { tool: "search-the-inbox" });
    await use(h, caller, { tool: "" });
    await ended(h, gid);
    await use(h, caller, { tool: "search-the-inbox" });
    const events = await h.events();
    const uses = useEvents(events);
    expect(uses.map((e) => [e.decision, e.reason])).toEqual([
      ["allow", undefined],
      ["deny", "budget_exhausted"],
      ["deny", "rate_limited"],
      ["deny", "grant_ended"],
    ]);
    const stamps: readonly string[] = STAMP_FIELDS;
    for (const e of uses)
      expect(
        Object.keys(e)
          .filter((k) => !stamps.includes(k))
          .sort(),
      ).toEqual(e.decision === "allow" ? ["decision"] : ["decision", "reason"]);
    const text = JSON.stringify(events);
    expect(text).not.toContain("search-the-inbox");
    expect(text).not.toContain(t.access_token);
    expect(text).not.toContain(gid);
  });

  it("useGrant reads the row once by id: the storage calls of each grant form", async () => {
    const none = await grantWorld(null);
    const units = await grantWorld({ units: 10 });
    const rate = await grantWorld(G_BUDGET);
    const input = { tool: "search", effect: "read" as const };
    const counted = async (w: { h: World; gid: string }) =>
      (await callsOf(w.h, () => useGrant(w.h.config, w.gid, input))).calls;
    expect({
      none: await counted(none),
      units: await counted(units),
      rate: await counted(rate),
    }).toEqual({
      none: ["findOne:agentGrant"],
      units: ["findOne:agentGrant", "update:agentGrant"],
      rate: ["findOne:agentGrant", "update:agentGrant"],
    });
    expect(await useGrant(none.h.config, "ag_none", input)).toEqual({
      decision: "deny",
      reason: "invalid_token",
    });
  });

  it("useGrant checks its input before the first rule: a wrong input throws, reads nothing, and counts no use", async () => {
    const { h, gid } = await grantWorld();
    const wrong: Partial<Record<keyof UseInput, unknown>>[] = [
      { units: -1 },
      { units: 1.5 },
      { units: 2_147_483_648 },
      { units: Number.NaN },
      { units: "1" },
      { tool: "" },
      { tool: "a".repeat(129) },
      { tool: "a\u0007" },
      { effect: "delete" },
      { source: "x" },
      { summary: "" },
      { details: Number.NaN },
      { details: { a: "x".repeat(8185) } },
      { canary: false },
    ];
    for (const extra of wrong) {
      const input = { tool: "search", effect: "read", ...extra } as UseInput;
      h.meter.limits = true;
      const r = await callsOf(h, () => useGrant(h.config, gid, input).catch((e: unknown) => e));
      h.meter.limits = false;
      expect(r.value, JSON.stringify(extra)).toBeInstanceOf(RangeError);
      // The text counts `summary` as agentText does: in UTF-16 code units (review M6).
      expect((r.value as RangeError).message).toContain("a summary of 1 to 200 UTF-16 code units");
      // No storage call and no limiter call: the rate rule did not run.
      expect(r.calls, JSON.stringify(extra)).toEqual([]);
    }
    // The cap of 2 per minute is whole: two uses allow, and the third is the first deny.
    const ok = { tool: "search", effect: "read" as const };
    expect([await useGrant(h.config, gid, ok), await useGrant(h.config, gid, ok)]).toEqual([
      { decision: "allow" },
      { decision: "allow" },
    ]);
    expect(await useGrant(h.config, gid, ok)).toEqual({
      decision: "deny",
      reason: "rate_limited",
    });
  });

  it("off: with agents false, auth.api.agents is undefined", async () => {
    const h = world({ agents: false });
    expect(h.auth.api.agents).toBeUndefined();
    expect("agents" in h.auth.api).toBe(false);
  });

  // A new key here forces a read of the seam rule at `UseAnswer` (engine/agent-use.ts):
  // no key of an allow narrows the allow, and a new condition is a new decision value.
  it("seam T12-R2: the key set of the allow and of each deny of the route and of the api", async () => {
    const { h, rs, t, gid } = await grantWorld({ units: 1, per_minute: 2 });
    const caller = await callerOf(h, t.access_token);
    const route = async () =>
      (
        await answerOf(
          await h.auth.handle(usePost(routeUse(t.access_token), { authorization: rs.auth })),
        )
      ).body;
    const seen = [await route(), await route(), await route()];
    await ended(h, gid);
    seen.push(await route());
    const first = await use(h, caller);
    if (!first.ok) throw new Error("the api failed");
    seen.push(first.value as unknown as Record<string, unknown>);
    // Plan 14b Task 5: a write on a tainted grant, and a decoy tool, on a grant W with "report".
    const w = await grantWorld(null, { agents: { canary: { onTrip: "report" } } });
    const h2 = w.h;
    const api = async (c: Caller, input: Partial<Record<keyof UseInput, unknown>> = {}) => {
      const r = await use(h2, c, input);
      if (!r.ok) throw new Error("the api failed");
      return r.value as unknown as Record<string, unknown>;
    };
    const route2 = async (extra: Record<string, string>) =>
      (
        await answerOf(
          await h2.auth.handle(
            usePost({ ...routeUse(w.t.access_token), ...extra }, { authorization: w.rs.auth }),
          ),
        )
      ).body;
    const wCaller = await callerOf(h2, w.t.access_token);
    seen.push(await route2({ source: "untrusted" }));
    seen.push(await route2({ effect: "write" }));
    seen.push(await api(wCaller, { effect: "write" }));
    seen.push(await route2({ canary: "true" }));
    seen.push(await api(wCaller, { canary: true }));
    // Plan 14c Task 4: the answers of an approval on a grant A, through the route and the api.
    // A wait, an allow with approval_id, a deny approval_expired (the row is used), and a deny
    // approval_denied. The approval rows come from the ask and from decideApproval.
    const third = await grantWorld(null);
    const h3 = third.h;
    const route3 = async (extra: Record<string, string>) =>
      (
        await answerOf(
          await h3.auth.handle(
            usePost(
              {
                ...routeUse(third.t.access_token),
                effect: "write",
                approval: "always",
                details: '{"path":"a.txt"}',
                ...extra,
              },
              { authorization: third.rs.auth },
            ),
          ),
        )
      ).body;
    const decide = async (id: unknown, decision: "allow" | "deny") => {
      const r = await decideApproval(h3.config, {
        userId: third.s.user.id,
        approvalId: String(id),
        decision,
      });
      if (!r.ok) throw new Error("the decide failed");
    };
    const waited = await route3({});
    seen.push(waited);
    await decide(waited.approval_id, "allow");
    seen.push(await route3({ approval_id: String(waited.approval_id) }));
    seen.push(await route3({ approval_id: String(waited.approval_id) }));
    const aCaller = await callerOf(h3, third.t.access_token);
    const other = { effect: "write", approval: "always", details: { path: "b.txt" } };
    const waitedApi = await use(h3, aCaller, other);
    if (!waitedApi.ok) throw new Error("the api failed");
    seen.push(waitedApi.value as unknown as Record<string, unknown>);
    await decide((waitedApi.value as { approval_id?: string }).approval_id, "deny");
    const deniedApi = await use(h3, aCaller, other);
    if (!deniedApi.ok) throw new Error("the api failed");
    seen.push(deniedApi.value as unknown as Record<string, unknown>);
    const WAIT_KEYS = ["approval_id", "approval_url", "decision", "expires_in", "interval"];
    expect(seen.map((a) => [Object.keys(a).sort(), a.decision, a.reason ?? null])).toEqual([
      [["decision"], "allow", null],
      [["decision", "reason"], "deny", "budget_exhausted"],
      [["decision", "reason"], "deny", "rate_limited"],
      [["decision", "reason"], "deny", "invalid_token"],
      [["decision", "reason"], "deny", "grant_ended"],
      [["decision"], "allow", null],
      [["decision", "reason"], "deny", "grant_tainted"],
      [["decision", "reason"], "deny", "grant_tainted"],
      [["decision", "reason"], "deny", "canary"],
      [["decision", "reason"], "deny", "canary"],
      [WAIT_KEYS, "wait", null],
      [["approval_id", "decision"], "allow", null],
      [["decision", "reason"], "deny", "approval_expired"],
      [WAIT_KEYS, "wait", null],
      [["decision", "reason"], "deny", "approval_denied"],
    ]);
    // Each reason of the list has its row above, and each decision of the list.
    expect(new Set(seen.map((a) => a.reason).filter((r) => r !== undefined))).toEqual(
      new Set(USE_DENY_REASONS),
    );
    expect(new Set(seen.map((a) => a.decision))).toEqual(new Set(USE_DECISIONS));
  });
});

/** The form of one route use of `token`. */
const routeUse = (token: string) => ({ token, tool: "search", effect: "read" });
