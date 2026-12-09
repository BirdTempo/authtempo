import { describe, expect, it } from "vitest";
import type { AuthConfig } from "../src/config.js";
import { spendUnits } from "../src/engine/agent-budget.js";
import { agentGrantId } from "../src/engine/agent-grants.js";
import { IMPERSONATION_ALLOWED } from "../src/http/impersonation-rules.js";
import { createRouter } from "../src/http/router.js";
import { coreRoutes } from "../src/http/routes/index.js";
import { sha256Hex } from "../src/primitives/crypto.js";
import { type ModelName, schema } from "../src/schema.js";
import {
  callsOf,
  delegated,
  delegator,
  gidOf,
  grantOf,
  userToken,
  type World,
  world,
} from "./agent-use-world.js";
import { post } from "./helpers.js";
import { RESOURCE, signedIn } from "./oauth-helpers.js";
import { OPERATOR_SECRETS, operatorFixture } from "./operator-helpers.js";
import { verifiedSession } from "./totp-helpers.js";

/**
 * The clear of a taint by the user (plan 14b Task 7, rulings P-R7 and C19).
 * U holds the tainted grant G (`taintedBy` `"fetch"`) through a fresh
 * session; V is another user. Each grant comes from a delegation at the
 * token route. The taint comes from `spendUnits` with the step of an
 * untrusted use, the one update that the use check sends. So no row holds a
 * state that the product cannot reach.
 */

const MINUTE_MS = 60_000;
const CLEAR = "/auth/oauth/grants/clear-taint";

/** Taints the grant `id` as an untrusted use of the tool `tool` does. */
async function taint(h: World, id: string, tool = "fetch") {
  const row = await grantOf(h, id);
  const r = await spendUnits(h.config, row, 0, { receipt: null, taint: tool, clean: false });
  expect(r).toBe("spent");
}

/** A world, U with a fresh session, and the tainted root grant G of U. */
async function clearWorld(extra: Partial<AuthConfig> = {}) {
  const h = world(extra);
  const c = await delegator(h);
  const u = await signedIn(h);
  const ut = await userToken(h, c, u.cookie);
  const g = await delegated(h, c, ut.access_token);
  const gid = gidOf(g.access_token);
  await taint(h, gid);
  return { h, c, u, ut, g, gid };
}

const clearPost = (body: unknown, cookie?: string) =>
  post(CLEAR, body, cookie === undefined ? {} : { cookie });

async function answerOf(res: Response) {
  return { status: res.status, body: (await res.json()) as unknown };
}

/** The taint of the grant `id`. */
async function taintOf(h: World, id: string) {
  const row = await grantOf(h, id);
  return { taintedAt: row.taintedAt, taintedBy: row.taintedBy };
}

/** The `agents.taint` events after the first `from` events. */
async function taintEvents(h: World, from: number) {
  return (await h.events()).slice(from).filter((e) => e.name === "agents.taint");
}

const OK = { status: 200, body: { ok: true } };
const CLEAN = { taintedAt: null, taintedBy: null };

describe("POST /oauth/grants/clear-taint (plan 14b Task 7)", () => {
  it("clear: U posts { grantId: G }: 200 { ok: true }; G clean; one agents.taint clear", async () => {
    const { h, u, gid } = await clearWorld();
    expect((await taintOf(h, gid)).taintedBy).toBe("fetch");
    const from = (await h.events()).length;
    expect(await answerOf(await h.auth.handle(clearPost({ grantId: gid }, u.cookie)))).toEqual(OK);
    expect(await taintOf(h, gid)).toEqual(CLEAN);
    expect(await taintEvents(h, from)).toMatchObject([{ name: "agents.taint", change: "clear" }]);
  });

  it("clear one (ruling P-R7): a clear of G leaves the tainted child of G tainted", async () => {
    const { h, c, u, g, gid } = await clearWorld();
    const child = gidOf((await delegated(h, c, g.access_token)).access_token);
    const before = await taintOf(h, child);
    expect(before.taintedBy).toBe("fetch");
    expect(await answerOf(await h.auth.handle(clearPost({ grantId: gid }, u.cookie)))).toEqual(OK);
    expect(await taintOf(h, gid)).toEqual(CLEAN);
    expect(await taintOf(h, child)).toEqual(before);
  });

  it("not fresh: a session older than freshMinutes answers 403 session_not_fresh; G stays tainted", async () => {
    const { h, u, gid } = await clearWorld();
    const before = await taintOf(h, gid);
    // freshMinutes is 1440 by default.
    h.clock.advance(1441 * MINUTE_MS);
    const r = await callsOf(h, () => h.auth.handle(clearPost({ grantId: gid }, u.cookie)));
    expect(await answerOf(r.value)).toEqual({ status: 403, body: { error: "session_not_fresh" } });
    expect(await taintOf(h, gid)).toEqual(before);
    expect(r.calls.filter((x) => x.endsWith(":agentGrant"))).toEqual([]);
  });

  it("no session: 401 unauthorized; G stays tainted", async () => {
    const { h, gid } = await clearWorld();
    const before = await taintOf(h, gid);
    expect(await answerOf(await h.auth.handle(clearPost({ grantId: gid })))).toEqual({
      status: 401,
      body: { error: "unauthorized" },
    });
    expect(await taintOf(h, gid)).toEqual(before);
  });

  it("body: {}, { grantId: 1 }, and an extra key answer 400 invalid_body; G stays tainted", async () => {
    const { h, u, gid } = await clearWorld();
    const before = await taintOf(h, gid);
    for (const body of [{}, { grantId: 1 }, { grantId: gid, extra: true }])
      expect(await answerOf(await h.auth.handle(clearPost(body, u.cookie)))).toEqual({
        status: 400,
        body: { error: "invalid_body" },
      });
    expect(await taintOf(h, gid)).toEqual(before);
  });

  it("other user: V's fresh session clears G: 200 { ok: true }; G tainted; no agents.taint event", async () => {
    const { h, gid } = await clearWorld();
    const v = await signedIn(h, "bob@example.com");
    const before = await taintOf(h, gid);
    const from = (await h.events()).length;
    const cross = await h.auth.handle(clearPost({ grantId: gid }, v.cookie));
    expect(await answerOf(cross)).toEqual(OK);
    expect(await taintOf(h, gid)).toEqual(before);
    expect(await taintEvents(h, from)).toEqual([]);
    // An unknown id of the grant id form answers the same.
    const unknown = await h.auth.handle(
      clearPost({ grantId: agentGrantId(new Date(0)) }, v.cookie),
    );
    expect(await answerOf(unknown)).toEqual(OK);
  });

  it("other user, tainted grant: the calls of the port equal those of an unknown id (one read, no update), with no event, and G stays tainted", async () => {
    const { h, gid } = await clearWorld();
    const v = await signedIn(h, "bob@example.com");
    const clear = h.auth.api.oauth?.clearTaint;
    const before = await taintOf(h, gid);
    const from = (await h.events()).length;
    const unknown = await callsOf(h, async () =>
      clear?.({ userId: v.user.id, grantId: agentGrantId(new Date(0)) }),
    );
    const cross = await callsOf(h, async () => clear?.({ userId: v.user.id, grantId: gid }));
    expect(unknown.value).toEqual({ ok: true, value: { ok: true } });
    expect(cross.value).toEqual({ ok: true, value: { ok: true } });
    expect(unknown.calls).toEqual(["findOne:agentGrant"]);
    expect(cross.calls).toEqual(unknown.calls);
    expect(await taintOf(h, gid)).toEqual(before);
    expect(await taintEvents(h, from)).toEqual([]);
  });

  it("clean grant: a clear of a clean grant of U answers { ok: true }, writes nothing after the read, and emits no event", async () => {
    const { h, c, u, ut } = await clearWorld();
    const clean = gidOf((await delegated(h, c, ut.access_token)).access_token);
    const from = (await h.events()).length;
    const route = await callsOf(h, () => h.auth.handle(clearPost({ grantId: clean }, u.cookie)));
    expect(await answerOf(route.value)).toEqual(OK);
    expect(route.calls.filter((x) => x.endsWith(":agentGrant"))).toEqual(["findOne:agentGrant"]);
    const api = await callsOf(h, async () =>
      h.auth.api.oauth?.clearTaint?.({ userId: u.user.id, grantId: clean }),
    );
    expect(api.value).toEqual({ ok: true, value: { ok: true } });
    expect(api.calls).toEqual(["findOne:agentGrant"]);
    expect(await taintOf(h, clean)).toEqual(CLEAN);
    expect(await taintEvents(h, from)).toEqual([]);
  });

  it("off: with taint false the route answers 404 not_found, and api.oauth.clearTaint is undefined", async () => {
    const h = world({ agents: { taint: false } });
    const u = await signedIn(h);
    expect(
      await answerOf(
        await h.auth.handle(clearPost({ grantId: agentGrantId(new Date(0)) }, u.cookie)),
      ),
    ).toEqual({ status: 404, body: { error: "not_found" } });
    expect(h.auth.api.oauth).toBeDefined();
    expect(h.auth.api.oauth?.clearTaint).toBeUndefined();
  });

  it("api: clearTaint({ userId: U, grantId: G }) in process answers { ok: true } and clears G, with no fresh rule", async () => {
    const { h, u, gid } = await clearWorld();
    // The in-process call applies no fresh rule (ruling C19): the session is old here.
    h.clock.advance(1441 * MINUTE_MS);
    const from = (await h.events()).length;
    const clear = h.auth.api.oauth?.clearTaint;
    expect(await clear?.({ userId: u.user.id, grantId: gid })).toEqual({
      ok: true,
      value: { ok: true },
    });
    expect(await taintOf(h, gid)).toEqual(CLEAN);
    expect(await taintEvents(h, from)).toMatchObject([{ change: "clear" }]);
    // An id of another form reads nothing; a value that is not a string is a fault of the caller.
    const malformed = await callsOf(h, async () => clear?.({ userId: u.user.id, grantId: "ag_x" }));
    expect(malformed).toEqual({ value: { ok: true, value: { ok: true } }, calls: [] });
    const loose = clear as unknown as (i: unknown) => Promise<unknown>;
    for (const input of [
      { userId: u.user.id, grantId: 7 },
      { userId: 7, grantId: gid },
    ])
      expect(await loose(input)).toMatchObject({ ok: false, code: "invalid_body" });
  });
});

describe("an impersonation session at the clear (plan 14b Task 7)", () => {
  it("impersonation: the route is in IMPERSONATION_ALLOWED with FRESH, and an impersonation session answers 403 session_not_fresh and writes nothing", async () => {
    expect(IMPERSONATION_ALLOWED["POST /oauth/grants/clear-taint"]).toBe(
      "It needs a fresh session, and an impersonation session is never fresh.",
    );
    const f = await operatorFixture({
      config: {
        oauth: { resources: [RESOURCE], registration: { cimd: false, dynamic: true } },
        operator: {
          secrets: [
            {
              name: "support",
              secretHash: await sha256Hex(OPERATOR_SECRETS.support),
              scopes: ["users", "sessions", "audit"],
            },
          ],
          users: true,
          impersonation: {},
        },
      },
    });
    const target = await verifiedSession(f.auth, "ada@example.com");
    const handle = createRouter(f.auth.config, coreRoutes(f.auth.config));
    const started = await handle(
      post(
        "/auth/operator/impersonate",
        { userId: target.user.id, reason: "Ticket 9: a support call" },
        { cookie: `__Host-tempo_session=${f.operator.token}` },
      ),
    );
    expect(started.status).toBe(200);
    const line = started.headers.getSetCookie().find((s) => s.startsWith("__Host-tempo_session="));
    const cookie = line?.split(";")[0] ?? "";
    const dump = async () => {
      const out: Record<string, unknown[]> = {};
      for (const model of Object.keys(schema) as ModelName[])
        out[model] = await f.auth.storage.findMany(model, []);
      return out;
    };
    const before = await dump();
    const res = await handle(post(CLEAR, { grantId: agentGrantId(new Date(0)) }, { cookie }));
    expect(await answerOf(res)).toEqual({ status: 403, body: { error: "session_not_fresh" } });
    expect(await dump()).toEqual(before);
  });
});
