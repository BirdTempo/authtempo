import { describe, expect, it } from "vitest";
import { deleteAccount } from "../src/engine/account-delete.js";
import type { UseInput } from "../src/engine/agent-use.js";
import { ACCESS_TOKEN_URN, EXCHANGE_GRANT } from "../src/engine/oauth-grant-types.js";
import type { TokenAnswer } from "../src/engine/oauth-token.js";
import { resolveSession } from "../src/engine/sessions.js";
import { sweepExpired } from "../src/engine/sweep.js";
import type { Caller } from "../src/engine/tokens.js";
import {
  answerOf,
  atResource,
  type Client,
  delegator,
  gidOf,
  introspectPost,
  resourceServer,
  usePost,
  type World,
  world,
} from "./agent-use-world.js";
import { get, post, recordCredential } from "./helpers.js";
import { authorized, pkce, REDIRECT, RESOURCE, signedIn, tokenPost } from "./oauth-helpers.js";

/**
 * The doors of an agent grant of a deleted user (ruling O-R7 of plan 14a).
 * The account delete keeps the grant rows, and the sweep removes them
 * (`sweepGoneUserGrants`). Before the sweep, each door refuses: the use check
 * in process and at the route, `auth.caller`, introspection, the exchange of
 * the user token and of a grant token, the refresh of a grant, a delegation
 * that commits after the delete, the tree view, and the revoke of one grant.
 * Each grant comes from a real delegation, and the delete is the real self
 * delete, so no row is one that the product cannot make.
 */

async function tokens(res: Response): Promise<TokenAnswer> {
  if (res.status !== 200) throw new Error(`token answered ${res.status}: ${await res.text()}`);
  const t = (await res.json()) as TokenAnswer;
  recordCredential(t.access_token);
  if (t.refresh_token) recordCredential(t.refresh_token);
  return t;
}

/** The user tokens of `c` with `offline_access`, so a root of C gets a refresh family. */
async function userTokens(h: World, c: Client, cookie: string) {
  const p = await pkce();
  const { code } = await authorized(h, cookie, {
    clientId: c.id,
    challenge: p.challenge,
    scope: "read write offline_access",
    resource: RESOURCE,
  });
  return tokens(
    await h.auth.handle(
      tokenPost(
        {
          grant_type: "authorization_code",
          code,
          code_verifier: p.verifier,
          redirect_uri: REDIRECT,
          resource: RESOURCE,
        },
        { authorization: c.auth },
      ),
    ),
  );
}

/** The exchange request of `subject` by `c`. */
const exchangePost = (c: Client, subject: string) =>
  tokenPost(
    {
      grant_type: EXCHANGE_GRANT,
      subject_token: subject,
      subject_token_type: ACCESS_TOKEN_URN,
      scope: "read",
      purpose: "sort mail",
      agent_name: "sorter",
    },
    { authorization: c.auth },
  );

const refreshPost = (c: Client, rt: string) =>
  tokenPost({ grant_type: "refresh_token", refresh_token: rt }, { authorization: c.auth });

/** The use route form of `token`. */
const asked = (token: string) => ({ token, tool: "search", effect: "read" });

/** One call of `auth.api.agents.use` with `caller`. */
function use(h: World, caller: Caller) {
  const agents = h.auth.api.agents;
  if (!agents) throw new Error("agents is off");
  return agents.use({ caller, tool: "search", effect: "read" } as UseInput & { caller: Caller });
}

/**
 * A user U with a consent of C, a root grant R of C with a refresh family, a
 * child grant K below R, and the caller of R from before the delete.
 */
async function scene() {
  const h = world();
  const c = await delegator(h);
  const rs = await resourceServer(h);
  const s = await signedIn(h);
  const u = await userTokens(h, c, s.cookie);
  const root = await tokens(await h.auth.handle(exchangePost(c, u.access_token)));
  const child = await tokens(await h.auth.handle(exchangePost(c, root.access_token)));
  const caller = await h.auth.caller(atResource(root.access_token));
  if (caller?.kind !== "oauth" || caller.agent === null) throw new Error("no agent caller");
  return { h, c, rs, s, u, root, child, caller };
}

/** The self delete of the user of `s`, through the engine. */
async function deleteUser(h: World, s: { token: string }) {
  const session = await resolveSession(h.config, s.token);
  if (!session) throw new Error("no session");
  expect(await deleteAccount(h.config, { session, ip: null, userAgent: null })).toEqual({
    ok: true,
    value: { ok: true },
  });
}

/** The grant rows of the user `userId`. */
const grantsOf = (h: World, userId: string) =>
  h.storage.findMany("agentGrant", [{ field: "userId", op: "eq", value: userId }]);

const refused = (error: string) => ({ status: 400, body: { error } });

describe("the doors of an agent grant of a deleted user before the sweep (ruling O-R7)", () => {
  it("the act keeps the grant rows live, and the sweep removes them with their refresh rows", async () => {
    const { h, s } = await scene();
    expect(await grantsOf(h, s.user.id)).toHaveLength(2);
    await deleteUser(h, s);
    const kept = await grantsOf(h, s.user.id);
    expect(kept.map((r) => r.endedAt)).toEqual([null, null]);
    // The act deleted each refresh row of the user, also the rows of the grants.
    expect(
      await h.storage.findMany("oauthToken", [{ field: "userId", op: "eq", value: s.user.id }]),
    ).toEqual([]);
    expect((await sweepExpired(h.config)).goneUserGrants).toBe(2);
    expect(await grantsOf(h, s.user.id)).toEqual([]);
  });

  it("the use route: the agent token from before the delete, not yet expired, answers deny invalid_token", async () => {
    const { h, rs, s, root } = await scene();
    const route = async () =>
      answerOf(await h.auth.handle(usePost(asked(root.access_token), { authorization: rs.auth })));
    expect((await route()).body).toEqual({ decision: "allow" });
    await deleteUser(h, s);
    expect((await route()).body).toEqual({ decision: "deny", reason: "invalid_token" });
    // The resolve reads the user row first: introspection answers the token inactive too.
    const intro = await h.auth.handle(
      introspectPost({ token: root.access_token }, { authorization: rs.auth }),
    );
    expect(await intro.json()).toEqual({ active: false });
  });

  it("auth.caller answers null, and auth.api.agents.use with a caller from before the delete answers deny invalid_token", async () => {
    const { h, s, root, caller } = await scene();
    expect(await use(h, caller)).toEqual({ ok: true, value: { decision: "allow" } });
    await deleteUser(h, s);
    expect(await h.auth.caller(atResource(root.access_token))).toBeNull();
    expect(await use(h, caller)).toEqual({
      ok: true,
      value: { decision: "deny", reason: "invalid_token" },
    });
    // No unit and no row moved: the grant row stays as the delete left it.
    expect((await grantsOf(h, s.user.id)).map((r) => r.endedAt)).toEqual([null, null]);
  });

  it("the exchange of the user token and of a grant token answer invalid_request and write no grant", async () => {
    const { h, c, s, u, root, child } = await scene();
    await deleteUser(h, s);
    for (const subject of [u.access_token, root.access_token, child.access_token])
      expect(await answerOf(await h.auth.handle(exchangePost(c, subject)))).toMatchObject(
        refused("invalid_request"),
      );
    expect(await grantsOf(h, s.user.id)).toHaveLength(2);
  });

  it("the refresh of a grant answers invalid_grant: the act deleted the refresh rows", async () => {
    const { h, c, s, root, child } = await scene();
    expect(root.refresh_token).toBeDefined();
    expect(child.refresh_token).toBeDefined();
    await deleteUser(h, s);
    for (const rt of [root.refresh_token ?? "", child.refresh_token ?? ""])
      expect(await answerOf(await h.auth.handle(refreshPost(c, rt)))).toMatchObject(
        refused("invalid_grant"),
      );
  });

  it("a delegation that inserts its child after the delete gives no access, and the sweep removes the child and its refresh row", async () => {
    const { h, c, s, root } = await scene();
    // The delegation reads its subject while the user stands. The delete then commits before
    // the insert of the child, as a parallel request can on each store.
    let done = false;
    h.meter.before = async (call) => {
      if (call !== "create:agentGrant" || done) return;
      done = true;
      await deleteUser(h, s);
    };
    const late = await tokens(await h.auth.handle(exchangePost(c, root.access_token)));
    h.meter.before = undefined;
    expect(done).toBe(true);
    expect(await grantsOf(h, s.user.id)).toHaveLength(3);
    expect(await h.auth.caller(atResource(late.access_token))).toBeNull();
    expect(
      await answerOf(await h.auth.handle(refreshPost(c, late.refresh_token ?? ""))),
    ).toMatchObject(refused("invalid_grant"));
    expect((await sweepExpired(h.config)).goneUserGrants).toBe(3);
    expect(await grantsOf(h, s.user.id)).toEqual([]);
    expect(
      await h.storage.findMany("oauthToken", [{ field: "userId", op: "eq", value: s.user.id }]),
    ).toEqual([]);
  });

  it("the tree view: the api answers no consent and no tree, and the route answers 401", async () => {
    const { h, s } = await scene();
    const listed = async () => h.auth.api.oauth?.grants({ userId: s.user.id });
    const before = await listed();
    expect(before?.ok && before.value[0]?.agents).toHaveLength(1);
    await deleteUser(h, s);
    expect(await listed()).toEqual({ ok: true, value: [] });
    expect((await h.auth.handle(get("/auth/oauth/grants", { cookie: s.cookie }))).status).toBe(401);
  });

  it("the revoke of one grant: the route answers 401, and the api answers ok and gives no use", async () => {
    const { h, rs, s, root } = await scene();
    const grantId = gidOf(root.access_token);
    await deleteUser(h, s);
    const res = await h.auth.handle(
      post("/auth/oauth/grants/revoke", { grantId }, { cookie: s.cookie }),
    );
    expect(res.status).toBe(401);
    expect(await h.auth.api.oauth?.revoke({ userId: s.user.id, grantId })).toEqual({
      ok: true,
      value: { ok: true },
    });
    expect(
      (
        await answerOf(
          await h.auth.handle(usePost(asked(root.access_token), { authorization: rs.auth })),
        )
      ).body,
    ).toEqual({ decision: "deny", reason: "invalid_token" });
  });
});
