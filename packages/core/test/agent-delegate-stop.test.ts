import { describe, expect, it } from "vitest";
import { endGrants } from "../src/engine/agent-grants.js";
import { ACCESS_TOKEN_URN, EXCHANGE_GRANT } from "../src/engine/oauth-grant-types.js";
import type { TokenAnswer } from "../src/engine/oauth-token.js";
import { sweepAgentGrants } from "../src/engine/sweep.js";
import { sha256Hex } from "../src/primitives/crypto.js";
import type { AgentGrantRow } from "../src/schema.js";
import { meterOf } from "../src/storage/meter.js";
import {
  answerOf,
  delegator,
  gidOf,
  grantOf,
  resourceServer,
  usePost,
  type World,
  world,
} from "./agent-use-world.js";
import { recordCredential } from "./helpers.js";
import { authorized, pkce, REDIRECT, RESOURCE, signedIn, tokenPost } from "./oauth-helpers.js";
import { dpopKey } from "./support/dpop-key.js";

/**
 * A delegation that stops after its insert (rulings T15-R7 and T15-R8 of plan 14a). A
 * deeper race on the signing key than the derivation of `RESERVE_TRIES` counts can meet the
 * D1 query limit after the insert of the grant row. The query limit is a throw of the
 * storage. These rows put that throw at each call after the insert, one call for each run,
 * and assert what the product then gives. Order (agent-delegate.ts `delegateSteps`): the
 * insert; `issueGrantTokens` signs the access token in memory and writes the refresh row,
 * which holds only the hash of its token; then `standsAfterInsert` runs the checks; only after
 * them does the route answer a token. So a stop answers an error with no token. It can leave
 * one grant row and one refresh row whose token never left the process.
 */

const OTHER_REDIRECT = "https://agent.example.net/callback";
const DAY_MS = 86_400_000;

/** A token answer of the token route, recorded as a credential. */
async function tokens(res: Response): Promise<TokenAnswer> {
  if (res.status !== 200) throw new Error(`token answered ${res.status}: ${await res.text()}`);
  const t = (await res.json()) as TokenAnswer;
  recordCredential(t.access_token);
  if (t.refresh_token) recordCredential(t.refresh_token);
  return t;
}

/** The fields of a delegation from `subject`. */
const exchange = (subject: string, extra: Record<string, string>) => ({
  grant_type: EXCHANGE_GRANT,
  subject_token: subject,
  subject_token_type: ACCESS_TOKEN_URN,
  scope: "read",
  purpose: "sort mail",
  agent_name: "sorter",
  ...extra,
});

type Kind = "other" | "same";

/**
 * C, its user token of `read write delegate offline_access` (a plain refresh family), a
 * root with 100 units and a refresh token, B (public, of the refresh grant), and the request
 * of the child: for B (`other`), or for C (`same`), with 1 unit.
 */
async function treeWorld(kind: Kind) {
  const h = world();
  const c = await delegator(h);
  const rs = await resourceServer(h);
  const clients = h.auth.api.oauth?.clients;
  if (!clients) throw new Error("oauth is off");
  const madeB = await clients.create({
    name: "Agent app",
    authMethod: "none",
    redirectUris: [OTHER_REDIRECT],
    grantTypes: ["authorization_code", "refresh_token", EXCHANGE_GRANT],
  });
  if (!madeB.ok) throw new Error(madeB.error);
  const b = madeB.value.client.id;
  const s = await signedIn(h);
  const p = await pkce();
  const { code } = await authorized(h, s.cookie, {
    clientId: c.id,
    challenge: p.challenge,
    scope: "read write delegate offline_access",
  });
  const u = await tokens(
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
  const root = await tokens(
    await h.auth.handle(
      tokenPost(exchange(u.access_token, { scope: "read delegate", budget: '{"units":100}' }), {
        authorization: c.auth,
      }),
    ),
  );
  const rootId = gidOf(root.access_token);
  const k = await dpopKey();
  const child = () =>
    tokenPost(
      exchange(root.access_token, {
        budget: '{"units":1}',
        ...(kind === "other" ? { target_client_id: b, dpop_jkt: k.jkt } : {}),
      }),
      { authorization: c.auth },
    );
  return { h, c, rs, s, u, root, rootId, child };
}

interface Stop {
  /** The call after the insert that throws, from 1; 0 for no throw. */
  at: number;
  /** Runs on the base storage just before the insert. */
  beforeInsert?: () => Promise<void>;
  /** Runs on the base storage just before the call `n` after the insert. */
  before?: (n: number) => Promise<void>;
}

/**
 * The child request of `w` with a storage that throws at call `stop.at` after the insert of
 * the grant row, as the query limit of D1 does. Answers the answer and each call after the
 * insert, as `method:model`. A hook that calls the engine adds no count and no throw.
 */
async function stopped(w: Awaited<ReturnType<typeof treeWorld>>, stop: Stop) {
  let inserted = false;
  let inHook = false;
  let n = 0;
  const after: string[] = [];
  const hook = async (run: () => Promise<void>) => {
    inHook = true;
    try {
      await run();
    } finally {
      inHook = false;
    }
  };
  w.h.meter.before = async (call) => {
    if (inHook) return;
    if (!inserted) {
      if (call !== "create:agentGrant") return;
      inserted = true;
      if (stop.beforeInsert) await hook(stop.beforeInsert);
      return;
    }
    n++;
    after.push(call);
    if (stop.before) await hook(() => stop.before?.(n) ?? Promise.resolve());
    if (n === stop.at) throw new Error("Too many API requests by single worker invocation.");
  };
  const res = await answerOf(await w.h.auth.handle(w.child()));
  w.h.meter.before = undefined;
  return { res, after };
}

/** The one grant row below the root of `w`, the child of the stopped call. */
async function orphanOf(w: Awaited<ReturnType<typeof treeWorld>>): Promise<AgentGrantRow> {
  const rows = await w.h.storage.findMany("agentGrant", [
    { field: "parentId", op: "eq", value: w.rootId },
  ]);
  expect(rows).toHaveLength(1);
  const [row] = rows;
  if (!row) throw new Error("no child row");
  return row;
}

/** The refresh rows of `grantId`. */
const refreshOf = (h: World, grantId: string) =>
  h.storage.findMany("oauthToken", [{ field: "grantId", op: "eq", value: grantId }]);

/** The row of a refresh token value, by its hash. */
const rowOfToken = async (h: World, token: string | undefined) =>
  h.storage.findOne("oauthToken", [
    { field: "tokenHash", op: "eq", value: await sha256Hex(token ?? "") },
  ]);

/** The node `id` of the tree view of the user, and its parent node. */
async function nodeOf(w: Awaited<ReturnType<typeof treeWorld>>, id: string) {
  const r = await w.h.auth.api.oauth?.grants({ userId: w.s.user.id });
  if (!r?.ok) throw new Error("no grants");
  type Node = (typeof r.value)[number]["agents"][number];
  const find = (nodes: Node[], parent: Node | null): [Node, Node | null] | null => {
    for (const node of nodes) {
      if (node.id === id) return [node, parent];
      const below = find(node.children, node);
      if (below) return below;
    }
    return null;
  };
  for (const grant of r.value) {
    const hit = find(grant.agents, null);
    if (hit) return { node: hit[0], parent: hit[1] };
  }
  return null;
}

/**
 * The calls of each path after the insert, with no stop (measured 2026-11-28, red at an empty
 * list first): the signing key, the refresh row of the grant, the parent again, and for a
 * grant of B the client B again.
 */
const MEASURED_AFTER = {
  other: ["findOne:jwk", "create:oauthToken", "findOne:agentGrant", "findOne:oauthClient"],
  same: ["findOne:jwk", "create:oauthToken", "findOne:agentGrant"],
};

describe("a delegation that stops after its insert (rulings T15-R7 and T15-R8 of plan 14a)", () => {
  it.each(["other", "same"] as const)(
    "the path after the insert of a child (%s) is the pinned list",
    async (kind) => {
      const w = await treeWorld(kind);
      const { res, after } = await stopped(w, { at: 0 });
      expect(res.status).toBe(200);
      expect(after).toEqual(MEASURED_AFTER[kind]);
    },
  );

  it.each(["other", "same"] as const)(
    "a stop at each call after the insert (%s) answers an error with no token, and leaves at most one grant row and one refresh row that no token can use",
    async (kind) => {
      for (let at = 1; at <= MEASURED_AFTER[kind].length; at++) {
        const w = await treeWorld(kind);
        const { res } = await stopped(w, { at });
        // An error, with no token and no token-like field in the body.
        expect([at, res.status, res.body]).toEqual([at, 500, { error: "internal" }]);
        expect(JSON.stringify(res.body)).not.toMatch(/token|eyJ|or_/);
        const orphan = await orphanOf(w);
        // The refresh row: none before its write, one after it. Its token never left the process.
        const refresh = await refreshOf(w.h, orphan.id);
        expect([at, refresh.length]).toEqual([at, at > 2 ? 1 : 0]);
        // Each refresh token outside the process maps to its own row, never to the orphan's.
        const own = await rowOfToken(w.h, w.u.refresh_token);
        const rootOwn = await rowOfToken(w.h, w.root.refresh_token);
        expect([own?.grantId, rootOwn?.grantId]).toEqual([null, w.rootId]);
        for (const r of refresh) expect([own?.id, rootOwn?.id]).not.toContain(r.id);
        // The reserve stays spent: the units of a child never go back to the parent.
        expect((await grantOf(w.h, w.rootId)).unitsLeft).toBe(99);
        // No token spends the orphan: a made-up token is no grant, and the parent's token
        // spends the parent.
        const made = await answerOf(
          await w.h.auth.handle(
            usePost(
              { token: "not-a-token", tool: "search", effect: "read" },
              {
                authorization: w.rs.auth,
              },
            ),
          ),
        );
        expect(made.body).toEqual({ decision: "deny", reason: "invalid_token" });
        const parentUse = await answerOf(
          await w.h.auth.handle(
            usePost(
              { token: w.root.access_token, tool: "search", effect: "read" },
              {
                authorization: w.rs.auth,
              },
            ),
          ),
        );
        expect(parentUse.body).toEqual({ decision: "allow" });
        expect((await grantOf(w.h, orphan.id)).unitsLeft).toBe(1);
        expect((await grantOf(w.h, w.rootId)).unitsLeft).toBe(98);
      }
    },
  );

  it.each(["other", "same"] as const)(
    "the cleanup (%s): an end of the tree ends the orphan, and the sweep after 30 days removes it and its refresh row",
    async (kind) => {
      const w = await treeWorld(kind);
      // The stop after the refresh write: the last call of the path.
      await stopped(w, { at: MEASURED_AFTER[kind].length });
      const orphan = await orphanOf(w);
      expect(await refreshOf(w.h, orphan.id)).toHaveLength(1);
      const revoked = await w.h.auth.api.oauth?.revoke({ userId: w.s.user.id, clientId: w.c.id });
      expect(revoked?.ok).toBe(true);
      expect((await grantOf(w.h, orphan.id)).endedAt).not.toBeNull();
      // The grant step of the sweep, on the base storage: the counting wrapper of the world
      // makes `statementsSent` async, so the meter of a whole `sweepExpired` reads no count
      // there. 32 days after the stop is 30 days after the expiry of the orphan.
      w.h.clock.advance(32 * DAY_MS);
      const now = w.h.clock.now();
      // The root and the orphan: both expired 31 days ago.
      expect(await sweepAgentGrants(w.h.storage, now, meterOf(w.h.storage, 0))).toEqual({
        deleted: 2,
        full: false,
      });
      expect(
        await w.h.storage.findMany("agentGrant", [{ field: "id", op: "eq", value: orphan.id }]),
      ).toEqual([]);
      expect(await refreshOf(w.h, orphan.id)).toEqual([]);
    },
  );

  it.each(["other", "same"] as const)(
    "the dangerous order (%s): the parent ends before the insert, and the stop takes the check after it",
    async (kind) => {
      const w = await treeWorld(kind);
      // The end of the user runs both of its runs (ruling R18) before the insert, so it
      // misses the new row. The parent read of the check after the insert is the stop.
      const parentRead = MEASURED_AFTER[kind].indexOf("findOne:agentGrant") + 1;
      const { res } = await stopped(w, {
        at: parentRead,
        beforeInsert: async () => {
          const r = await w.h.auth.api.oauth?.revoke({ userId: w.s.user.id, grantId: w.rootId });
          expect(r?.ok).toBe(true);
        },
      });
      expect(res.body).toEqual({ error: "internal" });
      const orphan = await orphanOf(w);
      expect([orphan.endedAt, (await grantOf(w.h, w.rootId)).endedAt === null]).toEqual([
        null,
        false,
      ]);
      // The tree view shows the orphan as a live node below the ended root.
      const shown = await nodeOf(w, orphan.id);
      expect({
        live: shown?.node.endedAt === null,
        parent: shown?.parent?.id,
        parentEnded: shown?.parent?.endedAt !== null,
      }).toEqual({ live: true, parent: w.rootId, parentEnded: true });
      // No token of it exists: the only tokens are the user's and the root's, and the root's
      // access token no longer resolves.
      const use = await answerOf(
        await w.h.auth.handle(
          usePost(
            { token: w.root.access_token, tool: "search", effect: "read" },
            {
              authorization: w.rs.auth,
            },
          ),
        ),
      );
      expect(use.body).toEqual({ decision: "deny", reason: "invalid_token" });
      // An end of the tree by the root consent ends it.
      await w.h.auth.api.oauth?.revoke({ userId: w.s.user.id, clientId: w.c.id });
      expect((await grantOf(w.h, orphan.id)).endedAt).not.toBeNull();
    },
  );

  it.each(["other", "same"] as const)(
    "the second run of the end (%s): the insert and the stop between the two runs, and the second run ends the orphan",
    async (kind) => {
      const w = await treeWorld(kind);
      const root = await grantOf(w.h, w.rootId);
      const where = { rootId: root.rootId, path: root.path };
      const end = () =>
        endGrants(w.h.storage, where, { reason: "user", by: null, at: w.h.clock.now() });
      const parentRead = MEASURED_AFTER[kind].indexOf("findOne:agentGrant") + 1;
      await stopped(w, { at: parentRead, beforeInsert: async () => void (await end()) });
      const orphan = await orphanOf(w);
      expect(orphan.endedAt).toBeNull();
      // The second run of revokeAgentGrant (oauth-grants.ts) after the stop.
      expect(await end()).toBe(1);
      expect((await grantOf(w.h, orphan.id)).endedAt).not.toBeNull();
    },
  );
});
