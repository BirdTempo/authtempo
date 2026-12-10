import { describe, expect, it } from "vitest";
import type { AuthConfig } from "../src/config.js";
import { spendUnits } from "../src/engine/agent-budget.js";
import { agentGrantId, childPath } from "../src/engine/agent-grants.js";
import { appendReceipt } from "../src/engine/agent-receipts.js";
import { EXCHANGE_GRANT } from "../src/engine/oauth-grant-types.js";
import {
  type AgentGrantNode,
  listGrants,
  type OAuthGrantSummary,
} from "../src/engine/oauth-grants.js";
import type { TokenAnswer } from "../src/engine/oauth-token.js";
import { ROUTE_CONTRACT } from "../src/http/contract/index.js";
import { createRouter } from "../src/http/router.js";
import { coreRoutes } from "../src/http/routes/index.js";
import { detailsHashOf } from "../src/primitives/canonical-json.js";
import { sha256Hex } from "../src/primitives/crypto.js";
import { newId } from "../src/primitives/ids.js";
import {
  AGENT_APPROVAL_PREFIX,
  AGENT_APPROVALS_PENDING_MAX,
  AGENT_APPROVALS_VIEW_MAX,
  AGENT_TREE_LIST_MAX,
  type AgentApprovalRow,
  type AgentGrantRow,
  type ModelName,
  schema,
} from "../src/schema.js";
import { listChunks } from "../src/storage/batch.js";
import type { StorageAdapter } from "../src/storage/port.js";
import {
  type Client,
  callsOf,
  delegator,
  gidOf,
  grantOf,
  made,
  resourceServer,
  usePost,
  type World,
  world,
} from "./agent-use-world.js";
import { get, post, recordCredential } from "./helpers.js";
import {
  authorized,
  type Handle,
  oauthHandle,
  pkce,
  REDIRECT,
  RESOURCE,
  signedIn,
  tokenPost,
} from "./oauth-helpers.js";
import { OPERATOR_SECRETS, operatorFixture } from "./operator-helpers.js";
import { dpopKey } from "./support/dpop-key.js";
import { verifiedSession } from "./totp-helpers.js";

/**
 * The tree view of the agent grants and the revoke of one grant (plan 14a
 * Task 11, review focus line 10). User U holds root R (child A, grandchild
 * A1) and root S under the consent of client C. Each grant comes from a
 * delegation of the engine, past the route limiter, so no row is one that
 * the product cannot make. The clock moves 1 ms after each delegation, so
 * the order by `createdAt` is fixed.
 */

const SCOPES = { read: "Read your mail", write: "Change your mail" };
const CONSENT = "read write delegate offline_access";
const OAUTH = {
  resources: [RESOURCE],
  scopes: SCOPES,
  registration: { cimd: false, dynamic: true },
};
const DAY_MS = 86_400_000;

/** The fields of a node of the contract, in order. No token, no key thumbprint, no path. */
const NODE_KEYS = [
  "id",
  "parentId",
  "clientId",
  "clientName",
  "agentName",
  "purpose",
  "scopes",
  "resource",
  "createdAt",
  "expiresAt",
  "endedAt",
  "endReason",
  "budget",
  "taintedAt",
  "taintedBy",
  "receipts",
  "approvals",
  "children",
];

/** The wire form of a pending approval of a node (plan 14c Task 7): each date is a string. */
interface ApprovalJson {
  id: string;
  tool: string;
  summary: string | null;
  createdAt: string;
  expiresAt: string;
}

/** The wire form of a node: each date is a string. */
interface NodeJson {
  id: string;
  parentId: string | null;
  clientId: string;
  clientName: string | null;
  createdAt: string;
  expiresAt: string;
  endedAt: string | null;
  endReason: string | null;
  budget: { units: number; left: number; perMinute: number | null } | null;
  taintedAt: string | null;
  taintedBy: string | null;
  receipts: number;
  approvals: ApprovalJson[];
  children: NodeJson[];
  [key: string]: unknown;
}
interface GrantJson {
  clientId: string;
  agents: NodeJson[];
  agentsTruncated: boolean;
  approvalsTruncated: boolean;
  [key: string]: unknown;
}

async function tokensOf(res: Response): Promise<TokenAnswer> {
  if (res.status !== 200) throw new Error(`token answered ${res.status}: ${await res.text()}`);
  const t = (await res.json()) as TokenAnswer;
  recordCredential(t.access_token);
  if (t.refresh_token) recordCredential(t.refresh_token);
  return t;
}

/** The user token of `c` with the consent `CONSENT`, through the authorize step and the code exchange. */
async function userTokenOf(h: Handle, c: Client, cookie: string): Promise<TokenAnswer> {
  const p = await pkce();
  const { code } = await authorized(h, cookie, {
    clientId: c.id,
    challenge: p.challenge,
    scope: CONSENT,
  });
  return tokensOf(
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

/** A delegation of `c` from `subject` through the engine, past the route limiter; then the clock moves 1 ms. */
async function give(
  h: World,
  c: Client,
  subject: string,
  extra: Record<string, string> = {},
): Promise<TokenAnswer> {
  const row = await h.storage.findOne("oauthClient", [{ field: "id", op: "eq", value: c.id }]);
  if (!row) throw new Error("no client");
  const { delegate } = await import("../src/engine/agent-delegate.js");
  const r = await delegate(h.config, {
    client: { client: row, method: "client_secret_basic", confidential: true },
    form: new URLSearchParams({
      grant_type: EXCHANGE_GRANT,
      subject_token: subject,
      subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
      scope: "read",
      purpose: "sort mail",
      agent_name: "sorter",
      ...extra,
    }),
    dpop: null,
  });
  if (!r.ok) throw new Error(`the delegation answered ${r.error}`);
  recordCredential(r.value.access_token);
  if (r.value.refresh_token) recordCredential(r.value.refresh_token);
  h.clock.advance(1);
  return r.value;
}

/** C, user U with its user token, and the tree of the cases: S, then R with A and A1. */
async function treeWorld(extra: Partial<AuthConfig> = {}) {
  const h = world(extra);
  const c = await delegator(h);
  const u = await signedIn(h);
  const ut = await userTokenOf(h, c, u.cookie);
  const s = await give(h, c, ut.access_token);
  const r = await give(h, c, ut.access_token, { budget: '{"units":10,"per_minute":2}' });
  const a = await give(h, c, r.access_token, { budget: '{"units":4}' });
  const a1 = await give(h, c, a.access_token, { budget: '{"units":1}' });
  const ids = {
    S: gidOf(s.access_token),
    R: gidOf(r.access_token),
    A: gidOf(a.access_token),
    A1: gidOf(a1.access_token),
  };
  return { h, c, u, ut, ids, tokens: [ut, s, r, a, a1] };
}

/** The answer of `GET /oauth/grants` for the cookie. */
async function viewOf(h: Handle, cookie: string): Promise<{ status: number; grants: GrantJson[] }> {
  const res = await h.auth.handle(get("/auth/oauth/grants", { cookie }));
  const body = (await res.json()) as { grants: GrantJson[] };
  return { status: res.status, grants: body.grants };
}

const revokePost = (body: unknown, cookie: string) =>
  post("/auth/oauth/grants/revoke", body, { cookie });

async function answerOf(res: Response) {
  return { status: res.status, body: (await res.json()) as unknown };
}

/** Each node of a tree, depth first. */
function allNodes<T extends { children: T[] }>(nodes: readonly T[]): T[] {
  return nodes.flatMap((n) => [n, ...allNodes(n.children)]);
}

/** The ids of a tree, with the children of each node. */
type Shape = { id: string; children: Shape[] };
const shapeOf = (n: {
  id: string;
  children: readonly { id: string; children: unknown }[];
}): Shape => ({
  id: n.id,
  children: (n.children as NodeJson[]).map(shapeOf),
});

/** The end state of a grant row: null while it is live. */
async function endOf(h: { storage: World["storage"] }, id: string) {
  const row = await grantOf(h, id);
  return { endReason: row.endReason, endedBy: row.endedBy, live: row.endedAt === null };
}

/** The `agents.end` events of the world. */
async function treeEnds(h: World) {
  return (await h.events()).filter((e) => e.name === "agents.end");
}

/** A grant id of the form of `agentGrantId` that no row holds. */
const unknownId = () => agentGrantId(new Date(0));

describe("the tree view of GET /oauth/grants (plan 14a Task 11)", () => {
  it("tree: the C grant has agents [R, S] by createdAt desc; R.children [A]; A.children [A1]; agentsTruncated false", async () => {
    const { h, c, u, ids } = await treeWorld();
    const { status, grants } = await viewOf(h, u.cookie);
    expect(status).toBe(200);
    expect(grants.map((g) => g.clientId)).toEqual([c.id]);
    const [grant] = grants;
    expect(grant?.agentsTruncated).toBe(false);
    expect(grant?.agents.map(shapeOf)).toEqual([
      { id: ids.R, children: [{ id: ids.A, children: [{ id: ids.A1, children: [] }] }] },
      { id: ids.S, children: [] },
    ]);
  });

  it("fields: node A has its budget, no end, and the name of its client; S has budget null; no field holds a token or a path", async () => {
    const { h, c, u, ids, tokens } = await treeWorld();
    const { grants } = await viewOf(h, u.cookie);
    const nodes = allNodes(grants[0]?.agents ?? []);
    const a = nodes.find((n) => n.id === ids.A);
    const row = await grantOf(h, ids.A);
    expect(a).toEqual({
      id: ids.A,
      parentId: ids.R,
      clientId: c.id,
      clientName: "Mail app",
      agentName: "sorter",
      purpose: "sort mail",
      scopes: ["read"],
      resource: RESOURCE,
      createdAt: row.createdAt.toISOString(),
      expiresAt: row.expiresAt.toISOString(),
      endedAt: null,
      endReason: null,
      // A gave 1 unit to A1, so 3 are left. per_minute comes from R.
      budget: { units: 4, left: 3, perMinute: 2 },
      // Plan 14b Task 7: clean, with no receipt.
      taintedAt: null,
      taintedBy: null,
      receipts: 0,
      // Plan 14c Task 7: no pending approval.
      approvals: [],
      children: [expect.objectContaining({ id: ids.A1, parentId: ids.A })],
    });
    expect(nodes.find((n) => n.id === ids.R)?.budget).toEqual({
      units: 10,
      left: 6,
      perMinute: 2,
    });
    expect(nodes.find((n) => n.id === ids.S)?.budget).toBeNull();
    for (const n of nodes) expect(Object.keys(n)).toEqual(NODE_KEYS);
    const text = JSON.stringify(grants);
    for (const t of tokens) {
      expect(text).not.toContain(t.access_token);
      if (t.refresh_token) expect(text).not.toContain(t.refresh_token);
    }
    expect(text).not.toContain(row.path);
    expect(text).not.toContain(u.user.id);
  });

  it("ended and expired shown: A1 ended has endedAt and endReason; an expired node has endedAt null and expiresAt in the past", async () => {
    const { h, u, ids } = await treeWorld();
    const ended = await h.auth.handle(revokePost({ grantId: ids.A1 }, u.cookie));
    expect(await answerOf(ended)).toEqual({ status: 200, body: { ok: true } });
    const at = (await grantOf(h, ids.A1)).endedAt?.toISOString();
    let nodes = allNodes((await viewOf(h, u.cookie)).grants[0]?.agents ?? []);
    expect(nodes.find((n) => n.id === ids.A1)).toMatchObject({ endedAt: at, endReason: "user" });
    expect(nodes.find((n) => n.id === ids.A)).toMatchObject({ endedAt: null, endReason: null });
    h.clock.advance(2 * DAY_MS);
    const now = h.clock.now().getTime();
    const s = await viewOf(h, u.cookie);
    nodes = allNodes(s.grants[0]?.agents ?? []);
    const expired = nodes.find((n) => n.id === ids.S);
    expect(expired).toMatchObject({ endedAt: null, endReason: null });
    expect(Date.parse(expired?.expiresAt ?? "")).toBeLessThan(now);
    expect(nodes.map((n) => n.id).sort()).toEqual(Object.values(ids).sort());
  });

  it("tree view (plan 14b Task 7): R tainted by fetch with seq 4 shows taintedAt as ISO text, taintedBy fetch, receipts 4; a clean node shows null, null, and its seq", async () => {
    const { h, u, ids } = await treeWorld();
    // The use check of an untrusted read with a receipt: the one update takes number 1 and the taint.
    const use = {
      tool: "fetch",
      effect: "read",
      source: "untrusted",
      units: 0,
      detailsHash: null,
      summary: null,
      decision: "allow",
      reason: null,
      approvalId: null,
    } as const;
    const step = { receipt: use, taint: "fetch", clean: false };
    expect(await spendUnits(h.config, await grantOf(h, ids.R), 0, step)).toBe("spent");
    // Numbers 2 to 4 of R, and numbers 1 and 2 of the clean S: the receipts of denies.
    const deny = {
      ...use,
      source: "trusted",
      decision: "deny",
      reason: "budget_exhausted",
    } as const;
    for (const id of [ids.R, ids.R, ids.R, ids.S, ids.S])
      expect(await appendReceipt(h.config, await grantOf(h, id), deny)).toBe("written");
    const r = await grantOf(h, ids.R);
    expect(r).toMatchObject({ seq: 4, taintedBy: "fetch" });
    const nodes = allNodes((await viewOf(h, u.cookie)).grants[0]?.agents ?? []);
    expect(nodes.find((n) => n.id === ids.R)).toMatchObject({
      taintedAt: r.taintedAt?.toISOString(),
      taintedBy: "fetch",
      receipts: 4,
    });
    expect(nodes.find((n) => n.id === ids.S)).toMatchObject({
      taintedAt: null,
      taintedBy: null,
      receipts: 2,
    });
    // A child copies a taint only at its delegation: A came before the taint of R.
    expect(nodes.find((n) => n.id === ids.A)).toMatchObject({
      taintedAt: null,
      taintedBy: null,
      receipts: 0,
    });
    // In process the date is a Date (ruling C16), as endedAt is.
    const listed = await h.auth.api.oauth?.grants({ userId: u.user.id });
    const node = listed?.ok ? listed.value[0]?.agents.find((n) => n.id === ids.R) : undefined;
    expect(node?.taintedAt).toBeInstanceOf(Date);
    expect(node?.taintedAt?.getTime()).toBe(r.taintedAt?.getTime());
  });

  it("cap: 201 rows under C give 200 rows and agentsTruncated true; the oldest row goes, and its children stay at the top with parentId set", async () => {
    const h = world();
    const c = await delegator(h);
    const u = await signedIn(h);
    const ut = await userTokenOf(h, c, u.cookie);
    const roots: TokenAnswer[] = [];
    for (let i = 0; i < 10; i++) roots.push(await give(h, c, ut.access_token));
    const view = async () => {
      const grant = (await viewOf(h, u.cookie)).grants[0];
      return { grant, nodes: allNodes(grant?.agents ?? []) };
    };
    let rows = 10;
    for (const [i, root] of roots.entries())
      for (let j = 0; j < (i < 9 ? 20 : 10); j++, rows++) await give(h, c, root.access_token);
    expect(rows).toBe(AGENT_TREE_LIST_MAX);
    const full = await view();
    expect(full.nodes).toHaveLength(AGENT_TREE_LIST_MAX);
    expect(full.grant?.agentsTruncated).toBe(false);
    expect(full.grant?.agents).toHaveLength(10);
    // The 201st row, below the last root.
    await give(h, c, roots[9]?.access_token ?? "");
    expect(await h.storage.findMany("agentGrant", [])).toHaveLength(AGENT_TREE_LIST_MAX + 1);
    const cut = await view();
    expect(cut.nodes).toHaveLength(AGENT_TREE_LIST_MAX);
    expect(cut.grant?.agentsTruncated).toBe(true);
    const oldest = gidOf(roots[0]?.access_token ?? "");
    expect(cut.nodes.map((n) => n.id)).not.toContain(oldest);
    // The top: the 20 children of the oldest root, newest first, then the other 9 roots.
    const top = cut.grant?.agents ?? [];
    expect(top).toHaveLength(29);
    expect(top.slice(0, 20).every((n) => n.parentId === oldest && n.children.length === 0)).toBe(
      true,
    );
    expect(top.slice(20).map((n) => n.id)).toEqual(
      roots
        .slice(1)
        .map((r) => gidOf(r.access_token))
        .reverse(),
    );
    const times = top.map((n) => Date.parse(n.createdAt));
    expect(times).toEqual([...times].sort((x, y) => y - x));
  });

  it("CR22 and T3-R2: a root that C gives B shows under C with the id and the name of B; a subtree that C holds below a root of D shows under D", async () => {
    const { h, c, u, ut, ids } = await treeWorld();
    // B registers with no name, so its node has clientName null.
    const reg = await h.auth.handle(post("/auth/oauth/register", { redirect_uris: [REDIRECT] }));
    const b = ((await reg.json()) as { client_id: string }).client_id;
    const key = await dpopKey();
    const forB = await give(h, c, ut.access_token, {
      target_client_id: b,
      dpop_jkt: key.jkt,
      budget: '{"units":5}',
    });
    const d = await made(h, {
      name: "Files app",
      authMethod: "client_secret_basic",
      redirectUris: [REDIRECT],
      grantTypes: ["authorization_code", "refresh_token", EXCHANGE_GRANT],
    });
    // A holder with a name and no consent of the user: its name comes from the names read too.
    const named = await made(h, {
      name: "Agent box",
      authMethod: "client_secret_basic",
      redirectUris: [REDIRECT],
      grantTypes: ["authorization_code", "refresh_token"],
    });
    const forNamed = await give(h, c, ut.access_token, {
      target_client_id: named.id,
      dpop_jkt: key.jkt,
    });
    const ud = await userTokenOf(h, d, u.cookie);
    const dRoot = await give(h, d, ud.access_token, { scope: "read delegate" });
    const held = await give(h, d, dRoot.access_token, {
      target_client_id: c.id,
      dpop_jkt: key.jkt,
    });
    const { grants } = await viewOf(h, u.cookie);
    expect(grants.map((g) => g.clientId)).toEqual([d.id, c.id]);
    const [ofD, ofC] = grants;
    expect(ofC?.agents.map((n) => n.id)).toEqual([
      gidOf(forNamed.access_token),
      gidOf(forB.access_token),
      ids.R,
      ids.S,
    ]);
    expect(ofC?.agents[0]).toMatchObject({ clientId: named.id, clientName: "Agent box" });
    expect(ofC?.agents[1]).toMatchObject({
      clientId: b,
      clientName: null,
      parentId: null,
      budget: { units: 5, left: 5, perMinute: null },
    });
    expect(ofD?.agents.map(shapeOf)).toEqual([
      { id: gidOf(dRoot.access_token), children: [{ id: gidOf(held.access_token), children: [] }] },
    ]);
    expect(ofD?.agents[0]?.children[0]).toMatchObject({ clientId: c.id, clientName: "Mail app" });
    expect(ofD?.agents[0]).toMatchObject({ clientId: d.id, clientName: "Files app" });
    expect(allNodes(ofC?.agents ?? []).map((n) => n.id)).not.toContain(gidOf(held.access_token));
    expect(JSON.stringify(grants)).not.toContain(key.jkt);
    // The user revokes the B node and the subtree that C holds.
    for (const id of [gidOf(forB.access_token), gidOf(held.access_token)])
      expect(await answerOf(await h.auth.handle(revokePost({ grantId: id }, u.cookie)))).toEqual({
        status: 200,
        body: { ok: true },
      });
    expect(await endOf(h, gidOf(forB.access_token))).toEqual({
      endReason: "user",
      endedBy: u.user.id,
      live: false,
    });
    expect(await endOf(h, gidOf(held.access_token))).toMatchObject({ endReason: "user" });
    expect(await endOf(h, gidOf(dRoot.access_token))).toMatchObject({ live: true });
    expect(await endOf(h, ids.R)).toMatchObject({ live: true });
  });

  it("two users never mix: each view holds the rows of its own user only (the read has userId eq)", async () => {
    const { h, c, u, ids } = await treeWorld();
    const v = await signedIn(h, "bob@example.com");
    const vt = await userTokenOf(h, c, v.cookie);
    const vRoot = gidOf((await give(h, c, vt.access_token)).access_token);
    const ofU = (await viewOf(h, u.cookie)).grants;
    const ofV = (await viewOf(h, v.cookie)).grants;
    expect(allNodes(ofU[0]?.agents ?? []).map((n) => n.id)).toEqual([ids.R, ids.A, ids.A1, ids.S]);
    expect(allNodes(ofV[0]?.agents ?? []).map((n) => n.id)).toEqual([vRoot]);
  });

  it("agents off: the view answers agents [] and agentsTruncated false, and reads no grant row", async () => {
    const { h, c, u } = await treeWorld();
    const off = oauthHandle({
      oauth: OAUTH,
      agents: false,
      storage: h.config.storage,
      clock: h.clock,
    });
    const { value, calls } = await callsOf(h, async () =>
      off.auth.api.oauth?.grants({ userId: u.user.id }),
    );
    expect(value?.ok && value.value.map((g) => [g.clientId, g.agents, g.agentsTruncated])).toEqual([
      [c.id, [], false],
    ]);
    expect(calls.filter((x) => x.endsWith(":agentGrant"))).toEqual([]);
    expect(calls.filter((x) => x.endsWith(":agentApproval"))).toEqual([]);
  });

  it("T11-R1: the storage calls are the same for 1, 5, and 45 consents; a user with no grant pays 1 more than with agents off; 0 consents read no grant", async () => {
    // 45 authorize steps in one minute: a limiter that allows each, so the authorize limit does not answer 429.
    const h = world({ limiter: { allow: async () => true } });
    const off = oauthHandle({
      oauth: OAUTH,
      agents: false,
      storage: h.config.storage,
      clock: h.clock,
    });
    const u = await signedIn(h);
    // [route on, route off, engine on, engine off] for each step.
    const counts: Record<string, number[]> = {};
    const grantReads: Record<string, number> = {};
    const approvalReads: Record<string, number> = {};
    const count = async (label: string) => {
      const cookie = { cookie: u.cookie };
      const routeOn = await callsOf(h, () => h.auth.handle(get("/auth/oauth/grants", cookie)));
      const routeOff = await callsOf(h, () => off.auth.handle(get("/auth/oauth/grants", cookie)));
      const on = await callsOf(h, async () => h.auth.api.oauth?.grants({ userId: u.user.id }));
      const offCalls = await callsOf(h, async () =>
        off.auth.api.oauth?.grants({ userId: u.user.id }),
      );
      expect(routeOn.value.status, label).toBe(200);
      counts[label] = [routeOn, routeOff, on, offCalls].map((x) => x.calls.length);
      grantReads[label] = on.calls.filter((x) => x.endsWith(":agentGrant")).length;
      approvalReads[label] = on.calls.filter((x) => x.endsWith(":agentApproval")).length;
    };
    await count("0");
    const first = await made(h, {
      name: "App 0",
      authMethod: "client_secret_basic",
      redirectUris: [REDIRECT],
      grantTypes: ["authorization_code", "refresh_token", EXCHANGE_GRANT],
    });
    const ut = await userTokenOf(h, first, u.cookie);
    for (let i = 1; i < 45; i++) {
      if (i === 1) await count("1");
      if (i === 5) await count("5");
      const c = await made(h, {
        name: `App ${i}`,
        authMethod: "client_secret_basic",
        redirectUris: [REDIRECT],
        grantTypes: ["authorization_code", "refresh_token"],
      });
      const p = await pkce();
      await authorized(h, u.cookie, { clientId: c.id, challenge: p.challenge, scope: CONSENT });
    }
    await count("45");
    // With trees: a root and a child under the first consent.
    const root = await give(h, first, ut.access_token);
    await give(h, first, root.access_token);
    await count("45 with grants");
    expect((await h.storage.findMany("oauthConsent", [])).length).toBe(45);
    // The route reads the session first: 3 calls. The engine: the consents, the live refresh
    // rows, the one grant read, and the names (1 chunk to 50 ids). Measured 2026-11-28.
    // Plan 14c Task 7: "45 with grants" was [7, 6, 4, 3] at a6f34f019. While `agents.approval`
    // is on and the tree read found a row, 1 more: the pending approvals of the user.
    expect(counts).toEqual({
      "0": [4, 4, 1, 1],
      "1": [7, 6, 4, 3],
      "5": [7, 6, 4, 3],
      "45": [7, 6, 4, 3],
      "45 with grants": [8, 6, 5, 3],
    });
    expect(grantReads).toEqual({ "0": 0, "1": 1, "5": 1, "45": 1, "45 with grants": 1 });
    expect(approvalReads).toEqual({ "0": 0, "1": 0, "5": 0, "45": 0, "45 with grants": 1 });
  });

  it("T11-R1: one cap of 200 nodes for the whole answer: 201 rows over two consents give 200 nodes and agentsTruncated true on both", async () => {
    const h = world();
    const c = await delegator(h);
    const d = await made(h, {
      name: "Files app",
      authMethod: "client_secret_basic",
      redirectUris: [REDIRECT],
      grantTypes: ["authorization_code", "refresh_token", EXCHANGE_GRANT],
    });
    const u = await signedIn(h);
    const uc = await userTokenOf(h, c, u.cookie);
    h.clock.advance(1);
    const ud = await userTokenOf(h, d, u.cookie);
    // 100 rows under C, oldest first; then 101 under D. Each tree: a root and 19 children.
    const trees = async (holder: Client, subject: string, rows: number) => {
      const roots: string[] = [];
      for (let n = 0; n < rows; ) {
        const root = await give(h, holder, subject);
        roots.push(gidOf(root.access_token));
        n++;
        for (let j = 0; j < 19 && n < rows; j++, n++) await give(h, holder, root.access_token);
      }
      return roots;
    };
    const cRoots = await trees(c, uc.access_token, 100);
    await trees(d, ud.access_token, 101);
    expect(await h.storage.findMany("agentGrant", [])).toHaveLength(AGENT_TREE_LIST_MAX + 1);
    const { grants } = await viewOf(h, u.cookie);
    expect(grants.map((g) => [g.clientId, g.agentsTruncated])).toEqual([
      [d.id, true],
      [c.id, true],
    ]);
    const [ofD, ofC] = grants.map((g) => allNodes(g.agents));
    expect([ofD?.length, ofC?.length]).toEqual([101, 99]);
    // The cut takes the oldest row: the first root of C. Its children stay at the top of C.
    expect(ofC?.map((n) => n.id)).not.toContain(cRoots[0]);
    expect(grants[1]?.agents.filter((n) => n.parentId === cRoots[0])).toHaveLength(19);
  });

  it("T11-R1: the rows of a consent that is gone are not in the answer; a user with no consent reads no grant", async () => {
    const { h, c, u, ids } = await treeWorld();
    const d = await made(h, {
      name: "Files app",
      authMethod: "client_secret_basic",
      redirectUris: [REDIRECT],
      grantTypes: ["authorization_code", "refresh_token", EXCHANGE_GRANT],
    });
    const ud = await userTokenOf(h, d, u.cookie);
    const dRoot = gidOf((await give(h, d, ud.access_token)).access_token);
    expect((await viewOf(h, u.cookie)).grants.map((g) => g.clientId)).toEqual([d.id, c.id]);
    const res = await h.auth.handle(revokePost({ clientId: d.id }, u.cookie));
    expect(res.status).toBe(200);
    // The ended row of D stays until the sweep, but no consent of D is in the answer.
    expect(await endOf(h, dRoot)).toMatchObject({ endReason: "consent", live: false });
    const { grants } = await viewOf(h, u.cookie);
    expect(grants.map((g) => g.clientId)).toEqual([c.id]);
    expect(JSON.stringify(grants)).not.toContain(dRoot);
    expect(allNodes(grants[0]?.agents ?? []).map((n) => n.id)).toEqual([
      ids.R,
      ids.A,
      ids.A1,
      ids.S,
    ]);
    const v = await signedIn(h, "bob@example.com");
    const none = await callsOf(h, async () => h.auth.api.oauth?.grants({ userId: v.user.id }));
    expect(none.value).toEqual({ ok: true, value: [] });
    expect(none.calls).toEqual(["findMany:oauthConsent"]);
  });

  it("M1 and T11-R2: 210 rows of a gone consent take no place in the cap: the 3 rows of a live consent show, and agentsTruncated is false", async () => {
    const h = world();
    const c = await delegator(h);
    const x = await made(h, {
      name: "Busy app",
      authMethod: "client_secret_basic",
      redirectUris: [REDIRECT],
      grantTypes: ["authorization_code", "refresh_token", EXCHANGE_GRANT],
    });
    const u = await signedIn(h);
    const uc = await userTokenOf(h, c, u.cookie);
    h.clock.advance(1);
    const ux = await userTokenOf(h, x, u.cookie);
    // The 3 rows of C are the oldest; then X makes 10 roots with 20 children each.
    const root = await give(h, c, uc.access_token);
    const kids = [await give(h, c, root.access_token), await give(h, c, root.access_token)];
    for (let i = 0; i < 10; i++) {
      const r = await give(h, x, ux.access_token);
      for (let j = 0; j < 20; j++) await give(h, x, r.access_token);
    }
    expect(await h.storage.findMany("agentGrant", [])).toHaveLength(213);
    expect(
      (await h.auth.handle(revokePost({ clientId: x.id }, u.cookie))).status,
      "the consent revoke of X",
    ).toBe(200);
    const { grants } = await viewOf(h, u.cookie);
    expect(grants.map((g) => [g.clientId, g.agentsTruncated])).toEqual([[c.id, false]]);
    expect(allNodes(grants[0]?.agents ?? []).map((n) => n.id)).toEqual([
      gidOf(root.access_token),
      ...kids.map((k) => gidOf(k.access_token)).reverse(),
    ]);
  });

  it("T11-R2: the order is by id: two grants of one millisecond come id first, with the clock held", async () => {
    const { h, c, u, ut } = await treeWorld();
    const at = h.clock.now().getTime();
    const one = await give(h, c, ut.access_token);
    h.clock.advance(-1);
    const two = await give(h, c, ut.access_token);
    h.clock.advance(-1);
    const pair = [gidOf(one.access_token), gidOf(two.access_token)];
    for (const id of pair) expect((await grantOf(h, id)).createdAt.getTime()).toBe(at);
    const top = (await viewOf(h, u.cookie)).grants[0]?.agents.map((n) => n.id) ?? [];
    expect(top.slice(0, 2)).toEqual([...pair].sort().reverse());
  });

  /**
   * User U with 46 consents of metadata document clients, whose ids make two chunks of the list
   * of the port, and `grant`, which writes a grant row of client `i` at the time `at`, as a
   * delegation writes it: a root, or a child of `parent`.
   */
  async function chunkWorld() {
    const h = world();
    const u = await signedIn(h);
    const now = h.clock.now();
    // 46 metadata document clients with ids of 2000 characters: about 92 000 bytes of JSON.
    const url = (i: number) => `https://agent${i}.example.com/${"m".repeat(1960)}/client.json`;
    for (let i = 0; i < 46; i++) {
      await h.storage.create("oauthClient", {
        id: url(i),
        kind: "cimd",
        name: `Agent ${i}`,
        redirectUris: [REDIRECT],
        lastSeenAt: now,
        createdAt: now,
        updatedAt: now,
        authMethod: "none",
        secretHash: null,
        secretExpiresAt: null,
        previousSecretHash: null,
        previousSecretUntil: null,
        jwks: null,
        jwksUri: null,
        grantTypes: ["authorization_code", "refresh_token"],
        credentialsScopes: [],
        introspect: false,
        postLogoutRedirectUris: [],
        backchannelLogoutUri: null,
        backchannelLogoutSessionRequired: false,
        subjectType: "public",
        dpopBound: false,
      });
      await h.storage.create("oauthConsent", {
        id: `consent-${i}`,
        userId: u.user.id,
        clientId: url(i),
        scopes: ["read"],
        delegateAt: null,
        createdAt: new Date(now.getTime() - i),
        updatedAt: now,
      });
    }
    const grant = (i: number, at: number, parent?: { id: string; path: string }) => {
      const id = agentGrantId(new Date(at));
      return h.storage
        .create("agentGrant", {
          id,
          rootId: parent ? (parent.path.split("/")[0] ?? id) : id,
          parentId: parent?.id ?? null,
          path: `${parent?.path ?? ""}${id}/`,
          depth: parent ? 2 : 1,
          userId: u.user.id,
          clientId: url(i),
          rootClientId: url(i),
          agentName: "sorter",
          purpose: "sort mail",
          scopes: ["read"],
          resource: RESOURCE,
          expiresAt: new Date(at + DAY_MS),
          endedAt: null,
          endReason: null,
          endedBy: null,
          dpopJkt: null,
          unitsTotal: null,
          unitsLeft: null,
          perMinute: null,
          children: 0,
          seq: 0,
          taintedAt: null,
          taintedBy: null,
          tripDueAt: null,
          tripOwed: null,
          createdAt: new Date(at),
          updatedAt: new Date(at),
        })
        .then(() => ({ id, path: `${parent?.path ?? ""}${id}/` }));
    };
    return { h, u, now, url, grant };
  }

  it("T11-R2: consent ids past one list of the port (90 000 bytes) take one read for each chunk, merged by id", async () => {
    const { h, u, now, url, grant } = await chunkWorld();
    // A root of the first and of the last client: they fall in two chunks of the list.
    const old = (await grant(0, now.getTime() - 10)).id;
    const recent = (await grant(45, now.getTime() - 5)).id;
    const r = await callsOf(h, async () => h.auth.api.oauth?.grants({ userId: u.user.id }));
    expect(r.calls.filter((x) => x === "findMany:agentGrant")).toHaveLength(2);
    const grants = r.value?.ok ? r.value.value : [];
    expect(grants).toHaveLength(46);
    const shown = grants.flatMap((g) => g.agents.map((n) => [g.clientId, n.id]));
    expect(shown).toEqual([
      [url(0), old],
      [url(45), recent],
    ]);
    expect(grants.every((g) => !g.agentsTruncated)).toBe(true);
  });

  it("review M5: 300 rows over the two chunks, the newest in chunk 2: the newest 200 show in id order, and agentsTruncated is true", async () => {
    const { h, u, now, url, grant } = await chunkWorld();
    // The consents come newest first, so client 0 is in chunk 1 and client 45 in chunk 2.
    const [first, second] = listChunks(Array.from({ length: 46 }, (_, i) => url(i)));
    expect([first?.includes(url(0)), second?.includes(url(45))]).toEqual([true, true]);
    // 150 rows of client 0, then 150 newer rows of client 45: 10 roots of 15 rows each.
    let at = now.getTime() - 1000;
    const made: { id: string; client: number }[] = [];
    for (const client of [0, 45])
      for (let r = 0; r < 10; r++) {
        const root = await grant(client, at++);
        made.push({ id: root.id, client });
        for (let k = 0; k < 14; k++)
          made.push({ id: (await grant(client, at++, root)).id, client });
      }
    expect(made).toHaveLength(300);
    const listed = await h.auth.api.oauth?.grants({ userId: u.user.id });
    const grants = listed?.ok ? listed.value : [];
    expect(grants.every((g) => g.agentsTruncated)).toBe(true);
    const shownOf = (i: number) =>
      allNodes(grants.find((g) => g.clientId === url(i))?.agents ?? []).map((n) => n.id);
    const newest = made
      .map((m) => m.id)
      .sort()
      .reverse()
      .slice(0, AGENT_TREE_LIST_MAX);
    // All 150 rows of client 45 and the newest 50 of client 0 show, newest first in each tree.
    expect([shownOf(45).length, shownOf(0).length]).toEqual([150, 50]);
    expect([...shownOf(45), ...shownOf(0)].sort().reverse()).toEqual(newest);
    // Client 0 keeps roots 7 to 9 with their children, and the 5 newest children of root 6.
    // Root 6 is cut, so those 5 stay at the top, after the 3 newer roots, with its id as parent.
    const zero = grants.find((g) => g.clientId === url(0))?.agents ?? [];
    expect(zero.map((n) => n.children.length)).toEqual([14, 14, 14, 0, 0, 0, 0, 0]);
    const root6 = made.filter((m) => m.client === 0)[6 * 15]?.id;
    expect(zero.slice(3).every((n) => n.parentId === root6)).toBe(true);
    const tops = zero.map((n) => n.id);
    expect(tops).toEqual([...tops].sort().reverse());
  });
});

/**
 * A pending approval of `grant`, with the fields that the ask of the use check writes (plan 14c,
 * state table row "none to pending", and the conformance row of schema version 22): the id of
 * `newId`, the user and the holder of the grant, the hash of `details`, `expiresAt` the time
 * plus `ttlMinutes`, and `notifyDueAt` null, because the world has no notify port (P-R3). The
 * use check of Task 4 writes no row yet, so the test writes it. Then the clock moves 1 ms.
 */
async function asked(
  h: World,
  grant: AgentGrantRow,
  tool = "save",
  summary: string | null = "s",
): Promise<AgentApprovalRow> {
  const now = h.clock.now();
  const ttl = h.config.agents?.approval?.ttlMinutes;
  const detailsHash = await detailsHashOf({ note: newId(now) });
  if (ttl === undefined || detailsHash === null) throw new Error("no approval config");
  const row: AgentApprovalRow = {
    id: `${AGENT_APPROVAL_PREFIX}${newId(now)}`,
    grantId: grant.id,
    userId: grant.userId,
    clientId: grant.clientId,
    tool,
    summary,
    detailsHash,
    state: "pending",
    expiresAt: new Date(now.getTime() + ttl * 60_000),
    decidedAt: null,
    notifyDueAt: null,
    createdAt: now,
    updatedAt: now,
  };
  await h.storage.create("agentApproval", row);
  h.clock.advance(1);
  return row;
}

/**
 * The decide of the user (contract section 3.1): one update where `state` is `pending`, the
 * user is the approver, and `expiresAt` is after now. Task 5 writes `decideApproval`; this is
 * its update, so the row has a state that the product reaches.
 */
async function decided(h: World, row: AgentApprovalRow, state: "approved" | "denied") {
  const now = h.clock.now();
  const where = [
    { field: "id" as const, op: "eq" as const, value: row.id },
    { field: "state" as const, op: "eq" as const, value: "pending" },
    { field: "userId" as const, op: "eq" as const, value: row.userId },
    { field: "expiresAt" as const, op: "gt" as const, value: now },
  ];
  expect(
    await h.storage.update("agentApproval", where, { state, decidedAt: now, updatedAt: now }),
  ).toBe(1);
}

/** The consume before the spend (contract section 3.1, ruling A8): `approved` to `used`. */
async function consumed(h: World, row: AgentApprovalRow) {
  const now = h.clock.now();
  const where = [
    { field: "id" as const, op: "eq" as const, value: row.id },
    { field: "state" as const, op: "eq" as const, value: "approved" },
    { field: "expiresAt" as const, op: "gt" as const, value: now },
  ];
  expect(await h.storage.update("agentApproval", where, { state: "used", updatedAt: now })).toBe(1);
}

/** The wire form of a pending approval. */
const approvalJson = (r: AgentApprovalRow): ApprovalJson => ({
  id: r.id,
  tool: r.tool,
  summary: r.summary,
  createdAt: r.createdAt.toISOString(),
  expiresAt: r.expiresAt.toISOString(),
});

/**
 * The body of `GET /oauth/grants` for `cookie`, parsed by the answer schema of the route contract
 * (review M3). The OpenAPI document comes from that schema, so a wrong field type fails here.
 */
async function contractBody(h: Handle, cookie: string): Promise<unknown> {
  const res = await h.auth.handle(get("/auth/oauth/grants", { cookie }));
  const body: unknown = await res.json();
  const parsed = ROUTE_CONTRACT["GET /oauth/grants"].answer.schema.safeParse(body);
  expect(parsed.error?.issues ?? []).toEqual([]);
  expect(parsed.data).toEqual(body);
  return body;
}

/** The approvals of each node of the view of `cookie`, by node id. */
async function approvalsOf(h: Handle, cookie: string): Promise<Record<string, ApprovalJson[]>> {
  const { grants } = await viewOf(h, cookie);
  const out: Record<string, ApprovalJson[]> = {};
  for (const g of grants) for (const n of allNodes(g.agents)) out[n.id] = n.approvals;
  return out;
}

describe("the pending approvals of the tree view (plan 14c Task 7, rulings A12 and A22)", () => {
  // User U holds G (root R) and H (root S) under the consent of C. V holds W.
  it("pending: R pending on G (tool save, summary s): node G has approvals [{ id, tool, summary, createdAt, expiresAt }] as ISO text; approvalsTruncated false", async () => {
    const { h, u, ids } = await treeWorld();
    const r = await asked(h, await grantOf(h, ids.R), "save", "s");
    const { status, grants } = await viewOf(h, u.cookie);
    expect(status).toBe(200);
    expect(grants.map((g) => g.approvalsTruncated)).toEqual([false]);
    const nodes = allNodes(grants[0]?.agents ?? []);
    expect(nodes.find((n) => n.id === ids.R)?.approvals).toEqual([
      {
        id: r.id,
        tool: "save",
        summary: "s",
        createdAt: r.createdAt.toISOString(),
        expiresAt: r.expiresAt.toISOString(),
      },
    ]);
    for (const n of nodes) expect(Object.keys(n)).toEqual(NODE_KEYS);
    expect(nodes.filter((n) => n.approvals.length > 0).map((n) => n.id)).toEqual([ids.R]);
    // In process each date is a Date (ruling C16), and no key holds the hash or the user.
    const listed = await h.auth.api.oauth?.grants({ userId: u.user.id });
    const grant = listed?.ok ? listed.value[0] : undefined;
    expect(grant?.approvalsTruncated).toBe(false);
    expect(grant?.agents.find((n) => n.id === ids.R)?.approvals).toEqual([
      { id: r.id, tool: "save", summary: "s", createdAt: r.createdAt, expiresAt: r.expiresAt },
    ]);
    expect(JSON.stringify(grants)).not.toContain(r.detailsHash);
    // The contract schema of the route takes the real answer with the approval node.
    expect(await contractBody(h, u.cookie)).toEqual({ grants });
  });

  it("not pending: rows approved, denied, used, and pending past expiresAt on G show approvals []", async () => {
    const { h, u, ids } = await treeWorld();
    const g = await grantOf(h, ids.R);
    const approved = await asked(h, g, "save");
    const denied = await asked(h, g, "send");
    const used = await asked(h, g, "move");
    await decided(h, approved, "approved");
    await decided(h, denied, "denied");
    await decided(h, used, "approved");
    await consumed(h, used);
    const states = async () =>
      (await h.storage.findMany("agentApproval", [])).map((r) => r.state).sort();
    expect(await states()).toEqual(["approved", "denied", "used"]);
    expect((await approvalsOf(h, u.cookie))[ids.R]).toEqual([]);
    // A pending row at its expiresAt exactly is past its end (ruling A9): the view drops it.
    const late = await asked(h, g, "late");
    expect((await approvalsOf(h, u.cookie))[ids.R]).toEqual([approvalJson(late)]);
    h.clock.advance(late.expiresAt.getTime() - h.clock.now().getTime());
    expect(h.clock.now().getTime()).toBe(late.expiresAt.getTime());
    expect(await states()).toEqual(["approved", "denied", "pending", "used"]);
    expect((await approvalsOf(h, u.cookie))[ids.R]).toEqual([]);
  });

  it("order: two pending rows on G show newest first", async () => {
    const { h, u, ids } = await treeWorld();
    const g = await grantOf(h, ids.R);
    // The older ask had no summary: the route answers it as null.
    const older = await asked(h, g, "save", null);
    const newer = await asked(h, g, "send");
    expect(newer.createdAt.getTime()).toBeGreaterThan(older.createdAt.getTime());
    expect((await approvalsOf(h, u.cookie))[ids.R]).toEqual([
      approvalJson(newer),
      approvalJson(older),
    ]);
    // The contract schema takes the summary null too.
    await contractBody(h, u.cookie);
  });

  it("cross user: a pending row on W of V never shows to U; a row of V on the grant id of G (a forged write) never shows either", async () => {
    const { h, c, u, ids } = await treeWorld();
    const v = await signedIn(h, "bob@example.com");
    const vt = await userTokenOf(h, c, v.cookie);
    const w = gidOf((await give(h, c, vt.access_token)).access_token);
    const ofV = await asked(h, await grantOf(h, w));
    // The model of an attacker's write: no writer of core makes a row whose user is not the
    // user of its grant. The read of the view has `userId` eq, so the row stays out.
    const forged: AgentApprovalRow = {
      ...ofV,
      id: `${AGENT_APPROVAL_PREFIX}${newId(h.clock.now())}`,
      grantId: ids.R,
    };
    await h.storage.create("agentApproval", forged);
    const ofU = await approvalsOf(h, u.cookie);
    expect(Object.values(ofU).flat()).toEqual([]);
    const { grants } = await viewOf(h, u.cookie);
    for (const id of [ofV.id, forged.id, v.user.id])
      expect(JSON.stringify(grants)).not.toContain(id);
    // V sees its own row on W, and not the forged row: its view has no node G.
    expect(await approvalsOf(h, v.cookie)).toEqual({ [w]: [approvalJson(ofV)] });
  });

  it("truncated: 101 pending rows on G, H, and 32 more grants (at most 3 each) give 100 rows in the nodes, the newest, and approvalsTruncated true on each grant", async () => {
    const { h, c, u, ut, ids } = await treeWorld();
    // A second consent, D, with no grant: the flag is on each grant of the answer.
    const d = await made(h, {
      name: "Files app",
      authMethod: "client_secret_basic",
      redirectUris: [REDIRECT],
      grantTypes: ["authorization_code", "refresh_token", EXCHANGE_GRANT],
    });
    await userTokenOf(h, d, u.cookie);
    // Ruling A11 (1) keeps at most AGENT_APPROVALS_PENDING_MAX (3) pending rows on one grant,
    // so 101 rows need 34 grants of U (review M2): the 4 of the tree and 30 more roots.
    const roots: string[] = [];
    for (let i = 0; i < 30; i++)
      roots.push(gidOf((await give(h, c, ut.access_token)).access_token));
    const grants = [ids.R, ids.A, ids.A1, ids.S, ...roots];
    expect(grants).toHaveLength(34);
    // Row i goes to grant i mod 34: rows 0 to 99 give 3 rows to grants 0 to 31 and 2 to the
    // other 2. Row 100 is the third row of the last grant. Each ask is 1 ms after the last.
    const rows: AgentApprovalRow[] = [];
    const ask = async (i: number) =>
      rows.push(await asked(h, await grantOf(h, grants[i % 34] ?? ""), `tool${i}`));
    for (let i = 0; i < AGENT_APPROVALS_VIEW_MAX; i++) await ask(i);
    const view = async () => {
      const { grants: listed } = await viewOf(h, u.cookie);
      const nodes = listed.flatMap((x) => allNodes(x.agents));
      return {
        flags: listed.map((x) => [x.clientId, x.approvalsTruncated]),
        byNode: Object.fromEntries(
          grants.map((id) => [id, nodes.find((n) => n.id === id)?.approvals.map((a) => a.id)]),
        ),
        count: nodes.reduce((n, x) => n + x.approvals.length, 0),
      };
    };
    const newestOf = (of: string, list: readonly AgentApprovalRow[]) =>
      list
        .filter((r) => r.grantId === of)
        .map((r) => r.id)
        .reverse();
    const full = await view();
    expect(full.count).toBe(AGENT_APPROVALS_VIEW_MAX);
    expect(full.flags).toEqual([
      [d.id, false],
      [c.id, false],
    ]);
    // The 101st row: the oldest row goes, and the flag is true on each grant.
    await ask(AGENT_APPROVALS_VIEW_MAX);
    const all = await h.storage.findMany("agentApproval", []);
    expect(all).toHaveLength(AGENT_APPROVALS_VIEW_MAX + 1);
    const perGrant = new Map<string, number>();
    for (const r of all) perGrant.set(r.grantId, (perGrant.get(r.grantId) ?? 0) + 1);
    expect(Math.max(...perGrant.values())).toBe(AGENT_APPROVALS_PENDING_MAX);
    const cut = await view();
    expect(cut.count).toBe(AGENT_APPROVALS_VIEW_MAX);
    expect(cut.flags).toEqual([
      [d.id, true],
      [c.id, true],
    ]);
    const shown = rows.slice(1);
    expect(cut.byNode).toEqual(Object.fromEntries(grants.map((id) => [id, newestOf(id, shown)])));
    expect(cut.byNode[ids.R]).not.toContain(rows[0]?.id);
    expect(cut.byNode[ids.R]).toHaveLength(2);
  });

  it("off: with approval false a pending row shows approvals [] and approvalsTruncated false, with 0 reads of agentApproval", async () => {
    const { h, u, ids } = await treeWorld();
    const r = await asked(h, await grantOf(h, ids.R));
    expect((await approvalsOf(h, u.cookie))[ids.R]).toEqual([approvalJson(r)]);
    const off = oauthHandle({
      oauth: OAUTH,
      agents: { approval: false },
      storage: h.config.storage,
      clock: h.clock,
    });
    const { value, calls } = await callsOf(h, async () =>
      off.auth.api.oauth?.grants({ userId: u.user.id }),
    );
    const grants = value?.ok ? value.value : [];
    expect(grants.map((g) => g.approvalsTruncated)).toEqual([false]);
    const nodes = grants.flatMap((g) => allNodes(g.agents));
    expect(nodes.map((n) => n.id).sort()).toEqual(Object.values(ids).sort());
    for (const n of nodes) expect(n.approvals).toEqual([]);
    expect(calls.filter((x) => x.endsWith(":agentGrant"))).toEqual(["findMany:agentGrant"]);
    expect(calls.filter((x) => x.endsWith(":agentApproval"))).toEqual([]);
  });

  it("calls: with approval on, U with grants pays the calls of a6f34f019 plus 1, one read of agentApproval with userId, expiresAt, and state", async () => {
    const { h, u, ids } = await treeWorld();
    await asked(h, await grantOf(h, ids.R));
    const { calls } = await callsOf(h, async () => h.auth.api.oauth?.grants({ userId: u.user.id }));
    // At a6f34f019: the consents, the live refresh rows, the grant read, and the names.
    expect(calls).toEqual([
      "findMany:oauthConsent",
      "findMany:oauthToken",
      "findMany:agentGrant",
      "findMany:agentApproval",
      "findMany:oauthClient",
    ]);
    // The where and the options of the approval read, as the engine sends them (ruling A22).
    const where: unknown[] = [];
    const base = h.config.storage;
    const seen: StorageAdapter = new Proxy(base, {
      get(target, key, receiver) {
        if (key !== "findMany") return Reflect.get(target, key, receiver);
        return (model: ModelName, w: unknown, o: unknown) => {
          if (model === "agentApproval") where.push({ w, o });
          return (base.findMany as (m: ModelName, w: unknown, o: unknown) => unknown)(model, w, o);
        };
      },
    });
    expect((await listGrants({ ...h.config, storage: seen }, { userId: u.user.id })).ok).toBe(true);
    expect(where).toEqual([
      {
        w: [
          { field: "userId", op: "eq", value: u.user.id },
          { field: "expiresAt", op: "gt", value: h.clock.now() },
          { field: "state", op: "eq", value: "pending" },
        ],
        // Final review of plan 14c, item 30: the order of the index [userId, expiresAt], so
        // the limit bounds the rows that the store reads.
        o: {
          sort: { field: "expiresAt", dir: "desc", notNull: true },
          limit: AGENT_APPROVALS_VIEW_MAX + 1,
        },
      },
    ]);
  });
});

/** The form of a write of the tool "save" that asks for an approval of the action `k`. */
const askForm = (token: string, k: number) => ({
  token,
  tool: "save",
  effect: "write",
  approval: "always",
  details: JSON.stringify({ path: `${k}.txt` }),
});

/** One ask of the action `k` through the use route by the resource server `rs`: its id. */
async function askedVia(h: Handle, rs: Client, token: string, k: number): Promise<string> {
  const res = await h.auth.handle(usePost(askForm(token, k), { authorization: rs.auth }));
  const body = (await res.json()) as Record<string, unknown>;
  expect(body.decision).toBe("wait");
  return String(body.approval_id);
}

/** The approval row `id`, read with no count. */
async function approvalRow(h: World, id: string): Promise<AgentApprovalRow> {
  const row = await h.storage.findOne("agentApproval", [{ field: "id", op: "eq", value: id }]);
  if (!row) throw new Error(`no approval ${id}`);
  return row;
}

describe("the approvals of a grant that is not live (final review of plan 14c, items 4 and 30)", () => {
  it("revoke: an ask on R and on S through the use route, then U revokes R: node R (and its subtree) shows approvals [], node S keeps its row; the row of R stays pending and live", async () => {
    const { h, u, ids, tokens } = await treeWorld();
    const rs = await resourceServer(h);
    const onR = await askedVia(h, rs, tokens[2]?.access_token ?? "", 0);
    const onS = await askedVia(h, rs, tokens[1]?.access_token ?? "", 1);
    const before = await approvalsOf(h, u.cookie);
    expect(before[ids.R]?.map((a) => a.id)).toEqual([onR]);
    expect(before[ids.S]?.map((a) => a.id)).toEqual([onS]);
    const revoked = await h.auth.handle(revokePost({ grantId: ids.R }, u.cookie));
    expect(await answerOf(revoked)).toEqual({ status: 200, body: { ok: true } });
    expect((await grantOf(h, ids.R)).endedAt).not.toBeNull();
    // The row of R is still pending and not past its end: only the grant ended.
    const row = await approvalRow(h, onR);
    expect(row.state).toBe("pending");
    expect(row.expiresAt.getTime()).toBeGreaterThan(h.clock.now().getTime());
    const after = await approvalsOf(h, u.cookie);
    expect(after[ids.R]).toEqual([]);
    expect(after[ids.S]).toEqual([approvalJson(await approvalRow(h, onS))]);
    const { grants } = await viewOf(h, u.cookie);
    expect(grants.map((g) => g.approvalsTruncated)).toEqual([false]);
    expect(JSON.stringify(grants)).not.toContain(onR);
  });

  it("expired: a root of 60 s with an ask, then the clock 61 s on: the row stays pending and ends with its grant, so the read of the view does not take it, and the node shows approvals []", async () => {
    const { h, c, u, ut } = await treeWorld();
    const rs = await resourceServer(h);
    const short = await give(h, c, ut.access_token, { expires_in: "60" });
    const gid = gidOf(short.access_token);
    const id = await askedVia(h, rs, short.access_token, 0);
    expect((await approvalsOf(h, u.cookie))[gid]?.map((a) => a.id)).toEqual([id]);
    h.clock.advance(61_000);
    const grant = await grantOf(h, gid);
    expect(grant.endedAt).toBeNull();
    expect(grant.expiresAt.getTime()).toBeLessThan(h.clock.now().getTime());
    // Final fix wave, item 18 of lane FA: an approval ends no later than its grant. So at
    // +61 s the row is past its own end, and it stays pending (ruling A9).
    const row = await approvalRow(h, id);
    expect(row.state).toBe("pending");
    expect(row.expiresAt).toEqual(grant.expiresAt);
    // The row is past its own end, so the read of the pending rows does not take it. The
    // filter of the live grants after the read does not decide it.
    const taken: string[] = [];
    const base = h.config.storage;
    const seen: StorageAdapter = new Proxy(base, {
      get(target, key, receiver) {
        if (key !== "findMany") return Reflect.get(target, key, receiver);
        return async (model: ModelName, w: unknown, o: unknown) => {
          const find = base.findMany as (m: ModelName, w: unknown, o: unknown) => Promise<unknown>;
          const rows = await find(model, w, o);
          if (model === "agentApproval")
            for (const r of rows as AgentApprovalRow[]) taken.push(r.id);
          return rows;
        };
      },
    });
    expect((await listGrants({ ...h.config, storage: seen }, { userId: u.user.id })).ok).toBe(true);
    expect(taken).toEqual([]);
    expect((await approvalsOf(h, u.cookie))[gid]).toEqual([]);
  });

  it("fill: 102 pending rows of 34 revoked roots end after the one pending row of S: the read of 101 holds only rows of ended grants, so S shows approvals [] and approvalsTruncated is true", async () => {
    const { h, c, u, ut, ids, tokens } = await treeWorld();
    const rs = await resourceServer(h);
    const onS = await askedVia(h, rs, tokens[1]?.access_token ?? "", 0);
    h.clock.advance(1);
    // AGENT_APPROVALS_PENDING_MAX (3) rows on each root: 34 roots give 102 rows, each with a
    // later end than the row of S.
    const roots: TokenAnswer[] = [];
    for (let i = 0; i < 34; i++) roots.push(await give(h, c, ut.access_token));
    let k = 1;
    for (const root of roots)
      for (let i = 0; i < AGENT_APPROVALS_PENDING_MAX; i++)
        await askedVia(h, rs, root.access_token, k++);
    const all = await approvalsOf(h, u.cookie);
    expect(Object.values(all).flat()).toHaveLength(AGENT_APPROVALS_VIEW_MAX);
    for (const root of roots) {
      const res = await h.auth.handle(revokePost({ grantId: gidOf(root.access_token) }, u.cookie));
      expect(res.status).toBe(200);
    }
    const { grants } = await viewOf(h, u.cookie);
    const nodes = grants.flatMap((g) => allNodes(g.agents));
    // No row of an ended grant shows. The row of S is live, and the read did not reach it:
    // the flag says that the list is cut.
    expect(nodes.flatMap((n) => n.approvals)).toEqual([]);
    expect(nodes.find((n) => n.id === ids.S)?.approvals).toEqual([]);
    expect((await approvalRow(h, onS)).state).toBe("pending");
    expect(grants.map((g) => g.approvalsTruncated)).toEqual([true]);
  });

  it("order (item 30): the view lists by the end of each row, the latest end first; a row of a longer ttlMinutes asked first shows before a later row of a shorter one", async () => {
    const { h, u, ids, tokens } = await treeWorld();
    const rs = await resourceServer(h);
    // A deploy with ttlMinutes 60 asks first; then the same storage under ttlMinutes 10.
    const long = oauthHandle({
      oauth: OAUTH,
      agents: { approval: { ttlMinutes: 60 } },
      storage: h.config.storage,
      clock: h.clock,
    });
    const first = await askedVia(long, rs, tokens[2]?.access_token ?? "", 0);
    h.clock.advance(60_000);
    const second = await askedVia(h, rs, tokens[2]?.access_token ?? "", 1);
    const [a, b] = [await approvalRow(h, first), await approvalRow(h, second)];
    expect(a.createdAt.getTime()).toBeLessThan(b.createdAt.getTime());
    expect(a.expiresAt.getTime()).toBeGreaterThan(b.expiresAt.getTime());
    expect((await approvalsOf(h, u.cookie))[ids.R]).toEqual([approvalJson(a), approvalJson(b)]);
  });
});

describe("the revoke of one grant (plan 14a Task 11, review focus line 10)", () => {
  it("revoke one: POST {grantId: A} as U ends A and A1 with user by U; R and S stay live; one agents.end", async () => {
    const { h, u, ids } = await treeWorld();
    const before = (await treeEnds(h)).length;
    const res = await h.auth.handle(revokePost({ grantId: ids.A }, u.cookie));
    expect(await answerOf(res)).toEqual({ status: 200, body: { ok: true } });
    const userEnd = { endReason: "user", endedBy: u.user.id, live: false };
    expect(await endOf(h, ids.A)).toEqual(userEnd);
    expect(await endOf(h, ids.A1)).toEqual(userEnd);
    expect(await endOf(h, ids.R)).toEqual({ endReason: null, endedBy: null, live: true });
    expect(await endOf(h, ids.S)).toEqual({ endReason: null, endedBy: null, live: true });
    expect((await treeEnds(h)).slice(before)).toMatchObject([{ reason: "user", count: 2 }]);
    // A second revoke of the same grant ends nothing and emits no event.
    expect(await answerOf(await h.auth.handle(revokePost({ grantId: ids.A }, u.cookie)))).toEqual({
      status: 200,
      body: { ok: true },
    });
    expect((await treeEnds(h)).slice(before)).toHaveLength(1);
  });

  it("R18: a child of A that commits while the first end runs ends at the second run, and the event counts both runs", async () => {
    const { h, u, ids } = await treeWorld();
    const a = await grantOf(h, ids.A);
    let updates = 0;
    let late: AgentGrantRow | null = null;
    h.meter.before = async (call) => {
      if (call !== "update:agentGrant" || ++updates !== 2) return;
      // A delegation that passed its parent check before the first end commits now.
      const id = agentGrantId(h.clock.now());
      late = {
        ...a,
        id,
        parentId: a.id,
        path: childPath(a, id),
        depth: a.depth + 1,
        unitsTotal: null,
        unitsLeft: null,
        perMinute: null,
        children: 0,
        endedAt: null,
        endReason: null,
        endedBy: null,
        createdAt: h.clock.now(),
        updatedAt: h.clock.now(),
      };
      await h.storage.create("agentGrant", late);
    };
    const before = (await treeEnds(h)).length;
    expect(await answerOf(await h.auth.handle(revokePost({ grantId: ids.A }, u.cookie)))).toEqual({
      status: 200,
      body: { ok: true },
    });
    h.meter.before = undefined;
    expect(updates).toBe(2);
    expect(await endOf(h, (late as AgentGrantRow | null)?.id ?? "")).toEqual({
      endReason: "user",
      endedBy: u.user.id,
      live: false,
    });
    // One event for each committed run: the first (2) and the second (1) (final review M3).
    expect((await treeEnds(h)).slice(before)).toMatchObject([
      { reason: "user", count: 2 },
      { reason: "user", count: 1 },
    ]);
  });

  it("cross user (review line 10): V sends the grant id of A, then reads its grants: ok, A live, no row of U, no event, one read", async () => {
    const { h, c, u, ids } = await treeWorld();
    const v = await signedIn(h, "bob@example.com");
    const vt = await userTokenOf(h, c, v.cookie);
    const vRoot = gidOf((await give(h, c, vt.access_token)).access_token);
    const eventsBefore = (await h.events()).length;
    const cross = await callsOf(h, () => h.auth.handle(revokePost({ grantId: ids.A }, v.cookie)));
    expect(await answerOf(cross.value)).toEqual({ status: 200, body: { ok: true } });
    const unknown = await callsOf(h, () =>
      h.auth.handle(revokePost({ grantId: unknownId() }, v.cookie)),
    );
    expect(await answerOf(unknown.value)).toEqual({ status: 200, body: { ok: true } });
    // The same storage calls for a grant of another user and for an unknown id: one read by id.
    expect(cross.calls).toEqual(unknown.calls);
    expect(cross.calls.filter((x) => x.endsWith(":agentGrant"))).toEqual(["findOne:agentGrant"]);
    expect(cross.calls.filter((x) => /^(create|update|delete|transaction)/.test(x))).toEqual(
      unknown.calls.filter((x) => /^(create|update|delete|transaction)/.test(x)),
    );
    for (const id of [ids.A, ids.A1, ids.R])
      expect(await endOf(h, id)).toEqual({ endReason: null, endedBy: null, live: true });
    // The two requests emit their request events only, and no event names U or a grant of U.
    const emitted = (await h.events()).slice(eventsBefore);
    expect(emitted.map((e) => e.name)).toEqual(["request", "request"]);
    for (const id of [u.user.id, ids.A]) expect(JSON.stringify(emitted)).not.toContain(id);
    const { grants } = await viewOf(h, v.cookie);
    expect(allNodes(grants[0]?.agents ?? []).map((n) => n.id)).toEqual([vRoot]);
    const text = JSON.stringify(grants);
    for (const id of [u.user.id, ids.A, ids.A1, ids.R, ids.S]) expect(text).not.toContain(id);
  });

  it("unknown and malformed: ag_x, an unknown id, a control character, and 10 000 characters answer ok and end nothing; a malformed id reads no row", async () => {
    const { h, u, ids } = await treeWorld();
    const cases = [
      { grantId: "ag_x", reads: 0 },
      { grantId: unknownId(), reads: 1 },
      { grantId: `${ids.A}\u0001`, reads: 0 },
      { grantId: `\u0007${ids.A}`, reads: 0 },
      { grantId: `ag_${"A".repeat(9997)}`, reads: 0 },
      { grantId: "", reads: 0 },
    ];
    for (const { grantId, reads } of cases) {
      const r = await callsOf(h, () => h.auth.handle(revokePost({ grantId }, u.cookie)));
      expect({ grantId: grantId.slice(0, 40), answer: await answerOf(r.value) }).toEqual({
        grantId: grantId.slice(0, 40),
        answer: { status: 200, body: { ok: true } },
      });
      expect(r.calls.filter((x) => x.endsWith(":agentGrant"))).toHaveLength(reads);
    }
    for (const id of Object.values(ids))
      expect(await endOf(h, id)).toEqual({ endReason: null, endedBy: null, live: true });
  });

  it("both, neither, a wrong type, and a NUL: 400 invalid_body each, and nothing ends", async () => {
    const { h, c, u, ids } = await treeWorld();
    const bodies = [
      { clientId: c.id, grantId: ids.A },
      {},
      { grantId: 7 },
      { grantId: null },
      { grantId: [ids.A] },
      { grantId: `${ids.A}\u0000` },
    ];
    for (const body of bodies)
      expect(await answerOf(await h.auth.handle(revokePost(body, u.cookie)))).toEqual({
        status: 400,
        body: { error: "invalid_body" },
      });
    const api = h.auth.api.oauth;
    // M2: the input type takes one form, so both keys and neither key fail the type check.
    const user = { userId: u.user.id };
    // @ts-expect-error both keys
    const both = api?.revoke({ ...user, clientId: c.id, grantId: ids.A });
    // @ts-expect-error neither key
    const neither = api?.revoke(user);
    for (const r of [both, neither])
      expect(await r).toMatchObject({ ok: false, code: "invalid_body" });
    const loose = api?.revoke as unknown as (i: unknown) => Promise<unknown>;
    for (const input of [
      { userId: u.user.id, grantId: 7 },
      { userId: 7, grantId: ids.A },
    ])
      expect(await loose(input)).toMatchObject({ ok: false, code: "invalid_body" });
    for (const id of Object.values(ids))
      expect(await endOf(h, id)).toEqual({ endReason: null, endedBy: null, live: true });
    expect(await h.storage.findMany("oauthConsent", [])).toHaveLength(1);
  });

  it("no session: both routes answer 401 unauthorized", async () => {
    const { h, ids } = await treeWorld();
    expect(await answerOf(await h.auth.handle(get("/auth/oauth/grants")))).toEqual({
      status: 401,
      body: { error: "unauthorized" },
    });
    expect(
      await answerOf(await h.auth.handle(post("/auth/oauth/grants/revoke", { grantId: ids.A }))),
    ).toEqual({ status: 401, body: { error: "unauthorized" } });
    expect(await endOf(h, ids.A)).toMatchObject({ live: true });
  });

  it("api: api.oauth.revoke({ userId: U, grantId: A }) does the same as the route; api.oauth.grants answers dates", async () => {
    const { h, u, ids } = await treeWorld();
    const before = (await treeEnds(h)).length;
    expect(await h.auth.api.oauth?.revoke({ userId: u.user.id, grantId: ids.A })).toEqual({
      ok: true,
      value: { ok: true },
    });
    const userEnd = { endReason: "user", endedBy: u.user.id, live: false };
    expect(await endOf(h, ids.A)).toEqual(userEnd);
    expect(await endOf(h, ids.A1)).toEqual(userEnd);
    expect(await endOf(h, ids.R)).toMatchObject({ live: true });
    expect((await treeEnds(h)).slice(before)).toMatchObject([{ reason: "user", count: 2 }]);
    const listed = await h.auth.api.oauth?.grants({ userId: u.user.id });
    const grant: OAuthGrantSummary | undefined = listed?.ok ? listed.value[0] : undefined;
    const a: AgentGrantNode | undefined = grant?.agents[0]?.children[0];
    expect(a?.createdAt).toBeInstanceOf(Date);
    expect(a?.endedAt).toBeInstanceOf(Date);
    expect(a?.endReason).toBe("user");
    // Another user's id ends nothing through the api either.
    const v = await signedIn(h, "bob@example.com");
    expect(await h.auth.api.oauth?.revoke({ userId: v.user.id, grantId: ids.R })).toEqual({
      ok: true,
      value: { ok: true },
    });
    expect(await endOf(h, ids.R)).toMatchObject({ live: true });
  });

  it("T10-R5: the revoke by grantId ends the grant also on a core with agents off", async () => {
    const { h, u, ids } = await treeWorld();
    const off = oauthHandle({
      oauth: OAUTH,
      agents: false,
      storage: h.config.storage,
      clock: h.clock,
    });
    expect(await off.auth.api.oauth?.revoke({ userId: u.user.id, grantId: ids.R })).toEqual({
      ok: true,
      value: { ok: true },
    });
    for (const id of [ids.R, ids.A, ids.A1])
      expect(await endOf(h, id)).toEqual({ endReason: "user", endedBy: u.user.id, live: false });
    expect(await endOf(h, ids.S)).toMatchObject({ live: true });
  });

  it("the consent revoke by clientId stays as before: it ends the trees of the consent with consent", async () => {
    const { h, c, u, ids } = await treeWorld();
    const res = await h.auth.handle(revokePost({ clientId: c.id }, u.cookie));
    expect(await answerOf(res)).toEqual({ status: 200, body: { ok: true } });
    for (const id of Object.values(ids))
      expect(await endOf(h, id)).toMatchObject({ endReason: "consent", live: false });
    expect(await h.storage.findMany("oauthConsent", [])).toEqual([]);
  });
});

describe("an impersonation session at the two routes (plan 14a Task 11)", () => {
  it("impersonation: POST /oauth/grants/revoke answers 403 impersonation_session and writes nothing; GET /oauth/grants stays a read", async () => {
    const f = await operatorFixture({
      config: {
        oauth: OAUTH,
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
    for (const body of [{ grantId: unknownId() }, { clientId: "cl_x" }])
      expect(
        await answerOf(await handle(post("/auth/oauth/grants/revoke", body, { cookie }))),
      ).toEqual({ status: 403, body: { error: "impersonation_session" } });
    expect(await dump()).toEqual(before);
    const read = await handle(get("/auth/oauth/grants", { cookie }));
    expect(await answerOf(read)).toEqual({ status: 200, body: { grants: [] } });
  });
});
