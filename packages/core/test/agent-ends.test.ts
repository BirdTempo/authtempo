import { describe, expect, it } from "vitest";
import type { AuthConfig, MailMessage } from "../src/config.js";
import { deleteAccount } from "../src/engine/account-delete.js";
import { spendUnits } from "../src/engine/agent-budget.js";
import { agentGrantId, childPath } from "../src/engine/agent-grants.js";
import { confirmEmailChange, requestEmailChange } from "../src/engine/email-change.js";
import { createClient, deleteClient } from "../src/engine/oauth-client-store.js";
import { publicClientFields } from "../src/engine/oauth-clients.js";
import { endFamilies, familyEnds } from "../src/engine/oauth-family.js";
import { ACCESS_TOKEN_URN, EXCHANGE_GRANT } from "../src/engine/oauth-grant-types.js";
import { revokeGrant } from "../src/engine/oauth-grants.js";
import type { TokenAnswer } from "../src/engine/oauth-token.js";
import { markAllAccessEnd } from "../src/engine/operator/access-end.js";
import { grantPlatformRole, revokePlatformRole } from "../src/engine/operator/platform-role.js";
import { changePassword, requestPasswordReset, resetPassword } from "../src/engine/password.js";
import { createScimToken } from "../src/engine/scim/tokens.js";
import { createSession, resolveSession } from "../src/engine/sessions.js";
import { sweepClients, sweepExpired } from "../src/engine/sweep.js";
import type { AuthEvent } from "../src/observe/port.js";
import { randomBase64Url, sha256Hex } from "../src/primitives/crypto.js";
import { newId } from "../src/primitives/ids.js";
import { decodeJws } from "../src/primitives/jwk.js";
import {
  AGENT_APPROVAL_PREFIX,
  AGENT_CHILDREN_MAX,
  AGENT_ROOTS_MAX,
  type AgentGrantRow,
} from "../src/schema.js";
import { meterOf } from "../src/storage/meter.js";
import { type StorageAdapter, StorageError } from "../src/storage/port.js";
import { USER_CHILD_MODELS } from "../src/storage/sql.js";
import { BASE_URL, post, recordCredential } from "./helpers.js";
import {
  authorized,
  basicHeader,
  type Handle,
  oauthHandle,
  pkce,
  REDIRECT,
  RESOURCE,
  registered,
  signedIn,
  tokenPost,
} from "./oauth-helpers.js";
import { OPERATOR_SECRETS } from "./operator-helpers.js";
import { FAST } from "./password-helpers.js";
import { SCIM_APP, scim } from "./scim/helpers.js";
import { acmeWithSso, ssoSignInWorld } from "./sso/sign-in-helpers.js";

/**
 * The existing ends of a user grant reach the agent grant tree (plan 14a
 * Task 10, rulings R6, R18, R19, R23). User U holds a tree under client C
 * (a root and a child) and a root under client D. A subtree that C holds
 * sits below the D root (ruling T3-R2): it hangs on the consent of U and D,
 * and a revoke of the consent of U and C ends it too (ruling F-R2).
 * The test seeds that row through the storage, with the fields that Task 7
 * writes; Task 7 makes the state reachable. User V holds a tree under C.
 */

const SCOPES = { read: "Read your mail", write: "Change your mail" };
const FULL = ["authorization_code", "refresh_token", EXCHANGE_GRANT];
const APP = { kind: "app", name: "support-tool" } as const;
const NEW_PASSWORD = "a new long password";
const DAY_MS = 86_400_000;
/** The port calls that write, so a lock can come from them. */
const WRITES = new Set(["create", "createMany", "update", "delete", "deleteRows", "lockInOrder"]);

type Tokens = TokenAnswer;

/**
 * The storage view of a test. `calls` holds each call as `method:model`
 * while it is not null. `txs` holds the writes of each outer transaction.
 * `afterTreeCommit` runs one time after the commit of the first outer
 * transaction that writes an `agentGrant` row: a rival request at that time.
 * `failAfterTree` makes the next call of a transaction after its first
 * `update:agentGrant` throw a unique key error on `identity`, one time: the
 * loser of two resets that race (review M1). `around` runs one time before
 * the first call that its `before` matches, or after the first call that its
 * `after` matches, as `method:model` with the arguments: a rival request at
 * that point of the flow (final review I1 and I2). A transaction counts as
 * the call `transaction:`.
 */
interface Meter {
  calls: string[] | null;
  txs: string[][];
  afterTreeCommit: (() => Promise<void>) | null;
  failAfterTree?: boolean;
  around?: {
    before?: (call: string, args: unknown[]) => boolean;
    after?: (call: string, args: unknown[]) => boolean;
    run: () => Promise<void>;
  } | null;
}

/** Runs the hook of `meter.around` one time when `pick` matches the call. */
async function aroundCall(
  meter: Meter,
  side: "before" | "after",
  call: string,
  args: unknown[],
): Promise<void> {
  const hook = meter.around;
  if (!hook?.[side]?.(call, args)) return;
  meter.around = null;
  await hook.run();
}

function counted(base: StorageAdapter, meter: Meter) {
  const wrap = (s: StorageAdapter, steps: string[] | null): StorageAdapter =>
    new Proxy(s, {
      get(target, key, receiver) {
        const value = Reflect.get(target, key, receiver) as unknown;
        if (typeof value !== "function") return value;
        if (key === "transaction")
          return async (fn: (tx: StorageAdapter) => Promise<unknown>) => {
            await aroundCall(meter, "before", "transaction:", []);
            meter.calls?.push("transaction");
            const own: string[] = [];
            if (steps === null) meter.txs.push(own);
            const out = await (value as (f: typeof fn) => Promise<unknown>).call(target, (tx) =>
              fn(wrap(tx, steps ?? own)),
            );
            const rival = meter.afterTreeCommit;
            if (steps === null && rival && own.some((x) => x.endsWith(":agentGrant"))) {
              meter.afterTreeCommit = null;
              await rival();
            }
            return out;
          };
        // The counters answer a number at once: no hook, no log.
        if (key === "statementsSent" || key === "rowsPerInsert") return value.bind(target);
        return async (...args: unknown[]) => {
          const call = `${String(key)}:${typeof args[0] === "string" ? args[0] : ""}`;
          await aroundCall(meter, "before", call, args);
          meter.calls?.push(call);
          if (steps !== null && meter.failAfterTree && steps.includes("update:agentGrant")) {
            meter.failAfterTree = false;
            throw new StorageError("unique_violation", "identity");
          }
          if (steps !== null && WRITES.has(String(key))) steps.push(call);
          const out = await (value as (...a: unknown[]) => unknown).apply(target, args);
          await aroundCall(meter, "after", call, args);
          return out;
        };
      },
    }) as StorageAdapter;
  return wrap(base, null);
}

/**
 * The engine and the routes over a counted memory storage, with OAuth, agents, passwords, and the
 * operator tools. With `from`, a second core on the storage and the clock of another world: one
 * app that a deploy moves from one config to the other (ruling T10-R5).
 */
async function world(
  extra: Partial<AuthConfig> = {},
  from?: { storage: StorageAdapter; clock: Handle["clock"] },
) {
  for (const secret of Object.values(OPERATOR_SECRETS)) recordCredential(secret);
  const made = oauthHandle();
  const outer = from ?? made;
  const base = outer.storage;
  const meter: Meter = { calls: null, txs: [], afterTreeCommit: null };
  const batches: AuthEvent[][] = [];
  const mails: MailMessage[] = [];
  const inner = oauthHandle({
    oauth: { resources: [RESOURCE], scopes: SCOPES, registration: { cimd: false, dynamic: true } },
    password: { hash: FAST, uniformSignUp: false },
    mail: { send: async (m) => void mails.push(m) },
    organizations: {
      platformRole: "operator",
      platformOrganization: "platform-co",
      ranks: { viewer: 1, member: 2, admin: 3, owner: 4, operator: 5 },
    },
    operator: {
      secrets: [
        {
          name: "support",
          secretHash: await sha256Hex(OPERATOR_SECRETS.support),
          scopes: ["users", "sessions", "audit"],
        },
      ],
      users: true,
    },
    observe: { sink: { write: (b: readonly AuthEvent[]) => void batches.push([...b]) } },
    ...extra,
    storage: counted(base, meter),
    clock: outer.clock,
  });
  // The engine calls of a test take `config`, which has its own observer: flush both.
  const ends = async () => {
    await inner.auth.observe.flush();
    await inner.config.observe.flush();
    return batches.flat().filter((e) => e.name === "agents.end");
  };
  if (!from) await seedPlatformOrganization(base, outer.clock.now());
  return { ...inner, storage: base, clock: outer.clock, meter, mails, ends };
}
type World = Awaited<ReturnType<typeof world>>;

/** The platform organization and its root, as a migration writes them. */
async function seedPlatformOrganization(storage: StorageAdapter, now: Date) {
  await storage.create("user", {
    id: "u-root",
    email: "root@example.com",
    emailVerified: true,
    name: null,
    image: null,
    bannedAt: null,
    banReason: null,
    banUntil: null,
    username: null,
    displayUsername: null,
    phone: null,
    isAnonymous: false,
    createdAt: now,
    updatedAt: now,
  });
  await storage.create("organization", {
    id: "org-platform",
    slug: "platform-co",
    name: "Platform",
    metadata: null,
    createdAt: now,
    updatedAt: now,
  });
  await storage.create("member", {
    id: "m-root",
    organizationId: "org-platform",
    userId: "u-root",
    role: "owner,operator",
    createdAt: now,
    updatedAt: now,
  });
}

interface Client {
  id: string;
  auth: string;
}

/** A confidential client that delegates, refreshes, and introspects. */
async function clientOf(h: Handle, name: string): Promise<Client> {
  const clients = h.auth.api.oauth?.clients;
  if (!clients) throw new Error("oauth is off");
  const r = await clients.create({
    name,
    authMethod: "client_secret_basic",
    redirectUris: [REDIRECT],
    // With agents off a client cannot hold the exchange grant.
    grantTypes: h.config.agents === null ? FULL.filter((t) => t !== EXCHANGE_GRANT) : FULL,
    introspect: true,
  });
  if (!r.ok) throw new Error(r.error);
  const secret = r.value.clientSecret;
  if (!secret) throw new Error("create answered no secret");
  recordCredential(secret);
  return { id: r.value.client.id, auth: basicHeader(r.value.client.id, secret) };
}

async function tokens(res: Response): Promise<Tokens> {
  if (res.status !== 200) throw new Error(`token answered ${res.status}: ${await res.text()}`);
  const t = (await res.json()) as Tokens;
  recordCredential(t.access_token);
  if (t.refresh_token) recordCredential(t.refresh_token);
  return t;
}

/** The user tokens of `c` through the authorize step and the code exchange. */
async function userTokens(h: Handle, c: Client, cookie: string): Promise<Tokens> {
  const p = await pkce();
  const { code } = await authorized(h, cookie, {
    clientId: c.id,
    challenge: p.challenge,
    scope: "read write offline_access",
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

/** A delegation of `subject` by `c` through the token route. */
const delegated = async (h: Handle, c: Client, subject: string) =>
  tokens(
    await h.auth.handle(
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
      ),
    ),
  );

const refreshPost = (c: Client, rt: string) =>
  tokenPost({ grant_type: "refresh_token", refresh_token: rt }, { authorization: c.auth });

const answer = async (res: Response) => ({
  status: res.status,
  body: (await res.json()) as Record<string, unknown>,
});
const claimsOf = (jwt: string) => decodeJws(jwt)?.payload as Record<string, unknown>;
const gidOf = (t: Tokens) => String(claimsOf(t.access_token).gid);
const atResource = (token: string) =>
  new Request(`${RESOURCE}/tools`, { headers: { authorization: `Bearer ${token}` } });
const introspected = async (h: Handle, asker: Client, token: string) =>
  (
    await answer(
      await h.auth.handle(
        new Request(`${BASE_URL}/auth/oauth/introspect`, {
          method: "POST",
          headers: {
            "content-type": "application/x-www-form-urlencoded",
            authorization: asker.auth,
            "cf-connecting-ip": "198.51.100.9",
          },
          body: new URLSearchParams({ token }).toString(),
        }),
      ),
    )
  ).body;

async function grantOf(storage: StorageAdapter, id: string): Promise<AgentGrantRow> {
  const row = await storage.findOne("agentGrant", [{ field: "id", op: "eq", value: id }]);
  if (!row) throw new Error(`no grant ${id}`);
  return row;
}

/**
 * A grant row below `parent`, as a delegation writes it: the path, the
 * depth, the root fields, and one more child on the parent. Then its
 * refresh row, as `writeRefresh` writes it. With `parent` null, a root of
 * `clientId` for `userId`. It keeps the caps of the product (final review
 * I-T1): it throws for a parent with `AGENT_CHILDREN_MAX` children and for a
 * user with `AGENT_ROOTS_MAX` live roots under the consent of one client.
 * The child count comes from the stored parent row, so it stays true.
 */
async function seedGrant(
  storage: StorageAdapter,
  now: Date,
  at: {
    parent: AgentGrantRow | null;
    userId: string;
    clientId: string;
    /** For a root: the client of the consent, when it gave the root to `clientId` (Task 7). */
    consent?: string;
    /** False: a grant with no refresh row, as a root with no live plain family gets (T5-R2). */
    refresh?: boolean;
  },
): Promise<AgentGrantRow> {
  const id = agentGrantId(now);
  const parent = at.parent === null ? null : await grantOf(storage, at.parent.id);
  if (parent !== null && parent.children >= AGENT_CHILDREN_MAX)
    throw new Error(`seedGrant: ${parent.id} has ${AGENT_CHILDREN_MAX} children`);
  if (parent === null) {
    const roots = await storage.findMany("agentGrant", [
      { field: "userId", op: "eq", value: at.userId },
      { field: "rootClientId", op: "eq", value: at.consent ?? at.clientId },
      { field: "depth", op: "eq", value: 1 },
      { field: "endedAt", op: "eq", value: null },
    ]);
    if (roots.length >= AGENT_ROOTS_MAX)
      throw new Error(`seedGrant: ${at.userId} has ${AGENT_ROOTS_MAX} live roots`);
  }
  const row: AgentGrantRow = {
    id,
    rootId: parent?.rootId ?? id,
    parentId: parent?.id ?? null,
    path: childPath(parent, id),
    depth: (parent?.depth ?? 0) + 1,
    userId: at.userId,
    clientId: at.clientId,
    rootClientId: parent?.rootClientId ?? at.consent ?? at.clientId,
    agentName: "sorter",
    purpose: "sort mail",
    scopes: ["read"],
    resource: RESOURCE,
    // A child never expires after its parent (review N6).
    expiresAt: new Date(
      Math.min(parent?.expiresAt.getTime() ?? Number.POSITIVE_INFINITY, now.getTime() + DAY_MS),
    ),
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
    createdAt: now,
    updatedAt: now,
  };
  await storage.create("agentGrant", row);
  if (parent)
    await storage.update("agentGrant", [{ field: "id", op: "eq", value: parent.id }], {
      children: parent.children + 1,
    });
  if (at.parent !== null) at.parent.children = (parent?.children ?? 0) + 1;
  if (at.refresh === false) return row;
  const token = randomBase64Url(32);
  await storage.create("oauthToken", {
    id: `t-${id}`,
    tokenHash: await sha256Hex(token),
    familyId: id,
    userId: at.userId,
    clientId: at.clientId,
    scopes: ["read"],
    resource: RESOURCE,
    expiresAt: row.expiresAt,
    usedAt: null,
    parentId: null,
    dpopJkt: null,
    grantId: id,
    createdAt: now,
    updatedAt: now,
  });
  return row;
}

/**
 * Gives the consent of (`userId`, `clientId`) the `delegate` scope and its date, as an approval
 * of the delegate text writes it. A grant for another client needs both on the consent of its
 * root client (`holderOf`, review R2-M2).
 */
async function delegateConsent(
  storage: StorageAdapter,
  userId: string,
  clientId: string,
  at: Date,
): Promise<void> {
  const row = await storage.findOne("oauthConsent", [
    { field: "userId", op: "eq", value: userId },
    { field: "clientId", op: "eq", value: clientId },
  ]);
  if (row === null) throw new Error(`delegateConsent: no consent of ${userId} for ${clientId}`);
  await storage.update("oauthConsent", [{ field: "id", op: "eq", value: row.id }], {
    scopes: [...row.scopes.filter((s) => s !== "delegate"), "delegate"],
    delegateAt: at,
  });
}

/** The live grant rows of `where`. */
async function liveOf(storage: StorageAdapter, where: { clientId: string }): Promise<number> {
  return (
    await storage.findMany("agentGrant", [
      { field: "clientId", op: "eq", value: where.clientId },
      { field: "endedAt", op: "eq", value: null },
    ])
  ).length;
}

/** The live rows below `top` (its own row left out). */
async function liveBelow(storage: StorageAdapter, top: AgentGrantRow): Promise<number> {
  const rows = await storage.findMany("agentGrant", [
    { field: "rootId", op: "eq", value: top.rootId },
    { field: "path", op: "startsWith", value: top.path },
    { field: "endedAt", op: "eq", value: null },
  ]);
  return rows.filter((r) => r.id !== top.id).length;
}

/**
 * The race of final review I2: right after the first update that ends `top`,
 * a delegation of the holder under `top` for client E commits its child. The
 * child read `top` live before that update committed (R18).
 */
function raceBelow(storage: StorageAdapter, top: AgentGrantRow, userId: string) {
  return {
    after: (call: string, args: unknown[]) =>
      call === "update:agentGrant" &&
      (args[1] as { field: string; value: unknown }[]).some(
        (w) => w.field === "path" && w.value === top.path,
      ),
    run: async () => {
      // E is a real client: the product makes no live grant of a missing client (review N6).
      const at = new Date(top.createdAt.getTime() + 1);
      await storage.create("oauthClient", {
        id: "cl_E",
        kind: "registered",
        name: "Notes app",
        redirectUris: ["https://notes.example.com/cb"],
        lastSeenAt: at,
        createdAt: at,
        updatedAt: at,
        ...publicClientFields(),
      });
      await seedGrant(storage, at, { parent: top, userId, clientId: "cl_E", refresh: false });
    },
  };
}

/**
 * The scene: clients C and D, user U with user tokens of both, user V with
 * a user token of C. With `grants`: the C tree of U (a root and a child),
 * the D root of U, the subtree of C below the D root, and the C root of V.
 */
async function scene(extra: Partial<AuthConfig> = {}, grants = true) {
  const h = await world(extra);
  const c = await clientOf(h, "Mail app");
  const d = await clientOf(h, "Files app");
  const u = await signedIn(h);
  const v = await signedIn(h, "bob@example.com");
  const uc = await userTokens(h, c, u.cookie);
  const ud = await userTokens(h, d, u.cookie);
  const vc = await userTokens(h, c, v.cookie);
  if (!grants) return { h, c, d, u, v, uc, ud, vc, g: null };
  const cRoot = await delegated(h, c, uc.access_token);
  const cKid = await delegated(h, c, cRoot.access_token);
  const dRoot = await delegated(h, d, ud.access_token);
  const vRoot = await delegated(h, c, vc.access_token);
  await delegateConsent(h.storage, u.user.id, d.id, h.clock.now());
  const held = await seedGrant(h.storage, h.clock.now(), {
    parent: await grantOf(h.storage, gidOf(dRoot)),
    userId: u.user.id,
    clientId: c.id,
  });
  return { h, c, d, u, v, uc, ud, vc, g: { cRoot, cKid, dRoot, vRoot, held } };
}
type Scene = Awaited<ReturnType<typeof scene>>;
type Grants = NonNullable<Scene["g"]>;

/** The end reason of each grant of the scene, by name: null while it is live. */
async function reasons(h: World, g: Grants) {
  const of = async (id: string) => (await grantOf(h.storage, id)).endReason;
  return {
    cRoot: await of(gidOf(g.cRoot)),
    cKid: await of(gidOf(g.cKid)),
    dRoot: await of(gidOf(g.dRoot)),
    held: await of(g.held.id),
    vRoot: await of(gidOf(g.vRoot)),
  };
}

/** Each end reason of U for `reason`, and V live. */
const allOfU = (reason: string) => ({
  cRoot: reason,
  cKid: reason,
  dRoot: reason,
  held: reason,
  vRoot: null,
});

/**
 * The lock order of the plan (CR16): in each transaction, no `oauthToken`
 * write comes after an `agentGrant` write. The answer is each break.
 */
function lockBreaks(h: World): string[] {
  const found: string[] = [];
  for (const [i, steps] of h.meter.txs.entries()) {
    const first = steps.findIndex((s) => s.endsWith(":agentGrant"));
    if (first < 0) continue;
    for (const s of steps.slice(first))
      if (s.endsWith(":oauthToken"))
        found.push(`transaction ${i + 1}: ${s} after an agentGrant write`);
  }
  return found;
}

/** True when one transaction wrote both tables, so `lockBreaks` checked a real pair. */
const bothInOne = (h: World) =>
  h.meter.txs.some(
    (steps) =>
      steps.some((s) => s.endsWith(":agentGrant")) && steps.some((s) => s.endsWith(":oauthToken")),
  );

async function resolved(h: Handle, token: string) {
  const s = await resolveSession(h.config, token);
  if (!s) throw new Error("no session");
  return s;
}

const tokenIn = (mail: MailMessage | undefined) => {
  const token = /token=([A-Za-z0-9_%-]+)/.exec(mail?.text ?? "")?.[1];
  if (!token) throw new Error("no token in the mail");
  return recordCredential(decodeURIComponent(token));
};

/** A reset of the password of U by the mailed link. */
async function reset(h: World, s: Scene) {
  await requestPasswordReset(h.config, { email: s.u.user.email ?? "", ip: null });
  const done = await resetPassword(h.config, {
    token: tokenIn(h.mails.filter((m) => m.to === s.u.user.email).at(-1)),
    password: NEW_PASSWORD,
    ip: null,
    userAgent: null,
  });
  if (!done.ok) throw new Error(done.code);
}

/** The flows of the ends that take the trees of U, or of U and C. */
const FLOWS: Record<string, (h: World, s: Scene) => Promise<unknown>> = {
  consent: async (h, s) => {
    const done = await h.auth.api.oauth?.revoke({ userId: s.u.user.id, clientId: s.c.id });
    if (!done?.ok) throw new Error("the revoke failed");
  },
  reset,
  "password change": async (h, s) => {
    const done = await changePassword(h.config, {
      session: await resolved(h, s.u.token),
      newPassword: NEW_PASSWORD,
    });
    if (!done.ok) throw new Error(done.code);
  },
  "change of address": async (h, s) => {
    const asked = await requestEmailChange(h.config, {
      session: await resolved(h, s.u.token),
      newEmail: "ada.new@example.com",
    });
    if (!asked.ok) throw new Error(asked.code);
    const done = await confirmEmailChange(h.config, {
      token: tokenIn(h.mails.filter((m) => m.to === "ada.new@example.com").at(-1)),
      ip: null,
      userAgent: null,
    });
    if (!done.ok) throw new Error(done.code);
  },
  ban: async (h, s) => {
    const done = await h.auth.api.operator?.users.ban({
      actor: APP,
      userId: s.u.user.id,
      reason: "Abuse report 7",
      ip: null,
      userAgent: null,
    });
    if (!done?.ok) throw new Error("the ban failed");
  },
  "role revoke": async (h, s) => {
    const act = {
      actor: APP,
      userId: s.u.user.id,
      reason: "Support case 9",
      ip: null,
      userAgent: null,
    };
    const granted = await grantPlatformRole(h.config, act);
    if (!granted.ok) throw new Error(granted.code);
    const revoked = await revokePlatformRole(h.config, act);
    if (!revoked.ok) throw new Error(revoked.code);
  },
  "end sessions": async (h, s) => {
    const done = await h.auth.api.operator?.sessions.endUser({
      actor: APP,
      userId: s.u.user.id,
      reason: "Lost laptop",
      ip: null,
      userAgent: null,
    });
    if (!done?.ok) throw new Error("the session end failed");
  },
  "user reuse": async (h, s) => {
    await tokens(await h.auth.handle(refreshPost(s.c, s.uc.refresh_token ?? "")));
    const again = await answer(await h.auth.handle(refreshPost(s.c, s.uc.refresh_token ?? "")));
    expect(again).toEqual({ status: 400, body: { error: "invalid_grant" } });
  },
  "client delete": async (h, s) => {
    const done = await h.auth.api.oauth?.clients.delete({ clientId: s.c.id });
    if (!done?.ok) throw new Error("the client delete failed");
  },
};

/** The reason of the rows of U after each flow, for the flows that end each tree of U. */
const USER_ENDS: Record<string, string> = {
  reset: "reset",
  "password change": "reset",
  "change of address": "reset",
  ban: "ban",
  "role revoke": "operator",
  "end sessions": "operator",
};

describe("the consent revoke ends the trees of the user and the client (plan 14a Task 10)", () => {
  it("consent: api.oauth.revoke ends each C row of U with consent, also the subtree that C holds below the D root (F-R2); the D root and V stay live", async () => {
    const s = await scene();
    const g = s.g as Grants;
    await FLOWS.consent?.(s.h, s);
    expect(await reasons(s.h, g)).toEqual({
      cRoot: "consent",
      cKid: "consent",
      dRoot: null,
      held: "consent",
      vRoot: null,
    });
    // One event for the held page before the transaction, and one for the trees of C.
    expect(await s.h.ends()).toMatchObject([
      { reason: "consent", count: 1 },
      { reason: "consent", count: 2 },
    ]);
  });

  it("F-R2: a consent revoke that D1 stops in its held loop keeps the consent; a retry ends the rest", async () => {
    const s = await scene({}, false);
    const at = { userId: s.u.user.id, refresh: false as const };
    // 30 subtrees that C holds for U below roots of D, at most 20 below each root.
    for (let r = 0; r < 2; r++) {
      const dRoot = await seedGrant(s.h.storage, s.h.clock.now(), {
        ...at,
        parent: null,
        clientId: s.d.id,
      });
      for (let i = 0; i < 15; i++) {
        s.h.clock.advance(1);
        await seedGrant(s.h.storage, s.h.clock.now(), { ...at, parent: dRoot, clientId: s.c.id });
      }
    }
    const consent = () =>
      s.h.storage.findOne("oauthConsent", [
        { field: "userId", op: "eq", value: s.u.user.id },
        { field: "clientId", op: "eq", value: s.c.id },
      ]);
    const input = { userId: s.u.user.id, clientId: s.c.id };
    await expect(
      revokeGrant({ ...s.h.config, storage: stopAt(s.h.storage, 20) }, input),
    ).rejects.toThrow("D1");
    expect(await consent()).not.toBeNull();
    expect(await liveOf(s.h.storage, { clientId: s.c.id })).toBeGreaterThan(0);
    expect((await revokeGrant(s.h.config, input)).ok).toBe(true);
    expect(await consent()).toBeNull();
    expect(await liveOf(s.h.storage, { clientId: s.c.id })).toBe(0);
  });

  it("F-R2: the second run of a consent revoke ends a held subtree that commits after its transaction", async () => {
    const s = await scene();
    const g = s.g as Grants;
    let late: AgentGrantRow | null = null;
    s.h.meter.afterTreeCommit = async () => {
      late = await seedGrant(s.h.storage, s.h.clock.now(), {
        parent: await grantOf(s.h.storage, gidOf(g.dRoot)),
        userId: s.u.user.id,
        clientId: s.c.id,
        refresh: false,
      });
    };
    await FLOWS.consent?.(s.h, s);
    expect((await grantOf(s.h.storage, (late as AgentGrantRow | null)?.id ?? "")).endReason).toBe(
      "consent",
    );
  });

  it("consent: the route POST /oauth/grants/revoke ends the same rows", async () => {
    const s = await scene();
    const res = await s.h.auth.handle(
      post("/auth/oauth/grants/revoke", { clientId: s.c.id }, { cookie: s.u.cookie }),
    );
    expect(res.status).toBe(200);
    expect(await reasons(s.h, s.g as Grants)).toEqual({
      cRoot: "consent",
      cKid: "consent",
      dRoot: null,
      held: "consent",
      vRoot: null,
    });
  });

  it("CR14: after the revoke an agent token of C is inactive at once at auth.caller, at introspection, and at its refresh", async () => {
    const s = await scene();
    const g = s.g as Grants;
    expect(await s.h.auth.caller(atResource(g.cKid.access_token))).not.toBeNull();
    await FLOWS.consent?.(s.h, s);
    for (const t of [g.cRoot, g.cKid]) {
      expect(await s.h.auth.caller(atResource(t.access_token))).toBeNull();
      expect(await introspected(s.h, s.c, t.access_token)).toEqual({ active: false });
      expect(await answer(await s.h.auth.handle(refreshPost(s.c, t.refresh_token ?? "")))).toEqual({
        status: 400,
        body: { error: "invalid_grant" },
      });
    }
    // The D root of the same user stays live.
    expect(await s.h.auth.caller(atResource(g.dRoot.access_token))).not.toBeNull();
  });

  it("T3-R2: the revoke of U and D ends the D root and the subtree of C below it; the C tree stays live", async () => {
    const s = await scene();
    const done = await s.h.auth.api.oauth?.revoke({ userId: s.u.user.id, clientId: s.d.id });
    expect(done?.ok).toBe(true);
    expect(await reasons(s.h, s.g as Grants)).toEqual({
      cRoot: null,
      cKid: null,
      dRoot: "consent",
      held: "consent",
      vRoot: null,
    });
    expect(await s.h.ends()).toMatchObject([{ reason: "consent", count: 2 }]);
  });

  /** A root that C gives to D from a user token of U (Task 7), with a child: it hangs on the consent of U and C. */
  const givenRoot = async (s: Scene) => {
    await delegateConsent(s.h.storage, s.u.user.id, s.c.id, s.h.clock.now());
    const root = await seedGrant(s.h.storage, s.h.clock.now(), {
      parent: null,
      userId: s.u.user.id,
      clientId: s.d.id,
      consent: s.c.id,
    });
    const kid = await seedGrant(s.h.storage, s.h.clock.now(), {
      parent: root,
      userId: s.u.user.id,
      clientId: s.d.id,
    });
    return { root, kid };
  };

  it("CR19: the revoke of U and C ends a root that D holds under the consent of C", async () => {
    const s = await scene();
    const { root, kid } = await givenRoot(s);
    const reasonOf = async (row: AgentGrantRow) => (await grantOf(s.h.storage, row.id)).endReason;
    const byC = await s.h.auth.api.oauth?.revoke({ userId: s.u.user.id, clientId: s.c.id });
    expect(byC?.ok).toBe(true);
    expect([await reasonOf(root), await reasonOf(kid)]).toEqual(["consent", "consent"]);
  });

  it("F-R2: the revoke of U and D ends a root that D holds under the consent of C: the revoke takes its refresh rows", async () => {
    const s = await scene();
    const { root, kid } = await givenRoot(s);
    const reasonOf = async (row: AgentGrantRow) => (await grantOf(s.h.storage, row.id)).endReason;
    const byD = await s.h.auth.api.oauth?.revoke({ userId: s.u.user.id, clientId: s.d.id });
    expect(byD?.ok).toBe(true);
    expect([await reasonOf(root), await reasonOf(kid)]).toEqual(["consent", "consent"]);
    // The C tree of U stays live.
    expect((await grantOf(s.h.storage, gidOf((s.g as Grants).cRoot))).endReason).toBeNull();
  });

  it("CR19: deleteClient of C removes a root that D holds under the consent of C, each row below it, and their refresh rows", async () => {
    const s = await scene();
    const { root, kid } = await givenRoot(s);
    await FLOWS["client delete"]?.(s.h, s);
    const ids = [root.id, kid.id];
    expect(
      await s.h.storage.findMany("agentGrant", [{ field: "id", op: "in", value: ids }]),
    ).toEqual([]);
    expect(
      await s.h.storage.findMany("oauthToken", [{ field: "grantId", op: "in", value: ids }]),
    ).toEqual([]);
  });
});

describe("each end of all access of the user ends each tree of the user (plan 14a Task 10)", () => {
  for (const [name, reason] of Object.entries(USER_ENDS))
    it(`${name}: each row of U ends with ${reason}; the rows of V stay live; one agents.end`, async () => {
      const s = await scene();
      await FLOWS[name]?.(s.h, s);
      expect(await reasons(s.h, s.g as Grants)).toEqual(allOfU(reason));
      expect(await s.h.ends()).toMatchObject([{ reason, count: 4 }]);
    });

  it("reset (review focus line 3): the grant ends, its refresh answers invalid_grant, and a use answers ended", async () => {
    const s = await scene();
    const g = s.g as Grants;
    // Each token is live before the reset, so each check below can fail (review M5).
    for (const [t, c] of [
      [g.cRoot, s.c],
      [g.dRoot, s.d],
    ] as const) {
      expect(await s.h.auth.caller(atResource(t.access_token))).not.toBeNull();
      expect(await introspected(s.h, c, t.access_token)).toMatchObject({ active: true });
    }
    await reset(s.h, s);
    for (const [t, c] of [
      [g.cRoot, s.c],
      [g.dRoot, s.d],
    ] as const) {
      expect(await s.h.auth.caller(atResource(t.access_token))).toBeNull();
      expect(await introspected(s.h, c, t.access_token)).toEqual({ active: false });
      // Each refresh token with the auth of its own client.
      expect(await answer(await s.h.auth.handle(refreshPost(c, t.refresh_token ?? "")))).toEqual({
        status: 400,
        body: { error: "invalid_grant" },
      });
    }
    // The use check of Task 9 maps "ended" to the deny `grant_ended` (CR7).
    expect(await spendUnits(s.h.config, await grantOf(s.h.storage, gidOf(g.cRoot)), 1)).toBe(
      "ended",
    );
  });

  it("M1: a reset whose first attempt loses a unique key race counts the tree end of its last attempt only", async () => {
    const s = await scene();
    s.h.meter.failAfterTree = true;
    await reset(s.h, s);
    expect(s.h.meter.failAfterTree).toBe(false);
    expect(await reasons(s.h, s.g as Grants)).toEqual(allOfU("reset"));
    // The 4 rows of U, one time: the rolled-back attempt adds nothing.
    expect(await s.h.ends()).toMatchObject([{ reason: "reset", count: 4 }]);
  });

  it("role revoke, the retry of a revoke that left sessions: the second call ends a root made after the first", async () => {
    const s = await scene();
    const act = {
      actor: APP,
      userId: s.u.user.id,
      reason: "Support case 9",
      ip: null,
      userAgent: null,
    };
    const granted = await grantPlatformRole(s.h.config, act);
    if (!granted.ok) throw new Error(granted.code);
    // More sessions than one page of END_ALL_LIMIT (500): the revoke leaves a pending-end row.
    for (let i = 0; i < 501; i++)
      await createSession(s.h.config, {
        userId: s.u.user.id,
        ip: null,
        userAgent: null,
        proved: true,
      });
    const first = await revokePlatformRole(s.h.config, act);
    if (!first.ok) throw new Error(first.code);
    const late = await seedGrant(s.h.storage, s.h.clock.now(), {
      parent: null,
      userId: s.u.user.id,
      clientId: s.c.id,
    });
    const again = await revokePlatformRole(s.h.config, act);
    if (!again.ok) throw new Error(again.code);
    expect((await grantOf(s.h.storage, late.id)).endReason).toBe("operator");
  });
});

describe("a refresh reuse ends the trees of the family (plan 14a Task 10, R6)", () => {
  it("user reuse: a spent plain row of U and C ends each C row of U with reuse; the D rows and V stay live", async () => {
    const s = await scene();
    await FLOWS["user reuse"]?.(s.h, s);
    expect(await reasons(s.h, s.g as Grants)).toEqual({
      cRoot: "reuse",
      cKid: "reuse",
      dRoot: null,
      held: null,
      vRoot: null,
    });
    expect(await s.h.ends()).toMatchObject([{ reason: "reuse", count: 2 }]);
  });

  it("grant reuse: a spent refresh row of grant G ends the G subtree with reuse; the other rows stay live", async () => {
    const s = await scene();
    const g = s.g as Grants;
    const rt = g.cKid.refresh_token ?? "";
    await tokens(await s.h.auth.handle(refreshPost(s.c, rt)));
    expect(await answer(await s.h.auth.handle(refreshPost(s.c, rt)))).toEqual({
      status: 400,
      body: { error: "invalid_grant" },
    });
    expect(await reasons(s.h, g)).toEqual({
      cRoot: null,
      cKid: "reuse",
      dRoot: null,
      held: null,
      vRoot: null,
    });
    expect(await s.h.ends()).toMatchObject([{ reason: "reuse", count: 1 }]);
    // The plain family of U and C stays.
    expect((await s.h.auth.handle(refreshPost(s.c, s.uc.refresh_token ?? ""))).status).toBe(200);
  });
});

describe("a delete removes the grant rows (plan 14a Task 10, R23)", () => {
  it("user delete: the account delete of U leaves no refresh row of the grants of U, and the sweep takes the grant rows of U (O-R7)", async () => {
    const s = await scene();
    const g = s.g as Grants;
    const ofU = () =>
      s.h.storage.findMany("agentGrant", [{ field: "userId", op: "eq", value: s.u.user.id }]);
    const ids = (await ofU()).map((r) => r.id);
    expect(ids).toHaveLength(4);
    const done = await deleteAccount(s.h.config, {
      session: await resolved(s.h, s.u.token),
      ip: null,
      userAgent: null,
    });
    expect(done.ok).toBe(true);
    // The act keeps the grant rows for the sweep (ruling O-R7): the user row is gone.
    expect((await ofU()).map((r) => r.id).sort()).toEqual([...ids].sort());
    expect(
      await s.h.storage.findMany("oauthToken", [{ field: "grantId", op: "in", value: ids }]),
    ).toEqual([]);
    expect((await grantOf(s.h.storage, gidOf(g.vRoot))).endReason).toBeNull();
    expect(lockBreaks(s.h)).toEqual([]);
    expect((await sweepExpired(s.h.config)).goneUserGrants).toBe(4);
    expect(await ofU()).toEqual([]);
    expect(lockBreaks(s.h)).toEqual([]);
  });

  it("client delete: the C trees and the subtree of C go with their refresh rows; the D root stays", async () => {
    const s = await scene();
    const g = s.g as Grants;
    await FLOWS["client delete"]?.(s.h, s);
    expect((await s.h.storage.findMany("agentGrant", [])).map((r) => r.id)).toEqual([
      gidOf(g.dRoot),
    ]);
    expect(
      (await s.h.storage.findMany("oauthToken", [{ field: "grantId", op: "ne", value: null }])).map(
        (r) => r.grantId,
      ),
    ).toEqual([gidOf(g.dRoot)]);
    expect(
      await s.h.storage.findMany("oauthClient", [{ field: "id", op: "eq", value: s.c.id }]),
    ).toEqual([]);
    // The end before the transaction: the 3 rows of the C trees in the tree update, then the
    // subtree of C below the D root in the held page, one event each (review R3-M2).
    expect(await s.h.ends()).toMatchObject([
      { reason: "operator", count: 3 },
      { reason: "operator", count: 1 },
    ]);
  });

  it("client delete (C14): a client with 2 trees and 3 canaries; the grants and the 3 canaries go, and the canary of the D root stays", async () => {
    const s = await scene();
    const g = s.g as Grants;
    // A canary row as the mint writes it (plan 14b Task 6): the grant, its user, and the hash.
    const canary = async (grantId: string) => {
      const row = await grantOf(s.h.storage, grantId);
      const now = s.h.clock.now();
      await s.h.storage.create("agentCanary", {
        id: `ac_${grantId}`,
        grantId,
        userId: row.userId,
        valueHash: await sha256Hex(randomBase64Url(32)),
        shape: "api-token",
        trippedAt: null,
        createdAt: now,
        updatedAt: now,
      });
    };
    // The trees of C: the tree of U (a root and a child) and the root of V.
    for (const t of [g.cRoot, g.cKid, g.vRoot]) await canary(gidOf(t));
    await canary(gidOf(g.dRoot));
    await FLOWS["client delete"]?.(s.h, s);
    expect((await s.h.storage.findMany("agentGrant", [])).map((r) => r.id)).toEqual([
      gidOf(g.dRoot),
    ]);
    expect((await s.h.storage.findMany("agentCanary", [])).map((r) => r.grantId)).toEqual([
      gidOf(g.dRoot),
    ]);
    // The lock order of P-R10: no grant row and no refresh row after a canary row.
    for (const [i, steps] of s.h.meter.txs.entries()) {
      const first = steps.findIndex((x) => x.endsWith(":agentCanary"));
      if (first < 0) continue;
      expect(
        steps.slice(first).filter((x) => /:(oauthToken|agentGrant)$/.test(x)),
        `transaction ${i + 1}`,
      ).toEqual([]);
    }
    expect(s.h.meter.txs.some((steps) => steps.includes("delete:agentCanary"))).toBe(true);
  });

  it("client delete (A18, A27): a client with 2 trees and 3 approvals, another client with 1; the 3 go, the 1 stays; each approval delete comes before the transaction of its page", async () => {
    const s = await scene();
    const g = s.g as Grants;
    // A pending approval as the ask of the use check writes it (plan 14c). No engine of this
    // lane writes one yet (Task 4 adds the ask), so the row goes in by hand in that form.
    const approval = async (grantId: string) => {
      const row = await grantOf(s.h.storage, grantId);
      const now = s.h.clock.now();
      await s.h.storage.create("agentApproval", {
        id: `${AGENT_APPROVAL_PREFIX}${newId(now)}`,
        grantId,
        userId: row.userId,
        clientId: row.clientId,
        tool: "send_mail",
        summary: null,
        detailsHash: await sha256Hex(randomBase64Url(32)),
        state: "pending",
        expiresAt: new Date(now.getTime() + 10 * 60_000),
        decidedAt: null,
        notifyDueAt: null,
        createdAt: now,
        updatedAt: now,
      });
      s.h.clock.advance(1);
    };
    // The trees of C: the tree of U (a root and a child) and the root of V. The root of D.
    for (const t of [g.cRoot, g.cKid, g.vRoot]) await approval(gidOf(t));
    await approval(gidOf(g.dRoot));
    s.h.meter.calls = [];
    await FLOWS["client delete"]?.(s.h, s);
    const calls = s.h.meter.calls;
    s.h.meter.calls = null;
    expect((await s.h.storage.findMany("agentApproval", [])).map((r) => r.grantId)).toEqual([
      gidOf(g.dRoot),
    ]);
    // No transaction deletes an approval (ruling A27), and each page deletes its approvals right
    // before its own transaction: the trees of C, then the subtree that C holds.
    expect(s.h.meter.txs.some((steps) => steps.some((x) => x.endsWith(":agentApproval")))).toBe(
      false,
    );
    const at = calls.flatMap((c, i) => (c === "delete:agentApproval" ? [i] : []));
    expect(at).toHaveLength(2);
    for (const i of at) expect(calls[i + 1]).toBe("transaction");
  });

  it("client delete (C14): a canary of the subtree that C holds below the D root goes with it", async () => {
    const s = await scene();
    const g = s.g as Grants;
    const now = s.h.clock.now();
    for (const id of [g.held.id, gidOf(g.dRoot)])
      await s.h.storage.create("agentCanary", {
        id: `ac_${id}`,
        grantId: id,
        userId: s.u.user.id,
        valueHash: await sha256Hex(randomBase64Url(32)),
        shape: "access-token",
        trippedAt: null,
        createdAt: now,
        updatedAt: now,
      });
    await FLOWS["client delete"]?.(s.h, s);
    expect((await s.h.storage.findMany("agentCanary", [])).map((r) => r.grantId)).toEqual([
      gidOf(g.dRoot),
    ]);
  });

  /**
   * The rows of the trees of C and the rows that C holds that are live. A row
   * of a third client below the subtree of C is not one of them (T10-R1).
   */
  const liveOfC = async (s: Scene) => [
    ...(await s.h.storage.findMany("agentGrant", [
      { field: "rootClientId", op: "eq", value: s.c.id },
      { field: "endedAt", op: "eq", value: null },
    ])),
    ...(await s.h.storage.findMany("agentGrant", [
      { field: "clientId", op: "eq", value: s.c.id },
      { field: "endedAt", op: "eq", value: null },
    ])),
  ];

  it("T10-R1: a client delete that D1 stops at its first page delete leaves no live grant of C; a second call finishes it", async () => {
    const s = await scene();
    // As D1 at its 51st query: each statement before the stop stays, and no undo runs.
    const stopAt = (st: StorageAdapter): StorageAdapter =>
      new Proxy(st, {
        get(target, key, receiver) {
          const value = Reflect.get(target, key, receiver) as unknown;
          if (key === "transaction")
            return (fn: (tx: StorageAdapter) => Promise<unknown>) => fn(stopAt(target));
          if (key !== "delete" || typeof value !== "function") return value;
          return (model: string, where: { field: string }[]) => {
            if (where.some((w) => w.field === "grantId"))
              throw new Error("D1: too many API requests by single worker invocation");
            return (value as (...a: unknown[]) => unknown).call(target, model, where);
          };
        },
      }) as StorageAdapter;
    const stopped = { ...s.h.config, storage: stopAt(s.h.storage) };
    await expect(deleteClient(stopped, { clientId: s.c.id })).rejects.toThrow("D1");
    expect(
      await s.h.storage.findMany("oauthClient", [{ field: "id", op: "eq", value: s.c.id }]),
    ).toEqual([]);
    expect(await liveOfC(s)).toEqual([]);
    // The rows stay, ended, until a call finishes the delete.
    expect(
      await s.h.storage.findMany("agentGrant", [
        { field: "rootClientId", op: "eq", value: s.c.id },
      ]),
    ).toHaveLength(3);
    const again = await s.h.auth.api.oauth?.clients.delete({ clientId: s.c.id });
    expect(again).toEqual({ ok: false, error: "invalid_client", status: 401 });
    for (const field of ["clientId", "rootClientId"] as const)
      expect(
        await s.h.storage.findMany("agentGrant", [{ field, op: "eq", value: s.c.id }]),
      ).toEqual([]);
    expect(
      await s.h.storage.findMany("oauthToken", [{ field: "clientId", op: "eq", value: s.c.id }]),
    ).toEqual([]);
  });

  it("T10-R1: a delete of an id that never existed writes nothing and answers invalid_client", async () => {
    const s = await scene();
    const rows = async () => ({
      grants: await s.h.storage.findMany("agentGrant", []),
      tokens: await s.h.storage.findMany("oauthToken", []),
      clients: await s.h.storage.findMany("oauthClient", []),
    });
    const before = await rows();
    const done = await s.h.auth.api.oauth?.clients.delete({ clientId: "cl_never" });
    expect(done).toEqual({ ok: false, error: "invalid_client", status: 401 });
    expect(await rows()).toEqual(before);
    expect(await s.h.ends()).toEqual([]);
  });

  it("client delete: a grant row of C that a rival writes after the commit goes at the second run", async () => {
    const s = await scene();
    s.h.meter.afterTreeCommit = async () => {
      await seedGrant(s.h.storage, s.h.clock.now(), {
        parent: null,
        userId: s.v.user.id,
        clientId: s.c.id,
      });
    };
    await FLOWS["client delete"]?.(s.h, s);
    expect(
      await s.h.storage.findMany("agentGrant", [{ field: "clientId", op: "eq", value: s.c.id }]),
    ).toEqual([]);
    expect(
      await s.h.storage.findMany("oauthToken", [{ field: "clientId", op: "eq", value: s.c.id }]),
    ).toEqual([]);
  });
});

describe("a committed end emits its count also when the call stops after it (final review M3)", () => {
  /** After the first end of a tree (`after`), the next storage call throws, as a D1 stop. */
  const stopAfterFirstEnd = (h: World, after: (call: string) => boolean) => {
    h.meter.around = {
      after,
      run: async () => {
        h.meter.around = {
          before: () => true,
          run: async () => {
            throw new Error("D1: too many API requests by single worker invocation");
          },
        };
      },
    };
  };

  it("a refresh reuse: the end before the family end goes out", async () => {
    const s = await scene();
    await tokens(await s.h.auth.handle(refreshPost(s.c, s.uc.refresh_token ?? "")));
    stopAfterFirstEnd(s.h, (call) => call === "update:agentGrant");
    await s.h.auth.handle(refreshPost(s.c, s.uc.refresh_token ?? "")).catch(() => null);
    expect(await s.h.ends()).toMatchObject([{ reason: "reuse", count: 2 }]);
  });

  it("the revoke of one grant: the first of its two runs goes out", async () => {
    const s = await scene();
    const g = s.g as Grants;
    stopAfterFirstEnd(s.h, (call) => call === "update:agentGrant");
    await s.h.auth.api.oauth
      ?.revoke({ userId: s.u.user.id, grantId: gidOf(g.cRoot) })
      .catch(() => null);
    expect(await s.h.ends()).toMatchObject([{ reason: "user", count: 2 }]);
  });

  it("endFamilies: the end in the transaction goes out before the second run", async () => {
    const s = await scene();
    s.h.meter.afterTreeCommit = async () => {
      s.h.meter.around = {
        before: (call) => call === "update:agentGrant",
        run: async () => {
          throw new Error("D1: too many API requests by single worker invocation");
        },
      };
    };
    await reset(s.h, s).catch(() => null);
    expect(await s.h.ends()).toMatchObject([{ reason: "reset", count: 4 }]);
  });
});

describe("each end runs two times (rulings R18 and CR10)", () => {
  /** A root of U and C that a delegation inserts after the commit of the first end. */
  const lateRoot = (s: Scene) => async () => {
    await seedGrant(s.h.storage, s.h.clock.now(), {
      parent: null,
      userId: s.u.user.id,
      clientId: s.c.id,
    });
  };

  it("second pass: a root of U and C that commits after the revoke commit ends with consent; the event counts both runs", async () => {
    const s = await scene();
    s.h.meter.afterTreeCommit = lateRoot(s);
    await FLOWS.consent?.(s.h, s);
    const live = await s.h.storage.findMany("agentGrant", [
      { field: "rootClientId", op: "eq", value: s.c.id },
      { field: "userId", op: "eq", value: s.u.user.id },
      { field: "endedAt", op: "eq", value: null },
    ]);
    expect(live).toEqual([]);
    // The held page before the transaction (1, the subtree of C below the D root), then the
    // trees of C: the run in the transaction (2) and the second run (1), one event each (M3).
    expect(await s.h.ends()).toMatchObject([
      { reason: "consent", count: 1 },
      { reason: "consent", count: 2 },
      { reason: "consent", count: 1 },
    ]);
  });

  it("CR10: a root that a delegation inserts between the two ends of a reset ends at the second", async () => {
    const s = await scene();
    s.h.meter.afterTreeCommit = lateRoot(s);
    await reset(s.h, s);
    const live = await s.h.storage.findMany("agentGrant", [
      { field: "userId", op: "eq", value: s.u.user.id },
      { field: "endedAt", op: "eq", value: null },
    ]);
    expect(live).toEqual([]);
    // One event for the run in the transaction (4) and one for the second run (1) (M3).
    expect(await s.h.ends()).toMatchObject([
      { reason: "reset", count: 4 },
      { reason: "reset", count: 1 },
    ]);
  });
});

describe("the lock order and the cost of each end (CR16, plan 14a Task 10)", () => {
  for (const name of Object.keys(FLOWS))
    it(`${name}: oauthToken before agentGrant in each transaction`, async () => {
      const s = await scene();
      await FLOWS[name]?.(s.h, s);
      expect(lockBreaks(s.h)).toEqual([]);
    });

  it("the pair is real: the consent revoke, the reset, the ban, and the client delete write both tables in one transaction", async () => {
    for (const name of ["consent", "reset", "ban", "client delete"]) {
      const s = await scene();
      await FLOWS[name]?.(s.h, s);
      expect(bothInOne(s.h), name).toBe(true);
    }
  });

  /**
   * The `agentGrant` calls of each end for a user with no grant: one end in
   * the transaction and one after the commit. The client delete ends the
   * trees of the client in 1 update and reads one empty held page before its
   * transaction, updates the trees again in it, and reads one empty held page
   * after it (T10-R1, T10-R6, R3-M1). Then its page loop reads by
   * `rootClientId` and then by `clientId` and finds no row (CR19, I2). With
   * `agents: false` each end makes the same calls (ruling T10-R5). The
   * consent revoke reads one empty held page before its transaction and one
   * after it (ruling F-R2).
   */
  const ZERO_GRANT_CALLS: Record<string, string[]> = {
    consent: [
      "findMany:agentGrant",
      "update:agentGrant",
      "update:agentGrant",
      "findMany:agentGrant",
    ],
    reset: ["update:agentGrant", "update:agentGrant"],
    "password change": ["update:agentGrant", "update:agentGrant"],
    "change of address": ["update:agentGrant", "update:agentGrant"],
    ban: ["update:agentGrant", "update:agentGrant"],
    "role revoke": ["update:agentGrant", "update:agentGrant"],
    "end sessions": ["update:agentGrant", "update:agentGrant"],
    "user reuse": ["update:agentGrant", "update:agentGrant"],
    "client delete": [
      "update:agentGrant",
      "findMany:agentGrant",
      "update:agentGrant",
      "findMany:agentGrant",
      "findMany:agentGrant",
      "findMany:agentGrant",
    ],
  };

  for (const name of Object.keys(FLOWS)) {
    it(`${name}: a user with no grant pays the calls of ZERO_GRANT_CALLS, and no agents.end`, async () => {
      const s = await scene({}, false);
      s.h.meter.calls = [];
      await FLOWS[name]?.(s.h, s);
      const calls = s.h.meter.calls;
      s.h.meter.calls = null;
      expect(calls.filter((c) => c.endsWith(":agentGrant"))).toEqual(ZERO_GRANT_CALLS[name]);
      expect(await s.h.ends()).toEqual([]);
    });

    it(`${name}: with agents false the end makes the same calls as with agents on (T10-R5)`, async () => {
      const calls: Record<string, string[]> = {};
      for (const [mode, extra] of [
        ["on", {}],
        ["off", { agents: false }],
      ] as const) {
        const s = await scene(extra, false);
        s.h.meter.calls = [];
        await FLOWS[name]?.(s.h, s);
        calls[mode] = s.h.meter.calls;
        s.h.meter.calls = null;
      }
      expect(calls.off?.filter((c) => c.endsWith(":agentGrant"))).toEqual(ZERO_GRANT_CALLS[name]);
      expect(calls.off).toEqual(calls.on);
    });
  }
});

describe("an end while agents is off ends the trees for a later core with agents on (ruling T10-R5)", () => {
  /** A refresh row of `grant` with a known token value, as `writeRefresh` writes it. */
  async function refreshOf(h: World, grant: AgentGrantRow): Promise<string> {
    // The form of a refresh token: `or_` and 43 characters.
    const token = recordCredential(`or_${randomBase64Url(32)}`);
    const now = h.clock.now();
    await h.storage.create("oauthToken", {
      id: `t2-${grant.id}`,
      tokenHash: await sha256Hex(token),
      familyId: `f2-${grant.id}`,
      userId: grant.userId,
      clientId: grant.clientId,
      scopes: ["read"],
      resource: RESOURCE,
      expiresAt: grant.expiresAt,
      usedAt: null,
      parentId: null,
      dpopJkt: null,
      grantId: grant.id,
      createdAt: now,
      updatedAt: now,
    });
    return token;
  }

  /** D holds a root under the consent of U and C (Task 7), and a live token pair of it from the core with agents on. */
  async function heldByD(s: Scene) {
    const root = await seedGrant(s.h.storage, s.h.clock.now(), {
      parent: null,
      userId: s.u.user.id,
      clientId: s.d.id,
      consent: s.c.id,
      refresh: false,
    });
    const pair = await tokens(await s.h.auth.handle(refreshPost(s.d, await refreshOf(s.h, root))));
    expect(await s.h.auth.caller(atResource(pair.access_token))).not.toBeNull();
    return { root, pair };
  }

  /** The checks of the core with agents on after the end: each reader refuses the grant. */
  async function refused(s: Scene, root: AgentGrantRow, pair: Tokens) {
    expect(await answer(await s.h.auth.handle(refreshPost(s.d, pair.refresh_token ?? "")))).toEqual(
      {
        status: 400,
        body: { error: "invalid_grant" },
      },
    );
    expect(await s.h.auth.caller(atResource(pair.access_token))).toBeNull();
    expect(await spendUnits(s.h.config, await grantOf(s.h.storage, root.id), 1)).toBe("ended");
  }

  it("M10: a consent revoke of U and C by a core with agents false ends the root of D; the core with agents on refuses it", async () => {
    const s = await scene({}, false);
    const { root, pair } = await heldByD(s);
    const off = await world({ agents: false }, { storage: s.h.storage, clock: s.h.clock });
    const res = await off.auth.handle(
      post("/auth/oauth/grants/revoke", { clientId: s.c.id }, { cookie: s.u.cookie }),
    );
    expect(res.status).toBe(200);
    expect((await grantOf(s.h.storage, root.id)).endReason).toBe("consent");
    await refused(s, root, pair);
  });

  it("M10: a delete of client C by a core with agents false ends the root of D; the core with agents on refuses it", async () => {
    const s = await scene({}, false);
    const { root, pair } = await heldByD(s);
    const off = await world({ agents: false }, { storage: s.h.storage, clock: s.h.clock });
    const done = await off.auth.api.oauth?.clients.delete({ clientId: s.c.id });
    expect(done?.ok).toBe(true);
    // The tree delete took the root of the consent of C, with its refresh rows.
    expect(
      await s.h.storage.findMany("agentGrant", [{ field: "id", op: "eq", value: root.id }]),
    ).toEqual([]);
    expect(await answer(await s.h.auth.handle(refreshPost(s.d, pair.refresh_token ?? "")))).toEqual(
      {
        status: 400,
        body: { error: "invalid_grant" },
      },
    );
    expect(await s.h.auth.caller(atResource(pair.access_token))).toBeNull();
  });

  it("a delete of client C by a core with agents false removes the subtree that C holds below the D root; the D root stays live", async () => {
    const s = await scene();
    const g = s.g as Grants;
    const off = await world({ agents: false }, { storage: s.h.storage, clock: s.h.clock });
    const done = await off.auth.api.oauth?.clients.delete({ clientId: s.c.id });
    expect(done?.ok).toBe(true);
    // C held a subtree below the D root: the end and the page loop took it, and the D root stays.
    expect(
      await s.h.storage.findMany("agentGrant", [{ field: "id", op: "eq", value: g.held.id }]),
    ).toEqual([]);
    expect((await grantOf(s.h.storage, gidOf(g.dRoot))).endReason).toBeNull();
    expect(await s.h.auth.caller(atResource(g.dRoot.access_token))).not.toBeNull();
  });
});

describe("a SCIM deactivate ends each tree of the user with deprovision (plan 14a Task 10, R19)", () => {
  const USER_URN = "urn:ietf:params:scim:schemas:core:2.0:User";
  const PATCH_URN = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
  const ADA = "ada@acme.example";
  const OFF = {
    schemas: [PATCH_URN],
    Operations: [{ op: "replace", path: "active", value: false }],
  };

  /** Acme with SCIM and OAuth on, Ada made by the directory with a session, and a tree of Ada and a root of the owner. */
  async function scimScene() {
    const batches: AuthEvent[][] = [];
    const w = ssoSignInWorld({
      password: { hash: FAST, uniformSignUp: false, requireVerified: false },
      scim: {},
      oauth: {
        resources: [RESOURCE],
        scopes: SCOPES,
        registration: { cimd: false, dynamic: true },
      },
      observe: { sink: { write: (b: readonly AuthEvent[]) => void batches.push([...b]) } },
    });
    const acme = await acmeWithSso(w);
    const made = await createScimToken(w.config, SCIM_APP, {
      organizationId: acme.organizationId,
      name: "directory",
    });
    if (!made.ok) throw new Error(made.code);
    const token = made.value.token;
    const res = await scim(w, token, "POST", "/Users", {
      schemas: [USER_URN],
      userName: ADA,
      emails: [{ value: ADA, type: "work", primary: true }],
    });
    expect(res.status).toBe(201);
    const id = String(((await res.json()) as { id: string }).id);
    const ada = await w.storage.findOne("user", [{ field: "email", op: "eq", value: ADA }]);
    const owner = await w.storage.findOne("user", [
      { field: "email", op: "eq", value: "owner@acme.example" },
    ]);
    if (!ada || !owner) throw new Error("no user");
    const session = await createSession(w.config, {
      userId: ada.id,
      ip: null,
      userAgent: null,
      proved: true,
    });
    const client = await createClient(w.config, {
      name: "Mail app",
      authMethod: "client_secret_basic",
      redirectUris: [REDIRECT],
      grantTypes: FULL,
    });
    if (!client.ok) throw new Error(client.error);
    const now = w.clock.now();
    const at = (userId: string, parent: AgentGrantRow | null) =>
      seedGrant(w.storage, now, { parent, userId, clientId: client.value.client.id });
    const root = await at(ada.id, null);
    const kid = await at(ada.id, root);
    const other = await at(owner.id, null);
    const ends = async () => {
      await w.config.observe.flush();
      return batches.flat().filter((e) => e.name === "agents.end");
    };
    return { w, token, id, ada, session, root, kid, other, ends };
  }

  const reasonOf = async (w: { storage: StorageAdapter }, row: AgentGrantRow) =>
    (await grantOf(w.storage, row.id)).endReason;

  it("full round: a PATCH of active false ends each row of Ada with deprovision; the owner's row stays live", async () => {
    const s = await scimScene();
    expect((await scim(s.w, s.token, "PATCH", `/Users/${s.id}`, OFF)).status).toBe(200);
    expect(await reasonOf(s.w, s.root)).toBe("deprovision");
    expect(await reasonOf(s.w, s.kid)).toBe("deprovision");
    expect(await reasonOf(s.w, s.other)).toBeNull();
    expect(await s.ends()).toMatchObject([{ reason: "deprovision", count: 2 }]);
  });

  it("small round: lost rounds make a small round, which ends no session and each row of Ada with deprovision", async () => {
    const s = await scimScene();
    // A group write that changes the member row in the first round: a lost round.
    const real = s.w.config.storage;
    let lose = 1;
    const losing = (st: StorageAdapter, inTx: boolean): StorageAdapter =>
      new Proxy(st, {
        get(target, key, receiver) {
          const value = Reflect.get(target, key, receiver) as unknown;
          if (typeof value !== "function") return value;
          if (key === "transaction")
            return (fn: (tx: StorageAdapter) => Promise<unknown>) =>
              (value as (f: typeof fn) => Promise<unknown>).call(target, (tx) =>
                fn(losing(tx, true)),
              );
          return (...args: unknown[]) => {
            if (inTx && key === "delete" && args[0] === "member" && lose > 0) {
              lose--;
              return Promise.resolve(0);
            }
            return (value as (...a: unknown[]) => unknown).apply(target, args);
          };
        },
      }) as StorageAdapter;
    (s.w.config as { storage: StorageAdapter }).storage = losing(real, false);
    // With a name fill (NAME_CALLS) after one lost round, the meter of the memory store
    // has room for a small round and not for a full one. Without it the next round is full.
    const body = {
      ...OFF,
      Operations: [...OFF.Operations, { op: "replace", path: "name.givenName", value: "Ada" }],
    };
    const r = await scim(s.w, s.token, "PATCH", `/Users/${s.id}`, body);
    expect(r.status, await r.clone().text()).toBe(200);
    // A small round ends no session: its pending-end row covers them.
    expect(
      await real.findOne("session", [{ field: "id", op: "eq", value: s.session.session.id }]),
    ).not.toBeNull();
    expect(await reasonOf(s.w, s.root)).toBe("deprovision");
    expect(await reasonOf(s.w, s.kid)).toBe("deprovision");
    expect(await reasonOf(s.w, s.other)).toBeNull();
    expect(await s.ends()).toMatchObject([{ reason: "deprovision", count: 2 }]);
  });

  it("small form: markAllAccessEnd ends the trees in the transaction, and endFamilies runs the end again", async () => {
    const s = await scimScene();
    const families = familyEnds();
    s.w.clock.advance(1);
    const late = { row: null as AgentGrantRow | null };
    await s.w.storage.transaction(async (tx) => {
      await markAllAccessEnd(
        tx,
        s.w.config,
        s.ada.id,
        meterOf(s.w.storage, 0),
        "revoked",
        families,
      );
    });
    expect(await reasonOf(s.w, s.root)).toBe("deprovision");
    // A root that commits after the commit: the second run ends it.
    late.row = await seedGrant(s.w.storage, s.w.clock.now(), {
      parent: null,
      userId: s.ada.id,
      clientId: s.root.clientId,
    });
    await endFamilies(s.w.config, families);
    expect(await reasonOf(s.w, late.row)).toBe("deprovision");
    // One event for the run in the transaction (2) and one for the second run (1) (M3).
    expect(await s.ends()).toMatchObject([
      { reason: "deprovision", count: 2 },
      { reason: "deprovision", count: 1 },
    ]);
  });
});

describe("a client sweep and a code reuse end the grants (rulings T10-R2 and T10-R3)", () => {
  /** An idle client B with a root under the consent of C, and a subtree S below the D root of U with a row G of C. */
  async function idleHolder(s: Scene) {
    const b = await registered(s.h);
    // C gives B a root (Task 7) with no refresh row, so no read of the sweep keeps B.
    const root = await seedGrant(s.h.storage, s.h.clock.now(), {
      parent: null,
      userId: s.u.user.id,
      clientId: b,
      consent: s.c.id,
      refresh: false,
    });
    // B holds a subtree S below the D root of U, and S has a row G of client C (T10-R4).
    const sub = await seedGrant(s.h.storage, s.h.clock.now(), {
      parent: await grantOf(s.h.storage, gidOf((s.g as Grants).dRoot)),
      userId: s.u.user.id,
      clientId: b,
      refresh: false,
    });
    const third = await seedGrant(s.h.storage, s.h.clock.now(), {
      parent: sub,
      userId: s.u.user.id,
      clientId: s.c.id,
    });
    await s.h.storage.update("oauthClient", [{ field: "id", op: "eq", value: b }], {
      lastSeenAt: new Date(s.h.clock.now().getTime() - 91 * DAY_MS),
    });
    return { b, rows: [root, sub, third] };
  }

  it("T10-R2: the sweep of an idle client ends each grant of it, also a row below a held row, and deletes no grant row", async () => {
    const s = await scene();
    const { b, rows } = await idleHolder(s);
    // The client step with the room of a sweep budget of 50 calls.
    const storage = s.h.config.storage;
    const n = await sweepClients(s.h.config, storage, s.h.clock.now(), meterOf(storage, 0), 50);
    expect(n).toBe(1);
    expect(
      await s.h.storage.findMany("oauthClient", [{ field: "id", op: "eq", value: b }]),
    ).toEqual([]);
    for (const row of rows) expect((await grantOf(s.h.storage, row.id)).endReason).toBe("operator");
    expect((await grantOf(s.h.storage, gidOf((s.g as Grants).dRoot))).endReason).toBeNull();
    expect(await s.h.ends()).toMatchObject([{ reason: "operator", count: 3 }]);
  });

  it("T10-R5: the sweep of a core with agents false ends each grant of the idle client too", async () => {
    const s = await scene();
    const { b, rows } = await idleHolder(s);
    const off = await world({ agents: false }, { storage: s.h.storage, clock: s.h.clock });
    const storage = off.config.storage;
    const n = await sweepClients(off.config, storage, off.clock.now(), meterOf(storage, 0), 50);
    expect(n).toBe(1);
    expect(
      await s.h.storage.findOne("oauthClient", [{ field: "id", op: "eq", value: b }]),
    ).toBeNull();
    for (const row of rows) expect((await grantOf(s.h.storage, row.id)).endReason).toBe("operator");
  });

  it("T10-R5: an idle client with only ended grant rows goes with the plain delete, also in a whole sweep", async () => {
    const s = await scene();
    const { b, rows } = await idleHolder(s);
    const at = s.h.clock.now();
    for (const row of rows)
      await s.h.storage.update("agentGrant", [{ field: "id", op: "eq", value: row.id }], {
        endedAt: at,
        endReason: "operator",
      });
    const swept = await sweepExpired(s.h.config);
    expect(swept.oauthClients).toBe(1);
    expect(
      await s.h.storage.findOne("oauthClient", [{ field: "id", op: "eq", value: b }]),
    ).toBeNull();
  });

  /** An idle client B with one root of its own and no held row: the end is the fixed part only. */
  async function idleOwner(s: Scene) {
    const b = await registered(s.h);
    const root = await seedGrant(s.h.storage, s.h.clock.now(), {
      parent: null,
      userId: s.u.user.id,
      clientId: b,
      refresh: false,
    });
    await s.h.storage.update("oauthClient", [{ field: "id", op: "eq", value: b }], {
      lastSeenAt: new Date(s.h.clock.now().getTime() - 91 * DAY_MS),
    });
    return { b, root };
  }

  it("T10-R6: with no room for the fixed end the client is kept and its grants stay; one call more of room ends them and deletes it", async () => {
    // The step keeps the guard read 1 (final review M1), the root update 1, the fixed end 7 (its
    // D1 count, with the second run of review N2), and 1 for a keep. On the memory store the
    // meter reads 4 calls at that point, so the held loop gets limit - 14 calls (measured
    // 2026-11-28). At 14 it gets none, at 15 one: the empty read.
    for (const [limit, gone] of [
      [14, false],
      [15, true],
    ] as const) {
      const s = await scene({}, false);
      const { b, root } = await idleOwner(s);
      const storage = s.h.config.storage;
      const n = await sweepClients(
        s.h.config,
        storage,
        s.h.clock.now(),
        meterOf(storage, 0),
        limit,
      );
      expect(n, `limit ${limit}`).toBe(gone ? 1 : 0);
      const row = await s.h.storage.findOne("oauthClient", [{ field: "id", op: "eq", value: b }]);
      if (gone) expect(row).toBeNull();
      else expect(row?.lastSeenAt).toEqual(s.h.clock.now());
      expect((await grantOf(s.h.storage, root.id)).endReason).toBe(gone ? "operator" : null);
    }
  });

  it("T10-R6: the sweep ends the held subtrees of an idle client over several sweeps, then deletes the client", async () => {
    const s = await scene({}, false);
    const b = await registered(s.h);
    // 30 held subtrees below 2 roots of D, 15 each: inside the cap of 20 children (I-T1).
    const dRoots: AgentGrantRow[] = [];
    for (let r = 0; r < 2; r++)
      dRoots.push(
        await seedGrant(s.h.storage, s.h.clock.now(), {
          parent: null,
          userId: s.u.user.id,
          clientId: s.d.id,
          refresh: false,
        }),
      );
    const dRoot = dRoots[0] as AgentGrantRow;
    let third: AgentGrantRow | null = null;
    for (let i = 0; i < 30; i++) {
      s.h.clock.advance(1);
      const held = await seedGrant(s.h.storage, s.h.clock.now(), {
        parent: dRoots[i % 2] as AgentGrantRow,
        userId: s.u.user.id,
        clientId: b,
        refresh: false,
      });
      // A row of a third client below a subtree of a late sweep.
      if (i === 25)
        third = await seedGrant(s.h.storage, s.h.clock.now(), {
          parent: held,
          userId: s.u.user.id,
          clientId: s.c.id,
          refresh: false,
        });
    }
    await s.h.storage.update("oauthClient", [{ field: "id", op: "eq", value: b }], {
      lastSeenAt: new Date(s.h.clock.now().getTime() - 91 * DAY_MS),
    });
    const live = async () =>
      (
        await s.h.storage.findMany("agentGrant", [
          { field: "clientId", op: "in", value: [b, s.c.id] },
          { field: "endedAt", op: "eq", value: null },
        ])
      ).length;
    const storage = s.h.config.storage;
    // A limit of 20: on the memory store the held loop of each sweep gets 6 calls, 1 read and
    // the two runs of 2 subtrees (final reviews I2 and M1, review N2; measured 2026-11-28). The
    // fifteenth sweep ends the last 2 subtrees, reads an empty page, and deletes the client.
    const counts = [await live()];
    let n = 0;
    while (n === 0 && counts.length < 30) {
      n = await sweepClients(s.h.config, storage, s.h.clock.now(), meterOf(storage, 0), 20);
      counts.push(await live());
    }
    expect(n).toBe(1);
    expect(counts).toEqual([31, 29, 27, 25, 23, 21, 19, 17, 15, 13, 11, 9, 7, 4, 2, 0]);
    expect(
      await s.h.storage.findOne("oauthClient", [{ field: "id", op: "eq", value: b }]),
    ).toBeNull();
    expect((await grantOf(s.h.storage, third?.id ?? "")).endReason).toBe("operator");
    expect((await grantOf(s.h.storage, dRoot.id)).endReason).toBeNull();
  });

  it("T10-R6: an idle client with only expired grant rows, not ended, goes with the plain delete", async () => {
    const s = await scene({}, false);
    const { b, root } = await idleOwner(s);
    await s.h.storage.update("agentGrant", [{ field: "id", op: "eq", value: root.id }], {
      expiresAt: new Date(s.h.clock.now().getTime() - 1000),
    });
    const storage = s.h.config.storage;
    s.h.meter.calls = [];
    const n = await sweepClients(s.h.config, storage, s.h.clock.now(), meterOf(storage, 0), 50);
    const calls = s.h.meter.calls;
    s.h.meter.calls = null;
    expect(n).toBe(1);
    // No transaction, and only the one tree update after the plain delete (final review I1).
    expect(calls.filter((c) => c === "transaction" || c === "update:agentGrant")).toEqual([
      "update:agentGrant",
    ]);
    expect(
      await s.h.storage.findOne("oauthClient", [{ field: "id", op: "eq", value: b }]),
    ).toBeNull();
  });

  it("M2: the second run of the sweep ends a root of the client that commits after its transaction", async () => {
    const s = await scene({}, false);
    const { b } = await idleOwner(s);
    let rival: AgentGrantRow | null = null;
    s.h.meter.afterTreeCommit = async () => {
      rival = await seedGrant(s.h.storage, s.h.clock.now(), {
        parent: null,
        userId: s.u.user.id,
        clientId: b,
        refresh: false,
      });
    };
    const storage = s.h.config.storage;
    expect(await sweepClients(s.h.config, storage, s.h.clock.now(), meterOf(storage, 0), 50)).toBe(
      1,
    );
    expect(rival).not.toBeNull();
    expect((await grantOf(s.h.storage, (rival as AgentGrantRow | null)?.id ?? "")).endReason).toBe(
      "operator",
    );
    // One event for each committed step: the tree update first, then the second run (R3-M2).
    expect(await s.h.ends()).toMatchObject([
      { reason: "operator", count: 1 },
      { reason: "operator", count: 1 },
    ]);
  });

  it("M2: the held part of the second run of the sweep ends a held row that commits after its transaction", async () => {
    const s = await scene({}, false);
    const { b } = await idleOwner(s);
    const dRoot = await seedGrant(s.h.storage, s.h.clock.now(), {
      parent: null,
      userId: s.u.user.id,
      clientId: s.d.id,
      refresh: false,
    });
    let rival: AgentGrantRow | null = null;
    s.h.meter.afterTreeCommit = async () => {
      rival = await seedGrant(s.h.storage, s.h.clock.now(), {
        parent: dRoot,
        userId: s.u.user.id,
        clientId: b,
        refresh: false,
      });
    };
    const storage = s.h.config.storage;
    expect(await sweepClients(s.h.config, storage, s.h.clock.now(), meterOf(storage, 0), 50)).toBe(
      1,
    );
    expect((await grantOf(s.h.storage, (rival as AgentGrantRow | null)?.id ?? "")).endReason).toBe(
      "operator",
    );
    expect((await grantOf(s.h.storage, dRoot.id)).endReason).toBeNull();
  });

  it("M1: a client that a request sees after the idle read keeps its grants and its row", async () => {
    const s = await scene({}, false);
    const { b, root } = await idleOwner(s);
    s.h.meter.around = {
      before: (call) => call === "findOne:agentGrant",
      run: async () => {
        await s.h.storage.update("oauthClient", [{ field: "id", op: "eq", value: b }], {
          lastSeenAt: s.h.clock.now(),
        });
      },
    };
    const storage = s.h.config.storage;
    expect(await sweepClients(s.h.config, storage, s.h.clock.now(), meterOf(storage, 0), 50)).toBe(
      0,
    );
    expect((await grantOf(s.h.storage, root.id)).endReason).toBeNull();
    expect(
      await s.h.storage.findOne("oauthClient", [{ field: "id", op: "eq", value: b }]),
    ).not.toBeNull();
  });

  it("I1: a grant for the client that commits between the grant reads and the plain delete ends after the delete", async () => {
    const s = await scene({}, false);
    const b = await registered(s.h);
    await s.h.storage.update("oauthClient", [{ field: "id", op: "eq", value: b }], {
      lastSeenAt: new Date(s.h.clock.now().getTime() - 91 * DAY_MS),
    });
    // C gives B a root (Task 7) after the sweep read that B holds no grant.
    s.h.meter.around = {
      before: (call) => call === "delete:oauthClient",
      run: async () => {
        await seedGrant(s.h.storage, s.h.clock.now(), {
          parent: null,
          userId: s.u.user.id,
          clientId: b,
          consent: s.c.id,
          refresh: false,
        });
      },
    };
    const storage = s.h.config.storage;
    expect(await sweepClients(s.h.config, storage, s.h.clock.now(), meterOf(storage, 0), 50)).toBe(
      1,
    );
    expect(s.h.meter.around).toBeNull();
    expect(await liveOf(s.h.storage, { clientId: b })).toBe(0);
  });

  it("N2: at the least limit that deletes the idle client, the end after the delete still ends the raced grant", async () => {
    let checked = false;
    for (let limit = 1; limit <= 30 && !checked; limit++) {
      const s = await scene({}, false);
      const b = await registered(s.h);
      await s.h.storage.update("oauthClient", [{ field: "id", op: "eq", value: b }], {
        lastSeenAt: new Date(s.h.clock.now().getTime() - 91 * DAY_MS),
      });
      s.h.meter.around = {
        before: (call) => call === "delete:oauthClient",
        run: async () => {
          await seedGrant(s.h.storage, s.h.clock.now(), {
            parent: null,
            userId: s.u.user.id,
            clientId: b,
            consent: s.c.id,
            refresh: false,
          });
        },
      };
      const storage = s.h.config.storage;
      const n = await sweepClients(
        s.h.config,
        storage,
        s.h.clock.now(),
        meterOf(storage, 0),
        limit,
      );
      if (n === 0) continue;
      // The first limit with room for the delete: the held read of the end has room for one top.
      expect(await liveOf(s.h.storage, { clientId: b }), `limit ${limit}`).toBe(0);
      checked = true;
    }
    expect(checked).toBe(true);
  });

  it("I2: a child of a third client below a held top, inserted between the two ends of the top, ends in the sweep", async () => {
    const s = await scene({}, false);
    const { b } = await idleOwner(s);
    const dRoot = await seedGrant(s.h.storage, s.h.clock.now(), {
      parent: null,
      userId: s.u.user.id,
      clientId: s.d.id,
      refresh: false,
    });
    const top = await seedGrant(s.h.storage, s.h.clock.now(), {
      parent: dRoot,
      userId: s.u.user.id,
      clientId: b,
      refresh: false,
    });
    s.h.meter.around = raceBelow(s.h.storage, top, s.u.user.id);
    const storage = s.h.config.storage;
    expect(await sweepClients(s.h.config, storage, s.h.clock.now(), meterOf(storage, 0), 50)).toBe(
      1,
    );
    expect(s.h.meter.around).toBeNull();
    expect(await liveBelow(s.h.storage, top)).toBe(0);
  });

  it("I2: the second run runs when the first ended rows, also when the guarded delete finds no row", async () => {
    const s = await scene({}, false);
    const { b } = await idleOwner(s);
    let rival: AgentGrantRow | null = null;
    // A request sees B before the transaction, and B delegates once more.
    s.h.meter.around = {
      before: (call) => call === "transaction:",
      run: async () => {
        await s.h.storage.update("oauthClient", [{ field: "id", op: "eq", value: b }], {
          lastSeenAt: s.h.clock.now(),
        });
        rival = await seedGrant(s.h.storage, s.h.clock.now(), {
          parent: null,
          userId: s.u.user.id,
          clientId: b,
          refresh: false,
        });
      },
    };
    const storage = s.h.config.storage;
    expect(await sweepClients(s.h.config, storage, s.h.clock.now(), meterOf(storage, 0), 50)).toBe(
      0,
    );
    expect((await grantOf(s.h.storage, (rival as AgentGrantRow | null)?.id ?? "")).endReason).toBe(
      "operator",
    );
  });

  it("T10-R6: a held loop with room that ends nothing keeps the client, out of the idle set", async () => {
    const s = await scene();
    const { b, rows } = await idleHolder(s);
    const storage = s.h.config.storage;
    // On the memory store the held loop gets limit - 14 calls: 1 here, the read only.
    const n = await sweepClients(s.h.config, storage, s.h.clock.now(), meterOf(storage, 0), 15);
    expect(n).toBe(0);
    const row = await s.h.storage.findOne("oauthClient", [{ field: "id", op: "eq", value: b }]);
    expect(row?.lastSeenAt).toEqual(s.h.clock.now());
    for (const r of rows) expect((await grantOf(s.h.storage, r.id)).endReason).toBeNull();
  });

  it("T10-R2: an idle client with no grant row goes with the plain delete, 5 calls", async () => {
    const s = await scene({}, false);
    const b = await registered(s.h);
    await s.h.storage.update("oauthClient", [{ field: "id", op: "eq", value: b }], {
      lastSeenAt: new Date(s.h.clock.now().getTime() - 91 * DAY_MS),
    });
    s.h.meter.calls = [];
    const swept = await sweepExpired(s.h.config);
    const calls = s.h.meter.calls;
    s.h.meter.calls = null;
    expect(swept.oauthClients).toBe(1);
    // The calls of the client step: from its consent read to its delete.
    const from = calls.indexOf("findOne:oauthConsent");
    const step = calls.slice(from, calls.indexOf("delete:oauthClient", from) + 1);
    expect(
      step.filter((c) => /:oauthConsent$|:oauthToken$|:agentGrant$|:oauthClient$/.test(c)),
    ).toEqual([
      "findOne:oauthConsent",
      "findOne:oauthToken",
      "findOne:agentGrant",
      "findOne:agentGrant",
      "delete:oauthClient",
    ]);
  });

  it("M7: a refresh that the door refuses ends no tree: a root made after the act stays live", async () => {
    const s = await scene({}, false);
    const families = familyEnds();
    await s.h.storage.transaction(async (tx) => {
      const at = await markAllAccessEnd(
        tx,
        s.h.config,
        s.u.user.id,
        meterOf(s.h.storage, 0),
        "revoked",
        families,
      );
      await tx.update("user", [{ field: "id", op: "eq", value: s.u.user.id }], {
        updatedAt: new Date(Math.max(s.h.clock.now().getTime(), at.getTime())),
      });
    });
    await endFamilies(s.h.config, families);
    s.h.clock.advance(60_000);
    const fresh = await seedGrant(s.h.storage, s.h.clock.now(), {
      parent: null,
      userId: s.u.user.id,
      clientId: s.c.id,
    });
    // The plain row of the family from before the act: the door refuses it.
    expect((await s.h.auth.handle(refreshPost(s.c, s.uc.refresh_token ?? ""))).status).toBe(400);
    expect((await grantOf(s.h.storage, fresh.id)).endReason).toBeNull();
  });

  it("T10-R3: a code presented again ends each C tree of U with reuse; the D rows stay live", async () => {
    const s = await scene();
    const p = await pkce();
    const { code } = await authorized(s.h, s.u.cookie, {
      clientId: s.c.id,
      challenge: p.challenge,
      scope: "read",
    });
    const exchange = () =>
      s.h.auth.handle(
        tokenPost(
          {
            grant_type: "authorization_code",
            code,
            code_verifier: p.verifier,
            redirect_uri: REDIRECT,
            resource: RESOURCE,
          },
          { authorization: s.c.auth },
        ),
      );
    await tokens(await exchange());
    expect(await answer(await exchange())).toEqual({
      status: 400,
      body: { error: "invalid_grant" },
    });
    expect(await reasons(s.h, s.g as Grants)).toEqual({
      cRoot: "reuse",
      cKid: "reuse",
      dRoot: null,
      held: null,
      vRoot: null,
    });
    expect(await s.h.ends()).toMatchObject([{ reason: "reuse", count: 2 }]);
  });

  it("M8: a spent code of U and C that client D sends ends no tree", async () => {
    const s = await scene();
    const p = await pkce();
    const { code } = await authorized(s.h, s.u.cookie, {
      clientId: s.c.id,
      challenge: p.challenge,
      scope: "read",
    });
    const exchange = (c: Client) =>
      s.h.auth.handle(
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
      );
    await tokens(await exchange(s.c));
    expect((await exchange(s.d)).status).toBe(400);
    expect(await reasons(s.h, s.g as Grants)).toEqual({
      cRoot: null,
      cKid: null,
      dRoot: null,
      held: null,
      vRoot: null,
    });
  });

  it("M6: a revoke with no client id answers invalid_body and ends no tree", async () => {
    const s = await scene();
    const revoke = s.h.auth.api.oauth?.revoke as (i: unknown) => Promise<unknown>;
    expect(await revoke({ userId: s.u.user.id })).toEqual({
      ok: false,
      code: "invalid_body",
      status: 400,
    });
    expect(await reasons(s.h, s.g as Grants)).toEqual({
      cRoot: null,
      cKid: null,
      dRoot: null,
      held: null,
      vRoot: null,
    });
  });
});

describe("a client delete that D1 stops goes on at each later call (review I2)", () => {
  it("four calls finish a client of more rows than one call can delete, and each later call goes on", async () => {
    const h = await world();
    const c = await clientOf(h, "Mail app");
    const now = h.clock.now();
    // 300 one-row trees of C, as delegations write them: 100 live roots for each of 3 users,
    // the cap of one user under one consent (final review I-T1).
    for (const email of ["ada@example.com", "bob@example.com", "cy@example.com"]) {
      const u = await signedIn(h, email);
      for (let i = 0; i < 100; i++)
        await seedGrant(h.storage, now, {
          parent: null,
          userId: u.user.id,
          clientId: c.id,
          refresh: false,
        });
    }
    const left = async () =>
      (await h.storage.findMany("agentGrant", [{ field: "rootClientId", op: "eq", value: c.id }]))
        .length;
    // As D1 Free: each call stops at its 18th storage call, with no undo of what committed.
    const limited = (): StorageAdapter => {
      let n = 0;
      const wrap = (st: StorageAdapter): StorageAdapter =>
        new Proxy(st, {
          get(target, key, receiver) {
            const value = Reflect.get(target, key, receiver) as unknown;
            if (typeof value !== "function") return value;
            if (key === "transaction")
              return (fn: (tx: StorageAdapter) => Promise<unknown>) =>
                (value as (f: typeof fn) => Promise<unknown>).call(target, (tx) => fn(wrap(tx)));
            if (key === "statementsSent" || key === "rowsPerInsert") return value.bind(target);
            return (...args: unknown[]) => {
              n++;
              if (n > 17) throw new Error("D1: too many API requests by single worker invocation");
              return (value as (...a: unknown[]) => unknown).apply(target, args);
            };
          },
        }) as StorageAdapter;
      return wrap(h.storage);
    };
    const counts: number[] = [await left()];
    let answer: unknown = null;
    for (let call = 0; call < 5 && answer === null; call++) {
      try {
        answer = await deleteClient({ ...h.config, storage: limited() }, { clientId: c.id });
      } catch {
        // The call stopped; the next one goes on.
      }
      counts.push(await left());
    }
    expect(answer).toEqual({ ok: false, error: "invalid_client", status: 401 });
    // Plan 14b Task 9 (ruling C14) adds the canary delete to each page: 4 calls, was 3. So the
    // first call ends the trees and deletes the client row, and its 17 calls leave no room for a
    // page: it removes no row. The second and the third call remove 150 rows each, and the
    // fourth finds no client and no row. Before, three calls removed rows and finished. No call
    // leaves a live grant of the client (T10-R1), and each later call goes on.
    // Plan 14c Task 10 (ruling A29 (1)) adds the approval delete before each page: 5 calls, was
    // 4. The 13 calls after the 4 of the start fit 2 pages: the second, the third, and the
    // fourth call remove 100 rows each, and the fourth finds the end and answers.
    expect(counts).toEqual([300, 300, 200, 100, 0]);
  });

  it("T10-R6: a client that holds more subtrees than one call can end: each call ends or removes rows, and later calls finish", async () => {
    const h = await world();
    const c = await clientOf(h, "Mail app");
    const d = await clientOf(h, "Files app");
    const third = await clientOf(h, "Notes app");
    const u = await signedIn(h);
    // 120 subtrees of C below 6 roots of D, 20 each (the cap, final review I-T1), and a row of a
    // third client below the 111th, so it sits in the third page of the held read.
    const dRoots: AgentGrantRow[] = [];
    for (let r = 0; r < 6; r++)
      dRoots.push(
        await seedGrant(h.storage, h.clock.now(), {
          parent: null,
          userId: u.user.id,
          clientId: d.id,
          refresh: false,
        }),
      );
    const dRoot = dRoots[0] as AgentGrantRow;
    let late: AgentGrantRow | null = null;
    for (let i = 0; i < 120; i++) {
      h.clock.advance(1);
      const held = await seedGrant(h.storage, h.clock.now(), {
        parent: dRoots[Math.floor(i / 20)] as AgentGrantRow,
        userId: u.user.id,
        clientId: c.id,
        refresh: false,
      });
      if (i === 110)
        late = await seedGrant(h.storage, h.clock.now(), {
          parent: held,
          userId: u.user.id,
          clientId: third.id,
          refresh: false,
        });
    }
    const live = async () =>
      (
        await h.storage.findMany("agentGrant", [
          { field: "clientId", op: "in", value: [c.id, third.id] },
          { field: "endedAt", op: "eq", value: null },
        ])
      ).length;
    const rows = async () =>
      (await h.storage.findMany("agentGrant", [{ field: "clientId", op: "eq", value: c.id }]))
        .length;
    const counts: [number, number][] = [[await live(), await rows()]];
    let answer: unknown = null;
    for (let call = 0; call < 40 && answer === null; call++) {
      try {
        answer = await deleteClient(
          { ...h.config, storage: stopAt(h.storage, 50) },
          { clientId: c.id },
        );
      } catch {
        // The call stopped at its 51st storage call; the next one goes on.
      }
      counts.push([await live(), await rows()]);
    }
    expect(answer).not.toBeNull();
    expect(counts.length).toBeGreaterThan(3);
    // Each call ended live rows or deleted rows of C.
    for (let i = 1; i < counts.length; i++) {
      const [liveNow, rowsNow] = counts[i] ?? [0, 0];
      const [liveBefore, rowsBefore] = counts[i - 1] ?? [0, 0];
      expect(liveNow < liveBefore || rowsNow < rowsBefore, `call ${i}`).toBe(true);
    }
    expect(counts.at(-1)).toEqual([0, 0]);
    // The held loop ends each live row before the page delete takes the rows (T10-R6).
    expect(counts.some(([liveNow, rowsNow]) => liveNow === 0 && rowsNow > 0)).toBe(true);
    expect(
      await h.storage.findMany("agentGrant", [{ field: "id", op: "eq", value: late?.id ?? "" }]),
    ).toEqual([]);
    expect((await grantOf(h.storage, dRoot.id)).endReason).toBeNull();
  });

  /** Client C with one root of its own and `n` subtrees below a D root, in the order of their ids, and a row of a third client below the last. */
  async function heldWorld(n: number) {
    const h = await world();
    const c = await clientOf(h, "Mail app");
    const d = await clientOf(h, "Files app");
    const third = await clientOf(h, "Notes app");
    const u = await signedIn(h);
    const at = { userId: u.user.id, refresh: false as const };
    await seedGrant(h.storage, h.clock.now(), { ...at, parent: null, clientId: c.id });
    // At most AGENT_CHILDREN_MAX subtrees below each root of D (final review I-T1).
    let dRoot: AgentGrantRow | null = null;
    let last: AgentGrantRow | null = null;
    for (let i = 0; i < n; i++) {
      h.clock.advance(1);
      if (i % AGENT_CHILDREN_MAX === 0)
        dRoot = await seedGrant(h.storage, h.clock.now(), { ...at, parent: null, clientId: d.id });
      last = await seedGrant(h.storage, h.clock.now(), { ...at, parent: dRoot, clientId: c.id });
    }
    await seedGrant(h.storage, h.clock.now(), { ...at, parent: last, clientId: third.id });
    const live = async () =>
      (
        await h.storage.findMany("agentGrant", [
          { field: "clientId", op: "in", value: [c.id, third.id] },
          { field: "endedAt", op: "eq", value: null },
        ])
      ).length;
    const clientLeft = async () =>
      (await h.storage.findOne("oauthClient", [{ field: "id", op: "eq", value: c.id }])) !== null;
    const counted = async () => (await h.ends()).reduce((sum, e) => sum + Number(e.count), 0);
    return { h, c, u, last, live, clientLeft, counted };
  }

  it("I2: a child of a third client below a held top, inserted between the two ends of the top, ends before the client row goes", async () => {
    const { h, c, u, last } = await heldWorld(1);
    const top = last as AgentGrantRow;
    let below = -1;
    const race = raceBelow(h.storage, top, u.user.id);
    h.meter.around = {
      ...race,
      run: async () => {
        await race.run();
        // The check at the start of the transaction that deletes the client row.
        h.meter.around = {
          before: (call) => call === "transaction:",
          run: async () => {
            below = await liveBelow(h.storage, top);
          },
        };
      },
    };
    expect((await h.auth.api.oauth?.clients.delete({ clientId: c.id }))?.ok).toBe(true);
    expect(below).toBe(0);
  });

  it("R3-M1: a client delete that D1 stops in its held loop leaves the client row while a held subtree is live; a later call goes on", async () => {
    const { h, c, live, clientLeft } = await heldWorld(60);
    await expect(
      deleteClient({ ...h.config, storage: stopAt(h.storage, 20) }, { clientId: c.id }),
    ).rejects.toThrow("D1");
    expect(await live()).toBeGreaterThan(0);
    expect(await clientLeft()).toBe(true);
    let answer: unknown = null;
    for (let call = 0; call < 40 && answer === null; call++)
      answer = await deleteClient(
        { ...h.config, storage: stopAt(h.storage, 50) },
        { clientId: c.id },
      ).catch(() => null);
    expect(await live()).toBe(0);
    expect(await clientLeft()).toBe(false);
  });

  it("R3-M2: a stopped call emits the count of each step that it committed", async () => {
    const { h, c, live, counted } = await heldWorld(60);
    const before = await live();
    await expect(
      deleteClient({ ...h.config, storage: stopAt(h.storage, 20) }, { clientId: c.id }),
    ).rejects.toThrow("D1");
    const ended = before - (await live());
    expect(ended).toBeGreaterThan(0);
    expect(await counted()).toBe(ended);
  });

  it("R3-M2: a whole client delete of own trees and held rows counts each ended row once, one event for each committed step", async () => {
    const { h, c, counted } = await heldWorld(5);
    expect((await h.auth.api.oauth?.clients.delete({ clientId: c.id }))?.ok).toBe(true);
    // The own root, the 5 held subtrees, and the row of the third client below the last.
    expect(await counted()).toBe(7);
    // The tree update before the transaction (1) and one held page (6).
    expect((await h.ends()).map((e) => e.count)).toEqual([1, 6]);
  });
});

describe("the steps of a client delete around its transaction (P10)", () => {
  /**
   * A view of `storage` for one client delete. `inTx` runs one time at the
   * client row delete in the transaction, before it: a rival write inside
   * the transaction. After that transaction commits, `atCleanup` runs one
   * time before the first grant step of `deleteGrantsOf`: its refresh row
   * delete by `clientId` or its held read, whichever comes first. So it runs
   * after `endFamilies`, which reads the refresh rows of the client again.
   * Each call `stop` after the commit throws, as D1 at its query limit.
   */
  interface DeleteHooks {
    inTx?: (() => Promise<unknown>) | undefined;
    atCleanup?: (() => Promise<unknown>) | undefined;
    stop?: string;
  }
  function deleteView(storage: StorageAdapter, hooks: DeleteHooks): StorageAdapter {
    let committed = false;
    const view = (st: StorageAdapter, inTransaction: boolean): StorageAdapter =>
      new Proxy(st, {
        get(target, key, receiver) {
          const value = Reflect.get(target, key, receiver) as unknown;
          if (typeof value !== "function") return value;
          if (key === "transaction")
            return async (fn: (tx: StorageAdapter) => Promise<unknown>) => {
              let held = false;
              const out = await (value as (f: typeof fn) => Promise<unknown>).call(target, (tx) =>
                fn(
                  new Proxy(view(tx, true), {
                    get(t, k, r) {
                      const v = Reflect.get(t, k, r) as unknown;
                      if (k !== "delete" || typeof v !== "function") return v;
                      return async (model: string, ...rest: unknown[]) => {
                        if (model === "oauthClient") {
                          held = true;
                          const run = hooks.inTx;
                          hooks.inTx = undefined;
                          await run?.();
                        }
                        return (v as (...a: unknown[]) => unknown).call(t, model, ...rest);
                      };
                    },
                  }),
                ),
              );
              if (held) committed = true;
              return out;
            };
          return async (...args: unknown[]) => {
            const call = `${String(key)}:${String(args[0])}`;
            if (committed && !inTransaction) {
              const where = (args[1] ?? []) as { field: string }[];
              const cleanup =
                call === "findMany:agentGrant" ||
                (call === "delete:oauthToken" && where.some((w) => w.field === "clientId"));
              if (cleanup && hooks.atCleanup) {
                const run = hooks.atCleanup;
                hooks.atCleanup = undefined;
                await run();
              }
              if (call === hooks.stop)
                throw new Error("D1: too many API requests by single worker invocation");
            }
            return (value as (...a: unknown[]) => unknown).apply(target, args);
          };
        },
      }) as StorageAdapter;
    return view(storage, false);
  }

  /**
   * The public delete (`auth.api.oauth.clients.delete`) of a second core of the same app, on
   * `deleteView` of the scene's storage and on the scene's clock (the form of T10-R5).
   */
  async function deleteThrough(s: Awaited<ReturnType<typeof scene>>, hooks: DeleteHooks) {
    const app = await world({}, { storage: deleteView(s.h.storage, hooks), clock: s.h.clock });
    const clients = app.auth.api.oauth?.clients;
    if (!clients) throw new Error("oauth is off");
    return { app, done: () => clients.delete({ clientId: s.c.id }) };
  }

  it("P10: a root of C that a rival writes inside the delete transaction ends there, with its own agents.end", async () => {
    const s = await scene();
    let late: AgentGrantRow | null = null;
    const { app, done } = await deleteThrough(s, {
      inTx: async () => {
        late = await seedGrant(s.h.storage, s.h.clock.now(), {
          parent: null,
          userId: s.v.user.id,
          clientId: s.c.id,
          refresh: false,
        });
      },
    });
    expect(await done()).toEqual({ ok: true, value: { ok: true } });
    expect(late).not.toBeNull();
    // The tree update before the transaction (3), the held page (1), and the transaction (1).
    expect((await app.ends()).map((e) => [e.reason, e.count])).toEqual([
      ["operator", 3],
      ["operator", 1],
      ["operator", 1],
    ]);
    expect(
      await s.h.storage.findMany("agentGrant", [
        { field: "rootClientId", op: "eq", value: s.c.id },
      ]),
    ).toEqual([]);
  });

  it("P10: the refresh row delete comes before the second held loop: a stop at the held read leaves no refresh row of C that a request in flight wrote", async () => {
    const s = await scene();
    const { done } = await deleteThrough(s, {
      // A code exchange in flight: it read the consent before the delete, and its
      // refresh row of a new family commits after endFamilies read the client again.
      atCleanup: async () => {
        const now = s.h.clock.now();
        await s.h.storage.create("oauthToken", {
          id: "t-in-flight",
          tokenHash: await sha256Hex(randomBase64Url(32)),
          familyId: "f-in-flight",
          userId: s.v.user.id,
          clientId: s.c.id,
          scopes: ["read"],
          resource: RESOURCE,
          expiresAt: new Date(now.getTime() + DAY_MS),
          usedAt: null,
          parentId: null,
          dpopJkt: null,
          grantId: null,
          createdAt: now,
          updatedAt: now,
        });
      },
      stop: "findMany:agentGrant",
    });
    await expect(done()).rejects.toThrow("D1");
    expect(
      await s.h.storage.findMany("oauthToken", [{ field: "clientId", op: "eq", value: s.c.id }]),
    ).toEqual([]);
    expect(
      await s.h.storage.findMany("oauthClient", [{ field: "id", op: "eq", value: s.c.id }]),
    ).toEqual([]);
  });
});

/** A view of `storage` that throws at its call `n + 1`, as D1 at its query limit, with no undo of what committed. */
function stopAt(storage: StorageAdapter, n: number): StorageAdapter {
  let sent = 0;
  const wrap = (st: StorageAdapter): StorageAdapter =>
    new Proxy(st, {
      get(target, key, receiver) {
        const value = Reflect.get(target, key, receiver) as unknown;
        if (typeof value !== "function") return value;
        if (key === "transaction")
          return (fn: (tx: StorageAdapter) => Promise<unknown>) =>
            (value as (f: typeof fn) => Promise<unknown>).call(target, (tx) => fn(wrap(tx)));
        if (key === "statementsSent" || key === "rowsPerInsert") return value.bind(target);
        return (...args: unknown[]) => {
          sent++;
          if (sent > n) throw new Error("D1: too many API requests by single worker invocation");
          return (value as (...a: unknown[]) => unknown).apply(target, args);
        };
      },
    }) as StorageAdapter;
  return wrap(storage);
}

/**
 * Ruling R19 and S-R4: each user-scoped delete of the refresh rows names the
 * tree end beside it. The scan reads each call of `deleteFamilies` and each
 * `delete("oauthToken"` in `packages/core/src`, by file and top-level
 * function. A new site with no entry fails. An entry with `end` holds the
 * text of the tree end, after the call in the same function. The scan also
 * reads `deleteRows` and `deleteOnlyWhile`, a call that the formatter breaks
 * after its parenthesis, and a call of a module that names the function
 * (review M4). The user delete takes the refresh rows through its model
 * loop and leaves the agent grants to the sweep (O-R7): a row below pins it.
 */
const SITES: Record<string, { end: string } | { none: string }> = {
  "engine/oauth-grants.ts revokeGrant deleteFamilies": {
    end: 'endTreesIn(tx, config, ends, { userId: input.userId, rootClientId: input.clientId }, "consent")',
  },
  "engine/oauth-grants.ts deleteOAuthTokens deleteFamilies": {
    end: 'endTreesIn(tx, config, ends, { userId }, "reset")',
  },
  "engine/operator/access-end.ts endAllAccessPage delete oauthToken": {
    end: "endTreesIn(tx, config, ends.families, { userId }, TREE_END_OF[reason])",
  },
  "engine/operator/sessions.ts endUserSessions delete oauthToken": {
    end: 'endTreesIn(tx, config, ends.families, { userId }, "operator")',
  },
  "engine/oauth-client-store.ts deleteClient deleteFamilies": {
    none: "a client scope: deleteTreesOf deletes the trees of the client",
  },
  "engine/oauth-client-store.ts deleteGrantsOf delete oauthToken": {
    none: "a client scope, after the commit, and again at a later call for the id (CR3, T10-R1)",
  },
  "engine/oauth-clients.ts refreshCimdRow deleteFamilies": {
    // A client that becomes public loses its refresh rows and its grants (T10-R3).
    end: "endTreesOfClient(tx, byUrl, end)",
  },
  "engine/oauth-family.ts revokeFamily delete oauthToken": {
    none: "one family by its id: each caller ends its own trees",
  },
  "engine/oauth-family.ts deleteFamilies delete oauthToken": {
    none: "the body of deleteFamilies: each call of it is an entry here",
  },
  "engine/oauth-token.ts issueTokens delete oauthToken": {
    none: "one new row by its id, never answered",
  },
  "engine/agent-delegate.ts dropOwn delete oauthToken": {
    none: "the rows of one new grant",
  },
  "engine/agent-delegate.ts standsAfterInsert delete oauthToken": {
    none: "the rows of one new grant",
  },
  "engine/agent-grants.ts deleteTreesPage delete oauthToken": {
    none: "the rows of one page of the deleted grants of a client",
  },
  "engine/sweep.ts sweepExpired delete oauthToken": { none: "the expired rows of every user" },
  "engine/sweep.ts sweepAgentGrants delete oauthToken": {
    none: "the refresh rows of the old grants that the sweep deletes (Task 13)",
  },
  // The rows of users that are gone: the grants of the users go in the same transaction (O-R7).
  "engine/sweep.ts sweepGoneUserGrants delete oauthToken": {
    end: 'tx.delete("agentGrant", [{ field: "userId", op: "in", value: gone }])',
  },
  "storage/conformance.ts runAdapterConformance delete oauthToken": {
    none: "the conformance kit, not an end",
  },
};

/**
 * CR20, T10-R1, and T10-R6: each delete of an `oauthClient` row ends the
 * trees of the client in a fixed count of statements, in the same
 * transaction. The same scan, for each `delete("oauthClient"` and
 * `deleteRows("oauthClient"`.
 */
const CLIENT_SITES: Record<string, { end: string }> = {
  "engine/oauth-client-store.ts deleteClient delete oauthClient": {
    end: "endTreesOfClient(tx, { clientId: row.id }, end)",
  },
  // T10-R2: the sweep deletes no grant row; the grant sweep removes the ended rows later.
  // The first delete is the plain delete of a client with no live grant row: the end after it
  // (final review I1). The scan reads each site only up to the next client delete.
  "engine/sweep.ts sweepClients delete oauthClient": {
    end: "if (gone > 0) await again()",
  },
  "engine/sweep.ts sweepClients delete oauthClient #2": {
    end: "endTreesOfClient(tx, byId, end)",
  },
};

/**
 * Review M4: each delete of a consent ends the trees that hang on it, after
 * the delete in the same function.
 */
const CONSENT_SITES: Record<string, { end: string }> = {
  "engine/oauth-grants.ts revokeGrant delete oauthConsent": {
    end: 'endTreesIn(tx, config, ends, { userId: input.userId, rootClientId: input.clientId }, "consent")',
  },
  "engine/oauth-client-store.ts deleteClient delete oauthConsent": {
    end: "endTreesOfClient(tx, { clientId: row.id }, end)",
  },
};

/**
 * T10-R3: each end of a refresh family by `revokeFamily` names the tree end
 * of its caller. The same scan, for each call of `revokeFamily(`.
 */
const FAMILY_SITES: Record<string, { end: string } | { none: string }> = {
  "engine/oauth-family.ts endFamilies revokeFamily": {
    end: "for (const end of trees)",
  },
  "engine/oauth-token.ts revokeReusedCode revokeFamily": {
    end: 'endedEvent(config, "reuse", await end())',
  },
  "engine/oauth-token.ts reuse revokeFamily": { end: 'endedEvent(config, "reuse", await end())' },
  "engine/oauth-token.ts revokeToken revokeFamily": {
    end: 'endedEvent(config, "holder", await end())',
  },
  "engine/operator/access-end.ts endPendingFamilies revokeFamily": {
    none: "the families of a pending-end row: the act that wrote the row ended the trees",
  },
};

describe("the call sites of a refresh row delete (R19, S-R4) and of a client delete (CR20)", () => {
  interface SourceFs {
    readdirSync(dir: URL, options: { recursive: true }): string[];
    readFileSync(file: URL, encoding: "utf8"): string;
  }
  const FS_MODULE = "node:fs";

  /** Each match of `call` in the source, by file, top-level function, and `name`, with the text from the match on. */
  async function sitesOf(call: RegExp, name: (match: string) => string, untilNext = false) {
    const { readdirSync, readFileSync }: SourceFs = await import(/* @vite-ignore */ FS_MODULE);
    const src = new URL("../src/", import.meta.url);
    const found = new Map<string, string>();
    for (const file of readdirSync(src, { recursive: true }).filter((f) => f.endsWith(".ts"))) {
      const text = readFileSync(new URL(file, src), "utf8");
      for (const part of text.split(/\n(?=(?:export )?(?:async )?function )/)) {
        const fn = /^(?:export )?(?:async )?function (\w+)/.exec(part)?.[1] ?? "(top)";
        const seen = new Map<string, number>();
        const matches = [...part.matchAll(call)];
        for (const [i, m] of matches.entries()) {
          const what = name(m[0]);
          const n = (seen.get(what) ?? 0) + 1;
          seen.set(what, n);
          // With `untilNext`, the text of a site stops at the next match, so the end of a
          // later site cannot stand in for it (final review I1).
          const stop = untilNext ? matches[i + 1]?.index : undefined;
          found.set(`${file} ${fn} ${what}${n > 1 ? ` #${n}` : ""}`, part.slice(m.index, stop));
        }
      }
    }
    return found;
  }

  // The formatter may break a call over lines: compare with no white space and no last comma.
  const squash = (s: string) => s.replace(/\s+/g, "").replace(/,\)/g, ")");

  /** A delete of `model` by each delete call of the port, as `<method> <model>`. */
  const deletesOf = (model: string) =>
    new RegExp(`\\b(?:delete|deleteRows|deleteOnlyWhile)\\(\\s*"${model}"`, "g");
  const methodOf = (m: string) => /^\w+/.exec(m)?.[0] ?? "";

  it("each refresh row delete has an entry, and each user-scoped entry names the tree end after the call", async () => {
    const found = await sitesOf(
      new RegExp(`(?<!function )\\bdeleteFamilies\\(|${deletesOf("oauthToken").source}`, "g"),
      (m) => (m.startsWith("deleteFamilies") ? "deleteFamilies" : `${methodOf(m)} oauthToken`),
    );
    expect([...found.keys()].sort()).toEqual(Object.keys(SITES).sort());
    for (const [key, entry] of Object.entries(SITES))
      if ("end" in entry) expect(squash(found.get(key) ?? ""), key).toContain(squash(entry.end));
  });

  it("each consent delete has an entry, and each entry names the tree end after the delete (review M4)", async () => {
    const found = await sitesOf(deletesOf("oauthConsent"), (m) => `${methodOf(m)} oauthConsent`);
    expect([...found.keys()].sort()).toEqual(Object.keys(CONSENT_SITES).sort());
    for (const [key, entry] of Object.entries(CONSENT_SITES))
      expect(squash(found.get(key) ?? ""), key).toContain(squash(entry.end));
  });

  it("the account delete takes each refresh and consent row of the user in its model loop, and leaves the grant rows to the sweep (R23, O-R7)", async () => {
    // This pin fails when one of the models leaves USER_CHILD_MODELS, when the loop or its
    // delete by userId changes, or when a filter names a model as `m !== "<model>"`. A filter
    // with another variable name passes it: the row "user delete" above runs the delete itself.
    const { readFileSync }: SourceFs = await import(/* @vite-ignore */ FS_MODULE);
    const text = squash(
      readFileSync(new URL("../src/engine/account-delete.ts", import.meta.url), "utf8"),
    );
    expect(text).toContain(squash("for (const model of LAST_MODELS)"));
    expect(text).toContain(
      squash('await tx.delete(model, [{ field: "userId", op: "eq", value: user.id }]'),
    );
    for (const model of ["oauthToken", "oauthConsent", "agentGrant"])
      expect(USER_CHILD_MODELS).toContain(model);
    // LAST_MODELS drops a model by name: not the refresh and consent rows.
    for (const model of ["oauthToken", "oauthConsent"])
      expect(text).not.toContain(`m!=="${model}"`);
    // Ruling O-R7: the act keeps the grant rows, and the sweep step of the grants of deleted
    // users removes them with their refresh rows (agent-gone-user-sweep.test.ts).
    expect(text).toContain('m!=="agentGrant"');
  });

  it("each client row delete has an entry, and each entry names the fixed end after the delete", async () => {
    const found = await sitesOf(deletesOf("oauthClient"), () => "delete oauthClient", true);
    expect([...found.keys()].sort()).toEqual(Object.keys(CLIENT_SITES).sort());
    for (const [key, entry] of Object.entries(CLIENT_SITES))
      expect(squash(found.get(key) ?? ""), key).toContain(squash(entry.end));
  });

  it("each family end has an entry, and each entry with an end names it after the call", async () => {
    const found = await sitesOf(/(?<![\w.])(?<!function )revokeFamily\(/g, () => "revokeFamily");
    expect([...found.keys()].sort()).toEqual(Object.keys(FAMILY_SITES).sort());
    for (const [key, entry] of Object.entries(FAMILY_SITES))
      if ("end" in entry) expect(squash(found.get(key) ?? ""), key).toContain(squash(entry.end));
  });
});

describe("a client of a metadata document can come back with the same id (CR20)", () => {
  it("after deleteClient of a cimd client, no grant row and no refresh row of its id stays", async () => {
    const s = await scene();
    const url = "https://agent.example.com/client.json";
    const row = await s.h.storage.findOne("oauthClient", [
      { field: "id", op: "eq", value: s.c.id },
    ]);
    if (!row) throw new Error("no client");
    await s.h.storage.create("oauthClient", { ...row, id: url, kind: "cimd" });
    const now = s.h.clock.now();
    const userId = s.u.user.id;
    const own = await seedGrant(s.h.storage, now, { parent: null, userId, clientId: url });
    await seedGrant(s.h.storage, now, { parent: own, userId, clientId: s.c.id });
    // A root that the url client gives to C, an ended row, and a subtree of url below the D root.
    await seedGrant(s.h.storage, now, { parent: null, userId, clientId: s.c.id, consent: url });
    const ended = await seedGrant(s.h.storage, now, { parent: null, userId, clientId: url });
    // An end of the user, as `revokeAgentGrant` writes it: `endedBy` is the user id (M-T1).
    await s.h.storage.update("agentGrant", [{ field: "id", op: "eq", value: ended.id }], {
      endedAt: now,
      endReason: "user",
      endedBy: userId,
    });
    const dRoot = await grantOf(s.h.storage, gidOf((s.g as Grants).dRoot));
    await seedGrant(s.h.storage, now, { parent: dRoot, userId, clientId: url });
    const done = await s.h.auth.api.oauth?.clients.delete({ clientId: url });
    expect(done?.ok).toBe(true);
    for (const field of ["clientId", "rootClientId"] as const)
      expect(await s.h.storage.findMany("agentGrant", [{ field, op: "eq", value: url }])).toEqual(
        [],
      );
    expect(
      await s.h.storage.findMany("oauthToken", [{ field: "clientId", op: "eq", value: url }]),
    ).toEqual([]);
    // No refresh row of a deleted grant stays either.
    const grants = new Set((await s.h.storage.findMany("agentGrant", [])).map((g) => g.id));
    for (const t of await s.h.storage.findMany("oauthToken", [
      { field: "grantId", op: "ne", value: null },
    ]))
      expect(grants.has(String(t.grantId))).toBe(true);
    expect((await grantOf(s.h.storage, dRoot.id)).endReason).toBeNull();
  });
});
