import { createHash, randomBytes } from "node:crypto";
import {
  createAuth,
  createMemoryAdapter,
  createPbkdf2PasswordHash,
  newId,
  type StorageAdapter,
} from "@authtempo/core";
import { createLegacyPasswordHash } from "@authtempo/legacy-hashes";
import { describe, expect, it } from "vitest";
import { importId } from "../src/ids.js";
import { importUsers } from "../src/import.js";
import { AT, BCRYPT, listSource, user } from "./source.js";

/**
 * A second import of a deleted user before the sweep (ruling I1A-R4 of plan 14a). The account
 * delete keeps the agent grant rows of the user for the sweep. `importId` makes the same id
 * again, so the old grant must not come back with the new user row. The grant row is one that a
 * delegation writes: a root of a real client. The refresh row is one that a delegation writes
 * after the delete (agent-gone-user.test.ts of core): the delete took the older ones.
 */

const BASE = "https://api.example.com";
const RESOURCE = `${BASE}/mcp`;
const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const HOUR = 3_600_000;

function world() {
  let now = new Date(AT.getTime());
  const storage = createMemoryAdapter();
  const auth = createAuth({
    baseURL: BASE,
    secret: "0123456789abcdef0123456789abcdef",
    trustedOrigins: [],
    storage,
    mail: { send: async () => {} },
    clock: { now: () => now },
    limiter: { allow: async () => true },
    password: {
      hash: createLegacyPasswordHash({
        formats: ["bcrypt"],
        next: createPbkdf2PasswordHash({ iterations: 1000 }),
      }),
    },
    oauth: { resources: [RESOURCE], scopes: { read: "Read" }, registration: { cimd: false } },
  });
  return {
    auth,
    storage,
    now: () => now,
    move: (ms: number) => (now = new Date(now.getTime() + ms)),
  };
}
type World = ReturnType<typeof world>;

const source = () => listSource([user("u1", { password: { hash: BCRYPT } })]);

const run = (w: World) => importUsers(w.storage, source(), { formats: ["bcrypt"], now: w.now });

async function client(w: World) {
  const made = await w.auth.api.oauth?.clients.create({
    name: "Mail app",
    authMethod: "client_secret_basic",
    redirectUris: ["https://client.example.com/cb"],
    grantTypes: ["authorization_code", "refresh_token", EXCHANGE],
  });
  if (!made?.ok || !made.value.clientSecret) throw new Error("the client create failed");
  const basic = Buffer.from(`${made.value.client.id}:${made.value.clientSecret}`).toString(
    "base64",
  );
  return { id: made.value.client.id, auth: `Basic ${basic}` };
}

/** A consent of `userId` for the client, as the authorize step writes it. */
async function consent(storage: StorageAdapter, userId: string, clientId: string, at: Date) {
  await storage.create("oauthConsent", {
    id: newId(at),
    userId,
    clientId,
    scopes: ["read", "offline_access"],
    delegateAt: null,
    createdAt: at,
    updatedAt: at,
  });
}

/** A root grant of the user for the client, as a delegation writes it. */
async function rootGrant(storage: StorageAdapter, userId: string, clientId: string, at: Date) {
  const id = `ag_${newId(at)}`;
  await storage.create("agentGrant", {
    id,
    rootId: id,
    parentId: null,
    path: `${id}/`,
    depth: 1,
    userId,
    clientId,
    rootClientId: clientId,
    agentName: "sorter",
    purpose: "sort mail",
    scopes: ["read"],
    resource: RESOURCE,
    expiresAt: new Date(at.getTime() + 24 * HOUR),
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
    createdAt: at,
    updatedAt: at,
  });
  return id;
}

/** A refresh row of the grant, as `writeRefresh` writes it; answers its token. */
async function refreshRow(
  storage: StorageAdapter,
  of: { userId: string; clientId: string; grantId: string },
  at: Date,
) {
  const token = `or_${randomBytes(32).toString("base64url")}`;
  await storage.create("oauthToken", {
    id: newId(at),
    tokenHash: createHash("sha256").update(token).digest("hex"),
    familyId: newId(at),
    userId: of.userId,
    clientId: of.clientId,
    scopes: ["read"],
    resource: RESOURCE,
    expiresAt: new Date(at.getTime() + 24 * HOUR),
    usedAt: null,
    parentId: null,
    dpopJkt: null,
    grantId: of.grantId,
    createdAt: at,
    updatedAt: at,
  });
  return token;
}

describe("a second import of a deleted user before the sweep (ruling I1A-R4)", () => {
  it("deletes the old grant rows: the old grant gives no use, no refresh, and no tree", async () => {
    const w = world();
    expect((await run(w)).created.user).toBe(1);
    const userId = await importId("user", "supabase", "u1");
    const c = await client(w);
    await consent(w.storage, userId, c.id, w.now());
    const grantId = await rootGrant(w.storage, userId, c.id, w.now());
    // The person signs in and deletes the account. The act keeps the grant row (ruling O-R7).
    const pw = w.auth.api.password;
    if (!pw) throw new Error("no password api");
    const signed = await pw.signIn({
      email: "u1@example.com",
      password: "allmine",
      ip: null,
      userAgent: null,
    });
    if (!signed.ok || !("token" in signed.value)) throw new Error("the sign-in failed");
    const session = await w.auth.api.getSession(signed.value.token);
    if (!session) throw new Error("no session");
    expect(await w.auth.api.user.delete({ session, ip: null, userAgent: null })).toEqual({
      ok: true,
      value: { ok: true },
    });
    w.move(60_000);
    const refresh = await refreshRow(w.storage, { userId, clientId: c.id, grantId }, w.now());
    const grantsOf = () =>
      w.storage.findMany("agentGrant", [{ field: "userId", op: "eq", value: userId }]);
    expect(await grantsOf()).toHaveLength(1);

    // The same export again, before the sweep: the same id, and a new user row.
    w.move(60_000);
    expect((await run(w)).created.user).toBe(1);
    expect(await grantsOf()).toEqual([]);
    expect(
      await w.storage.findMany("oauthToken", [{ field: "userId", op: "eq", value: userId }]),
    ).toEqual([]);

    // No use: a caller that names the old grant gets the deny.
    const agents = w.auth.api.agents;
    if (!agents) throw new Error("agents is off");
    const caller = {
      kind: "oauth",
      user: { id: userId },
      clientId: c.id,
      resource: RESOURCE,
      scopes: ["read"],
      expiresAt: new Date(w.now().getTime() + 5 * 60_000),
      agent: { grantId, purpose: "sort mail" },
    };
    expect(
      await agents.use({ caller, tool: "search", effect: "read" } as Parameters<
        typeof agents.use
      >[0]),
    ).toEqual({ ok: true, value: { decision: "deny", reason: "invalid_token" } });
    // No refresh.
    const res = await w.auth.handle(
      new Request(`${BASE}/auth/oauth/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", authorization: c.auth },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: refresh,
        }).toString(),
      }),
    );
    expect([res.status, ((await res.json()) as { error?: string }).error]).toEqual([
      400,
      "invalid_grant",
    ]);
    // No tree: a new consent of the person to the same client shows no old grant.
    await consent(w.storage, userId, c.id, w.now());
    const listed = await w.auth.api.oauth?.grants({ userId });
    expect(listed?.ok && listed.value.map((g) => g.agents)).toEqual([[]]);
  });

  it("C46: a deleted user with a grant, 1 canary, and 3 receipts: the re-import leaves no row of the old account, and the new user reads no old receipt", async () => {
    const w = world();
    const s = await deletedWithAgentRows(w);
    expect(await oldRows(w, s.userId)).toEqual({ grants: 1, canaries: 1, receipts: 3 });
    // The same export again, before the sweep: the same id, and a new user row.
    w.move(60_000);
    expect((await run(w)).created.user).toBe(1);
    expect(await oldRows(w, s.userId)).toEqual({ grants: 0, canaries: 0, receipts: 0 });
    // The new user reads the grant of the old account and gets the empty page.
    const read = await w.auth.api.oauth?.receipts?.({ userId: s.userId, grantId: s.grantId });
    expect(read).toEqual({ ok: true, value: { receipts: [], next: null, head: null } });
    // The canary value of the old account is an unknown value now.
    expect(await w.storage.findMany("agentCanary", [])).toEqual([]);
  });

  it("C46: receipts with no grant row (the step of old grants went first): the re-import deletes them", async () => {
    const w = world();
    const s = await deletedWithAgentRows(w, { oldGrantsFirst: true });
    expect(await oldRows(w, s.userId)).toEqual({ grants: 0, canaries: 0, receipts: 3 });
    w.move(60_000);
    expect((await run(w)).created.user).toBe(1);
    expect(await oldRows(w, s.userId)).toEqual({ grants: 0, canaries: 0, receipts: 0 });
  });

  it("C46: a canary with no grant row and no receipt (the rest of a failed delegation): the re-import deletes it", async () => {
    const w = world();
    expect((await run(w)).created.user).toBe(1);
    const userId = await importId("user", "supabase", "u1");
    await deleteAccount(w);
    // `dropOwn` of a failed delegation leaves such a canary (ruling C40).
    await w.storage.create("agentCanary", {
      id: "ac_orphan",
      grantId: `ag_${newId(w.now())}`,
      userId,
      valueHash: "0".repeat(64),
      shape: "api-token",
      trippedAt: null,
      createdAt: w.now(),
      updatedAt: w.now(),
    });
    w.move(60_000);
    expect((await run(w)).created.user).toBe(1);
    expect(await oldRows(w, userId)).toEqual({ grants: 0, canaries: 0, receipts: 0 });
  });

  it("C46: the receipt delete outside the transaction stops at a user row of the id, and deletes no receipt of a user who exists", async () => {
    const w = world();
    const s = await deletedWithAgentRows(w, { oldGrantsFirst: true });
    // Another run of the same export writes the user row while this run is between its
    // transaction and its receipt delete. The transaction reads through the store itself, so
    // the first user read of this view is the check of `clearReceipts`: the row comes before it.
    let made = false;
    const view: StorageAdapter = {
      ...w.storage,
      findOne: (async (...args: Parameters<StorageAdapter["findOne"]>) => {
        if (!made && args[0] === "user") {
          made = true;
          await w.storage.create("user", {
            id: s.userId,
            email: "u1@example.com",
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
            createdAt: w.now(),
            updatedAt: w.now(),
          });
        }
        return w.storage.findOne(...args);
      }) as StorageAdapter["findOne"],
    };
    const report = await importUsers(view, source(), { formats: ["bcrypt"], now: w.now });
    expect(made).toBe(true);
    // The second plan finds the user row of the other run, which has no row of its own yet.
    expect(report.created.user).toBe(0);
    expect(report.partial).toEqual([
      { kind: "user", sourceId: "u1", missing: ["identity:email", "password"] },
    ]);
    expect(await oldRows(w, s.userId)).toEqual({ grants: 0, canaries: 0, receipts: 3 });
  });

  it("C46, A29 (2): a reused user id with 2 approvals and no receipt: the first transaction ends with clear, the approvals go with no transaction, and the next plan writes the user", async () => {
    const w = world();
    expect((await run(w)).created.user).toBe(1);
    const userId = await importId("user", "supabase", "u1");
    const c = await client(w);
    await consent(w.storage, userId, c.id, w.now());
    const grantId = await rootGrant(w.storage, userId, c.id, w.now());
    // 2 pending approvals of two actions of the grant. This world models the database BEFORE an
    // import: it writes each source row by a storage call, and the grant has no token that could
    // reach the use check. Each row has the fields and the id form that the ask writes with no
    // notice port: `aa_` and the 26 characters of `newId`, a null `summary`, a null `notifyDueAt`,
    // and no receipt.
    for (let i = 0; i < 2; i++)
      await w.storage.create("agentApproval", {
        id: `aa_${newId(new Date(w.now().getTime() + i))}`,
        grantId,
        userId,
        clientId: c.id,
        tool: "send_mail",
        summary: null,
        detailsHash: String(i).repeat(64),
        state: "pending",
        expiresAt: new Date(w.now().getTime() + 10 * 60_000),
        decidedAt: null,
        notifyDueAt: null,
        createdAt: w.now(),
        updatedAt: w.now(),
      });
    await deleteAccount(w);
    const approvalsOf = () =>
      w.storage.findMany("agentApproval", [{ field: "userId", op: "eq", value: userId }]);
    expect(await approvalsOf()).toHaveLength(2);
    expect(await oldRows(w, userId)).toEqual({ grants: 1, canaries: 0, receipts: 0 });
    // Each call of the run as `<where>:<method> <model>`, and each transaction as one entry.
    const calls: string[] = [];
    const record = (s: StorageAdapter, where: string): StorageAdapter =>
      new Proxy(s, {
        get(target, key) {
          const value = Reflect.get(target, key);
          if (typeof value !== "function") return value;
          if (key === "transaction")
            return async (fn: (tx: StorageAdapter) => Promise<unknown>) => {
              calls.push("transaction");
              const out = await (value as StorageAdapter["transaction"]).call(target, (tx) =>
                fn(record(tx, "tx")),
              );
              calls.push("commit");
              return out;
            };
          return (...args: unknown[]) => {
            calls.push(`${where}:${String(key)} ${String(args[0])}`);
            return (value as (...a: unknown[]) => unknown).apply(target, args);
          };
        },
      });
    w.move(60_000);
    const report = await importUsers(record(w.storage, "out"), source(), {
      formats: ["bcrypt"],
      now: w.now,
    });
    expect(report.created.user).toBe(1);
    expect(await approvalsOf()).toEqual([]);
    expect(await oldRows(w, userId)).toEqual({ grants: 0, canaries: 0, receipts: 0 });
    const ends = calls.flatMap((c, i) => (c === "commit" ? [i] : []));
    const first = calls.slice(calls.indexOf("transaction"), ends[0]);
    const between = calls.slice((ends[0] ?? 0) + 1, calls.indexOf("transaction", ends[0]));
    const second = calls.slice(calls.indexOf("transaction", ends[0]), ends[1]);
    // The first transaction finds the approval and writes no user row (ruling C46).
    expect(first).toContain("tx:findMany agentApproval");
    expect(first).not.toContain("tx:create user");
    // The approvals go between the two transactions, with no transaction, by userId, after the
    // user read of `clearReceipts` and before its receipt page.
    expect(between).toEqual([
      "out:findOne user",
      "out:delete agentApproval",
      "out:findMany agentReceipt",
    ]);
    expect(calls.filter((c) => c === "tx:delete agentApproval")).toEqual([]);
    // The next plan writes the user row.
    expect(second).toContain("tx:create user");
  });

  it("a common record sends 4 more reads, and a record of a user with no agent row deletes nothing", async () => {
    const db = createMemoryAdapter();
    const calls: string[] = [];
    const view: StorageAdapter = {
      ...db,
      transaction: (fn) =>
        db.transaction((tx) =>
          fn(
            new Proxy(tx, {
              get(target, key) {
                const value = Reflect.get(target, key);
                if (typeof value !== "function") return value;
                return (...args: unknown[]) => {
                  calls.push(`${String(key)} ${String(args[0])}`);
                  return (value as (...a: unknown[]) => unknown).apply(target, args);
                };
              },
            }),
          ),
        ),
    };
    await importUsers(view, listSource([user("u1")]), { formats: [], now: () => AT });
    // Plan 14c Task 10 (ruling A29 (2)): the read of the approvals of the id, 4 reads, was 3.
    expect(
      calls.filter((c) =>
        / (agentGrant|oauthToken|agentCanary|agentReceipt|agentApproval)$/.test(c),
      ),
    ).toEqual([
      "findMany agentGrant",
      "findMany agentCanary",
      "findMany agentReceipt",
      "findMany agentApproval",
    ]);
  });
});

/** The rows of the old account of `userId` that stay, by model. */
async function oldRows(w: World, userId: string) {
  const n = async (model: "agentGrant" | "agentCanary" | "agentReceipt") =>
    (await w.storage.findMany(model, [{ field: "userId", op: "eq", value: userId }])).length;
  return {
    grants: await n("agentGrant"),
    canaries: await n("agentCanary"),
    receipts: await n("agentReceipt"),
  };
}

/** The person signs in and deletes the account. The act keeps the agent rows (rulings O-R7, C2). */
async function deleteAccount(w: World) {
  const pw = w.auth.api.password;
  if (!pw) throw new Error("no password api");
  const signed = await pw.signIn({
    email: "u1@example.com",
    password: "allmine",
    ip: null,
    userAgent: null,
  });
  if (!signed.ok || !("token" in signed.value)) throw new Error("the sign-in failed");
  const session = await w.auth.api.getSession(signed.value.token);
  if (!session) throw new Error("no session");
  expect(await w.auth.api.user.delete({ session, ip: null, userAgent: null })).toEqual({
    ok: true,
    value: { ok: true },
  });
}

/**
 * An imported user with a root grant, 1 canary of the grant (`api.agents.canaries.create`), and
 * 3 receipts of 3 allowed writes (`api.agents.use`), who then deletes the account. With
 * `oldGrantsFirst`, the grant expires first, and a sweep 30 days later takes the grant row and its
 * canary while the user exists (the step of old grants); the receipts stay (ruling C4).
 */
async function deletedWithAgentRows(w: World, opts: { oldGrantsFirst?: boolean } = {}) {
  expect((await run(w)).created.user).toBe(1);
  const userId = await importId("user", "supabase", "u1");
  const c = await client(w);
  await consent(w.storage, userId, c.id, w.now());
  const grantId = await rootGrant(w.storage, userId, c.id, w.now());
  const agents = w.auth.api.agents;
  if (!agents?.canaries) throw new Error("agents.canary is off");
  expect((await agents.canaries.create({ grantId, shape: "api-token" })).ok).toBe(true);
  const caller = {
    kind: "oauth",
    user: { id: userId },
    clientId: c.id,
    resource: RESOURCE,
    scopes: ["read"],
    expiresAt: new Date(w.now().getTime() + 5 * 60_000),
    agent: { grantId, purpose: "sort mail" },
  };
  for (let i = 0; i < 3; i++)
    expect(
      await agents.use({ caller, tool: "send", effect: "write" } as Parameters<
        typeof agents.use
      >[0]),
    ).toEqual({ ok: true, value: { decision: "allow" } });
  if (opts.oldGrantsFirst) {
    w.move(24 * HOUR + 30 * 24 * HOUR + 1);
    expect(await w.auth.api.sweepExpired()).toMatchObject({ agentGrants: 1 });
  }
  await deleteAccount(w);
  return { userId, grantId };
}
