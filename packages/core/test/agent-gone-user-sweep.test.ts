import { describe, expect, it, vi } from "vitest";
import type { AuthConfig } from "../src/config.js";
import { childPath } from "../src/engine/agent-grants.js";
import { appendReceipt, type ReceiptDraft } from "../src/engine/agent-receipts.js";
import {
  GONE_USER_CALLS,
  GONE_USER_CURSOR,
  GONE_USER_PAGE,
  sweepExpired,
  sweepGoneUserGrants,
} from "../src/engine/sweep.js";
import { SWEEP_FLAG_KEYS, SWEEP_KEYS } from "../src/engine/sweep-keys.js";
import { EVENTS } from "../src/observe/events.js";
import { sha256Hex } from "../src/primitives/crypto.js";
import { newId } from "../src/primitives/ids.js";
import { AGENT_APPROVAL_PREFIX, type AgentGrantRow } from "../src/schema.js";
import { listCalls, listChunks } from "../src/storage/batch.js";
import { meterOf } from "../src/storage/meter.js";
import type { StorageAdapter } from "../src/storage/port.js";
import { makeAuth } from "./helpers.js";
import { RESOURCE, SCOPES } from "./oauth-helpers.js";

/**
 * The sweep step of the agent grants of deleted users (ruling O-R7 of plan
 * 14a). The account delete keeps the grant rows. A grant row whose user row
 * is gone is a state that the product reaches: the delete commits, and the
 * rows wait for this step. A refresh row of such a grant is reachable too: a
 * delegation that inserts its child after the delete writes one
 * (agent-gone-user.test.ts). The step walks the rows by `userId` from a
 * cursor, one page of `GONE_USER_PAGE` rows for each sweep.
 */

const HOUR = 3_600_000;

const OAUTH: Exclude<AuthConfig["oauth"], false | undefined> = {
  resources: [RESOURCE],
  scopes: SCOPES,
  registration: { cimd: false, dynamic: true },
};

type W = ReturnType<typeof makeAuth>;

/** The receipt of a credential trip with `onTrip: "report"` (P-R14 of plan 14b). */
const TRIP: ReceiptDraft = {
  tool: "canary",
  effect: null,
  source: null,
  units: 0,
  detailsHash: null,
  summary: null,
  decision: "trip",
  reason: "report",
  approvalId: null,
};

function world(extra: Partial<AuthConfig> = {}): W {
  return makeAuth({ oauth: OAUTH, ...extra });
}

async function user(w: W, id: string): Promise<void> {
  const now = w.clock.now();
  await w.storage.create("user", {
    id,
    email: `${id}@example.com`,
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
}

/** A live grant of `userId`, below `parent` when given, as a delegation writes it. */
function grant(
  w: W,
  id: string,
  userId: string,
  parent: AgentGrantRow | null = null,
): AgentGrantRow {
  const now = w.clock.now();
  const row: AgentGrantRow = {
    id,
    rootId: parent?.rootId ?? id,
    parentId: parent?.id ?? null,
    path: childPath(parent, id),
    depth: (parent?.depth ?? 0) + 1,
    userId,
    clientId: "cl_C",
    rootClientId: "cl_C",
    agentName: "sorter",
    purpose: "sort mail",
    scopes: ["mcp:read"],
    resource: RESOURCE,
    expiresAt: new Date(now.getTime() + 23 * HOUR),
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
  if (parent !== null) parent.children += 1;
  return row;
}

async function seed(w: W, rows: AgentGrantRow[]): Promise<void> {
  for (const row of rows) await w.storage.create("agentGrant", row);
}

/** A refresh row of the grant `of`, as `writeRefresh` writes it. */
async function refresh(w: W, id: string, of: AgentGrantRow): Promise<void> {
  await w.storage.create("oauthToken", {
    id,
    tokenHash: `r-${id}`,
    familyId: `f-${id}`,
    userId: of.userId,
    clientId: of.clientId,
    scopes: ["offline_access"],
    resource: RESOURCE,
    expiresAt: of.expiresAt,
    usedAt: null,
    parentId: null,
    dpopJkt: null,
    grantId: of.id,
    createdAt: of.createdAt,
    updatedAt: of.createdAt,
  });
}

/**
 * `n` approvals of the grant `of`, as the ask of the use check writes them (plan 14c): pending,
 * with the default life of 10 minutes and no notice owed. No engine of this lane writes them yet
 * (Task 4 adds the ask), so the rows go in by hand in that form.
 */
async function approvals(w: W, of: AgentGrantRow, n: number): Promise<void> {
  const now = w.clock.now();
  for (let i = 0; i < n; i++)
    await w.storage.create("agentApproval", {
      id: `${AGENT_APPROVAL_PREFIX}${newId(new Date(now.getTime() + i))}`,
      grantId: of.id,
      userId: of.userId,
      clientId: of.clientId,
      tool: "send_mail",
      summary: null,
      detailsHash: await sha256Hex(`details ${of.id} ${i}`),
      state: "pending",
      expiresAt: new Date(now.getTime() + 10 * 60_000),
      decidedAt: null,
      notifyDueAt: null,
      createdAt: now,
      updatedAt: now,
    });
}

/** The user ids of the approvals that stay, one entry for each row, sorted. */
async function approvalUsers(w: W): Promise<string[]> {
  return (await w.storage.findMany("agentApproval", [])).map((r) => r.userId).sort();
}

/** The user ids of the grant rows that stay, one entry for each row, sorted. */
async function grantUsers(w: W): Promise<string[]> {
  return (await w.storage.findMany("agentGrant", [])).map((r) => r.userId).sort();
}

const pad = (i: number) => String(i).padStart(4, "0");

/** A view of `store` that records each data call as `method:model`, inside a transaction too. */
function countedStore(store: StorageAdapter, calls: string[]): StorageAdapter {
  const out = { ...store } as Record<string, unknown>;
  for (const method of ["findOne", "findMany", "create", "update", "delete"] as const) {
    const original = store[method] as (...a: unknown[]) => unknown;
    out[method] = (...args: unknown[]) => {
      calls.push(`${method}:${String(args[0])}`);
      return original.apply(store, args);
    };
  }
  out.transaction = (work: (tx: StorageAdapter) => Promise<unknown>) =>
    store.transaction((tx) => work(countedStore(tx, calls)));
  return out as unknown as StorageAdapter;
}

/** One run of the step alone, with its data calls. */
async function stepCalls(w: W) {
  const calls: string[] = [];
  const store = countedStore(w.storage, calls);
  const r = await sweepGoneUserGrants(w.config, store, w.clock.now(), meterOf(store, 0));
  return { r, calls };
}

describe("the sweep step of the agent grants of deleted users (ruling O-R7)", () => {
  it("gone: the rows of a gone user go with their refresh rows; the rows of a live user stay", async () => {
    const w = world();
    await user(w, "u_live");
    const root = grant(w, "ag_g1", "u_gone");
    const child = grant(w, "ag_g2", "u_gone", root);
    const grandchild = grant(w, "ag_g3", "u_gone", child);
    const live = grant(w, "ag_l1", "u_live");
    await seed(w, [root, child, grandchild, live]);
    await refresh(w, "rt_gone", child);
    await refresh(w, "rt_live", live);
    const result = await sweepExpired(w.config);
    expect(result).toMatchObject({ goneUserGrants: 3, goneUserGrantsLeft: false });
    expect(await grantUsers(w)).toEqual(["u_live"]);
    expect((await w.storage.findMany("oauthToken", [])).map((r) => r.id)).toEqual(["rt_live"]);
  });

  for (const [name, extra] of [
    ["agents: false", { agents: false }],
    ["oauth off", { oauth: false }],
  ] as const)
    it(`off (${name}): the step runs, because a deployment that had agents on keeps rows`, async () => {
      const w = name === "oauth off" ? makeAuth() : world(extra);
      await user(w, "u_live");
      await seed(w, [grant(w, "ag_g1", "u_gone"), grant(w, "ag_l1", "u_live")]);
      expect(await sweepExpired(w.config)).toMatchObject({
        goneUserGrants: 1,
        goneUserGrantsLeft: false,
        agentGrants: 0,
        agentGrantsLeft: false,
      });
      expect(await grantUsers(w)).toEqual(["u_live"]);
    });

  it("more gone users than one page: a full page says that rows can stay, and the next sweep takes the rest", async () => {
    const w = world();
    const rows: AgentGrantRow[] = [];
    for (let i = 0; i < GONE_USER_PAGE + 50; i++) rows.push(grant(w, `ag_${pad(i)}`, `u${pad(i)}`));
    await seed(w, rows);
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserGrants: GONE_USER_PAGE,
      goneUserGrantsLeft: true,
    });
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserGrants: 50,
      goneUserGrantsLeft: false,
    });
    expect(await grantUsers(w)).toEqual([]);
  });

  it("a gone user with more rows than one page: each row of the user goes in one sweep", async () => {
    const w = world();
    const rows: AgentGrantRow[] = [];
    for (let i = 0; i < GONE_USER_PAGE + 50; i++) rows.push(grant(w, `ag_${pad(i)}`, "u_gone"));
    await seed(w, rows);
    expect((await sweepExpired(w.config)).goneUserGrants).toBe(GONE_USER_PAGE + 50);
    expect(await grantUsers(w)).toEqual([]);
  });

  it("many live grants of one user before the gone user: the cursor goes past that user, and the second sweep takes the gone rows", async () => {
    const w = world();
    await user(w, "u_a");
    const rows: AgentGrantRow[] = [];
    for (let i = 0; i < GONE_USER_PAGE + 250; i++) rows.push(grant(w, `ag_a${pad(i)}`, "u_a"));
    rows.push(grant(w, "ag_z", "u_z"));
    await seed(w, rows);
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserGrants: 0,
      goneUserGrantsLeft: true,
    });
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserGrants: 1,
      goneUserGrantsLeft: false,
    });
    expect(new Set(await grantUsers(w))).toEqual(new Set(["u_a"]));
  });

  it("many live users before the gone user: the gone rows go at the sweep ceil(rows / page)", async () => {
    const w = world();
    const rows: AgentGrantRow[] = [];
    const live = 2 * GONE_USER_PAGE + 50;
    for (let i = 0; i < live; i++) {
      await user(w, `u_a${pad(i)}`);
      rows.push(grant(w, `ag_a${pad(i)}`, `u_a${pad(i)}`));
    }
    rows.push(grant(w, "ag_z", "u_z"));
    await seed(w, rows);
    const counts: [number, boolean][] = [];
    for (let i = 0; i < 3; i++) {
      const r = await sweepExpired(w.config);
      counts.push([r.goneUserGrants, r.goneUserGrantsLeft]);
    }
    // 2051 rows: two full pages, then the last 51 rows with the gone row, and the cursor wraps.
    expect(counts).toEqual([
      [0, true],
      [0, true],
      [1, false],
    ]);
    expect(await grantUsers(w)).toHaveLength(live);
  });

  it("the cursor wraps to the start after the end: a user that goes behind the cursor goes in the next round", async () => {
    const w = world();
    const rows: AgentGrantRow[] = [];
    for (let i = 0; i < GONE_USER_PAGE + 50; i++) {
      await user(w, `u${pad(i)}`);
      rows.push(grant(w, `ag_${pad(i)}`, `u${pad(i)}`));
    }
    await seed(w, rows);
    expect((await sweepExpired(w.config)).goneUserGrantsLeft).toBe(true);
    // The first user goes after the cursor passed it.
    await w.storage.delete("user", [{ field: "id", op: "eq", value: "u0000" }]);
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserGrants: 0,
      goneUserGrantsLeft: false,
    });
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserGrants: 1,
      goneUserGrantsLeft: true,
    });
    expect(await grantUsers(w)).not.toContain("u0000");
    expect(await grantUsers(w)).toHaveLength(GONE_USER_PAGE + 49);
    // One row holds the cursor between sweeps.
    expect(
      await w.storage.findMany("verification", [
        { field: "purpose", op: "eq", value: GONE_USER_CURSOR },
      ]),
    ).toHaveLength(1);
  });

  it("a stop in the delete loses no row: the event comes, the cursor stays, and the next sweep deletes the rows", async () => {
    const events: { name: string }[] = [];
    const w = world({ observe: { sink: { write: (batch) => void events.push(...batch) } } });
    const gone = grant(w, "ag_g1", "u_gone");
    await seed(w, [gone]);
    await refresh(w, "rt_gone", gone);
    const base = w.storage;
    const failing: StorageAdapter = {
      ...base,
      transaction: (work) =>
        base.transaction((tx) =>
          work({
            ...tx,
            delete: (model, where) =>
              model === "agentGrant"
                ? Promise.reject(new Error("too many queries"))
                : tx.delete(model, where),
          }),
        ),
    };
    const stopped = await sweepExpired({ ...w.config, storage: failing });
    expect(stopped).toMatchObject({ goneUserGrants: 0, goneUserGrantsLeft: true });
    await w.config.observe.flush();
    expect(events.filter((e) => e.name === "sweep.gone_user_grants_stopped")).toHaveLength(1);
    expect(await grantUsers(w)).toEqual(["u_gone"]);
    expect((await base.findMany("oauthToken", [])).map((r) => r.id)).toEqual(["rt_gone"]);
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserGrants: 1,
      goneUserGrantsLeft: false,
    });
    expect(await grantUsers(w)).toEqual([]);
    expect(await base.findMany("oauthToken", [])).toEqual([]);
  });

  /**
   * The rows of `userId` that the account delete keeps (rulings C2 and C14 of plan 14b, A18 of
   * plan 14c): a root and its child, a refresh row of the child, a canary of the root, 2
   * approvals of the root, and 5 receipts of the child through `appendReceipt`, the path of a
   * trip receipt.
   */
  async function agentRows(w: W, userId: string) {
    const root = grant(w, `ag_${userId}_1`, userId);
    const child = grant(w, `ag_${userId}_2`, userId, root);
    await seed(w, [root, child]);
    await refresh(w, `rt_${userId}`, child);
    await approvals(w, root, 2);
    const now = w.clock.now();
    await w.storage.create("agentCanary", {
      id: `ac_${userId}`,
      grantId: root.id,
      userId,
      valueHash: await sha256Hex(`canary of ${userId}`),
      shape: "api-token",
      trippedAt: null,
      createdAt: now,
      updatedAt: now,
    });
    for (let i = 0; i < 5; i++) {
      const row = await w.storage.findOne("agentGrant", [
        { field: "id", op: "eq", value: child.id },
      ]);
      if (row === null) throw new Error("no grant row");
      expect(await appendReceipt(w.config, row, TRIP)).toBe("written");
    }
  }

  /** The rows of each model of `agentRows` that stay, by the user id of the row. */
  async function agentRowsOf(w: W) {
    const users = async (
      model: "agentGrant" | "oauthToken" | "agentCanary" | "agentReceipt" | "agentApproval",
    ) => (await w.storage.findMany(model, [])).map((r) => r.userId).sort();
    return {
      grants: await users("agentGrant"),
      refresh: await users("oauthToken"),
      canaries: await users("agentCanary"),
      approvals: await users("agentApproval"),
      receipts: await users("agentReceipt"),
    };
  }

  it("gone user (A18): a deleted user with grant G and 2 approvals; the approvals go by userId; the approvals of a live user stay", async () => {
    const w = world();
    await user(w, "u_live");
    const g = grant(w, "ag_g", "u_gone");
    const live = grant(w, "ag_l", "u_live");
    await seed(w, [g, live]);
    await approvals(w, g, 2);
    await approvals(w, live, 1);
    const wheres: unknown[] = [];
    const store: StorageAdapter = {
      ...w.storage,
      delete: (model, where) => {
        if (model === "agentApproval") wheres.push(where);
        return w.storage.delete(model, where);
      },
    };
    expect(await sweepGoneUserGrants(w.config, store, w.clock.now(), meterOf(store, 0))).toEqual({
      deleted: 1,
      full: false,
    });
    expect(await approvalUsers(w)).toEqual(["u_live"]);
    // Ruling A22: the prefix userId of the index [userId, expiresAt].
    expect(wheres).toEqual([[{ field: "userId", op: "in", value: ["u_gone"] }]]);
  });

  it("gone user (C2, C14, C40): the grants, the refresh rows, the canary, and the receipts of a deleted user go in one sweep; the rows of a live user stay", async () => {
    const w = world();
    await user(w, "u_live");
    await agentRows(w, "u_gone");
    await agentRows(w, "u_live");
    const opened = vi.spyOn(w.storage, "transaction");
    // The grant step takes the grants, the refresh rows, and the canary; the receipt step of
    // the same sweep takes the 5 receipts (ruling C40).
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserGrants: 2,
      goneUserGrantsLeft: false,
      goneUserReceipts: 5,
      goneUserReceiptsLeft: false,
    });
    // One transaction of the sweep: the deletes of the grant step. The receipt step opens none.
    expect(opened).toHaveBeenCalledTimes(1);
    opened.mockRestore();
    expect(await agentRowsOf(w)).toEqual({
      grants: ["u_live", "u_live"],
      refresh: ["u_live"],
      canaries: ["u_live"],
      approvals: ["u_live", "u_live"],
      receipts: Array(5).fill("u_live"),
    });
  });

  it("live user: the same rows of a user who exists all stay", async () => {
    const w = world();
    await user(w, "u_live");
    await agentRows(w, "u_live");
    expect(await sweepExpired(w.config)).toMatchObject({ goneUserGrants: 0, goneUserReceipts: 0 });
    expect(await agentRowsOf(w)).toEqual({
      grants: ["u_live", "u_live"],
      refresh: ["u_live"],
      canaries: ["u_live"],
      approvals: ["u_live", "u_live"],
      receipts: Array(5).fill("u_live"),
    });
  });

  it("C40: the grant step deletes no receipt; the receipts of the gone user wait for the receipt step", async () => {
    const w = world();
    await agentRows(w, "u_gone");
    expect(
      await sweepGoneUserGrants(w.config, w.storage, w.clock.now(), meterOf(w.storage, 0)),
    ).toEqual({ deleted: 2, full: false });
    expect(await agentRowsOf(w)).toEqual({
      grants: [],
      refresh: [],
      canaries: [],
      approvals: [],
      receipts: Array(5).fill("u_gone"),
    });
  });

  it("A27: a stop in the transaction after the approval delete keeps the grants and the refresh rows; the approvals are gone; the next run takes the rest", async () => {
    const w = world();
    await agentRows(w, "u_gone");
    const base = w.storage;
    const fail =
      (s: StorageAdapter): StorageAdapter["delete"] =>
      (m, where) =>
        m === "agentGrant" ? Promise.reject(new Error("too many queries")) : s.delete(m, where);
    const inTransaction: StorageAdapter = {
      ...base,
      transaction: (work) => base.transaction((tx) => work({ ...tx, delete: fail(tx) })),
    };
    await expect(
      sweepGoneUserGrants(w.config, inTransaction, w.clock.now(), meterOf(inTransaction, 0)),
    ).rejects.toThrow("too many queries");
    expect(await agentRowsOf(w)).toEqual({
      grants: ["u_gone", "u_gone"],
      refresh: ["u_gone"],
      canaries: [],
      approvals: [],
      receipts: Array(5).fill("u_gone"),
    });
    expect(await sweepGoneUserGrants(w.config, base, w.clock.now(), meterOf(base, 0))).toEqual({
      deleted: 2,
      full: false,
    });
    expect(await agentRowsOf(w)).toMatchObject({ grants: [], refresh: [], approvals: [] });
  });

  it("C47 (c): a stop at the canary delete keeps each row of the user; a stop in the transaction keeps the grants and the refresh rows", async () => {
    const w = world();
    await agentRows(w, "u_gone");
    const base = w.storage;
    const failAt = (model: "agentCanary" | "agentGrant"): StorageAdapter => {
      const fail =
        (s: StorageAdapter): StorageAdapter["delete"] =>
        (m, where) =>
          m === model ? Promise.reject(new Error("too many queries")) : s.delete(m, where);
      return {
        ...base,
        delete: fail(base),
        transaction: (work) => base.transaction((tx) => work({ ...tx, delete: fail(tx) })),
      };
    };
    const atCanary = failAt("agentCanary");
    await expect(
      sweepGoneUserGrants(w.config, atCanary, w.clock.now(), meterOf(atCanary, 0)),
    ).rejects.toThrow("too many queries");
    expect(await agentRowsOf(w)).toEqual({
      grants: ["u_gone", "u_gone"],
      refresh: ["u_gone"],
      canaries: ["u_gone"],
      approvals: ["u_gone", "u_gone"],
      receipts: Array(5).fill("u_gone"),
    });
    // The canary and approval deletes commit on their own; the undo of the transaction keeps
    // the other rows.
    const inTransaction = failAt("agentGrant");
    await expect(
      sweepGoneUserGrants(w.config, inTransaction, w.clock.now(), meterOf(inTransaction, 0)),
    ).rejects.toThrow("too many queries");
    expect(await agentRowsOf(w)).toEqual({
      grants: ["u_gone", "u_gone"],
      refresh: ["u_gone"],
      canaries: [],
      approvals: [],
      receipts: Array(5).fill("u_gone"),
    });
    // The cursor stayed, so the next run reads the same page and takes the rest.
    expect(await sweepGoneUserGrants(w.config, base, w.clock.now(), meterOf(base, 0))).toEqual({
      deleted: 2,
      full: false,
    });
    expect(await agentRowsOf(w)).toMatchObject({
      grants: [],
      refresh: [],
      canaries: [],
      approvals: [],
    });
  });

  it("C47 (c), A27: the canary and approval deletes run before the transaction, with no transaction; the transaction holds oauthToken, then agentGrant (P-R10)", async () => {
    const w = world();
    await agentRows(w, "u_gone");
    const calls: string[] = [];
    const counted = countedStore(w.storage, calls);
    const store: StorageAdapter = {
      ...counted,
      transaction: async (work) => {
        calls.push("transaction");
        const out = await counted.transaction(work);
        calls.push("commit");
        return out;
      },
    };
    await sweepGoneUserGrants(w.config, store, w.clock.now(), meterOf(store, 0));
    expect(calls.filter((c) => c.startsWith("delete:") || !c.includes(":"))).toEqual([
      "delete:agentCanary",
      "delete:agentApproval",
      "transaction",
      "delete:oauthToken",
      "delete:agentGrant",
      "commit",
    ]);
  });

  it("C47 (c): a gone user with 100 grants and 10 canaries each loses each row in one run; a live user keeps each canary", async () => {
    const w = world();
    await user(w, "u_live");
    const canaries = async (g: AgentGrantRow) => {
      const now = w.clock.now();
      for (let k = 0; k < 10; k++)
        await w.storage.create("agentCanary", {
          id: `ac_${g.id}_${k}`,
          grantId: g.id,
          userId: g.userId,
          valueHash: await sha256Hex(`${g.id} ${k}`),
          shape: "api-token",
          trippedAt: null,
          createdAt: now,
          updatedAt: now,
        });
    };
    for (const [userId, n] of [
      ["u_gone", 100],
      ["u_live", 2],
    ] as const)
      for (let i = 0; i < n; i++) {
        const g = grant(w, `ag_${userId}_${pad(i)}`, userId);
        await seed(w, [g]);
        await canaries(g);
      }
    expect(
      await sweepGoneUserGrants(w.config, w.storage, w.clock.now(), meterOf(w.storage, 0)),
    ).toEqual({ deleted: 100, full: false });
    expect(await grantUsers(w)).toEqual(["u_live", "u_live"]);
    expect((await w.storage.findMany("agentCanary", [])).map((r) => r.userId)).toEqual(
      Array(20).fill("u_live"),
    );
  });

  it(`the calls: a full page of gone users with no cursor row yet sends ${GONE_USER_CALLS}, an idle step 2`, async () => {
    const w = world();
    const rows: AgentGrantRow[] = [];
    for (let i = 0; i < GONE_USER_PAGE + 1; i++) rows.push(grant(w, `ag_${pad(i)}`, `u${pad(i)}`));
    await seed(w, rows);
    const counted = (store: StorageAdapter, calls: string[]): StorageAdapter => {
      const out = { ...store } as Record<string, unknown>;
      for (const method of ["findOne", "findMany", "create", "update", "delete"] as const) {
        const original = store[method] as (...a: unknown[]) => unknown;
        out[method] = (...args: unknown[]) => {
          calls.push(`${method}:${String(args[0])}`);
          return original.apply(store, args);
        };
      }
      out.transaction = (work: (tx: StorageAdapter) => Promise<unknown>) =>
        store.transaction((tx) => work(counted(tx, calls)));
      return out as unknown as StorageAdapter;
    };
    const run = async () => {
      const calls: string[] = [];
      const store = counted(w.storage, calls);
      const r = await sweepGoneUserGrants(w.config, store, w.clock.now(), meterOf(store, 0));
      return { r, calls };
    };
    expect(await run()).toEqual({
      r: { deleted: GONE_USER_PAGE, full: true },
      calls: [
        "findOne:verification",
        "findMany:agentGrant",
        "findMany:user",
        // Ruling C47 (c): the canary delete comes before the transaction. Ruling A27 of plan
        // 14c: the approval delete too.
        "delete:agentCanary",
        "delete:agentApproval",
        "delete:oauthToken",
        "delete:agentGrant",
        "create:verification",
      ],
    });
    // Ruling C40: 7, was 8; the receipt delete left this step. Plan 14c Task 10: 8, was 7; the
    // approval delete joined it (ruling A18).
    expect(GONE_USER_CALLS).toBe(8);
    // The last row, then the end: the cursor goes back to the start.
    expect((await run()).calls).toHaveLength(8);
    expect(await run()).toEqual({
      r: { deleted: 0, full: false },
      calls: ["findOne:verification", "findMany:agentGrant"],
    });
  });

  it("budget: the step starts only while its calls fit, and the result says that rows can wait", async () => {
    const w = world();
    await seed(w, [grant(w, "ag_g1", "u_gone")]);
    // A counter that answers 44 more after its first answer: the steps before the step take
    // the calls, so 50 leaves fewer than the calls of the step.
    let read = 0;
    const busy = new Proxy(w.storage, {
      get(target, key, receiver) {
        if (key === "statementsSent")
          return () => (target.statementsSent?.() ?? 0) + (read++ > 0 ? 44 : 0);
        const value = Reflect.get(target, key, receiver) as unknown;
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
    const reads = vi.spyOn(w.storage, "findMany");
    expect(await sweepExpired({ ...w.config, storage: busy })).toMatchObject({
      goneUserGrants: 0,
      goneUserGrantsLeft: true,
    });
    expect(reads.mock.calls.filter(([model]) => model === "agentGrant")).toEqual([]);
    reads.mockRestore();
    expect(await grantUsers(w)).toEqual(["u_gone"]);
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserGrants: 1,
      goneUserGrantsLeft: false,
    });
  });

  it("the page is 1000 rows, and 1000 user ids of 64 characters make one list (ruling I1A-R1)", () => {
    expect(GONE_USER_PAGE).toBe(1000);
    const ids = Array.from({ length: GONE_USER_PAGE }, (_, i) => `u${pad(i)}`.padEnd(64, "x"));
    expect(listCalls(ids)).toBe(1);
  });

  it("long user ids: a run takes the users of the first list only, in the same calls, and the next run goes on", async () => {
    // A compat app can bring user ids of any length. 1000 ids of 120 characters pass the bytes
    // of one list, so one run takes the users of the first list, and the cursor stops there.
    const w = world();
    const id = (i: number) => `u${pad(i)}`.padEnd(120, "x");
    const rows: AgentGrantRow[] = [];
    for (let i = 0; i < GONE_USER_PAGE; i++) rows.push(grant(w, `ag_${pad(i)}`, id(i)));
    await seed(w, rows);
    const first = listChunks(rows.map((r) => r.userId))[0] ?? [];
    expect(first.length).toBeLessThan(GONE_USER_PAGE);
    const one = await stepCalls(w);
    expect(one).toMatchObject({ r: { deleted: first.length, full: true } });
    expect(one.calls).toHaveLength(GONE_USER_CALLS);
    const two = await stepCalls(w);
    expect(two).toMatchObject({ r: { deleted: GONE_USER_PAGE - first.length, full: false } });
    expect(two.calls).toHaveLength(GONE_USER_CALLS);
    expect(await grantUsers(w)).toEqual([]);
  });

  it("M3: a cursor row that a parallel sweep made first is a normal end, with no event and with the count of this sweep", async () => {
    const events: { name: string }[] = [];
    const w = world({ observe: { sink: { write: (batch) => void events.push(...batch) } } });
    const rows: AgentGrantRow[] = [];
    for (let i = 0; i <= GONE_USER_PAGE; i++) rows.push(grant(w, `ag_${pad(i)}`, `u${pad(i)}`));
    await seed(w, rows);
    const base = w.storage;
    // The other sweep creates the cursor row between the read of this sweep and its create.
    const racing: StorageAdapter = {
      ...base,
      create: async (model, data) => {
        if (model === "verification" && (data as { id: string }).id === GONE_USER_CURSOR)
          await base.create(model, { ...data, data: { userId: "u0500" } });
        return base.create(model, data);
      },
    };
    expect(await sweepExpired({ ...w.config, storage: racing })).toMatchObject({
      goneUserGrants: GONE_USER_PAGE,
      goneUserGrantsLeft: true,
    });
    await w.config.observe.flush();
    expect(events.filter((e) => e.name === "sweep.gone_user_grants_stopped")).toEqual([]);
    // The row of the other sweep stays.
    const [cursor] = await base.findMany("verification", [
      { field: "id", op: "eq", value: GONE_USER_CURSOR },
    ]);
    expect(cursor?.data).toEqual({ userId: "u0500" });
  });

  it("M1: the flag is true in each run of an open round and false at the run that ends it; run until it is false two times, and a user that went behind the cursor is gone", async () => {
    const w = world();
    const rows: AgentGrantRow[] = [];
    for (let i = 0; i < 2 * GONE_USER_PAGE + 50; i++) {
      await user(w, `u${pad(i)}`);
      rows.push(grant(w, `ag_${pad(i)}`, `u${pad(i)}`));
    }
    await seed(w, rows);
    const runs: [number, boolean][] = [];
    const run = async () => {
      const r = await sweepExpired(w.config);
      runs.push([r.goneUserGrants, r.goneUserGrantsLeft]);
      return r.goneUserGrantsLeft;
    };
    await run();
    // The first user goes after the cursor passed it.
    await w.storage.delete("user", [{ field: "id", op: "eq", value: "u0000" }]);
    let falses = 0;
    while (falses < 2) if (!(await run())) falses++;
    expect(runs).toEqual([
      [0, true],
      [0, true],
      [0, false],
      [1, true],
      [0, true],
      [0, false],
    ]);
    expect(await grantUsers(w)).not.toContain("u0000");
  });

  it("SWEEP_KEYS holds goneUserGrants and goneUserGrantsLeft, and goneUserGrantsLeft is a flag", () => {
    expect(SWEEP_KEYS.goneUserGrants).toBe(true);
    expect(SWEEP_KEYS.goneUserGrantsLeft).toBe(true);
    expect(Object.keys(SWEEP_FLAG_KEYS).sort()).toEqual([
      "agentGrantsLeft",
      "agentReceiptsLeft",
      "agentTripSignalsLeft",
      "goneUserGrantsLeft",
      "goneUserReceiptsLeft",
    ]);
    expect(EVENTS.sweep.fields).toMatchObject({
      goneUserGrants: { kind: "count" },
      goneUserGrantsLeft: { kind: "flag" },
    });
  });
});
