import { describe, expect, it, vi } from "vitest";
import type { AuthConfig } from "../src/config.js";
import { childPath } from "../src/engine/agent-grants.js";
import {
  AGENT_SWEEP_CALLS,
  AGENT_SWEEP_MAX,
  sweepAgentGrants,
  sweepExpired,
} from "../src/engine/sweep.js";
import { SWEEP_FLAG_KEYS, SWEEP_KEYS } from "../src/engine/sweep-keys.js";
import { EVENTS } from "../src/observe/events.js";
import { sha256Hex } from "../src/primitives/crypto.js";
import { newId } from "../src/primitives/ids.js";
import { AGENT_APPROVAL_PREFIX, AGENT_GRANT_KEEP_DAYS, type AgentGrantRow } from "../src/schema.js";
import { meterOf } from "../src/storage/meter.js";
import type { StorageAdapter } from "../src/storage/port.js";
import { makeAuth } from "./helpers.js";
import { OTHER_RESOURCE, RESOURCE, SCOPES } from "./oauth-helpers.js";
import { seedOrganization, ssoAuth, verifiedDomain } from "./sso/helpers.js";

/**
 * The sweep of old agent grants (plan 14a Task 13, ruling T13-R1). A grant goes 30 days after
 * its `expiresAt`, ended or not. Each row is one that the product writes: a delegation gives a
 * life of at most `maxLifeHours` (24 by default, 720 at most), a child never expires after its
 * parent, an end sets `endedAt` once, and a refresh row never outlives its grant. The clock is
 * the clock of the config.
 */

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const KEEP = AGENT_GRANT_KEEP_DAYS * DAY;
/** The default life of a grant: `agents.maxLifeHours` 24. */
const LIFE = 24 * HOUR;

const OAUTH: Exclude<AuthConfig["oauth"], false | undefined> = {
  resources: [RESOURCE, OTHER_RESOURCE],
  scopes: SCOPES,
  registration: { cimd: false, dynamic: true },
};

function world(extra: Partial<AuthConfig> = {}) {
  return makeAuth({ oauth: OAUTH, ...extra });
}

/** A grant row. The path and the depth come from the parent, the root fields from the root. */
function grant(
  id: string,
  parent: AgentGrantRow | null,
  times: { createdAt: Date; expiresAt: Date; endedAt?: Date | null },
  over: Partial<AgentGrantRow> = {},
): AgentGrantRow {
  const endedAt = times.endedAt ?? null;
  const row: AgentGrantRow = {
    id,
    rootId: parent?.rootId ?? id,
    parentId: parent?.id ?? null,
    path: childPath(parent, id),
    depth: (parent?.depth ?? 0) + 1,
    userId: parent?.userId ?? "u1",
    clientId: parent?.clientId ?? "cl_C",
    rootClientId: parent?.rootClientId ?? "cl_C",
    agentName: "sorter",
    purpose: "sort mail",
    scopes: ["read"],
    resource: RESOURCE,
    expiresAt: times.expiresAt,
    endedAt,
    endReason: endedAt === null ? null : "user",
    endedBy: endedAt === null ? null : "u1",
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
    createdAt: times.createdAt,
    updatedAt: endedAt ?? times.createdAt,
    ...over,
  };
  // A delegation counts in its parent, and the count never goes down.
  if (parent !== null) parent.children += 1;
  return row;
}

/**
 * A grant that expires at `at`, with the default life, made `LIFE` before. With `endedAt` it
 * ended then; an end comes after the creation.
 */
function expiringAt(
  id: string,
  at: Date,
  parent: AgentGrantRow | null = null,
  endedAt: Date | null = null,
): AgentGrantRow {
  return grant(id, parent, { createdAt: new Date(at.getTime() - LIFE), expiresAt: at, endedAt });
}

/**
 * The rows, and the user row of `u1` when a row names it. A grant of a deleted user goes at the
 * step of the gone users first (ruling O-R7), so the rows of these cases have a user.
 */
async function seed(storage: StorageAdapter, rows: AgentGrantRow[]): Promise<void> {
  const byId = [{ field: "id", op: "eq", value: "u1" } as const];
  if (rows.some((r) => r.userId === "u1") && (await storage.findOne("user", byId)) === null) {
    const at = new Date(Math.min(...rows.map((r) => r.createdAt.getTime())));
    await storage.create("user", {
      id: "u1",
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
      createdAt: at,
      updatedAt: at,
    });
  }
  for (const row of rows) await storage.create("agentGrant", row);
}

/** A refresh row of `of`, as `writeRefresh` writes it; null: a refresh row of a consent. */
async function refresh(
  storage: StorageAdapter,
  id: string,
  of: AgentGrantRow | null,
  now: Date,
): Promise<void> {
  await storage.create("oauthToken", {
    id,
    tokenHash: `r-${id}`,
    familyId: `f-${id}`,
    userId: of?.userId ?? "u1",
    clientId: of?.clientId ?? "cl_C",
    scopes: ["offline_access"],
    resource: RESOURCE,
    // The refresh row of an agent grant never outlives the grant (R21).
    expiresAt: of === null ? new Date(now.getTime() + DAY) : of.expiresAt,
    usedAt: null,
    parentId: null,
    dpopJkt: null,
    grantId: of?.id ?? null,
    createdAt: of?.createdAt ?? now,
    updatedAt: of?.createdAt ?? now,
  });
}

async function grantIds(storage: StorageAdapter): Promise<string[]> {
  return (await storage.findMany("agentGrant", [])).map((r) => r.id).sort();
}

async function refreshIds(storage: StorageAdapter): Promise<string[]> {
  return (await storage.findMany("oauthToken", [])).map((r) => r.id).sort();
}

/** The rows whose parent row is gone. */
async function orphans(storage: StorageAdapter): Promise<string[]> {
  const rows = await storage.findMany("agentGrant", []);
  const ids = new Set(rows.map((r) => r.id));
  return rows.filter((r) => r.parentId !== null && !ids.has(r.parentId)).map((r) => r.id);
}

const ago = (now: Date, ms: number) => new Date(now.getTime() - ms);

/**
 * `n` approvals of `g` in its life, as the ask of the use check writes them (plan 14c): pending,
 * with the default life of 10 minutes and no notice owed. No engine of this lane writes them yet
 * (Task 4 adds the ask), so the rows go in by hand in that form.
 */
async function approvals(storage: StorageAdapter, g: AgentGrantRow, n: number): Promise<void> {
  const at = new Date(g.createdAt.getTime() + 60_000);
  for (let i = 0; i < n; i++)
    await storage.create("agentApproval", {
      id: `${AGENT_APPROVAL_PREFIX}${newId(new Date(at.getTime() + i))}`,
      grantId: g.id,
      userId: g.userId,
      clientId: g.clientId,
      tool: "send_mail",
      summary: null,
      detailsHash: await sha256Hex(`details ${g.id} ${i}`),
      state: "pending",
      expiresAt: new Date(at.getTime() + i + 10 * 60_000),
      decidedAt: null,
      notifyDueAt: null,
      createdAt: new Date(at.getTime() + i),
      updatedAt: new Date(at.getTime() + i),
    });
}

/** The grant ids of the approvals that stay, one entry for each row, sorted. */
async function approvalGrants(storage: StorageAdapter): Promise<string[]> {
  return (await storage.findMany("agentApproval", [])).map((r) => r.grantId).sort();
}

describe("the sweep of old agent grants (plan 14a Task 13)", () => {
  it("old expiry: a row 30 days and 1 ms past its expiresAt goes with its refresh row; agentGrants 1", async () => {
    const w = world();
    const now = w.clock.now();
    const old = expiringAt("ag_old", ago(now, KEEP + 1));
    const live = grant("ag_live", null, {
      createdAt: ago(now, HOUR),
      expiresAt: new Date(now.getTime() + 23 * HOUR),
    });
    await seed(w.storage, [old, live]);
    await refresh(w.storage, "rt_old", old, now);
    await refresh(w.storage, "rt_live", live, now);
    await refresh(w.storage, "rt_consent", null, now);
    const result = await sweepExpired(w.config);
    expect(result).toMatchObject({ agentGrants: 1, agentGrantsLeft: false });
    expect(await grantIds(w.storage)).toEqual(["ag_live"]);
    expect(await refreshIds(w.storage)).toEqual(["rt_consent", "rt_live"]);
  });

  it("the step alone: the refresh rows of the deleted grants go in the step, and no other", async () => {
    // The refresh step of the sweep runs first and deletes each expired refresh row. So this
    // case calls the step alone: the rows are as the product leaves them before a sweep.
    const w = world();
    const now = w.clock.now();
    const old = expiringAt("ag_old", ago(now, KEEP + 1));
    const kept = expiringAt("ag_kept", ago(now, KEEP));
    await seed(w.storage, [old, kept]);
    await refresh(w.storage, "rt_old_1", old, now);
    await refresh(w.storage, "rt_old_2", old, now);
    await refresh(w.storage, "rt_kept", kept, now);
    await refresh(w.storage, "rt_consent", null, now);
    expect(await sweepAgentGrants(w.storage, now, meterOf(w.storage, 0))).toEqual({
      deleted: 1,
      full: false,
    });
    expect(await grantIds(w.storage)).toEqual(["ag_kept"]);
    expect(await refreshIds(w.storage)).toEqual(["rt_consent", "rt_kept"]);
  });

  /**
   * The canary of `g` and the receipts 1 to `n` of `g`, all in the life of `g`, as the mint and
   * `insertReceipt` write them (plan 14b). The grant row holds `seq` `n`.
   */
  async function canaryAndReceipts(storage: StorageAdapter, g: AgentGrantRow, n: number) {
    const at = new Date(g.createdAt.getTime() + 60_000);
    await storage.create("agentCanary", {
      id: `ac_${g.id}`,
      grantId: g.id,
      userId: g.userId,
      valueHash: await sha256Hex(`canary of ${g.id}`),
      shape: "access-token",
      trippedAt: null,
      createdAt: at,
      updatedAt: at,
    });
    for (let seq = 1; seq <= n; seq++)
      await storage.create("agentReceipt", {
        id: `ar_${g.id}_${seq}`,
        grantId: g.id,
        seq,
        rootId: g.rootId,
        userId: g.userId,
        clientId: g.clientId,
        actors: [g.agentName],
        tool: "export",
        effect: "write",
        source: "trusted",
        units: 0,
        detailsHash: null,
        summary: null,
        decision: "allow",
        reason: null,
        approvalId: null,
        createdAt: at,
        updatedAt: at,
      });
    await storage.update("agentGrant", [{ field: "id", op: "eq", value: g.id }], { seq: n });
  }

  it("old grant (C4, C14): a grant 30 days and 1 ms past its expiry goes with its canary; its 2 receipts stay", async () => {
    const w = world();
    const now = w.clock.now();
    const old = expiringAt("ag_old", ago(now, KEEP + 1));
    const kept = expiringAt("ag_kept", ago(now, KEEP));
    await seed(w.storage, [old, kept]);
    await canaryAndReceipts(w.storage, old, 2);
    await canaryAndReceipts(w.storage, kept, 1);
    expect(await sweepExpired(w.config)).toMatchObject({ agentGrants: 1, agentReceipts: 0 });
    expect(await grantIds(w.storage)).toEqual(["ag_kept"]);
    expect((await w.storage.findMany("agentCanary", [])).map((r) => r.grantId)).toEqual([
      "ag_kept",
    ]);
    expect((await w.storage.findMany("agentReceipt", [])).map((r) => r.id).sort()).toEqual([
      "ar_ag_kept_1",
      "ar_ag_old_1",
      "ar_ag_old_2",
    ]);
  });

  it("old grant (A18): a grant 30 days and 1 ms past its expiry, with 2 approvals and 1 canary, goes with them; receipts stay", async () => {
    const w = world();
    const now = w.clock.now();
    const old = expiringAt("ag_old", ago(now, KEEP + 1));
    const kept = expiringAt("ag_kept", ago(now, KEEP));
    await seed(w.storage, [old, kept]);
    await canaryAndReceipts(w.storage, old, 2);
    await approvals(w.storage, old, 2);
    // A grant of the same user that is not old keeps its approval.
    await approvals(w.storage, kept, 1);
    expect(await approvalGrants(w.storage)).toEqual(["ag_kept", "ag_old", "ag_old"]);
    expect(await sweepExpired(w.config)).toMatchObject({ agentGrants: 1, agentReceipts: 0 });
    expect(await grantIds(w.storage)).toEqual(["ag_kept"]);
    expect(await w.storage.findMany("agentCanary", [])).toEqual([]);
    expect(await approvalGrants(w.storage)).toEqual(["ag_kept"]);
    expect((await w.storage.findMany("agentReceipt", [])).map((r) => r.id).sort()).toEqual([
      "ar_ag_old_1",
      "ar_ag_old_2",
    ]);
  });

  it("the step alone: 5 calls; the approval delete by grantId before the transaction; the lock order of P-R10 in it", async () => {
    const w = world();
    const now = w.clock.now();
    const old = expiringAt("ag_old", ago(now, KEEP + 1));
    await seed(w.storage, [old]);
    await refresh(w.storage, "rt_old", old, now);
    await canaryAndReceipts(w.storage, old, 1);
    await approvals(w.storage, old, 2);
    // Ruling A27 of plan 14c: 5, was 4. The approval delete has no transaction.
    expect(AGENT_SWEEP_CALLS).toBe(5);
    const calls: string[] = [];
    const wheres: unknown[] = [];
    const methods = ["findMany", "delete"] as const;
    const record = (store: StorageAdapter, inTx: boolean): StorageAdapter => {
      const out = { ...store } as Record<string, unknown>;
      for (const method of methods) {
        const original = store[method] as (...a: unknown[]) => unknown;
        out[method] = (...args: unknown[]) => {
          calls.push(`${inTx ? "tx." : ""}${method}:${String(args[0])}`);
          if (args[0] === "agentApproval") wheres.push(args[1]);
          return original.apply(store, args);
        };
      }
      out.transaction = (work: (tx: StorageAdapter) => Promise<unknown>) =>
        store.transaction((tx) => work(record(tx, true)));
      return out as unknown as StorageAdapter;
    };
    const store = record(w.storage, false);
    const meter = meterOf(store, 0);
    expect(await sweepAgentGrants(store, now, meter)).toEqual({ deleted: 1, full: false });
    expect(calls).toEqual([
      "findMany:agentGrant",
      "delete:agentApproval",
      "tx.delete:oauthToken",
      "tx.delete:agentGrant",
      "tx.delete:agentCanary",
    ]);
    expect(meter.used).toBe(AGENT_SWEEP_CALLS);
    // Ruling A22: the prefix grantId of the index [grantId, expiresAt].
    expect(wheres).toEqual([[{ field: "grantId", op: "in", value: ["ag_old"] }]]);
    expect(await w.storage.findMany("agentCanary", [])).toEqual([]);
    expect(await w.storage.findMany("agentApproval", [])).toEqual([]);
    expect(await w.storage.findMany("agentReceipt", [])).toHaveLength(1);
  });

  it("grant transaction fails (A27): the approvals are gone, the grant and its canary stay; the next sweep takes them", async () => {
    const events: { name: string }[] = [];
    const w = world({ observe: { sink: { write: (batch) => void events.push(...batch) } } });
    const now = w.clock.now();
    const old = expiringAt("ag_old", ago(now, KEEP + 1));
    await seed(w.storage, [old]);
    await canaryAndReceipts(w.storage, old, 1);
    await approvals(w.storage, old, 2);
    const base = w.storage;
    // The last delete of the transaction of the step throws, so the undo takes each delete of
    // the transaction. The approval delete before it committed on its own. (The refresh step of
    // the sweep deletes an expired refresh row first; "a stop between the refresh delete and the
    // grant delete" below checks the undo of the refresh rows.)
    const failing: StorageAdapter = {
      ...base,
      transaction: (work) =>
        base.transaction((tx) =>
          work({
            ...tx,
            delete: (model, where) =>
              model === "agentCanary"
                ? Promise.reject(new Error("too many queries"))
                : tx.delete(model, where),
          }),
        ),
    };
    expect(await sweepExpired({ ...w.config, storage: failing })).toMatchObject({
      agentGrants: 0,
      agentGrantsLeft: true,
    });
    await w.config.observe.flush();
    expect(events.filter((e) => e.name === "sweep.agent_grants_stopped")).toHaveLength(1);
    // The approvals of the old grant are gone: none of them could be decided (ruling A27).
    expect(await approvalGrants(base)).toEqual([]);
    expect(await grantIds(base)).toEqual(["ag_old"]);
    expect((await base.findMany("agentCanary", [])).map((r) => r.grantId)).toEqual(["ag_old"]);
    expect(await sweepExpired(w.config)).toMatchObject({ agentGrants: 1, agentGrantsLeft: false });
    expect(await grantIds(base)).toEqual([]);
    expect(await base.findMany("agentCanary", [])).toEqual([]);
  });

  it("old end: an ended row goes 30 days after its expiry, not after its end", async () => {
    // A life of 720 hours: an end 40 days ago can come 11 days before the expiry.
    const w = world({ agents: { maxLifeHours: 720 } });
    const now = w.clock.now();
    const end = ago(now, 40 * DAY);
    await seed(w.storage, [
      grant("ag_young_expiry", null, {
        createdAt: ago(now, 41 * DAY),
        expiresAt: ago(now, 29 * DAY),
        endedAt: end,
      }),
      grant("ag_old_expiry", null, {
        createdAt: ago(now, 41 * DAY),
        expiresAt: ago(now, KEEP + 1),
        endedAt: end,
      }),
    ]);
    expect((await sweepExpired(w.config)).agentGrants).toBe(1);
    expect(await grantIds(w.storage)).toEqual(["ag_young_expiry"]);
  });

  it("young end: a row ended 29 days ago stays", async () => {
    const w = world();
    const now = w.clock.now();
    const end = ago(now, 29 * DAY);
    await seed(w.storage, [expiringAt("ag_young", new Date(end.getTime() + HOUR), null, end)]);
    expect((await sweepExpired(w.config)).agentGrants).toBe(0);
    expect(await grantIds(w.storage)).toEqual(["ag_young"]);
  });

  it("live: a live row stays, and a row with no end that expired less than 30 days ago stays", async () => {
    const w = world();
    const now = w.clock.now();
    const live = grant("ag_live", null, {
      createdAt: ago(now, HOUR),
      expiresAt: new Date(now.getTime() + 23 * HOUR),
    });
    await seed(w.storage, [live, expiringAt("ag_expired", ago(now, 29 * DAY))]);
    expect((await sweepExpired(w.config)).agentGrants).toBe(0);
    expect(await grantIds(w.storage)).toEqual(["ag_expired", "ag_live"]);
  });

  it("the edge: 30 days and 1 ms past the expiry is old, 30 days is not, ended or not", async () => {
    const w = world();
    const now = w.clock.now();
    const end = (at: Date) => new Date(at.getTime() - HOUR);
    await seed(w.storage, [
      expiringAt("ag_old", ago(now, KEEP + 1)),
      expiringAt("ag_edge", ago(now, KEEP)),
      expiringAt("ag_old_ended", ago(now, KEEP + 1), null, end(ago(now, KEEP + 1))),
      expiringAt("ag_edge_ended", ago(now, KEEP), null, end(ago(now, KEEP))),
    ]);
    expect((await sweepExpired(w.config)).agentGrants).toBe(2);
    expect(await grantIds(w.storage)).toEqual(["ag_edge", "ag_edge_ended"]);
  });

  it("the clock of the config: a row that expired 29 days ago goes 1 day and 1 ms later, not 1 day later", async () => {
    // The clock of `makeAuth` is in January 2026. A sweep that read the clock of the machine
    // would find this row old at once.
    const w = world();
    const now = w.clock.now();
    await seed(w.storage, [expiringAt("ag_young", ago(now, 29 * DAY))]);
    expect((await sweepExpired(w.config)).agentGrants).toBe(0);
    w.clock.advance(DAY);
    expect((await sweepExpired(w.config)).agentGrants).toBe(0);
    w.clock.advance(1);
    expect((await sweepExpired(w.config)).agentGrants).toBe(1);
    expect(await grantIds(w.storage)).toEqual([]);
  });

  it("cap: 101 old rows, 100 go and the result says that rows stay, and the next sweep takes 1", async () => {
    const w = world();
    const now = w.clock.now();
    const rows: AgentGrantRow[] = [];
    for (let i = 0; i < AGENT_SWEEP_MAX + 1; i++)
      rows.push(expiringAt(`ag_${String(i).padStart(3, "0")}`, ago(now, KEEP + 1 + i)));
    await seed(w.storage, rows);
    // One approval of each grant: more rows than one page (plan 14c Task 10). The approvals of
    // the page go with it, and the approval of the row that stays stays.
    for (const row of rows) await approvals(w.storage, row, 1);
    const reads = vi.spyOn(w.storage, "findMany");
    expect(await sweepExpired(w.config)).toMatchObject({
      agentGrants: 100,
      agentGrantsLeft: true,
    });
    // The read of this step is by expiresAt; the step of the gone users reads by userId.
    const grantReads = reads.mock.calls.filter(
      ([model, where]) =>
        model === "agentGrant" &&
        (where as { field: string }[]).some((w) => w.field === "expiresAt"),
    );
    expect(grantReads).toHaveLength(1);
    expect(grantReads[0]?.[2]?.limit).toBe(AGENT_SWEEP_MAX);
    reads.mockRestore();
    // Oldest first: the row with the latest expiry stays.
    expect(await grantIds(w.storage)).toEqual(["ag_000"]);
    expect(await approvalGrants(w.storage)).toEqual(["ag_000"]);
    expect(await sweepExpired(w.config)).toMatchObject({ agentGrants: 1, agentGrantsLeft: false });
    expect(await grantIds(w.storage)).toEqual([]);
    expect(await approvalGrants(w.storage)).toEqual([]);
  });

  it("a full page of exactly 100 says that rows can stay; an idle step says no", async () => {
    const w = world();
    const now = w.clock.now();
    const rows: AgentGrantRow[] = [];
    for (let i = 0; i < AGENT_SWEEP_MAX; i++)
      rows.push(expiringAt(`ag_${String(i).padStart(3, "0")}`, ago(now, KEEP + 1)));
    await seed(w.storage, rows);
    expect(await sweepExpired(w.config)).toMatchObject({
      agentGrants: 100,
      agentGrantsLeft: true,
    });
    expect(await sweepExpired(w.config)).toMatchObject({ agentGrants: 0, agentGrantsLeft: false });
  });

  it("a parent and its child with the same expiresAt go in one sweep", async () => {
    const w = world();
    const now = w.clock.now();
    const root = expiringAt("ag_root", ago(now, KEEP + 1));
    const child = expiringAt("ag_child", ago(now, KEEP + 1), root);
    const grandchild = expiringAt("ag_grand", ago(now, KEEP + 1), child);
    await seed(w.storage, [root, child, grandchild]);
    expect((await sweepExpired(w.config)).agentGrants).toBe(3);
    expect(await grantIds(w.storage)).toEqual([]);
  });

  it("with the cap between a parent and its child of the same expiresAt, the child goes first", async () => {
    const w = world();
    const now = w.clock.now();
    const rows: AgentGrantRow[] = [];
    // 99 rows that expired earlier fill the page but one place.
    for (let i = 0; i < AGENT_SWEEP_MAX - 1; i++)
      rows.push(expiringAt(`ag_x${String(i).padStart(3, "0")}`, ago(now, KEEP + DAY)));
    // The parent was made first, so a read in the order of the store finds it first.
    const root = expiringAt("ag_root", ago(now, KEEP + 1));
    const child = expiringAt("ag_root_c", ago(now, KEEP + 1), root);
    await seed(w.storage, [...rows, root, child]);
    expect((await sweepExpired(w.config)).agentGrants).toBe(100);
    expect(await grantIds(w.storage)).toEqual(["ag_root"]);
    expect(await orphans(w.storage)).toEqual([]);
    expect((await sweepExpired(w.config)).agentGrants).toBe(1);
    expect(await grantIds(w.storage)).toEqual([]);
  });

  it("the rows below go first: 100 roots and their 100 children of the same expiresAt, in two sweeps", async () => {
    // The roots were made first, so a read in the order of the store finds the roots first.
    const w = world();
    const now = w.clock.now();
    const roots: AgentGrantRow[] = [];
    for (let i = 0; i < AGENT_SWEEP_MAX; i++)
      roots.push(expiringAt(`ag_r${String(i).padStart(3, "0")}`, ago(now, KEEP + 1)));
    const children = roots.map((r) => expiringAt(`${r.id}_c`, ago(now, KEEP + 1), r));
    await seed(w.storage, [...roots, ...children]);
    expect((await sweepExpired(w.config)).agentGrants).toBe(100);
    expect(await grantIds(w.storage)).toEqual(roots.map((r) => r.id).sort());
    expect((await sweepExpired(w.config)).agentGrants).toBe(100);
    expect(await grantIds(w.storage)).toEqual([]);
  });

  it("a grant of a client that is gone: the old row goes, the young row stays", async () => {
    const w = world();
    const now = w.clock.now();
    const gone = { clientId: "cl_gone", rootClientId: "cl_gone" };
    await seed(w.storage, [
      { ...expiringAt("ag_old", ago(now, KEEP + 1)), ...gone },
      { ...expiringAt("ag_young", ago(now, DAY)), ...gone },
    ]);
    expect(await w.storage.findMany("oauthClient", [])).toEqual([]);
    expect((await sweepExpired(w.config)).agentGrants).toBe(1);
    expect(await grantIds(w.storage)).toEqual(["ag_young"]);
  });

  it("a grant of a user that is gone: the step of the gone users takes the old and the young row first (O-R7)", async () => {
    const w = world();
    const now = w.clock.now();
    const gone = { userId: "u_gone", clientId: "cl_gone", rootClientId: "cl_gone" };
    await seed(w.storage, [
      { ...expiringAt("ag_old", ago(now, KEEP + 1)), ...gone },
      { ...expiringAt("ag_young", ago(now, DAY)), ...gone },
    ]);
    expect(await w.storage.findMany("user", [])).toEqual([]);
    expect(await sweepExpired(w.config)).toMatchObject({ goneUserGrants: 2, agentGrants: 0 });
    expect(await grantIds(w.storage)).toEqual([]);
  });

  for (const [name, extra] of [
    ["agents: false", { agents: false }],
    ["oauth off", { oauth: false }],
  ] as const)
    it(`off (${name}): no call of this step to agentGrant, agentGrants 0, and agentGrantsLeft false`, async () => {
      const w = name === "oauth off" ? makeAuth() : world(extra);
      const now = w.clock.now();
      await seed(w.storage, [expiringAt("ag_old", ago(now, KEEP + 1))]);
      // The model and the fields of the where of each call of the store, outside a
      // transaction and inside one.
      const models: string[] = [];
      const methods = ["findMany", "findOne", "delete", "deleteRows", "update"] as const;
      const record = (store: StorageAdapter): StorageAdapter => {
        const out = { ...store } as Record<string, unknown>;
        for (const method of methods) {
          const original = store[method] as ((...a: unknown[]) => unknown) | undefined;
          if (original)
            out[method] = (...args: unknown[]) => {
              const fields = ((args[1] ?? []) as { field: string }[]).map((x) => x.field);
              models.push(`${method}:${String(args[0])}:${fields.join(",")}`);
              return original.apply(store, args);
            };
        }
        out.transaction = (work: (tx: StorageAdapter) => Promise<unknown>) =>
          store.transaction((tx) => work(record(tx)));
        return out as unknown as StorageAdapter;
      };
      const result = await sweepExpired({ ...w.config, storage: record(w.storage) });
      expect(result).toMatchObject({ agentGrants: 0, agentGrantsLeft: false });
      expect(models.length).toBeGreaterThan(0);
      // The one call to agentGrant is the page read of the gone users, with `agents` on or off
      // (ruling O-R7). The user of the row stands, so it deletes nothing.
      expect(models.filter((m) => m.includes(":agentGrant:"))).toEqual([
        "findMany:agentGrant:userId",
      ]);
      expect(await grantIds(w.storage)).toEqual(["ag_old"]);
    });

  it("a stop between the refresh delete and the grant delete undoes both: one transaction", async () => {
    const w = world();
    const now = w.clock.now();
    const old = expiringAt("ag_old", ago(now, KEEP + 1));
    await seed(w.storage, [old]);
    await refresh(w.storage, "rt_old", old, now);
    const base = w.storage;
    // The second delete of the step throws, inside the transaction.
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
    await expect(sweepAgentGrants(failing, now, meterOf(failing, 0))).rejects.toThrow(
      "too many queries",
    );
    expect(await grantIds(base)).toEqual(["ag_old"]);
    expect(await refreshIds(base)).toEqual(["rt_old"]);
  });

  it("a storage fault of the step writes sweep.agent_grants_stopped, counts 0, and says that rows stay", async () => {
    const events: { name: string }[] = [];
    const w = world({ observe: { sink: { write: (batch) => void events.push(...batch) } } });
    const now = w.clock.now();
    await seed(w.storage, [expiringAt("ag_old", ago(now, KEEP + 1))]);
    await w.storage.create("trustedDevice", {
      id: "d-expired",
      userId: "u1",
      tokenHash: "d-hash",
      expiresAt: ago(now, HOUR),
      lastSeenAt: now,
      createdAt: now,
      updatedAt: now,
    });
    const findMany = w.storage.findMany.bind(w.storage);
    w.storage.findMany = ((model, where, options) =>
      model === "agentGrant"
        ? Promise.reject(new Error("too many queries"))
        : findMany(model, where, options)) as StorageAdapter["findMany"];
    const result = await sweepExpired(w.config);
    w.storage.findMany = findMany;
    expect(result).toMatchObject({ agentGrants: 0, agentGrantsLeft: true, trustedDevices: 1 });
    await w.config.observe.flush();
    expect(events.filter((e) => e.name === "sweep.agent_grants_stopped")).toHaveLength(1);
    expect(await grantIds(w.storage)).toEqual(["ag_old"]);
  });

  it("budget: while the calls that stay are below the calls of the step, it does not start and the result says so", async () => {
    // 25 verified domains due for their recheck take the calls of the first sweeps. The step
    // comes after the recheck, in the calls that stay.
    // An open limiter: the 25 verifies of the setup would hit the limit of the verify route. Its
    // sweep and the SCIM token delete are 2 calls at the start. Measured 2026-11-27: the first
    // two sweeps reach 48 before the step and skip it (49 in all); the third runs it.
    const w = ssoAuth({
      oauth: OAUTH,
      limiter: { allow: async () => true, sweep: async () => 0 },
      scim: {},
    });
    // Five organizations of five domains each, inside `limits.domainsPerOrganization`.
    for (let o = 0; o < 5; o++) {
      const organizationId = await seedOrganization(w, `org${o}`);
      for (let d = 0; d < 5; d++) await verifiedDomain(w, organizationId, `d${d}.org${o}.example`);
    }
    w.clock.advance(31 * DAY);
    const now = w.clock.now();
    await seed(w.storage, [expiringAt("ag_old", ago(now, KEEP + 1))]);
    const passes: { calls: number; agentGrants: number; left: boolean; read: boolean }[] = [];
    for (let i = 0; i < 6 && !passes.some((p) => p.agentGrants > 0); i++) {
      const reads = vi.spyOn(w.storage, "findMany");
      const start = w.storage.statementsSent?.() ?? 0;
      const asked = w.a.calls.length + w.b.calls.length;
      const result = await sweepExpired(w.config);
      // The storage calls, the resolver calls, and the limiter sweep.
      const calls =
        (w.storage.statementsSent?.() ?? 0) -
        start +
        w.a.calls.length +
        w.b.calls.length -
        asked +
        1;
      passes.push({
        calls,
        agentGrants: result.agentGrants,
        left: result.agentGrantsLeft,
        read: reads.mock.calls.some(([model]) => model === "agentGrant"),
      });
      reads.mockRestore();
    }
    for (const p of passes) expect(p.calls).toBeLessThanOrEqual(50);
    // The first sweep leaves fewer calls than the 5 of the step (3 before plan 14b Task 9, 4
    // before plan 14c Task 10): no read of agentGrant.
    expect(passes[0]).toMatchObject({ agentGrants: 0, left: true, read: false });
    expect(passes.at(-1)).toMatchObject({ agentGrants: 1, left: false });
    expect(await grantIds(w.storage)).toEqual([]);
  });

  it("SWEEP_KEYS holds agentGrants and agentGrantsLeft, and only agentGrantsLeft is a flag", () => {
    expect(SWEEP_KEYS.agentGrants).toBe(true);
    expect(SWEEP_KEYS.agentGrantsLeft).toBe(true);
    // Each value is `true`: no key name takes a string, so a scan for secret names finds none
    // (ruling T13-R4, apps/demo/test/node/no-secret.test.ts).
    expect(new Set(Object.values(SWEEP_KEYS))).toEqual(new Set([true]));
    // Ruling O-R7 adds the flag of the step of the gone users.
    // Plan 14b Task 9 adds the flags of the receipt steps, and plan 14c Task 9 the flag of the
    // owed trip signals.
    expect(Object.keys(SWEEP_FLAG_KEYS)).toEqual([
      "agentGrantsLeft",
      "goneUserGrantsLeft",
      "agentReceiptsLeft",
      "goneUserReceiptsLeft",
      "agentTripSignalsLeft",
    ]);
    expect(EVENTS.sweep.fields).toMatchObject({
      agentGrants: { kind: "count" },
      agentGrantsLeft: { kind: "flag" },
      oauthClientSecrets: { kind: "count" },
    });
  });
});
