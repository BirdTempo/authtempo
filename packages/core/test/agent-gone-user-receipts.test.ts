import { describe, expect, it, vi } from "vitest";
import type { AuthConfig } from "../src/config.js";
import { agentGrantId, childPath } from "../src/engine/agent-grants.js";
import { appendReceipt, type ReceiptDraft } from "../src/engine/agent-receipts.js";
import {
  GONE_RECEIPT_CALLS,
  GONE_RECEIPT_CURSOR,
  GONE_RECEIPT_PAGE,
  GONE_USER_CURSOR,
  sweepExpired,
  sweepGoneUserReceipts,
} from "../src/engine/sweep.js";
import { SWEEP_FLAG_KEYS, SWEEP_KEYS } from "../src/engine/sweep-keys.js";
import { EVENTS } from "../src/observe/events.js";
import { newId } from "../src/primitives/ids.js";
import { AGENT_RECEIPT_PREFIX, type AgentGrantRow, type AgentReceiptRow } from "../src/schema.js";
import { meterOf } from "../src/storage/meter.js";
import type { StorageAdapter } from "../src/storage/port.js";
import { makeAuth } from "./helpers.js";
import { RESOURCE, SCOPES } from "./oauth-helpers.js";

/**
 * The sweep step of the receipts of deleted users (ruling C15 of plan 14b). The account delete
 * keeps the receipt rows (ruling C2). A receipt outlives its grant row (ruling C4), so the step
 * of the gone users over the grant rows cannot find a user whose grant rows went first. This
 * step walks the receipt rows by `userId` from a cursor of its own, one page of
 * `GONE_RECEIPT_PAGE` rows for each sweep, and deletes the receipts of each user that is gone.
 * A user that exists never loses a receipt here.
 *
 * A receipt row with no grant row is a state that the product reaches: the step of old grants
 * deletes a grant 30 days after its expiry, and its receipts stay for `retainDays`. A user with
 * no user row is the state after an account delete.
 */

const HOUR = 3_600_000;
const DAY = 24 * HOUR;

const OAUTH: Exclude<AuthConfig["oauth"], false | undefined> = {
  resources: [RESOURCE],
  scopes: SCOPES,
  registration: { cimd: false, dynamic: true },
};

type W = ReturnType<typeof makeAuth>;

function world(extra: Partial<AuthConfig> = {}): W {
  return makeAuth({ oauth: OAUTH, ...extra });
}

/** The receipt of a credential trip with `onTrip: "report"` (P-R14). */
const TRIP: ReceiptDraft = {
  tool: "canary",
  effect: null,
  source: null,
  units: 0,
  detailsHash: null,
  summary: null,
  decision: "trip",
  reason: "report",
};

async function user(w: W, id: string): Promise<void> {
  if (await w.storage.findOne("user", [{ field: "id", op: "eq", value: id }])) return;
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

/** A live root grant of one hour of `userId`, as the delegation writes it. */
function rootRow(w: W, userId: string): AgentGrantRow {
  const at = w.clock.now();
  const id = agentGrantId(at);
  return {
    id,
    rootId: id,
    parentId: null,
    path: childPath(null, id),
    depth: 1,
    userId,
    clientId: "cl_C",
    rootClientId: "cl_C",
    agentName: "sorter",
    purpose: "sort mail",
    scopes: ["mcp:read"],
    resource: RESOURCE,
    expiresAt: new Date(at.getTime() + HOUR),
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
    createdAt: at,
    updatedAt: at,
  };
}

/**
 * The receipt `seq` of the grant `grantId` of `userId`, as `insertReceipt` writes it, at the
 * clock of the config. The grant row is gone (ruling C4), so the row comes here and not from
 * `appendReceipt`.
 */
function receiptRow(w: W, userId: string, grantId: string, seq: number): AgentReceiptRow {
  const now = w.clock.now();
  return {
    id: AGENT_RECEIPT_PREFIX + newId(now),
    grantId,
    seq,
    rootId: grantId,
    userId,
    clientId: "cl_C",
    actors: ["sorter"],
    tool: "canary",
    effect: null,
    source: null,
    units: 0,
    detailsHash: null,
    summary: null,
    decision: "trip",
    reason: "report",
    approvalId: null,
    createdAt: now,
    updatedAt: now,
  };
}

/** `n` receipt rows of one swept grant of `userId`, numbers 1 to `n`. */
async function sweptReceipts(w: W, userId: string, n: number): Promise<void> {
  const grantId = agentGrantId(w.clock.now());
  const rows = Array.from({ length: n }, (_, i) => receiptRow(w, userId, grantId, i + 1));
  await w.storage.createMany("agentReceipt", rows);
}

/**
 * A canary of `userId` whose grant row is gone, as the mint writes it. `dropOwn` of a failed
 * delegation, or a mint that races a client delete, leaves such a row (ruling C40).
 */
async function orphanCanary(w: W, userId: string): Promise<void> {
  const now = w.clock.now();
  await w.storage.create("agentCanary", {
    id: `ac_${userId}`,
    grantId: agentGrantId(now),
    userId,
    valueHash: `${userId}`.padEnd(64, "0"),
    shape: "api-token",
    trippedAt: null,
    createdAt: now,
    updatedAt: now,
  });
}

/** The user ids of the canaries that stay, one entry for each row, sorted. */
async function canaryUsers(w: W): Promise<string[]> {
  return (await w.storage.findMany("agentCanary", [])).map((r) => r.userId).sort();
}

/** The user ids of the receipts that stay, one entry for each row, sorted. */
async function receiptUsers(w: W): Promise<string[]> {
  return (await w.storage.findMany("agentReceipt", [])).map((r) => r.userId).sort();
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
  const r = await sweepGoneUserReceipts(w.config, store, w.clock.now(), meterOf(store, 0));
  return { r, calls };
}

/** The cursor rows of the two gone-user steps, by id. */
async function cursors(w: W): Promise<Record<string, unknown>> {
  const rows = await w.storage.findMany("verification", [
    { field: "id", op: "in", value: [GONE_USER_CURSOR, GONE_RECEIPT_CURSOR] },
  ]);
  return Object.fromEntries(rows.map((r) => [r.id, r.data?.userId]));
}

describe("the sweep step of the receipts of deleted users (ruling C15)", () => {
  /**
   * A grant of `userId` with 5 receipts through `appendReceipt`. Then the grant expires, and the
   * sweep 30 days and 1 ms later takes the grant row with the step of old grants: the user
   * stands, so the receipts stay (ruling C4).
   */
  async function receiptsAfterGrants(w: W, userId: string) {
    await user(w, userId);
    const g = await w.storage.create("agentGrant", rootRow(w, userId));
    for (let i = 0; i < 5; i++) {
      const row = await w.storage.findOne("agentGrant", [{ field: "id", op: "eq", value: g.id }]);
      if (row === null) throw new Error("no grant row");
      expect(await appendReceipt(w.config, row, TRIP)).toBe("written");
    }
    w.clock.advance(HOUR + 30 * DAY + 1);
    expect(await sweepExpired(w.config)).toMatchObject({ agentGrants: 1, goneUserReceipts: 0 });
    expect(await w.storage.findMany("agentGrant", [])).toEqual([]);
    expect(await receiptUsers(w)).toEqual(Array(5).fill(userId));
  }

  it("receipts after grants (C15): the grant rows of a deleted user went first; the 5 receipts go; goneUserReceipts 5", async () => {
    const w = world();
    await receiptsAfterGrants(w, "u_gone");
    // The account delete keeps the receipts (ruling C2): the user row goes.
    await w.storage.delete("user", [{ field: "id", op: "eq", value: "u_gone" }]);
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserGrants: 0,
      goneUserReceipts: 5,
      goneUserReceiptsLeft: false,
    });
    expect(await receiptUsers(w)).toEqual([]);
  });

  it("receipts of a live user: the same receipts of a user who exists all stay; goneUserReceipts 0", async () => {
    const w = world();
    await receiptsAfterGrants(w, "u_live");
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserReceipts: 0,
      goneUserReceiptsLeft: false,
    });
    expect(await receiptUsers(w)).toEqual(Array(5).fill("u_live"));
  });

  it("live and gone users mixed: only the receipts and the canaries of the gone users go; a live user loses nothing", async () => {
    const w = world();
    for (const id of ["u_a", "u_c", "u_e"]) await user(w, id);
    for (const id of ["u_a", "u_b", "u_c", "u_d", "u_e"]) {
      await sweptReceipts(w, id, 3);
      await orphanCanary(w, id);
    }
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserReceipts: 6,
      goneUserReceiptsLeft: false,
    });
    expect(new Set(await receiptUsers(w))).toEqual(new Set(["u_a", "u_c", "u_e"]));
    expect(await receiptUsers(w)).toHaveLength(9);
    expect(await canaryUsers(w)).toEqual(["u_a", "u_c", "u_e"]);
  });

  it("C40: an orphan canary of a gone user who still has receipts goes with the receipt step", async () => {
    const w = world();
    // The grant row went first, so the grant step cannot find this user.
    await sweptReceipts(w, "u_gone", 2);
    await orphanCanary(w, "u_gone");
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserGrants: 0,
      goneUserReceipts: 2,
    });
    expect(await canaryUsers(w)).toEqual([]);
    expect(await receiptUsers(w)).toEqual([]);
  });

  it("C40: a gone user with more receipts than one page loses one page in each sweep; the flag stays true until the last page", async () => {
    const w = world();
    await sweptReceipts(w, "u_gone", 2 * GONE_RECEIPT_PAGE + 500);
    const runs: [number, boolean, number][] = [];
    for (let i = 0; i < 3; i++) {
      const r = await sweepExpired(w.config);
      runs.push([r.goneUserReceipts, r.goneUserReceiptsLeft, (await receiptUsers(w)).length]);
    }
    expect(runs).toEqual([
      [GONE_RECEIPT_PAGE, true, GONE_RECEIPT_PAGE + 500],
      [GONE_RECEIPT_PAGE, true, 500],
      [500, false, 0],
    ]);
  });

  it("C40: a failed receipt delete does not stop the grant step of the next sweep", async () => {
    const events: { name: string }[] = [];
    const w = world({ observe: { sink: { write: (batch) => void events.push(...batch) } } });
    const base = w.storage;
    // Each delete of a receipt fails, also in a transaction, as D1 at a limit of the statement.
    const failing: StorageAdapter = {
      ...base,
      delete: (model, where) =>
        model === "agentReceipt"
          ? Promise.reject(new Error("too many queries"))
          : base.delete(model, where),
      transaction: (work) =>
        base.transaction((tx) =>
          work({
            ...tx,
            delete: (model, where) =>
              model === "agentReceipt"
                ? Promise.reject(new Error("too many queries"))
                : tx.delete(model, where),
          }),
        ),
    };
    const goneWithReceipts = async (userId: string) => {
      const g = await w.storage.create("agentGrant", rootRow(w, userId));
      await w.storage.createMany("agentReceipt", [receiptRow(w, userId, g.id, 1)]);
    };
    await goneWithReceipts("u_gone1");
    expect(await sweepExpired({ ...w.config, storage: failing })).toMatchObject({
      goneUserGrants: 1,
      goneUserReceipts: 0,
      goneUserReceiptsLeft: true,
    });
    await goneWithReceipts("u_gone2");
    expect(await sweepExpired({ ...w.config, storage: failing })).toMatchObject({
      goneUserGrants: 1,
      goneUserReceipts: 0,
      goneUserReceiptsLeft: true,
    });
    expect(await w.storage.findMany("agentGrant", [])).toEqual([]);
    await w.config.observe.flush();
    expect(events.filter((e) => e.name === "sweep.gone_user_grants_stopped")).toEqual([]);
    expect(events.filter((e) => e.name === "sweep.gone_user_receipts_stopped")).toHaveLength(2);
    // With the store well again, the receipts go.
    expect((await sweepExpired(w.config)).goneUserReceipts).toBe(2);
    expect(await receiptUsers(w)).toEqual([]);
  });

  for (const [name, extra] of [
    ["agents: false", { agents: false }],
    ["oauth off", { oauth: false }],
  ] as const)
    it(`off (${name}): the step runs, because a deployment that had agents on keeps rows`, async () => {
      const w = name === "oauth off" ? makeAuth() : world(extra);
      await user(w, "u_live");
      await sweptReceipts(w, "u_live", 2);
      await sweptReceipts(w, "u_gone", 2);
      expect(await sweepExpired(w.config)).toMatchObject({
        goneUserReceipts: 2,
        goneUserReceiptsLeft: false,
      });
      expect(await receiptUsers(w)).toEqual(["u_live", "u_live"]);
    });

  it("receipt cursor: 1001 rows, the gone user A owns rows 990 to 1001; the first sweep reads 1000 rows, the second deletes A's last row and ends the round", async () => {
    const w = world();
    await user(w, "u_a");
    // Rows 1 to 989 of the live user u_a, then rows 990 to 1001 of A (u_z), in [userId, id] order.
    await sweptReceipts(w, "u_a", 989);
    await sweptReceipts(w, "u_z", 12);
    const reads = vi.spyOn(w.storage, "findMany");
    const pageReads = async () => {
      const out: { after: unknown; rows: number }[] = [];
      // The page reads of this step: by userId. The retention step reads by createdAt.
      for (const [i, [model, where]] of reads.mock.calls.entries())
        if (
          model === "agentReceipt" &&
          (where as { field: string }[]).some((x) => x.field === "userId")
        )
          out.push({
            after: (where as { value: unknown }[])[0]?.value,
            rows: ((await reads.mock.results[i]?.value) as unknown[] | undefined)?.length ?? -1,
          });
      reads.mockClear();
      return out;
    };
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserReceipts: 11,
      goneUserReceiptsLeft: true,
    });
    expect(await pageReads()).toEqual([{ after: "", rows: GONE_RECEIPT_PAGE }]);
    // The delete takes the 11 rows of A in the page (ruling C40). A, the last user of a full
    // page, can own rows past it, so the cursor stops before A: at u_a.
    expect(await receiptUsers(w)).toEqual([...Array(989).fill("u_a"), "u_z"]);
    expect((await cursors(w))[GONE_RECEIPT_CURSOR]).toBe("u_a");
    // The second sweep starts after u_a, so it reads A's row 1001 and deletes it.
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserReceipts: 1,
      goneUserReceiptsLeft: false,
    });
    expect(await pageReads()).toEqual([{ after: "u_a", rows: 1 }]);
    reads.mockRestore();
    expect(await receiptUsers(w)).toEqual(Array(989).fill("u_a"));
    expect((await cursors(w))[GONE_RECEIPT_CURSOR]).toBe("");
  });

  it("two cursors: both gone-user steps in one sweep keep two cursor rows, and neither moves the other", async () => {
    const w = world();
    // 1001 grant rows of gone users fill the page of the grant step. 1001 receipts of one live
    // user fill the page of the receipt step.
    for (let i = 0; i <= GONE_RECEIPT_PAGE; i++)
      await w.storage.create("agentGrant", rootRow(w, `ug${pad(i)}`));
    await user(w, "ur_live");
    await sweptReceipts(w, "ur_live", GONE_RECEIPT_PAGE + 1);
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserGrants: GONE_RECEIPT_PAGE,
      goneUserGrantsLeft: true,
      goneUserReceipts: 0,
      goneUserReceiptsLeft: true,
    });
    expect(await cursors(w)).toEqual({
      [GONE_USER_CURSOR]: `ug${pad(GONE_RECEIPT_PAGE - 1)}`,
      [GONE_RECEIPT_CURSOR]: "ur_live",
    });
    expect(
      await w.storage.findMany("verification", [
        { field: "purpose", op: "in", value: [GONE_USER_CURSOR, GONE_RECEIPT_CURSOR] },
      ]),
    ).toHaveLength(2);
    // The second sweep: each step goes on from its own cursor to the end of its round.
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserGrants: 1,
      goneUserGrantsLeft: false,
      goneUserReceipts: 0,
      goneUserReceiptsLeft: false,
    });
    expect(await cursors(w)).toEqual({ [GONE_USER_CURSOR]: "", [GONE_RECEIPT_CURSOR]: "" });
    expect(await receiptUsers(w)).toHaveLength(GONE_RECEIPT_PAGE + 1);
  });

  it(`the calls: a full page of gone users with no cursor row yet sends ${GONE_RECEIPT_CALLS}, an idle step 2`, async () => {
    const w = world();
    for (let i = 0; i <= GONE_RECEIPT_PAGE; i++) await sweptReceipts(w, `u${pad(i)}`, 1);
    // Ruling C40: 6, was 5; the step deletes the canaries of the gone users too.
    expect(GONE_RECEIPT_CALLS).toBe(6);
    expect(await stepCalls(w)).toEqual({
      r: { deleted: GONE_RECEIPT_PAGE, full: true },
      calls: [
        "findOne:verification",
        "findMany:agentReceipt",
        "findMany:user",
        "delete:agentCanary",
        "delete:agentReceipt",
        "create:verification",
      ],
    });
    // The last user of the full page is gone, so the cursor stops at the user before it.
    expect((await cursors(w))[GONE_RECEIPT_CURSOR]).toBe(`u${pad(GONE_RECEIPT_PAGE - 2)}`);
    // The last row, then the end: the cursor goes back to the start.
    expect(await stepCalls(w)).toEqual({
      r: { deleted: 1, full: false },
      calls: [
        "findOne:verification",
        "findMany:agentReceipt",
        "findMany:user",
        "delete:agentCanary",
        "delete:agentReceipt",
        "update:verification",
      ],
    });
    expect(await stepCalls(w)).toEqual({
      r: { deleted: 0, full: false },
      calls: ["findOne:verification", "findMany:agentReceipt"],
    });
  });

  it("the page read is by userId after the cursor, in [userId, id] order, with the limit of a page", async () => {
    const w = world();
    const reads = vi.spyOn(w.storage, "findMany");
    await sweepGoneUserReceipts(w.config, w.storage, w.clock.now(), meterOf(w.storage, 0));
    expect(reads.mock.calls).toEqual([
      [
        "agentReceipt",
        [{ field: "userId", op: "gt", value: "" }],
        {
          sort: [
            { field: "userId", dir: "asc", notNull: true },
            { field: "id", dir: "asc", notNull: true },
          ],
          limit: GONE_RECEIPT_PAGE,
        },
      ],
    ]);
  });

  it("a stop in the delete loses no row: the event comes, the cursor stays, and the next sweep deletes the rows", async () => {
    const events: { name: string }[] = [];
    const w = world({ observe: { sink: { write: (batch) => void events.push(...batch) } } });
    await sweptReceipts(w, "u_gone", 2);
    const base = w.storage;
    const failing: StorageAdapter = {
      ...base,
      delete: (model, where) =>
        model === "agentReceipt"
          ? Promise.reject(new Error("too many queries"))
          : base.delete(model, where),
    };
    expect(await sweepExpired({ ...w.config, storage: failing })).toMatchObject({
      goneUserReceipts: 0,
      goneUserReceiptsLeft: true,
    });
    await w.config.observe.flush();
    expect(events.filter((e) => e.name === "sweep.gone_user_receipts_stopped")).toHaveLength(1);
    expect(await receiptUsers(w)).toEqual(["u_gone", "u_gone"]);
    expect(await cursors(w)).toEqual({});
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserReceipts: 2,
      goneUserReceiptsLeft: false,
    });
    expect(await receiptUsers(w)).toEqual([]);
  });

  it("budget: the step starts only while its calls fit, and the result says that rows can wait", async () => {
    const w = world();
    await sweptReceipts(w, "u_gone", 1);
    // After the page read of the grant step, the counter answers 100 more: no call stays.
    let busy = false;
    const store = new Proxy(w.storage, {
      get(target, key, receiver) {
        if (key === "statementsSent")
          return () => (target.statementsSent?.() ?? 0) + (busy ? 100 : 0);
        if (key === "findMany")
          return (...args: Parameters<StorageAdapter["findMany"]>) => {
            const where = args[1] as { field: string }[];
            if (args[0] === "agentGrant" && where.some((x) => x.field === "userId")) busy = true;
            return target.findMany(...args);
          };
        const value = Reflect.get(target, key, receiver) as unknown;
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
    const reads = vi.spyOn(w.storage, "findMany");
    expect(await sweepExpired({ ...w.config, storage: store })).toMatchObject({
      goneUserReceipts: 0,
      goneUserReceiptsLeft: true,
    });
    expect(reads.mock.calls.filter(([model]) => model === "agentReceipt")).toEqual([]);
    reads.mockRestore();
    expect(await receiptUsers(w)).toEqual(["u_gone"]);
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserReceipts: 1,
      goneUserReceiptsLeft: false,
    });
  });

  it("keys: SWEEP_KEYS holds goneUserReceipts and goneUserReceiptsLeft; the sweep event has a count and a flag", () => {
    expect(SWEEP_KEYS.goneUserReceipts).toBe(true);
    expect(SWEEP_KEYS.goneUserReceiptsLeft).toBe(true);
    expect(Object.keys(SWEEP_FLAG_KEYS).sort()).toEqual([
      "agentGrantsLeft",
      "agentReceiptsLeft",
      "goneUserGrantsLeft",
      "goneUserReceiptsLeft",
    ]);
    expect(EVENTS.sweep.fields).toMatchObject({
      goneUserReceipts: { kind: "count" },
      goneUserReceiptsLeft: { kind: "flag" },
    });
    expect(GONE_RECEIPT_CURSOR).toBe("agent-receipt-user-cursor");
    expect(GONE_RECEIPT_PAGE).toBe(1000);
  });
});
