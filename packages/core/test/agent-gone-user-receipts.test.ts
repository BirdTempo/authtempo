import { describe, expect, it, vi } from "vitest";
import type { AuthConfig } from "../src/config.js";
import { agentGrantId, childPath } from "../src/engine/agent-grants.js";
import { appendReceipt, type ReceiptDraft } from "../src/engine/agent-receipts.js";
import {
  GONE_RECEIPT_CALLS,
  GONE_RECEIPT_CURSOR,
  GONE_RECEIPT_MORE_CALLS,
  GONE_RECEIPT_PAGE,
  GONE_USER_CURSOR,
  goneReceiptFloor,
  sweepExpired,
  sweepGoneUserReceipts,
} from "../src/engine/sweep.js";
import { SWEEP_FLAG_KEYS, SWEEP_KEYS } from "../src/engine/sweep-keys.js";
import { EVENTS } from "../src/observe/events.js";
import { newId } from "../src/primitives/ids.js";
import {
  AGENT_APPROVAL_PREFIX,
  AGENT_RECEIPT_PREFIX,
  type AgentGrantRow,
  type AgentReceiptRow,
} from "../src/schema.js";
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
  approvalId: null,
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
    tripDueAt: null,
    tripOwed: null,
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

/**
 * `n` approvals of `userId` whose grant row `grantId` is gone, as the ask of the use check writes
 * them (plan 14c): pending, with no notice owed. An ask that read its grant live before a client
 * delete ended it, and that inserts after the approval delete of that client delete
 * (`deleteTreesOf`, ruling A27), leaves such rows. The approvals of a grant that the step of old
 * grants removes go with that step. No engine of this lane writes them yet (Task 4 adds the
 * ask), so the rows go in by hand in that form.
 */
async function orphanApprovals(w: W, userId: string, grantId: string, n: number): Promise<void> {
  const now = w.clock.now();
  for (let i = 0; i < n; i++)
    await w.storage.create("agentApproval", {
      id: `${AGENT_APPROVAL_PREFIX}${newId(new Date(now.getTime() + i))}`,
      grantId,
      userId,
      clientId: "cl_C",
      tool: "send_mail",
      summary: null,
      detailsHash: `${userId} ${i}`.padEnd(64, "0"),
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

/** The user ids of the canaries that stay, one entry for each row, sorted. */
async function canaryUsers(w: W): Promise<string[]> {
  return (await w.storage.findMany("agentCanary", [])).map((r) => r.userId).sort();
}

/** The user ids of the receipts that stay, one entry for each row, sorted. */
async function receiptUsers(w: W): Promise<string[]> {
  return (await w.storage.findMany("agentReceipt", [])).map((r) => r.userId).sort();
}

const pad = (i: number) => String(i).padStart(4, "0");

/** The statements that the store sent so far. */
const sent = (w: W) => w.storage.statementsSent?.() ?? 0;

/**
 * For each of two sweeps of 50 calls over 8 pages of receipts of one gone user: the receipts it
 * deleted, its flag, and its statements on the memory store. Measured 2026-12-09 by lane FB of
 * the final fix wave (ruling C47). The steps before the walk send 19. The walk may use 50 less the
 * 6 most calls of the old grants and the old receipts: 44, so F = 25 free calls, and
 * 1 + floor((25 - 6) / 4) = 5 pages. The first sweep: 19, the cursor read, 5 pages of 4, and 1
 * each for the two idle later steps: 42. The cursor stays at the start: the one user is gone and
 * owns rows past each page. The second sweep: 19, 1, 3 pages of 4, the empty page that ends the
 * round, and 2: 35.
 * Plan 14c Task 10 (the approval delete, ruling A18): each page with a gone user sends 5, and the
 * walk leaves 7 for the old grants and the old receipts: 43, so F = 24 free calls, and
 * 1 + floor((24 - 7) / 5) = 4 pages. Each sweep: 19, the cursor read, 4 pages of 5, and 2: 42.
 * The second sweep reads the last 4 pages, all full, so the round stays open.
 * Plan 14c Task 9 (measured 2026-12-10 after the rebase on Task 10): the idle read of the owed
 * trip signals comes before the walk, so the steps before it send 20, F = 23, and
 * 1 + floor((23 - 7) / 5) = 4 pages still. Each sweep 42 to 43.
 * Ruling A48 (lane FC of the final fix wave, 2026-12-10): the step of the owed trip signals comes
 * after the walk. The walk starts at 19 again and reads 4 pages (it ends at 40). The trip step
 * then does not start (40 + 17 > 50), so it sends no read. Each sweep 43 to 42.
 */
const MEASURED_DEFAULT_RUNS: [number, boolean, number][] = [
  [4000, true, 42],
  [4000, true, 42],
];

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

  it("gone, grants first (A18): a deleted user whose grants the step of old grants removed, with 3 approvals and 5 receipts; the receipt step takes the 3 approvals", async () => {
    const w = world();
    await receiptsAfterGrants(w, "u_gone");
    await orphanApprovals(w, "u_gone", agentGrantId(w.clock.now()), 3);
    // A live user with approvals and receipts keeps them ("live and gone users mixed" too).
    await user(w, "u_live");
    await sweptReceipts(w, "u_live", 5);
    await orphanApprovals(w, "u_live", agentGrantId(w.clock.now()), 3);
    await w.storage.delete("user", [{ field: "id", op: "eq", value: "u_gone" }]);
    const wheres: unknown[] = [];
    const store: StorageAdapter = {
      ...w.storage,
      delete: (model, where) => {
        if (model === "agentApproval") wheres.push(where);
        return w.storage.delete(model, where);
      },
    };
    expect(await sweepExpired({ ...w.config, storage: store })).toMatchObject({
      goneUserGrants: 0,
      goneUserReceipts: 5,
      goneUserReceiptsLeft: false,
    });
    expect(await approvalUsers(w)).toEqual(["u_live", "u_live", "u_live"]);
    expect(await receiptUsers(w)).toEqual(Array(5).fill("u_live"));
    // Ruling A22: the prefix userId of the index [userId, expiresAt]; the receipt step only.
    expect(wheres).toEqual([[{ field: "userId", op: "in", value: ["u_gone"] }]]);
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

  it("live and gone users mixed: only the receipts, the canaries, and the approvals of the gone users go; a live user loses nothing", async () => {
    const w = world();
    for (const id of ["u_a", "u_c", "u_e"]) await user(w, id);
    for (const id of ["u_a", "u_b", "u_c", "u_d", "u_e"]) {
      await sweptReceipts(w, id, 3);
      await orphanCanary(w, id);
      await orphanApprovals(w, id, agentGrantId(w.clock.now()), 1);
    }
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserReceipts: 6,
      goneUserReceiptsLeft: false,
    });
    expect(new Set(await receiptUsers(w))).toEqual(new Set(["u_a", "u_c", "u_e"]));
    expect(await receiptUsers(w)).toHaveLength(9);
    expect(await canaryUsers(w)).toEqual(["u_a", "u_c", "u_e"]);
    expect(await approvalUsers(w)).toEqual(["u_a", "u_c", "u_e"]);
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

  it("C40, C47: a gone user with more receipts than one sweep walks loses them over several sweeps; the flag stays true until the last page", {
    timeout: 30_000,
  }, async () => {
    const w = world();
    await sweptReceipts(w, "u_gone", 7 * GONE_RECEIPT_PAGE + 500);
    const runs: [number, boolean, number][] = [];
    for (let i = 0; i < 2; i++) {
      const r = await sweepExpired(w.config);
      runs.push([r.goneUserReceipts, r.goneUserReceiptsLeft, (await receiptUsers(w)).length]);
    }
    // A sweep of 50 calls walks 4 pages here (MEASURED_DEFAULT_RUNS; 5 before plan 14c Task 10).
    expect(runs).toEqual([
      [4 * GONE_RECEIPT_PAGE, true, 3 * GONE_RECEIPT_PAGE + 500],
      [3 * GONE_RECEIPT_PAGE + 500, false, 0],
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

  it("receipt cursor: 1001 rows, the gone user A owns rows 990 to 1001; one page of the step reads 1000 rows, the next deletes A's last row and ends the round", async () => {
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
    // One page for each run: the step alone, with no limit of calls.
    const step = () =>
      sweepGoneUserReceipts(w.config, w.storage, w.clock.now(), meterOf(w.storage, 0));
    expect(await step()).toEqual({ deleted: 11, full: true });
    expect(await pageReads()).toEqual([{ after: "", rows: GONE_RECEIPT_PAGE }]);
    // The delete takes the 11 rows of A in the page (ruling C40). A, the last user of a full
    // page, can own rows past it, so the cursor stops before A: at u_a.
    expect(await receiptUsers(w)).toEqual([...Array(989).fill("u_a"), "u_z"]);
    expect((await cursors(w))[GONE_RECEIPT_CURSOR]).toBe("u_a");
    // The second run starts after u_a, so it reads A's row 1001 and deletes it.
    expect(await step()).toEqual({ deleted: 1, full: false });
    expect(await pageReads()).toEqual([{ after: "u_a", rows: 1 }]);
    reads.mockRestore();
    expect(await receiptUsers(w)).toEqual(Array(989).fill("u_a"));
    expect((await cursors(w))[GONE_RECEIPT_CURSOR]).toBe("");
  });

  it("C47: a sweep reads both pages of that case in one run, and the cursor ends at the start", async () => {
    const w = world();
    await user(w, "u_a");
    await sweptReceipts(w, "u_a", 989);
    await sweptReceipts(w, "u_z", 12);
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserReceipts: 12,
      goneUserReceiptsLeft: false,
    });
    expect(await receiptUsers(w)).toEqual(Array(989).fill("u_a"));
    // The cursor of the run went from the start back to the start, so no row was written.
    expect(await cursors(w)).toEqual({});
  });

  it("two cursors: both gone-user steps in one sweep keep two cursor rows, and neither moves the other", {
    timeout: 30_000,
  }, async () => {
    const w = world();
    // 1001 grant rows of gone users fill the page of the grant step. 11 live users with one page
    // of receipts each: more pages than the receipt step walks in one sweep after a full page
    // of the grant step. A page with no gone user sends 2 statements: the walk reads 7 (the
    // meter of the memory store, measured in the run of lane FB). Plan 14c Task 10: the grant
    // step sends 8, the walk leaves 7 for the later steps, and one more page needs 5 and the
    // cursor write: the walk starts at 26 and reads 6 pages, while 26 + 1 + 2 * 6 + 6 > 43.
    // Plan 14c Task 10: 11 live users, was 12. The second sweep reads 6 pages too, so the 11th
    // page and the empty page end the round there.
    // Plan 14c Task 9: the idle read of the owed trip signals comes first, so the walk starts at
    // 27 and reads 5 pages in each sweep (the cursor "ur_e", was "ur_f"). 9 live users, was 11:
    // the second sweep reads the last 4 pages and the empty page that ends the round.
    // Ruling A48 (lane FC of the final fix wave): the trip step comes after the walk, so the walk
    // starts at 26 again and reads 6 pages (the cursor "ur_f", was "ur_e"). The second sweep reads
    // the last 3 pages and the empty page that ends the round.
    // Ruling A51: past its floor the walk leaves one resend. It starts at 26 with 17 free calls,
    // so its floor is 3 pages, and a fourth page needs 33 + 6 + 17 <= 43: no. So 3 pages (the
    // cursor "ur_c", was "ur_f"). 5 live users, was 9: the second sweep reads the last 2 pages and
    // the empty page that ends the round, inside its floor of 3.
    for (let i = 0; i <= GONE_RECEIPT_PAGE; i++)
      await w.storage.create("agentGrant", rootRow(w, `ug${pad(i)}`));
    const live = Array.from({ length: 5 }, (_, i) => `ur_${String.fromCharCode(97 + i)}`);
    for (const id of live) {
      await user(w, id);
      await sweptReceipts(w, id, GONE_RECEIPT_PAGE);
    }
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserGrants: GONE_RECEIPT_PAGE,
      goneUserGrantsLeft: true,
      goneUserReceipts: 0,
      goneUserReceiptsLeft: true,
    });
    expect(await cursors(w)).toEqual({
      [GONE_USER_CURSOR]: `ug${pad(GONE_RECEIPT_PAGE - 1)}`,
      [GONE_RECEIPT_CURSOR]: "ur_c",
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
    expect(await receiptUsers(w)).toHaveLength(5 * GONE_RECEIPT_PAGE);
  });

  it(`the calls: a full page of gone users with no cursor row yet sends ${GONE_RECEIPT_CALLS}, an idle step 2`, async () => {
    const w = world();
    for (let i = 0; i <= GONE_RECEIPT_PAGE; i++) await sweptReceipts(w, `u${pad(i)}`, 1);
    // Ruling C40: 6, was 5; the step deletes the canaries of the gone users too. Plan 14c Task
    // 10: 7, was 6, and 5 for each later page, was 4; the approval delete (ruling A18).
    expect(GONE_RECEIPT_CALLS).toBe(7);
    expect(GONE_RECEIPT_MORE_CALLS).toBe(5);
    expect(await stepCalls(w)).toEqual({
      r: { deleted: GONE_RECEIPT_PAGE, full: true },
      calls: [
        "findOne:verification",
        "findMany:agentReceipt",
        "findMany:user",
        "delete:agentCanary",
        "delete:agentApproval",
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
        "delete:agentApproval",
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

  it("C47 (a): a larger callBudget walks more pages: 4500 receipts of a gone user go in one sweep of 1000 calls", async () => {
    const w = world();
    await sweptReceipts(w, "u_gone", 4 * GONE_RECEIPT_PAGE + 500);
    const r = await sweepExpired(w.config, { callBudget: 1000 });
    expect([r.goneUserReceipts, r.goneUserReceiptsLeft]).toEqual([
      4 * GONE_RECEIPT_PAGE + 500,
      false,
    ]);
    expect(await receiptUsers(w)).toEqual([]);
  });

  it("C47 (a): at the default budget the step walks the pages that fit, and the sweep stays inside 50 statements", {
    timeout: 30_000,
  }, async () => {
    const w = world();
    await sweptReceipts(w, "u_gone", 8 * GONE_RECEIPT_PAGE);
    const runs: [number, boolean, number][] = [];
    for (let i = 0; i < 2; i++) {
      const before = sent(w);
      const r = await sweepExpired(w.config);
      runs.push([r.goneUserReceipts, r.goneUserReceiptsLeft, sent(w) - before]);
    }
    for (const [, , statements] of runs) expect(statements).toBeLessThanOrEqual(50);
    expect(runs).toEqual(MEASURED_DEFAULT_RUNS);
  });

  it("C47 (a): the walk leaves the calls of the old grants and the old receipts, so both steps still run", {
    timeout: 30_000,
  }, async () => {
    const w = world();
    // A live user with a grant of one hour and one receipt of it, both old after 91 days.
    await user(w, "u_live");
    const g = await w.storage.create("agentGrant", rootRow(w, "u_live"));
    expect(await appendReceipt(w.config, g, TRIP)).toBe("written");
    w.clock.advance(91 * DAY);
    // A backlog of 8 pages of receipts of a gone user: more than one sweep of 50 walks.
    await sweptReceipts(w, "u_gone", 8 * GONE_RECEIPT_PAGE);
    const before = sent(w);
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserReceiptsLeft: true,
      agentGrants: 1,
      agentReceipts: 1,
    });
    expect(sent(w) - before).toBeLessThanOrEqual(50);
  });

  it("C47 (b): a page whose last user exists moves the cursor past that user, so the rest of the user's rows cost no page", async () => {
    const w = world();
    await user(w, "u_a");
    await sweptReceipts(w, "u_a", 2 * GONE_RECEIPT_PAGE + 500);
    await sweptReceipts(w, "u_z", 3);
    const reads = vi.spyOn(w.storage, "findMany");
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserReceipts: 3,
      goneUserReceiptsLeft: false,
    });
    // Two page reads: the first 1000 rows of u_a, then the rows after u_a, which are those of u_z.
    const pages = reads.mock.calls
      .filter(
        ([m, wh]) => m === "agentReceipt" && (wh as { field: string }[])[0]?.field === "userId",
      )
      .map(([, wh]) => (wh as { value: unknown }[])[0]?.value);
    reads.mockRestore();
    expect(pages).toEqual(["", "u_a"]);
    expect(await receiptUsers(w)).toHaveLength(2 * GONE_RECEIPT_PAGE + 500);
  });

  it("C47: a live user in a later page of the walk keeps each receipt and canary", async () => {
    const w = world();
    for (const id of ["u_b", "u_d"]) await user(w, id);
    await sweptReceipts(w, "u_a", GONE_RECEIPT_PAGE + 200);
    await sweptReceipts(w, "u_b", GONE_RECEIPT_PAGE + 500);
    await sweptReceipts(w, "u_c", 700);
    await sweptReceipts(w, "u_d", 10);
    for (const id of ["u_a", "u_b", "u_c", "u_d"]) await orphanCanary(w, id);
    expect(await sweepExpired(w.config, { callBudget: 1000 })).toMatchObject({
      goneUserReceipts: GONE_RECEIPT_PAGE + 900,
      goneUserReceiptsLeft: false,
    });
    const left = await receiptUsers(w);
    expect([
      left.filter((u) => u === "u_b").length,
      left.filter((u) => u === "u_d").length,
    ]).toEqual([GONE_RECEIPT_PAGE + 500, 10]);
    expect(left).toHaveLength(GONE_RECEIPT_PAGE + 510);
    expect(await canaryUsers(w)).toEqual(["u_b", "u_d"]);
  });

  it("C47: a fault in a later page keeps the count of the pages before it, writes the event, and keeps the cursor at the last whole page", async () => {
    const events: { name: string }[] = [];
    const w = world({ observe: { sink: { write: (batch) => void events.push(...batch) } } });
    await user(w, "u_b");
    // Page 1: 999 rows of the gone u_a and 1 row of the live u_b. Page 2: the 5 rows of u_c.
    await sweptReceipts(w, "u_a", GONE_RECEIPT_PAGE - 1);
    await sweptReceipts(w, "u_b", 1);
    await sweptReceipts(w, "u_c", 5);
    const base = w.storage;
    let deletes = 0;
    const failing: StorageAdapter = {
      ...base,
      delete: (model, where) =>
        model === "agentReceipt" && ++deletes === 2
          ? Promise.reject(new Error("too many queries"))
          : base.delete(model, where),
    };
    expect(await sweepExpired({ ...w.config, storage: failing })).toMatchObject({
      goneUserReceipts: GONE_RECEIPT_PAGE - 1,
      goneUserReceiptsLeft: true,
    });
    await w.config.observe.flush();
    expect(events.filter((e) => e.name === "sweep.gone_user_receipts_stopped")).toHaveLength(1);
    expect((await cursors(w))[GONE_RECEIPT_CURSOR]).toBe("u_b");
    expect(await receiptUsers(w)).toEqual(["u_b", ...Array(5).fill("u_c")]);
    expect(await sweepExpired(w.config)).toMatchObject({
      goneUserReceipts: 5,
      goneUserReceiptsLeft: false,
    });
    expect(await receiptUsers(w)).toEqual(["u_b"]);
  });

  // Ruling A51 (lane FC of the final fix wave): the walk reads its floor pages as before, and past
  // the floor it takes a further page only while `room` (the calls of one resend) still fits.
  describe("the floor of the walk and the room of one resend (ruling A51)", () => {
    /** One run of the step alone with `free` calls and `room`: the page reads and the calls. */
    async function walk(w: W, free: number, room: number) {
      const reads = vi.spyOn(w.storage, "findMany");
      const meter = meterOf(w.storage, 0);
      const r = await sweepGoneUserReceipts(w.config, w.storage, w.clock.now(), meter, free, room);
      const pages = reads.mock.calls.filter(
        ([model, where]) =>
          model === "agentReceipt" &&
          (where as { field: string; op: string }[]).some(
            (x) => x.field === "userId" && x.op === "gt",
          ),
      ).length;
      reads.mockRestore();
      return { r, pages, used: meter.used };
    }

    it("goneReceiptFloor: 1 + (F - 7) / 5 pages, rounded down, at least 1, as the delete guide states", () => {
      // F 23: a sweep of 50 on D1 with no other work and `anonymous` off (4 pages); F 18: the same
      // with `anonymous` on (3 pages).
      expect([23, 18, 40, 12, 7, 6, 0].map(goneReceiptFloor)).toEqual([4, 3, 7, 2, 1, 1, 1]);
    });

    it("the floor holds: a backlog of a deleted user's receipts reads its floor pages with the room of one resend, as with no room", {
      timeout: 60_000,
    }, async () => {
      const runs: number[] = [];
      for (const room of [0, 17]) {
        const w = world();
        await sweptReceipts(w, "u_gone", 10 * GONE_RECEIPT_PAGE);
        runs.push((await walk(w, 40, room)).pages);
      }
      // Each page deletes rows, so it sends 5: 1 + 5 x 7 = 36 <= 40, and an eighth page does not
      // fit. The floor of 40 free calls is 7 pages.
      expect(runs).toEqual([goneReceiptFloor(40), goneReceiptFloor(40)]);
      expect(runs).toEqual([7, 7]);
    });

    it("past the floor a page is taken only while one resend still fits", {
      timeout: 60_000,
    }, async () => {
      // One world for both runs. Live users with one page of receipts each: a page with no gone
      // user sends 2. 18 pages: the 17 pages that the run with no room reads, and one page more,
      // so the calls end each run and not the end of the rows. Up to 0.10.0 the memory store checked
      // each new row against each row of its table, so the seed cost the square of its rows: one
      // world of 18 pages cost about 2 of 5 of two worlds of 20 pages (the CI of main ran out of
      // time). The store now has a unique index, so a row costs the same at each size of table.
      const LIVE_PAGES = 18;
      const w = world();
      for (let i = 0; i < LIVE_PAGES; i++) {
        const id = `u_l${pad(i)}`;
        await user(w, id);
        await sweptReceipts(w, id, GONE_RECEIPT_PAGE);
      }
      const runs: { pages: number; used: number }[] = [];
      for (const room of [0, 17]) {
        const { pages, used } = await walk(w, 40, room);
        runs.push({ pages, used });
        // No user is gone, so the run deleted no row. Its cursor row goes, so the next run
        // starts as a first sweep does: with no cursor row and the same receipts.
        expect(await receiptUsers(w)).toHaveLength(LIVE_PAGES * GONE_RECEIPT_PAGE);
        expect(
          await w.storage.delete("verification", [
            { field: "id", op: "eq", value: GONE_RECEIPT_CURSOR },
          ]),
        ).toBe(1);
      }
      // No room: pages while 1 + 2k + 6 <= 40, so 17, and the cursor write: 36. Room 17: the 7
      // floor pages (15), then a page while 15 + 6 + 17 <= 40 and 17 + 6 + 17 <= 40: 9 pages,
      // and the cursor write: 20. 20 + 17 <= 40: one resend still fits.
      expect(runs).toEqual([
        { pages: 17, used: 36 },
        { pages: 9, used: 20 },
      ]);
    });
  });

  it("keys: SWEEP_KEYS holds goneUserReceipts and goneUserReceiptsLeft; the sweep event has a count and a flag", () => {
    expect(SWEEP_KEYS.goneUserReceipts).toBe(true);
    expect(SWEEP_KEYS.goneUserReceiptsLeft).toBe(true);
    expect(Object.keys(SWEEP_FLAG_KEYS).sort()).toEqual([
      "agentGrantsLeft",
      "agentReceiptsLeft",
      "agentTripSignalsLeft",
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
