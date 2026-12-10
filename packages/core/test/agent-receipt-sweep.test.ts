import { describe, expect, it, vi } from "vitest";
import type { AuthConfig } from "../src/config.js";
import { agentGrantId, childPath } from "../src/engine/agent-grants.js";
import { listReceipts } from "../src/engine/agent-receipt-list.js";
import { appendReceipt, type ReceiptDraft } from "../src/engine/agent-receipts.js";
import {
  AGENT_RECEIPT_SWEEP_CALLS,
  AGENT_RECEIPT_SWEEP_MAX,
  sweepAgentReceipts,
  sweepExpired,
} from "../src/engine/sweep.js";
import { SWEEP_FLAG_KEYS, SWEEP_KEYS } from "../src/engine/sweep-keys.js";
import { EVENTS } from "../src/observe/events.js";
import { newId } from "../src/primitives/ids.js";
import { decodeJws } from "../src/primitives/jwk.js";
import { AGENT_RECEIPT_PREFIX, type AgentGrantRow, RECEIPT_RETAIN_DAYS } from "../src/schema.js";
import { listCalls } from "../src/storage/batch.js";
import { meterOf } from "../src/storage/meter.js";
import type { StorageAdapter } from "../src/storage/port.js";
import { makeAuth } from "./helpers.js";
import { RESOURCE, SCOPES } from "./oauth-helpers.js";

/**
 * The retention step of the receipts (plan 14b Task 9). A receipt goes `retainDays` after its
 * `createdAt`, also when its grant row went first (ruling C4). With `receipts: false` the step
 * uses `RECEIPT_RETAIN_DAYS.default` (ruling P-R12). With `agents` off it does not run. Each
 * receipt comes from `appendReceipt`, the path of a trip receipt, on a live grant: the rows are
 * rows that the product writes. The clock is the clock of the config.
 */

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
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

/** The receipt of a credential trip with `onTrip: "report"` (P-R14): it changes no grant row. */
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

/** A live root grant of one hour of `userId`, as the delegation writes it: no budget, clean, seq 0. */
async function root(w: W, userId = "u1"): Promise<AgentGrantRow> {
  await user(w, userId);
  const at = w.clock.now();
  const id = agentGrantId(at);
  return w.storage.create("agentGrant", {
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
  });
}

/** `n` receipts of `grant` at the clock of the config, `gap` ms apart, through `appendReceipt`. */
async function receipts(w: W, grant: AgentGrantRow, n: number, gap = 0): Promise<void> {
  for (let i = 0; i < n; i++) {
    const row = await w.storage.findOne("agentGrant", [{ field: "id", op: "eq", value: grant.id }]);
    if (row === null) throw new Error("no grant row");
    expect(await appendReceipt(w.config, row, TRIP)).toBe("written");
    if (gap > 0) w.clock.advance(gap);
  }
}

/** The `seq` of each receipt that stays, sorted. */
async function seqs(w: W): Promise<number[]> {
  return (await w.storage.findMany("agentReceipt", [])).map((r) => r.seq).sort((a, b) => a - b);
}

/** A view of `store` that records each data call as `method:model:fields`, inside a transaction too. */
function recorded(store: StorageAdapter, calls: string[]): StorageAdapter {
  const out = { ...store } as Record<string, unknown>;
  for (const method of [
    "findMany",
    "findOne",
    "create",
    "delete",
    "deleteRows",
    "update",
  ] as const) {
    const original = store[method] as ((...a: unknown[]) => unknown) | undefined;
    if (original)
      out[method] = (...args: unknown[]) => {
        const where = Array.isArray(args[1]) ? (args[1] as { field: string }[]) : [];
        calls.push(`${method}:${String(args[0])}:${where.map((x) => x.field).join(",")}`);
        return original.apply(store, args);
      };
  }
  out.transaction = (work: (tx: StorageAdapter) => Promise<unknown>) =>
    store.transaction((tx) => work(recorded(tx, calls)));
  return out as unknown as StorageAdapter;
}

describe("the retention step of the receipts (plan 14b Task 9)", () => {
  it("old receipt: a receipt 90 days and 1 ms old goes; agentReceipts 1", async () => {
    const w = world();
    await receipts(w, await root(w), 1);
    w.clock.advance(90 * DAY + 1);
    expect(await sweepExpired(w.config)).toMatchObject({
      agentReceipts: 1,
      agentReceiptsLeft: false,
    });
    expect(await seqs(w)).toEqual([]);
  });

  it("young receipt: a receipt 89 days old stays, and a receipt of exactly 90 days stays", async () => {
    const w = world();
    const g = await root(w);
    await receipts(w, g, 1);
    w.clock.advance(DAY);
    await receipts(w, g, 1);
    w.clock.advance(89 * DAY);
    expect(await sweepExpired(w.config)).toMatchObject({
      agentReceipts: 0,
      agentReceiptsLeft: false,
    });
    expect(await seqs(w)).toEqual([1, 2]);
  });

  it("retain 1: with retainDays 1, a receipt of 25 hours goes", async () => {
    const w = world({ agents: { receipts: { retainDays: 1 } } });
    await receipts(w, await root(w), 1);
    w.clock.advance(25 * HOUR);
    expect((await sweepExpired(w.config)).agentReceipts).toBe(1);
    expect(await seqs(w)).toEqual([]);
  });

  it("receipts off: with receipts false, a receipt 91 days old goes (P-R12)", async () => {
    // The rows that a deployment wrote while `receipts` was on stay for the default days.
    expect(RECEIPT_RETAIN_DAYS.default).toBe(90);
    const w = world({ agents: { receipts: false } });
    const g = await root(w);
    await receipts(w, g, 1);
    w.clock.advance(2 * DAY);
    await receipts(w, g, 1);
    w.clock.advance(89 * DAY);
    expect(await sweepExpired(w.config)).toMatchObject({
      agentReceipts: 1,
      agentReceiptsLeft: false,
    });
    expect(await seqs(w)).toEqual([2]);
  });

  it("agents off: no call of this step to agentReceipt; agentReceipts 0, and agentReceiptsLeft false", async () => {
    const w = world({ agents: false });
    await receipts(w, await root(w), 1);
    w.clock.advance(91 * DAY);
    const calls: string[] = [];
    const result = await sweepExpired({ ...w.config, storage: recorded(w.storage, calls) });
    expect(result).toMatchObject({ agentReceipts: 0, agentReceiptsLeft: false });
    // The one call to agentReceipt is the page read of the step of the gone users (ruling C15),
    // with `agents` on or off. The user stands, so it deletes nothing.
    expect(calls.filter((c) => c.includes(":agentReceipt:"))).toEqual([
      "findMany:agentReceipt:userId",
    ]);
    expect(await seqs(w)).toEqual([1]);
  });

  it("cap: 1001 old receipts, 1000 go and agentReceiptsLeft is true; the next sweep takes 1", async () => {
    const w = world();
    // One ms apart: the read takes the oldest first, so the newest receipt stays.
    await receipts(w, await root(w), AGENT_RECEIPT_SWEEP_MAX + 1, 1);
    w.clock.advance(91 * DAY);
    const reads = vi.spyOn(w.storage, "findMany");
    expect(await sweepExpired(w.config)).toMatchObject({
      agentReceipts: AGENT_RECEIPT_SWEEP_MAX,
      agentReceiptsLeft: true,
    });
    const step = reads.mock.calls.filter(
      ([model, where]) =>
        model === "agentReceipt" &&
        (where as { field: string }[]).some((x) => x.field === "createdAt"),
    );
    reads.mockRestore();
    expect(step).toHaveLength(1);
    expect(step[0]?.[2]).toMatchObject({ limit: AGENT_RECEIPT_SWEEP_MAX });
    expect(await seqs(w)).toEqual([AGENT_RECEIPT_SWEEP_MAX + 1]);
    expect(await sweepExpired(w.config)).toMatchObject({
      agentReceipts: 1,
      agentReceiptsLeft: false,
    });
    expect(await seqs(w)).toEqual([]);
  });

  it("gap at the start: of receipts 1 to 10 of G, the old 1 to 3 go, and seq 4 to 10 stay with no gap", async () => {
    const w = world({ agents: { receipts: { retainDays: 1 } } });
    const g = await root(w);
    await receipts(w, g, 3);
    w.clock.advance(30 * MINUTE);
    await receipts(w, g, 7);
    w.clock.advance(DAY - 30 * MINUTE + 1);
    expect((await sweepExpired(w.config)).agentReceipts).toBe(3);
    expect(await seqs(w)).toEqual([4, 5, 6, 7, 8, 9, 10]);
    // The read of the user (Task 8): the first page starts at 4, and its signed head says so.
    const page = await listReceipts(w.config, { userId: "u1", grantId: g.id });
    if (!page.ok) throw new Error(`listReceipts failed: ${page.code}`);
    expect(page.value.receipts.map((r) => r.seq)).toEqual([4, 5, 6, 7, 8, 9, 10]);
    expect(decodeJws(page.value.head ?? "")?.payload).toMatchObject({
      gid: g.id,
      first: 4,
      seq: 10,
    });
  });

  it("C4: a receipt outlives its grant row; the grant step takes the grant, and the receipt waits for its days", async () => {
    const w = world();
    const g = await root(w);
    await receipts(w, g, 2);
    // The grant expired 30 days and 1 ms ago: the grant step takes it.
    w.clock.advance(HOUR + 30 * DAY + 1);
    expect(await sweepExpired(w.config)).toMatchObject({ agentGrants: 1, agentReceipts: 0 });
    expect(await w.storage.findMany("agentGrant", [])).toEqual([]);
    expect(await seqs(w)).toEqual([1, 2]);
    w.clock.advance(60 * DAY);
    expect((await sweepExpired(w.config)).agentReceipts).toBe(2);
    expect(await seqs(w)).toEqual([]);
  });

  it(`the calls: a page sends ${AGENT_RECEIPT_SWEEP_CALLS}, the read by createdAt and the delete by id; an idle step 1`, async () => {
    const w = world();
    await receipts(w, await root(w), 3);
    w.clock.advance(91 * DAY);
    const run = async () => {
      const calls: string[] = [];
      const store = recorded(w.storage, calls);
      const r = await sweepAgentReceipts(w.config, store, w.clock.now(), meterOf(store, 0));
      return { r, calls };
    };
    expect(AGENT_RECEIPT_SWEEP_CALLS).toBe(2);
    expect(await run()).toEqual({
      r: { deleted: 3, full: false },
      calls: ["findMany:agentReceipt:createdAt", "delete:agentReceipt:id"],
    });
    expect(await run()).toEqual({
      r: { deleted: 0, full: false },
      calls: ["findMany:agentReceipt:createdAt"],
    });
  });

  it("the read takes the oldest first, by the index [createdAt], and opens no transaction", async () => {
    const w = world();
    await receipts(w, await root(w), 1);
    w.clock.advance(91 * DAY);
    const reads = vi.spyOn(w.storage, "findMany");
    const opens = vi.spyOn(w.storage, "transaction");
    await sweepAgentReceipts(w.config, w.storage, w.clock.now(), meterOf(w.storage, 0));
    expect(reads.mock.calls).toEqual([
      [
        "agentReceipt",
        [{ field: "createdAt", op: "lt", value: new Date(w.clock.now().getTime() - 90 * DAY) }],
        {
          sort: [{ field: "createdAt", dir: "asc", notNull: true }],
          limit: AGENT_RECEIPT_SWEEP_MAX,
        },
      ],
    ]);
    expect(opens).not.toHaveBeenCalled();
  });

  it("the page is 1000 receipts, and their ids make one list", () => {
    expect(AGENT_RECEIPT_SWEEP_MAX).toBe(1000);
    const at = new Date("2026-12-09T00:00:00.000Z");
    const ids = Array.from(
      { length: AGENT_RECEIPT_SWEEP_MAX },
      () => AGENT_RECEIPT_PREFIX + newId(at),
    );
    expect(listCalls(ids)).toBe(1);
  });

  it("a storage fault of the step writes sweep.agent_receipts_stopped, counts 0, and says that rows stay", async () => {
    const events: { name: string }[] = [];
    const w = world({ observe: { sink: { write: (batch) => void events.push(...batch) } } });
    await receipts(w, await root(w), 1);
    w.clock.advance(91 * DAY);
    const findMany = w.storage.findMany.bind(w.storage);
    w.storage.findMany = ((model, where, options) =>
      model === "agentReceipt" && where.some((x) => x.field === "createdAt")
        ? Promise.reject(new Error("too many queries"))
        : findMany(model, where, options)) as StorageAdapter["findMany"];
    const result = await sweepExpired(w.config);
    w.storage.findMany = findMany;
    expect(result).toMatchObject({ agentReceipts: 0, agentReceiptsLeft: true, agentGrants: 1 });
    await w.config.observe.flush();
    expect(events.filter((e) => e.name === "sweep.agent_receipts_stopped")).toHaveLength(1);
    expect(await seqs(w)).toEqual([1]);
  });

  it("budget: while the calls that stay are below the calls of the step, it does not start and the result says so", async () => {
    const w = world();
    await receipts(w, await root(w), 1);
    w.clock.advance(91 * DAY);
    // After the read of the grant step, the counter answers 100 more: no call stays.
    let busy = false;
    const store = new Proxy(w.storage, {
      get(target, key, receiver) {
        if (key === "statementsSent")
          return () => (target.statementsSent?.() ?? 0) + (busy ? 100 : 0);
        if (key === "findMany")
          return (...args: Parameters<StorageAdapter["findMany"]>) => {
            const where = args[1] as { field: string }[];
            if (args[0] === "agentGrant" && where.some((x) => x.field === "expiresAt")) busy = true;
            return target.findMany(...args);
          };
        const value = Reflect.get(target, key, receiver) as unknown;
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
    const reads = vi.spyOn(w.storage, "findMany");
    expect(await sweepExpired({ ...w.config, storage: store })).toMatchObject({
      agentReceipts: 0,
      agentReceiptsLeft: true,
    });
    expect(
      reads.mock.calls.filter(
        ([model, where]) =>
          model === "agentReceipt" &&
          (where as { field: string }[]).some((x) => x.field === "createdAt"),
      ),
    ).toEqual([]);
    reads.mockRestore();
    expect(await seqs(w)).toEqual([1]);
    expect(await sweepExpired(w.config)).toMatchObject({
      agentReceipts: 1,
      agentReceiptsLeft: false,
    });
  });

  it("keys: SWEEP_KEYS holds agentReceipts and agentReceiptsLeft; the sweep event has a count and a flag", () => {
    expect(SWEEP_KEYS.agentReceipts).toBe(true);
    expect(SWEEP_KEYS.agentReceiptsLeft).toBe(true);
    expect(SWEEP_FLAG_KEYS).toHaveProperty("agentReceiptsLeft", true);
    expect(SWEEP_FLAG_KEYS).not.toHaveProperty("agentReceipts");
    expect(EVENTS.sweep.fields).toMatchObject({
      agentReceipts: { kind: "count" },
      agentReceiptsLeft: { kind: "flag" },
    });
  });
});
