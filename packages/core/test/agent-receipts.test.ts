import { describe, expect, it } from "vitest";
import { RECEIPT_TRIES } from "../src/engine/agent-budget.js";
import {
  actorsOf,
  appendReceipt,
  insertReceipt,
  type ReceiptDraft,
} from "../src/engine/agent-receipts.js";
import { AGENT_RECEIPT_PREFIX } from "../src/schema.js";
import type { StorageAdapter } from "../src/storage/port.js";
import {
  ALLOW_WRITE,
  type Around,
  grantRow,
  RIVAL_DENY,
  receiptsOf,
  receiptWorld,
  seedChild,
  seedRoot,
} from "./agent-receipts-world.js";
import { makeAuth } from "./helpers.js";

// Plan 14b Task 4: the receipt of a deny or a trip (`appendReceipt`), the actor path
// (`actorsOf`, ruling P-R11), and the insert. A root G "planner" has a child C "coder".

const DENY_ENDED: ReceiptDraft = {
  tool: "export",
  effect: "write",
  source: "trusted",
  units: 0,
  detailsHash: null,
  summary: null,
  decision: "deny",
  reason: "grant_ended",
  approvalId: null,
};

/**
 * Before each of the first `times` transactions of the caller, a rival
 * `appendReceipt` takes the next number of the grant `id`. `seen.transactions`
 * counts the transactions of the caller.
 */
function rivalNumbers(times: number, id: () => string) {
  const seen = { transactions: 0 };
  const around: Around = (s) => ({
    async transaction<T>(fn: (tx: StorageAdapter) => Promise<T>): Promise<T> {
      seen.transactions++;
      if (seen.transactions <= times) {
        const rival = makeAuth({ storage: s }).config;
        const row = await s.findOne("agentGrant", [{ field: "id", op: "eq", value: id() }]);
        if (row) expect(await appendReceipt(rival, row, RIVAL_DENY)).toBe("written");
      }
      return s.transaction(fn);
    },
  });
  return { seen, around };
}

describe("appendReceipt (plan 14b Task 4)", () => {
  it("deny receipt: writes number 1 on an ended child, with units 0 and the reason", async () => {
    const w = receiptWorld();
    const g = await seedRoot(w);
    const c = await seedChild(w, g, {
      endedAt: w.clock.now(),
      endReason: "user",
      endedBy: "u_ada",
    });
    expect(await appendReceipt(w.config, c, DENY_ENDED)).toBe("written");
    expect(await grantRow(w, c.id)).toMatchObject({ seq: 1 });
    const receipts = await receiptsOf(w, c.id);
    expect(receipts).toHaveLength(1);
    expect(receipts[0]).toMatchObject({
      seq: 1,
      units: 0,
      decision: "deny",
      reason: "grant_ended",
      actors: ["planner", "coder"],
      rootId: g.id,
    });
    // The actors read goes before the transaction (P-R11). The update of seq alone, then the insert.
    expect(w.calls).toEqual([
      "findMany:agentGrant",
      "transaction",
      "tx.update:agentGrant",
      "tx.create:agentReceipt",
    ]);
  });

  it("gone: answers gone for a grant that a delete removed, and writes no row", async () => {
    const w = receiptWorld();
    const g = await seedRoot(w);
    await w.mem.delete("agentGrant", [{ field: "id", op: "eq", value: g.id }]);
    expect(await appendReceipt(w.config, g, DENY_ENDED)).toBe("gone");
    expect(await receiptsOf(w, g.id)).toEqual([]);
  });

  it("a lost try reads again and takes the next number", async () => {
    let id = "";
    const { seen, around } = rivalNumbers(1, () => id);
    const w = receiptWorld({}, around);
    const g = await seedRoot(w);
    id = g.id;
    expect(await appendReceipt(w.config, g, DENY_ENDED)).toBe("written");
    expect(seen.transactions).toBe(2);
    expect((await receiptsOf(w, g.id)).map((r) => [r.seq, r.tool])).toEqual([
      [1, "rival"],
      [2, "export"],
    ]);
  });

  it("busy: answers busy after RECEIPT_TRIES lost tries, and writes no row of its own", async () => {
    let id = "";
    const { seen, around } = rivalNumbers(Number.POSITIVE_INFINITY, () => id);
    const w = receiptWorld({}, around);
    const g = await seedRoot(w);
    id = g.id;
    expect(await appendReceipt(w.config, g, DENY_ENDED)).toBe("busy");
    expect(seen.transactions).toBe(RECEIPT_TRIES);
    const receipts = await receiptsOf(w, g.id);
    expect(receipts.map((r) => r.tool)).toEqual(Array(RECEIPT_TRIES).fill("rival"));
    expect(await grantRow(w, g.id)).toMatchObject({ seq: RECEIPT_TRIES });
  });
});

describe("actorsOf (plan 14b Task 4, ruling P-R11)", () => {
  it("actors: a child at depth 2 has the names from the root, in one read", async () => {
    const w = receiptWorld();
    const g = await seedRoot(w);
    const c = await seedChild(w, g);
    expect(await actorsOf(w.config, c)).toEqual(["planner", "coder"]);
    expect(w.calls).toEqual(["findMany:agentGrant"]);
  });

  it("a root has its own name, with no storage call", async () => {
    const w = receiptWorld();
    const g = await seedRoot(w);
    expect(await actorsOf(w.config, g)).toEqual(["planner"]);
    expect(w.calls).toEqual([]);
  });

  it("a child at depth 3 has the three names in path order", async () => {
    const w = receiptWorld();
    const g = await seedRoot(w);
    const c = await seedChild(w, g);
    const d = await seedChild(w, c, { agentName: "tester" });
    expect(await actorsOf(w.config, d)).toEqual(["planner", "coder", "tester"]);
    expect(w.calls).toEqual(["findMany:agentGrant"]);
  });
});

describe("insertReceipt (plan 14b Task 4)", () => {
  it("writes each field of the draft and of the grant, with an ar_ id and no approval", async () => {
    const w = receiptWorld();
    const g = await seedRoot(w);
    const now = w.clock.now();
    const row = await insertReceipt(w.mem, g, 7, ["planner"], ALLOW_WRITE, now);
    expect(row.id.startsWith(AGENT_RECEIPT_PREFIX)).toBe(true);
    expect(row).toEqual({
      id: row.id,
      grantId: g.id,
      seq: 7,
      rootId: g.rootId,
      userId: g.userId,
      clientId: g.clientId,
      actors: ["planner"],
      ...ALLOW_WRITE,
      approvalId: null,
      createdAt: now,
      updatedAt: now,
    });
    expect(await receiptsOf(w, g.id)).toEqual([row]);
  });
});
