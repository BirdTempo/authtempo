import { describe, expect, it } from "vitest";
import {
  BUDGET_TRIES,
  RESERVE_TRIES,
  reserveUnits,
  spendUnits,
} from "../src/engine/agent-budget.js";
import { newId } from "../src/primitives/ids.js";
import { AGENT_CHILDREN_MAX, AGENT_GRANT_PREFIX, type AgentGrantRow } from "../src/schema.js";
import { createMemoryAdapter } from "../src/storage/memory.js";
import type { StorageAdapter } from "../src/storage/port.js";
import { makeAuth } from "./helpers.js";

// Plan 14a Task 4: the budget of an agent grant. Review focus lines 4 and 5
// and ruling R22 are case rows here. Line 6 needs the child insert of the
// delegation, so Task 5 owns its row.

const TOP = 2_147_483_647;

/**
 * One memory store behind two layers. `around` can replace port calls, and the
 * outer layer logs each port call by its name in `calls`. A test seeds and
 * reads through `mem`, so those calls are not in the log.
 */
function world(around?: (base: StorageAdapter) => Partial<StorageAdapter>) {
  const mem = createMemoryAdapter();
  const inner: StorageAdapter = around ? { ...mem, ...around(mem) } : mem;
  const calls: string[] = [];
  const storage = new Proxy(inner, {
    get(target, key, receiver) {
      const value = Reflect.get(target, key, receiver);
      if (typeof value !== "function") return value;
      return (...args: unknown[]) => {
        calls.push(String(key));
        return value.apply(target, args);
      };
    },
  });
  const { config, clock } = makeAuth({ storage });
  calls.length = 0;
  return { mem, storage, config, clock, calls };
}
type World = ReturnType<typeof world>;

/** A root grant of one hour, live, with no budget and no child, as the delegation writes it. */
function seed(w: World, over: Partial<AgentGrantRow> = {}): Promise<AgentGrantRow> {
  const at = w.clock.now();
  const id = `${AGENT_GRANT_PREFIX}${newId(at)}`;
  return w.mem.create("agentGrant", {
    id,
    rootId: id,
    parentId: null,
    path: `${id}/`,
    depth: 1,
    userId: "u_ada",
    clientId: "c_app",
    rootClientId: "c_app",
    agentName: "sorter",
    purpose: "sort mail",
    scopes: ["mcp:read"],
    resource: "https://mcp.example.com",
    expiresAt: new Date(at.getTime() + 3_600_000),
    endedAt: null,
    endReason: null,
    endedBy: null,
    dpopJkt: null,
    unitsTotal: over.unitsLeft ?? null,
    unitsLeft: null,
    perMinute: null,
    children: 0,
    seq: 0,
    taintedAt: null,
    taintedBy: null,
    createdAt: at,
    updatedAt: at,
    ...over,
  });
}

async function stored(w: World, id: string): Promise<AgentGrantRow | null> {
  return w.mem.findOne("agentGrant", [{ field: "id", op: "eq", value: id }]);
}

/** Each update starts after the update before it ends, so a second write reads the first. */
function serial(base: StorageAdapter): Partial<StorageAdapter> {
  let last: Promise<unknown> = Promise.resolve();
  return {
    update(model, where, data) {
      const run = last.then(() => base.update(model, where, data));
      last = run.catch(() => {});
      return run;
    },
  };
}

/** An end of the grant by the user, written after the caller read the row. */
function endNow(w: World, id: string) {
  return w.mem.update("agentGrant", [{ field: "id", op: "eq", value: id }], {
    endedAt: w.clock.now(),
    endReason: "user",
    endedBy: "u_ada",
  });
}

/**
 * Each update of a grant loses: before it, a rival spends 1 unit of each
 * grant in the store. The rival reads the store, not the `where` of the
 * update. `updates` counts the tries.
 */
function rivals() {
  const seen = { updates: 0 };
  const around = (base: StorageAdapter): Partial<StorageAdapter> => ({
    async update() {
      seen.updates++;
      for (const row of await base.findMany("agentGrant", []))
        await base.update("agentGrant", [{ field: "id", op: "eq", value: row.id }], {
          unitsLeft: (row.unitsLeft ?? 0) - 1,
        });
      return 0;
    },
  });
  return { seen, around };
}

/** Each update of a grant writes no row, and nothing else changes the row. */
function noMatch() {
  const seen = { updates: 0 };
  const around = (): Partial<StorageAdapter> => ({
    async update() {
      seen.updates++;
      return 0;
    },
  });
  return { seen, around };
}

/**
 * Before the first update, a rival runs a real `spendUnits` of `units` on the
 * one grant of the store. The rival reads the store, not the `where` of the
 * update. Then the update runs with its own `where`. `seen.answer` is the
 * answer of the rival spend.
 */
function spendFirst(units: number) {
  const seen: { answer: string | null } = { answer: null };
  const around = (base: StorageAdapter): Partial<StorageAdapter> => {
    const rival = makeAuth({ storage: base }).config;
    let done = false;
    return {
      async update(model, where, data) {
        if (!done) {
          done = true;
          const [row] = await base.findMany("agentGrant", []);
          if (row) seen.answer = await spendUnits(rival, row, units);
        }
        return base.update(model, where, data);
      },
    };
  };
  return { seen, around };
}

describe("reserveUnits (plan 14a Task 4)", () => {
  it("reserve: takes 30 of 100 and counts the child in one update", async () => {
    const w = world();
    const p = await seed(w, { unitsLeft: 100 });
    const row = await reserveUnits(w.storage, p, 30);
    expect(row).toMatchObject({ id: p.id, unitsLeft: 70, children: 1 });
    expect(w.calls).toEqual(["update"]);
    expect(await stored(w, p.id)).toMatchObject({ unitsLeft: 70, children: 1, unitsTotal: 100 });
  });

  it("no budget: counts the child and keeps unitsLeft null", async () => {
    const w = world();
    const p = await seed(w);
    expect(await reserveUnits(w.storage, p, null)).toMatchObject({ unitsLeft: null, children: 1 });
    expect(await stored(w, p.id)).toMatchObject({ unitsLeft: null, children: 1 });
  });

  it("a budget below no budget: takes no unit from a parent with none", async () => {
    const w = world();
    const p = await seed(w);
    expect(await reserveUnits(w.storage, p, 5)).toMatchObject({ unitsLeft: null, children: 1 });
    expect(await stored(w, p.id)).toMatchObject({ unitsLeft: null, children: 1 });
  });

  it("required (review line 5): refuses a child with no budget below a parent with one", async () => {
    const w = world();
    const p = await seed(w, { unitsLeft: 100 });
    expect(await reserveUnits(w.storage, p, null)).toBeNull();
    expect(w.calls).toEqual([]);
    expect(await stored(w, p.id)).toMatchObject({ unitsLeft: 100, children: 0 });
  });

  it("over: refuses 11 units of 10", async () => {
    const w = world();
    const p = await seed(w, { unitsLeft: 10 });
    expect(await reserveUnits(w.storage, p, 11)).toBeNull();
    expect(w.calls).toEqual([]);
    expect(await stored(w, p.id)).toMatchObject({ unitsLeft: 10, children: 0 });
  });

  it("child 21 (review line 5): refuses a child past AGENT_CHILDREN_MAX, and no unit moves", async () => {
    const w = world();
    const p = await seed(w, { unitsLeft: 100, children: AGENT_CHILDREN_MAX });
    expect(AGENT_CHILDREN_MAX).toBe(20);
    expect(await reserveUnits(w.storage, p, 1)).toBeNull();
    expect(w.calls).toEqual([]);
    expect(await stored(w, p.id)).toMatchObject({ unitsLeft: 100, children: 20 });
  });

  it("child 21 in a race: two reserves at children 19 leave one row and 20 children", async () => {
    const w = world(serial);
    const p = await seed(w, { children: AGENT_CHILDREN_MAX - 1 });
    const answers = await Promise.all([
      reserveUnits(w.storage, p, null),
      reserveUnits(w.storage, p, null),
    ]);
    expect(answers.filter((a) => a !== null)).toHaveLength(1);
    expect(answers.filter((a) => a === null)).toHaveLength(1);
    expect(await stored(w, p.id)).toMatchObject({ children: 20 });
  });

  it("ended: refuses a parent whose row shows the end", async () => {
    const w = world();
    const p = await seed(w, { unitsLeft: 100, endedAt: new Date("2026-01-01T00:00:00.000Z") });
    expect(await reserveUnits(w.storage, p, 1)).toBeNull();
    expect(await stored(w, p.id)).toMatchObject({ unitsLeft: 100, children: 0 });
  });

  it("ended: refuses a parent that ends after the caller read it", async () => {
    const w = world();
    const p = await seed(w, { unitsLeft: 100 });
    await endNow(w, p.id);
    expect(await reserveUnits(w.storage, p, 1)).toBeNull();
    expect(await stored(w, p.id)).toMatchObject({ unitsLeft: 100, children: 0 });
  });

  it("gone: refuses a parent that a delete removed after the caller read it", async () => {
    const w = world();
    const p = await seed(w, { unitsLeft: 100 });
    await w.mem.delete("agentGrant", [{ field: "id", op: "eq", value: p.id }]);
    expect(await reserveUnits(w.storage, p, 1)).toBeNull();
    expect(w.calls).toEqual(["update", "findOne"]);
  });

  it("two reserves: of 60 each from 100, one gets a row and one gets null", async () => {
    const w = world(serial);
    const p = await seed(w, { unitsLeft: 100 });
    const answers = await Promise.all([
      reserveUnits(w.storage, p, 60),
      reserveUnits(w.storage, p, 60),
    ]);
    expect(answers.filter((a) => a !== null)).toHaveLength(1);
    expect(answers.filter((a) => a === null)).toHaveLength(1);
    expect(await stored(w, p.id)).toMatchObject({ unitsLeft: 40, children: 1 });
  });

  it("a spend between the read and the update: a reserve of 60 from 100 after a spend of 50 writes nothing", async () => {
    const { seen, around } = spendFirst(50);
    const w = world(around);
    const p = await seed(w, { unitsLeft: 100 });
    const got = await reserveUnits(w.storage, p, 60);
    expect(seen.answer).toBe("spent");
    // 50 units went to the use. A write of 40 would give out 110 units of 100.
    expect((await stored(w, p.id))?.unitsLeft).toBe(50);
    expect(await stored(w, p.id)).toMatchObject({ children: 0 });
    expect(got).toBeNull();
  });

  it("writes only its own row, also beside a grant with the same counts", async () => {
    const w = world();
    const p = await seed(w, { unitsLeft: 100 });
    const other = await seed(w, { unitsLeft: 100 });
    const got = await reserveUnits(w.storage, p, 30);
    expect(await stored(w, other.id)).toMatchObject({ unitsLeft: 100, children: 0 });
    expect(got).toMatchObject({ unitsLeft: 70, children: 1 });
  });

  it("refuses units of 0, below 0, a fraction, NaN, Infinity, and past the top, with no write", async () => {
    const w = world();
    const p = await seed(w, { unitsLeft: 100 });
    for (const units of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, TOP + 1])
      expect(await reserveUnits(w.storage, p, units), String(units)).toBeNull();
    expect(w.calls).toEqual([]);
    expect(await stored(w, p.id)).toMatchObject({ unitsLeft: 100, children: 0 });
  });

  it("takes the top count of units", async () => {
    const w = world();
    const p = await seed(w, { unitsLeft: TOP });
    expect(await reserveUnits(w.storage, p, TOP)).toMatchObject({ unitsLeft: 0, children: 1 });
  });

  it("busy: answers busy after RESERVE_TRIES lost tries, and counts no child", async () => {
    const { seen, around } = rivals();
    const w = world(around);
    const p = await seed(w, { unitsLeft: 1000 });
    expect(await reserveUnits(w.storage, p, 1)).toBe("busy");
    // Ruling T5-R1: the reserve has its own count, 9 since ruling T15-R6 (plan 14a: each
    // subrequest counts, a key rotation with its races, a subject race, and a fetch too); the
    // spend has BUDGET_TRIES (R22).
    expect(RESERVE_TRIES).toBe(9);
    expect(seen.updates).toBe(RESERVE_TRIES);
    // The rivals spent one unit for each lost try; this reserve took none and counted no child.
    expect(await stored(w, p.id)).toMatchObject({ unitsLeft: 1000 - RESERVE_TRIES, children: 0 });
  });

  it("answers busy at once when a try loses and the row shows no change", async () => {
    const { seen, around } = noMatch();
    const w = world(around);
    const p = await seed(w, { unitsLeft: 100 });
    expect(await reserveUnits(w.storage, p, 1)).toBe("busy");
    expect(seen.updates).toBe(1);
  });
});

describe("spendUnits (plan 14a Task 4)", () => {
  it("spend: spends 2 of 5", async () => {
    const w = world();
    const row = await seed(w, { unitsLeft: 5 });
    expect(await spendUnits(w.config, row, 2)).toBe("spent");
    expect(w.calls).toEqual(["update"]);
    expect(await stored(w, row.id)).toMatchObject({ unitsLeft: 3 });
  });

  it("exhaust: refuses 2 of 1 with no write", async () => {
    const w = world();
    const row = await seed(w, { unitsLeft: 1 });
    expect(await spendUnits(w.config, row, 2)).toBe("exhausted");
    expect(w.calls).toEqual([]);
    expect(await stored(w, row.id)).toMatchObject({ unitsLeft: 1 });
  });

  it("zero: spends 0 units with no storage call", async () => {
    const w = world();
    const row = await seed(w, { unitsLeft: 1 });
    expect(await spendUnits(w.config, row, 0)).toBe("spent");
    expect(w.calls).toEqual([]);
    expect(await stored(w, row.id)).toMatchObject({ unitsLeft: 1 });
  });

  it("unbudgeted: spends on a grant with no budget with no storage call", async () => {
    const w = world();
    const row = await seed(w);
    expect(await spendUnits(w.config, row, 1)).toBe("spent");
    expect(w.calls).toEqual([]);
  });

  it("ended: answers ended for a row that shows the end", async () => {
    const w = world();
    const row = await seed(w, { unitsLeft: 5, endedAt: new Date("2026-01-01T00:00:00.000Z") });
    expect(await spendUnits(w.config, row, 1)).toBe("ended");
    expect(w.calls).toEqual([]);
    expect(await stored(w, row.id)).toMatchObject({ unitsLeft: 5 });
  });

  it("ended: answers ended for a grant that ends after the caller read it", async () => {
    const w = world();
    const row = await seed(w, { unitsLeft: 5 });
    await endNow(w, row.id);
    expect(await spendUnits(w.config, row, 1)).toBe("ended");
    expect(await stored(w, row.id)).toMatchObject({ unitsLeft: 5 });
  });

  it("expired: answers ended for a grant past its expiresAt", async () => {
    const w = world();
    const row = await seed(w, { unitsLeft: 5 });
    w.clock.advance(3_600_000);
    expect(await spendUnits(w.config, row, 1)).toBe("ended");
    expect(await stored(w, row.id)).toMatchObject({ unitsLeft: 5 });
  });

  it("ended first (T4-R1): an ended grant with no budget answers ended with no storage call", async () => {
    const w = world();
    const row = await seed(w, { endedAt: new Date("2026-01-01T00:00:00.000Z") });
    expect(await spendUnits(w.config, row, 1)).toBe("ended");
    expect(w.calls).toEqual([]);
  });

  it("ended first (T4-R1): an ended grant answers ended to 0 units with no storage call", async () => {
    const w = world();
    const row = await seed(w, { unitsLeft: 5, endedAt: new Date("2026-01-01T00:00:00.000Z") });
    expect(await spendUnits(w.config, row, 0)).toBe("ended");
    expect(w.calls).toEqual([]);
  });

  it("ended first (T4-R1): an expired grant answers ended to 0 units with no storage call", async () => {
    const w = world();
    const row = await seed(w, { unitsLeft: 5 });
    w.clock.advance(3_600_000);
    expect(await spendUnits(w.config, row, 0)).toBe("ended");
    expect(w.calls).toEqual([]);
  });

  it("writes only its own row, also beside a grant with the same count", async () => {
    const w = world();
    const row = await seed(w, { unitsLeft: 5 });
    const other = await seed(w, { unitsLeft: 5 });
    const got = await spendUnits(w.config, row, 2);
    expect(await stored(w, other.id)).toMatchObject({ unitsLeft: 5 });
    expect(got).toBe("spent");
    expect(await stored(w, row.id)).toMatchObject({ unitsLeft: 3 });
  });

  it("gone: answers ended for a row that a delete removed after the caller read it", async () => {
    const w = world();
    const row = await seed(w, { unitsLeft: 5 });
    await w.mem.delete("agentGrant", [{ field: "id", op: "eq", value: row.id }]);
    expect(await spendUnits(w.config, row, 1)).toBe("ended");
    expect(w.calls).toEqual(["update", "findOne"]);
  });

  it("one unit, two uses (review line 4): one spends, one is exhausted, and the count is 0", async () => {
    const w = world(serial);
    const row = await seed(w, { unitsLeft: 1 });
    const answers = await Promise.all([spendUnits(w.config, row, 1), spendUnits(w.config, row, 1)]);
    expect([...answers].sort()).toEqual(["exhausted", "spent"]);
    expect(await stored(w, row.id)).toMatchObject({ unitsLeft: 0 });
  });

  it("busy (R22): answers busy after BUDGET_TRIES lost tries, and allows no use", async () => {
    const { seen, around } = rivals();
    const w = world(around);
    const row = await seed(w, { unitsLeft: 100 });
    expect(await spendUnits(w.config, row, 1)).toBe("busy");
    // Rulings T9-R2 and T15-R2: 18 tries keep the worst use route call at 49 subrequests on D1.
    expect(BUDGET_TRIES).toBe(18);
    expect(seen.updates).toBe(BUDGET_TRIES);
    // The rivals spent one unit for each lost try; this spend took none.
    expect(await stored(w, row.id)).toMatchObject({ unitsLeft: 100 - BUDGET_TRIES });
  });

  it("answers busy at once when a try loses and the row shows no change", async () => {
    const { seen, around } = noMatch();
    const w = world(around);
    const row = await seed(w, { unitsLeft: 5 });
    expect(await spendUnits(w.config, row, 1)).toBe("busy");
    expect(seen.updates).toBe(1);
  });

  it("throws for units below 0, a fraction, NaN, Infinity, a text, and past the top, with no write", async () => {
    const w = world();
    const row = await seed(w, { unitsLeft: 5 });
    for (const units of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, "1", TOP + 1])
      await expect(spendUnits(w.config, row, units as number), String(units)).rejects.toThrow(
        RangeError,
      );
    expect(w.calls).toEqual([]);
    expect(await stored(w, row.id)).toMatchObject({ unitsLeft: 5 });
  });

  it("spends the top count of units", async () => {
    const w = world();
    const row = await seed(w, { unitsLeft: TOP });
    expect(await spendUnits(w.config, row, TOP)).toBe("spent");
    expect(await stored(w, row.id)).toMatchObject({ unitsLeft: 0 });
  });
});
