import { describe, expect, it } from "vitest";
import { reserveUnits, spendUnits } from "../src/engine/agent-budget.js";
import { newId } from "../src/primitives/ids.js";
import { AGENT_CHILDREN_MAX, AGENT_GRANT_PREFIX, type AgentGrantRow } from "../src/schema.js";
import { createMemoryAdapter } from "../src/storage/memory.js";
import { type StorageAdapter, StorageError } from "../src/storage/port.js";
import { makeAuth } from "./helpers.js";

// Plan 14a Task 4: the budget of an agent grant. Review focus lines 4, 5, and 6
// and ruling R22 are case rows here.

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
 * Each update of a grant loses: before it, a rival spends 1 unit of the count
 * that the update read. `updates` counts the tries.
 */
function rivals() {
  const seen = { updates: 0 };
  const around = (base: StorageAdapter): Partial<StorageAdapter> => ({
    async update(_model, where) {
      seen.updates++;
      const id = where.find((t) => t.field === "id")?.value;
      const read = where.find((t) => t.field === "unitsLeft")?.value as number;
      await base.update("agentGrant", [{ field: "id", op: "eq", value: id }], {
        unitsLeft: read - 1,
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

  it("units never go up (review line 6): a failed child insert gives no unit back", async () => {
    const w = world((base) => ({
      async create(model, data) {
        if (model === "agentGrant")
          throw new StorageError("unique_violation", "agentGrant", ["path"]);
        return base.create(model, data);
      },
    }));
    const root = await seed(w, { unitsLeft: 100 });
    expect(await reserveUnits(w.storage, root, 30)).toMatchObject({ unitsLeft: 70, children: 1 });
    const at = w.clock.now();
    const childId = `${AGENT_GRANT_PREFIX}${newId(at)}`;
    await expect(
      w.storage.create("agentGrant", {
        ...root,
        id: childId,
        parentId: root.id,
        path: `${root.path}${childId}/`,
        depth: 2,
        unitsTotal: 30,
        unitsLeft: 30,
      }),
    ).rejects.toThrow(StorageError);
    const live = await w.mem.findMany("agentGrant", [
      { field: "rootId", op: "eq", value: root.id },
      { field: "endedAt", op: "eq", value: null },
    ]);
    const sum = live.reduce((s, r) => s + (r.unitsLeft ?? 0), 0);
    expect(sum).toBe(70);
    expect(sum).toBeLessThanOrEqual(100);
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

  it("busy: answers null after 20 lost tries, and counts no child", async () => {
    const { seen, around } = rivals();
    const w = world(around);
    const p = await seed(w, { unitsLeft: 1000 });
    expect(await reserveUnits(w.storage, p, 1)).toBeNull();
    expect(seen.updates).toBe(20);
    // The rivals spent 20 units; this reserve took none and counted no child.
    expect(await stored(w, p.id)).toMatchObject({ unitsLeft: 980, children: 0 });
  });

  it("answers null at once when a try loses and the row shows no change", async () => {
    const { seen, around } = noMatch();
    const w = world(around);
    const p = await seed(w, { unitsLeft: 100 });
    expect(await reserveUnits(w.storage, p, 1)).toBeNull();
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

  it("busy (R22): answers busy after 20 lost tries, and allows no use", async () => {
    const { seen, around } = rivals();
    const w = world(around);
    const row = await seed(w, { unitsLeft: 100 });
    expect(await spendUnits(w.config, row, 1)).toBe("busy");
    expect(seen.updates).toBe(20);
    // The rivals spent 20 units; this spend took none.
    expect(await stored(w, row.id)).toMatchObject({ unitsLeft: 80 });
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
