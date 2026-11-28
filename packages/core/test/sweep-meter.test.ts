import { describe, expect, it } from "vitest";
import { publicClientFields } from "../src/engine/oauth-clients.js";
import { sweepClients, sweepExpired } from "../src/engine/sweep.js";
import { createMemoryAdapter } from "../src/storage/memory.js";
import { meterOf } from "../src/storage/meter.js";
import type { StorageAdapter } from "../src/storage/port.js";
import { makeAuth } from "./helpers.js";

// Review N4 of the plan 14a fix wave: a storage counter that answers no finite number of 0 or
// more must not break the call meter of the sweep. The meter then adds the worst case of each
// step, as for an adapter with no counter, so the whole sweep stays inside its budget of 50.

const DAY = 86_400_000;
const NOW = new Date("2026-11-28T00:00:00.000Z");

/** A view of `base` whose counter answers `counter()`, and which counts each other call. */
function view(base: StorageAdapter, counter: () => unknown) {
  const count = { calls: 0 };
  const wrap = (s: StorageAdapter): StorageAdapter =>
    new Proxy(s, {
      get(target, key, receiver) {
        if (key === "statementsSent") return counter;
        const value = Reflect.get(target, key, receiver) as unknown;
        if (typeof value !== "function") return value;
        if (key === "rowsPerInsert") return value.bind(target);
        if (key === "transaction")
          return (fn: (tx: StorageAdapter) => Promise<unknown>) =>
            (value as (f: typeof fn) => Promise<unknown>).call(target, (tx) => fn(wrap(tx)));
        return (...args: unknown[]) => {
          count.calls++;
          return (value as (...a: unknown[]) => unknown).apply(target, args);
        };
      },
    }) as StorageAdapter;
  return { storage: wrap(base), count };
}

const COUNTERS: [string, () => unknown][] = [
  ["a promise", async () => 1],
  ["NaN", () => Number.NaN],
  ["a negative number", () => -1],
  ["Infinity", () => Number.POSITIVE_INFINITY],
];

describe("the call meter of the sweep with a counter that answers no count (review N4)", () => {
  for (const [name, counter] of COUNTERS)
    it(`${name}: the whole sweep of 30 idle clients stays inside its budget of 50 calls and ends`, async () => {
      const base = createMemoryAdapter();
      for (let i = 0; i < 30; i++)
        await base.create("oauthClient", {
          id: `c-${String(i).padStart(2, "0")}`,
          kind: "registered",
          name: null,
          redirectUris: ["https://client.example.com/cb"],
          lastSeenAt: new Date(NOW.getTime() - 91 * DAY),
          createdAt: NOW,
          updatedAt: NOW,
          ...publicClientFields(),
        });
      const { storage, count } = view(base, counter);
      const { config } = makeAuth({ storage, clock: { now: () => NOW } });
      const swept = await sweepExpired(config);
      expect(count.calls).toBeLessThanOrEqual(50);
      expect(swept.oauthClients).toBeGreaterThan(0);
      expect(swept.oauthClients).toBeLessThan(30);
    });
});

describe("a counter that falls (review R2-M3)", () => {
  it("a fall that stays at or above the start never lowers the count of the meter", () => {
    // The counter answers 5 at the start, then 10, then 8.
    const reads = [5, 10, 8];
    const { storage } = view(createMemoryAdapter(), () => reads.shift());
    const meter = meterOf(storage, 1);
    expect([meter.used, meter.used]).toEqual([6, 6]);
  });
});

describe("the reserve of an idle client (review N5)", () => {
  it("with no counter, a kept client counts its 3 calls, so 6 kept clients fit a limit of 20", async () => {
    const h = makeAuth();
    const now = h.clock.now();
    const user = await h.seedUser("kept@example.com");
    for (let i = 0; i < 10; i++) {
      const id = `c-${String(i).padStart(2, "0")}`;
      await h.storage.create("oauthClient", {
        id,
        kind: "registered",
        name: null,
        redirectUris: ["https://client.example.com/cb"],
        lastSeenAt: new Date(now.getTime() - 91 * DAY),
        createdAt: now,
        updatedAt: now,
        ...publicClientFields(),
      });
      await h.storage.create("oauthConsent", {
        id: `cs-${id}`,
        userId: user.id,
        clientId: id,
        scopes: ["openid"],
        delegateAt: null,
        createdAt: now,
        updatedAt: now,
      });
    }
    // A view with no counter: the meter adds the worst case of each step.
    const { storage, count } = view(h.storage, () => undefined);
    const n = await sweepClients(h.config, storage, now, meterOf(storage, 0), 20);
    const seen = (await h.storage.findMany("oauthClient", [])).filter(
      (c) => c.lastSeenAt?.getTime() === now.getTime(),
    );
    // The meter adds 1 + 6 * 3 = 19. Each consent read finds a row, so no token read goes:
    // 1 + 6 * 2 = 13 calls are sent.
    expect([n, seen.length, count.calls]).toEqual([0, 6, 13]);
  });
});
