import { describe, expect, it } from "vitest";
import { SWEEP_CALL_BUDGET, sweepExpired } from "../src/engine/sweep.js";
import { makeAuth } from "./helpers.js";

/**
 * The `calls` and `callBudget` of a sweep (2026-12-18). An app reads what one run cost. A
 * project read the budget as the cost of each run, so `calls` states the real count.
 */
describe("the calls of a sweep", () => {
  const MINUTE = 60_000;

  /** An auth on the memory adapter with `n` expired sessions and `n` expired codes. */
  async function withBacklog(n: number) {
    const auth = makeAuth();
    const { storage, clock } = auth;
    const now = clock.now();
    const past = new Date(now.getTime() - MINUTE);
    for (let i = 0; i < n; i++) {
      await storage.create("session", {
        id: `s${i}`,
        userId: "u1",
        tokenHash: `s-${i}`,
        expiresAt: past,
        lastSeenAt: past,
        ip: "1.1.1.1",
        userAgent: "ua",
        activeOrganizationId: null,
        freshAt: past,
        actorId: null,
        activeTeamId: null,
        proved: false,
        client: null,
        createdAt: past,
        updatedAt: past,
      });
      await storage.create("verification", {
        id: `v${i}`,
        purpose: "magic-link",
        identifier: `${i}@example.com`,
        valueHash: `hash-${i}`,
        expiresAt: past,
        consumedAt: null,
        data: null,
        createdAt: past,
        updatedAt: past,
        secretVersion: 1,
      });
    }
    return auth;
  }

  it("answers the count of the statements that the storage sent, and the budget", async () => {
    const { config, storage } = await withBacklog(0);
    const before = storage.statementsSent?.();
    const result = await sweepExpired(config);
    const after = storage.statementsSent?.();
    expect(typeof before).toBe("number");
    // The limiter sends its delete outside the storage counter, and the sweep adds that one call
    // (sweep.ts, `meter.add(1)`). Each other call is a statement of the storage.
    expect(typeof config.limiter.sweep).toBe("function");
    expect(result.calls).toBe((after as number) - (before as number) + 1);
    expect(result.callBudget).toBe(SWEEP_CALL_BUDGET);
    expect(result.calls).toBeGreaterThan(0);
    expect(result.calls).toBeLessThanOrEqual(result.callBudget);
  });

  it("sends the same calls for 1 expired session and code as for 500 of each", async () => {
    const one = await withBacklog(1);
    const many = await withBacklog(500);
    const a = await sweepExpired(one.config);
    const b = await sweepExpired(many.config);
    expect([a.sessions, a.verificationExpired]).toEqual([1, 1]);
    expect([b.sessions, b.verificationExpired]).toEqual([500, 500]);
    expect(b.calls).toBe(a.calls);
    expect(await many.storage.findMany("session", [])).toEqual([]);
  });

  it("answers the budget of the call", async () => {
    const { config } = await withBacklog(0);
    const result = await sweepExpired(config, { callBudget: 200 });
    expect(result.callBudget).toBe(200);
    expect(result.calls).toBeLessThanOrEqual(200);
  });
});
