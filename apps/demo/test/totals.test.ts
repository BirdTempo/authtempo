import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { DEMO_LIMITS } from "../src/facts.js";
import type { Gate } from "../src/gate.js";
import { refusedText } from "../src/pages/refused.js";
import { call, LONG_TEST_MS, newSandbox, rowsIn } from "./helpers.js";

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const VIEW = { accept: "text/html" };

describe("the daily total of the gate", () => {
  it(
    "admits sandboxesPerDay in one UTC day, then refuses until 00:00 UTC",
    async () => {
      // A gate of this test only. Each call gives its own time, so the test
      // spends a day as real visitors can: 500 an hour, below the hourly total.
      const gate = env.GATE.get(env.GATE.idFromName("totals"));
      const start = (Math.floor(Date.now() / DAY) + 1) * DAY;
      const seen = await runInDurableObject(gate, async (instance: Gate, state) => {
        let ok = 0;
        for (let i = 0; i < DEMO_LIMITS.sandboxesPerDay; i++) {
          const at = start + Math.floor(i / 500) * (HOUR + 1);
          if ((await instance.admit(`visitor ${i}`, at)).ok) ok += 1;
        }
        const late = start + DAY - 1;
        const over = await instance.admit("one more", late);
        const tables = state.storage.sql.exec("SELECT * FROM admit_day").toArray();
        const next = await instance.admit("one more", start + DAY);
        const after = state.storage.sql.exec("SELECT * FROM admit_day").toArray();
        return { ok, over, tables, next, after };
      });
      expect(DEMO_LIMITS.sandboxesPerDay).toBe(3000);
      expect(seen.ok).toBe(3000);
      expect(seen.over).toEqual({ ok: false, limit: "sandboxesPerDay", retryAt: start + DAY });
      // The row holds a day and a number, so it says nothing of a visitor.
      expect(seen.tables).toEqual([{ day: start / DAY, n: 3000 }]);
      expect(seen.next).toEqual({ ok: true });
      expect(seen.after).toEqual([{ day: start / DAY + 1, n: 1 }]);
    },
    LONG_TEST_MS,
  );

  it("counts an admitted visit only", async () => {
    const gate = env.GATE.get(env.GATE.idFromName("totals of one visitor"));
    const n = await runInDurableObject(gate, async (instance: Gate, state) => {
      for (let i = 0; i < DEMO_LIMITS.sandboxesPerIp + 3; i++)
        await instance.admit("one visitor", Date.now());
      return state.storage.sql.exec("SELECT sum(n) AS n FROM admit_day").one().n;
    });
    expect(n).toBe(DEMO_LIMITS.sandboxesPerIp);
  });

  it("explains the refusal on a page", () => {
    expect(refusedText("sandboxesPerDay", Date.UTC(2027, 0, 2)).lines).toEqual([
      "All visitors made 3000 sandboxes today. That is the limit sandboxesPerDay.",
      "Try again after 00:00 UTC.",
    ]);
  });
});

describe("the request count of a sandbox", () => {
  it(
    "answers requestsPerSandbox requests, then 429 until the reset, and still starts again",
    async () => {
      const jar = await newSandbox();
      const cookies = new Map(jar.cookies);
      expect(DEMO_LIMITS.requestsPerSandbox).toBe(2000);
      // Each 500 requests come from a new address, below the limit of one minute.
      const statuses = new Map<number, number>();
      for (let i = 0; i < DEMO_LIMITS.requestsPerSandbox; i++) {
        const visitor = { cookies, ip: `198.51.100.${100 + Math.floor(i / 500)}` };
        const { status } = await call(visitor, "GET", "/whoami");
        statuses.set(status, (statuses.get(status) ?? 0) + 1);
      }
      expect(Object.fromEntries(statuses)).toEqual({ 401: 2000 });

      const over = await call(jar, "GET", "/whoami");
      expect(over.status).toBe(429);
      expect(await over.json()).toEqual({ error: "demo_limit", limit: "requestsPerSandbox" });
      const [meta] = await rowsIn(jar, "SELECT value FROM demo_meta WHERE key = 'reset_at'");
      const left = Math.ceil((Number(meta?.value) - Date.now()) / 1000);
      expect(Math.abs(Number(over.headers.get("retry-after")) - left)).toBeLessThanOrEqual(2);

      const view = await call(jar, "GET", "/", undefined, VIEW);
      expect(view.status).toBe(429);
      expect(view.headers.get("content-type")).toBe("text/html; charset=utf-8");
      expect(await view.text()).toContain(
        "This sandbox answered 2000 requests. That is the limit requestsPerSandbox.",
      );

      // The Worker answers /reset itself, so a visitor is not locked in for the hour.
      expect((await call(jar, "POST", "/reset")).status).toBe(303);
      expect((await call(jar, "GET", "/")).status).toBe(303);
      expect((await call(jar, "GET", "/")).status).toBe(200);
    },
    LONG_TEST_MS,
  );
});
