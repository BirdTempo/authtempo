import type { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import { createSqliteLimiter } from "../src/index.js";
import { nodeSqlite } from "../src/node.js";
import { DRIVER_KINDS, openDriver } from "./support/drivers.js";

/**
 * A `node:sqlite` handle that records the arguments of `all`. It refuses what
 * `node:sqlite` refuses on Node 22.13 to 22.19, 23.4 to 23.11, and 24.0 to 24.6:
 * a value by position for a numbered parameter. Those versions bind a value by
 * position only to a plain `?` (measured on 22.13.0, 22.19.0, 23.4.0, 23.11.0,
 * 24.0.0, and 24.6.0 on 2026-12-04). So this test sees the fault on each Node.
 */
function oldNode() {
  const calls: { sql: string; args: unknown[] }[] = [];
  const db = {
    prepare: (sql: string) => ({
      all: (...args: unknown[]) => {
        const named =
          args.length === 1 &&
          typeof args[0] === "object" &&
          args[0] !== null &&
          !ArrayBuffer.isView(args[0]);
        if (/\?\d/.test(sql) && !named) throw new Error("column index out of range");
        if (!sql.includes("total_changes")) calls.push({ sql, args });
        return /RETURNING count/.test(sql) ? [{ count: 1 }] : [];
      },
    }),
    exec() {},
  };
  return { driver: nodeSqlite(db as unknown as DatabaseSync), calls };
}

describe("the values of a statement on an old node:sqlite", () => {
  it("binds numbered parameters by name, with 10 and more apart from 1", async () => {
    const { driver, calls } = oldNode();
    const values = Array.from({ length: 12 }, (_, i) => `v${i + 1}`);
    await driver.db
      .prepare("SELECT ?1, ?10, ?11, ?12, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?1")
      .bind(...values)
      .all();
    expect(calls.map((c) => c.args)).toEqual([
      [Object.fromEntries(values.map((v, i) => [`?${i + 1}`, v]))],
    ]);
  });

  it("binds plain parameters by position, and no parameter with no argument", async () => {
    const { driver, calls } = oldNode();
    const blob = new Uint8Array([7]);
    // A blob first: node:sqlite must not read it as an object of names.
    await driver.db.prepare("SELECT ?, ?, ?").bind(blob, null, 1).all();
    await driver.db.prepare("SELECT 1").all();
    expect(calls.map((c) => c.args)).toEqual([[blob, null, 1], []]);
  });

  it("runs both statements of the limiter, in and out of a batch", async () => {
    const { driver, calls } = oldNode();
    const limiter = createSqliteLimiter(driver, { now: () => new Date(5000) });
    expect(await limiter.allow("k", { max: 1, seconds: 60 })).toBe(true);
    // The port has an optional sweep. The list of calls below fails when it does not run.
    await limiter.sweep?.(new Date(9000));
    await driver.db.batch([driver.db.prepare("DELETE FROM t WHERE a = ?1").bind("x")]);
    expect(calls.map((c) => c.args)).toEqual([
      [{ "?1": expect.stringMatching(/^k/), "?2": 5000, "?3": 60_000 }],
      [{ "?1": 9000 }],
      [{ "?1": "x" }],
    ]);
  });
});

describe.each(DRIVER_KINDS)("the values of a numbered statement on %s", (kind) => {
  it("reads each value at its number", async () => {
    const d = openDriver(kind);
    try {
      const row = async (sql: string, values: unknown[]) =>
        (
          await d.driver.db
            .prepare(sql)
            .bind(...values)
            .all()
        ).results;
      // A number that repeats, and numbers out of order.
      expect(await row("SELECT ?2 AS a, ?1 AS b, ?2 AS c", ["x", "y"])).toEqual([
        { a: "y", b: "x", c: "y" },
      ]);
      // ?1 beside ?10, ?11, and ?12: each number is its own name.
      const twelve = Array.from({ length: 12 }, (_, i) => i + 1);
      expect(
        await row(
          "SELECT ?1 AS a, ?10 AS b, ?11 AS c, ?12 AS d, ?2+?3+?4+?5+?6+?7+?8+?9 AS e",
          twelve,
        ),
      ).toEqual([{ a: 1, b: 10, c: 11, d: 12, e: 44 }]);
      // A null, a date in milliseconds, a fraction, and a blob.
      const [got] = await row("SELECT ?1 AS a, ?2 AS b, ?3 AS c, hex(?4) AS d", [
        null,
        1_796_347_980_795,
        1.5,
        new Uint8Array([1, 255]),
      ]);
      expect(got).toEqual({ a: null, b: 1_796_347_980_795, c: 1.5, d: "01FF" });
      expect(await row("SELECT typeof(?1) AS a", [42n])).toEqual([{ a: "integer" }]);
    } finally {
      d.close();
    }
  });
});
