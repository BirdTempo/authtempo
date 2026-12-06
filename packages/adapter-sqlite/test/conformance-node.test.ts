import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import { nodeSqlite } from "../src/node.js";
import { numberedFaults, recordTexts } from "./support/numbered.js";
import { runSqliteSuites } from "./support/suite.js";

const texts = new Set<string>();

// A new `:memory:` database for each test.
runSqliteSuites("node:sqlite", async () => {
  const db = recordTexts(new DatabaseSync(":memory:"), texts);
  return { driver: nodeSqlite(db), close: () => db.close() };
});

// After the suites, so the set holds every text of the run. The compat package
// has the same test over its own tables (test/sqlite/mapping-node.test.ts).
describe("the numbered parameters of the SQL of core on SQLite", () => {
  it("are in the two texts of the limiter only", () => {
    // 717 texts on 2026-12-04. A run of a few tests proves nothing.
    expect(texts.size).toBeGreaterThan(500);
    expect(numberedFaults(texts)).toEqual([]);
  });

  it("gives a fault for each text that the drivers cannot bind", () => {
    const ok = [
      "INSERT INTO ta_limit (a, b) VALUES (?1, ?2 + ?1)",
      "DELETE FROM ta_limit WHERE a <= ?1",
    ];
    expect(numberedFaults(ok)).toEqual([]);
    const fault = (sql: string) => numberedFaults([...ok, sql]);
    for (const sql of [
      "SELECT a FROM t WHERE b = 'x?1' AND c = ?",
      "SELECT a /* ?1 */ FROM t",
      'SELECT "a?1" FROM t',
      "SELECT ?1",
    ])
      expect(fault(sql)).toEqual([`not a text of the limiter: ${sql}`]);
    for (const values of ["(?1, ?)", "(?1, ?3)", "(?01, ?2)", "(?2)"]) {
      const sql = `INSERT INTO ta_limit VALUES ${values}`;
      expect(numberedFaults([ok[1] ?? "", sql])).toEqual([`not ?1 to ?N: ${sql}`]);
    }
    expect(numberedFaults([])).toEqual(["the limiter texts of the run: none"]);
  });
});
