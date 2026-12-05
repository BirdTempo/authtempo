import { DatabaseSync } from "node:sqlite";
import { nodeSqlite } from "@authtempo/adapter-sqlite/node";
import { expect, it } from "vitest";
import { betterAuthSchemaStorage } from "../../src/storage/index.js";
import { BETTER_AUTH_SQLITE } from "../fixtures.js";
import { eq } from "../mapping-cases.js";
import { sqliteCompatSuite } from "./suite.js";

/** Each SQL text that the handles of this file prepare. */
const texts = new Set<string>();

function recorded(): DatabaseSync {
  const db = new DatabaseSync(":memory:");
  const prepare = db.prepare.bind(db);
  db.prepare = (sql) => {
    texts.add(sql);
    return prepare(sql);
  };
  return db;
}

await sqliteCompatSuite("node", () => {
  const db = recorded();
  return {
    driver: nodeSqlite(db),
    exec: async (text) => {
      db.exec(text);
    },
    close: () => db.close(),
  };
});

// After the suite, so the set holds every text of the run. The driver binds by
// name when it finds `?` and a digit in a text (SqliteDriver.db of
// adapter-sqlite), also in a string or a name. A name of the app's tables is in
// these texts. So only the two texts of the limiter may hold one.
it("has numbered parameters in the two texts of its limiter only, and runs both", async () => {
  // 689 texts on 2026-12-04. A run of a few tests proves nothing.
  expect(texts.size).toBeGreaterThan(500);
  const db = recorded();
  try {
    const s = betterAuthSchemaStorage({ dialect: "sqlite", driver: nodeSqlite(db) });
    db.exec(BETTER_AUTH_SQLITE);
    await s.migrate();
    expect(await s.limiter.allow("k", { max: 1, seconds: 60 })).toBe(true);
    expect(await s.limiter.allow("k", { max: 1, seconds: 60 })).toBe(false);
    expect(await s.limiter.sweep?.(new Date(Date.now() + 120_000))).toBe(1);
  } finally {
    db.close();
  }
  const numbered = [...texts].filter((t) => /\?\d/.test(t)).sort();
  expect(numbered).toEqual([
    "DELETE FROM ta_limit WHERE expires_at <= ?1",
    expect.stringMatching(/^INSERT INTO ta_limit /),
  ]);
});

it("refuses a node:sqlite handle that reads integers as BigInt with config_mismatch", async () => {
  const db = new DatabaseSync(":memory:", { readBigInts: true });
  try {
    const s = betterAuthSchemaStorage({ dialect: "sqlite", driver: nodeSqlite(db) });
    await expect(s.storage.findOne("user", [eq("id", "x")])).rejects.toMatchObject({
      code: "config_mismatch",
    });
  } finally {
    db.close();
  }
});
