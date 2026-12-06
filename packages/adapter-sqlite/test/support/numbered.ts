import type { DatabaseSync } from "node:sqlite";

/**
 * Adds each SQL text that `db` prepares to `texts`. The driver then runs as
 * before, so a suite over the handle records every text that it sends.
 */
export function recordTexts(db: DatabaseSync, texts: Set<string>): DatabaseSync {
  const prepare = db.prepare.bind(db);
  db.prepare = (sql) => {
    texts.add(sql);
    return prepare(sql);
  };
  return db;
}

/**
 * The faults of the numbered texts of a run. The drivers of node:sqlite and
 * better-sqlite3 find `?` and a digit in the text, also in a string, a comment,
 * or a quoted name, and then bind by name. So only the two texts of the limiter
 * may hold one. Each uses `?1` to `?N` with no gap, no zero, and no plain `?`.
 * The list is empty only when both texts ran.
 */
export function numberedFaults(texts: Iterable<string>): string[] {
  const faults: string[] = [];
  const seen: string[] = [];
  for (const sql of texts) {
    if (!/\?\d/.test(sql)) continue;
    const limiter = ["INSERT INTO ta_limit ", "DELETE FROM ta_limit "].find((s) =>
      sql.startsWith(s),
    );
    if (limiter === undefined) {
      faults.push(`not a text of the limiter: ${sql}`);
      continue;
    }
    seen.push(limiter);
    const found = [...sql.matchAll(/\?(\d*)/g)].map((m) => m[1] ?? "");
    const want = [...new Set(found)].sort();
    if (want.some((n, i) => n !== String(i + 1))) faults.push(`not ?1 to ?N: ${sql}`);
  }
  if (seen.sort().join() !== "DELETE FROM ta_limit ,INSERT INTO ta_limit ")
    faults.push(`the limiter texts of the run: ${seen.join() || "none"}`);
  return faults;
}
