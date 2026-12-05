import type { DatabaseSync, SQLInputValue } from "node:sqlite";
import type { SqliteDriver } from "./adapter.js";
import { NUMBERED, syncDriver } from "./sync.js";

/**
 * A SqliteDriver over a `node:sqlite` database that the app opened (Node
 * 22.13 or newer). Open it without `readBigInts`: the adapter refuses it.
 */
export function nodeSqlite(db: DatabaseSync): SqliteDriver {
  return syncDriver({
    name: "node:sqlite",
    all: (sql, values) => {
      const st = db.prepare(sql);
      // Node 22.13 to 22.19, 23.4 to 23.11, and 24.0 to 24.6 refuse a value by
      // position for `?NNN` ("column index out of range"). Each Node takes an object
      // with the names `?1`, `?2`, ... (22.13.0 to 26.10.0, 15 versions read 2026-12-04).
      // A plain `?` has no name, so its values stay by position.
      return NUMBERED.test(sql)
        ? st.all(Object.fromEntries(values.map((v, i) => [`?${i + 1}`, v as SQLInputValue])))
        : st.all(...(values as SQLInputValue[]));
    },
    exec: (script) => db.exec(script),
  });
}
