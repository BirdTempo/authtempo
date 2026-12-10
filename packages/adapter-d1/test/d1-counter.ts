/**
 * A view of a D1 binding that counts each statement that reaches it, as D1
 * counts its queries (final review M-T2 of plan 14a: one helper in place of
 * copies). A prepared statement counts at `run`, `all`, `first`, and `raw`.
 * A batch counts each of its statements. An `exec` counts each statement of
 * its text, split at `;`. The call that would pass `cap` throws the error
 * of D1 Free, and counts nothing. `sql` keeps the text of each statement.
 */
const RAW = Symbol("raw");

export interface D1Count {
  queries: number;
  sql: string[];
  /**
   * The rows that D1 read for each `run` and `all` that returned, with its SQL (plan 14b Task 12,
   * review M8): a pin of a page reads the statement that the step sent, not a copy of its SQL.
   */
  reads: Read[];
}

/**
 * One `run` or `all` that returned (plan 14c Task 12): its SQL, the rows that D1 read and wrote
 * (`meta`), the wall time of the call in milliseconds (the workerd clock counts whole
 * milliseconds, and moves at I/O only), and its bound values, for the statement size and a
 * query plan.
 */
export interface Read {
  sql: string;
  rows: number;
  written: number;
  ms: number;
  values: unknown[];
}

export function countingD1(db: D1Database, cap = 50): { db: D1Database; count: D1Count } {
  const count: D1Count = { queries: 0, sql: [], reads: [] };
  const tick = (sql: string[]) => {
    if (count.queries + sql.length > cap)
      throw new Error("Too many API requests by single worker invocation.");
    count.queries += sql.length;
    count.sql.push(...sql);
  };
  const wrap = (s: D1PreparedStatement, sql: string, values: unknown[] = []): D1PreparedStatement =>
    new Proxy(s, {
      get(target, key) {
        if (key === RAW) return target;
        if (key === "bind")
          return (...next: unknown[]) => wrap(target.bind(...next), sql, [...values, ...next]);
        if (key === "run" || key === "all" || key === "first" || key === "raw")
          return (...args: unknown[]) => {
            tick([sql]);
            const started = performance.now();
            const out = (target[key] as (...a: unknown[]) => unknown).apply(target, args);
            if (key !== "run" && key !== "all") return out;
            return (out as Promise<{ meta?: { rows_read?: number; rows_written?: number } }>).then(
              (r) => {
                count.reads.push({
                  sql,
                  rows: r.meta?.rows_read ?? 0,
                  written: r.meta?.rows_written ?? 0,
                  ms: performance.now() - started,
                  values,
                });
                return r;
              },
            );
          };
        const value = Reflect.get(target, key);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
  const counted = new Proxy(db, {
    get(target, key) {
      if (key === "prepare") return (sql: string) => wrap(target.prepare(sql), sql);
      if (key === "batch")
        return (statements: D1PreparedStatement[]) => {
          tick(statements.map(() => "(batch)"));
          return target.batch(
            statements.map((s) => (s as unknown as Record<symbol, D1PreparedStatement>)[RAW] ?? s),
          );
        };
      if (key === "exec")
        return (text: string) => {
          tick(
            text
              .split(";")
              .map((s) => s.trim())
              .filter((s) => s.length > 0),
          );
          return target.exec(text);
        };
      const value = Reflect.get(target, key);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  return { db: counted as D1Database, count };
}
