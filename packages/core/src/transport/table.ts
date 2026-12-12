/**
 * The table of the hop report (plan q2 Task 3, ruling J8). It holds the key
 * of each hop that the report sent, so a hop with a known key sends nothing.
 * The set of hosts has no bound (a CIMD host comes from an agent), so the
 * table holds at most `max` keys. A key that is used moves to the newest
 * place; past `max`, the oldest key leaves, and a key that left is new again.
 * It imports nothing, so it loads on any runtime.
 */
export interface HopTable {
  /** True when `key` is not in the table. Each call puts `key` at the newest place. */
  firstSight(key: string): boolean;
  clear(): void;
  size(): number;
}

export function createHopTable(max: number): HopTable {
  // A Map keeps the order of insertion: the first key is the oldest.
  const keys = new Map<string, true>();
  return {
    firstSight(key) {
      const known = keys.delete(key);
      keys.set(key, true);
      if (keys.size > max) {
        const oldest = keys.keys().next();
        if (!oldest.done) keys.delete(oldest.value);
      }
      return !known;
    },
    clear: () => keys.clear(),
    size: () => keys.size,
  };
}
