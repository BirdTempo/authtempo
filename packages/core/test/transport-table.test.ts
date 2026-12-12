import { describe, expect, it } from "vitest";
import { createHopTable } from "../src/transport/table.js";

// The table of the hop report (plan q2 Task 3 row 12, ruling J8). It holds the
// keys of the hops that the report sent, at most `max`, and the oldest key leaves first.
describe("createHopTable", () => {
  it("answers true for a new key and false for a known key", () => {
    const table = createHopTable(4);
    expect(table.firstSight("a")).toBe(true);
    expect(table.firstSight("a")).toBe(false);
    expect(table.firstSight("b")).toBe(true);
    expect(table.size()).toBe(2);
  });

  it("holds 1024 keys: the oldest key leaves, and a key that left is new again (row 12)", () => {
    const table = createHopTable(1024);
    const sizes: number[] = [];
    for (let k = 1; k <= 1025; k++) {
      expect(table.firstSight(`key ${k}`)).toBe(true);
      if (k >= 1024) sizes.push(table.size());
    }
    expect(table.firstSight("key 1")).toBe(true);
    sizes.push(table.size());
    expect(table.firstSight("key 1025")).toBe(false);
    sizes.push(table.size());
    expect(sizes).toEqual([1024, 1024, 1024, 1024]);
  });

  it("moves a known key to the newest place, so the oldest unused key leaves first", () => {
    const table = createHopTable(2);
    table.firstSight("a");
    table.firstSight("b");
    // "a" is used again, so "b" is now the oldest.
    expect(table.firstSight("a")).toBe(false);
    expect(table.firstSight("c")).toBe(true);
    expect(table.firstSight("a")).toBe(false);
    expect(table.firstSight("b")).toBe(true);
  });

  it("clear empties the table", () => {
    const table = createHopTable(4);
    table.firstSight("a");
    table.clear();
    expect(table.size()).toBe(0);
    expect(table.firstSight("a")).toBe(true);
  });
});
