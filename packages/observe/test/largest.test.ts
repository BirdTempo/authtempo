import { EVENTS, type EventSpec } from "@authtempo/core/observe";
import { describe, expect, it } from "vitest";
import { LONGEST, largestEvent } from "./largest.js";

// Review M2 of plan q2 Task 0: two rows can name one field with two kinds, such
// as `port` (`name` in sso.domain_unverified, `count` in outbound.key_agreement).
// The largest event must hold the longest of them, or its size is no bound.
describe("the largest event", () => {
  it("holds the longest value of each field name over each row", () => {
    const longest = new Map<string, number>();
    for (const spec of Object.values(EVENTS) as EventSpec[])
      for (const [field, f] of Object.entries(spec.fields))
        longest.set(
          field,
          Math.max(longest.get(field) ?? 0, JSON.stringify(LONGEST[f.kind]).length),
        );
    const event = largestEvent();
    for (const [field, length] of longest)
      expect(JSON.stringify(event[field]).length, field).toBe(length);
  });

  it("gives `port` the 32 characters of a name, not the 16 digits of a count", () => {
    expect(largestEvent().port).toBe(`n${"a".repeat(31)}`);
  });
});
