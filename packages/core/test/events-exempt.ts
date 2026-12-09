import type { EventName } from "../src/observe/events.js";

/**
 * One event of `EVENTS` that no test of core causes, with the reason (plan
 * 12h Task 12). The check run refuses a row whose event a record holds, and
 * a row with no reason. A test that causes the event is better than a row.
 */
export const EVENTS_EXEMPT: readonly { name: EventName; reason: string }[] = [
  {
    name: "secret.low_entropy",
    reason:
      "createAuth writes this line at construction through writeConstructionLine, with or without a sink, and no observer gets it (deviation 7 of plan 12h). default-lines.test.ts pins its text.",
  },
  // Plan 14b Task 0 adds the two events, and no code emits them yet. The task that first emits
  // each event removes its row: the check run refuses a row whose event a record holds.
  {
    name: "agents.canary_tripped",
    reason:
      "Plan 14b Task 0 adds the event before its code. Task 4 (tripGrant) emits it and removes this row.",
  },
  {
    name: "agents.taint",
    reason:
      "Plan 14b Task 0 adds the event before its code. Task 4 (a read-only trip) or Task 5 (the taint rule) emits it first and removes this row.",
  },
];
