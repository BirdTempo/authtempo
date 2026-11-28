import type { StorageAdapter } from "./port.js";

/**
 * The count of the calls of one invocation so far (rulings 35 and 37 of
 * plan 12f). It starts at `fixed`. With `statementsSent`, a storage step
 * counts as the difference of the counter since the start. With no
 * counter, each `step` adds its worst case. `add` counts a call that the
 * counter cannot see, such as a fetch or a query of the limiter: it adds
 * in both cases.
 *
 * The counter counts only while it answers a finite number of 0 or more, at
 * the start and now, and not less now than at the start. Else each `step`
 * adds its worst case, as with no counter (review N4 of the plan 14a fix
 * wave): a wrapper of the app that answers a promise or NaN would make each
 * check of the meter false, and the sweep would run with no bound.
 */
export interface Meter {
  /** A storage step: its worst case counts only when the storage has no counter. */
  step(worst: number): void;
  /** A call outside the storage counter: it always counts. */
  add(n: number): void;
  readonly used: number;
}

/** A count that a counter may answer: a finite number of 0 or more. */
const isCount = (n: unknown): n is number => typeof n === "number" && Number.isFinite(n) && n >= 0;

export function meterOf(storage: StorageAdapter, fixed: number): Meter {
  const start: unknown = storage.statementsSent?.();
  let outside = fixed;
  let assumed = 0;
  return {
    step(worst: number) {
      assumed += worst;
    },
    add(n: number) {
      outside += n;
    },
    get used(): number {
      const now: unknown = storage.statementsSent?.();
      return outside + (isCount(start) && isCount(now) && now >= start ? now - start : assumed);
    },
  };
}
