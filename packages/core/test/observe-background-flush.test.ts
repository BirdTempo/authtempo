import { afterEach, describe, expect, it, vi } from "vitest";
import type { ResolvedObserve } from "../src/observe/config.js";
import { createObserver } from "../src/observe/observer.js";
import type { AuthEvent } from "../src/observe/port.js";

/**
 * A background flush (the flush of the key agreement report, plan q2) and a
 * normal flush (re-review R-M2 of Task 3). The timer of a background flush is
 * `unref`: it does not hold a Node.js process. So a normal flush waits for a
 * background write that is in progress, within its own `flushTimeoutMs`: an
 * app that awaits `auth.observe.flush()` or passes it to `waitUntil` then
 * covers the events that the background flush took from the buffer.
 */

const TIMEOUT_MS = 2000;

/** A sink whose writes wait until the test releases them, and the batches that it got. */
function heldSink() {
  const batches: AuthEvent[][] = [];
  const releases: (() => void)[] = [];
  const write = (batch: readonly AuthEvent[]) =>
    new Promise<void>((resolve) => {
      batches.push([...batch]);
      releases.push(resolve);
    });
  const releaseAll = () => {
    for (const release of releases.splice(0)) release();
  };
  return { batches, write, releaseAll };
}

function observerOf(write: (batch: readonly AuthEvent[]) => Promise<void> | void) {
  const config: ResolvedObserve = {
    sink: { write },
    include: { ip: "none", userAgent: "none", email: "none" },
    trustTraceparent: false,
    buffer: 100,
    flushTimeoutMs: TIMEOUT_MS,
    readiness: false,
  };
  return createObserver(config, {
    clock: { now: () => new Date("2026-12-12T00:00:00.000Z") },
    hashSecret: () => "0123456789abcdef0123456789abcdef",
    secrets: new Set(),
  });
}

/** Yields one macrotask: each microtask of a flush has run then. */
const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

afterEach(() => {
  vi.useRealTimers();
});

describe("a normal flush and a background flush (re-review R-M2)", () => {
  it("a normal flush resolves only after the background write in progress settles", async () => {
    const sink = heldSink();
    const observer = observerOf(sink.write);
    observer.emit({ name: "passkey.counter_moved" });
    void observer.flush({ background: true });
    await tick();
    expect(sink.batches).toHaveLength(1);
    // The buffer is empty now: the background flush took the event.
    let done = false;
    const flushed = observer.flush().then(() => {
      done = true;
    });
    await tick();
    expect(done).toBe(false);
    sink.releaseAll();
    await flushed;
    expect(done).toBe(true);
    expect(observer.stats().dropped).toEqual({ buffer_full: 0, sink_timeout: 0, sink_threw: 0 });
  });

  it("a normal flush with no background write in progress resolves at once", async () => {
    const observer = observerOf(() => {});
    let done = false;
    const flushed = observer.flush().then(() => {
      done = true;
    });
    await tick();
    expect(done).toBe(true);
    await flushed;
  });

  it("keeps the bound: a background write that never settles holds a normal flush for flushTimeoutMs, by the test clock", async () => {
    vi.useFakeTimers();
    const observer = observerOf(() => new Promise<void>(() => {}));
    observer.emit({ name: "passkey.counter_moved" });
    void observer.flush({ background: true });
    await vi.advanceTimersByTimeAsync(0);
    let done = false;
    const flushed = observer.flush().then(() => {
      done = true;
    });
    await vi.advanceTimersByTimeAsync(TIMEOUT_MS - 1);
    expect(done).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(done).toBe(true);
    await flushed;
  });

  it("clears the timer of its wait: when the background write settles, no timer of either flush stays (review M2)", async () => {
    vi.useFakeTimers();
    const sink = heldSink();
    const observer = observerOf(sink.write);
    observer.emit({ name: "passkey.counter_moved" });
    void observer.flush({ background: true });
    await vi.advanceTimersByTimeAsync(0);
    const flushed = observer.flush();
    await vi.advanceTimersByTimeAsync(0);
    // The timeout of the background flush, and the bound of the wait.
    expect(vi.getTimerCount()).toBe(2);
    sink.releaseAll();
    await flushed;
    // A timer that stays holds a Node.js process for flushTimeoutMs after its work.
    expect(vi.getTimerCount()).toBe(0);
  });
});
