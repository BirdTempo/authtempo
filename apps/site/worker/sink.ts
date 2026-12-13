/**
 * The choice of the sink of the count (plan 2026-12-12-site-analytics, Task 3).
 * To replace the service, write one file beside worker/sinks/measurement.ts.
 * Then change SinkEnv and the body of createSink below, the vars of
 * wrangler.jsonc, and scripts/check-worker-config.ts, which holds those vars
 * (review M2). worker/count.ts and worker/index.ts do not change.
 */
import type { CountSink } from "./count.ts";
import { measurementSink } from "./sinks/measurement.ts";

/** The Worker values of the sink. The secret is a Worker secret, never a var (plan). */
export interface SinkEnv {
  GA_MEASUREMENT_ID?: string;
  GA_API_SECRET?: string;
}

/**
 * The sink of the Worker, or null when one of the two values is absent, empty,
 * or only white space (review M3). With null, the Worker serves each file and
 * counts nothing (plan decision 12). A value with white space around it sends
 * the value with no white space. `send` is the fetch function; a test gives a stub.
 */
export function createSink(
  env: SinkEnv,
  send: typeof fetch = (input, init) => fetch(input, init),
): CountSink | null {
  const id = env.GA_MEASUREMENT_ID?.trim();
  const secret = env.GA_API_SECRET?.trim();
  if (!id || !secret) return null;
  return measurementSink(id, secret, send);
}
