import { env } from "cloudflare:test";
import { TABLES } from "@authtempo/core/sql";
import { beforeEach, describe, expect, it } from "vitest";
import {
  clientOf,
  clientPost,
  clock,
  delegation,
  engineOn,
  FULL,
  gidOf,
  REDIRECT,
  raw,
  START,
  signIn,
  tokens,
  userToken,
} from "../agent-grants-world.js";

// A named measure, out of the default test gate (plan 14b Task 12, case row "time"). It times
// 200 calls of the use route for a recorded write (the spend, the number, and the receipt in
// one transaction) and 200 for a plain read (no receipt), on the D1 binding (Miniflare). A time
// from a loaded machine is no evidence, so the test asserts each answer and the receipt numbers,
// and no time. Run it by name after the wait-quiet script, and read the line that it writes:
// `pnpm --filter @authtempo/adapter-d1 exec vitest run --config vitest.measure.config.ts
// test/measure/agent-receipts.measure.ts --silent=false`. Each call is one invocation: a new
// engine and a new adapter, with the D1 limiter on the same binding. The workerd clock counts
// whole milliseconds.
//
// Measured 2026-12-09 17:22 (UTC+8), head 16cd88421 with this task's files, Apple M5 Max, 18
// cores, one-minute load 11.32 at the start and at the end: recorded write p50 2 ms, p95 3 ms;
// plain read p50 2 ms, p95 3 ms. Plan 14a measured the plain use at p50 6 ms and p95 24 ms at
// load 7.5, with another seed: the whole-millisecond clock of workerd and one run each give no
// basis to compare the two.

const RUNS = 200;

beforeEach(async () => {
  await env.DB.batch(
    [...Object.values(TABLES), "ta_limit"].map((t) => env.DB.prepare(`DELETE FROM ${t}`)),
  );
  clock.set(START);
});

const percentile = (sorted: number[], p: number) =>
  sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)] ?? Number.NaN;

const line = (name: string, times: number[]) => {
  const sorted = [...times].sort((a, b) => a - b);
  return `${name} runs=${times.length} p50_ms=${percentile(sorted, 50).toFixed(2)} p95_ms=${percentile(sorted, 95).toFixed(2)}`;
};

describe("the time of a recorded write and a plain read on D1 (plan 14b Task 12, a named measure)", () => {
  it("times 200 recorded writes and 200 plain reads at the use route", async () => {
    const setup = engineOn(env.DB);
    const c = await clientOf(setup, {
      name: "Mail app",
      authMethod: "client_secret_basic",
      redirectUris: [REDIRECT],
      grantTypes: FULL,
    });
    const rs = await clientOf(setup, {
      name: "Mail server",
      authMethod: "client_secret_basic",
      grantTypes: ["client_credentials"],
      credentialsScopes: ["read"],
      introspect: true,
    });
    const u = await userToken(setup, c, await signIn(setup));
    const root = await tokens(await setup.handle(await delegation(c, u.access_token)));
    const gid = gidOf(root.access_token);
    const writeTimes: number[] = [];
    const readTimes: number[] = [];
    for (let i = 0; i < RUNS; i++)
      for (const effect of ["write", "read"] as const) {
        const req = await clientPost(rs, "/oauth/agents/use", {
          token: root.access_token,
          tool: "search",
          effect,
          summary: "s".repeat(200),
        });
        const started = performance.now();
        const res = await engineOn(env.DB).handle(req);
        (effect === "write" ? writeTimes : readTimes).push(performance.now() - started);
        expect(await res.json()).toEqual({ decision: "allow" });
      }
    // Each recorded write took the next number: 1 to 200 with no gap.
    const rows = await raw().findMany("agentReceipt", [{ field: "grantId", op: "eq", value: gid }]);
    expect(rows.map((r) => r.seq).sort((a, b) => a - b)).toEqual(
      Array.from({ length: RUNS }, (_, i) => i + 1),
    );
    console.log(
      `agent-receipts-measure store=d1 ${line("write", writeTimes)} ${line("read", readTimes)}`,
    );
  }, 600_000);
});
