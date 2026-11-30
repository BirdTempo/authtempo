import { env } from "cloudflare:test";
import { TABLES } from "@authtempo/core/sql";
import { beforeEach, describe, expect, it } from "vitest";
import {
  clientOf,
  clock,
  delegation,
  engineOn,
  FULL,
  REDIRECT,
  START,
  signIn,
  tokens,
  usePost,
  userToken,
} from "../agent-grants-world.js";

// A named measure, out of the default test gate (plan 14a Task 15, case row "time"). It times
// 200 calls of the use route and 200 child delegations on the D1 binding (Miniflare). A time
// from a loaded machine is no evidence, so the test asserts each answer and no time. Run it by
// name after the wait-quiet script, and read the line that it writes:
// `pnpm --filter @authtempo/adapter-d1 exec vitest run --config vitest.measure.config.ts
// test/measure/agent-grants.measure.ts --silent=false`. Each call is one invocation: a new
// engine and a new adapter, with the D1 limiter on the same binding. The use is of a root with
// units; the delegation is a child with units. The workerd clock counts whole milliseconds.
//
// Measured 2026-11-28 00:06 (UTC+8), head fef660f66 with this task's files, Apple M5 Max, 18
// cores, one-minute load 7.50 at the start and 7.06 at the end: use p50 6 ms, p95 24 ms;
// delegation p50 9 ms, p95 27 ms.

const RUNS = 200;

beforeEach(async () => {
  await env.DB.batch(
    [...Object.values(TABLES), "ta_limit"].map((t) => env.DB.prepare(`DELETE FROM ${t}`)),
  );
  clock.set(START);
});

/** `req` from the IP `n`, so the 200 calls stay inside `oauth-token:ip` (60 for each 15 minutes). */
function fromIp(req: Request, n: number): Request {
  const headers = new Headers(req.headers);
  headers.set("cf-connecting-ip", `198.51.${Math.floor(n / 250)}.${n % 250}`);
  return new Request(req, { headers });
}

const percentile = (sorted: number[], p: number) =>
  sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)] ?? Number.NaN;

const line = (name: string, times: number[]) => {
  const sorted = [...times].sort((a, b) => a - b);
  return `${name} runs=${times.length} p50_ms=${percentile(sorted, 50).toFixed(2)} p95_ms=${percentile(sorted, 95).toFixed(2)}`;
};

describe("the time of the use check and the delegation on D1 (plan 14a Task 15, a named measure)", () => {
  it("times 200 use route calls and 200 child delegations", async () => {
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
    // 10 roots of 20 children each: AGENT_CHILDREN_MAX is 20.
    const roots = [];
    for (let i = 0; i < RUNS / 20; i++)
      roots.push(
        await tokens(
          await setup.handle(
            fromIp(await delegation(c, u.access_token, { budget: '{"units":100000}' }), i),
          ),
        ),
      );
    const useTimes: number[] = [];
    const delegateTimes: number[] = [];
    for (let i = 0; i < RUNS; i++) {
      const root = roots[Math.floor(i / 20)];
      if (root === undefined) throw new Error("no root");
      const use = fromIp(await usePost(rs, root.access_token), i);
      let started = performance.now();
      const used = await engineOn(env.DB).handle(use);
      useTimes.push(performance.now() - started);
      expect(await used.json()).toEqual({ decision: "allow" });
      const step = fromIp(await delegation(c, root.access_token, { budget: '{"units":1}' }), i);
      started = performance.now();
      const child = await engineOn(env.DB).handle(step);
      delegateTimes.push(performance.now() - started);
      expect(child.status).toBe(200);
    }
    console.log(
      `agent-grants-measure store=d1 ${line("use", useTimes)} ${line("delegate", delegateTimes)}`,
    );
  }, 600_000);
});
