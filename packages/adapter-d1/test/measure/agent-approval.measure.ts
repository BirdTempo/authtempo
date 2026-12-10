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
  grantOf,
  REDIRECT,
  START,
  signIn,
  tokens,
  userToken,
} from "../agent-grants-world.js";

// A named measure, out of the default test gate (plan 14c Task 12, case row "time"). It times
// 200 calls of the use route for an approved write (the live read, the consume of the approved
// row, and the spend with its receipt) and 200 for a plain recorded write (no approval), on the
// D1 binding (Miniflare). The ask and the decide of each approved write are not timed. A time
// from a loaded machine is no evidence, so the test asserts each answer, and no time. Run it by
// name after the wait-quiet script, and read the line that it writes:
// `pnpm --filter @authtempo/adapter-d1 exec vitest run --config vitest.measure.config.ts
// test/measure/agent-approval.measure.ts --silent=false`. Each timed call is one invocation: a
// new engine and a new adapter, with the D1 limiter on the same binding. The workerd clock counts
// whole milliseconds. One grant takes 6 asks in 10 minutes (`AGENT_APPROVAL_ASKS`), so the
// calls go round 34 root grants.
//
// Measured 2026-12-10 13:38 (UTC+8) before the landing of this commit, base da4973c0a with the
// change of plan 14c Task 12, Apple M5 Max, 18 cores, one-minute load
// 10.73 at the start and 10.27 at the end: approved write p50 3 ms, p95 5 ms; plain write p50 3
// ms, p95 4 ms. A first run at load 12.87 to 25.96 (not evidence) gave 4 and 8 ms, 3 and 7 ms.

const RUNS = 200;
const GRANTS = 34;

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

describe("the time of an approved write and a plain write on D1 (plan 14c Task 12, a named measure)", () => {
  it("times 200 approved writes and 200 plain writes at the use route", async () => {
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
    const roots: string[] = [];
    for (let i = 0; i < GRANTS; i++)
      roots.push(
        (await tokens(await setup.handle(await delegation(c, u.access_token)))).access_token,
      );
    const userId = (await grantOf(gidOf(roots[0] ?? ""))).userId;
    const form = (token: string, fields: Record<string, string>) =>
      clientPost(rs, "/oauth/agents/use", {
        token,
        tool: "save",
        summary: "s".repeat(200),
        ...fields,
      });
    const approvedTimes: number[] = [];
    const plainTimes: number[] = [];
    for (let i = 0; i < RUNS; i++) {
      const token = roots[i % GRANTS] ?? "";
      const action = { effect: "write", approval: "always", details: JSON.stringify({ n: i }) };
      const asked = (await (await setup.handle(await form(token, action))).json()) as {
        decision: string;
        approval_id: string;
      };
      expect(asked.decision).toBe("wait");
      const decided = await setup.api.oauth?.decideApproval?.({
        userId,
        approvalId: asked.approval_id,
        decision: "allow",
      });
      expect(decided?.ok).toBe(true);
      const approved = await form(token, { ...action, approval_id: asked.approval_id });
      let started = performance.now();
      let res = await engineOn(env.DB).handle(approved);
      approvedTimes.push(performance.now() - started);
      expect(await res.json()).toEqual({ decision: "allow", approval_id: asked.approval_id });
      const plain = await form(token, { effect: "write" });
      started = performance.now();
      res = await engineOn(env.DB).handle(plain);
      plainTimes.push(performance.now() - started);
      expect(await res.json()).toEqual({ decision: "allow" });
    }
    console.log(
      `agent-approval-measure store=d1 ${line("approved", approvedTimes)} ${line("plain", plainTimes)}`,
    );
  }, 600_000);
});
