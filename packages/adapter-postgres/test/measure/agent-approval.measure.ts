import { createAuth } from "@authtempo/core";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createPostgresAdapter, createPostgresLimiter } from "../../src/index.js";
import { freshDatabase } from "../db.js";

// The Postgres half of the "time" row of plan 14c Task 12, a named measure out of the default
// test gate (vitest.measure.config.ts), as the D1 half is. It times 200 calls of the use route for
// an approved write (the live read, the consume of the approved row, and the spend with its
// receipt) and 200 for a plain recorded write (no approval), with the Postgres limiter on the
// same database. The ask and the decide of each approved write are not timed. A time from a
// loaded machine is no evidence, so the test asserts each answer and the one use of each
// approval, and no time. Run it by name after the wait-quiet script: `node
// scripts/test-servers.mjs run --only postgres -- pnpm --filter @authtempo/adapter-postgres exec
// vitest run --config vitest.measure.config.ts test/measure/agent-approval.measure.ts
// --silent=false`, and read the line that it writes. One engine serves each call, as a
// long-lived Node server does. One grant takes 6 asks in 10 minutes (`AGENT_APPROVAL_ASKS`), so
// the calls go round 34 root grants.
//
// Out of the gate (review M4 of plan 14c Task 12): each `pnpm test` ran it two times, at 600
// route calls each. Its check "each approval was used one time" is sequential. The gate keeps a
// stronger proof: agent-approval-race.test.ts sends 4 uses of one approved row at one time, for 50
// rounds, and pins 1 allow and the state `used`.
//
// Measured 2026-12-10 13:39 (UTC+8) before the landing of this commit, base da4973c0a with the
// change of plan 14c Task 12, Apple M5 Max, 18 cores, Postgres of test-servers.mjs in a local
// container, one-minute load 10.27 at the start and 9.93 at the end: approved write p50 4.12 ms,
// p95 6.76 ms; plain write p50 3.47 ms, p95 5.68 ms. A first run at load 18.22 (not evidence)
// gave 5.26 and 7.33 ms, 4.26 and 6.10 ms. Measured again after the move, 2026-12-10 14:08
// (UTC+8), base 455235233 with the change of this commit, the same machine and container,
// one-minute load 8.33 at the start and 7.74 at the end: approved write p50 2.85 ms, p95 3.90
// ms; plain write p50 2.38 ms, p95 3.24 ms.

const BASE = "https://api.example.com";
const ISSUER = `${BASE}/auth`;
const RESOURCE = `${BASE}/mcp`;
const REDIRECT = "https://client.example.com/callback";
const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const RUNS = 200;
const GRANTS = 34;

let db: Awaited<ReturnType<typeof freshDatabase>>;
beforeEach(async () => {
  db = await freshDatabase();
});
afterEach(async () => {
  await db.close();
});

const b64url = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");

/** A form post to `path` from one IP. */
function post(path: string, body: Record<string, string>, headers = {}): Request {
  return new Request(`${ISSUER}${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      "cf-connecting-ip": "198.51.100.9",
      ...headers,
    },
    body: new URLSearchParams(body).toString(),
  });
}

const percentile = (sorted: number[], p: number) =>
  sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)] ?? Number.NaN;

const line = (name: string, times: number[]) => {
  const sorted = [...times].sort((a, b) => a - b);
  return `${name} runs=${times.length} p50_ms=${percentile(sorted, 50).toFixed(2)} p95_ms=${percentile(sorted, 95).toFixed(2)}`;
};

/** The engine, a resource server, the user, and the agent tokens of 34 root grants. */
async function world() {
  const mail: string[] = [];
  const now = new Date("2026-12-10T00:00:00.000Z");
  const clock = { now: () => now };
  const storage = createPostgresAdapter(db.sql);
  const auth = createAuth({
    baseURL: BASE,
    secret: "0123456789abcdef".repeat(2),
    trustedOrigins: [],
    storage,
    clock,
    limiter: createPostgresLimiter(db.sql, clock),
    mail: { send: async (m) => void mail.push(m.text) },
    oauth: {
      resources: [RESOURCE],
      scopes: { read: "Read your mail", write: "Change your mail" },
      registration: { cimd: false, dynamic: true },
    },
  });
  const clients = auth.api.oauth?.clients;
  if (!clients) throw new Error("oauth is off");
  const basic = async (input: Parameters<typeof clients.create>[0]) => {
    const made = await clients.create(input);
    if (!made.ok || !made.value.clientSecret) throw new Error("client create");
    const { id } = made.value.client;
    return { id, header: `Basic ${btoa(`${id}:${made.value.clientSecret}`)}` };
  };
  const c = await basic({
    name: "Mail app",
    authMethod: "client_secret_basic",
    redirectUris: [REDIRECT],
    grantTypes: ["authorization_code", "refresh_token", EXCHANGE],
  });
  const rs = await basic({
    name: "Mail server",
    authMethod: "client_secret_basic",
    grantTypes: ["client_credentials"],
    credentialsScopes: ["read"],
    introspect: true,
  });
  await auth.api.requestMagicLink({ email: "ada@example.com", ip: null });
  const link = decodeURIComponent(/token=([A-Za-z0-9_%-]+)/.exec(mail.at(-1) ?? "")?.[1] ?? "");
  const signed = await auth.api.verifyMagicLink({ token: link, ip: null, userAgent: null });
  if (!signed.ok || !("token" in signed.value)) throw new Error("no session");
  const userId = signed.value.user.id;
  const cookie = `__Host-tempo_session=${signed.value.token}`;
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = b64url(
    new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))),
  );
  const query = new URLSearchParams({
    response_type: "code",
    client_id: c.id,
    redirect_uri: REDIRECT,
    code_challenge: challenge,
    code_challenge_method: "S256",
    scope: "read write offline_access",
    resource: RESOURCE,
    state: "st-1",
  });
  const page = await auth.handle(
    new Request(`${ISSUER}/oauth/authorize?${query}`, { headers: { cookie } }),
  );
  const requestId = /name="request_id" value="(oq_[A-Za-z0-9_-]{43})"/.exec(await page.text());
  const done = await auth.handle(
    new Request(`${ISSUER}/oauth/authorize`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", origin: BASE, cookie },
      body: new URLSearchParams({ request_id: requestId?.[1] ?? "", decision: "allow" }).toString(),
    }),
  );
  const code = new URL(done.headers.get("location") ?? "https://x.invalid/").searchParams.get(
    "code",
  );
  const tokenOf = async (res: Response) => {
    if (res.status !== 200) throw new Error(`token answered ${res.status}`);
    return ((await res.json()) as { access_token: string }).access_token;
  };
  const user = await tokenOf(
    await auth.handle(
      post(
        "/oauth/token",
        {
          grant_type: "authorization_code",
          code: code ?? "",
          code_verifier: verifier,
          redirect_uri: REDIRECT,
          resource: RESOURCE,
        },
        { authorization: c.header },
      ),
    ),
  );
  const roots: string[] = [];
  for (let i = 0; i < GRANTS; i++)
    roots.push(
      await tokenOf(
        await auth.handle(
          post(
            "/oauth/token",
            {
              grant_type: EXCHANGE,
              subject_token: user,
              subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
              scope: "read",
              purpose: "sort mail",
              agent_name: "sorter",
            },
            { authorization: c.header },
          ),
        ),
      ),
    );
  const use = (token: string, fields: Record<string, string>) =>
    post(
      "/oauth/agents/use",
      { token, tool: "save", summary: "s".repeat(200), ...fields },
      { authorization: rs.header },
    );
  return { auth, use, roots, userId, storage };
}

describe("the approval of one action on Postgres (plan 14c Task 12)", () => {
  it("times 200 approved writes and 200 plain writes at the use route", async () => {
    const { auth, use, roots, userId, storage } = await world();
    const approvedTimes: number[] = [];
    const plainTimes: number[] = [];
    for (let i = 0; i < RUNS; i++) {
      const token = roots[i % GRANTS] ?? "";
      const action = { effect: "write", approval: "always", details: JSON.stringify({ n: i }) };
      const asked = (await (await auth.handle(use(token, action))).json()) as {
        decision: string;
        approval_id: string;
      };
      expect(asked.decision).toBe("wait");
      const decided = await auth.api.oauth?.decideApproval?.({
        userId,
        approvalId: asked.approval_id,
        decision: "allow",
      });
      expect(decided?.ok).toBe(true);
      const approved = use(token, { ...action, approval_id: asked.approval_id });
      let started = performance.now();
      let res = await auth.handle(approved);
      approvedTimes.push(performance.now() - started);
      expect(await res.json()).toEqual({ decision: "allow", approval_id: asked.approval_id });
      const plain = use(token, { effect: "write" });
      started = performance.now();
      res = await auth.handle(plain);
      plainTimes.push(performance.now() - started);
      expect(await res.json()).toEqual({ decision: "allow" });
    }
    // Each approval was used one time.
    const rows = await storage.findMany("agentApproval", [
      { field: "userId", op: "eq", value: userId },
    ]);
    expect(rows.map((r) => r.state)).toEqual(Array(RUNS).fill("used"));
    console.log(
      `agent-approval-measure store=postgres ${line("approved", approvedTimes)} ${line("plain", plainTimes)}`,
    );
  }, 300_000);
});
