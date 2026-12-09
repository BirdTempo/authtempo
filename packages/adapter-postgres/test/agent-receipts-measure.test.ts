import { createAuth } from "@authtempo/core";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createPostgresAdapter, createPostgresLimiter } from "../src/index.js";
import { freshDatabase } from "./db.js";

// The Postgres half of the "time" row of plan 14b Task 12, in the test gate as
// scim-list-measure.test.ts is: 200 calls of the use route for a recorded write (the spend, the
// number, and the receipt in one transaction) and 200 for a plain read (no receipt), with the
// Postgres limiter on the same database. A time from a loaded machine is no evidence, so the
// test asserts each answer and the receipt numbers, and no time. Run vitest with
// --silent=false through `node scripts/test-servers.mjs run --only postgres --` to see the line.
// One engine serves each call, as a long-lived Node server does.
//
// It also holds the promise "receipt numbers have no gap" on Postgres under parallel writes:
// 50 recorded writes at one time on one grant take the numbers 1 to N with no gap, each with its
// row, where N is the count of allows. A write that loses each try answers `rate_limited` and
// takes no number (review M12).
//
// Measured 2026-12-09 17:22 (UTC+8), head 16cd88421 with this task's files, Apple M5 Max, 18
// cores, Postgres of test-servers.mjs in a local container, one-minute load 10.49 at the start
// and 9.97 at the end: recorded write p50 2.80 ms, p95 3.87 ms; plain read p50 2.08 ms, p95
// 2.86 ms. Two runs at load 15 (not evidence) gave write p50 3.18 and 2.51 ms.

const BASE = "https://api.example.com";
const ISSUER = `${BASE}/auth`;
const RESOURCE = `${BASE}/mcp`;
const REDIRECT = "https://client.example.com/callback";
const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const RUNS = 200;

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

/** The engine, a resource server, and the agent token of one root grant of a delegating client. */
async function world() {
  const mail: string[] = [];
  const now = new Date("2026-12-09T00:00:00.000Z");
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
  const root = await tokenOf(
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
  );
  const gid = String(
    (
      JSON.parse(atob((root.split(".")[1] ?? "").replaceAll("-", "+").replaceAll("_", "/"))) as {
        gid: unknown;
      }
    ).gid,
  );
  const use = (effect: "read" | "write") =>
    post(
      "/oauth/agents/use",
      { token: root, tool: "search", effect, summary: "s".repeat(200) },
      { authorization: rs.header },
    );
  const seqs = async () =>
    (await storage.findMany("agentReceipt", [{ field: "grantId", op: "eq", value: gid }]))
      .map((r) => r.seq)
      .sort((a, b) => a - b);
  return { auth, use, seqs };
}

const upTo = (n: number) => Array.from({ length: n }, (_, i) => i + 1);

describe("the receipts of the use check on Postgres (plan 14b Task 12)", () => {
  it("times 200 recorded writes and 200 plain reads at the use route", async () => {
    const { auth, use, seqs } = await world();
    const writeTimes: number[] = [];
    const readTimes: number[] = [];
    for (let i = 0; i < RUNS; i++)
      for (const effect of ["write", "read"] as const) {
        const req = use(effect);
        const started = performance.now();
        const res = await auth.handle(req);
        (effect === "write" ? writeTimes : readTimes).push(performance.now() - started);
        expect(await res.json()).toEqual({ decision: "allow" });
      }
    // Each recorded write took the next number, and no read took one.
    expect(await seqs()).toEqual(upTo(RUNS));
    console.log(
      `agent-receipts-measure store=postgres ${line("write", writeTimes)} ${line("read", readTimes)}`,
    );
  }, 120_000);

  it("50 recorded writes at one time on one grant take the numbers 1 to N with no gap, where N is the count of allows", async () => {
    const { auth, use, seqs } = await world();
    const answers = await Promise.all(
      Array.from({ length: 50 }, async () => (await auth.handle(use("write"))).json()),
    );
    // A write that loses each of its RECEIPT_TRIES answers deny rate_limited and takes no number.
    const allowed = answers.filter((a) => JSON.stringify(a) === '{"decision":"allow"}').length;
    expect(
      answers.every((a) =>
        ['{"decision":"allow"}', '{"decision":"deny","reason":"rate_limited"}'].includes(
          JSON.stringify(a),
        ),
      ),
    ).toBe(true);
    expect(allowed).toBeGreaterThan(0);
    expect(await seqs()).toEqual(upTo(allowed));
  }, 120_000);
});
