import { env } from "cloudflare:test";
import { type AuthConfig, createAuth } from "@authtempo/core";
import { TABLES } from "@authtempo/core/sql";
import { beforeEach, describe, expect, it } from "vitest";
import { createD1Adapter, createD1Limiter } from "../src/index.js";
import { countingD1 } from "./d1-counter.js";

// The D1 queries of one `POST /handoff/continue` (plan 16a Task 8, row T8-12). With
// `handoff.browserSession: "single-use"`, the continue also ends the browser session in the
// transaction of the code write. D1 Free allows 50 queries per invocation (D1 limits page,
// read 2026-10-21). Each continue here runs on an adapter and an engine built for the request,
// so the count holds the schema version read of a cold invocation.
//
// Measured on 2026-12-03 at 14:47 CST on the owner's Mac, 18 CPUs (`sysctl -n hw.ncpu`).
// `uptime` at the run: load averages 16.52 28.94 32.23 (1, 5, and 15 minutes). The one-minute
// load was below the CPU count, so the run counts. Before the code of Task 8 (14:39 CST, load
// 16.85), the keep continue took 13 queries. After it, keep takes 13 and single-use takes 15:
// the end adds the read of the client links of the session and the delete of the session.

const BASE = "https://api.example.com";
const APP_ORIGIN = "https://app.example.com";
const EMAIL = "ada@example.com";
const COOKIE = "__Host-tempo_session";
const START = new Date("2026-12-03T00:00:00.000Z");

/** The pins of the run above. */
const PINS = {
  /** The continue as before plan 16a Task 8. */
  keep: 13,
  /** The continue with the end of the browser session. */
  singleUse: 15,
};

let current = START;
const clock = { now: () => current };
const mail: string[] = [];

/** One engine on `db`: the adapter, the D1 limiter, the email code, the handoff, and the end hook. */
function engine(db: D1Database, browserSession: "keep" | "single-use") {
  const input: AuthConfig = {
    baseURL: BASE,
    secret: "0123456789abcdef0123456789abcdef",
    trustedOrigins: [APP_ORIGIN],
    storage: createD1Adapter(db),
    limiter: createD1Limiter(db, clock),
    clock,
    mail: { send: async (m) => void mail.push(m.text) },
    emailOtp: {},
    handoff: { schemes: ["consumera://"], browserSession },
    hooks: { session: { afterEnd: () => {} } },
  };
  return createAuth(input);
}
type Auth = ReturnType<typeof engine>;

const json = (path: string, body: unknown) =>
  new Request(`${BASE}${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin: APP_ORIGIN,
      "cf-connecting-ip": "198.51.100.7",
    },
    body: JSON.stringify(body),
  });

/** One sign-in by email code (it signs up an unknown address): the browser cookie. */
async function signIn(auth: Auth): Promise<string> {
  const ask = await auth.handle(json("/auth/otp/request", { email: EMAIL }));
  if (ask.status !== 200) throw new Error(`request answered ${ask.status}`);
  const code = /\b(\d{6})\b/.exec(mail.at(-1) ?? "")?.[1];
  const res = await auth.handle(json("/auth/otp/verify", { email: EMAIL, code }));
  if (res.status !== 200) throw new Error(`verify answered ${res.status}`);
  const line = res.headers.getSetCookie().find((c) => c.startsWith(`${COOKIE}=`));
  const token = line?.slice(COOKIE.length + 1).split(";")[0];
  if (!token) throw new Error("no session cookie");
  return `${COOKIE}=${token}`;
}

const base64Url = (bytes: ArrayBuffer) =>
  btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");

/** A start, then a sign-in on its page 1 s later. Answers the handoff id and the cookie. */
async function scene(auth: Auth): Promise<{ h: string; cookie: string }> {
  current = START;
  const verifier = base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer);
  const challenge = base64Url(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)),
  );
  const query = new URLSearchParams({ challenge, redirect: "consumera://auth" });
  const res = await auth.handle(new Request(`${BASE}/auth/handoff/start?${query}`));
  const h = /continue\?h=(hs_[A-Za-z0-9_-]{43})/.exec(await res.text())?.[1];
  if (!h) throw new Error(`no handoff id, start answered ${res.status}`);
  current = new Date(START.getTime() + 1000);
  return { h, cookie: await signIn(auth) };
}

/** The queries of one continue on an engine built for the request. */
async function continueCount(browserSession: "keep" | "single-use") {
  const { h, cookie } = await scene(engine(env.DB, browserSession));
  const counter = countingD1(env.DB);
  const res = await engine(counter.db, browserSession).handle(
    new Request(`${BASE}/auth/handoff/continue`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", origin: BASE, cookie },
      body: new URLSearchParams({ h }).toString(),
    }),
  );
  expect(res.status).toBe(302);
  expect(res.headers.get("location")).toMatch(/^consumera:\/\/auth\?code=hc_/);
  const sessions = Number(await env.DB.prepare("SELECT count(*) AS n FROM ta_session").first("n"));
  return { queries: counter.count.queries, sessions };
}

beforeEach(async () => {
  await env.DB.batch(Object.values(TABLES).map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
  await env.DB.prepare("DELETE FROM ta_limit").run();
  mail.length = 0;
});

describe("the D1 queries of the handoff continue (plan 16a Task 8, T8-12)", () => {
  it("T8-12 keep: the continue fits 50 queries, and the browser session stays", async () => {
    const r = await continueCount("keep");
    expect(r.sessions).toBe(1);
    expect(r.queries).toBe(PINS.keep);
    expect(r.queries).toBeLessThanOrEqual(50);
  });

  it("T8-12 single-use: the continue with the end fits 50 queries, and the browser session goes", async () => {
    const r = await continueCount("single-use");
    expect(r.sessions).toBe(0);
    expect(r.queries).toBe(PINS.singleUse);
    expect(r.queries).toBeLessThanOrEqual(50);
  });
});
