import { env } from "cloudflare:test";
import { type AuthConfig, createAuth } from "@authtempo/core";
import { TABLES } from "@authtempo/core/sql";
import { beforeEach, describe, expect, it } from "vitest";
import { createD1Adapter, createD1Limiter } from "../src/index.js";
import { countingD1 } from "./d1-counter.js";

// The D1 queries of one plain session read: `auth.session(request)` on a live session with no
// sliding refresh due (plan 16a, decision D5). The code gives 2 queries (the session row and the
// user row), plus 1 when the user row changed at or after the session start (the end rows of
// `revokedFor`), plus 1 when the adapter is built per request (the schema version read).
//
// Measured on 2026-12-03 at 12:29 CST on the owner's Mac, 18 CPUs (`sysctl -n hw.ncpu`).
// `uptime` at the run: load averages 13.40 21.67 17.10 (1, 5, and 15 minutes). The one-minute
// load was below the CPU count, so the run counts. All four measures equal the expected values
// of the plan: 3 and 2 on a warm instance, 4 and 3 with an adapter built per request.

const BASE = "https://api.example.com";
const APP_ORIGIN = "https://app.example.com";
const EMAIL = "ada@example.com";
const START = new Date("2026-12-03T00:00:00.000Z");

/** The pins of the run above. */
const PINS = {
  /** Warm instance, new user: the user row was written in the session's millisecond. */
  newUser: 3,
  /** Warm instance, later sign-in: the session began after the last user write. */
  laterSignIn: 2,
  /** One more with an adapter built per request: the schema version read. */
  perRequestNewUser: 4,
  perRequestLaterSignIn: 3,
};

let current = START;
const clock = { now: () => current };
const mail: string[] = [];

/** One engine on `db`: the adapter, the D1 limiter, and the email code. */
function engine(db: D1Database) {
  const input: AuthConfig = {
    baseURL: BASE,
    secret: "0123456789abcdef0123456789abcdef",
    trustedOrigins: [APP_ORIGIN],
    storage: createD1Adapter(db),
    limiter: createD1Limiter(db, clock),
    clock,
    mail: { send: async (m) => void mail.push(m.text) },
    emailOtp: {},
  };
  return createAuth(input);
}
type Auth = ReturnType<typeof engine>;

const headers = (extra: Record<string, string> = {}) => ({
  "content-type": "application/json",
  origin: APP_ORIGIN,
  "cf-connecting-ip": "198.51.100.7",
  ...extra,
});

/** One sign-in by email code (it signs up an unknown address): the session token. */
async function signIn(auth: Auth): Promise<string> {
  const ask = await auth.handle(
    new Request(`${BASE}/auth/otp/request`, {
      method: "POST",
      headers: headers(),
      body: JSON.stringify({ email: EMAIL }),
    }),
  );
  if (ask.status !== 200) throw new Error(`request answered ${ask.status}`);
  const code = /\b(\d{6})\b/.exec(mail.at(-1) ?? "")?.[1];
  const res = await auth.handle(
    new Request(`${BASE}/auth/otp/verify`, {
      method: "POST",
      headers: headers(),
      body: JSON.stringify({ email: EMAIL, code }),
    }),
  );
  if (res.status !== 200) throw new Error(`verify answered ${res.status}`);
  const line = res.headers.getSetCookie().find((c) => c.startsWith("__Host-tempo_session="));
  const token = line?.slice("__Host-tempo_session=".length).split(";")[0];
  if (!token) throw new Error("no session cookie");
  return token;
}

const withCookie = (token: string) =>
  new Request(`${BASE}/auth/session`, { headers: { cookie: `__Host-tempo_session=${token}` } });
const withBearer = (token: string) =>
  new Request(`${BASE}/auth/session`, { headers: { authorization: `Bearer ${token}` } });

/** The queries of one `auth.session(request)`, from a count of zero. */
async function read(
  auth: Auth,
  counter: ReturnType<typeof countingD1>,
  request: Request,
): Promise<number> {
  counter.count.queries = 0;
  counter.count.sql.length = 0;
  const found = await auth.session(request);
  expect(found?.user.email).toBe(EMAIL);
  return counter.count.queries;
}

/**
 * The scene of T10-1 (`later` false) or T10-2 (`later` true) on the binding of `counter`. The
 * first sign-up writes the user in the session's millisecond. A later sign-in starts 1 s after
 * the last user write. Returns the token of the last session.
 */
async function scene(auth: Auth, later: boolean): Promise<string> {
  current = START;
  let token = await signIn(auth);
  if (later) {
    current = new Date(START.getTime() + 1000);
    token = await signIn(auth);
  }
  return token;
}

beforeEach(async () => {
  await env.DB.batch(Object.values(TABLES).map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
  await env.DB.prepare("DELETE FROM ta_limit").run();
  mail.length = 0;
});

describe("the D1 queries of one session read (plan 16a, D5)", () => {
  it("T10-1: a new user on a warm instance reads 3 queries", async () => {
    const counter = countingD1(env.DB);
    const auth = engine(counter.db);
    const token = await scene(auth, false);
    // Warm: the instance has served one request before the count.
    await auth.session(withCookie(token));
    expect(await read(auth, counter, withCookie(token))).toBe(PINS.newUser);
    // The session, the user, and the end rows of `revokedFor`.
    expect(counter.count.sql).toHaveLength(PINS.newUser);
  });

  it("T10-2: a later sign-in on a warm instance reads 2 queries", async () => {
    const counter = countingD1(env.DB);
    const auth = engine(counter.db);
    const token = await scene(auth, true);
    await auth.session(withCookie(token));
    expect(await read(auth, counter, withCookie(token))).toBe(PINS.laterSignIn);
  });

  it("T10-3: an adapter and an engine built per request read 1 more query each", async () => {
    // New user: the session of the first scene is read by a new engine.
    const first = engine(env.DB);
    const newToken = await scene(first, false);
    const a = countingD1(env.DB);
    expect(await read(engine(a.db), a, withCookie(newToken))).toBe(PINS.perRequestNewUser);
    expect(a.count.sql.some((s) => s.includes("ta_meta"))).toBe(true);

    await env.DB.batch(Object.values(TABLES).map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
    const laterToken = await scene(first, true);
    const b = countingD1(env.DB);
    expect(await read(engine(b.db), b, withCookie(laterToken))).toBe(PINS.perRequestLaterSignIn);
    expect(b.count.sql.some((s) => s.includes("ta_meta"))).toBe(true);
  });

  it("T10-4: a bearer token reads the same count as T10-2", async () => {
    const counter = countingD1(env.DB);
    const auth = engine(counter.db);
    const token = await scene(auth, true);
    await auth.session(withBearer(token));
    expect(await read(auth, counter, withBearer(token))).toBe(PINS.laterSignIn);
  });
});
