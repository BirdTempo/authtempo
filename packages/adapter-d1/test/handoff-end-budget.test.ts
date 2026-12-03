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
//
// The cost of the OAuth client links (fix round 1, ruling T8-R2). Each link of the browser
// session costs 1 query (its outbox row), and the links cost 1 more delete together. The end
// writes the rows of at most 20 links (`HANDOFF_END_LINKS`), as the operator end does. The other
// links stay with no session, and the sweep makes their logouts. So the continue takes 15 + K + 1
// queries for K links up to 20, and 36 at most for any count. Measured on 2026-12-03 at 15:22 CST,
// 18 CPUs, `uptime` load averages 13.73 28.09 26.70: one link 17, 25 links 36. The one-minute
// load was below the CPU count, so the run counts. Before the bound (15:22 CST, load 17.38),
// one link took 17, and 25 links met query 51: the continue answered 500.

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
  /** The end with one client link: 15 + 1 outbox row + 1 delete of the links. */
  oneLink: 17,
  /** The end with `BOUND + 5` client links: 15 + 20 outbox rows + 1 delete of the links. */
  overBound: 36,
};

/** `HANDOFF_END_LINKS` of core: the most links whose logouts the continue writes. */
const BOUND = 20;
const REDIRECT = "https://client.example.com/callback";

let current = START;
const clock = { now: () => current };
const mail: string[] = [];

/**
 * One engine on `db`: the adapter, the D1 limiter, the email code, the handoff, and the end
 * hook. `oauth` adds the OAuth provider. `open` replaces the D1 limiter with one that allows
 * all, for the setup of many clients: the register route has a limit.
 */
function engine(
  db: D1Database,
  browserSession: "keep" | "single-use",
  options: { oauth?: boolean; open?: boolean } = {},
) {
  const input: AuthConfig = {
    baseURL: BASE,
    secret: "0123456789abcdef0123456789abcdef",
    trustedOrigins: [APP_ORIGIN],
    storage: createD1Adapter(db),
    limiter: options.open ? { allow: async () => true } : createD1Limiter(db, clock),
    clock,
    mail: { send: async (m) => void mail.push(m.text) },
    emailOtp: {},
    handoff: { schemes: ["consumera://"], browserSession },
    hooks: { session: { afterEnd: () => {} } },
    ...(options.oauth
      ? {
          oauth: {
            resources: [`${BASE}/mcp`],
            scopes: { "mcp:read": "Read" },
            registration: { cimd: false, dynamic: true },
            // The continue delivers no logout: the sweep does. So no post is sent here.
            fetch: (async () => new Response(null, { status: 200 })) as typeof fetch,
          },
        }
      : {}),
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

/**
 * A client of the register route, and an ID token of it in the session of `cookie`: the token
 * step links the session to the client.
 */
async function link(auth: Auth, cookie: string, i: number): Promise<void> {
  const reg = await auth.handle(
    json("/auth/oauth/register", {
      redirect_uris: [REDIRECT],
      backchannel_logout_uri: `https://client.example.com/bc/${i}`,
    }),
  );
  if (reg.status !== 201) throw new Error(`register answered ${reg.status}`);
  const clientId = ((await reg.json()) as { client_id: string }).client_id;
  const verifier = base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer);
  const challenge = base64Url(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)),
  );
  const query = new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: REDIRECT,
    code_challenge: challenge,
    code_challenge_method: "S256",
    scope: "openid mcp:read",
    resource: `${BASE}/mcp`,
    state: "st-1",
    nonce: "n-1",
  });
  const page = await auth.handle(
    new Request(`${BASE}/auth/oauth/authorize?${query}`, { headers: { cookie } }),
  );
  let location = page.headers.get("location");
  if (page.status === 200) {
    const id = /name="request_id" value="(oq_[A-Za-z0-9_-]{43})"/.exec(await page.text())?.[1];
    const done = await auth.handle(
      new Request(`${BASE}/auth/oauth/authorize`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", origin: BASE, cookie },
        body: new URLSearchParams({ request_id: id ?? "", decision: "allow" }).toString(),
      }),
    );
    location = done.headers.get("location");
  }
  const code = new URL(location ?? "").searchParams.get("code");
  if (!code) throw new Error("no code");
  const res = await auth.handle(
    new Request(`${BASE}/auth/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        code_verifier: verifier,
        client_id: clientId,
        redirect_uri: REDIRECT,
        resource: `${BASE}/mcp`,
      }).toString(),
    }),
  );
  if (res.status !== 200) throw new Error(`token answered ${res.status}`);
}

const rows = async (table: string) =>
  Number(await env.DB.prepare(`SELECT count(*) AS n FROM ${table}`).first("n"));

/**
 * The queries of one continue on an engine built for the request. With `links` > 0, the
 * engines have the OAuth provider, and the browser session gets that many client links
 * before the continue.
 */
async function continueCount(browserSession: "keep" | "single-use", links = 0) {
  const oauth = links > 0;
  const { h, cookie } = await scene(engine(env.DB, browserSession, { oauth }));
  const setup = engine(env.DB, browserSession, { oauth, open: true });
  for (let i = 0; i < links; i++) await link(setup, cookie, i);
  expect(await rows("ta_oauth_session_client")).toBe(links);
  const counter = countingD1(env.DB);
  const res = await engine(counter.db, browserSession, { oauth }).handle(
    new Request(`${BASE}/auth/handoff/continue`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", origin: BASE, cookie },
      body: new URLSearchParams({ h }).toString(),
    }),
  );
  expect(res.status).toBe(302);
  expect(res.headers.get("location")).toMatch(/^consumera:\/\/auth\?code=hc_/);
  return {
    queries: counter.count.queries,
    sessions: await rows("ta_session"),
    outbox: await rows("ta_oauth_logout"),
    linksLeft: await rows("ta_oauth_session_client"),
  };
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

  it("T8-12 single-use, one client link: the end writes its logout", async () => {
    const r = await continueCount("single-use", 1);
    expect([r.sessions, r.outbox, r.linksLeft]).toEqual([0, 1, 0]);
    expect(r.queries).toBe(PINS.oneLink);
    expect(r.queries).toBeLessThanOrEqual(50);
  });

  it("T8-12 single-use, more links than the bound: the end writes 20 logouts and leaves the rest to the sweep", async () => {
    const r = await continueCount("single-use", BOUND + 5);
    expect([r.sessions, r.outbox, r.linksLeft]).toEqual([0, BOUND, 5]);
    expect(r.queries).toBe(PINS.overBound);
    expect(r.queries).toBeLessThanOrEqual(50);
  }, 120_000);
});
