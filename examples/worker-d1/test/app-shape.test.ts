import { createExecutionContext, env, waitOnExecutionContext } from "cloudflare:test";
import type { AuthConfig, MailMessage, SignInPageInput } from "@authtempo/core";
import { SoftAuthenticator } from "@authtempo/core/testing";
import { createHandoff, type HandoffOpener } from "@authtempo/handoff";
import { beforeEach, expect, it } from "vitest";
import { createWorker, type Env } from "../src/index";

/**
 * An app with a desktop client and a web client, on the D1 of this example
 * (plan 16a Task 12). The two clients sign in through one handoff: the
 * desktop app through its scheme, the web client through an https page on
 * its own origin. The sign-in page is the app's own page with the email code
 * and the passkey. The magic link is off, the passkey list is EdDSA and
 * ES256, and the browser session is single-use. No browser runs: the test
 * reads the page HTML and sends the requests that its script sends.
 *
 * Each request goes through the Worker of src/index.ts on a view of the D1
 * binding that counts the statements of that request (row T12-15).
 */

const BASE = "https://example.test";
const WEB = "https://web.example.test";
const DESKTOP_REDIRECT = "exampleapp://auth";
const WEB_REDIRECT = `${WEB}/callback`;
const COOKIE = "__Host-tempo_session";
/** D1 Free allows 50 queries per invocation (D1 limits page, read 2026-10-21). */
const D1_FREE_QUERIES = 50;

// The clock of core. Each request comes 1 s after the one before it, so a
// sign-in is always later than the start before it, and a start is always
// later than the sign-in before it. The single-use rule compares these times.
let now = Date.now();
const clock = { now: () => new Date(now) };

/**
 * The app's own sign-in page: an email field, a code field, and a passkey
 * button. Its one script carries the nonce of the page policy. It reads the
 * paths from data attributes, so no value of the input goes into the script.
 */
function signInPage(input: SignInPageInput): string {
  const attr = (s: string) =>
    s
      .replaceAll("&", "&amp;")
      .replaceAll('"', "&quot;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;");
  const passkey = input.methods.passkey
    ? '<button id="passkey" type="button">Sign in with a passkey</button>'
    : "";
  // The link form only while core serves the link routes, as an app page does. With `magicLink: false` it is absent.
  const link = input.methods.magicLink
    ? '<form id="magic-link"><input name="email" type="email" required><button type="submit">Email me a link</button></form>'
    : "";
  const linkScript = input.methods.magicLink
    ? `  var ml = document.getElementById("magic-link");
  ml.addEventListener("submit", function (e) {
    e.preventDefault();
    post("/magic-link/request", { email: ml.elements.email.value, next: cont }).then(function (res) {
      say(res.ok ? "Check your email for a sign-in link." : "The request was not accepted.");
    });
  });
`
    : "";
  return `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Sign in to ${attr(input.appName)}</title></head>
<body data-base="${attr(input.basePath)}" data-continue="${attr(input.continuePath)}">
<form id="code-form">
<input name="email" type="email" autocomplete="email" required>
<input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}">
<button type="submit">Continue</button>
</form>
${passkey}
${link}
<p id="say" role="status"></p>
<script nonce="${attr(input.nonce)}">
(function () {
  var base = document.body.dataset.base;
  var cont = document.body.dataset.continue;
  var say = function (t) { document.getElementById("say").textContent = t; };
  var post = function (path, body) {
    return fetch(base + path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  };
  var form = document.getElementById("code-form");
  form.addEventListener("submit", function (e) {
    e.preventDefault();
    var email = form.elements.email.value;
    var code = form.elements.code.value;
    if (!code) {
      post("/otp/request", { email: email }).then(function (res) {
        say(res.ok ? "Check your email for a code." : "The request was not accepted.");
      });
      return;
    }
    post("/otp/verify", { email: email, code: code }).then(function (res) {
      if (res.ok) location.href = cont; else say("The code was not accepted.");
    });
  });
${linkScript}  var key = document.getElementById("passkey");
  if (key) key.addEventListener("click", function () {
    post("/passkey/authenticate/options", {}).then(function (res) { return res.json(); }).then(function (options) {
      return navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) });
    }).then(function (cred) {
      return post("/passkey/authenticate/verify", { response: cred.toJSON() });
    }).then(function (res) {
      if (res.ok) location.href = cont; else say("The passkey was not accepted.");
    });
  });
})();
</script>
</body>
</html>
`;
}

/** The config of the app shape: the `more` of `createWorker`. */
const appConfig = (): Partial<AuthConfig> => ({
  baseURL: BASE,
  trustedOrigins: [BASE, WEB],
  clock,
  passkey: { rpID: "example.test", rpName: "Example", origins: [BASE], algorithms: [-8, -7] },
  magicLink: false,
  emailOtp: {},
  jwtMint: false,
  handoff: {
    schemes: ["exampleapp://"],
    redirects: [WEB_REDIRECT],
    clients: { electron: [DESKTOP_REDIRECT], web: [WEB_REDIRECT] },
    browserSession: "single-use",
    signInPage,
  },
});

const mails: MailMessage[] = [];
const app = createWorker(
  {
    async send(m) {
      mails.push(m);
    },
  },
  undefined,
  appConfig,
);

// The D1 view that counts the statements of one request, as D1 counts its
// queries: a prepared statement at run, all, first, and raw; each statement
// of a batch; each statement of an exec. The form of `countingD1` of the
// tests of @authtempo/adapter-d1. A copy: `authtempo init` copies this folder
// into an app, so this file imports nothing from outside it.
const RAW = Symbol("raw");
let queries = 0;
function counted(db: D1Database): D1Database {
  const wrap = (s: D1PreparedStatement): D1PreparedStatement =>
    new Proxy(s, {
      get(target, key) {
        if (key === RAW) return target;
        if (key === "bind") return (...values: unknown[]) => wrap(target.bind(...values));
        if (key === "run" || key === "all" || key === "first" || key === "raw")
          return (...args: unknown[]) => {
            queries += 1;
            return (target[key] as (...a: unknown[]) => unknown).apply(target, args);
          };
        const value = Reflect.get(target, key);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
  return new Proxy(db, {
    get(target, key) {
      if (key === "prepare") return (sql: string) => wrap(target.prepare(sql));
      if (key === "batch")
        return (statements: D1PreparedStatement[]) => {
          queries += statements.length;
          return target.batch(
            statements.map((s) => (s as unknown as Record<symbol, D1PreparedStatement>)[RAW] ?? s),
          );
        };
      if (key === "exec")
        return (text: string) => {
          queries += text.split(";").filter((s) => s.trim().length > 0).length;
          return target.exec(text);
        };
      const value = Reflect.get(target, key);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}
const appEnv: Env = { DB: counted(env.DB), BASE_URL: env.BASE_URL, AUTH_SECRET: env.AUTH_SECRET };

/** The D1 count of each request of this file, by row (T12-15). */
const budget: { row: string; request: string; queries: number }[] = [];
let row = "";
beforeEach(({ task }) => {
  row = task.name.slice(0, task.name.indexOf(" "));
});

/** One request to the Worker, 1 s after the last, with its D1 count. */
async function send(request: Request): Promise<Response> {
  now += 1000;
  queries = 0;
  const ctx = createExecutionContext();
  const res = await app.fetch(request, appEnv, ctx);
  await waitOnExecutionContext(ctx);
  budget.push({
    row,
    request: `${request.method} ${new URL(request.url).pathname}`,
    queries,
  });
  return res;
}

/** A system browser: its own address and its session cookie jar. */
interface Browser {
  ip: string;
  cookie: string;
}
let browsers = 0;
const newBrowser = (): Browser => ({ ip: `198.51.100.${++browsers}`, cookie: "" });

async function visit(b: Browser, url: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  headers.set("cf-connecting-ip", b.ip);
  if (b.cookie) headers.set("cookie", b.cookie);
  const res = await send(
    new Request(url, {
      method: init.method ?? "GET",
      headers,
      ...(init.body !== undefined ? { body: init.body } : {}),
    }),
  );
  for (const line of res.headers.getSetCookie()) {
    const pair = line.split(";")[0] ?? "";
    if (pair.startsWith(`${COOKIE}=`)) b.cookie = pair === `${COOKIE}=` ? "" : pair;
  }
  return res;
}

/** A call of the page script: same origin, JSON. */
const postJson = (b: Browser, path: string, body: unknown) =>
  visit(b, `${BASE}${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", origin: BASE },
    body: JSON.stringify(body),
  });

/** A form post of the confirm page. */
const postForm = (b: Browser, path: string, fields: Record<string, string>) =>
  visit(b, `${BASE}${path}`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", origin: BASE },
    body: new URLSearchParams(fields).toString(),
  });

interface Page {
  html: string;
  base: string;
  continuePath: string;
  nonce: string;
}

const fromAttr = (s: string) => s.replaceAll("&quot;", '"').replaceAll("&amp;", "&");

/** The values of the app's sign-in page, or null for another page. */
function readPage(html: string): Page | null {
  const base = /data-base="([^"]*)"/.exec(html)?.[1];
  const cont = /data-continue="([^"]*)"/.exec(html)?.[1];
  const nonce = /<script nonce="([^"]+)">/.exec(html)?.[1];
  if (base === undefined || cont === undefined || nonce === undefined) return null;
  return { html, base: fromAttr(base), continuePath: fromAttr(cont), nonce: fromAttr(nonce) };
}

const handoffIdOf = (page: Page) => new URL(page.continuePath, BASE).searchParams.get("h") ?? "";

/** The email code of the page: the request, the code from the mail, the verify. */
async function codeSignIn(b: Browser, page: Page, email: string): Promise<void> {
  const ask = await postJson(b, `${page.base}/otp/request`, { email });
  expect(ask.status).toBe(200);
  const text = mails.filter((m) => m.to === email).at(-1)?.text ?? "";
  const code = /\b(\d{6})\b/.exec(text)?.[1];
  const res = await postJson(b, `${page.base}/otp/verify`, { email, code });
  expect(res.status).toBe(200);
  expect(b.cookie).not.toBe("");
}

/** The passkey button of the page: the options, the soft key, the verify. Answers the verify status. */
async function passkeySignIn(b: Browser, page: Page, soft: SoftAuthenticator): Promise<number> {
  const o = await postJson(b, `${page.base}/passkey/authenticate/options`, {});
  expect(o.status).toBe(200);
  const { challenge } = (await o.json()) as { challenge: string };
  const response = await soft.authenticate(challenge);
  const res = await postJson(b, `${page.base}/passkey/authenticate/verify`, { response });
  return res.status;
}

/**
 * The browser after a sign-in on the page: the script visits the continue
 * path, which shows the confirm page; the person presses its button. Answers
 * the location of the 302.
 */
async function confirm(b: Browser, page: Page): Promise<string | null> {
  const shown = await visit(b, `${BASE}${page.continuePath}`);
  expect(shown.status).toBe(200);
  const html = await shown.text();
  const action = fromAttr(/<form method="post" action="([^"]+)">/.exec(html)?.[1] ?? "");
  const h = fromAttr(/name="h" value="([^"]+)"/.exec(html)?.[1] ?? "");
  expect(h).toBe(handoffIdOf(page));
  const pressed = await postForm(b, action, { h });
  expect(pressed.status).toBe(302);
  return pressed.headers.get("location");
}

interface Played {
  browser: Browser;
  /** The session cookie of the browser after the sign-in, before the continue. */
  signedInCookie: string;
  page: Page;
}

/**
 * An opener that plays the browser and the page: the start, a sign-in on the
 * page, the confirm. `signIn` is the method of the page; the email code by
 * default. `edit` changes the returned URL, as an attacker in between can.
 */
function pageOpener(
  email: string,
  options: {
    signIn?: (b: Browser, page: Page) => Promise<void>;
    edit?: (url: string) => string;
  } = {},
): HandoffOpener & { played: Played[] } {
  const played: Played[] = [];
  return {
    played,
    async open(url) {
      const b = newBrowser();
      const start = await visit(b, url);
      if (start.status !== 200) return null;
      const page = readPage(await start.text());
      if (!page) throw new Error("the start did not answer the sign-in page");
      await (options.signIn ?? ((br, p) => codeSignIn(br, p, email)))(b, page);
      played.push({ browser: b, signedInCookie: b.cookie, page });
      const location = await confirm(b, page);
      return location && options.edit ? options.edit(location) : location;
    },
  };
}

/** The app's fetch to the API: no cookie. `origin` is the Origin of a web client. */
function appFetch(origin?: string) {
  const redeems: { body: string; res: Response }[] = [];
  const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = input instanceof Request ? input.url : String(input);
    const headers = new Headers(init?.headers);
    headers.set("cf-connecting-ip", "203.0.113.9");
    if (origin) headers.set("origin", origin);
    const body = typeof init?.body === "string" ? init.body : undefined;
    // Method, headers, and body only: the Request of workerd needs no credentials field.
    const res = await send(
      new Request(url, {
        method: init?.method ?? "GET",
        headers,
        ...(body !== undefined ? { body } : {}),
      }),
    );
    if (new URL(url).pathname === "/auth/handoff/redeem") redeems.push({ body: body ?? "", res });
    return res;
  }) as typeof globalThis.fetch;
  return { fetch, redeems };
}

const base64Url = (bytes: ArrayBuffer) =>
  btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");

async function pkce(): Promise<{ verifier: string; challenge: string }> {
  const verifier = base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer);
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return { verifier, challenge: base64Url(digest) };
}

/** A start URL with the parameters as given, in their order. */
const startUrl = (params: [string, string][]) =>
  `${BASE}/auth/handoff/start?${new URLSearchParams(params).toString()}`;

/** A start of the desktop client with a fresh PKCE pair and state. */
async function desktopStart(redirect = DESKTOP_REDIRECT, client = "electron") {
  const { verifier, challenge } = await pkce();
  const state = base64Url(crypto.getRandomValues(new Uint8Array(32)).buffer);
  return {
    verifier,
    url: startUrl([
      ["challenge", challenge],
      ["redirect", redirect],
      ["state", state],
      ["client", client],
    ]),
  };
}

const count = async (sql: string, ...values: unknown[]) =>
  Number(
    await env.DB.prepare(sql)
      .bind(...values)
      .first("n"),
  );
const startRows = () =>
  count(
    "SELECT count(*) AS n FROM ta_verification WHERE purpose = 'handoff-code' AND identifier = 'start'",
  );
const codeRows = () =>
  count(
    "SELECT count(*) AS n FROM ta_verification WHERE purpose = 'handoff-code' AND identifier <> 'start'",
  );

const redeem = (code: string, verifier: string) =>
  send(
    new Request(`${BASE}/auth/handoff/redeem`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": "203.0.113.10" },
      body: JSON.stringify({ code, verifier }),
    }),
  );

const errorOf = async (res: Response) => [res.status, await res.json()];

/** The desktop flow of T12-2: the result, the opener, and the redeems. */
async function desktopFlow(email: string) {
  const opener = pageOpener(email);
  const { fetch, redeems } = appFetch();
  const handoff = createHandoff({
    baseURL: BASE,
    redirect: DESKTOP_REDIRECT,
    client: "electron",
    opener,
    fetch,
  });
  const result = await handoff.signIn();
  return { result, opener, redeems };
}

it("T12-1 own page: the start shows the app's page under its nonce, with no link form", async () => {
  const { url } = await desktopStart();
  // A ConfigError at createAuth would throw here: the Worker builds auth on its first request.
  const res = await visit(newBrowser(), url);
  expect(res.status).toBe(200);
  const policy = res.headers.get("content-security-policy") ?? "";
  const html = await res.text();
  const page = readPage(html);
  expect(page).not.toBeNull();
  if (!page) return;
  expect(policy).toContain(`script-src 'nonce-${page.nonce}'`);
  expect(policy).toContain("connect-src 'self'");
  expect(html).toContain('<form id="code-form">');
  expect(html).toContain('name="code"');
  expect(html).toContain('id="passkey"');
  expect(page.base).toBe("/auth");
  expect(page.continuePath).toMatch(/^\/auth\/handoff\/continue\?h=hs_[A-Za-z0-9_-]{43}$/);
  expect(html).not.toContain("magic-link");
});

it("T12-2 desktop flow: the code makes an electron session, and the browser session ends", async () => {
  const email = "desktop@example.com";
  const { result, opener, redeems } = await desktopFlow(email);
  expect(result.ok).toBe(true);
  if (!result.ok) return;
  expect(result.value.session.client).toBe("electron");
  expect(result.value.user.email).toBe(email);
  expect(redeems).toHaveLength(1);
  const played = opener.played[0];
  if (!played) throw new Error("the opener did not run");
  // The continue cleared the cookie, and the row of the browser session is gone.
  expect(played.browser.cookie).toBe("");
  const sessions = await env.DB.prepare("SELECT client FROM ta_session WHERE user_id = ?")
    .bind(result.value.user.id)
    .all<{ client: string | null }>();
  expect(sessions.results).toEqual([{ client: "electron" }]);
  const old = await send(new Request(`${BASE}/me`, { headers: { cookie: played.signedInCookie } }));
  expect(old.status).toBe(401);
  const me = await send(
    new Request(`${BASE}/me`, { headers: { authorization: `Bearer ${result.value.token}` } }),
  );
  expect(await me.json()).toEqual({ email });
});

it("T12-3 web flow: the code goes to the web page, and the redeem gets its CORS answer", async () => {
  const email = "web@example.com";
  const opener = pageOpener(email);
  const { fetch, redeems } = appFetch(WEB);
  const handoff = createHandoff({
    baseURL: BASE,
    redirect: WEB_REDIRECT,
    client: "web",
    opener,
    fetch,
  });
  const result = await handoff.signIn();
  expect(result.ok).toBe(true);
  if (!result.ok) return;
  expect(result.value.session.client).toBe("web");
  expect(redeems).toHaveLength(1);
  expect(redeems[0]?.res.headers.get("access-control-allow-origin")).toBe(WEB);
});

it("T12-4 unknown client: a label outside the map answers invalid_body", async () => {
  const before = await startRows();
  const { url } = await desktopStart(DESKTOP_REDIRECT, "cli");
  const res = await visit(newBrowser(), url);
  expect(await errorOf(res)).toEqual([400, { error: "invalid_body" }]);
  expect(await startRows()).toBe(before);
});

it("T12-5 wrong label: electron with the web redirect answers invalid_body and writes no start row", async () => {
  const before = await startRows();
  const { url } = await desktopStart(WEB_REDIRECT, "electron");
  const res = await visit(newBrowser(), url);
  expect(await errorOf(res)).toEqual([400, { error: "invalid_body" }]);
  expect(await startRows()).toBe(before);
});

it("T12-6 redirect near misses: a changed case, a longer path, and a fragment answer invalid_body", async () => {
  const before = await startRows();
  for (const redirect of [`${WEB}/callbacK`, `${WEB_REDIRECT}/x`, `${WEB_REDIRECT}#f`]) {
    const { url } = await desktopStart(redirect, "web");
    const res = await visit(newBrowser(), url);
    expect([redirect, ...(await errorOf(res))]).toEqual([redirect, 400, { error: "invalid_body" }]);
  }
  expect(await startRows()).toBe(before);
});

it("T12-7 changed state: one changed character answers state_mismatch, and no redeem runs", async () => {
  const flip = (url: string) => {
    const state = /[?&]state=([^&]+)/.exec(url)?.[1] ?? "";
    const last = state.at(-1) === "A" ? "B" : "A";
    expect(state).toHaveLength(43);
    return url.replace(`state=${state}`, `state=${state.slice(0, -1)}${last}`);
  };
  const opener = pageOpener("state@example.com", { edit: flip });
  const { fetch, redeems } = appFetch();
  const handoff = createHandoff({
    baseURL: BASE,
    redirect: DESKTOP_REDIRECT,
    client: "electron",
    opener,
    fetch,
  });
  expect(await handoff.signIn()).toEqual({ ok: false, code: "state_mismatch", status: 0 });
  expect(opener.played).toHaveLength(1);
  expect(redeems).toHaveLength(0);
});

it("T12-8 code twice: a second redeem of the code of the desktop flow answers invalid_token", async () => {
  const { result, redeems } = await desktopFlow("twice@example.com");
  expect(result.ok).toBe(true);
  const first = JSON.parse(redeems[0]?.body ?? "{}") as { code: string; verifier: string };
  expect(first.code).toMatch(/^hc_/);
  expect(await errorOf(await redeem(first.code, first.verifier))).toEqual([
    400,
    { error: "invalid_token" },
  ]);
});

it("T12-9 other verifier: A's code with B's verifier answers invalid_token and spends A's code", async () => {
  const a = await desktopStart();
  const b = await desktopStart();
  const startB = await visit(newBrowser(), b.url);
  expect(startB.status).toBe(200);
  const opener = pageOpener("verifier@example.com");
  const location = await opener.open(a.url, DESKTOP_REDIRECT);
  const code = new URL((location ?? "").replace(DESKTOP_REDIRECT, `${BASE}/`)).searchParams.get(
    "code",
  );
  expect(code).toMatch(/^hc_/);
  expect(await errorOf(await redeem(code ?? "", b.verifier))).toEqual([
    400,
    { error: "invalid_token" },
  ]);
  // Spent: the right verifier gets nothing now, and the row holds its consume time.
  expect(await errorOf(await redeem(code ?? "", a.verifier))).toEqual([
    400,
    { error: "invalid_token" },
  ]);
  const hash = Array.from(
    new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(code ?? ""))),
    (x) => x.toString(16).padStart(2, "0"),
  ).join("");
  expect(
    await count(
      "SELECT count(*) AS n FROM ta_verification WHERE value_hash = ? AND consumed_at IS NOT NULL",
      hash,
    ),
  ).toBe(1);
});

it("T12-10 abandon: a session from start A gets the sign-in page on each handoff route of start B", async () => {
  const b = newBrowser();
  const a = await desktopStart();
  const pageA = readPage(await (await visit(b, a.url)).text());
  if (!pageA) throw new Error("no page for start A");
  await codeSignIn(b, pageA, "abandon@example.com");
  const cookieA = b.cookie;
  const codes = await codeRows();
  // Start B in the same browser, with the cookie of A.
  const startB = await visit(b, (await desktopStart()).url);
  expect(startB.status).toBe(200);
  const pageB = readPage(await startB.text());
  if (!pageB) throw new Error("start B did not answer the sign-in page");
  const h = handoffIdOf(pageB);
  expect(h).not.toBe(handoffIdOf(pageA));
  const shown = await visit(b, `${BASE}${pageB.continuePath}`);
  expect(shown.status).toBe(200);
  expect(readPage(await shown.text())?.continuePath).toBe(pageB.continuePath);
  const pressed = await postForm(b, `${pageB.base}/handoff/continue`, { h });
  expect(pressed.status).toBe(200);
  expect(readPage(await pressed.text())?.continuePath).toBe(pageB.continuePath);
  expect(b.cookie).toBe(cookieA);
  expect(await codeRows()).toBe(codes);
});

it("T12-11 confirm replay: the old cookie of the desktop flow mints no second code", async () => {
  const { result, opener } = await desktopFlow("replay@example.com");
  expect(result.ok).toBe(true);
  const played = opener.played[0];
  if (!played) throw new Error("the opener did not run");
  const codes = await codeRows();
  const b: Browser = { ip: played.browser.ip, cookie: played.signedInCookie };
  // The same post again: the start row is spent, so no page renders for its id.
  const again = await postForm(b, `${played.page.base}/handoff/continue`, {
    h: handoffIdOf(played.page),
  });
  expect(again.status).toBe(302);
  expect(again.headers.get("location")).toBe(`${BASE}/?auth_error=invalid_token`);
  // A new start in the same browser: the old cookie opens nothing, so the confirm post gets the sign-in page.
  b.cookie = played.signedInCookie;
  const startC = await visit(b, (await desktopStart()).url);
  expect(startC.status).toBe(200);
  const pageC = readPage(await startC.text());
  if (!pageC) throw new Error("start C did not answer the sign-in page");
  b.cookie = played.signedInCookie;
  const pressed = await postForm(b, `${pageC.base}/handoff/continue`, { h: handoffIdOf(pageC) });
  expect(pressed.status).toBe(200);
  expect(readPage(await pressed.text())?.continuePath).toBe(pageC.continuePath);
  expect(await codeRows()).toBe(codes);
});

it("T12-12 magic link: the request route answers not_found and sends no mail", async () => {
  const sent = mails.length;
  const res = await postJson(newBrowser(), "/auth/magic-link/request", {
    email: "link@example.com",
  });
  expect(await errorOf(res)).toEqual([404, { error: "not_found" }]);
  expect(mails.length).toBe(sent);
});

/** A fresh session by the email code, outside a handoff, and its user id. */
async function freshSession(email: string): Promise<{ b: Browser; userId: string }> {
  const b = newBrowser();
  await codeSignIn(b, { html: "", base: "/auth", continuePath: "", nonce: "" }, email);
  const userId = await env.DB.prepare("SELECT id FROM ta_user WHERE email = ?")
    .bind(email)
    .first<string>("id");
  if (!userId) throw new Error("no user row");
  return { b, userId };
}

/** A registration of a new soft key on the session of `b`: the soft key and the verify answer. */
async function registerKey(b: Browser, algorithm: "ES256" | "RS256") {
  const soft = await SoftAuthenticator.create({ rpID: "example.test", origin: BASE, algorithm });
  const o = await postJson(b, "/auth/passkey/register/options", {});
  expect(o.status).toBe(200);
  const options = (await o.json()) as {
    challenge: string;
    user: { id: string };
    pubKeyCredParams: { alg: number }[];
  };
  const userHandle = Uint8Array.from(
    atob(options.user.id.replaceAll("-", "+").replaceAll("_", "/")),
    (c) => c.charCodeAt(0),
  );
  const response = await soft.register(options.challenge, userHandle);
  const res = await postJson(b, "/auth/passkey/register/verify", { response });
  return { soft, res, offered: options.pubKeyCredParams.map((p) => p.alg) };
}

const passkeyRows = (userId: string) =>
  count("SELECT count(*) AS n FROM ta_passkey WHERE user_id = ?", userId);

it("T12-13 RS256 registration: a key outside the list answers passkey_algorithm and is not stored", async () => {
  const { b, userId } = await freshSession("rsa@example.com");
  const { res, offered } = await registerKey(b, "RS256");
  expect(await errorOf(res)).toEqual([400, { error: "passkey_algorithm" }]);
  expect(await passkeyRows(userId)).toBe(0);
  // The browser makes a key from the offer, but core does not trust it: the refusal above is the guard.
  expect(offered).toEqual([-8, -7]);
});

it("T12-14 ES256 registration: the key registers, then signs in on the page of a handoff", async () => {
  const email = "es256@example.com";
  const { b, userId } = await freshSession(email);
  const { soft, res } = await registerKey(b, "ES256");
  expect(res.status).toBe(200);
  expect(await passkeyRows(userId)).toBe(1);
  let verified = 0;
  const opener = pageOpener(email, {
    signIn: async (br, page) => {
      verified = await passkeySignIn(br, page, soft);
    },
  });
  const { fetch } = appFetch();
  const handoff = createHandoff({
    baseURL: BASE,
    redirect: DESKTOP_REDIRECT,
    client: "electron",
    opener,
    fetch,
  });
  const result = await handoff.signIn();
  expect(verified).toBe(200);
  expect(result.ok).toBe(true);
  if (!result.ok) return;
  expect(result.value.user.email).toBe(email);
  expect(result.value.session.client).toBe("electron");
});

// T12-15. The largest count of one request is 14: `POST /auth/handoff/continue` with the end of
// the browser session, and `POST /auth/passkey/authenticate/verify`. The redeem takes 12, the
// email code verify 11. The Worker keeps one auth instance, so no count holds the schema version
// read of a cold start (the first start of the file took 3, the others 2). Measured on 2026-12-03
// at 15:58:59 CST on the owner's Mac, 18 CPUs (`sysctl -n hw.ncpu`). `uptime` in the same shell
// call as the run: load averages 2.13 5.74 12.49 (1, 5, and 15 minutes). The one-minute load was
// below the CPU count, so the run counts.
it("T12-15 the budget: each request above stays at or under the 50 queries of D1 Free", () => {
  const rows = new Set(budget.map((b) => b.row));
  for (let i = 1; i <= 14; i++) expect(rows.has(`T12-${i}`), `T12-${i}`).toBe(true);
  expect(budget.filter((b) => b.queries > D1_FREE_QUERIES)).toEqual([]);
});
