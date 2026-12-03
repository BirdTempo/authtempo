import { describe, expect, it } from "vitest";
import type { AuthConfig, MailMessage } from "../src/config.js";
import { createAuth } from "../src/create-auth.js";
import type { AuthEvent } from "../src/observe/port.js";
import { randomBase64Url, sha256Base64Url } from "../src/primitives/crypto.js";
import type { SessionRow } from "../src/schema.js";
import { createMemoryAdapter } from "../src/storage/memory.js";
import type { StorageAdapter } from "../src/storage/port.js";
import { APP_ORIGIN, BASE_URL, get, post, recordCredential } from "./helpers.js";

// Plan 16a Task 8, decision D3e: `handoff.browserSession: "single-use"`. Only a
// sign-in made for this handoff counts, and the continue ends the browser session.

const WEB = "https://web.example.com";
const CALLBACK = `${WEB}/callback`;
const EMAIL = "ada@example.com";
const COOKIE = "__Host-tempo_session";
type Handoff = NonNullable<AuthConfig["handoff"]>;

/** The config `C` of Task 7. */
const C: Handoff = {
  schemes: ["consumera://", "spare://"],
  redirects: [CALLBACK, `${WEB}/spare`],
  clients: { electron: ["consumera://auth"], web: [CALLBACK] },
};
/** The config `U` of the case table. */
const U: Handoff = { ...C, browserSession: "single-use" };

/**
 * The engine with a clock that moves by hand, the email code, the end hook,
 * and the events. `wrap` gives a view of the store, for the race rows.
 */
function world(handoff: Handoff = U, wrap?: (s: StorageAdapter) => StorageAdapter) {
  let current = new Date("2026-12-03T00:00:00.000Z");
  const clock = {
    now: () => current,
    advance(ms: number) {
      current = new Date(current.getTime() + ms);
    },
  };
  const mail: MailMessage[] = [];
  const events: AuthEvent[] = [];
  const ends: { session: SessionRow; reason: string }[] = [];
  const storage = createMemoryAdapter();
  const auth = createAuth({
    baseURL: BASE_URL,
    secret: "0123456789abcdef0123456789abcdef",
    trustedOrigins: [APP_ORIGIN, WEB],
    storage: wrap ? wrap(storage) : storage,
    mail: { send: async (m) => void mail.push(m) },
    clock,
    emailOtp: {},
    handoff,
    observe: { sink: { write: (batch) => void events.push(...batch) } },
    hooks: { session: { afterEnd: ({ session, reason }) => void ends.push({ session, reason }) } },
  });
  return { auth, storage, clock, mail, events, ends };
}
type World = ReturnType<typeof world>;

/** One sign-in by email code, as the sign-in page makes it. Answers the cookie of the browser. */
async function signIn(w: World): Promise<string> {
  const ask = await w.auth.handle(post("/auth/otp/request", { email: EMAIL }));
  expect(ask.status).toBe(200);
  const code = /\b(\d{6})\b/.exec(w.mail.at(-1)?.text ?? "")?.[1] ?? "";
  const res = await w.auth.handle(post("/auth/otp/verify", { email: EMAIL, code }));
  expect(res.status).toBe(200);
  const line = res.headers.getSetCookie().find((c) => c.startsWith(`${COOKIE}=`)) ?? "";
  const token = recordCredential(line.slice(COOKIE.length + 1).split(";")[0] ?? "");
  expect(token).toMatch(/^ts_/);
  return `${COOKIE}=${token}`;
}

/** An old session: an email code sign-in 1 second before the start. */
async function oldSession(w: World): Promise<string> {
  const cookie = await signIn(w);
  w.clock.advance(1000);
  return cookie;
}

/** The start of a handoff for the desktop label. Answers the verifier, the answer, and the id. */
async function start(w: World, cookie?: string) {
  const verifier = randomBase64Url(32);
  const query = new URLSearchParams({
    challenge: await sha256Base64Url(verifier),
    redirect: "consumera://auth",
    client: "electron",
  });
  const res = await w.auth.handle(get(`/auth/handoff/start?${query}`, cookie ? { cookie } : {}));
  const where = res.status === 302 ? (res.headers.get("location") ?? "") : await res.clone().text();
  const h = /continue\?h=(hs_[A-Za-z0-9_-]{43})/.exec(where)?.[1];
  if (!h) throw new Error(`no handoff id in the start answer ${res.status}`);
  return { verifier, res, h };
}

const continueGet = (w: World, h: string, cookie: string) =>
  w.auth.handle(get(`/auth/handoff/continue?h=${h}`, { cookie }));

const continuePost = (w: World, h: string, cookie: string) =>
  w.auth.handle(
    new Request(`${BASE_URL}/auth/handoff/continue`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", origin: BASE_URL, cookie },
      body: new URLSearchParams({ h }).toString(),
    }),
  );

/** The answer is the sign-in page of handoff `h`, with no confirm form. */
async function expectSignInPage(res: Response, h: string): Promise<void> {
  expect(res.status).toBe(200);
  const html = await res.text();
  expect(html).toContain(`data-continue="/auth/handoff/continue?h=${h}"`);
  expect(html).not.toContain('name="h"');
}

const codeRows = (w: World) =>
  w.storage.findMany("verification", [
    { field: "purpose", op: "eq", value: "handoff-code" },
    { field: "identifier", op: "ne", value: "start" },
  ]);

const startRows = (w: World) =>
  w.storage.findMany("verification", [
    { field: "purpose", op: "eq", value: "handoff-code" },
    { field: "identifier", op: "eq", value: "start" },
  ]);

/** The one session row of the browser, as the store holds it. */
async function browserRow(w: World): Promise<SessionRow> {
  const rows = await w.storage.findMany("session", []);
  expect(rows).toHaveLength(1);
  const row = rows[0];
  if (!row) throw new Error("no browser session");
  return row;
}

const sessionById = (w: World, id: string) =>
  w.storage.findOne("session", [{ field: "id", op: "eq", value: id }]);

const codeOf = (location: string) => /[?&]code=(hc_[A-Za-z0-9_-]{43})/.exec(location)?.[1] ?? "";

function redeem(code: string, verifier: string): Request {
  return new Request(`${BASE_URL}/auth/handoff/redeem`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ code, verifier }),
  });
}

/** The `session.end` events so far, as `[reason, count]`. */
async function sessionEnds(w: World) {
  await w.auth.observe.flush();
  return w.events.flatMap((e) => (e.name === "session.end" ? [[e.reason, e.count]] : []));
}

/** A start, then a sign-in on its page, then the continue. */
async function handOff(w: World, signInDelayMs: number) {
  const s = await start(w);
  w.clock.advance(signInDelayMs);
  const cookie = await signIn(w);
  const browser = await browserRow(w);
  const res = await continuePost(w, s.h, cookie);
  return { ...s, cookie, browser, cont: res };
}

describe("handoff.browserSession single-use: only a sign-in for this handoff counts (D3e rule 1)", () => {
  it("T8-1 old at start: the start shows the sign-in page, not a 302 to the confirm page", async () => {
    const w = world();
    const cookie = await oldSession(w);
    const { res, h } = await start(w, cookie);
    await expectSignInPage(res, h);
  });

  it("T8-2 old at the GET continue: the sign-in page, and no confirm form", async () => {
    const w = world();
    const cookie = await oldSession(w);
    const { h } = await start(w);
    await expectSignInPage(await continueGet(w, h, cookie), h);
  });

  it("T8-3 old at the POST continue: the sign-in page, no code row, and the start row unspent", async () => {
    const w = world();
    const cookie = await oldSession(w);
    const { h } = await start(w);
    await expectSignInPage(await continuePost(w, h, cookie), h);
    expect(await codeRows(w)).toHaveLength(0);
    const starts = await startRows(w);
    expect(starts).toHaveLength(1);
    expect(starts[0]?.consumedAt).toBeNull();
  });

  it("T8-4 abandon, then a new start: the session of start A opens nothing for start B (Review Focus 4)", async () => {
    const w = world();
    await start(w);
    const cookie = await signIn(w);
    // The person abandons start A: no continue. Later the app starts B in the same browser.
    w.clock.advance(1000);
    const b = await start(w, cookie);
    await expectSignInPage(b.res, b.h);
    await expectSignInPage(await continueGet(w, b.h, cookie), b.h);
    await expectSignInPage(await continuePost(w, b.h, cookie), b.h);
    expect(await codeRows(w)).toHaveLength(0);
  });

  it("T8-5 new passes: a sign-in after the start, and one in the same millisecond, mint a code", async () => {
    for (const delay of [1000, 0]) {
      const w = world();
      const { cont } = await handOff(w, delay);
      expect(cont.status, `delay ${delay}`).toBe(302);
      const location = cont.headers.get("location") ?? "";
      expect(location).toBe(`consumera://auth?code=${codeOf(location)}`);
      expect(codeOf(location)).not.toBe("");
    }
  });
});

describe("handoff.browserSession single-use: the continue ends the browser session (D3e rule 2)", () => {
  it("T8-6 the end: clears the cookie, deletes the browser session, and the redeem needs no browser row", async () => {
    const w = world();
    const { cont, browser, verifier } = await handOff(w, 1000);
    expect(cont.status).toBe(302);
    const cleared = cont.headers.getSetCookie().filter((c) => c.startsWith(`${COOKIE}=`));
    expect(cleared).toHaveLength(1);
    expect(cleared[0]).toMatch(new RegExp(`^${COOKIE}=;`));
    expect(cleared[0]).toContain("Max-Age=0");
    expect(await sessionById(w, browser.id)).toBeNull();
    expect(await codeRows(w)).toHaveLength(1);
    const res = await w.auth.handle(redeem(codeOf(cont.headers.get("location") ?? ""), verifier));
    expect(res.status).toBe(200);
    const id = ((await res.json()) as { session: { id: string } }).session.id;
    const made = await sessionById(w, id);
    expect(made?.freshAt?.getTime()).toBe((browser.freshAt ?? browser.createdAt).getTime());
    expect(made?.proved).toBe(browser.proved);
  });

  it("T8-7 hook and event: afterEnd runs once with the browser row and reason handoff; one session.end event", async () => {
    const w = world();
    const { cont, browser } = await handOff(w, 1000);
    expect(cont.status).toBe(302);
    expect(w.ends.map((e) => [e.session.id, e.reason])).toEqual([[browser.id, "handoff"]]);
    expect(w.ends[0]?.session).toEqual(browser);
    expect(await sessionEnds(w)).toEqual([["handoff", 1]]);
  });

  it("T8-8 check in the transaction: an engine call with an old session answers session_not_fresh and spends nothing", async () => {
    const w = world();
    await oldSession(w);
    const { h } = await start(w);
    const browser = await browserRow(w);
    const r = await w.auth.api.continueHandoff({
      handoffId: h,
      userId: browser.userId,
      sessionId: browser.id,
    });
    // Each failure of a Result carries the status of its code (`result.ts`).
    expect(r).toEqual({ ok: false, code: "session_not_fresh", status: 403 });
    expect(await codeRows(w)).toHaveLength(0);
    expect((await startRows(w))[0]?.consumedAt).toBeNull();
    expect(await sessionById(w, browser.id)).toEqual(browser);
  });

  it("T8-9 replay: the cookie of an ended session mints no code for a second start", async () => {
    const w = world();
    const first = await handOff(w, 1000);
    expect(first.cont.status).toBe(302);
    expect(await codeRows(w)).toHaveLength(1);
    w.clock.advance(1000);
    const second = await start(w);
    await expectSignInPage(await continuePost(w, second.h, first.cookie), second.h);
    expect(await codeRows(w)).toHaveLength(1);
  });

  it("T8-10 keep: an old session gets the confirm page and a code, and the session stays", async () => {
    const w = world(C);
    const cookie = await oldSession(w);
    const s = await start(w, cookie);
    expect(s.res.status).toBe(302);
    expect(s.res.headers.get("location")).toBe(`${BASE_URL}/auth/handoff/continue?h=${s.h}`);
    const page = await continueGet(w, s.h, cookie);
    expect(page.status).toBe(200);
    expect(await page.text()).toContain(`name="h" value="${s.h}"`);
    const browser = await browserRow(w);
    const cont = await continuePost(w, s.h, cookie);
    expect(cont.status).toBe(302);
    expect(codeOf(cont.headers.get("location") ?? "")).not.toBe("");
    expect(cont.headers.get("set-cookie")).toBeNull();
    expect(await sessionById(w, browser.id)).not.toBeNull();
    expect(w.ends).toEqual([]);
  });
});

/**
 * A view of the store that deletes the browser session at one point of the
 * continue, as a claim of the address would: before the transaction, or in
 * the transaction right after the claim check (statements of a claim can
 * land between two statements on D1). Each trap fires once.
 */
function raceStore(trap: { at: "before" | "after-check" | null; sessionId: string }) {
  return (inner: StorageAdapter): StorageAdapter => {
    const drop = (s: StorageAdapter) =>
      s.delete("session", [{ field: "id", op: "eq", value: trap.sessionId }]);
    const txView = (tx: StorageAdapter): StorageAdapter =>
      new Proxy(tx, {
        get(target, key, receiver) {
          if (key === "update")
            return async (...args: Parameters<StorageAdapter["update"]>) => {
              const n = await target.update(...args);
              if (trap.at === "after-check" && args[0] === "session") {
                trap.at = null;
                await drop(target);
              }
              return n;
            };
          return Reflect.get(target, key, receiver);
        },
      });
    return new Proxy(inner, {
      get(target, key, receiver) {
        if (key === "transaction")
          return async <T>(fn: (tx: StorageAdapter) => Promise<T>) => {
            if (trap.at === "before") {
              trap.at = null;
              await drop(target);
            }
            return target.transaction((tx) => fn(txView(tx)));
          };
        return Reflect.get(target, key, receiver);
      },
    });
  };
}

describe("handoff.browserSession single-use: a claim race", () => {
  for (const at of ["before", "after-check"] as const)
    it(`T8-11 claim race (${at}): no code, the error redirect, and no hook`, async () => {
      const trap: { at: "before" | "after-check" | null; sessionId: string } = {
        at: null,
        sessionId: "",
      };
      const w = world(U, raceStore(trap));
      const s = await start(w);
      const cookie = await signIn(w);
      const browser = await browserRow(w);
      Object.assign(trap, { at, sessionId: browser.id });
      const cont = await continuePost(w, s.h, cookie);
      expect(trap.at).toBeNull();
      expect(cont.status).toBe(302);
      // The default `appURL` is `baseURL`.
      expect(cont.headers.get("location")).toBe(`${BASE_URL}/?auth_error=invalid_token`);
      expect(await codeRows(w)).toHaveLength(0);
      expect(w.ends).toEqual([]);
      expect(await sessionEnds(w)).toEqual([]);
    });
});
