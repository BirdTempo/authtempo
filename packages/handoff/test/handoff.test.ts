import { HANDOFF_CLIENT_RE } from "@authtempo/core";
import { describe, expect, it } from "vitest";
import { createHandoff, HANDOFF_CLIENT_PATTERN } from "../src/handoff.js";
import { BASE_URL, countingFetch, makeServer, scriptedOpener } from "./harness.js";

const REDIRECT = "consumera://auth";

describe("createHandoff", () => {
  it("signs in through the browser and redeems a bearer session; a second sign-in uses a fresh pair", async () => {
    const server = makeServer();
    const opener = scriptedOpener(server);
    const handoff = createHandoff({
      baseURL: BASE_URL,
      redirect: REDIRECT,
      opener,
      fetch: server.fetch,
    });
    const r = await handoff.signIn();
    expect(r.ok && r.value.user.email).toBe("ada@example.com");
    expect(r.ok && r.value.token).toMatch(/^ts_/);
    const first = opener.opened[0] ?? "";
    expect(first).toMatch(
      new RegExp(
        `^${BASE_URL}/auth/handoff/start\\?challenge=[A-Za-z0-9_-]{43}&redirect=consumera%3A%2F%2Fauth&state=[A-Za-z0-9_-]{43}$`,
      ),
    );
    const r2 = await handoff.signIn();
    expect(r2.ok).toBe(true);
    expect(opener.opened[1]).not.toBe(first);
    expect(r2.ok && r2.value.token).not.toBe(r.ok && r.value.token);
    // Each sign-in leaves two sessions: the browser's cookie session and the app's bearer session.
    const sessions = await server.storage.findMany("session", []);
    expect(sessions).toHaveLength(4);
  });

  it("signs in with a dev redirect whose query holds an escape (the continue keeps the redirect byte for byte)", async () => {
    const server = makeServer();
    const handoff = createHandoff({
      baseURL: BASE_URL,
      redirect: "http://127.0.0.1:5000/auth?state=a%20b",
      opener: scriptedOpener(server),
      fetch: server.fetch,
    });
    expect(await handoff.signIn()).toMatchObject({ ok: true });
  });

  it("strips one trailing slash from baseURL in the start URL and the redeem (M-7)", async () => {
    const server = makeServer();
    const opener = scriptedOpener(server);
    const handoff = createHandoff({
      baseURL: `${BASE_URL}/`,
      redirect: REDIRECT,
      opener,
      fetch: server.fetch,
    });
    expect(handoff.startUrl("c")).toBe(
      `${BASE_URL}/auth/handoff/start?challenge=c&redirect=consumera%3A%2F%2Fauth`,
    );
    expect(await handoff.signIn()).toMatchObject({ ok: true });
    expect(opener.opened[0]?.startsWith(`${BASE_URL}/auth/handoff/start?`)).toBe(true);
  });

  it("is single flight: two calls make one open call and share the result (M-1)", async () => {
    const server = makeServer();
    const real = scriptedOpener(server);
    let opens = 0;
    const handoff = createHandoff({
      baseURL: BASE_URL,
      redirect: REDIRECT,
      opener: {
        open: async (url, redirect) => {
          opens++;
          await new Promise((r) => setTimeout(r, 20));
          return real.open(url, redirect);
        },
      },
      fetch: server.fetch,
    });
    const [a, b] = await Promise.all([handoff.signIn(), handoff.signIn()]);
    expect(opens).toBe(1);
    expect(a).toBe(b);
    expect(a.ok).toBe(true);
    // The slot clears at the end, so a later call starts a new sign-in.
    expect((await handoff.signIn()).ok).toBe(true);
    expect(opens).toBe(2);
  });

  it("answers cancelled when the opener returns null, and makes no redeem call", async () => {
    const server = makeServer();
    const calls: string[] = [];
    const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push(new Request(input, init).url);
      return server.fetch(input, init);
    }) as typeof globalThis.fetch;
    const handoff = createHandoff({
      baseURL: BASE_URL,
      redirect: REDIRECT,
      opener: { open: async () => null },
      fetch,
    });
    expect(await handoff.signIn()).toEqual({ ok: false, code: "cancelled", status: 0 });
    expect(calls).toEqual([]);
  });

  it("answers redirect_mismatch for a URL off the redirect, and makes no redeem call (Review Focus 3)", async () => {
    const server = makeServer();
    const calls: string[] = [];
    const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push(new Request(input, init).url);
      return server.fetch(input, init);
    }) as typeof globalThis.fetch;
    for (const returned of [
      "consumera://evil?code=hc_1",
      "consumera://auth.example?code=hc_1",
      "https://evil.example/?code=hc_1",
    ]) {
      const handoff = createHandoff({
        baseURL: BASE_URL,
        redirect: REDIRECT,
        opener: { open: async () => returned },
        fetch,
      });
      expect(await handoff.signIn()).toEqual({ ok: false, code: "redirect_mismatch", status: 0 });
    }
    expect(calls).toEqual([]);
  });

  it("answers unexpected when the redirect carries no code", async () => {
    const server = makeServer();
    const handoff = createHandoff({
      baseURL: BASE_URL,
      redirect: REDIRECT,
      opener: { open: async () => REDIRECT },
      fetch: server.fetch,
    });
    expect(await handoff.signIn()).toEqual({ ok: false, code: "unexpected", status: 0 });
  });

  it("passes the server's answer through: a tampered code is invalid_token, a late redeem is token_expired (Review Focus 4)", async () => {
    const server = makeServer();
    const real = scriptedOpener(server);
    const tampered = createHandoff({
      baseURL: BASE_URL,
      redirect: REDIRECT,
      // The state is the last pair, so the change goes on the code.
      opener: {
        open: async (url, redirect) =>
          (await real.open(url, redirect))?.replace(/code=([^&]+)/, "code=$1x") ?? null,
      },
      fetch: server.fetch,
    });
    expect(await tampered.signIn()).toEqual({ ok: false, code: "invalid_token", status: 400 });
    let slow = true;
    const late = createHandoff({
      baseURL: BASE_URL,
      redirect: REDIRECT,
      opener: {
        open: async (url, redirect) => {
          const location = await real.open(url, redirect);
          if (slow) server.clock.advance(3 * 60_000);
          slow = false;
          return location;
        },
      },
      fetch: server.fetch,
    });
    expect(await late.signIn()).toEqual({ ok: false, code: "token_expired", status: 400 });
    expect((await late.signIn()).ok).toBe(true);
  });

  it("works with a dev redirect that has its own query", async () => {
    const server = makeServer();
    const redirect = "http://127.0.0.1:5000/auth?x=1";
    const handoff = createHandoff({
      baseURL: BASE_URL,
      redirect,
      opener: scriptedOpener(server),
      fetch: server.fetch,
    });
    const r = await handoff.signIn();
    expect(r.ok).toBe(true);
  });

  it("answers network when the redeem fetch rejects", async () => {
    const server = makeServer();
    const real = scriptedOpener(server);
    const handoff = createHandoff({
      baseURL: BASE_URL,
      redirect: REDIRECT,
      opener: real,
      fetch: (async () => {
        throw new TypeError("offline");
      }) as typeof fetch,
    });
    expect(await handoff.signIn()).toEqual({ ok: false, code: "network", status: 0 });
  });
});

/** The value of each `name` pair in the query of `url`. */
function values(url: string, name: string): string[] {
  const query = url.slice(url.indexOf("?") + 1);
  return query
    .split("&")
    .filter((p) => p.startsWith(`${name}=`))
    .map((p) => p.slice(name.length + 1));
}

/** `s` with its first letter in the other case. It throws when `s` has no letter, so a row cannot pass `s` unchanged. */
function flipFirstLetter(s: string): string {
  const i = s.search(/[A-Za-z]/);
  if (i < 0) throw new Error(`no letter in the state ${s}`);
  const c = s.charAt(i);
  const flipped = c === c.toUpperCase() ? c.toLowerCase() : c.toUpperCase();
  return `${s.slice(0, i)}${flipped}${s.slice(i + 1)}`;
}

describe("createHandoff: the state and the client label (plan 16a)", () => {
  it("T9-1 sends one client and one state to core's start route, and the session gets the label", async () => {
    const server = makeServer({ clients: { electron: [REDIRECT] } });
    const opener = scriptedOpener(server);
    const { fetch, redeems } = countingFetch(server);
    const handoff = createHandoff({
      baseURL: BASE_URL,
      redirect: REDIRECT,
      client: "electron",
      opener,
      fetch,
    });
    const r = await handoff.signIn();
    expect(r.ok).toBe(true);
    const url = opener.opened[0] ?? "";
    const states = values(url, "state");
    expect(states).toHaveLength(1);
    expect(states[0]).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(values(url, "client")).toEqual(["electron"]);
    expect(redeems).toHaveLength(1);
    // Task 2 adds the label to the session JSON; until then the stored row holds it.
    const id = r.ok ? r.value.session.id : "";
    const rows = await server.storage.findMany("session", []);
    expect(rows.find((s) => s.id === id)?.client).toBe("electron");
  });

  it("T9-2 answers state_mismatch for another state, an empty state, or two states, with no redeem call", async () => {
    const other = "A".repeat(43);
    const changes: ((location: string, state: string) => string)[] = [
      (l, s) => l.replace(`state=${s}`, `state=${other}`),
      (l, s) => l.replace(`state=${s}`, "state="),
      (l, s) => `${l}&state=${s}`,
      (l) => `${l}&st%61te=${other}`,
      (l, s) => l.replace(`state=${s}`, `state=${other}&state=${s}`),
      (l, s) => l.replace(`state=${s}`, `state=${s.slice(0, -1)}${s.endsWith("A") ? "B" : "A"}`),
      // A suffix: a prefix compare would pass it.
      (l, s) => l.replace(`state=${s}`, `state=${s}x`),
      // The first letter in the other case: a compare that ignores case would pass it.
      (l, s) => l.replace(`state=${s}`, `state=${flipFirstLetter(s)}`),
    ];
    for (const change of changes) {
      // A server for each row: the magic link limit of one address allows a few sends only.
      const server = makeServer();
      const real = scriptedOpener(server);
      const { fetch, redeems } = countingFetch(server);
      const handoff = createHandoff({
        baseURL: BASE_URL,
        redirect: REDIRECT,
        opener: {
          open: async (url, redirect) => {
            const location = (await real.open(url, redirect)) ?? "";
            // Core's own answer holds the sent state; only the change below makes it wrong.
            expect(location).toMatch(/^consumera:\/\/auth\?code=hc_[A-Za-z0-9_-]+&state=/);
            return change(location, values(url, "state")[0] ?? "");
          },
        },
        fetch,
      });
      expect(await handoff.signIn()).toEqual({ ok: false, code: "state_mismatch", status: 0 });
      expect(redeems).toEqual([]);
    }
  });

  it("T9-2 answers state_mismatch for the full returned URL of an earlier signIn(), with no redeem call", async () => {
    const server = makeServer();
    const real = scriptedOpener(server);
    const { fetch, redeems } = countingFetch(server);
    let earlier: string | null = null;
    const handoff = createHandoff({
      baseURL: BASE_URL,
      redirect: REDIRECT,
      opener: {
        open: async (url, redirect) => {
          const location = await real.open(url, redirect);
          // The second sign-in gets the URL of the first back, as a replay does.
          if (earlier !== null) return earlier;
          earlier = location;
          return location;
        },
      },
      fetch,
    });
    expect((await handoff.signIn()).ok).toBe(true);
    expect(redeems).toHaveLength(1);
    expect(await handoff.signIn()).toEqual({ ok: false, code: "state_mismatch", status: 0 });
    expect(redeems).toHaveLength(1);
  });

  it("T9-3 answers state_mismatch for a returned URL with a code and no state, with no redeem call", async () => {
    const server = makeServer();
    const real = scriptedOpener(server);
    const { fetch, redeems } = countingFetch(server);
    let returned = "";
    const handoff = createHandoff({
      baseURL: BASE_URL,
      redirect: REDIRECT,
      opener: {
        open: async (url, redirect) => {
          const location = (await real.open(url, redirect)) ?? "";
          returned = location.replace(/&state=[^&]*/, "");
          return returned;
        },
      },
      fetch,
    });
    expect(await handoff.signIn()).toEqual({ ok: false, code: "state_mismatch", status: 0 });
    expect(returned).toMatch(/^consumera:\/\/auth\?code=hc_[A-Za-z0-9_-]+$/);
    expect(redeems).toEqual([]);
  });

  it("T9-4 makes a fresh state for each sign-in", async () => {
    const server = makeServer();
    const opener = scriptedOpener(server);
    const handoff = createHandoff({
      baseURL: BASE_URL,
      redirect: REDIRECT,
      opener,
      fetch: server.fetch,
    });
    expect((await handoff.signIn()).ok).toBe(true);
    expect((await handoff.signIn()).ok).toBe(true);
    const [a, b] = opener.opened.map((u) => values(u, "state")[0]);
    expect(a).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(b).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(a).not.toBe(b);
  });

  it("T9-R4 refuses at construction a client that core's label pattern refuses, an empty one included", () => {
    expect(HANDOFF_CLIENT_PATTERN.source).toBe(HANDOFF_CLIENT_RE.source);
    expect(HANDOFF_CLIENT_PATTERN.flags).toBe(HANDOFF_CLIENT_RE.flags);
    const make = (client: string) => () =>
      createHandoff({
        baseURL: BASE_URL,
        redirect: REDIRECT,
        client,
        opener: { open: async () => null },
      });
    for (const bad of ["", "Electron", "a b", "a_b", "a".repeat(33)]) {
      expect(make(bad)).toThrow(/^authtempo handoff: the option client must match/);
    }
    for (const good of ["electron", "web-1", "a".repeat(32)]) expect(make(good)).not.toThrow();
  });

  it("T9-5 startUrl adds the state only when given", () => {
    const handoff = createHandoff({
      baseURL: BASE_URL,
      redirect: REDIRECT,
      opener: { open: async () => null },
    });
    const bare = `${BASE_URL}/auth/handoff/start?challenge=c&redirect=consumera%3A%2F%2Fauth`;
    expect(handoff.startUrl("c")).toBe(bare);
    expect(handoff.startUrl("c", "s")).toBe(`${bare}&state=s`);
  });
});
