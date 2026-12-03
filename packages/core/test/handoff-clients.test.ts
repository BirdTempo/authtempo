import { describe, expect, it } from "vitest";
import type { AuthConfig } from "../src/config.js";
import { createSession } from "../src/engine/sessions.js";
import { createRouter } from "../src/http/router.js";
import { handoffRoutes } from "../src/http/routes/handoff.js";
import { randomBase64Url, sha256Base64Url } from "../src/primitives/crypto.js";
import type { UserRow } from "../src/schema.js";
import { APP_ORIGIN, BASE_URL, get, makeAuth } from "./helpers.js";

// Plan 16a Task 7: the client label, the state, and the https redirect of the handoff start.

const WEB = "https://web.example.com";
const CALLBACK = `${WEB}/callback`;
const SPARE = `${WEB}/spare`;
const DEV = /^exp:\/\/[\d.]+:\d+\/--\/auth$/;
type Handoff = NonNullable<AuthConfig["handoff"]>;

/** The config `C` of the case table. `spare://auth` and `SPARE` are admitted but in no list. */
const C: Handoff = {
  schemes: ["consumera://", "spare://"],
  redirects: [CALLBACK, SPARE],
  clients: { electron: ["consumera://auth"], web: [CALLBACK] },
};

function clientsAuth(handoff: Handoff = C) {
  const auth = makeAuth({ trustedOrigins: [APP_ORIGIN, WEB], handoff });
  return { ...auth, handle: createRouter(auth.config, handoffRoutes(auth.config)) };
}
type ClientsAuth = ReturnType<typeof clientsAuth>;

async function pkce() {
  const verifier = randomBase64Url(32);
  return { verifier, challenge: await sha256Base64Url(verifier) };
}

/** A state of 43 base64url characters. */
function state(): string {
  const s = randomBase64Url(32);
  expect(s).toMatch(/^[A-Za-z0-9_-]{43}$/);
  return s;
}

/** The start query. A start with no `redirect` named uses `consumera://auth`. */
function query(challenge: string, pairs: [string, string][]): string {
  const all: [string, string][] = [["challenge", challenge]];
  if (!pairs.some(([k]) => k === "redirect")) all.push(["redirect", "consumera://auth"]);
  return new URLSearchParams([...all, ...pairs]).toString();
}

async function startRows(auth: ClientsAuth) {
  return auth.storage.findMany("verification", [
    { field: "purpose", op: "eq", value: "handoff-code" },
    { field: "identifier", op: "eq", value: "start" },
  ]);
}

async function start(auth: ClientsAuth, pairs: [string, string][]) {
  const { verifier, challenge } = await pkce();
  const res = await auth.handle(get(`/auth/handoff/start?${query(challenge, pairs)}`));
  return { verifier, res };
}

async function refused(auth: ClientsAuth, pairs: [string, string][]) {
  const { res } = await start(auth, pairs);
  expect(res.status, JSON.stringify(pairs)).toBe(400);
  expect(await res.json()).toEqual({ error: "invalid_body" });
}

/** A browser session of the user, as a sign-in on the page opens it. */
async function signedIn(auth: ClientsAuth, user: UserRow) {
  const { token } = await createSession(auth.config, {
    userId: user.id,
    ip: null,
    userAgent: null,
    proved: true,
  });
  return `__Host-tempo_session=${token}`;
}

const formPost = (h: string, cookie: string) =>
  new Request(`${BASE_URL}/auth/handoff/continue`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      origin: BASE_URL,
      cookie,
    },
    body: new URLSearchParams({ h }).toString(),
  });

/** Start, sign in, and continue. Answers the continue location and the code in it. */
async function handOff(auth: ClientsAuth, user: UserRow, pairs: [string, string][]) {
  const { verifier, res } = await start(auth, pairs);
  expect(res.status).toBe(200);
  const h = /data-continue="\/auth\/handoff\/continue\?h=(hs_[A-Za-z0-9_-]+)"/.exec(
    await res.text(),
  )?.[1];
  if (!h) throw new Error("no handoff id on the page");
  const cookie = await signedIn(auth, user);
  const cont = await auth.handle(formPost(h, cookie));
  expect(cont.status).toBe(302);
  const location = cont.headers.get("location") ?? "";
  const code = /[?&]code=(hc_[A-Za-z0-9_-]{43})/.exec(location)?.[1] ?? "";
  expect(code).not.toBe("");
  return { verifier, h, cookie, location, code };
}

function redeem(code: string, verifier: string, headers: Record<string, string>): Request {
  return new Request(`${BASE_URL}/auth/handoff/redeem`, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify({ code, verifier }),
  });
}

async function sessionClient(auth: ClientsAuth, id: string) {
  return (await auth.storage.findOne("session", [{ field: "id", op: "eq", value: id }]))?.client;
}

describe("the handoff start with a client label (plan 16a decision D3a)", () => {
  it("T7-1 good start: keeps the label in the start row, and no state", async () => {
    const auth = clientsAuth();
    const { res } = await start(auth, [["client", "electron"]]);
    expect(res.status).toBe(200);
    const rows = await startRows(auth);
    expect(rows).toHaveLength(1);
    expect(rows[0]?.data).toMatchObject({ client: "electron", state: null });
  });

  it("T7-2 no client: refuses a start with no label when the map is set", async () => {
    const auth = clientsAuth();
    await refused(auth, []);
    expect(await startRows(auth)).toHaveLength(0);
  });

  it("T7-3 unknown client: refuses a label that is not a key of the map, and an empty label", async () => {
    const auth = clientsAuth();
    await refused(auth, [["client", "desktop"]]);
    await refused(auth, [["client", ""]]);
    expect(await startRows(auth)).toHaveLength(0);
  });

  it("T7-3b wrong label: refuses the web redirect with the desktop label", async () => {
    const auth = clientsAuth();
    await refused(auth, [
      ["client", "electron"],
      ["redirect", CALLBACK],
    ]);
    expect(await startRows(auth)).toHaveLength(0);
  });

  it("T7-3c label of the scheme: refuses the scheme redirect with the web label", async () => {
    const auth = clientsAuth();
    await refused(auth, [
      ["client", "web"],
      ["redirect", "consumera://auth"],
    ]);
    expect(await startRows(auth)).toHaveLength(0);
  });

  it("T7-3d in no list: refuses an admitted redirect that no label lists", async () => {
    const auth = clientsAuth();
    await refused(auth, [
      ["client", "electron"],
      ["redirect", "spare://auth"],
    ]);
    await refused(auth, [
      ["client", "web"],
      ["redirect", SPARE],
    ]);
    expect(await startRows(auth)).toHaveLength(0);
  });

  it("T7-3e dev redirect: needs one valid label, and keeps no label in the rows or the session (ruling T7-R1)", async () => {
    const auth = clientsAuth({ ...C, devRedirectPattern: DEV });
    const dev = "exp://10.0.0.2:8081/--/auth";
    await refused(auth, [["redirect", dev]]);
    await refused(auth, [
      ["client", "desktop"],
      ["redirect", dev],
    ]);
    expect(await startRows(auth)).toHaveLength(0);
    const user = await auth.seedUser("ada@example.com");
    const flow = await handOff(auth, user, [
      ["client", "electron"],
      ["redirect", dev],
    ]);
    expect(flow.location).toBe(`${dev}?code=${flow.code}`);
    const rows = await auth.storage.findMany("verification", [
      { field: "purpose", op: "eq", value: "handoff-code" },
    ]);
    expect(rows).toHaveLength(2);
    for (const row of rows) expect(row.data).toMatchObject({ client: null, redirect: dev });
    const devRedeem = await auth.handle(redeem(flow.code, flow.verifier, {}));
    expect(devRedeem.status).toBe(200);
    const devId = ((await devRedeem.json()) as { session: { id: string } }).session.id;
    expect(await sessionClient(auth, devId)).toBeNull();
    // The same start with a listed redirect keeps the label.
    const listed = await handOff(auth, user, [["client", "electron"]]);
    const listedRedeem = await auth.handle(redeem(listed.code, listed.verifier, {}));
    expect(listedRedeem.status).toBe(200);
    const listedId = ((await listedRedeem.json()) as { session: { id: string } }).session.id;
    expect(await sessionClient(auth, listedId)).toBe("electron");
  });

  it("T7-4 client, no map: refuses a label, and an empty label, when the map is not set", async () => {
    const auth = clientsAuth({ schemes: ["consumera://"] });
    await refused(auth, [["client", "electron"]]);
    await refused(auth, [["client", ""]]);
    expect(await startRows(auth)).toHaveLength(0);
  });

  it("T7-5 two clients: refuses two client parameters (Review Focus 1)", async () => {
    const auth = clientsAuth();
    await refused(auth, [
      ["client", "electron"],
      ["client", "web"],
    ]);
    expect(await startRows(auth)).toHaveLength(0);
  });

  it("T7-5b two redirects: refuses two redirect parameters (ruling T7-R4)", async () => {
    const auth = clientsAuth();
    await refused(auth, [
      ["client", "electron"],
      ["redirect", "consumera://auth"],
      ["redirect", CALLBACK],
    ]);
    expect(await startRows(auth)).toHaveLength(0);
  });

  it("T7-5c two challenges: refuses two challenge parameters (ruling T7-R4)", async () => {
    const auth = clientsAuth();
    const other = await pkce();
    await refused(auth, [
      ["client", "electron"],
      ["challenge", other.challenge],
    ]);
    expect(await startRows(auth)).toHaveLength(0);
  });
});

describe("the handoff state (plan 16a decision D3c)", () => {
  it("T7-6 state back: appends the state after the code, byte for byte", async () => {
    const auth = clientsAuth();
    const user = await auth.seedUser("ada@example.com");
    const s = state();
    const { location, code } = await handOff(auth, user, [
      ["client", "electron"],
      ["state", s],
    ]);
    expect(location).toBe(`consumera://auth?code=${code}&state=${s}`);
  });

  it("T7-7 no state: the location holds the code only", async () => {
    const auth = clientsAuth();
    const user = await auth.seedUser("ada@example.com");
    const { location, code } = await handOff(auth, user, [["client", "electron"]]);
    expect(location).toBe(`consumera://auth?code=${code}`);
  });

  it("T7-8 bad state: refuses 15 characters, 129 characters, a dot, and an empty state", async () => {
    const auth = clientsAuth();
    for (const bad of ["a".repeat(15), "a".repeat(129), `${"a".repeat(20)}.`, ""])
      await refused(auth, [
        ["client", "electron"],
        ["state", bad],
      ]);
    expect(await startRows(auth)).toHaveLength(0);
  });

  it("T7-9 two states: refuses two state parameters (Review Focus 1)", async () => {
    const auth = clientsAuth();
    const s = state();
    await refused(auth, [
      ["client", "electron"],
      ["state", s],
      ["state", s],
    ]);
    expect(await startRows(auth)).toHaveLength(0);
  });
});

describe("an exact https redirect (plan 16a decision D3d)", () => {
  async function web(auth: ClientsAuth, user?: UserRow) {
    const ada = user ?? (await auth.seedUser("ada@example.com"));
    const s = state();
    const flow = await handOff(auth, ada, [
      ["redirect", CALLBACK],
      ["client", "web"],
      ["state", s],
    ]);
    return { ...flow, s };
  }

  it("T7-10 https redirect: the continue sends the code and the state to the listed page", async () => {
    const auth = clientsAuth();
    const { location, code, s } = await web(auth);
    expect(location).toBe(`${CALLBACK}?code=${code}&state=${s}`);
  });

  it("T7-11 near misses: refuses each redirect that is not the exact entry", async () => {
    const auth = clientsAuth();
    for (const redirect of [
      `${WEB}/callbacK`,
      `${CALLBACK}/x`,
      `${CALLBACK}?a=1`,
      `${CALLBACK}#x`,
      "https://evil.example/callback",
    ])
      await refused(auth, [
        ["client", "web"],
        ["redirect", redirect],
      ]);
    expect(await startRows(auth)).toHaveLength(0);
  });

  it("T7-12 confirm policy: form-action names the web origin once, also for a redirect that is not an entry (ruling T7-R2)", async () => {
    const auth = clientsAuth();
    const user = await auth.seedUser("ada@example.com");
    const cookie = await signedIn(auth, user);
    /** The `form-action` sources of the confirm page of a start. */
    async function formAction(pairs: [string, string][]): Promise<string[]> {
      const { res } = await start(auth, pairs);
      expect(res.status).toBe(200);
      const h = /data-continue="\/auth\/handoff\/continue\?h=(hs_[A-Za-z0-9_-]+)"/.exec(
        await res.text(),
      )?.[1];
      const confirm = await auth.handle(get(`/auth/handoff/continue?h=${h}`, { cookie }));
      expect(confirm.status).toBe(200);
      const csp = confirm.headers.get("content-security-policy") ?? "";
      return /form-action ([^;]+);/.exec(csp)?.[1]?.split(" ") ?? [];
    }
    const web = await formAction([
      ["redirect", CALLBACK],
      ["client", "web"],
      ["state", state()],
    ]);
    expect(web.filter((s) => s === WEB)).toHaveLength(1);
    // The scheme redirect adds no web origin, so only `trustedOrigins` can put WEB in this list.
    const desktop = await formAction([["client", "electron"]]);
    expect(desktop.filter((s) => s === WEB)).toHaveLength(1);
  });

  it("T7-13 web redeem: a trusted cross-site JSON post gets CORS, no cookie, and a 204 preflight", async () => {
    const auth = clientsAuth();
    const { code, verifier } = await web(auth);
    const preflight = await auth.handle(
      new Request(`${BASE_URL}/auth/handoff/redeem`, {
        method: "OPTIONS",
        headers: {
          origin: WEB,
          "access-control-request-method": "POST",
          "access-control-request-headers": "content-type",
        },
      }),
    );
    expect(preflight.status).toBe(204);
    const res = await auth.handle(
      redeem(code, verifier, { origin: WEB, "sec-fetch-site": "cross-site" }),
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("access-control-allow-origin")).toBe(WEB);
    expect(res.headers.get("set-cookie")).toBeNull();
  });

  it("T7-14 desktop redeem: a post with no Origin redeems the code", async () => {
    const auth = clientsAuth();
    const user = await auth.seedUser("ada@example.com");
    const { code, verifier } = await handOff(auth, user, [
      ["client", "electron"],
      ["state", state()],
    ]);
    const res = await auth.handle(redeem(code, verifier, {}));
    expect(res.status).toBe(200);
  });

  it("T7-15 foreign origin: refuses the redeem and leaves the code unspent", async () => {
    const auth = clientsAuth();
    const user = await auth.seedUser("ada@example.com");
    const { code, verifier } = await handOff(auth, user, [["client", "electron"]]);
    const res = await auth.handle(redeem(code, verifier, { origin: "https://evil.example" }));
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: "origin_not_trusted" });
    const codeRows = await auth.storage.findMany("verification", [
      { field: "purpose", op: "eq", value: "handoff-code" },
      { field: "identifier", op: "eq", value: user.id },
    ]);
    expect(codeRows).toHaveLength(1);
    expect(codeRows[0]?.consumedAt).toBeNull();
  });

  it("T7-16 session label: the redeemed session keeps the label of the start", async () => {
    const auth = clientsAuth();
    const user = await auth.seedUser("ada@example.com");
    const desktop = await handOff(auth, user, [
      ["client", "electron"],
      ["state", state()],
    ]);
    const a = await auth.handle(redeem(desktop.code, desktop.verifier, {}));
    expect(a.status).toBe(200);
    const aId = ((await a.json()) as { session: { id: string } }).session.id;
    expect(await sessionClient(auth, aId)).toBe("electron");
    const flow = await web(auth, user);
    const b = await auth.handle(redeem(flow.code, flow.verifier, { origin: WEB }));
    expect(b.status).toBe(200);
    const bId = ((await b.json()) as { session: { id: string } }).session.id;
    expect(await sessionClient(auth, bId)).toBe("web");
    const plain = clientsAuth({ schemes: ["consumera://"] });
    const ada = await plain.seedUser("ada@example.com");
    const unlabeled = await handOff(plain, ada, []);
    const c = await plain.handle(redeem(unlabeled.code, unlabeled.verifier, {}));
    expect(c.status).toBe(200);
    const cId = ((await c.json()) as { session: { id: string } }).session.id;
    expect(await sessionClient(plain, cId)).toBeNull();
  });

  it("T7-17 dev pattern: a pattern that admits a remote https URL still gets 400", async () => {
    const auth = clientsAuth({ ...C, devRedirectPattern: /^https:\/\/evil\.example\/cb$/ });
    await refused(auth, [
      ["client", "electron"],
      ["redirect", "https://evil.example/cb"],
    ]);
    const plain = clientsAuth({
      schemes: ["consumera://"],
      devRedirectPattern: /^https:\/\/evil\.example\/cb$/,
    });
    await refused(plain, [["redirect", "https://evil.example/cb"]]);
    expect(await startRows(auth)).toHaveLength(0);
    expect(await startRows(plain)).toHaveLength(0);
  });
});
