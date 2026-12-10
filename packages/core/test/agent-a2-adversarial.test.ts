import { describe, expect, it } from "vitest";
import type { AuthConfig, MailMessage } from "../src/config.js";
import { agentGrantId } from "../src/engine/agent-grants.js";
import { AGENT_DENY_RECEIPTS } from "../src/engine/agent-receipts.js";
import { AGENT_TOOL_TRIPS, AGENT_TRIP_NOTICES } from "../src/engine/agent-trip.js";
import { AGENT_USE_PER_CLIENT } from "../src/engine/agent-use.js";
import { ACCESS_TOKEN_URN, EXCHANGE_GRANT } from "../src/engine/oauth-grant-types.js";
import type { TokenAnswer } from "../src/engine/oauth-token.js";
import { GONE_RECEIPT_PAGE } from "../src/engine/sweep.js";
import type { AuthEvent } from "../src/observe/port.js";
import { randomBase64Url, sha256Hex } from "../src/primitives/crypto.js";
import { newId } from "../src/primitives/ids.js";
import { decodeJws } from "../src/primitives/jwk.js";
import {
  AGENT_CANARIES_MAX,
  AGENT_CANARY_PREFIX,
  AGENT_DETAILS_MAX_BYTES,
  AGENT_RECEIPT_PAGE_MAX,
  type CanaryShape,
  type ModelName,
} from "../src/schema.js";
import type { StorageAdapter } from "../src/storage/port.js";
import {
  atResource,
  delegator,
  gidOf,
  grantOf,
  introspectPost,
  receiptsOf,
  resourceServer,
  usePost,
  type World,
  world,
} from "./agent-use-world.js";
import { BASE_URL, post, recordCredential } from "./helpers.js";
import { authorized, pkce, REDIRECT, RESOURCE, signedIn, tokenPost } from "./oauth-helpers.js";

/**
 * Plan 14b Task 14: the adversarial proofs of the receipts, the canaries,
 * and the taint, from the outside. Each row goes through `auth.handle` or
 * `auth.caller`, the doors of an attacker. Each grant comes from a real
 * delegation at the token route, each taint from a real use, and each
 * receipt from a real use or trip. A direct storage write appears only where
 * a row names the state of an attacker or of a fault, with a comment.
 */

const NOTICE = "A canary of an agent grant of your account was used.";
const CLEAR = "/auth/oauth/grants/clear-taint";
const MINUTE_MS = 60_000;
/** The header of the trace id: random on each answer, so a compare leaves its value out. */
const TRACE = "x-authtempo-trace";

const WRITE = { tool: "save", effect: "write" };
const UNTRUSTED_READ = { tool: "fetch", effect: "read", source: "untrusted" };
const ALLOW = { status: 200, body: { decision: "allow" } };
const TAINTED = { status: 200, body: { decision: "deny", reason: "grant_tainted" } };

/**
 * A world with the mail and the hook of a trip recorded. `faults.mail` and
 * `faults.hook` make the mail port or the hook throw, as an app port that is
 * down does.
 */
async function a2World(extra: Partial<AuthConfig> = {}) {
  const mail: MailMessage[] = [];
  const hooks: unknown[] = [];
  const faults = { mail: false, hook: false, fired: 0 };
  const h = world({
    mail: {
      send: async (m) => {
        if (faults.mail) {
          faults.fired++;
          throw new Error("the mail port is down");
        }
        mail.push(m);
      },
    },
    hooks: {
      agents: {
        tripped: (e) => {
          if (faults.hook) {
            faults.fired++;
            throw new Error("the hook of the app is down");
          }
          hooks.push(e);
        },
      },
    },
    ...extra,
  });
  const c = await delegator(h);
  const rs = await resourceServer(h);
  const u = await signedIn(h);
  const ut = await userTokenOf(h, c, u.cookie);
  return { h, c, rs, u, ut, mail, hooks, faults };
}
type A2 = Awaited<ReturnType<typeof a2World>>;

async function tokensOf(res: Response): Promise<TokenAnswer> {
  if (res.status !== 200) throw new Error(`token answered ${res.status}: ${await res.text()}`);
  const t = (await res.json()) as TokenAnswer;
  recordCredential(t.access_token);
  if (t.refresh_token) recordCredential(t.refresh_token);
  return t;
}

/** The user token of `c` with offline_access, through the authorize step and the code exchange. */
async function userTokenOf(h: World, c: { id: string; auth: string }, cookie: string) {
  const p = await pkce();
  const { code } = await authorized(h, cookie, {
    clientId: c.id,
    challenge: p.challenge,
    scope: "read write offline_access",
    resource: RESOURCE,
  });
  return tokensOf(
    await h.auth.handle(
      tokenPost(
        {
          grant_type: "authorization_code",
          code,
          code_verifier: p.verifier,
          redirect_uri: REDIRECT,
          resource: RESOURCE,
        },
        { authorization: c.auth },
      ),
    ),
  );
}

/** The count of delegations, so each comes from its own IP: the token route allows 60 for each IP in 15 minutes. */
let delegations = 0;

/** A delegation of `subject` by `c` at the token route. */
const delegate = async (
  h: World,
  c: { auth: string },
  subject: string,
  extra: Record<string, string> = {},
) =>
  tokensOf(
    await h.auth.handle(
      tokenPost(
        {
          grant_type: EXCHANGE_GRANT,
          subject_token: subject,
          subject_token_type: ACCESS_TOKEN_URN,
          scope: "read",
          purpose: "sort mail",
          agent_name: "sorter",
          ...extra,
        },
        {
          authorization: c.auth,
          "cf-connecting-ip": `203.0.113.${(delegations++ % 250) + 1}`,
        },
      ),
    ),
  );

/** A new root grant of the user of `w`: its agent token and its id. */
async function rootOf(w: A2, extra: Record<string, string> = {}) {
  const t = await delegate(w.h, w.c, w.ut.access_token, extra);
  return { t, gid: gidOf(t.access_token) };
}

/** One call of the use route by the resource server `rs`, from the IP `ip`. */
const use = (w: A2, token: string, fields: Record<string, string>, ip = "198.51.100.9") =>
  w.h.auth.handle(
    usePost({ token, ...fields }, { authorization: w.rs.auth, "cf-connecting-ip": ip }),
  );

/** The status and the JSON body of an answer. */
async function decided(res: Response) {
  return { status: res.status, body: (await res.json()) as unknown };
}

/** The status, each header, and the body bytes of an answer, with the random trace value left out. */
async function bytesOf(res: Response) {
  const headers = Object.fromEntries(res.headers);
  expect(headers[TRACE]).toMatch(/^[0-9a-f]{32}$/);
  headers[TRACE] = "(random)";
  return { status: res.status, headers, body: await res.text() };
}

/** A canary of `gid` through the api of the app. */
async function mint(h: World, gid: string, shape: CanaryShape) {
  const r = await h.auth.api.agents?.canaries?.create({ grantId: gid, shape });
  if (!r?.ok) throw new Error(r ? r.code : "no canaries api");
  return recordCredential(r.value.value);
}

/** A tk_ value of the API token form that no row holds. */
const unknownTk = () => recordCredential(`tk_${randomBase64Url(32)}`);

/** A JWS with the header and the claims of `jwt`, and other random bytes of the same length as its signature. */
function unknownJwt(jwt: string): string {
  const [head, body] = jwt.split(".");
  const bytes = decodeJws(jwt)?.signature.length;
  if (!head || !body || bytes === undefined) throw new Error("no JWS");
  return recordCredential(`${head}.${body}.${randomBase64Url(bytes)}`);
}

/** A request of an app page with the bearer `token`. */
const atApp = (token: string) =>
  new Request(`${BASE_URL}/app`, { headers: { authorization: `Bearer ${token}` } });

/** `GET /auth/tokens/current` with the bearer `token`. */
const currentGet = (token: string) =>
  new Request(`${BASE_URL}/auth/tokens/current`, {
    headers: { authorization: `Bearer ${token}` },
  });

/** `GET /oauth/userinfo` with `token` in `scheme`. A DPoP request has no valid proof. */
const userinfoGet = (token: string, scheme: "Bearer" | "DPoP" = "Bearer") =>
  new Request(`${BASE_URL}/auth/oauth/userinfo`, {
    headers: {
      authorization: `${scheme} ${token}`,
      ...(scheme === "DPoP" ? { dpop: "not-a-proof" } : {}),
    },
  });

/** The exchange of C with `subject` as the subject token. */
const exchangePost = (auth: string, subject: string) =>
  tokenPost(
    {
      grant_type: EXCHANGE_GRANT,
      subject_token: subject,
      subject_token_type: ACCESS_TOKEN_URN,
      scope: "read",
      purpose: "sort mail",
      agent_name: "sorter",
    },
    { authorization: auth },
  );

/** The HTTP readers of a value: each builds the request of one value. */
const httpReaders = (w: A2) =>
  [
    ["tokens/current", (v: string) => currentGet(v)],
    ["token", (v: string) => exchangePost(w.c.auth, v)],
    ["introspect", (v: string) => introspectPost({ token: v }, { authorization: w.rs.auth })],
    [
      "use",
      (v: string) =>
        usePost({ token: v, tool: "search", effect: "read" }, { authorization: w.rs.auth }),
    ],
    ["userinfo Bearer", (v: string) => userinfoGet(v)],
    ["userinfo DPoP", (v: string) => userinfoGet(v, "DPoP")],
  ] as const;

/** The events of `name` after the first `from` events. */
async function eventsOf(h: World, name: string, from = 0): Promise<AuthEvent[]> {
  return (await h.events()).slice(from).filter((e) => e.name === name);
}

/** The port calls that write. */
const writesOf = (calls: readonly string[]) =>
  calls.filter((c) => /^(update|create|createMany|delete|deleteRows|transaction)\b/.test(c));

/** An API token of the user of the session `cookie`. */
async function apiToken(h: World, cookie: string): Promise<string> {
  const session = await h.auth.session(new Request(`${BASE_URL}/app`, { headers: { cookie } }));
  if (!session) throw new Error("no session");
  const made = await h.auth.api.tokens.create({ session, name: "script" });
  if (!made.ok) throw new Error(made.code);
  return recordCredential(made.value.token);
}

/** The taint of the grant `id`. */
async function taintOf(h: World, id: string) {
  const row = await grantOf(h, id);
  return { taintedAt: row.taintedAt, taintedBy: row.taintedBy };
}

/** Taints the grant of `token` by an untrusted read at the use route. */
async function tainted(w: A2, token: string, gid: string) {
  expect(await decided(await use(w, token, UNTRUSTED_READ))).toEqual(ALLOW);
  expect((await taintOf(w.h, gid)).taintedBy).toBe("fetch");
}

const range = (from: number, to: number) =>
  Array.from({ length: to - from + 1 }, (_, i) => from + i);

describe("floods (plan 14b Task 14)", () => {
  it("deny flood (C20): a tainted grant; 100 writes past the client cap of AGENT_USE_PER_CLIENT: the cap denies grant_tainted with AGENT_DENY_RECEIPTS receipts and numbers, then 429 with no receipt", async () => {
    const w = await a2World();
    const { h } = w;
    const { t, gid } = await rootOf(w);
    await tainted(w, t.access_token, gid);
    // The untrusted read is no write under record "writes": no receipt, no number.
    expect((await grantOf(h, gid)).seq).toBe(0);
    // A new window of the client limit: the read above counted in the old one.
    h.clock.advance(61_000);
    const cap = AGENT_USE_PER_CLIENT.max;
    const receipts = AGENT_DENY_RECEIPTS.max;
    expect({ cap, receipts }).toEqual({ cap: 600, receipts: 60 });
    const from = (await h.events()).length;
    const answers: unknown[] = [];
    // Seven IPs of 100 calls each, so the IP limit never decides: only the client limit does.
    for (let i = 0; i < cap + 100; i++) {
      answers.push(
        await decided(
          await use(w, t.access_token, WRITE, `198.51.100.${10 + Math.floor(i / 100)}`),
        ),
      );
      // The observer holds a bounded buffer: a flush each 100 calls keeps each event.
      if (i % 100 === 99) await h.auth.observe.flush();
    }
    expect(answers.slice(0, cap)).toEqual(Array.from({ length: cap }, () => TAINTED));
    expect(answers.slice(cap)).toEqual(
      Array.from({ length: 100 }, () => ({ status: 429, body: { error: "rate_limited" } })),
    );
    const rows = await receiptsOf(h, gid);
    expect(rows.map((r) => r.seq)).toEqual(range(1, receipts));
    for (const r of rows)
      expect(r).toMatchObject({
        tool: "save",
        effect: "write",
        source: "trusted",
        units: 0,
        decision: "deny",
        reason: "grant_tainted",
      });
    expect((await grantOf(h, gid)).seq).toBe(receipts);
    const uses = await eventsOf(h, "agents.use", from);
    expect(uses).toHaveLength(cap);
    expect(uses.every((e) => e.reason === "grant_tainted")).toBe(true);
    // A deny past the cap is a rule, not a fault (C33).
    expect(await eventsOf(h, "agents.receipt_failed", from)).toEqual([]);
    expect(await eventsOf(h, "observe.dropped")).toEqual([]);
  });

  it("canary flood (P-R1, C18): a stolen api-token canary 1000 times at auth.caller and GET /tokens/current: 1000 unauthorized, 1 mail, 1 hook call, 1 receipt, 1000 events, and no write after the first", async () => {
    const w = await a2World();
    const { h, mail, hooks } = w;
    const { gid } = await rootOf(w);
    const value = await mint(h, gid, "api-token");
    const from = (await h.events()).length;
    const answers: unknown[] = [];
    const at = async (i: number) =>
      i % 2 === 0
        ? await h.auth.caller(atApp(value))
        : await decided(await h.auth.handle(currentGet(value)));
    answers.push(await at(0));
    h.meter.calls = [];
    for (let i = 1; i < 1000; i++) {
      answers.push(await at(i));
      // The observer holds a bounded buffer: a flush each 100 calls keeps each event.
      if (i % 100 === 99) await h.auth.observe.flush();
    }
    const later = h.meter.calls;
    h.meter.calls = null;
    expect(answers).toEqual(
      range(0, 999).map((i) =>
        i % 2 === 0 ? null : { status: 401, body: { error: "unauthorized" } },
      ),
    );
    expect(writesOf(later)).toEqual([]);
    expect(mail.filter((m) => m.text.includes(NOTICE))).toHaveLength(1);
    expect(hooks).toHaveLength(1);
    expect(await receiptsOf(h, gid)).toEqual([
      expect.objectContaining({ seq: 1, tool: "canary", decision: "trip", reason: "end" }),
    ]);
    const trips = await eventsOf(h, "agents.canary_tripped", from);
    expect(await eventsOf(h, "observe.dropped")).toEqual([]);
    expect(trips).toHaveLength(1000);
    expect(trips.every((e) => e.reader === "caller" && e.shape === "api-token")).toBe(true);
    expect(await grantOf(h, gid)).toMatchObject({ endReason: "canary" });
  });
});

describe("a decoy flood (plan 14b Task 14, C28)", () => {
  it("onTrip report: 100 calls of a decoy tool at the use route: 100 deny canary, AGENT_TOOL_TRIPS trip receipts and hook calls, no mail, 100 events; the grant stays live and clean", async () => {
    const w = await a2World({ agents: { canary: { onTrip: "report" } } });
    const { h } = w;
    const { t, gid } = await rootOf(w);
    const from = (await h.events()).length;
    const answers: unknown[] = [];
    for (let i = 0; i < 100; i++)
      answers.push(
        await decided(
          await use(w, t.access_token, { tool: "export", effect: "read", canary: "true" }),
        ),
      );
    expect(answers).toEqual(
      Array.from({ length: 100 }, () => ({
        status: 200,
        body: { decision: "deny", reason: "canary" },
      })),
    );
    // Ruling C48: the tool trips of a grant count on their own family.
    const cap = AGENT_TOOL_TRIPS.max;
    expect(AGENT_TOOL_TRIPS).toEqual({ seconds: 60, max: 60 });
    const rows = await receiptsOf(h, gid);
    expect(rows.map((r) => [r.seq, r.decision, r.reason, r.tool])).toEqual(
      range(1, cap).map((seq) => [seq, "trip", "report", "export"]),
    );
    expect(w.hooks).toHaveLength(cap);
    expect(w.mail.filter((m) => m.text.includes(NOTICE))).toEqual([]);
    expect(await eventsOf(h, "agents.canary_tripped", from)).toHaveLength(100);
    expect(await grantOf(h, gid)).toMatchObject({ endedAt: null, taintedAt: null, seq: cap });
  });

  // Ruling C48 (final review 5, I1): a hijacked agent fills the deny cap with denied writes of
  // its own, then calls the decoy tool. The trip counts on its own family, so it still signals.
  for (const onTrip of ["read-only", "report"] as const)
    it(`onTrip ${onTrip}: an untrusted read taints the grant, AGENT_DENY_RECEIPTS denied writes fill agents-deny:grant, then one decoy call: one trip receipt and one hook call`, async () => {
      const w = await a2World({ agents: { canary: { onTrip } } });
      const { h } = w;
      const { t, gid } = await rootOf(w);
      await tainted(w, t.access_token, gid);
      const cap = AGENT_DENY_RECEIPTS.max;
      for (let i = 0; i <= cap; i++)
        expect(await decided(await use(w, t.access_token, WRITE))).toEqual(TAINTED);
      // The deny cap is full: the last denied write wrote no receipt.
      expect(await receiptsOf(h, gid)).toHaveLength(cap);
      const from = (await h.events()).length;
      expect(
        await decided(
          await use(w, t.access_token, { tool: "export", effect: "read", canary: "true" }),
        ),
      ).toEqual({ status: 200, body: { decision: "deny", reason: "canary" } });
      const rows = await receiptsOf(h, gid);
      expect(rows.slice(cap).map((r) => [r.seq, r.decision, r.reason, r.tool])).toEqual([
        [cap + 1, "trip", onTrip, "export"],
      ]);
      expect(w.hooks).toEqual([
        expect.objectContaining({ grantId: gid, via: "tool", reader: "use", action: onTrip }),
      ]);
      // "report" changes no row, so no mail goes (C28). Ruling A49: "read-only" writes the
      // canary mark over the taint of the read, so that trip changed a row and sends the mail.
      const marks = onTrip === "read-only";
      expect(w.mail.filter((m) => m.text.includes(NOTICE))).toHaveLength(marks ? 1 : 0);
      expect(await eventsOf(h, "agents.canary_tripped", from)).toHaveLength(1);
      expect(await eventsOf(h, "limit.hit", from)).toEqual([]);
      expect(await taintOf(h, gid)).toMatchObject({ taintedBy: marks ? "canary" : "fetch" });
    });
});

describe("a loop of trips of one user (plan 14b, ruling C44)", () => {
  it("a client delegates a new grant and a decoy call ends it, 7 times: 7 ends, 7 hook calls, and AGENT_TRIP_NOTICES.max mails", async () => {
    const w = await a2World();
    const { h } = w;
    expect(AGENT_TRIP_NOTICES).toEqual({ seconds: 3600, max: 5 });
    const from = (await h.events()).length;
    const gids: string[] = [];
    for (let i = 0; i < 7; i++) {
      const { t, gid } = await rootOf(w);
      gids.push(gid);
      expect(
        await decided(
          await use(w, t.access_token, { tool: "export", effect: "read", canary: "true" }),
        ),
      ).toEqual({ status: 200, body: { decision: "deny", reason: "canary" } });
    }
    for (const gid of gids) expect(await grantOf(h, gid)).toMatchObject({ endReason: "canary" });
    expect(w.hooks).toHaveLength(7);
    expect(w.mail.filter((m) => m.text.includes(NOTICE))).toHaveLength(AGENT_TRIP_NOTICES.max);
    expect(await eventsOf(h, "agents.canary_tripped", from)).toHaveLength(7);
    expect(await eventsOf(h, "limit.hit", from)).toMatchObject([
      { family: "agents-trip:user" },
      { family: "agents-trip:user" },
    ]);
  });
});

describe("oracles (plan 14b Task 14)", () => {
  it("oracle form (C8, C36, C37): at each reader a canary, its repeat, and an unknown value of the same form give equal status, headers, and body bytes; userinfo answers WWW-Authenticate in both schemes", async () => {
    const w = await a2World();
    const { h } = w;
    const readers = httpReaders(w);
    // One grant for each shape, so each reader gets a canary of its own: the first trip of each
    // runs the whole signal path (P-R1), and the repeat runs the path of the event only.
    const jwtGrant = await rootOf(w);
    const tkGrant = await rootOf(w);
    const jwts: string[] = [];
    const tks: string[] = [];
    for (let i = 0; i <= readers.length; i++) {
      jwts.push(await mint(h, jwtGrant.gid, "access-token"));
      tks.push(await mint(h, tkGrant.gid, "api-token"));
    }
    // auth.caller in process: the first canary of each shape.
    expect(await h.auth.caller(atResource(unknownJwt(jwts[0] ?? "")))).toBeNull();
    expect(await h.auth.caller(atResource(jwts[0] ?? ""))).toBeNull();
    expect(await h.auth.caller(atApp(unknownTk()))).toBeNull();
    expect(await h.auth.caller(atApp(tks[0] ?? ""))).toBeNull();
    for (const [i, [reader, request]] of readers.entries()) {
      const values: [string, string, string][] = [
        ["access-token", jwts[i + 1] ?? "", unknownJwt(jwts[i + 1] ?? "")],
        ["api-token", tks[i + 1] ?? "", unknownTk()],
      ];
      for (const [shape, canary, unknown] of values) {
        const none = await bytesOf(await h.auth.handle(request(unknown)));
        const first = await bytesOf(await h.auth.handle(request(canary)));
        const repeat = await bytesOf(await h.auth.handle(request(canary)));
        expect({ reader, shape, first, repeat }).toEqual({
          reader,
          shape,
          first: none,
          repeat: none,
        });
        if (reader.startsWith("userinfo"))
          expect({ reader, shape, challenge: none.headers["www-authenticate"] }).toEqual({
            reader,
            shape,
            challenge: expect.stringMatching(reader.endsWith("DPoP") ? /DPoP/ : /Bearer/),
          });
      }
    }
    // Each first use of a canary signalled: 2 in process, and 6 readers x 2 shapes less the
    // JWT at /tokens/current, which takes a token bearer only and reads no JWS.
    expect(w.hooks).toHaveLength(2 + readers.length * 2 - 1);
  });

  it("equal value: a canary row whose valueHash equals the hash of the live API token T (an attacker's write): T gives the caller of T at auth.caller and at /tokens/current, and nothing trips", async () => {
    const w = await a2World();
    const { h, u } = w;
    const { gid } = await rootOf(w);
    const t = await apiToken(h, u.cookie);
    // The attacker's state, not a product state: no flow writes a canary row with the hash of a
    // real token. An attacker with a write of the table wants the owner's token to end a grant.
    const now = h.clock.now();
    await h.storage.create("agentCanary", {
      id: AGENT_CANARY_PREFIX + newId(now),
      grantId: gid,
      userId: u.user.id,
      valueHash: await sha256Hex(t),
      shape: "api-token",
      trippedAt: null,
      createdAt: now,
      updatedAt: now,
    });
    expect((await h.auth.caller(atApp(t)))?.kind).toBe("token");
    const res = await h.auth.handle(currentGet(t));
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ user: { id: u.user.id } });
    expect(await eventsOf(h, "agents.canary_tripped")).toEqual([]);
    expect((await grantOf(h, gid)).endedAt).toBeNull();
    expect(w.hooks).toEqual([]);
  });
});

describe("escapes from a taint (plan 14b Task 14)", () => {
  it("escape by child: a delegation below a tainted grant G, then a write by the child: deny grant_tainted", async () => {
    const w = await a2World();
    const { t, gid } = await rootOf(w);
    await tainted(w, t.access_token, gid);
    const child = await delegate(w.h, w.c, t.access_token);
    const cid = gidOf(child.access_token);
    expect(await decided(await use(w, child.access_token, WRITE))).toEqual(TAINTED);
    expect((await taintOf(w.h, cid)).taintedBy).toBe("fetch");
  });

  it("escape by sibling (spec 6.7 item 5): a tainted child C of a clean root R; a new delegation D from R writes: allow; C stays tainted", async () => {
    const w = await a2World();
    const { t: r, gid: rid } = await rootOf(w);
    const c = await delegate(w.h, w.c, r.access_token);
    const cid = gidOf(c.access_token);
    await tainted(w, c.access_token, cid);
    expect(await taintOf(w.h, rid)).toEqual({ taintedAt: null, taintedBy: null });
    const d = await delegate(w.h, w.c, r.access_token);
    expect(await decided(await use(w, d.access_token, WRITE))).toEqual(ALLOW);
    expect((await taintOf(w.h, cid)).taintedBy).toBe("fetch");
    expect(await decided(await use(w, c.access_token, WRITE))).toEqual(TAINTED);
  });

  it("escape by refresh: a refresh of the token of a tainted grant, then a write with the new token: deny grant_tainted", async () => {
    const w = await a2World();
    const { t, gid } = await rootOf(w, { scope: "read offline_access" });
    const refresh = t.refresh_token;
    if (!refresh) throw new Error("the agent grant has no refresh token");
    await tainted(w, t.access_token, gid);
    const next = await tokensOf(
      await w.h.auth.handle(
        tokenPost(
          { grant_type: "refresh_token", refresh_token: refresh },
          { authorization: w.c.auth },
        ),
      ),
    );
    expect(gidOf(next.access_token)).toBe(gid);
    expect(await decided(await use(w, next.access_token, WRITE))).toEqual(TAINTED);
  });
});

describe("the clear of a taint (plan 14b Task 14)", () => {
  it("clear without fresh: a session past freshMinutes answers 403 session_not_fresh; the grant stays tainted", async () => {
    const w = await a2World();
    const { t, gid } = await rootOf(w);
    await tainted(w, t.access_token, gid);
    const before = await taintOf(w.h, gid);
    // freshMinutes is 1440 by default.
    w.h.clock.advance(1441 * MINUTE_MS);
    expect(
      await decided(await w.h.auth.handle(post(CLEAR, { grantId: gid }, { cookie: w.u.cookie }))),
    ).toEqual({
      status: 403,
      body: { error: "session_not_fresh" },
    });
    expect(await taintOf(w.h, gid)).toEqual(before);
  });

  it("clear by another: V's fresh session clears U's grant: { ok: true }; the grant stays tainted", async () => {
    const w = await a2World();
    const { t, gid } = await rootOf(w);
    await tainted(w, t.access_token, gid);
    const before = await taintOf(w.h, gid);
    const v = await signedIn(w.h, "bob@example.com");
    expect(
      await decided(await w.h.auth.handle(post(CLEAR, { grantId: gid }, { cookie: v.cookie }))),
    ).toEqual({
      status: 200,
      body: { ok: true },
    });
    expect(await taintOf(w.h, gid)).toEqual(before);
  });

  it("an agent clears its own taint: the agent access token, an API token of the user, and no credential answer 401 and change nothing", async () => {
    const w = await a2World();
    const { h } = w;
    const { t, gid } = await rootOf(w);
    await tainted(w, t.access_token, gid);
    const tk = await apiToken(h, w.u.cookie);
    const before = await grantOf(h, gid);
    const tries: Record<string, string>[] = [
      { authorization: `Bearer ${t.access_token}` },
      { authorization: `DPoP ${t.access_token}`, dpop: "not-a-proof" },
      { authorization: `Bearer ${tk}` },
      // The user's own OAuth access token of the client C: a bearer, not a session.
      { authorization: `Bearer ${w.ut.access_token}` },
      {},
    ];
    for (const headers of tries)
      expect({
        headers,
        answer: await decided(await h.auth.handle(post(CLEAR, { grantId: gid }, headers))),
      }).toEqual({ headers, answer: { status: 401, body: { error: "unauthorized" } } });
    expect(await grantOf(h, gid)).toEqual(before);
    expect(await decided(await use(w, t.access_token, WRITE))).toEqual(TAINTED);
  });
});

describe("refused inputs of an attacker (plan 14b Task 14)", () => {
  it("the use route: details above AGENT_DETAILS_MAX_BYTES, a canary other than true, and a source of another form answer 400 invalid_request with no receipt and no number (C13, C26)", async () => {
    const w = await a2World();
    const { t, gid } = await rootOf(w);
    const text = JSON.stringify({ text: "a".repeat(AGENT_DETAILS_MAX_BYTES) });
    const wrong: Record<string, string>[] = [
      { ...WRITE, details: text },
      { ...WRITE, details: "{" },
      { ...WRITE, canary: "1" },
      { ...WRITE, canary: "TRUE" },
      { ...WRITE, source: "Untrusted" },
      { ...WRITE, summary: "" },
    ];
    for (const fields of wrong)
      expect({ fields, answer: await decided(await use(w, t.access_token, fields)) }).toEqual({
        fields,
        answer: { status: 400, body: { error: "invalid_request" } },
      });
    expect(await grantOf(w.h, gid)).toMatchObject({ seq: 0, taintedAt: null, endedAt: null });
    expect(await receiptsOf(w.h, gid)).toEqual([]);
    expect(await eventsOf(w.h, "agents.canary_tripped")).toEqual([]);
  });

  it("a write of 0 units on a tainted grant with receipts off and no budget: deny grant_tainted at the route (units=0) and in process (units 0)", async () => {
    // On this path the spend has no update to send: no unit, no receipt, no mark. So only the
    // checks of the row as read decide: the rule `taint`, and the same check at the head of the
    // spend (ruling P-R6).
    const w = await a2World({ agents: { receipts: false } });
    const { h } = w;
    const { t, gid } = await rootOf(w);
    await tainted(w, t.access_token, gid);
    const before = await grantOf(h, gid);
    expect(before).toMatchObject({ unitsLeft: null, seq: 0 });
    expect(await decided(await use(w, t.access_token, { ...WRITE, units: "0" }))).toEqual(TAINTED);
    const caller = await h.auth.caller(atResource(t.access_token));
    expect(caller?.kind).toBe("oauth");
    expect(
      await h.auth.api.agents?.use({
        caller: caller as NonNullable<typeof caller>,
        tool: "save",
        effect: "write",
        units: 0,
      }),
    ).toEqual({ ok: true, value: { decision: "deny", reason: "grant_tainted" } });
    expect(await grantOf(h, gid)).toEqual(before);
    expect(await receiptsOf(h, gid)).toEqual([]);
  });

  it("a limiter fault in a tool trip that changes no row: the use route answers deny canary, not 500; one agents.trip_failed; no receipt and no hook; the next call trips (C42)", async () => {
    const w = await a2World({ agents: { canary: { onTrip: "report" } } });
    const { h } = w;
    const { t, gid } = await rootOf(w);
    const decoy = { tool: "export", effect: "read", canary: "true" };
    const from = (await h.events()).length;
    // Ruling C48: a tool trip counts on its own family.
    h.meter.limiterFails = "agents-trip:grant";
    expect(await decided(await use(w, t.access_token, decoy))).toEqual({
      status: 200,
      body: { decision: "deny", reason: "canary" },
    });
    h.meter.limiterFails = null;
    expect(await eventsOf(h, "agents.trip_failed", from)).toMatchObject([{ errorName: "Error" }]);
    expect(await receiptsOf(h, gid)).toEqual([]);
    expect(w.hooks).toEqual([]);
    expect(await decided(await use(w, t.access_token, decoy))).toEqual({
      status: 200,
      body: { decision: "deny", reason: "canary" },
    });
    expect((await receiptsOf(h, gid)).map((r) => [r.seq, r.decision])).toEqual([[1, "trip"]]);
    expect(w.hooks).toHaveLength(1);
  });

  it("a limiter fault in a deny receipt (C49): the use route and the api answer deny grant_tainted, not a failed call; no receipt; one agents.receipt_failed each", async () => {
    const w = await a2World();
    const { h } = w;
    const { t, gid } = await rootOf(w);
    await tainted(w, t.access_token, gid);
    const caller = await h.auth.caller(atResource(t.access_token));
    if (caller === null) throw new Error("no caller");
    const from = (await h.events()).length;
    h.meter.limiterFails = "agents-deny:grant";
    expect(await decided(await use(w, t.access_token, WRITE))).toEqual(TAINTED);
    expect(await h.auth.api.agents?.use({ caller, tool: "save", effect: "write" })).toEqual({
      ok: true,
      value: { decision: "deny", reason: "grant_tainted" },
    });
    h.meter.limiterFails = null;
    expect(await receiptsOf(h, gid)).toEqual([]);
    expect((await grantOf(h, gid)).seq).toBe(0);
    expect(await eventsOf(h, "agents.receipt_failed", from)).toMatchObject([
      { rowId: gid, errorName: "Error" },
      { rowId: gid, errorName: "Error" },
    ]);
    expect((await eventsOf(h, "agents.use", from)).map((e) => [e.decision, e.reason])).toEqual([
      ["deny", "grant_tainted"],
      ["deny", "grant_tainted"],
    ]);
    // With the limiter back, the next deny writes its receipt, number 1.
    expect(await decided(await use(w, t.access_token, WRITE))).toEqual(TAINTED);
    expect((await receiptsOf(h, gid)).map((r) => [r.seq, r.reason])).toEqual([
      [1, "grant_tainted"],
    ]);
  });

  it("a rate deny writes no receipt and takes no number (C5)", async () => {
    const w = await a2World();
    const { t, gid } = await rootOf(w, { budget: JSON.stringify({ units: 10, per_minute: 1 }) });
    expect(await decided(await use(w, t.access_token, WRITE))).toEqual(ALLOW);
    expect(await decided(await use(w, t.access_token, WRITE))).toEqual({
      status: 200,
      body: { decision: "deny", reason: "rate_limited" },
    });
    expect((await receiptsOf(w.h, gid)).map((r) => [r.seq, r.decision])).toEqual([[1, "allow"]]);
    expect(await grantOf(w.h, gid)).toMatchObject({ seq: 1, unitsLeft: 9 });
  });

  it("a deny by the taint runs no later rule (USE_RULE_ORDER): a tainted grant of perMinute 1 denies a write, and the next read still allows", async () => {
    const w = await a2World();
    const { t, gid } = await rootOf(w, { budget: JSON.stringify({ units: 10, per_minute: 1 }) });
    await tainted(w, t.access_token, gid);
    // A new window of perMinute: the untrusted read counted in the old one.
    w.h.clock.advance(61_000);
    expect(await decided(await use(w, t.access_token, WRITE))).toEqual(TAINTED);
    expect(await decided(await use(w, t.access_token, { tool: "search", effect: "read" }))).toEqual(
      ALLOW,
    );
  });

  it("the mint (P-R8): an ended grant answers not_found, and a grant at AGENT_CANARIES_MAX answers conflict", async () => {
    const w = await a2World();
    const { h } = w;
    const { gid } = await rootOf(w);
    for (let i = 0; i < AGENT_CANARIES_MAX; i++) await mint(h, gid, "api-token");
    const create = (shape: CanaryShape, id = gid) =>
      h.auth.api.agents?.canaries?.create({ grantId: id, shape });
    expect(await create("api-token")).toMatchObject({ ok: false, code: "conflict" });
    expect(await create("access-token")).toMatchObject({ ok: false, code: "conflict" });
    // A trip ends the grant: then the mint refuses it.
    const ended = await rootOf(w);
    const value = await mint(h, ended.gid, "api-token");
    expect(await h.auth.caller(atApp(value))).toBeNull();
    expect(await grantOf(h, ended.gid)).toMatchObject({ endReason: "canary" });
    expect(await create("api-token", ended.gid)).toMatchObject({ ok: false, code: "not_found" });
    expect(
      (await h.storage.findMany("agentCanary", [{ field: "grantId", op: "eq", value: gid }]))
        .length,
    ).toBe(AGENT_CANARIES_MAX);
  });

  it("the receipt read: after of -1, 1.5, 01, and a sign answer 400 invalid_body; after past the last number answers the empty page with head null (C17, P-R13)", async () => {
    const w = await a2World();
    const { t, gid } = await rootOf(w);
    for (let i = 0; i < 3; i++)
      expect(await decided(await use(w, t.access_token, WRITE))).toEqual(ALLOW);
    const read = async (after: string) =>
      decided(
        await w.h.auth.handle(
          new Request(
            `${BASE_URL}/auth/oauth/grants/receipts?${new URLSearchParams({ grantId: gid, after })}`,
            { headers: { cookie: w.u.cookie } },
          ),
        ),
      );
    for (const after of ["-1", "1.5", "01", "+1", " 1", "1e2", ""])
      expect({ after, answer: await read(after) }).toEqual({
        after,
        answer: { status: 400, body: { error: "invalid_body" } },
      });
    // The in-process api has its own check: an app can pass on the text of a person.
    const receipts = w.h.auth.api.oauth?.receipts;
    for (const after of ["-1", "1.5", "01", "+1", " 1", "1e2", ""])
      expect({
        after,
        answer: await receipts?.({ userId: w.u.user.id, grantId: gid, after }),
      }).toEqual({
        after,
        answer: { ok: false, code: "invalid_body", status: 400 },
      });
    expect(await read("3")).toEqual({
      status: 200,
      body: { receipts: [], next: null, head: null },
    });
    // Above the 32-bit top of the column: the read starts at the top and finds no row.
    expect(await read("9999999999")).toEqual({
      status: 200,
      body: { receipts: [], next: null, head: null },
    });
    const two = (await read("2")) as { status: number; body: { receipts: { seq: number }[] } };
    expect(two.body.receipts.map((r) => r.seq)).toEqual([3]);
  });
});

/** Records the count of rows of each `findMany` of `agentReceipt` on the base store of `h`. */
function receiptReads(h: World): number[] {
  const rows: number[] = [];
  const store = h.storage as StorageAdapter & Record<string, unknown>;
  const inner = store.findMany.bind(store);
  store.findMany = (async (...args: Parameters<StorageAdapter["findMany"]>) => {
    const out = await inner(...args);
    if (args[0] === "agentReceipt") rows.push(out.length);
    return out;
  }) as StorageAdapter["findMany"];
  return rows;
}

describe("the receipt read of another user (plan 14b Task 14)", () => {
  it("cross tenant (C4, C34): V reads U's grant of 150 receipts: the bytes of an unknown grant, 0 rows, no next, head null, and one read of at most one page plus one row", async () => {
    const w = await a2World();
    const { h } = w;
    const { t, gid } = await rootOf(w);
    for (let i = 0; i < 150; i++)
      expect(await decided(await use(w, t.access_token, WRITE))).toEqual(ALLOW);
    expect((await grantOf(h, gid)).seq).toBe(150);
    const own = (await (
      await h.auth.handle(
        new Request(`${BASE_URL}/auth/oauth/grants/receipts?grantId=${gid}`, {
          headers: { cookie: w.u.cookie },
        }),
      )
    ).json()) as { receipts: unknown[]; next: string | null; head: string | null };
    expect({ rows: own.receipts.length, next: own.next, head: typeof own.head }).toEqual({
      rows: AGENT_RECEIPT_PAGE_MAX,
      next: String(AGENT_RECEIPT_PAGE_MAX),
      head: "string",
    });
    const v = await signedIn(h, "bob@example.com");
    const read = (id: string) =>
      h.auth.handle(
        new Request(`${BASE_URL}/auth/oauth/grants/receipts?grantId=${id}`, {
          headers: { cookie: v.cookie },
        }),
      );
    const rows = receiptReads(h);
    h.meter.calls = [];
    const unknown = await bytesOf(await read(agentGrantId(new Date(0))));
    const unknownCalls = h.meter.calls;
    h.meter.calls = [];
    const cross = await bytesOf(await read(gid));
    const crossCalls = h.meter.calls;
    h.meter.calls = null;
    expect(cross).toEqual(unknown);
    expect(JSON.parse(cross.body)).toEqual({ receipts: [], next: null, head: null });
    expect(crossCalls).toEqual(unknownCalls);
    expect(crossCalls.filter((c) => c.endsWith(":agentReceipt"))).toEqual([
      "findMany:agentReceipt",
    ]);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toBe(0);
    expect(rows[1]).toBeLessThanOrEqual(AGENT_RECEIPT_PAGE_MAX + 1);
  });
});

/**
 * The faults of the lookup and the trip (ruling C35): a port call that throws at its `n`-th
 * call after the arm, or the mail port or the hook of the app. `before` marks a fault before
 * the mark of the trip took the canary: the canary then has no mark, and the next use trips
 * again. A fault of the mark leaves the end in place (ruling C45). Plan 14c Task 8 (ruling A14):
 * update 1 of `agentGrant` is the owed write before the end, and update 5 is the clear after the
 * notice (update 4 is the number of the receipt).
 */
const FAULTS = [
  { at: "the canary read", call: "findOne:agentCanary", n: 1, before: true },
  { at: "the grant read", call: "findOne:agentGrant", n: 1, before: true },
  { at: "the canary read of the trip", call: "findOne:agentCanary", n: 2, before: true },
  { at: "the owed write of the trip", call: "update:agentGrant", n: 1, before: true },
  { at: "the end of the trip", call: "update:agentGrant", n: 2, before: true },
  { at: "the mark of the trip", call: "update:agentCanary", n: 1, before: true },
  { at: "the receipt insert", call: "create:agentReceipt", n: 1, before: false },
  { at: "the second run of the end", call: "update:agentGrant", n: 3, before: false },
  { at: "the user read of the notice", call: "findOne:user", n: 1, before: false },
  { at: "the mail port", call: "mail", n: 1, before: false },
  { at: "the hook", call: "hook", n: 1, before: false },
  { at: "the clear of the trip", call: "update:agentGrant", n: 5, before: false },
] as const;

/**
 * Ruling C42: the fault event of each fault after the commit of a trip. The step that failed
 * writes it, and the steps after it still run.
 */
const AFTER_COMMIT: Partial<Record<(typeof FAULTS)[number]["at"], string>> = {
  "the receipt insert": "agents.receipt_failed",
  "the second run of the end": "agents.trip_failed",
  "the user read of the notice": "agents.trip_failed",
  "the mail port": "notice.mail_failed",
  "the hook": "hook.after_failed",
  // The clear runs alone: the signal went, and the owed fields stay for the sweep.
  "the clear of the trip": "agents.trip_failed",
};

/** The count of the fault event of `f` after the first `from` events: one for a fault after the commit. */
async function afterCommitEvents(h: World, f: (typeof FAULTS)[number], from: number) {
  const name = AFTER_COMMIT[f.at];
  if (name === undefined) throw new Error(`no fault event for ${f.at}`);
  return (await eventsOf(h, name, from)).length;
}

/** Arms the fault `f` on the world `w` for the next call; answers a count of its fires. */
function arm(w: A2, f: (typeof FAULTS)[number]): { fired: () => number; off: () => void } {
  let fired = 0;
  let seen = 0;
  const off = () => {
    w.h.meter.before = undefined;
    w.faults.mail = false;
    w.faults.hook = false;
  };
  if (f.call === "mail" || f.call === "hook") {
    w.faults[f.call] = true;
    const start = w.faults.fired;
    return { fired: () => w.faults.fired - start, off };
  }
  w.h.meter.before = async (call) => {
    if (call !== f.call || ++seen !== f.n) return;
    fired++;
    w.h.meter.before = undefined;
    throw new Error(`store fault at ${f.at}`);
  };
  return { fired: () => fired, off };
}

/**
 * Ruling C42: after a fault after the commit, each other step of the signal still ran. The
 * counts since `before`: hook calls, trip receipts of the grant `gid`, and trip notices. The
 * step of the fault itself has 0; each other step has 1.
 */
async function restOfSignal(
  w: A2,
  f: (typeof FAULTS)[number],
  gid: string,
  before: { hooks: number; notices: number },
) {
  const notices = () => w.mail.filter((m) => m.text.includes(NOTICE)).length;
  const got = {
    hooks: w.hooks.length - before.hooks,
    receipts: (await receiptsOf(w.h, gid)).filter((r) => r.decision === "trip").length,
    notices: notices() - before.notices,
  };
  const want = {
    hooks: f.at === "the hook" ? 0 : 1,
    receipts: f.at === "the receipt insert" ? 0 : 1,
    notices: f.at === "the user read of the notice" || f.at === "the mail port" ? 0 : 1,
  };
  return { got, want };
}

describe("a fault in the canary lookup or the trip at each reader (plan 14b Task 14, C35)", () => {
  it("each fault at each reader: the answer bytes of an unknown value, auth.caller resolves, and a fault before the commit leaves the canary to trip again", async () => {
    // Each of the about 120 trips here is of one user. The trip mail cap of that user (ruling
    // C44) would stop the user read and the mail after 5 trips, so the faults at those steps
    // would not fire. A wider window keeps each step in reach.
    const w = await a2World({ limits: { windows: { "agents-trip:user": { max: 1000 } } } });
    const { h } = w;
    const readers = httpReaders(w);
    for (const f of FAULTS) {
      // In process: auth.caller with a JWT canary and with a tk_ canary.
      for (const shape of ["access-token", "api-token"] as const) {
        const { gid } = await rootOf(w);
        const value = await mint(h, gid, shape);
        const request = shape === "api-token" ? atApp : atResource;
        const unknown = shape === "api-token" ? unknownTk() : unknownJwt(value);
        expect(await h.auth.caller(request(unknown))).toBeNull();
        const hooks = w.hooks.length;
        const notices = w.mail.filter((m) => m.text.includes(NOTICE)).length;
        const from = (await h.events()).length;
        const fault = arm(w, f);
        await expect(h.auth.caller(request(value))).resolves.toBeNull();
        expect({ at: f.at, shape, fired: fault.fired() }).toEqual({ at: f.at, shape, fired: 1 });
        fault.off();
        if (!f.before) {
          expect({ at: f.at, shape, events: await afterCommitEvents(h, f, from) }).toEqual({
            at: f.at,
            shape,
            events: 1,
          });
          const rest = await restOfSignal(w, f, gid, { hooks, notices });
          expect({ at: f.at, shape, rest: rest.got }).toEqual({ at: f.at, shape, rest: rest.want });
        }
        if (f.before) {
          expect(await h.auth.caller(request(value))).toBeNull();
          expect({ at: f.at, shape, trips: w.hooks.length - hooks }).toEqual({
            at: f.at,
            shape,
            trips: 1,
          });
        }
      }
      for (const [reader, request] of readers) {
        const { gid } = await rootOf(w);
        const shape = reader === "tokens/current" ? "api-token" : "access-token";
        const value = await mint(h, gid, shape);
        const none = await bytesOf(
          await h.auth.handle(request(shape === "api-token" ? unknownTk() : unknownJwt(value))),
        );
        const hooks = w.hooks.length;
        const notices = w.mail.filter((m) => m.text.includes(NOTICE)).length;
        const from = (await h.events()).length;
        const fault = arm(w, f);
        const answer = await bytesOf(await h.auth.handle(request(value)));
        expect({ at: f.at, reader, answer, fired: fault.fired() }).toEqual({
          at: f.at,
          reader,
          answer: none,
          fired: 1,
        });
        fault.off();
        if (!f.before) {
          expect({ at: f.at, reader, events: await afterCommitEvents(h, f, from) }).toEqual({
            at: f.at,
            reader,
            events: 1,
          });
          const rest = await restOfSignal(w, f, gid, { hooks, notices });
          expect({ at: f.at, reader, rest: rest.got }).toEqual({
            at: f.at,
            reader,
            rest: rest.want,
          });
        }
        if (f.before) {
          expect(await bytesOf(await h.auth.handle(request(value)))).toEqual(none);
          expect({ at: f.at, reader, trips: w.hooks.length - hooks }).toEqual({
            at: f.at,
            reader,
            trips: 1,
          });
        }
      }
    }
  });

  it("a fault at the second run of the end, after the commit of the mark: the trip still signals once, by that use or by the next use of the value (a hook call, a receipt, a notice)", async () => {
    const w = await a2World();
    const { h } = w;
    const { gid } = await rootOf(w);
    const value = await mint(h, gid, "api-token");
    const second = FAULTS.find((f) => f.at === "the second run of the end");
    if (!second) throw new Error("no fault row");
    const from = (await h.events()).length;
    const fault = arm(w, second);
    expect(await h.auth.caller(atApp(value))).toBeNull();
    expect(fault.fired()).toBe(1);
    fault.off();
    // Ruling C42: one fault event of the second run, with the canary as `rowId`.
    const canary = await h.storage.findOne("agentCanary", [
      { field: "grantId", op: "eq", value: gid },
    ]);
    if (canary === null) throw new Error("no canary row");
    expect(await eventsOf(h, "agents.trip_failed", from)).toMatchObject([
      { rowId: canary.id, errorName: "Error" },
    ]);
    expect(await grantOf(h, gid)).toMatchObject({ endReason: "canary" });
    expect(await h.auth.caller(atApp(value))).toBeNull();
    expect({
      hooks: w.hooks.length,
      notices: w.mail.filter((m) => m.text.includes(NOTICE)).length,
      receipts: (await receiptsOf(h, gid)).map((r) => [r.seq, r.decision]),
    }).toEqual({ hooks: 1, notices: 1, receipts: [[1, "trip"]] });
  });

  it("a fault at the second run of a decoy trip: agents.trip_failed names the grant as rowId, so an operator can find the tree; the signal still goes (N2)", async () => {
    const w = await a2World();
    const { h } = w;
    const { t, gid } = await rootOf(w);
    const second = FAULTS.find((f) => f.at === "the second run of the end");
    if (!second) throw new Error("no fault row");
    const from = (await h.events()).length;
    const fault = arm(w, second);
    expect(
      await decided(
        await use(w, t.access_token, { tool: "export", effect: "read", canary: "true" }),
      ),
    ).toEqual({ status: 200, body: { decision: "deny", reason: "canary" } });
    expect(fault.fired()).toBe(1);
    fault.off();
    expect(await eventsOf(h, "agents.trip_failed", from)).toMatchObject([
      { rowId: gid, errorName: "Error" },
    ]);
    expect(await grantOf(h, gid)).toMatchObject({ endReason: "canary" });
    expect({
      hooks: w.hooks.length,
      receipts: (await receiptsOf(h, gid)).map((r) => [r.seq, r.decision]),
    }).toEqual({ hooks: 1, receipts: [[1, "trip"]] });
  });
});

/** Each row of `userId` in the models that hold the rows of an agent grant. */
async function rowsOf(h: World, userId: string) {
  const out: Partial<Record<ModelName, number>> = {};
  for (const model of ["agentGrant", "agentCanary", "agentReceipt", "oauthToken"] as const)
    out[model] = (
      await h.storage.findMany(model, [{ field: "userId", op: "eq", value: userId }])
    ).length;
  return out;
}

describe("the erase of a deleted user (plan 14b Task 14, C40)", () => {
  it("U with grants, canaries, and more receipts than one page deletes the account; the sweep runs until both flags are false two times; no row of U stays; V loses nothing", {
    timeout: 300_000,
  }, async () => {
    const w = await a2World();
    const { h } = w;
    const g = await rootOf(w, { scope: "read offline_access" });
    const child = await delegate(h, w.c, g.t.access_token);
    await mint(h, g.gid, "api-token");
    await mint(h, g.gid, "access-token");
    await mint(h, gidOf(child.access_token), "api-token");
    const total = GONE_RECEIPT_PAGE + 20;
    for (let i = 0; i < total; i++) {
      // A new window of the route limits each 500 calls; the agent token lives 5 minutes.
      if (i % 500 === 499) h.clock.advance(61_000);
      expect(await decided(await use(w, g.t.access_token, WRITE))).toEqual(ALLOW);
    }
    for (let i = 0; i < 3; i++)
      expect(await decided(await use(w, child.access_token, WRITE))).toEqual(ALLOW);
    // V: a second user with a grant, a canary, and receipts.
    const v = await signedIn(h, "bob@example.com");
    const vt = await userTokenOf(h, w.c, v.cookie);
    const vg = await delegate(h, w.c, vt.access_token, { scope: "read offline_access" });
    await mint(h, gidOf(vg.access_token), "api-token");
    for (let i = 0; i < 3; i++)
      expect(await decided(await use(w, vg.access_token, WRITE))).toEqual(ALLOW);
    const vBefore = await rowsOf(h, v.user.id);
    expect(vBefore).toEqual({ agentGrant: 1, agentCanary: 1, agentReceipt: 3, oauthToken: 2 });
    const uBefore = await rowsOf(h, w.u.user.id);
    expect(uBefore).toMatchObject({ agentGrant: 2, agentCanary: 3, agentReceipt: total + 3 });
    const deleted = await h.auth.handle(post("/auth/user/delete", {}, { cookie: w.u.cookie }));
    expect(deleted.status).toBe(200);
    // The act keeps the agent rows for the sweep (rulings O-R7 and C2).
    expect((await rowsOf(h, w.u.user.id)).agentReceipt).toBe(total + 3);
    const runs: [boolean, boolean][] = [];
    let clear = 0;
    while (clear < 2 && runs.length < 40) {
      const r = await h.auth.api.sweepExpired();
      runs.push([r.goneUserGrantsLeft, r.goneUserReceiptsLeft]);
      if (!r.goneUserGrantsLeft && !r.goneUserReceiptsLeft) clear++;
    }
    expect(clear).toBe(2);
    expect(await rowsOf(h, w.u.user.id)).toEqual({
      agentGrant: 0,
      agentCanary: 0,
      agentReceipt: 0,
      oauthToken: 0,
    });
    expect(await rowsOf(h, v.user.id)).toEqual(vBefore);
  });
});
