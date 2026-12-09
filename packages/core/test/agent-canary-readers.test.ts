import { describe, expect, it } from "vitest";
import type { AuthConfig, MailMessage } from "../src/config.js";
import { ACCESS_TOKEN_URN, EXCHANGE_GRANT } from "../src/engine/oauth-grant-types.js";
import type { AuthEvent } from "../src/observe/port.js";
import { randomBase64Url, sha256Hex } from "../src/primitives/crypto.js";
import { decodeJws } from "../src/primitives/jwk.js";
import type { CanaryShape } from "../src/schema.js";
import {
  answerOf,
  atResource,
  callsOf,
  ended,
  grantOf,
  grantWorld,
  introspectPost,
  usePost,
  type World,
} from "./agent-use-world.js";
import { BASE_URL, recordCredential } from "./helpers.js";
import { oauthHandle, RESOURCE, tokenPost } from "./oauth-helpers.js";

/**
 * Plan 14b Task 6: a canary at the four credential readers, rulings C8,
 * C14, C24, P-R1, and P-R2. G is a live root grant with `onTrip` "end"
 * (the default) and no budget, from a real delegation of the client C (the
 * confidential exchange client X of the cases). I is the introspection
 * client. T is an API token of the user. Each reader answers a canary as
 * it answers an unknown value of the same form.
 */

const NOTICE = "A canary of an agent grant of your account was used.";
const SCOPES = { read: "Read your mail", write: "Change your mail" };
const DAY_MS = 86_400_000;

/**
 * A grant world with the mail and the hook of a trip recorded. With the canary off, `createAuth`
 * refuses `hooks.agents` (the hook would never run), so that world has no hook.
 */
async function canaryWorld(extra: Partial<AuthConfig> = {}) {
  const mail: MailMessage[] = [];
  const hooks: unknown[] = [];
  const off = extra.agents !== false && extra.agents?.canary === false;
  const w = await grantWorld(null, {
    mail: { send: async (m) => void mail.push(m) },
    ...(off ? {} : { hooks: { agents: { tripped: (e) => void hooks.push(e) } } }),
    ...extra,
  });
  return { ...w, mail, hooks };
}

/** A canary of `gid` through the api. The value goes on the deny list of the event check. */
async function minted(h: World, gid: string, shape: CanaryShape) {
  const r = await h.auth.api.agents?.canaries?.create({ grantId: gid, shape });
  if (!r?.ok) throw new Error(r ? r.code : "no canaries api");
  recordCredential(r.value.value);
  return r.value.value;
}

/** Each event `agents.canary_tripped` so far. */
const trips = async (h: World): Promise<AuthEvent[]> =>
  (await h.events()).filter((e) => e.name === "agents.canary_tripped");

/** The storage calls that read or write `agentCanary`. */
const canaryCalls = (calls: readonly string[]) => calls.filter((c) => c.endsWith(":agentCanary"));

/** The port calls that write. */
const writesOf = (calls: readonly string[]) =>
  calls.filter((c) => /^(update|create|createMany|delete|deleteRows|transaction)\b/.test(c));

/** A request of an app page with the bearer `token`. */
const atApp = (token: string) =>
  new Request(`${BASE_URL}/app`, { headers: { authorization: `Bearer ${token}` } });

/** A request to the resource with `Authorization: DPoP`. The resolve runs before the proof. */
const dpopAt = (token: string) =>
  new Request(`${RESOURCE}/tools`, {
    headers: { authorization: `DPoP ${token}`, dpop: "not-a-proof" },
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

const useForm = (token: string) => ({ token, tool: "search", effect: "read" });

/** The header of the trace id: a new random value on each answer, so no two answers share it. */
const TRACE = "x-authtempo-trace";

/**
 * The status, each header, and the body bytes of an answer. The trace header must be present,
 * and its value is left out: it is random for each request, of a canary or not.
 */
async function bytesOf(res: Response) {
  const headers = Object.fromEntries(res.headers);
  expect(headers[TRACE]).toMatch(/^[0-9a-f]{32}$/);
  headers[TRACE] = "(random)";
  return { status: res.status, headers, body: await res.text() };
}

/** A tk_ value of the API token form that no row holds. */
const unknownTk = () => recordCredential(`tk_${randomBase64Url(32)}`);

/** A JWS of the form of `jwt`, with other random bytes of the same length in place of the signature. */
function unknownJwt(jwt: string): string {
  const [head, body, sig] = jwt.split(".");
  const bytes = decodeJws(jwt)?.signature.length;
  if (!head || !body || !sig || bytes === undefined) throw new Error("no JWS");
  return recordCredential(`${head}.${body}.${randomBase64Url(bytes)}`);
}

/** An API token T of the user of the session `cookie`. */
async function apiToken(h: World, cookie: string): Promise<string> {
  const session = await h.auth.session(new Request(`${BASE_URL}/app`, { headers: { cookie } }));
  if (!session) throw new Error("no session");
  const made = await h.auth.api.tokens.create({ session, name: "script" });
  if (!made.ok) throw new Error(made.code);
  return recordCredential(made.value.token);
}

describe("a canary at the four readers (plan 14b Task 6)", () => {
  it("caller tk: auth.caller answers null, G ends, and the event names the reader caller and the shape api-token", async () => {
    const { h, gid } = await canaryWorld();
    const value = await minted(h, gid, "api-token");
    expect(await h.auth.caller(atApp(value))).toBeNull();
    expect(await grantOf(h, gid)).toMatchObject({ endReason: "canary" });
    expect((await grantOf(h, gid)).endedAt).not.toBeNull();
    expect(await trips(h)).toEqual([
      expect.objectContaining({
        via: "credential",
        reader: "caller",
        action: "end",
        shape: "api-token",
      }),
    ]);
  });

  it("caller JWT: the Bearer scheme trips, and the DPoP scheme then is a repeat with the event only", async () => {
    const { h, gid, hooks, mail } = await canaryWorld();
    const value = await minted(h, gid, "access-token");
    expect(await h.auth.caller(atResource(value))).toBeNull();
    const second = await callsOf(h, () => h.auth.caller(dpopAt(value)));
    expect(second.value).toBeNull();
    expect(writesOf(second.calls)).toEqual([]);
    expect(await trips(h)).toEqual([
      expect.objectContaining({ reader: "caller", shape: "access-token" }),
      expect.objectContaining({ reader: "caller", shape: "access-token" }),
    ]);
    expect(hooks).toHaveLength(1);
    expect(mail.filter((m) => m.text.includes(NOTICE))).toHaveLength(1);
    expect(await grantOf(h, gid)).toMatchObject({ endReason: "canary" });
  });

  it("token endpoint: X posts the JWT canary as subject_token and gets 400 invalid_request; the reader is token", async () => {
    const { h, c, gid } = await canaryWorld();
    const value = await minted(h, gid, "access-token");
    const res = await h.auth.handle(exchangePost(c.auth, value));
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: "invalid_request" });
    expect(await trips(h)).toEqual([expect.objectContaining({ reader: "token" })]);
    expect(await grantOf(h, gid)).toMatchObject({ endReason: "canary" });
  });

  it("introspection: I posts the JWT canary and gets 200 { active: false }; the reader is introspect", async () => {
    const { h, rs, gid } = await canaryWorld();
    const value = await minted(h, gid, "access-token");
    const res = await h.auth.handle(introspectPost({ token: value }, { authorization: rs.auth }));
    expect(await answerOf(res)).toMatchObject({ status: 200, body: { active: false } });
    expect(await trips(h)).toEqual([expect.objectContaining({ reader: "introspect" })]);
    expect(await grantOf(h, gid)).toMatchObject({ endReason: "canary" });
  });

  it("use route: I posts the JWT canary and gets 200 deny invalid_token; the reader is use", async () => {
    const { h, rs, gid } = await canaryWorld();
    const value = await minted(h, gid, "access-token");
    const res = await h.auth.handle(usePost(useForm(value), { authorization: rs.auth }));
    expect(await answerOf(res)).toMatchObject({
      status: 200,
      body: { decision: "deny", reason: "invalid_token" },
    });
    expect(await trips(h)).toEqual([expect.objectContaining({ reader: "use" })]);
    expect(await grantOf(h, gid)).toMatchObject({ endReason: "canary" });
  });

  it("same answer: at each reader an unknown value of the same form and then the canary give equal status, headers, and body bytes", async () => {
    const { h, c, rs, gid } = await canaryWorld();
    const tk = await minted(h, gid, "api-token");
    const jwts = [
      await minted(h, gid, "access-token"),
      await minted(h, gid, "access-token"),
      await minted(h, gid, "access-token"),
      await minted(h, gid, "access-token"),
    ] as const;
    // auth.caller: an in-process answer, and the HTTP answer of GET /tokens/current.
    expect(await h.auth.caller(atApp(unknownTk()))).toBeNull();
    expect(await h.auth.caller(atApp(tk))).toBeNull();
    const current = (token: string) =>
      h.auth.handle(
        new Request(`${BASE_URL}/auth/tokens/current`, {
          headers: { authorization: `Bearer ${token}` },
        }),
      );
    const unknownCurrent = await bytesOf(await current(unknownTk()));
    expect(await bytesOf(await current(tk))).toEqual(unknownCurrent);
    expect(await h.auth.caller(atResource(unknownJwt(jwts[0])))).toBeNull();
    expect(await h.auth.caller(atResource(jwts[0]))).toBeNull();
    const pairs: [string, (v: string) => Request][] = [
      ["token", (v) => exchangePost(c.auth, v)],
      ["introspect", (v) => introspectPost({ token: v }, { authorization: rs.auth })],
      ["use", (v) => usePost(useForm(v), { authorization: rs.auth })],
    ];
    for (const [i, [reader, post]] of pairs.entries()) {
      const jwt = jwts[i + 1] ?? "";
      const unknown = await bytesOf(await h.auth.handle(post(unknownJwt(jwt))));
      const canary = await bytesOf(await h.auth.handle(post(jwt)));
      expect({ reader, canary }).toEqual({ reader, canary: unknown });
    }
    expect((await trips(h)).map((e) => (e as { reader?: string }).reader)).toEqual([
      "caller",
      "caller",
      "caller",
      "token",
      "introspect",
      "use",
    ]);
  });

  it("real first: T itself at auth.caller answers the caller of T and reads no agentCanary", async () => {
    const { h, s } = await canaryWorld();
    const t = await apiToken(h, s.cookie);
    const r = await callsOf(h, () => h.auth.caller(atApp(t)));
    expect(r.value?.kind).toBe("token");
    expect(canaryCalls(r.calls)).toEqual([]);
  });

  it("refused real: an expired real access token at each reader, and a retired real API token at auth.caller, answer as before and read no agentCanary", async () => {
    const { h, c, rs, s, t } = await canaryWorld();
    const tk = await apiToken(h, s.cookie);
    await h.storage.update(
      "apiToken",
      [{ field: "tokenHash", op: "eq", value: await sha256Hex(tk) }],
      { retiredAt: h.clock.now() },
    );
    const retired = await callsOf(h, () => h.auth.caller(atApp(tk)));
    expect(retired.value).toBeNull();
    expect(canaryCalls(retired.calls)).toEqual([]);
    // The agent token lives agents.accessTtlMinutes (5); its key still verifies.
    h.clock.advance(6 * 60_000);
    const token = t.access_token;
    const bearer = await callsOf(h, () => h.auth.caller(atResource(token)));
    const dpop = await callsOf(h, () => h.auth.caller(dpopAt(token)));
    const exchange = await callsOf(h, async () =>
      answerOf(await h.auth.handle(exchangePost(c.auth, token))),
    );
    const introspected = await callsOf(h, async () =>
      answerOf(await h.auth.handle(introspectPost({ token }, { authorization: rs.auth }))),
    );
    const used = await callsOf(h, async () =>
      answerOf(await h.auth.handle(usePost(useForm(token), { authorization: rs.auth }))),
    );
    expect([bearer.value, dpop.value]).toEqual([null, null]);
    expect(exchange.value).toMatchObject({ status: 400, body: { error: "invalid_request" } });
    expect(introspected.value).toMatchObject({ status: 200, body: { active: false } });
    expect(used.value).toMatchObject({
      status: 200,
      body: { decision: "deny", reason: "invalid_token" },
    });
    for (const r of [bearer, dpop, exchange, introspected, used])
      expect(canaryCalls(r.calls)).toEqual([]);
    expect(await trips(h)).toEqual([]);
  });

  it("plain path: a live plain token at auth.caller and at introspection makes the calls of eb66ffca8", async () => {
    const { h, rs, u } = await canaryWorld();
    const caller = await callsOf(h, () => h.auth.caller(atResource(u.access_token)));
    const access = await callsOf(h, async () =>
      answerOf(
        await h.auth.handle(introspectPost({ token: u.access_token }, { authorization: rs.auth })),
      ),
    );
    expect(caller.value).toMatchObject({ kind: "oauth", agent: null });
    expect(access.value.body).toMatchObject({ active: true });
    expect({ caller: caller.calls, access: access.calls }).toEqual({
      caller: ["findOne:jwk", "findOne:oauthClient", "findOne:user"],
      access: [
        "findOne:oauthClient",
        "findOne:jwk",
        "findOne:oauthClient",
        "findOne:user",
        "findOne:oauthConsent",
      ],
    });
  });

  it("unknown cost: a random tk_ value at auth.caller makes 2 storage calls, the apiToken read and the agentCanary read", async () => {
    const { h } = await canaryWorld();
    const r = await callsOf(h, () => h.auth.caller(atApp(unknownTk())));
    expect(r.value).toBeNull();
    expect(r.calls).toEqual(["findOne:apiToken", "findOne:agentCanary"]);
  });

  it("no canary form: a forged JWS of typ JWT under the real kid reads the key and no agentCanary", async () => {
    const { h, t } = await canaryWorld();
    const [head = "", body = ""] = t.access_token.split(".");
    const header = JSON.parse(atob(head.replace(/-/g, "+").replace(/_/g, "/"))) as object;
    const jwtHead = btoa(JSON.stringify({ ...header, typ: "JWT" }))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
    const forged = unknownJwt(`${jwtHead}.${body}.${t.access_token.split(".")[2]}`);
    const r = await callsOf(h, () => h.auth.caller(atResource(forged)));
    expect(r.value).toBeNull();
    expect(r.calls).toEqual(["findOne:jwk"]);
  });

  it("gone grant: a canary whose grant row goes after the canary read answers null with no trip event and no write", async () => {
    const { h, gid, hooks } = await canaryWorld();
    const value = await minted(h, gid, "api-token");
    // The race of a grant delete: the delete commits between the canary read and the grant read.
    h.meter.before = async (call) => {
      if (call !== "findOne:agentGrant") return;
      await h.storage.delete("agentCanary", [{ field: "grantId", op: "eq", value: gid }]);
      await h.storage.delete("agentGrant", [{ field: "id", op: "eq", value: gid }]);
    };
    const r = await callsOf(h, () => h.auth.caller(atApp(value)));
    h.meter.before = undefined;
    expect(r.value).toBeNull();
    expect(r.calls).toEqual(["findOne:apiToken", "findOne:agentCanary", "findOne:agentGrant"]);
    expect(writesOf(r.calls)).toEqual([]);
    expect(await trips(h)).toEqual([]);
    expect(hooks).toEqual([]);
  });

  it("later use: a canary minted 7 days before, with G ended since, signals at its first trip and sends the notice; no grant row changes", async () => {
    const { h, gid, hooks, mail } = await canaryWorld();
    const value = await minted(h, gid, "api-token");
    h.clock.advance(DAY_MS);
    await ended(h, gid);
    h.clock.advance(6 * DAY_MS);
    const before = await grantOf(h, gid);
    expect(await h.auth.caller(atApp(value))).toBeNull();
    expect(hooks).toEqual([expect.objectContaining({ grantId: gid, reader: "caller" })]);
    expect(mail.filter((m) => m.text.includes(NOTICE))).toHaveLength(1);
    // The action changes no grant row: the end of the user stays. The receipt of the trip
    // takes the next number, so `seq` moves by one (ruling C27), and nothing else moves.
    const after = await grantOf(h, gid);
    expect({ ...after, seq: before.seq }).toEqual(before);
    expect(after.seq).toBe(before.seq + 1);
    expect(before.endReason).toBe("user");
    const receipts = await h.storage.findMany("agentReceipt", [
      { field: "grantId", op: "eq", value: gid },
    ]);
    expect(receipts).toEqual([
      expect.objectContaining({ tool: "canary", decision: "trip", reason: "end" }),
    ]);
  });

  it("canary off: a canary row, then canary false: auth.caller answers null and reads no agentCanary", async () => {
    const { h, gid } = await canaryWorld({ agents: { canary: false } });
    // An instance with the canary on, on the same storage and clock, mints the row.
    const on = oauthHandle({
      storage: h.storage,
      clock: h.clock,
      oauth: {
        resources: [RESOURCE],
        scopes: SCOPES,
        registration: { cimd: false, dynamic: true },
      },
    });
    const r = await on.auth.api.agents?.canaries?.create({ grantId: gid, shape: "api-token" });
    if (!r?.ok) throw new Error("no canary");
    recordCredential(r.value.value);
    const read = await callsOf(h, () => h.auth.caller(atApp(r.value.value)));
    expect(read.value).toBeNull();
    expect(read.calls).toEqual(["findOne:apiToken"]);
    expect(await trips(h)).toEqual([]);
    expect((await grantOf(h, gid)).endedAt).toBeNull();
  });
});
