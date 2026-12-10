import { describe, expect, it } from "vitest";
import type { ApprovalPresence, MailMessage } from "../src/config.js";
import { approvePagePath } from "../src/engine/oauth-authorize.js";
import { ACCESS_TOKEN_URN, EXCHANGE_GRANT } from "../src/engine/oauth-grant-types.js";
import { passkeyRegistrationOptions, verifyPasskeyRegistration } from "../src/engine/passkeys.js";
import { defaultApprovalPage } from "../src/http/approve-page.js";
import { framed } from "../src/http/confirm-page.js";
import { RequestOptionsJson } from "../src/http/contract/shapes.js";
import { noScriptPagePolicy } from "../src/http/csp.js";
import { TRACE_HEADER } from "../src/observe/trace.js";
import { fromBase64Url, sha256Hex } from "../src/primitives/crypto.js";
import { newId } from "../src/primitives/ids.js";
import { AGENT_APPROVAL_PREFIX, type AgentApprovalRow, type UserRow } from "../src/schema.js";
import {
  type SoftAuthenticationResponse,
  SoftAuthenticator,
} from "../src/testing/soft-authenticator.js";
import {
  answerOf,
  gidOf,
  IP,
  made,
  receiptsOf,
  resourceServer,
  usePost,
  userToken,
  type World,
  world,
} from "./agent-use-world.js";
import { APP_ORIGIN, BASE_URL, recordCredential, sessionFor } from "./helpers.js";
import { REDIRECT, signedIn, tokenPost } from "./oauth-helpers.js";

/**
 * Plan 14d Task 5: the adversarial proofs of the proof of presence, from the outside. Each row
 * goes through `auth.handle`: the use route of the resource server I, the approve page and its
 * POST with the session cookie of the person, the options route, the sign-in and the
 * re-authentication routes of core, and `auth.api.oauth.decideApproval`. Each approval row
 * comes from a real ask at the use route. Each passkey comes from a registration of a
 * `SoftAuthenticator` through the engine. The page script is fixed text (Task 3), so a row
 * does what the script does by hand: it POSTs the options route with the cookie and the Origin,
 * signs with the `SoftAuthenticator`, and POSTs the form fields `id`, `passkey` (the JSON text
 * of the assertion), and `decision=allow`.
 *
 * The RP origins hold `baseURL` (the page of core) and the trusted app origin (the decide
 * screen of an app, ruling P12).
 */

const FULL = ["authorization_code", "refresh_token", EXCHANGE_GRANT];
const APPROVE = `${BASE_URL}/auth/oauth/approve`;
const OPTIONS = `${APPROVE}/passkey/options`;
const RP = { rpID: "example.com", rpName: "Example", origins: [BASE_URL, APP_ORIGIN] };
const MINUTE_MS = 60_000;
const HOSTILE = "</script><script>alert(1)</script>";
const OVERRIDE = String.fromCodePoint(0x202e);
/** `HOSTILE` as the page escapes it. */
const ESCAPED = "&lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt;";

type Answer = { status: number; body: Record<string, unknown> };

/**
 * The world of a row: C delegates with the client name `clientName`, I is the resource server,
 * U holds the root grant G with the agent name `agentName`, and `presence` is the mode. `age` is
 * `passkeyAgeMinutes` of mode "passkey": 0 when absent, the default (1440) when null. `mails`
 * holds each mail of the world, so a row reads the notices `passkey_added` and `passkey_removed`.
 */
async function dWorld(
  presence: ApprovalPresence,
  names: { clientName?: string; agentName?: string } = {},
  opts: { age?: number | null } = {},
) {
  // The agent token lives 15 minutes, so a use after a stale window of 6 minutes still resolves.
  // Mode "passkey" sets `passkeyAgeMinutes: 0` by default: the rows of plan 14d Task 5 register
  // a passkey and use it at once, and they test the proof of the branch before rule A. Rule A
  // has its own rows in `passkey-age.test.ts`, and the rows of the extension below give `age`.
  const age = opts.age === undefined ? 0 : opts.age;
  const mails: MailMessage[] = [];
  const h = world({
    passkey: RP,
    mail: {
      send: async (m) => {
        mails.push(m);
      },
    },
    agents: {
      accessTtlMinutes: 15,
      approval: {
        presence,
        ...(presence === "passkey" && age !== null ? { passkeyAgeMinutes: age } : {}),
      },
    },
  });
  const c = await made(h, {
    name: names.clientName ?? "Mail app",
    authMethod: "client_secret_basic",
    redirectUris: [REDIRECT],
    grantTypes: FULL,
  });
  const rs = await resourceServer(h);
  const s = await signedIn(h);
  const u = await userToken(h, c, s.cookie);
  const delegated = await h.auth.handle(
    delegation(c.auth, u.access_token, names.agentName ?? "sorter"),
  );
  if (delegated.status !== 200) throw new Error(`the delegation answered ${delegated.status}`);
  const t = (await delegated.json()) as { access_token: string };
  recordCredential(t.access_token);
  return { h, c, rs, s, t, gid: gidOf(t.access_token), mails };
}
type W = Awaited<ReturnType<typeof dWorld>>;

/** The token request of one delegation by the client of `auth` from `subject`. */
const delegation = (auth: string, subject: string, agentName: string) =>
  tokenPost(
    {
      grant_type: EXCHANGE_GRANT,
      subject_token: subject,
      subject_token_type: ACCESS_TOKEN_URN,
      scope: "read",
      purpose: "sort mail",
      agent_name: agentName,
    },
    { authorization: auth },
  );

/** The form of a call of the tool "send" that asks for an approval, with the arguments `args`. */
const sendForm = (args: unknown, extra: Record<string, string> = {}) => ({
  tool: "send",
  effect: "write",
  approval: "always",
  summary: "send a mail",
  details: JSON.stringify(args),
  ...extra,
});

/** One use of the agent token of `w` at the use route, by I. */
async function use(w: W, form: Record<string, string>): Promise<Answer> {
  const r = await answerOf(
    await w.h.auth.handle(
      usePost({ token: w.t.access_token, ...form }, { authorization: w.rs.auth }),
    ),
  );
  return { status: r.status, body: r.body };
}

/** The wait of an answer: its id and its url. Fails for each other answer. */
function waitOf(a: Answer) {
  expect([a.status, a.body.decision]).toEqual([200, "wait"]);
  return { id: String(a.body.approval_id), url: String(a.body.approval_url) };
}

/** A pending approval of `w` by a real ask of the call with the arguments `args`. */
async function asked(w: W, args: unknown = { to: "a@example.com" }) {
  const r = waitOf(await use(w, sendForm(args)));
  return { ...r, args };
}

async function rowOf(h: World, id: string): Promise<AgentApprovalRow> {
  const row = await h.storage.findOne("agentApproval", [{ field: "id", op: "eq", value: id }]);
  if (!row) throw new Error(`no approval ${id}`);
  return row;
}

/** A passkey of `user`, by a registration through the engine. */
async function registered(h: World, user: UserRow): Promise<SoftAuthenticator> {
  const soft = await SoftAuthenticator.create({ rpID: RP.rpID, origin: BASE_URL });
  const options = await passkeyRegistrationOptions(h.config, {
    session: await sessionFor(h.config, user),
  });
  if (!options.ok) throw new Error(options.code);
  const r = await verifyPasskeyRegistration(h.config, {
    session: await sessionFor(h.config, user),
    response: await soft.register(options.value.challenge, new TextEncoder().encode(user.id)),
  });
  if (!r.ok) throw new Error(r.code);
  return soft;
}

/** The challenge rows of kind `approval`. */
async function approvalChallenges(h: World) {
  const rows = await h.storage.findMany("verification", [
    { field: "purpose", op: "eq", value: "passkey-challenge" },
  ]);
  return rows.filter((row) => (row.data as { kind?: unknown } | null)?.kind === "approval");
}

/** The challenge row of the assertion `a`. */
async function challengeOf(h: World, a: SoftAuthenticationResponse) {
  const { challenge } = JSON.parse(
    new TextDecoder().decode(fromBase64Url(a.response.clientDataJSON)),
  ) as { challenge: string };
  const rows = await h.storage.findMany("verification", [
    { field: "valueHash", op: "eq", value: await sha256Hex(challenge) },
  ]);
  if (rows.length !== 1) throw new Error(`${rows.length} challenge rows`);
  return rows[0] as (typeof rows)[number];
}

const pageGet = (url: string, headers: Record<string, string> = {}) =>
  new Request(url, { headers: { "cf-connecting-ip": IP, ...headers } });

/** A post of the page's form: form encoded, Origin `baseURL`, the fields in their order. */
const pagePost = (fields: [string, string][], headers: Record<string, string> = {}) =>
  new Request(APPROVE, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      origin: BASE_URL,
      "cf-connecting-ip": IP,
      ...headers,
    },
    body: new URLSearchParams(fields).toString(),
  });

/** The fields that the page script posts for an allow: the hidden fields, then `decision`. */
const allowFields = (id: string, passkey: string): [string, string][] => [
  ["id", id],
  ["passkey", passkey],
  ["decision", "allow"],
];

/** A POST of the options route with JSON `{ id }`, the Origin `origin`, and the cookie. */
const optionsPost = (id: string, cookie: string, origin: string = BASE_URL) =>
  new Request(OPTIONS, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin,
      "cf-connecting-ip": IP,
      cookie,
    },
    body: JSON.stringify({ id }),
  });

/** The status, the text, and each header but the trace id of an answer. */
async function pageOf(res: Response) {
  const headers = Object.fromEntries(res.headers);
  delete headers[TRACE_HEADER];
  return { status: res.status, text: await res.text(), headers };
}

/**
 * The assertion of `soft` for the approval `id`, as the page script makes it: the options
 * route with the cookie and the Origin, then the ceremony at that origin.
 */
async function signed(
  h: World,
  soft: SoftAuthenticator,
  cookie: string,
  id: string,
  origin: string = BASE_URL,
): Promise<SoftAuthenticationResponse> {
  const res = await h.auth.handle(optionsPost(id, cookie, origin));
  expect(res.status).toBe(200);
  const options = RequestOptionsJson.parse(await res.json());
  return soft.authenticate(options.challenge, { origin });
}

/** The page bytes of the step `prove` of `id`, and of the step `done`. */
const proveText = (h: World, id: string, mode: "fresh" | "passkey") =>
  defaultApprovalPage({
    step: "prove",
    appName: h.config.appName,
    mode,
    retry: approvePagePath(h.config, id),
  });
const doneText = (h: World, row: AgentApprovalRow, decision: "allow" | "deny") =>
  defaultApprovalPage({
    step: "done",
    appName: h.config.appName,
    decision,
    expiresAt: row.expiresAt,
  });
const goneText = (h: World) => defaultApprovalPage({ step: "gone", appName: h.config.appName });

/** Each `<script` tag of a page, with its nonce and its text. */
const scriptsOf = (text: string) =>
  [...text.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].map((m) => ({
    nonce: /nonce="([^"]*)"/.exec(m[1] ?? "")?.[1] ?? null,
    text: m[2] ?? "",
  }));

/** Each nonce of the policy header. */
const policyNonces = (policy: string | undefined) =>
  [...(policy ?? "").matchAll(/'nonce-([^']*)'/g)].map((m) => m[1]);

/** The in-process decide of `w`. */
function decideOf(w: W) {
  const decide = w.h.auth.api.oauth?.decideApproval;
  if (!decide) throw new Error("decideApproval is off");
  return decide;
}

/** The receipts of G as `[decision, approvalId]`. */
async function receiptLines(w: W) {
  return (await receiptsOf(w.h, w.gid)).map((r) => [r.decision, r.approvalId]);
}

describe("the flows of a proof of presence (plan 14d Task 5)", () => {
  it("page flow: mode passkey; a use waits; the page has one nonce; the options with the cookie and Origin baseURL; the assertion in the field passkey; the allow: 200 done; the use then allows with the approval id", async () => {
    const w = await dWorld("passkey");
    const soft = await registered(w.h, w.s.user);
    const r = await asked(w);
    const page = await pageOf(await w.h.auth.handle(pageGet(r.url, { cookie: w.s.cookie })));
    expect(page.status).toBe(200);
    const nonces = policyNonces(page.headers["content-security-policy"]);
    expect(nonces).toHaveLength(1);
    expect(scriptsOf(page.text).map((x) => x.nonce)).toEqual(nonces);
    const id = /<input type="hidden" name="id" value="([^"]+)">/.exec(page.text)?.[1];
    expect(id).toBe(r.id);
    const passkey = await signed(w.h, soft, w.s.cookie, r.id);
    const done = await pageOf(
      await w.h.auth.handle(
        pagePost(allowFields(r.id, JSON.stringify(passkey)), { cookie: w.s.cookie }),
      ),
    );
    const row = await rowOf(w.h, r.id);
    expect([done.status, done.text]).toEqual([200, doneText(w.h, row, "allow")]);
    expect(row.state).toBe("approved");
    expect(await use(w, sendForm(r.args, { approval_id: r.id }))).toEqual({
      status: 200,
      body: { decision: "allow", approval_id: r.id },
    });
  });

  it("client flow (ruling P12): the options from the trusted app origin, the ceremony at that origin, then auth.api.oauth.decideApproval with proof { passkey }: approved", async () => {
    // Core does not depend on @authtempo/client, so the row sends what `oauth.approvalPasskey`
    // sends: one POST of the options route with `{ id }` from the app origin.
    const w = await dWorld("passkey");
    const soft = await registered(w.h, w.s.user);
    const r = await asked(w);
    const res = await w.h.auth.handle(optionsPost(r.id, w.s.cookie, APP_ORIGIN));
    expect(res.status).toBe(200);
    expect(res.headers.get("access-control-allow-origin")).toBe(APP_ORIGIN);
    const options = RequestOptionsJson.parse(await res.json());
    const passkey = await soft.authenticate(options.challenge, { origin: APP_ORIGIN });
    expect(
      await decideOf(w)({
        userId: w.s.user.id,
        approvalId: r.id,
        decision: "allow",
        proof: { passkey },
      }),
    ).toEqual({ ok: true, value: { state: "approved" } });
    expect((await challengeOf(w.h, passkey)).consumedAt).toEqual(w.h.clock.now());
    expect((await use(w, sendForm(r.args, { approval_id: r.id }))).body).toEqual({
      decision: "allow",
      approval_id: r.id,
    });
  });

  it("A for B, page (RF1): the assertion over the options of A, posted as the allow of B: 403 prove; A and B pending; the challenge of A spent; the use of B still waits", async () => {
    const w = await dWorld("passkey");
    const soft = await registered(w.h, w.s.user);
    const a = await asked(w, { to: "a@example.com" });
    const b = await asked(w, { to: "b@example.com" });
    const passkey = await signed(w.h, soft, w.s.cookie, a.id);
    const out = await pageOf(
      await w.h.auth.handle(
        pagePost(allowFields(b.id, JSON.stringify(passkey)), { cookie: w.s.cookie }),
      ),
    );
    expect([out.status, out.text]).toEqual([403, proveText(w.h, b.id, "passkey")]);
    expect((await rowOf(w.h, a.id)).state).toBe("pending");
    expect((await rowOf(w.h, b.id)).state).toBe("pending");
    expect((await challengeOf(w.h, passkey)).consumedAt).not.toBeNull();
    expect(waitOf(await use(w, sendForm(b.args, { approval_id: b.id }))).id).toBe(b.id);
  });

  it("foreign post: a good field from Origin https://evil.example: 403 origin_not_trusted; the challenge not spent; R pending; the same field from baseURL then allows", async () => {
    const w = await dWorld("passkey");
    const soft = await registered(w.h, w.s.user);
    const r = await asked(w);
    const field = JSON.stringify(await signed(w.h, soft, w.s.cookie, r.id));
    const foreign = await w.h.auth.handle(
      pagePost(allowFields(r.id, field), { cookie: w.s.cookie, origin: "https://evil.example" }),
    );
    expect([foreign.status, await foreign.json()]).toEqual([403, { error: "origin_not_trusted" }]);
    const [challenge] = await approvalChallenges(w.h);
    expect(challenge?.consumedAt).toBeNull();
    expect((await rowOf(w.h, r.id)).state).toBe("pending");
    const own = await w.h.auth.handle(pagePost(allowFields(r.id, field), { cookie: w.s.cookie }));
    expect(own.status).toBe(200);
    expect((await rowOf(w.h, r.id)).state).toBe("approved");
  });

  it("replay: one good field posted two times: 200 done; then 404 gone; R approved one time", async () => {
    const w = await dWorld("passkey");
    const soft = await registered(w.h, w.s.user);
    const r = await asked(w);
    const field = JSON.stringify(await signed(w.h, soft, w.s.cookie, r.id));
    const first = await pageOf(
      await w.h.auth.handle(pagePost(allowFields(r.id, field), { cookie: w.s.cookie })),
    );
    const row = await rowOf(w.h, r.id);
    expect([first.status, first.text]).toEqual([200, doneText(w.h, row, "allow")]);
    const second = await pageOf(
      await w.h.auth.handle(pagePost(allowFields(r.id, field), { cookie: w.s.cookie })),
    );
    expect([second.status, second.text]).toEqual([404, goneText(w.h)]);
    expect(await rowOf(w.h, r.id)).toEqual(row);
  });
});

describe("an agent in the browser of the person (plan 14d Task 5, the controller's rows)", () => {
  it("row 1: mode passkey; the agent POSTs decision=allow with the cookie and no field, the field empty, and the field {}: 403 prove each; R pending; the open challenge of the person is not spent, and it then allows", async () => {
    const w = await dWorld("passkey");
    const soft = await registered(w.h, w.s.user);
    const r = await asked(w);
    const before = await rowOf(w.h, r.id);
    // The person asked for the options; the challenge of R is open while the agent posts.
    const passkey = await signed(w.h, soft, w.s.cookie, r.id);
    const challenges = await approvalChallenges(w.h);
    expect(challenges).toHaveLength(1);
    for (const fields of [
      [
        ["id", r.id],
        ["decision", "allow"],
      ],
      allowFields(r.id, ""),
      allowFields(r.id, "{}"),
    ] as [string, string][][]) {
      const out = await pageOf(await w.h.auth.handle(pagePost(fields, { cookie: w.s.cookie })));
      expect([out.status, out.text], JSON.stringify(fields)).toEqual([
        403,
        proveText(w.h, r.id, "passkey"),
      ]);
      expect(out.headers["content-security-policy"]).toBe(noScriptPagePolicy(w.h.config));
      expect(await rowOf(w.h, r.id)).toEqual(before);
      expect(await approvalChallenges(w.h)).toEqual(challenges);
    }
    const own = await w.h.auth.handle(
      pagePost(allowFields(r.id, JSON.stringify(passkey)), { cookie: w.s.cookie }),
    );
    expect(own.status).toBe(200);
  });

  it("row 2: mode passkey; an assertion of a sign-in ceremony a moment ago (POST /passkey/authenticate/options, then sign) as the proof: 403 prove; R pending", async () => {
    const w = await dWorld("passkey");
    const soft = await registered(w.h, w.s.user);
    const r = await asked(w);
    const before = await rowOf(w.h, r.id);
    const res = await w.h.auth.handle(
      new Request(`${BASE_URL}/auth/passkey/authenticate/options`, {
        method: "POST",
        headers: { "content-type": "application/json", origin: BASE_URL, "cf-connecting-ip": IP },
        body: "{}",
      }),
    );
    expect(res.status).toBe(200);
    const options = RequestOptionsJson.parse(await res.json());
    const passkey = await soft.authenticate(options.challenge);
    const out = await pageOf(
      await w.h.auth.handle(
        pagePost(allowFields(r.id, JSON.stringify(passkey)), { cookie: w.s.cookie }),
      ),
    );
    expect([out.status, out.text]).toEqual([403, proveText(w.h, r.id, "passkey")]);
    expect(await rowOf(w.h, r.id)).toEqual(before);
  });

  it("row 3: mode passkey; two POSTs of one good field at the same time: exactly one 200 done, the other a refusal; R approved one time; the use then allows one time", async () => {
    const w = await dWorld("passkey");
    const soft = await registered(w.h, w.s.user);
    const r = await asked(w);
    const field = JSON.stringify(await signed(w.h, soft, w.s.cookie, r.id));
    const from = (await w.h.events()).length;
    const both = await Promise.all(
      [0, 1].map(async () =>
        pageOf(await w.h.auth.handle(pagePost(allowFields(r.id, field), { cookie: w.s.cookie }))),
      ),
    );
    const row = await rowOf(w.h, r.id);
    expect(row.state).toBe("approved");
    const done = both.filter((x) => x.status === 200);
    const refused = both.filter((x) => x.status !== 200);
    expect(done.map((x) => x.text)).toEqual([doneText(w.h, row, "allow")]);
    // On the memory store both POSTs pass `decidable` before either one writes. The conditional
    // update of the challenge stops the second, so the loser is the page step `prove`. Two POSTs
    // one after the other give a loser of 404 `gone`, so this check fails with no race.
    expect(refused.map((x) => [x.status, x.text])).toEqual([
      [403, proveText(w.h, r.id, "passkey")],
    ]);
    const changes = (await w.h.events())
      .slice(from)
      .filter((e) => e.name === "agents.approval")
      .map((e) => (e as { change?: unknown }).change);
    expect(changes).toEqual(["approved"]);
    expect(await use(w, sendForm(r.args, { approval_id: r.id }))).toEqual({
      status: 200,
      body: { decision: "allow", approval_id: r.id },
    });
    expect(await use(w, sendForm(r.args, { approval_id: r.id }))).toEqual({
      status: 200,
      body: { decision: "deny", reason: "approval_expired" },
    });
    expect((await receiptLines(w)).filter(([d]) => d === "allow")).toEqual([["allow", r.id]]);
  });

  it("row 4: mode passkey; V with a passkey POSTs the options for the approval of U, then for an unknown id: equal status, body bytes, and headers; no challenge row for V", async () => {
    const w = await dWorld("passkey");
    await registered(w.h, w.s.user);
    const v = await signedIn(w.h, "bob@example.com");
    await registered(w.h, v.user);
    const r = await asked(w);
    const unknown = AGENT_APPROVAL_PREFIX + newId(w.h.clock.now());
    const cross = await pageOf(await w.h.auth.handle(optionsPost(r.id, v.cookie)));
    const none = await pageOf(await w.h.auth.handle(optionsPost(unknown, v.cookie)));
    expect(cross.status).toBe(404);
    expect(JSON.parse(cross.text)).toEqual({ error: "not_found" });
    expect(cross).toEqual(none);
    const rows = await approvalChallenges(w.h);
    expect(rows.filter((x) => x.identifier === v.user.id)).toEqual([]);
    expect(rows).toEqual([]);
    expect((await rowOf(w.h, r.id)).state).toBe("pending");
  });

  it("row 5: mode fresh; a session that signed in 6 minutes ago POSTs allow: 403 prove, R pending; then POST /reauth with a passkey, and the same allow: 200 done, R approved", async () => {
    const w = await dWorld("fresh");
    const soft = await registered(w.h, w.s.user);
    const r = await asked(w);
    w.h.clock.advance(6 * MINUTE_MS);
    const before = await rowOf(w.h, r.id);
    const allow: [string, string][] = [
      ["id", r.id],
      ["decision", "allow"],
    ];
    const stale = await pageOf(await w.h.auth.handle(pagePost(allow, { cookie: w.s.cookie })));
    expect([stale.status, stale.text]).toEqual([403, proveText(w.h, r.id, "fresh")]);
    expect(await rowOf(w.h, r.id)).toEqual(before);
    const json = (path: string, body: unknown) =>
      new Request(`${BASE_URL}/auth${path}`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: BASE_URL,
          "cf-connecting-ip": IP,
          cookie: w.s.cookie,
        },
        body: JSON.stringify(body),
      });
    const opened = await w.h.auth.handle(json("/reauth/passkey/options", {}));
    expect(opened.status).toBe(200);
    const options = RequestOptionsJson.parse(await opened.json());
    const proved = await w.h.auth.handle(
      json("/reauth", { passkey: await soft.authenticate(options.challenge) }),
    );
    expect(proved.status).toBe(200);
    const done = await pageOf(await w.h.auth.handle(pagePost(allow, { cookie: w.s.cookie })));
    const row = await rowOf(w.h, r.id);
    expect([done.status, done.text]).toEqual([200, doneText(w.h, row, "allow")]);
    expect(row.state).toBe("approved");
  });

  it("row 6: mode fresh; the same stale session POSTs deny: 200 done; R denied", async () => {
    const w = await dWorld("fresh");
    const r = await asked(w);
    w.h.clock.advance(6 * MINUTE_MS);
    const out = await pageOf(
      await w.h.auth.handle(
        pagePost(
          [
            ["id", r.id],
            ["decision", "deny"],
          ],
          { cookie: w.s.cookie },
        ),
      ),
    );
    const row = await rowOf(w.h, r.id);
    expect([out.status, out.text]).toEqual([200, doneText(w.h, row, "deny")]);
    expect(row.state).toBe("denied");
  });

  it("row 7: modes fresh and passkey refuse an allow by the presence rule (the page step prove), and mode none is a control that the Origin rule of the router refuses; after each refused allow the use still answers wait with the same approval id; no receipt of an allow", async () => {
    // Mode none has no proof, so its refused allow is one from a foreign Origin: the router
    // refuses it, not the presence rule. Mode fresh: a stale session. Mode passkey: no field.
    for (const mode of ["none", "fresh", "passkey"] as const) {
      const w = await dWorld(mode);
      await registered(w.h, w.s.user);
      const r = await asked(w);
      if (mode === "fresh") w.h.clock.advance(6 * MINUTE_MS);
      const headers =
        mode === "none"
          ? { cookie: w.s.cookie, origin: "https://evil.example" }
          : { cookie: w.s.cookie };
      const out = await w.h.auth.handle(
        pagePost(
          [
            ["id", r.id],
            ["decision", "allow"],
          ],
          headers,
        ),
      );
      const text = await out.text();
      expect([out.status, mode === "none" ? JSON.parse(text) : text], mode).toEqual([
        403,
        mode === "none" ? { error: "origin_not_trusted" } : proveText(w.h, r.id, mode),
      ]);
      expect((await rowOf(w.h, r.id)).state, mode).toBe("pending");
      const again = await use(w, sendForm(r.args, { approval_id: r.id }));
      expect(waitOf(again), mode).toEqual({ id: r.id, url: r.url });
      expect(
        (await receiptLines(w)).filter(([d]) => d === "allow"),
        mode,
      ).toEqual([]);
    }
  });

  it("row 8: auth.api.oauth.decideApproval: mode passkey with proof { session } and mode fresh with proof { passkey: {} } are refused with the codes of the state table; a proof with a second key, or built with Object.create({ session }): invalid_body; R pending", async () => {
    for (const [mode, refusal] of [
      ["passkey", { ok: false, code: "approval_presence_required", status: 403 }],
      ["fresh", { ok: false, code: "session_not_fresh", status: 403 }],
    ] as const) {
      const w = await dWorld(mode);
      const soft = await registered(w.h, w.s.user);
      const r = await asked(w);
      const before = await rowOf(w.h, r.id);
      const decide = decideOf(w) as unknown as (input: unknown) => Promise<unknown>;
      const base = { userId: w.s.user.id, approvalId: r.id, decision: "allow" };
      // The session is fresh, so a read of a hidden or second key would allow.
      const session = w.s.session;
      expect(session.freshAt).toEqual(w.h.clock.now());
      const wrongForm = mode === "passkey" ? { session } : { passkey: {} };
      expect(await decide({ ...base, proof: wrongForm }), mode).toEqual(refusal);
      const assertion = mode === "passkey" ? await signed(w.h, soft, w.s.cookie, r.id) : null;
      const good = assertion === null ? { session } : { passkey: assertion };
      const invalid = { ok: false, code: "invalid_body", status: 400 };
      for (const proof of [
        { ...good, other: 1 },
        { session, passkey: assertion ?? {} },
        Object.create(good) as object,
        Object.create({ session }) as object,
      ])
        expect(await decide({ ...base, proof }), mode).toEqual(invalid);
      expect(await rowOf(w.h, r.id), mode).toEqual(before);
      // The good proof still allows: no refusal above spent it.
      expect(await decide({ ...base, proof: good }), mode).toEqual({
        ok: true,
        value: { state: "approved" },
      });
    }
  });

  it("row 9: the page of the passkey state with a hostile client name and agent name: each name escaped in its frame; the escaped text two times; one <script tag; its nonce is the one nonce of the policy; the script text equals that of a page with plain names", async () => {
    // The delegation refuses an agent name with U+202E (a format character), so that name
    // cannot reach a page; the client name carries it.
    {
      const w = await dWorld("passkey");
      const u = await userToken(w.h, w.c, w.s.cookie);
      const refused = await w.h.auth.handle(
        delegation(w.c.auth, u.access_token, `sorter${OVERRIDE}`),
      );
      expect(refused.status).toBe(400);
      expect(await refused.json()).toMatchObject({ error: "invalid_request" });
    }
    const scriptOf = async (names: { clientName?: string; agentName?: string }) => {
      const w = await dWorld("passkey", names);
      await registered(w.h, w.s.user);
      const r = await asked(w);
      const page = await pageOf(await w.h.auth.handle(pageGet(r.url, { cookie: w.s.cookie })));
      expect(page.status).toBe(200);
      expect(page.text.match(/<script/gi)).toHaveLength(1);
      const scripts = scriptsOf(page.text);
      expect(scripts).toHaveLength(1);
      const nonces = policyNonces(page.headers["content-security-policy"]);
      expect(nonces).toHaveLength(1);
      expect(scripts[0]?.nonce).toBe(nonces[0]);
      return { page, script: scripts[0]?.text };
    };
    const hostile = await scriptOf({
      clientName: `${HOSTILE}${OVERRIDE}ppa`,
      agentName: HOSTILE,
    });
    const plain = await scriptOf({});
    expect(hostile.script).toBe(plain.script);
    expect(hostile.script).not.toContain("alert");
    expect(hostile.page.text).not.toContain(OVERRIDE);
    // Each name stands escaped in its own frame, as `approve-page.test.ts` reads a frame. The
    // page removes U+202E from the client name.
    expect(hostile.page.text).toContain(framed("The agent calls itself:", HOSTILE));
    expect(hostile.page.text).toContain(framed("The client gives its own name:", `${HOSTILE}ppa`));
    expect(hostile.page.text.split(ESCAPED)).toHaveLength(3);
  });
});

/** The default of `passkeyAgeMinutes` (1440), in milliseconds. */
const DAY_MS = 1440 * MINUTE_MS;
const REQUIRED: Answer = { status: 403, body: { error: "passkey_proof_required" } };
const PROOF_FAILED: Answer = { status: 403, body: { error: "passkey_proof_failed" } };
const ADDED_TEXT = "A passkey was added to your account.";
const REMOVED_TEXT = "A passkey was removed from your account.";

/** One JSON POST of the auth route `path` with `cookie`, the IP, and the Origin `baseURL`. */
async function jsonCall(h: World, path: string, cookie: string, body: unknown): Promise<Answer> {
  const res = await h.auth.handle(
    new Request(`${BASE_URL}/auth${path}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: BASE_URL,
        "cf-connecting-ip": IP,
        cookie,
      },
      body: JSON.stringify(body),
    }),
  );
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

/** The cookie of a new session of `user` that opens now: a new sign-in of the person. */
async function signInNow(h: World, user: UserRow): Promise<string> {
  const s = await sessionFor(h.config, user);
  return `${h.config.cookieName}=${s.token}`;
}

/**
 * A new agent token of the client C of `w`, from the session of `cookie`. A grant lives only as
 * long as its access token (15 minutes here), so a row that moves the clock asks with a new one.
 */
async function agentNow(w: W, cookie: string): Promise<W> {
  const u = await userToken(w.h, w.c, cookie);
  const res = await w.h.auth.handle(delegation(w.c.auth, u.access_token, "sorter"));
  if (res.status !== 200) throw new Error(`the delegation answered ${res.status}`);
  const t = (await res.json()) as { access_token: string };
  recordCredential(t.access_token);
  return { ...w, t, gid: gidOf(t.access_token) };
}

/** A new authenticator at the origin `baseURL`. */
const newKey = () => SoftAuthenticator.create({ rpID: RP.rpID, origin: BASE_URL });

/**
 * A registration of `soft` for `userId` through the routes with `cookie`, as a browser or an
 * agent with the cookie sends it. `proof` is the field `passkey` of rule B. The verify runs only
 * after options of 200.
 */
async function routeRegister(
  h: World,
  cookie: string,
  userId: string,
  soft: SoftAuthenticator,
  proof?: SoftAuthenticationResponse,
): Promise<{ options: Answer; verify: Answer | null }> {
  const options = await jsonCall(
    h,
    "/passkey/register/options",
    cookie,
    proof ? { passkey: proof } : {},
  );
  if (options.status !== 200) return { options, verify: null };
  const response = await soft.register(
    String(options.body.challenge),
    new TextEncoder().encode(userId),
  );
  return { options, verify: await jsonCall(h, "/passkey/register/verify", cookie, { response }) };
}

/** The statuses of a registration through the routes. */
const statusesOf = (r: { options: Answer; verify: Answer | null }) => [
  r.options.status,
  r.verify?.status ?? null,
];

/** The proof of rule B: the assertion of `soft` over a new challenge of `POST /reauth/passkey/options`. */
async function reauthProof(
  h: World,
  cookie: string,
  soft: SoftAuthenticator,
): Promise<SoftAuthenticationResponse> {
  const r = await jsonCall(h, "/reauth/passkey/options", cookie, {});
  expect(r.status).toBe(200);
  return soft.authenticate(String(r.body.challenge));
}

const passkeysOf = (h: World, user: UserRow) =>
  h.storage.findMany("passkey", [{ field: "userId", op: "eq", value: user.id }]);

async function passkeyRowOf(h: World, soft: SoftAuthenticator) {
  const row = await h.storage.findOne("passkey", [
    { field: "credentialId", op: "eq", value: soft.credentialId },
  ]);
  if (!row) throw new Error("no passkey row");
  return row;
}

/** The passkey challenge rows of the kind `kind`. */
async function challengesOfKind(h: World, kind: string) {
  const rows = await h.storage.findMany("verification", [
    { field: "purpose", op: "eq", value: "passkey-challenge" },
  ]);
  return rows.filter((row) => (row.data as { kind?: unknown } | null)?.kind === kind);
}

/** The count of the mails of `w` that hold `text`. */
const mailsWith = (w: W, text: string) => w.mails.filter((m) => m.text.includes(text)).length;

describe("the path of finding C1 stays closed (extension of plan 14d, Task 13, contract a3d 11.4)", () => {
  // Each row goes through `auth.handle` with only the cookie of the person, Origin `baseURL`, and
  // the IP. The agent's key is a `SoftAuthenticator` that the row makes, registered through the
  // routes. The final review proved C1 with the scratch rows S1, S1b, S4, and S5: these rows keep
  // S1 (has one), S1b (the bound), and S5 (has none, the stated limit P26 (1)). S4 is mode
  // "fresh", where neither rule applies (ruling P23, the stated limit P26 (3)).

  it.each(["two days", "one minute"] as const)(
    "finding, has one (RF1, ruling P30): age 1440; U's only passkey P1 is %s old; a session signed in 120 min ago; the agent with only the cookie: register options and delete P1, each with no field: 403 passkey_proof_required; no registration challenge row; P1 the one passkey row; no passkey_added notice",
    async (p1Age) => {
      const w = await dWorld("passkey", {}, { age: null });
      expect(w.h.config.agents?.approval?.passkeyAgeMinutes).toBe(1440);
      const p1 = await newKey();
      let cookie: string;
      if (p1Age === "two days") {
        expect(statusesOf(await routeRegister(w.h, w.s.cookie, w.s.user.id, p1))).toEqual([
          200, 200,
        ]);
        w.h.clock.advance(2 * DAY_MS);
        cookie = await signInNow(w.h, w.s.user);
        w.h.clock.advance(120 * MINUTE_MS);
      } else {
        w.h.clock.advance(119 * MINUTE_MS);
        expect(statusesOf(await routeRegister(w.h, w.s.cookie, w.s.user.id, p1))).toEqual([
          200, 200,
        ]);
        w.h.clock.advance(MINUTE_MS);
        cookie = w.s.cookie;
      }
      const rows = await passkeysOf(w.h, w.s.user);
      expect(rows.map((p) => p.credentialId)).toEqual([p1.credentialId]);
      const registrations = await challengesOfKind(w.h, "registration");
      const added = mailsWith(w, ADDED_TEXT);
      expect(await jsonCall(w.h, "/passkey/register/options", cookie, {})).toEqual(REQUIRED);
      expect(await challengesOfKind(w.h, "registration")).toEqual(registrations);
      expect(await jsonCall(w.h, "/passkeys/delete", cookie, { id: rows[0]?.id })).toEqual(
        REQUIRED,
      );
      expect(await passkeysOf(w.h, w.s.user)).toEqual(rows);
      expect(mailsWith(w, ADDED_TEXT)).toBe(added);
    },
  );

  it("finding, has none (RF1, the stated limit P26 (1)): age 1440; U has no passkey; a session signed in 120 min ago; the agent registers its own key with only the cookie: 200, 200, a passkey_added notice; the page of R: no Allow, no script, no nonce, the ready time, the warning; the options of R 409 approval_presence_unavailable; an allow with the agent's assertion of a reauth challenge 403 prove, R pending; after 1440 min more, a new ask R2: the allow with the agent's key 200 done, R2 approved", async () => {
    const w = await dWorld("passkey", {}, { age: null });
    w.h.clock.advance(120 * MINUTE_MS);
    const cookie = w.s.cookie;
    const agent = await agentNow(w, cookie);
    const key = await newKey();
    const added = mailsWith(w, ADDED_TEXT);
    expect(statusesOf(await routeRegister(w.h, cookie, w.s.user.id, key))).toEqual([200, 200]);
    const readyAt = new Date(w.h.clock.now().getTime() + DAY_MS);
    expect(mailsWith(w, ADDED_TEXT)).toBe(added + 1);
    const r = await asked(agent);
    const page = await pageOf(await w.h.auth.handle(pageGet(r.url, { cookie })));
    expect(page.status).toBe(200);
    expect(page.text).not.toContain('value="allow"');
    expect(page.text).not.toContain('id="allow"');
    expect(page.text.toLowerCase()).not.toContain("<script");
    expect(page.headers["content-security-policy"]).toBe(noScriptPagePolicy(w.h.config));
    expect(policyNonces(page.headers["content-security-policy"])).toEqual([]);
    expect(page.text).toContain(
      `A new passkey cannot confirm an allow yet. A passkey of your account can confirm an allow after ${readyAt.toUTCString()}. This approval ends before then, so the agent must ask again later. If you did not add a passkey to your account, deny this action and contact the support of ${w.h.config.appName}.`,
    );
    const options = await pageOf(await w.h.auth.handle(optionsPost(r.id, cookie)));
    expect([options.status, JSON.parse(options.text)]).toEqual([
      409,
      { error: "approval_presence_unavailable" },
    ]);
    const assertion = await reauthProof(w.h, cookie, key);
    const refused = await pageOf(
      await w.h.auth.handle(pagePost(allowFields(r.id, JSON.stringify(assertion)), { cookie })),
    );
    expect([refused.status, refused.text]).toEqual([403, proveText(w.h, r.id, "passkey")]);
    expect((await rowOf(w.h, r.id)).state).toBe("pending");
    // The stated limit: after `passkeyAgeMinutes` the agent's key confirms an allow.
    w.h.clock.advance(DAY_MS);
    const r2 = await asked(await agentNow(w, cookie));
    const passkey = await signed(w.h, key, cookie, r2.id);
    const done = await pageOf(
      await w.h.auth.handle(pagePost(allowFields(r2.id, JSON.stringify(passkey)), { cookie })),
    );
    const row = await rowOf(w.h, r2.id);
    expect([done.status, done.text]).toEqual([200, doneText(w.h, row, "allow")]);
    expect(row.state).toBe("approved");
  });

  it("the bound of the finding (S1b): U has no passkey; 1441 min after the sign-in the agent's register options: 403 session_not_fresh; no registration challenge row", async () => {
    const w = await dWorld("passkey", {}, { age: null });
    w.h.clock.advance(1441 * MINUTE_MS);
    const registrations = await challengesOfKind(w.h, "registration");
    expect(await jsonCall(w.h, "/passkey/register/options", w.s.cookie, {})).toEqual({
      status: 403,
      body: { error: "session_not_fresh" },
    });
    expect(await challengesOfKind(w.h, "registration")).toEqual(registrations);
  });

  it("young, page (RF2, review M3 of Task 10): age 1440; U's P1 two days old; P2 added one minute ago with a proof by P1; an assertion by P2 over the real options of R, posted to POST /oauth/approve: 403 prove; R pending; the challenge spent; P2 counter and updatedAt unchanged; the options listed P1 only; then P1 over new options: 200 done", async () => {
    const w = await dWorld("passkey", {}, { age: null });
    const p1 = await newKey();
    expect(statusesOf(await routeRegister(w.h, w.s.cookie, w.s.user.id, p1))).toEqual([200, 200]);
    w.h.clock.advance(2 * DAY_MS - MINUTE_MS);
    const cookie = await signInNow(w.h, w.s.user);
    const p2 = await newKey();
    const proof = await reauthProof(w.h, cookie, p1);
    expect(statusesOf(await routeRegister(w.h, cookie, w.s.user.id, p2, proof))).toEqual([
      200, 200,
    ]);
    w.h.clock.advance(MINUTE_MS);
    const r = await asked(await agentNow(w, cookie));
    const res = await w.h.auth.handle(optionsPost(r.id, cookie));
    expect(res.status).toBe(200);
    const options = RequestOptionsJson.parse(await res.json());
    const before = await passkeyRowOf(w.h, p2);
    const assertion = await p2.authenticate(options.challenge);
    const out = await pageOf(
      await w.h.auth.handle(pagePost(allowFields(r.id, JSON.stringify(assertion)), { cookie })),
    );
    expect([out.status, out.text]).toEqual([403, proveText(w.h, r.id, "passkey")]);
    expect((await rowOf(w.h, r.id)).state).toBe("pending");
    expect((await challengeOf(w.h, assertion)).consumedAt).toEqual(w.h.clock.now());
    expect(await passkeyRowOf(w.h, p2)).toEqual(before);
    expect(options.allowCredentials?.map((c) => c.id)).toEqual([p1.credentialId]);
    const passkey = await signed(w.h, p1, cookie, r.id);
    const done = await pageOf(
      await w.h.auth.handle(pagePost(allowFields(r.id, JSON.stringify(passkey)), { cookie })),
    );
    expect([done.status, done.text]).toEqual([200, doneText(w.h, await rowOf(w.h, r.id), "allow")]);
  });

  it("delete then first (RF3): U has P1; a session signed in 120 min ago; the agent deletes P1 with no field: 403 passkey_proof_required, P1 stays, no passkey_removed notice; then register options with no field: 403 passkey_proof_required again", async () => {
    const w = await dWorld("passkey", {}, { age: null });
    const p1 = await newKey();
    expect(statusesOf(await routeRegister(w.h, w.s.cookie, w.s.user.id, p1))).toEqual([200, 200]);
    w.h.clock.advance(120 * MINUTE_MS);
    const rows = await passkeysOf(w.h, w.s.user);
    const removed = mailsWith(w, REMOVED_TEXT);
    expect(await jsonCall(w.h, "/passkeys/delete", w.s.cookie, { id: rows[0]?.id })).toEqual(
      REQUIRED,
    );
    expect(await passkeysOf(w.h, w.s.user)).toEqual(rows);
    expect(mailsWith(w, REMOVED_TEXT)).toBe(removed);
    expect(await jsonCall(w.h, "/passkey/register/options", w.s.cookie, {})).toEqual(REQUIRED);
    expect(await passkeysOf(w.h, w.s.user)).toEqual(rows);
  });

  it("other proofs (RF4): the field of a sign-in assertion, of an approval assertion, of V's key over U's reauth challenge, and of V's own reauth proof: delete P1 403 passkey_proof_failed each; P1 stays; R pending", async () => {
    const w = await dWorld("passkey");
    const p1 = await newKey();
    expect(statusesOf(await routeRegister(w.h, w.s.cookie, w.s.user.id, p1))).toEqual([200, 200]);
    const v = await signedIn(w.h, "bob@example.com");
    const pv = await newKey();
    expect(statusesOf(await routeRegister(w.h, v.cookie, v.user.id, pv))).toEqual([200, 200]);
    const r = await asked(w);
    const rows = await passkeysOf(w.h, w.s.user);
    const signIn = await w.h.auth.handle(
      new Request(`${BASE_URL}/auth/passkey/authenticate/options`, {
        method: "POST",
        headers: { "content-type": "application/json", origin: BASE_URL, "cf-connecting-ip": IP },
        body: "{}",
      }),
    );
    expect(signIn.status).toBe(200);
    const fields: [string, SoftAuthenticationResponse][] = [
      ["sign-in", await p1.authenticate(RequestOptionsJson.parse(await signIn.json()).challenge)],
      ["approval", await signed(w.h, p1, w.s.cookie, r.id)],
      ["V's key over U's challenge", await reauthProof(w.h, w.s.cookie, pv)],
      ["V's own proof", await reauthProof(w.h, v.cookie, pv)],
    ];
    for (const [name, passkey] of fields) {
      expect(
        await jsonCall(w.h, "/passkeys/delete", w.s.cookie, { id: rows[0]?.id, passkey }),
        name,
      ).toEqual(PROOF_FAILED);
      expect(await passkeysOf(w.h, w.s.user), name).toEqual(rows);
    }
    expect((await rowOf(w.h, r.id)).state).toBe("pending");
  });

  it("age 0 flow (RF5): age 0; U has no passkey; a key registered through the routes, then an allow at once: 200, 200; 200 done; R approved", async () => {
    const w = await dWorld("passkey");
    const key = await newKey();
    expect(statusesOf(await routeRegister(w.h, w.s.cookie, w.s.user.id, key))).toEqual([200, 200]);
    const r = await asked(w);
    const passkey = await signed(w.h, key, w.s.cookie, r.id);
    const done = await pageOf(
      await w.h.auth.handle(
        pagePost(allowFields(r.id, JSON.stringify(passkey)), { cookie: w.s.cookie }),
      ),
    );
    const row = await rowOf(w.h, r.id);
    expect([done.status, done.text]).toEqual([200, doneText(w.h, row, "allow")]);
    expect(row.state).toBe("approved");
    expect(w.h.config.agents?.approval?.passkeyAgeMinutes).toBe(0);
  });

  it("verify after the first passkey (ruling P34): U has no passkey; the agent gets registration options; the person then adds the first passkey; the agent's verify over its options: 403 passkey_proof_required; U holds the person's passkey only", async () => {
    const w = await dWorld("passkey", {}, { age: null });
    const agentOptions = await jsonCall(w.h, "/passkey/register/options", w.s.cookie, {});
    expect(agentOptions.status).toBe(200);
    const person = await newKey();
    expect(statusesOf(await routeRegister(w.h, w.s.cookie, w.s.user.id, person))).toEqual([
      200, 200,
    ]);
    const agentKey = await newKey();
    const response = await agentKey.register(
      String(agentOptions.body.challenge),
      new TextEncoder().encode(w.s.user.id),
    );
    expect(await jsonCall(w.h, "/passkey/register/verify", w.s.cookie, { response })).toEqual(
      REQUIRED,
    );
    expect((await passkeysOf(w.h, w.s.user)).map((p) => p.credentialId)).toEqual([
      person.credentialId,
    ]);
  });
});
