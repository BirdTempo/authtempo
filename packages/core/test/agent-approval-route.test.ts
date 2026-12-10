import { describe, expect, it } from "vitest";
import { APPROVAL_URL_MAX_BYTES, type AuthConfig, type MailMessage } from "../src/config.js";
import { approvalUrl } from "../src/engine/agent-approval.js";
import { ANONYMOUS_REFUSED } from "../src/engine/anonymous.js";
import { approvePagePath } from "../src/engine/oauth-authorize.js";
import { EXCHANGE_GRANT } from "../src/engine/oauth-grant-types.js";
import { addMember } from "../src/engine/organizations.js";
import { type ApprovalPageInput, defaultApprovalPage } from "../src/http/approve-page.js";
import { noScriptPagePolicy } from "../src/http/csp.js";
import { IMPERSONATION_REFUSED } from "../src/http/impersonation-rules.js";
import { ROUTES } from "../src/http/route-list.js";
import { TRACE_HEADER } from "../src/observe/trace.js";
import { detailsHashOf } from "../src/primitives/canonical-json.js";
import { sha256Hex } from "../src/primitives/crypto.js";
import { newId } from "../src/primitives/ids.js";
import {
  AGENT_APPROVAL_PREFIX,
  type AgentApprovalRow,
  type ModelName,
  schema,
} from "../src/schema.js";
import {
  callsOf,
  delegated,
  gidOf,
  grantOf,
  grantWorld,
  IP,
  made,
  userToken,
  type World,
  world,
} from "./agent-use-world.js";
import { APP_ORIGIN, BASE_URL, type makeAuth, post, seedPlatform } from "./helpers.js";
import { REDIRECT, RESOURCE, signedIn } from "./oauth-helpers.js";
import { OPERATOR_EMAIL, OPERATOR_SECRETS } from "./operator-helpers.js";
import { FAST, signUpAndVerify } from "./password-helpers.js";
import { enrolled, PASSWORD } from "./totp-helpers.js";

/**
 * The approve page of core and its two routes (plan 14c Task 6, contract
 * section 6, rulings A17, P-R6, P-R7, and P-R12). U holds the live root
 * grant G of the client "Mail app" (agent "sorter", purpose "sort mail"),
 * from a real delegation at the token route. V is another user.
 *
 * No code of this tree writes an approval row yet: the ask is Task 4. So
 * `asked` writes the pending row R with exactly the fields of the ask of
 * Task 4, as the decide tests of Task 5 do: the grant, its user, and its
 * client as read; the tool, the summary, and the hash of `details`;
 * `pending`; the end at now plus `ttlMinutes`; no decision; and
 * `notifyDueAt` null, because the world has no notify port. Each `approved`
 * and `denied` row comes from the decide, and each row past its end comes
 * from the test clock.
 */

const MINUTE_MS = 60_000;
const TTL_MS = 10 * MINUTE_MS;
const APPROVE = `${BASE_URL}/auth/oauth/approve`;
const SIGN_IN = `${BASE_URL}/auth/oauth/sign-in`;
/** An id of the approval id form that names no row. */
const UNKNOWN = AGENT_APPROVAL_PREFIX + newId(new Date(0));
const DETAILS = { path: "/drafts/1", text: "Hello" };

/** The pending approval R of the grant `gid`, as the ask of Task 4 writes it. */
async function asked(
  h: World,
  gid: string,
  tool = "save",
  summary: string | null = "<b>x</b>",
): Promise<AgentApprovalRow> {
  const grant = await grantOf(h, gid);
  const approval = h.config.agents?.approval;
  if (!approval) throw new Error("approval is off");
  const now = h.clock.now();
  const hash = await detailsHashOf(DETAILS);
  if (hash === null) throw new Error("no hash");
  return h.storage.create("agentApproval", {
    id: AGENT_APPROVAL_PREFIX + newId(now),
    grantId: grant.id,
    userId: grant.userId,
    clientId: grant.clientId,
    tool,
    summary,
    detailsHash: hash,
    state: "pending",
    expiresAt: new Date(now.getTime() + approval.ttlMinutes * MINUTE_MS),
    decidedAt: null,
    notifyDueAt: null,
    createdAt: now,
    updatedAt: now,
  });
}

/** U with a session, the live grant G of U, the pending R of G, and V with a session. */
async function approveWorld(extra: Partial<AuthConfig> = {}) {
  const w = await grantWorld(null, extra);
  const r = await asked(w.h, w.gid);
  const v = await signedIn(w.h, "bob@example.com");
  return { ...w, r, v };
}

/** The approval row `id`. */
async function rowOf(h: World, id: string) {
  const row = await h.storage.findOne("agentApproval", [{ field: "id", op: "eq", value: id }]);
  if (!row) throw new Error(`no approval ${id}`);
  return row;
}

/** A GET of the approve page of `id`, from the IP of the world. */
function pageGet(id: string, headers: Record<string, string> = {}): Request {
  return new Request(`${APPROVE}?id=${encodeURIComponent(id)}`, {
    headers: { "cf-connecting-ip": IP, ...headers },
  });
}

/** A post of the page's form: same origin, form encoded, from the IP of the world. */
function pagePost(
  body: string | Record<string, string>,
  headers: Record<string, string> = {},
): Request {
  return new Request(APPROVE, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      origin: BASE_URL,
      "cf-connecting-ip": IP,
      ...headers,
    },
    body: typeof body === "string" ? body : new URLSearchParams(body).toString(),
  });
}

/** A GET of the sign-in route with `next`. */
const signInGet = (next: string) =>
  new Request(`${SIGN_IN}?next=${encodeURIComponent(next)}`, {
    headers: { "cf-connecting-ip": IP },
  });

/** The status and the JSON body of an answer. */
async function jsonOf(res: Response) {
  return { status: res.status, body: (await res.json()) as unknown };
}

/** The status, the text, and each header but the trace id of an answer. */
async function pageOf(res: Response) {
  const headers = Object.fromEntries(res.headers);
  delete headers[TRACE_HEADER];
  return { status: res.status, text: await res.text(), headers };
}

/** The held rows of the approve page: `oauth-request` rows that name no client. */
async function approveHeld(h: World) {
  const rows = await h.storage.findMany("verification", [
    { field: "purpose", op: "eq", value: "oauth-request" },
  ]);
  return rows.filter((row) => row.identifier === "approve");
}

/** The `agents.approval` events after the first `from` events. */
async function approvalEvents(h: World, from: number) {
  return (await h.events()).slice(from).filter((e) => e.name === "agents.approval");
}

/**
 * The page of `input` with the headers of each page of core. A post of the page carries
 * `Origin` of `baseURL`, so the router adds its CORS headers for that origin, as for each route.
 */
function expectedPage(h: World, input: ApprovalPageInput, status: number, posted = false) {
  const cors = {
    "access-control-allow-credentials": "true",
    "access-control-allow-origin": BASE_URL,
    "access-control-expose-headers": TRACE_HEADER,
    vary: "Origin",
  };
  return {
    status,
    text: defaultApprovalPage(input),
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "referrer-policy": "strict-origin",
      "x-robots-tag": "noindex",
      "content-security-policy": noScriptPagePolicy(h.config),
      ...(posted ? cors : {}),
    },
  };
}

const gonePage = (h: World, posted = false) =>
  expectedPage(h, { step: "gone", appName: h.config.appName }, 404, posted);

const RATE_LIMITED = { status: 429, body: { error: "rate_limited" } };
const INVALID_REQUEST = { status: 400, body: { error: "invalid_request" } };
const ORIGIN_REFUSED = { status: 403, body: { error: "origin_not_trusted" } };

describe("GET /oauth/approve (plan 14c Task 6)", () => {
  it("page: U opens R: 200, the page ask with the agent, the client, the purpose, the tool, and the escaped summary; no script; the CSP of noScriptPagePolicy", async () => {
    const { h, c, s, r } = await approveWorld();
    const res = await pageOf(await h.auth.handle(pageGet(r.id, { cookie: s.cookie })));
    expect(res).toEqual(
      expectedPage(
        h,
        {
          step: "ask",
          action: "/auth/oauth/approve",
          appName: h.config.appName,
          email: "ada@example.com",
          clientName: "Mail app",
          clientId: c.id,
          agentName: "sorter",
          purpose: "sort mail",
          tool: "save",
          summary: "<b>x</b>",
          expiresAt: r.expiresAt,
          fields: { id: r.id },
          // Plan 14d Task 0: the default mode "none" gives the page of 0.7.0.
          presence: {
            mode: "none",
            ready: true,
            hasPasskey: false,
            until: null,
            passkeyReadyAt: null,
          },
          nonce: null,
        },
        200,
      ),
    );
    for (const text of ["sorter", "Mail app", "sort mail", "save", "&lt;b&gt;x&lt;/b&gt;"])
      expect(res.text, text).toContain(text);
    expect(res.text).not.toContain("<b>x</b>");
    expect(res.text.toLowerCase()).not.toContain("<script");
    expect(res.headers["content-security-policy"]).toContain("frame-ancestors 'none'");
    expect(res.headers["content-security-policy"]).toContain("default-src 'none'");
  });

  it("form-action: with no trusted origin the policy lets the form post to this origin only, and the form posts to the approve route of core", async () => {
    const { h, s, r } = await approveWorld({ trustedOrigins: [] });
    const res = await pageOf(await h.auth.handle(pageGet(r.id, { cookie: s.cookie })));
    expect(res.status).toBe(200);
    expect(res.headers["content-security-policy"]).toBe(
      "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    );
    expect([...res.text.matchAll(/<form [^>]*>/g)].map((m) => m[0])).toEqual([
      '<form method="post" action="/auth/oauth/approve">',
    ]);
  });

  it("no name: the grant of a client that gave no name: the page gets clientName null, says that the client gave no name, and puts no id in the place of a name", async () => {
    const h = world();
    const c = await made(h, {
      authMethod: "client_secret_basic",
      redirectUris: [REDIRECT],
      grantTypes: ["authorization_code", "refresh_token", EXCHANGE_GRANT],
    });
    const s = await signedIn(h);
    const u = await userToken(h, c, s.cookie);
    const gid = gidOf((await delegated(h, c, u.access_token)).access_token);
    const r = await asked(h, gid);
    const res = await pageOf(await h.auth.handle(pageGet(r.id, { cookie: s.cookie })));
    expect(res.status).toBe(200);
    expect(res.text).toBe(
      defaultApprovalPage({
        step: "ask",
        action: "/auth/oauth/approve",
        appName: h.config.appName,
        email: "ada@example.com",
        clientName: null,
        clientId: c.id,
        agentName: "sorter",
        purpose: "sort mail",
        tool: "save",
        summary: "<b>x</b>",
        expiresAt: r.expiresAt,
        fields: { id: r.id },
        // Plan 14d Task 0: the default mode "none" gives the page of 0.7.0.
        presence: {
          mode: "none",
          ready: true,
          hasPasskey: false,
          until: null,
          passkeyReadyAt: null,
        },
        nonce: null,
      }),
    );
    expect(res.text).toContain("This client gave no name.");
    // The id shows one time, in its own frame after its label, never as a name.
    expect(res.text).not.toContain("gives its own name");
    expect(res.text.split(c.id)).toHaveLength(2);
    expect(res.text).toContain(
      `<p class="label">Client id:</p>\n<div class="chosen"><code><bdi>${c.id}</bdi></code></div>`,
    );
  });

  it("escape: a client name, an agent name, a purpose, a tool, and a summary with markup and quotes stay text on the page", async () => {
    const { h, s, gid } = await approveWorld();
    const hostile = `<i onclick="x">'</i>`;
    const r = await asked(h, gid, hostile, `javascript:alert(1)${hostile}`);
    const text = (await pageOf(await h.auth.handle(pageGet(r.id, { cookie: s.cookie })))).text;
    expect(text).not.toContain("<i ");
    expect(text).toContain("&lt;i onclick=&quot;x&quot;&gt;&#39;&lt;/i&gt;");
    expect(text).toContain("javascript:alert(1)&lt;i");
  });

  it("signed out: GET R with no session: 302 to the sign-in page of core with next of the approve path of R", async () => {
    const { h, r } = await approveWorld();
    const res = await h.auth.handle(pageGet(r.id));
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe(
      `${SIGN_IN}?next=${encodeURIComponent(`/auth/oauth/approve?id=${r.id}`)}`,
    );
    // The page of the sign-in takes that next.
    const page = await h.auth.handle(new Request(res.headers.get("location") ?? ""));
    expect(page.status).toBe(200);
    expect(page.headers.get("content-type")).toContain("text/html");
  });

  it("signed out with an id of another form, two ids, or no id: 404, the page gone, and no held row", async () => {
    const { h } = await approveWorld();
    for (const query of ["?id=x", `?id=${UNKNOWN}&id=${UNKNOWN}`, "", `?id=${UNKNOWN}%2F`]) {
      const res = await pageOf(
        await h.auth.handle(
          new Request(`${APPROVE}${query}`, { headers: { "cf-connecting-ip": IP } }),
        ),
      );
      expect(res, query).toEqual(gonePage(h));
    }
  });

  it("gone: V opens R, an unknown id, a decided R, and R at its end: 404 and the page gone each; V's answer equals the answer of the unknown id in status, bytes, and headers", async () => {
    const { h, s, v, r } = await approveWorld();
    const cross = await pageOf(await h.auth.handle(pageGet(r.id, { cookie: v.cookie })));
    const unknown = await pageOf(await h.auth.handle(pageGet(UNKNOWN, { cookie: v.cookie })));
    expect(cross).toEqual(gonePage(h));
    expect(cross).toEqual(unknown);
    expect(await rowOf(h, r.id)).toEqual(r);
    // R at its end.
    h.clock.advance(TTL_MS);
    expect(await pageOf(await h.auth.handle(pageGet(r.id, { cookie: s.cookie })))).toEqual(
      gonePage(h),
    );
    // A decided R, 1 ms before its end.
    h.clock.advance(-1);
    expect(
      (await h.auth.handle(pagePost({ id: r.id, decision: "deny" }, { cookie: s.cookie }))).status,
    ).toBe(200);
    expect(await pageOf(await h.auth.handle(pageGet(r.id, { cookie: s.cookie })))).toEqual(
      gonePage(h),
    );
  });

  it("gone (final review, item 21): U revokes the grant of R: the GET and the POST of R answer the page gone, whose text names the ended access of the agent", async () => {
    const { h, s, r, gid } = await approveWorld();
    const revoked = await h.auth.handle(
      post("/auth/oauth/grants/revoke", { grantId: gid }, { cookie: s.cookie }),
    );
    expect(revoked.status).toBe(200);
    expect((await grantOf(h, gid)).endedAt).not.toBeNull();
    const page = await pageOf(await h.auth.handle(pageGet(r.id, { cookie: s.cookie })));
    expect(page).toEqual(gonePage(h));
    expect(page.text).toContain("Or the access of the agent ended.");
    expect(
      await pageOf(
        await h.auth.handle(pagePost({ id: r.id, decision: "allow" }, { cookie: s.cookie })),
      ),
    ).toEqual(gonePage(h, true));
    expect((await rowOf(h, r.id)).state).toBe("pending");
  });

  it("pure read: a cross-site top-level GET with the session cookie reads only; R and its events do not change", async () => {
    const { h, s, r } = await approveWorld();
    const from = (await h.events()).length;
    const out = await callsOf(h, () =>
      h.auth.handle(
        pageGet(r.id, {
          cookie: s.cookie,
          "sec-fetch-site": "cross-site",
          "sec-fetch-mode": "navigate",
          "sec-fetch-dest": "document",
        }),
      ),
    );
    expect(out.value.status).toBe(200);
    expect(
      out.calls.filter((c) => !c.startsWith("findOne:") && !c.startsWith("findMany:")),
    ).toEqual([]);
    expect(out.calls).toContain("findOne:agentApproval");
    expect(await rowOf(h, r.id)).toEqual(r);
    expect(await approvalEvents(h, from)).toEqual([]);
  });

  it("methods: HEAD and PUT of the approve path get what the router gives a path with no route", async () => {
    const { h, s, r } = await approveWorld();
    for (const method of ["HEAD", "PUT", "DELETE"]) {
      const at = await pageOf(
        await h.auth.handle(
          new Request(`${APPROVE}?id=${r.id}`, {
            method,
            headers: { cookie: s.cookie, origin: BASE_URL },
          }),
        ),
      );
      const none = await pageOf(
        await h.auth.handle(
          new Request(`${BASE_URL}/auth/oauth/no-such-route`, {
            method,
            headers: { cookie: s.cookie, origin: BASE_URL },
          }),
        ),
      );
      expect(at, method).toEqual(none);
      expect(at.status, method).toBe(404);
    }
    expect(await rowOf(h, r.id)).toEqual(r);
  });

  it("url: approvalUrl of the use answer is the baseURL and the approve page path", async () => {
    const { h, r } = await approveWorld();
    expect(approvalUrl(h.config, r.id)).toBe(`${BASE_URL}${approvePagePath(h.config, r.id)}`);
    expect(approvePagePath(h.config, null)).toBe("/auth/oauth/approve");
  });

  it("longest wait (final review, item 6): a use on an entry of baseURL at the start bound answers a wait of at most APPROVAL_URL_MAX_BYTES + 114 bytes, under the 4096 of verify", async () => {
    // An entry whose approval URL has exactly APPROVAL_URL_MAX_BYTES bytes with the default
    // basePath: the URL adds "/auth/oauth/approve?id=" and an id of 29 characters to it.
    const host = "a".repeat(
      APPROVAL_URL_MAX_BYTES - "https://.test/auth/oauth/approve?id=".length - 29,
    );
    const long = `https://${host}.test`;
    const w = await grantWorld(null, { baseURL: [BASE_URL, long] });
    const res = await w.h.auth.handle(
      new Request(`${long}/auth/oauth/agents/use`, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          "cf-connecting-ip": IP,
          authorization: w.rs.auth,
        },
        body: new URLSearchParams({
          token: w.t.access_token,
          tool: "save",
          effect: "write",
          approval: "always",
          details: JSON.stringify(DETAILS),
        }).toString(),
      }),
    );
    const text = await res.text();
    const body = JSON.parse(text) as Record<string, unknown>;
    expect(body.decision).toBe("wait");
    expect(body.approval_url).toBe(`${long}/auth/oauth/approve?id=${String(body.approval_id)}`);
    expect(new TextEncoder().encode(String(body.approval_url)).length).toBe(APPROVAL_URL_MAX_BYTES);
    // The rest of the longest wait: the keys, the id, the two quotes of the URL, an interval of
    // one digit, and an expires_in of 4 digits (ttlMinutes 60). This one has expires_in 600.
    const bytes = new TextEncoder().encode(text).length;
    expect(bytes).toBe(APPROVAL_URL_MAX_BYTES + 113);
    // USE_ANSWER_MAX_BYTES of @authtempo/verify (packages/verify/src/agent-use.ts): core does
    // not import verify, so the value stands here.
    expect(APPROVAL_URL_MAX_BYTES + 114).toBeLessThan(4096);
  });
});

describe("GET /oauth/sign-in with the approve page as next (plan 14c Task 6)", () => {
  it("next: the approve path of R gives the sign-in page; ?id=x and ?id=R&a=1 give the invalid_request redirect", async () => {
    const { h, r } = await approveWorld();
    const page = await h.auth.handle(signInGet(`/auth/oauth/approve?id=${r.id}`));
    expect(page.status).toBe(200);
    expect(page.headers.get("content-type")).toContain("text/html");
    for (const next of ["/auth/oauth/approve?id=x", `/auth/oauth/approve?id=${r.id}&a=1`]) {
      const res = await h.auth.handle(signInGet(next));
      expect(res.status, next).toBe(302);
      expect(res.headers.get("location"), next).toContain("auth_error=invalid_request");
    }
  });

  it("next: each other form of the approve path is refused", async () => {
    const { h, r } = await approveWorld();
    const refused = [
      "/auth/oauth/approve",
      "/auth/oauth/approve?id=",
      `/auth/oauth/approve?id=${r.id}&id=${r.id}`,
      `/auth/oauth/approve?id=${r.id}#x`,
      `/auth/oauth/approve?id=${r.id}%2F`,
      `/auth/oauth/approve?id=${r.id}/`,
      `/auth/oauth/approve?a=1&id=${r.id}`,
      `/auth/oauth/approve?id=${r.id.toLowerCase()}`,
      `/auth/oauth/approve/x?id=${r.id}`,
      `/auth/oauth/approvex?id=${r.id}`,
      `/auth/oauth/approve%2F?id=${r.id}`,
      `//auth/oauth/approve?id=${r.id}`,
      `/\\auth/oauth/approve?id=${r.id}`,
      `/auth/oauth/approve?id=${r.id}\\`,
      `/auth/oauth/approve?id=ag_${r.id.slice(3)}`,
      `${BASE_URL}/auth/oauth/approve?id=${r.id}`,
      `/oauth/approve?id=${r.id}`,
    ];
    for (const next of refused) {
      const res = await h.auth.handle(signInGet(next));
      expect(res.status, next).toBe(302);
      expect(res.headers.get("location"), next).toContain("auth_error=invalid_request");
    }
  });

  it("app sign-in: with oauth.signInURL a GET signed out holds approve=R and goes to the app; the authorize step with a session goes to the approve page of R one time", async () => {
    const signInURL = `${APP_ORIGIN}/sign-in`;
    const { h, s, r } = await approveWorld({
      oauth: {
        resources: [RESOURCE],
        scopes: { read: "Read your mail", write: "Change your mail" },
        registration: { cimd: false, dynamic: true },
        signInURL,
      },
    });
    const res = await h.auth.handle(pageGet(r.id));
    expect(res.status).toBe(302);
    const at = new URL(res.headers.get("location") ?? "");
    expect(`${at.origin}${at.pathname}`).toBe(signInURL);
    expect([...at.searchParams.keys()]).toEqual(["request_id"]);
    const requestId = at.searchParams.get("request_id") ?? "";
    expect(requestId).toMatch(/^oq_/);
    // The consent of the world's grant held a row of its own client; the approve row names no client.
    const held = await approveHeld(h);
    expect(held.map((row) => [row.identifier, row.data])).toEqual([
      [
        "approve",
        { params: `approve=${r.id}`, userId: null, minAuthTime: null, issuer: `${BASE_URL}/auth` },
      ],
    ]);
    const back = `${BASE_URL}/auth/oauth/authorize?request_id=${requestId}`;
    // Still no session: the sign-in step again.
    const noSession = await h.auth.handle(new Request(back));
    expect(noSession.headers.get("location")).toBe(at.toString());
    const after = await h.auth.handle(new Request(back, { headers: { cookie: s.cookie } }));
    expect(after.status).toBe(302);
    expect(after.headers.get("location")).toBe(`${BASE_URL}/auth/oauth/approve?id=${r.id}`);
    // The held row ends with its one use.
    const twice = await h.auth.handle(new Request(back, { headers: { cookie: s.cookie } }));
    expect(await jsonOf(twice)).toEqual(INVALID_REQUEST);
    expect(await rowOf(h, r.id)).toEqual(r);
  });

  it("app sign-in: an id of another form holds no row", async () => {
    const { h } = await approveWorld({
      oauth: {
        resources: [RESOURCE],
        scopes: { read: "Read your mail", write: "Change your mail" },
        registration: { cimd: false, dynamic: true },
        signInURL: `${APP_ORIGIN}/sign-in`,
      },
    });
    expect(await pageOf(await h.auth.handle(pageGet("x")))).toEqual(gonePage(h));
    expect(await approveHeld(h)).toEqual([]);
  });
});

describe("POST /oauth/approve (plan 14c Task 6)", () => {
  it("allow: U posts id=R&decision=allow from baseURL: 200, the page done with allow; R approved; one agents.approval approved", async () => {
    const { h, s, r } = await approveWorld();
    const from = (await h.events()).length;
    const res = await pageOf(
      await h.auth.handle(pagePost({ id: r.id, decision: "allow" }, { cookie: s.cookie })),
    );
    // Final review, item 21: the done step gets the end of the approval from its row.
    const done = { step: "done", appName: h.config.appName, expiresAt: r.expiresAt } as const;
    expect(res).toEqual(expectedPage(h, { ...done, decision: "allow" }, 200, true));
    expect(res.text).toContain(
      `The agent can run this call one time, before ${r.expiresAt.toUTCString()}.`,
    );
    expect(await rowOf(h, r.id)).toMatchObject({ state: "approved", decidedAt: h.clock.now() });
    expect(await approvalEvents(h, from)).toMatchObject([{ change: "approved" }]);
  });

  it("deny: U posts decision=deny: 200, the page done with deny and the end of R; R denied", async () => {
    const { h, s, r } = await approveWorld();
    // The decide comes 1 minute after the ask: the page gives the end of the row, not now.
    h.clock.advance(MINUTE_MS);
    const res = await pageOf(
      await h.auth.handle(pagePost({ id: r.id, decision: "deny" }, { cookie: s.cookie })),
    );
    expect(res).toEqual(
      expectedPage(
        h,
        { step: "done", appName: h.config.appName, decision: "deny", expiresAt: r.expiresAt },
        200,
        true,
      ),
    );
    expect(res.text).toContain(
      `For this access of the agent, ${h.config.appName} does not ask you again for this call before ${r.expiresAt.toUTCString()}.`,
    );
    expect((await rowOf(h, r.id)).state).toBe("denied");
  });

  it("origin: a trusted origin of another site, a foreign origin, Origin null, and no Origin each answer 403 origin_not_trusted; R pending", async () => {
    const { h, s, r } = await approveWorld();
    const body = { id: r.id, decision: "allow" };
    // The router refuses a foreign origin and Origin null before any read.
    for (const origin of ["https://evil.example.com", "null"]) {
      const out = await callsOf(h, () =>
        h.auth.handle(pagePost(body, { cookie: s.cookie, origin })),
      );
      expect(await jsonOf(out.value), origin).toEqual(ORIGIN_REFUSED);
      expect(out.calls, origin).toEqual([]);
    }
    // A trusted origin of the app and no Origin pass the router. Its impersonation and
    // anonymous steps peek the session row and the user row, and write nothing. The handler
    // refuses before its own session read, its limit, and its form read.
    const none = new Request(APPROVE, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: s.cookie },
      body: new URLSearchParams(body).toString(),
    });
    for (const request of [pagePost(body, { cookie: s.cookie, origin: APP_ORIGIN }), none]) {
      const out = await callsOf(h, () => h.auth.handle(request));
      expect(await jsonOf(out.value)).toEqual(ORIGIN_REFUSED);
      expect(out.calls).toEqual(["findOne:session", "findOne:user"]);
    }
    expect(await rowOf(h, r.id)).toEqual(r);
  });

  it("no session: 401 unauthorized; R pending", async () => {
    const { h, r } = await approveWorld();
    expect(await jsonOf(await h.auth.handle(pagePost({ id: r.id, decision: "allow" })))).toEqual({
      status: 401,
      body: { error: "unauthorized" },
    });
    expect(await rowOf(h, r.id)).toEqual(r);
  });

  it("form: decision=maybe, no id, no decision, id two times, and a JSON body each answer 400 invalid_request; R pending", async () => {
    const { h, s, r } = await approveWorld();
    const cookie = { cookie: s.cookie };
    for (const body of [
      { id: r.id, decision: "maybe" },
      { decision: "allow" },
      { id: r.id },
      `id=${r.id}&id=${r.id}&decision=allow`,
      `id=${r.id}&decision=allow&decision=deny`,
    ])
      expect(await jsonOf(await h.auth.handle(pagePost(body, cookie))), String(body)).toEqual(
        INVALID_REQUEST,
      );
    const json = new Request(APPROVE, {
      method: "POST",
      headers: { "content-type": "application/json", origin: BASE_URL, ...cookie },
      body: JSON.stringify({ id: r.id, decision: "allow" }),
    });
    expect(await jsonOf(await h.auth.handle(json))).toEqual(INVALID_REQUEST);
    expect(await rowOf(h, r.id)).toEqual(r);
  });

  it("post gone: V posts R: 404, the page gone; R pending; the answer equals the answer of an unknown id and of an id of another form", async () => {
    const { h, v, r } = await approveWorld();
    const from = (await h.events()).length;
    const cookie = { cookie: v.cookie };
    const cross = await pageOf(
      await h.auth.handle(pagePost({ id: r.id, decision: "allow" }, cookie)),
    );
    const unknown = await pageOf(
      await h.auth.handle(pagePost({ id: UNKNOWN, decision: "allow" }, cookie)),
    );
    const malformed = await pageOf(
      await h.auth.handle(pagePost({ id: "x", decision: "allow" }, cookie)),
    );
    expect(cross).toEqual(gonePage(h, true));
    expect(unknown).toEqual(cross);
    expect(malformed).toEqual(cross);
    expect(await rowOf(h, r.id)).toEqual(r);
    expect(await approvalEvents(h, from)).toEqual([]);
  });

  it("post gone: a decided R and R at its end answer 404, the page gone", async () => {
    const { h, s, r } = await approveWorld();
    const cookie = { cookie: s.cookie };
    expect((await h.auth.handle(pagePost({ id: r.id, decision: "deny" }, cookie))).status).toBe(
      200,
    );
    expect(
      await pageOf(await h.auth.handle(pagePost({ id: r.id, decision: "allow" }, cookie))),
    ).toEqual(gonePage(h, true));
    expect((await rowOf(h, r.id)).state).toBe("denied");
    const late = await asked(h, (await rowOf(h, r.id)).grantId);
    h.clock.advance(TTL_MS);
    expect(
      await pageOf(await h.auth.handle(pagePost({ id: late.id, decision: "allow" }, cookie))),
    ).toEqual(gonePage(h, true));
    expect(await rowOf(h, late.id)).toEqual(late);
  });
});

describe("the limit of the approve page (plan 14c Task 6, ruling P-R6)", () => {
  it("rate: the IP past 60 in 900 s: a GET signed out and a POST each answer 429 rate_limited; a signed-out GET and a POST count on one key", async () => {
    const { h, s, r } = await approveWorld();
    // 30 signed-out GETs and 30 posts of the IP: 60 on the key of the authorize step.
    for (let i = 0; i < 30; i++) expect((await h.auth.handle(pageGet(r.id))).status).toBe(302);
    for (let i = 0; i < 30; i++)
      expect(
        (await h.auth.handle(pagePost({ id: UNKNOWN, decision: "allow" }, { cookie: s.cookie })))
          .status,
      ).toBe(404);
    expect(await jsonOf(await h.auth.handle(pageGet(r.id)))).toEqual(RATE_LIMITED);
    const out = await callsOf(h, () =>
      h.auth.handle(pagePost({ id: r.id, decision: "allow" }, { cookie: s.cookie })),
    );
    expect(await jsonOf(out.value)).toEqual(RATE_LIMITED);
    expect(out.calls.filter((c) => c.endsWith(":agentApproval"))).toEqual([]);
    expect(await rowOf(h, r.id)).toEqual(r);
    // The authorize step of the same IP shares the count.
    const authorize = await h.auth.handle(
      new Request(`${BASE_URL}/auth/oauth/authorize?client_id=x`, {
        headers: { "cf-connecting-ip": IP },
      }),
    );
    expect(await jsonOf(authorize)).toEqual(RATE_LIMITED);
    // A signed-in GET still gets the page: the count is for a sign-in step and a decide.
    expect((await h.auth.handle(pageGet(r.id, { cookie: s.cookie }))).status).toBe(200);
    // After the window the IP may post again: the unknown id gets its page, not 429.
    h.clock.advance(900_000);
    expect(
      (await h.auth.handle(pagePost({ id: UNKNOWN, decision: "allow" }, { cookie: s.cookie })))
        .status,
    ).toBe(404);
  });
});

describe("the account rules of the approve page (plan 14c Task 6, ruling P-R12)", () => {
  it("anonymous: an anonymous session posts: 403 anonymous_refused; its GET reads and shows gone", async () => {
    const { h, r } = await approveWorld({ anonymous: { isolateLimiter: "allow" } });
    const started = await h.auth.handle(
      post("/auth/anonymous/sign-in", {}, { "cf-connecting-ip": "198.51.100.77" }),
    );
    expect(started.status).toBe(200);
    const line = started.headers.getSetCookie().find((c) => c.startsWith("__Host-tempo_session="));
    const cookie = line?.split(";")[0] ?? "";
    expect(
      await jsonOf(await h.auth.handle(pagePost({ id: r.id, decision: "allow" }, { cookie }))),
    ).toEqual({ status: 403, body: { error: "anonymous_refused" } });
    expect(await pageOf(await h.auth.handle(pageGet(r.id, { cookie })))).toEqual(gonePage(h));
    expect(await rowOf(h, r.id)).toEqual(r);
  });

  it("impersonation: an impersonation session of U gets 403 impersonation_session at the GET and the POST of U's pending R; R stays pending and nothing is written", async () => {
    // The world of the route tests, with the operator tools of the platform, so that a
    // platform operator starts an impersonation of U through the route.
    const sent: MailMessage[] = [];
    const { h, s, r } = await approveWorld({
      mail: { send: async (m) => void sent.push(m) },
      password: { hash: FAST, uniformSignUp: false },
      organizations: {
        platformRole: "operator",
        platformOrganization: "platform-co",
        ranks: { viewer: 1, member: 2, admin: 3, owner: 4, operator: 5 },
      },
      operator: {
        secrets: [
          {
            name: "support",
            secretHash: await sha256Hex(OPERATOR_SECRETS.support),
            scopes: ["users", "sessions", "audit"],
          },
        ],
        users: true,
        impersonation: {},
      },
    });
    // The helpers of the operator fixture take the engine view of `makeAuth`; this is the same view.
    const auth = {
      config: h.config,
      storage: h.storage,
      clock: h.clock,
      mail: sent,
      seedUser: (email: string) => signedIn(h, email).then((x) => x.user),
    } as unknown as ReturnType<typeof makeAuth>;
    const { root, platformOrg } = await seedPlatform(auth);
    await signUpAndVerify(auth, OPERATOR_EMAIL, PASSWORD);
    const operatorUser = await h.storage.findOne("user", [
      { field: "email", op: "eq", value: OPERATOR_EMAIL },
    ]);
    if (!operatorUser) throw new Error("no operator user");
    const added = await addMember(h.config, {
      user: root,
      organizationId: platformOrg.id,
      userId: operatorUser.id,
      role: "operator",
    });
    if (!added.ok) throw new Error(added.code);
    const operator = (await enrolled(auth, OPERATOR_EMAIL)).session;
    const started = await h.auth.handle(
      post(
        "/auth/operator/impersonate",
        { userId: s.user.id, reason: "Ticket 9: a support call" },
        { cookie: `__Host-tempo_session=${operator.token}` },
      ),
    );
    expect(started.status).toBe(200);
    const line = started.headers.getSetCookie().find((c) => c.startsWith("__Host-tempo_session="));
    const cookie = line?.split(";")[0] ?? "";
    const dump = async () => {
      const out: Record<string, unknown[]> = {};
      for (const model of Object.keys(schema) as ModelName[])
        out[model] = await h.storage.findMany(model, []);
      return out;
    };
    const before = await dump();
    const refused = { status: 403, body: { error: "impersonation_session" } };
    expect(await jsonOf(await h.auth.handle(pageGet(r.id, { cookie })))).toEqual(refused);
    expect(await rowOf(h, r.id)).toEqual(r);
    expect(
      await jsonOf(await h.auth.handle(pagePost({ id: r.id, decision: "allow" }, { cookie }))),
    ).toEqual(refused);
    expect(await rowOf(h, r.id)).toEqual(r);
    expect(r.state).toBe("pending");
    expect(await dump()).toEqual(before);
  });

  it("banned: a session of U after a ban of U answers 401 at the POST and the sign-in step at the GET; R pending", async () => {
    const { h, s, r } = await approveWorld();
    const now = h.clock.now();
    // A ban ends one page of the sessions in its transaction, and the sweep ends the rest
    // (ban-rule.ts). So a live session row of a banned user is a state that the product
    // reaches. The write of the ban fields models that row.
    await h.storage.update("user", [{ field: "id", op: "eq", value: s.user.id }], {
      bannedAt: now,
      banReason: "abuse",
      updatedAt: now,
    });
    expect(
      await jsonOf(
        await h.auth.handle(pagePost({ id: r.id, decision: "allow" }, { cookie: s.cookie })),
      ),
    ).toEqual({ status: 401, body: { error: "unauthorized" } });
    expect((await h.auth.handle(pageGet(r.id, { cookie: s.cookie }))).status).toBe(302);
    expect(await rowOf(h, r.id)).toEqual(r);
  });
});

describe("the approve page off (plan 14c Task 6)", () => {
  it("off: with approval false the GET and the POST answer 404 not_found, and the sign-in refuses the approve next", async () => {
    const { h, s } = await grantWorld(null, { agents: { approval: false } });
    expect(await jsonOf(await h.auth.handle(pageGet(UNKNOWN, { cookie: s.cookie })))).toEqual({
      status: 404,
      body: { error: "not_found" },
    });
    expect(
      await jsonOf(
        await h.auth.handle(pagePost({ id: UNKNOWN, decision: "allow" }, { cookie: s.cookie })),
      ),
    ).toEqual({ status: 404, body: { error: "not_found" } });
    const res = await h.auth.handle(signInGet(`/auth/oauth/approve?id=${UNKNOWN}`));
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toContain("auth_error=invalid_request");
  });
});

describe("the route lists (plan 14c Task 6, ruling P-R12)", () => {
  it("lists: ROUTES holds the two rows; IMPERSONATION_REFUSED holds both keys; ANONYMOUS_REFUSED holds the POST only", () => {
    const rows = ROUTES.filter((row) => row.path === "/oauth/approve");
    expect(rows).toEqual([
      {
        method: "GET",
        path: "/oauth/approve",
        feature: "agents",
        auth: ["none", "session"],
        codes: ["impersonation_session"],
        oauthCodes: ["rate_limited"],
      },
      {
        method: "POST",
        path: "/oauth/approve",
        feature: "agents",
        auth: ["session"],
        codes: ["unauthorized", "impersonation_session", "anonymous_refused"],
        oauthCodes: ["invalid_request", "rate_limited"],
      },
    ]);
    expect(IMPERSONATION_REFUSED.has("GET /oauth/approve")).toBe(true);
    expect(IMPERSONATION_REFUSED.has("POST /oauth/approve")).toBe(true);
    expect(ANONYMOUS_REFUSED.has("POST /oauth/approve")).toBe(true);
    expect(ANONYMOUS_REFUSED.has("GET /oauth/approve" as never)).toBe(false);
    // Plan 14d Task 2: the passkey options of the approve step, a session POST.
    expect(IMPERSONATION_REFUSED.has("POST /oauth/approve/passkey/options")).toBe(true);
    expect(ANONYMOUS_REFUSED.has("POST /oauth/approve/passkey/options")).toBe(true);
  });
});
