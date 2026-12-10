import type { AuthenticationResponseJSON } from "@authtempo/core";
import { SoftAuthenticator } from "@authtempo/core/testing";
import { describe, expect, it } from "vitest";
import { type AgentReceiptJSON, createClient } from "../src/client.js";
import { type BrowserWebAuthn, WebAuthnCancelled } from "../src/webauthn.js";
import { APP_ORIGIN, BASE_URL, inProcessFetch, makeServer, tokenFromMail } from "./harness.js";

const RESOURCE = `${BASE_URL}/mcp`;
const OAUTH = { resources: [RESOURCE], registration: { cimd: false, dynamic: true } };

/** A signed-in browser, and the rows an allow and a code exchange write for one client. */
async function grantedBrowser() {
  const server = makeServer({ oauth: OAUTH });
  const { fetch } = inProcessFetch(server.auth);
  const browser = createClient({ baseURL: BASE_URL, fetch });
  await browser.magicLink.request({ email: "ada@example.com" });
  const verified = await browser.magicLink.verify({
    token: tokenFromMail(server.mail.at(-1)?.text ?? ""),
  });
  if (!verified.ok) throw new Error(verified.code);
  if ("twoFactor" in verified.value) throw new Error("no session: a second-factor challenge");
  const userId = verified.value.user.id;
  const now = server.clock.now();
  const clientId = `cl_${"a".repeat(43)}`;
  await server.storage.create("oauthClient", {
    id: clientId,
    kind: "registered",
    name: "Agent",
    redirectUris: ["https://agent.example.com/cb"],
    lastSeenAt: now,
    createdAt: now,
    updatedAt: now,
    // A public client, as plan 12e's schema version 11 reads a row of version 10.
    authMethod: "none",
    secretHash: null,
    secretExpiresAt: null,
    previousSecretHash: null,
    previousSecretUntil: null,
    jwks: null,
    jwksUri: null,
    grantTypes: ["authorization_code", "refresh_token"],
    credentialsScopes: [],
    introspect: false,
    postLogoutRedirectUris: [],
    backchannelLogoutUri: null,
    backchannelLogoutSessionRequired: false,
    subjectType: "public",
    dpopBound: false,
  });
  await server.storage.create("oauthConsent", {
    id: "consent-1",
    userId,
    clientId,
    scopes: ["openid", "offline_access"],
    delegateAt: null,
    createdAt: now,
    updatedAt: now,
  });
  await server.storage.create("oauthToken", {
    id: "token-1",
    tokenHash: "h1",
    familyId: "family-1",
    grantId: null,
    userId,
    clientId,
    scopes: ["openid", "offline_access"],
    resource: RESOURCE,
    expiresAt: new Date(now.getTime() + 86_400_000),
    usedAt: null,
    parentId: null,
    dpopJkt: null,
    createdAt: now,
    updatedAt: now,
  });
  return { server, fetch, browser, clientId, now, userId };
}

describe("oauth grants (plan 9g final fix wave)", () => {
  it("lists the signed-in person's grants and revokes one", async () => {
    const { server, browser, clientId, now } = await grantedBrowser();
    expect(await browser.oauth.grants()).toEqual({
      ok: true,
      value: [
        {
          clientId,
          clientName: "Agent",
          scopes: ["openid", "offline_access"],
          createdAt: now.toISOString(),
          refreshTokens: 1,
          agents: [],
          agentsTruncated: false,
          approvalsTruncated: false,
        },
      ],
    });
    expect(await browser.oauth.revoke({ clientId })).toEqual({ ok: true, value: { ok: true } });
    expect(await browser.oauth.grants()).toEqual({ ok: true, value: [] });
    expect(await server.storage.findMany("oauthToken", [])).toEqual([]);
    // A client that had no grant answers the same.
    expect(await browser.oauth.revoke({ clientId: "cl_none" })).toEqual({
      ok: true,
      value: { ok: true },
    });
  });

  it("lists the agent tree of a grant with string dates, and revokes one agent grant (plan 14a Task 11)", async () => {
    const { server, browser, clientId, now, userId } = await grantedBrowser();
    // A root grant of the client, with the fields that a delegation writes.
    const id = `ag_${"0".repeat(10)}${"A".repeat(16)}`;
    const expiresAt = new Date(now.getTime() + 3_600_000);
    await server.storage.create("agentGrant", {
      id,
      rootId: id,
      parentId: null,
      path: `${id}/`,
      depth: 1,
      userId,
      clientId,
      rootClientId: clientId,
      agentName: "sorter",
      purpose: "sort mail",
      scopes: ["openid"],
      resource: RESOURCE,
      expiresAt,
      endedAt: null,
      endReason: null,
      endedBy: null,
      dpopJkt: null,
      unitsTotal: 5,
      unitsLeft: 5,
      perMinute: null,
      children: 0,
      seq: 0,
      taintedAt: null,
      taintedBy: null,
      // Schema version 22 (plan 14c): no trip signal is owed.
      tripDueAt: null,
      tripOwed: null,
      createdAt: now,
      updatedAt: now,
    });
    const listed = await browser.oauth.grants();
    if (!listed.ok) throw new Error(listed.code);
    const [grant] = listed.value;
    expect(grant?.agentsTruncated).toBe(false);
    expect(grant?.approvalsTruncated).toBe(false);
    const node = grant?.agents[0];
    // The type of each date of a node is a string, as the wire holds it.
    const dates: [string, string, string | null] | undefined = node && [
      node.createdAt,
      node.expiresAt,
      node.endedAt,
    ];
    expect(dates).toEqual([now.toISOString(), expiresAt.toISOString(), null]);
    expect(node).toEqual({
      id,
      parentId: null,
      clientId,
      clientName: "Agent",
      agentName: "sorter",
      purpose: "sort mail",
      scopes: ["openid"],
      resource: RESOURCE,
      createdAt: now.toISOString(),
      expiresAt: expiresAt.toISOString(),
      endedAt: null,
      endReason: null,
      budget: { units: 5, left: 5, perMinute: null },
      // Plan 14b Task 7: a clean grant with no receipt.
      taintedAt: null,
      taintedBy: null,
      receipts: 0,
      // Plan 14c Task 7: no pending approval.
      approvals: [],
      children: [],
    });
    expect(await browser.oauth.revoke({ grantId: id })).toEqual({ ok: true, value: { ok: true } });
    const after = await browser.oauth.grants();
    expect(after.ok && after.value[0]?.agents[0]).toMatchObject({
      endedAt: now.toISOString(),
      endReason: "user",
    });
    // An unknown id answers the same, and the consent stays.
    expect(await browser.oauth.revoke({ grantId: "ag_x" })).toEqual({
      ok: true,
      value: { ok: true },
    });
    expect(await server.storage.findMany("oauthConsent", [])).toHaveLength(1);
    // Both keys, or neither: the type refuses them (review M2), and the server answers invalid_body.
    // @ts-expect-error both keys
    const both = browser.oauth.revoke({ clientId, grantId: id });
    // @ts-expect-error neither key
    const neither = browser.oauth.revoke({});
    for (const r of [both, neither])
      expect(await r).toEqual({ ok: false, code: "invalid_body", status: 400 });
  });

  it("answers unauthorized with no session and for a tk_ token, and not_found without oauth", async () => {
    const { server, fetch, clientId, userId } = await grantedBrowser();
    const anonymous = createClient({ baseURL: BASE_URL, fetch, credentials: "omit" });
    const no = { ok: false, code: "unauthorized", status: 401 };
    expect(await anonymous.oauth.grants()).toEqual(no);
    expect(await anonymous.oauth.revoke({ clientId })).toEqual(no);
    // The token create takes a session of the user (plan 12p): a magic link in process.
    await server.auth.api.requestMagicLink({ email: "ada@example.com", ip: null });
    const link = await server.auth.api.verifyMagicLink({
      token: tokenFromMail(server.mail.at(-1)?.text ?? ""),
      ip: null,
      userAgent: null,
    });
    if (!link.ok || !("token" in link.value)) throw new Error("no session");
    const session = await server.auth.api.getSession(link.value.token);
    if (!session || session.user.id !== userId) throw new Error("no session");
    const created = await server.auth.api.tokens.create({ session, name: "cli" });
    if (!created.ok) throw new Error(created.code);
    const cli = createClient({
      baseURL: BASE_URL,
      fetch,
      credentials: "omit",
      token: () => created.value.token,
    });
    expect(await cli.oauth.grants()).toEqual(no);
    expect(await cli.oauth.revoke({ clientId })).toEqual(no);
    expect(await server.storage.findMany("oauthConsent", [])).toHaveLength(1);
    const off = makeServer();
    const offBrowser = createClient({ baseURL: BASE_URL, fetch: inProcessFetch(off.auth).fetch });
    const notFound = { ok: false, code: "not_found", status: 404 };
    expect(await offBrowser.oauth.grants()).toEqual(notFound);
    expect(await offBrowser.oauth.revoke({ clientId })).toEqual(notFound);
  });
});

/**
 * A fetch double: it keeps the method, the path and query under basePath, and the body of each
 * request. `webauthn` is the passkey seam of the client, when a call needs one.
 */
function double(answer: unknown, status = 200, webauthn?: BrowserWebAuthn) {
  const sent: { request: string; body: string | null }[] = [];
  const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = new Request(input, init);
    const url = new URL(req.url);
    sent.push({
      request: `${req.method} ${url.pathname.replace(/^\/auth/, "")}${url.search}`,
      body: req.method === "GET" ? null : await req.text(),
    });
    return Response.json(answer, { status });
  }) as typeof globalThis.fetch;
  return {
    sent,
    client: createClient({
      baseURL: "https://api.example.com",
      fetch,
      ...(webauthn !== undefined ? { webauthn } : {}),
    }),
  };
}

/** One receipt as the route sends it. */
const RECEIPT: AgentReceiptJSON = {
  id: "ar_1",
  grantId: "ag_X",
  seq: 101,
  rootId: "ag_X",
  clientId: "cl_1",
  actors: [],
  tool: "mail.send",
  effect: "write",
  source: "trusted",
  units: 1,
  detailsHash: null,
  summary: "send one mail",
  decision: "allow",
  reason: null,
  approvalId: null,
  createdAt: "2026-01-01T00:00:00.000Z",
};

describe("the receipts and the taint of an agent grant (plan 14b Task 11)", () => {
  it("reads one page of receipts with the cursor, and answers the page as sent", async () => {
    const page = { receipts: [RECEIPT], next: "101", head: "h.e.ad" };
    const { sent, client } = double(page);
    expect(await client.oauth.receipts({ grantId: "ag_X", after: "100" })).toEqual({
      ok: true,
      value: page,
    });
    expect(sent).toEqual([
      { request: "GET /oauth/grants/receipts?grantId=ag_X&after=100", body: null },
    ]);
  });

  it("sends no after when the caller gives none", async () => {
    const { sent, client } = double({ receipts: [], next: null, head: null });
    expect(await client.oauth.receipts({ grantId: "ag_X" })).toEqual({
      ok: true,
      value: { receipts: [], next: null, head: null },
    });
    expect(sent).toEqual([{ request: "GET /oauth/grants/receipts?grantId=ag_X", body: null }]);
  });

  it("answers unexpected for a page with no cursor or no head", async () => {
    for (const bad of [
      { receipts: [] },
      { receipts: [], next: null },
      { next: null, head: null },
      { receipts: [], head: null },
      { receipts: [], next: 101, head: null },
    ])
      expect(await double(bad).client.oauth.receipts({ grantId: "ag_X" })).toEqual({
        ok: false,
        code: "unexpected",
        status: 200,
      });
  });

  it("clears the taint with one POST of the grant id", async () => {
    const { sent, client } = double({ ok: true });
    expect(await client.oauth.clearTaint({ grantId: "ag_X" })).toEqual({
      ok: true,
      value: { ok: true },
    });
    expect(sent).toEqual([
      { request: "POST /oauth/grants/clear-taint", body: '{"grantId":"ag_X"}' },
    ]);
  });

  it("answers session_not_fresh when the server refuses a stale session", async () => {
    const { client } = double({ error: "session_not_fresh" }, 403);
    expect(await client.oauth.clearTaint({ grantId: "ag_X" })).toEqual({
      ok: false,
      code: "session_not_fresh",
      status: 403,
    });
  });

  it("shows the taint and the receipt count of a node as text, reads its receipts, and clears its taint", async () => {
    const { server, browser, clientId, now, userId } = await grantedBrowser();
    const id = `ag_${"0".repeat(10)}${"B".repeat(16)}`;
    const taintedAt = new Date(now.getTime() - 60_000);
    // An untrusted read taints the grant. Under `record: "writes"` it writes no receipt, so `seq` stays 0.
    await server.storage.create("agentGrant", {
      id,
      rootId: id,
      parentId: null,
      path: `${id}/`,
      depth: 1,
      userId,
      clientId,
      rootClientId: clientId,
      agentName: "reader",
      purpose: "read the web",
      scopes: ["openid"],
      resource: RESOURCE,
      expiresAt: new Date(now.getTime() + 3_600_000),
      endedAt: null,
      endReason: null,
      endedBy: null,
      dpopJkt: null,
      unitsTotal: null,
      unitsLeft: null,
      perMinute: null,
      children: 0,
      seq: 0,
      taintedAt,
      taintedBy: "web.fetch",
      tripDueAt: null,
      tripOwed: null,
      createdAt: now,
      updatedAt: now,
    });
    const listed = await browser.oauth.grants();
    if (!listed.ok) throw new Error(listed.code);
    const node = listed.value[0]?.agents[0];
    // The type of the three keys: `taintedAt` is text, as the wire holds it (ruling C16).
    const fields: [string | null, string | null, number] | undefined = node && [
      node.taintedAt,
      node.taintedBy,
      node.receipts,
    ];
    expect(fields).toEqual([taintedAt.toISOString(), "web.fetch", 0]);
    expect(await browser.oauth.receipts({ grantId: id })).toEqual({
      ok: true,
      value: { receipts: [], next: null, head: null },
    });
    // The magic link session is fresh, so the clear passes.
    expect(await browser.oauth.clearTaint({ grantId: id })).toEqual({
      ok: true,
      value: { ok: true },
    });
    const after = await browser.oauth.grants();
    expect(after.ok && after.value[0]?.agents[0]).toMatchObject({
      taintedAt: null,
      taintedBy: null,
    });
  });
});

describe("the passkey proof of an approval (plan 14d Task 4)", () => {
  const ID = `aa_${"0".repeat(10)}${"E".repeat(16)}`;
  /** The options of the route as the seam encodes them. */
  const OPTIONS = {
    challenge: "Y2hhbGxlbmdlLW9mLWFuLWFwcHJvdmFs",
    rpId: "example.com",
    allowCredentials: [],
    userVerification: "required",
  };

  /** A seam over a soft authenticator. It keeps each challenge that it got and each assertion. */
  async function soft(cancel = false) {
    const authenticator = await SoftAuthenticator.create({
      rpID: "example.com",
      origin: APP_ORIGIN,
    });
    const asked: string[] = [];
    const given: AuthenticationResponseJSON[] = [];
    const seam: BrowserWebAuthn = {
      create: async () => {
        throw new Error("the proof of an approval registers no passkey");
      },
      get: async (options) => {
        asked.push(options.challenge);
        if (cancel) throw new WebAuthnCancelled();
        const assertion = await authenticator.authenticate(options.challenge);
        given.push(assertion);
        return assertion;
      },
    };
    return { seam, asked, given };
  }

  it("posts the id once, runs the assertion over the options, and answers the assertion", async () => {
    const { seam, asked, given } = await soft();
    const { sent, client } = double(OPTIONS, 200, seam);
    const answer = await client.oauth.approvalPasskey({ id: ID });
    expect(given).toHaveLength(1);
    expect(answer).toEqual({ ok: true, value: { passkey: given[0] } });
    expect(asked).toEqual([OPTIONS.challenge]);
    expect(sent).toEqual([
      { request: "POST /oauth/approve/passkey/options", body: JSON.stringify({ id: ID }) },
    ]);
  });

  it("answers the code of the route, and asks the browser for nothing", async () => {
    for (const [code, status] of [
      ["not_found", 404],
      ["approval_presence_unavailable", 409],
    ] as const) {
      const { seam, asked } = await soft();
      const { sent, client } = double({ error: code }, status, seam);
      expect(await client.oauth.approvalPasskey({ id: ID }), code).toEqual({
        ok: false,
        code,
        status,
      });
      expect(asked, code).toEqual([]);
      expect(sent, code).toHaveLength(1);
    }
  });

  it("answers cancelled when the person dismisses the prompt", async () => {
    const { seam, asked } = await soft(true);
    const { sent, client } = double(OPTIONS, 200, seam);
    expect(await client.oauth.approvalPasskey({ id: ID })).toEqual({
      ok: false,
      code: "cancelled",
      status: 0,
    });
    expect(asked).toEqual([OPTIONS.challenge]);
    expect(sent).toHaveLength(1);
  });

  it("answers unexpected for options of another shape, and asks the browser for nothing", async () => {
    for (const bad of [{ x: 1 }, { challenge: 1 }, [], null]) {
      const { seam, asked } = await soft();
      const { client } = double(bad, 200, seam);
      expect(await client.oauth.approvalPasskey({ id: ID }), JSON.stringify(bad)).toEqual({
        ok: false,
        code: "unexpected",
        status: 200,
      });
      expect(asked, JSON.stringify(bad)).toEqual([]);
    }
  });

  it("answers cancelled with no WebAuthn call when passkey.abort() comes before the options answer", async () => {
    const { seam, asked } = await soft();
    // The fetch holds the options answer until the test lets it go.
    let answer: (r: Response) => void = () => {};
    const held = new Promise<Response>((resolve) => {
      answer = resolve;
    });
    const sent: string[] = [];
    const fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const req = new Request(input, init);
      sent.push(`${req.method} ${new URL(req.url).pathname.replace(/^\/auth/, "")}`);
      return held;
    }) as typeof globalThis.fetch;
    const client = createClient({ baseURL: "https://api.example.com", fetch, webauthn: seam });
    const waiting = client.oauth.approvalPasskey({ id: ID });
    // The shared control of each passkey get ends this call too.
    client.passkey.abort();
    answer(Response.json(OPTIONS));
    expect(await waiting).toEqual({ ok: false, code: "cancelled", status: 0 });
    expect(asked).toEqual([]);
    expect(sent).toEqual(["POST /oauth/approve/passkey/options"]);
  });
});

describe("the pending approvals of an agent grant (plan 14c Task 7)", () => {
  it("shows a pending approval of a node with its dates as text, and approvalsTruncated", async () => {
    const { server, browser, clientId, now, userId } = await grantedBrowser();
    const id = `ag_${"0".repeat(10)}${"C".repeat(16)}`;
    await server.storage.create("agentGrant", {
      id,
      rootId: id,
      parentId: null,
      path: `${id}/`,
      depth: 1,
      userId,
      clientId,
      rootClientId: clientId,
      agentName: "sender",
      purpose: "send mail",
      scopes: ["openid"],
      resource: RESOURCE,
      expiresAt: new Date(now.getTime() + 3_600_000),
      endedAt: null,
      endReason: null,
      endedBy: null,
      dpopJkt: null,
      unitsTotal: null,
      unitsLeft: null,
      perMinute: null,
      children: 0,
      seq: 0,
      taintedAt: null,
      taintedBy: null,
      tripDueAt: null,
      tripOwed: null,
      createdAt: now,
      updatedAt: now,
    });
    // The row of an ask of the use check, with the default of 10 minutes and no notify port.
    const expiresAt = new Date(now.getTime() + 600_000);
    const approvalId = `aa_${"0".repeat(10)}${"D".repeat(16)}`;
    await server.storage.create("agentApproval", {
      id: approvalId,
      grantId: id,
      userId,
      clientId,
      tool: "send_mail",
      summary: "Send the weekly report",
      detailsHash: "d".repeat(64),
      state: "pending",
      expiresAt,
      decidedAt: null,
      notifyDueAt: null,
      createdAt: now,
      updatedAt: now,
    });
    const listed = await browser.oauth.grants();
    if (!listed.ok) throw new Error(listed.code);
    const [grant] = listed.value;
    const truncated: boolean | undefined = grant?.approvalsTruncated;
    expect(truncated).toBe(false);
    const approval = grant?.agents[0]?.approvals[0];
    // The type of each date of an approval is a string, as the wire holds it.
    const dates: [string, string] | undefined = approval && [
      approval.createdAt,
      approval.expiresAt,
    ];
    expect(dates).toEqual([now.toISOString(), expiresAt.toISOString()]);
    expect(grant?.agents[0]?.approvals).toEqual([
      {
        id: approvalId,
        tool: "send_mail",
        summary: "Send the weekly report",
        createdAt: now.toISOString(),
        expiresAt: expiresAt.toISOString(),
      },
    ]);
  });
});

describe("oauth grants against a core of release 0.6.0", () => {
  /** One node as core 0.6.0 sends it: no `approvals` key. */
  const oldNode = (id: string, children: unknown[]) => ({
    id,
    parentId: null,
    clientId: "cl_x",
    clientName: "Agent",
    agentName: "sorter",
    purpose: "sort mail",
    scopes: ["openid"],
    resource: RESOURCE,
    createdAt: "2026-01-01T00:00:00.000Z",
    expiresAt: "2026-01-02T00:00:00.000Z",
    endedAt: null,
    endReason: null,
    budget: { units: 5, left: 5, perMinute: null },
    taintedAt: null,
    taintedBy: null,
    receipts: 0,
    children,
  });

  it("fills an empty approval list at each depth and a false truncation flag", async () => {
    const answer = {
      grants: [
        {
          clientId: "cl_x",
          clientName: "Agent",
          scopes: ["openid"],
          createdAt: "2026-01-01T00:00:00.000Z",
          refreshTokens: 1,
          agents: [oldNode("ag_root", [oldNode("ag_child", [oldNode("ag_leaf", [])])])],
          agentsTruncated: false,
        },
      ],
    };
    const fetch = (async () => Response.json(answer)) as typeof globalThis.fetch;
    const client = createClient({ baseURL: BASE_URL, fetch });
    const listed = await client.oauth.grants();
    if (!listed.ok) throw new Error(listed.code);
    const [grant] = listed.value;
    expect(grant?.approvalsTruncated).toBe(false);
    const root = grant?.agents[0];
    expect(root?.approvals).toEqual([]);
    expect(root?.children[0]?.approvals).toEqual([]);
    expect(root?.children[0]?.children[0]?.approvals).toEqual([]);
  });

  it("keeps the approvals and the flag that a current core sends", async () => {
    const approval = {
      id: "aa_x",
      tool: "send_mail",
      summary: "s",
      createdAt: "2026-01-01T00:00:00.000Z",
      expiresAt: "2026-01-01T00:10:00.000Z",
    };
    const answer = {
      grants: [
        {
          clientId: "cl_x",
          clientName: "Agent",
          scopes: [],
          createdAt: "2026-01-01T00:00:00.000Z",
          refreshTokens: 1,
          agents: [{ ...oldNode("ag_root", []), approvals: [approval] }],
          agentsTruncated: false,
          approvalsTruncated: true,
        },
      ],
    };
    const fetch = (async () => Response.json(answer)) as typeof globalThis.fetch;
    const listed = await createClient({ baseURL: BASE_URL, fetch }).oauth.grants();
    if (!listed.ok) throw new Error(listed.code);
    expect(listed.value[0]?.approvalsTruncated).toBe(true);
    expect(listed.value[0]?.agents[0]?.approvals).toEqual([approval]);
  });
});
