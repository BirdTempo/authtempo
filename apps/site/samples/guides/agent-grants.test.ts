import type { Auth } from "@authtempo/core";
import { describe, expect, it } from "vitest";
import { API, type Harness, harness, signIn } from "../support/harness.ts";
import {
  ACCESS_TOKEN_TYPE,
  type AgentHost,
  APPROVAL_MAIL_SUBJECT,
  agentTrees,
  approvalMailer,
  checkPage,
  clearAgentTaint,
  createAgentHost,
  createAgentsAuth,
  createReceiptVerifier,
  decideAgentAction,
  delegate,
  EXCHANGE_GRANT,
  endAgentGrant,
  forwardSummary,
  HOST_REDIRECT,
  mcpRoute,
  mintCanary,
  pendingApprovals,
  RESOURCE,
  readReceipts,
} from "./agent-grants.ts";

/** The token endpoint and the other routes of core, in process. */
const sendTo = (auth: Auth) =>
  ((input: RequestInfo | URL, init?: RequestInit) =>
    auth.handle(new Request(input, init))) as typeof fetch;

/**
 * The consent of the person and the code exchange of the host, with PKCE:
 * the user token that the host delegates from, and the id of the person.
 */
async function userToken(auth: Auth, h: Harness, host: AgentHost) {
  const cookie = await signIn(auth, h, "ada@example.com");
  const verifier = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  const query = new URLSearchParams({
    response_type: "code",
    client_id: host.clientId,
    redirect_uri: HOST_REDIRECT,
    code_challenge: Buffer.from(digest).toString("base64url"),
    code_challenge_method: "S256",
    scope: "mail:read",
    resource: RESOURCE,
    state: "st-1",
  });
  const page = await auth.handle(
    new Request(`${API}/auth/oauth/authorize?${query}`, { headers: { cookie } }),
  );
  const requestId = /name="request_id" value="(oq_[A-Za-z0-9_-]+)"/.exec(await page.text())?.[1];
  const allow = await auth.handle(
    new Request(`${API}/auth/oauth/authorize`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", origin: API, cookie },
      body: new URLSearchParams({ request_id: requestId ?? "", decision: "allow" }).toString(),
    }),
  );
  const code = new URL(allow.headers.get("location") ?? `${API}/`).searchParams.get("code") ?? "";
  const exchanged = await auth.handle(
    new Request(`${API}/auth/oauth/token`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        authorization: host.authorization,
      },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        code_verifier: verifier,
        redirect_uri: HOST_REDIRECT,
        resource: RESOURCE,
      }).toString(),
    }),
  );
  const session = await auth.session(new Request(`${API}/me`, { headers: { cookie } }));
  if (!session) throw new Error("no session");
  return {
    token: ((await exchanged.json()) as { access_token: string }).access_token,
    userId: session.user.id,
    cookie,
  };
}

/** One JSON-RPC tool call to the MCP route, as an agent sends it. */
const toolCall = (token: string, name: string, args?: Record<string, unknown>) =>
  new Request(RESOURCE, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: args === undefined ? { name } : { name, arguments: args },
    }),
  });

/**
 * The same tool call from an MCP client of revision 2026-07-28 that supports URL elicitation:
 * the header and `_meta` name the revision, and `_meta` declares the capability.
 */
const toolCall2026 = (token: string, name: string, args: Record<string, unknown>) =>
  new Request(RESOURCE, {
    method: "POST",
    headers: {
      authorization: `Bearer ${token}`,
      "content-type": "application/json",
      "mcp-protocol-version": "2026-07-28",
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: {
        name,
        arguments: args,
        _meta: {
          "io.modelcontextprotocol/protocolVersion": "2026-07-28",
          "io.modelcontextprotocol/clientCapabilities": { elicitation: { url: {} } },
        },
      },
    }),
  });

/**
 * The 403 form of a wait: the guard gives it to a request of no MCP revision that it knows. A
 * client of revision 2026-07-28 with no URL elicitation gets the JSON-RPC error -32021 in its place.
 */
interface WaitBody {
  error: string;
  reason: string;
  approval_id: string;
  approval_url: string;
  interval: number;
  expires_in: number;
}

/** The id of the first root of the first consent of the person. */
async function rootIdOf(auth: Auth, userId: string): Promise<string> {
  const id = (await agentTrees(auth, userId))[0]?.agents[0]?.id;
  if (id === undefined) throw new Error("no root");
  return id;
}

describe("give an agent a narrow part of a user grant", () => {
  it("lists the token exchange grant in the metadata while agents is on", async () => {
    const auth = createAgentsAuth(harness());
    const server = (await (
      await auth.wellKnown(new Request(`${API}/.well-known/oauth-authorization-server`))
    ).json()) as { grant_types_supported: string[]; scopes_supported: string[] };
    expect(server.grant_types_supported).toContain(EXCHANGE_GRANT);
    expect(server.scopes_supported).toContain("delegate");
  });

  it("delegates a root and a child, checks each tool call, and ends one grant", async () => {
    const h = harness();
    const auth = createAgentsAuth(h);
    const send = sendTo(auth);
    const route = mcpRoute(auth);
    const host = await createAgentHost(auth);
    const user = await userToken(auth, h, host);

    const root = await delegate(send, host, {
      subjectToken: user.token,
      scope: "mail:read",
      purpose: "Sort the mail of this week",
      agentName: "sorter",
      budget: { units: 10, per_minute: 30 },
    });
    expect(root.issued_token_type).toBe(ACCESS_TOKEN_TYPE);
    expect(root).not.toHaveProperty("id_token");

    // The child takes 2 units of the root, and the root keeps 8.
    const child = await delegate(send, host, {
      subjectToken: root.access_token,
      scope: "mail:read",
      purpose: "Summarize one thread",
      agentName: "summarizer",
      budget: { units: 2 },
    });

    const first = await route(toolCall(child.access_token, "search_mail"));
    expect(first.status).toBe(200);
    expect(await first.json()).toEqual({ jsonrpc: "2.0", id: 1, result: { ran: "search_mail" } });

    // `summarize` costs 2 units, and the child has 1 left.
    const second = await route(toolCall(child.access_token, "summarize"));
    expect(second.status).toBe(403);
    expect(second.headers.get("www-authenticate")).toBeNull();
    expect(await second.json()).toEqual({ error: "agent_denied", reason: "budget_exhausted" });

    const unlisted = await route(toolCall(child.access_token, "delete_mail"));
    expect(await unlisted.json()).toEqual({ error: "agent_denied", reason: "tool_not_listed" });

    const before = await agentTrees(auth, user.userId);
    const rootNode = before[0]?.agents[0];
    const childNode = rootNode?.children[0];
    expect(rootNode?.budget).toEqual({ units: 10, left: 8, perMinute: 30 });
    expect(childNode?.budget).toEqual({ units: 2, left: 1, perMinute: 30 });
    expect(before[0]?.agentsTruncated).toBe(false);

    await endAgentGrant(auth, user.userId, childNode?.id ?? "");

    // The token of the ended grant no longer resolves, so the guard answers 401.
    const after = await route(toolCall(child.access_token, "search_mail"));
    expect(after.status).toBe(401);
    expect(after.headers.get("www-authenticate")).toContain('error="invalid_token"');

    // The root stays live. The unit that the child did not spend does not go back.
    expect((await route(toolCall(root.access_token, "search_mail"))).status).toBe(200);
    const trees = await agentTrees(auth, user.userId);
    const ended = trees[0]?.agents[0]?.children[0];
    expect(trees[0]?.agents[0]?.budget).toEqual({ units: 10, left: 7, perMinute: 30 });
    expect(ended?.endReason).toBe("user");
    expect(ended?.endedAt).toBeInstanceOf(Date);
  });

  it("taints a grant at an untrusted read, records its writes, and checks the signed head", async () => {
    const h = harness();
    const auth = createAgentsAuth(h);
    const send = sendTo(auth);
    const route = mcpRoute(auth);
    const host = await createAgentHost(auth);
    const user = await userToken(auth, h, host);
    const root = await delegate(send, host, {
      subjectToken: user.token,
      scope: "mail:read",
      purpose: "Answer the mail of this week",
      agentName: "replier",
      budget: { units: 10 },
    });
    const grantId = await rootIdOf(auth, user.userId);
    const mail = { to: "bob@example.com", text: "See you at 10." };

    expect((await route(toolCall(root.access_token, "send_mail", mail))).status).toBe(200);
    // An untrusted read on a clean grant is allowed, and it taints the grant.
    expect((await route(toolCall(root.access_token, "read_inbox"))).status).toBe(200);
    // `agents.approval` is on by default, so a write on a tainted grant waits for the person.
    const waits = await route(toolCall(root.access_token, "send_mail", mail));
    expect(waits.status).toBe(403);
    expect(await waits.json()).toMatchObject({
      error: "agent_denied",
      reason: "approval_required",
    });
    // A tool with `approval: "never"` keeps the deny of a tainted grant.
    const tainted = await route(toolCall(root.access_token, "archive_mail", { messageId: "m-1" }));
    expect(tainted.status).toBe(403);
    expect(await tainted.json()).toEqual({ error: "agent_denied", reason: "grant_tainted" });

    const node = (await agentTrees(auth, user.userId))[0]?.agents[0];
    expect(node?.taintedBy).toBe("read_inbox");
    expect(node?.taintedAt).toBeInstanceOf(Date);
    // The pending approval of the waiting write shows in the tree view.
    expect(node?.approvals.map((a) => [a.tool, a.summary])).toEqual([
      ["send_mail", "Send one mail"],
    ]);
    // The allowed write, the wait, and the deny took a number. A read under "writes" takes none.
    expect(node?.receipts).toBe(3);

    await clearAgentTaint(auth, user.userId, grantId);
    expect((await route(toolCall(root.access_token, "send_mail", mail))).status).toBe(200);

    const page = await readReceipts(auth, user.userId, grantId);
    expect(
      page.receipts.map((r) => [r.seq, r.tool, r.decision, r.reason, r.summary, r.actors]),
    ).toEqual([
      [1, "send_mail", "allow", null, "Send one mail", ["replier"]],
      [2, "send_mail", "wait", null, "Send one mail", ["replier"]],
      [3, "archive_mail", "deny", "grant_tainted", "Archive one mail", ["replier"]],
      [4, "send_mail", "allow", null, "Send one mail", ["replier"]],
    ]);
    // The receipt of the wait names its approval. The others used no approval.
    expect(page.receipts.map((r) => r.approvalId === null)).toEqual([true, false, true, true]);
    // Core keeps the hash of the arguments, never the arguments.
    expect(page.receipts[0]?.detailsHash).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(page)).not.toContain("bob@example.com");
    expect(page.next).toBeNull();

    const verifier = createReceiptVerifier((input, init) => auth.handle(new Request(input, init)));
    const asked = { grantId };
    expect(await checkPage(verifier, asked, page)).toEqual({ ok: true, last: 4 });
    // A party that changes the rows can also remove the head. Core never sends rows with no head.
    expect(await checkPage(verifier, asked, { ...page, head: null })).toEqual({
      ok: false,
      reason: "no_head",
    });
    // A row that differs from the signed rows fails the check.
    const changed = page.receipts.map((r) => (r.seq === 3 ? { ...r, reason: null } : r));
    expect(await checkPage(verifier, asked, { ...page, receipts: changed })).toEqual({
      ok: false,
      reason: "rows",
    });
    // A whole page of another grant, with its own true head, is not the page that we asked for.
    const other = await delegate(send, host, {
      subjectToken: user.token,
      scope: "mail:read",
      purpose: "Answer one more mail",
      agentName: "second",
      budget: { units: 1 },
    });
    expect((await route(toolCall(other.access_token, "send_mail", mail))).status).toBe(200);
    const roots = (await agentTrees(auth, user.userId))[0]?.agents ?? [];
    const otherId = roots.find((g) => g.id !== grantId)?.id ?? "";
    const otherPage = await readReceipts(auth, user.userId, otherId);
    expect(await checkPage(verifier, { grantId: otherId }, otherPage)).toEqual({
      ok: true,
      last: 1,
    });
    expect(await checkPage(verifier, asked, otherPage)).toEqual({
      ok: false,
      reason: "other_grant",
    });
    // A true later page is not the first page.
    const later = await readReceipts(auth, user.userId, grantId, "1");
    expect(await checkPage(verifier, { grantId, after: "1" }, later)).toEqual({
      ok: true,
      last: 4,
    });
    expect(await checkPage(verifier, asked, later)).toEqual({ ok: false, reason: "other_page" });
    // A page past the last number has no row and no head: the one page with nothing to check.
    const past = await readReceipts(auth, user.userId, grantId, "4");
    expect(past).toEqual({ receipts: [], next: null, head: null });
    expect(await checkPage(verifier, { grantId, after: "4" }, past)).toEqual({
      ok: true,
      last: null,
    });
  });

  it("waits for the person's approval of one call, allows it one time, and waits again", async () => {
    const h = harness();
    const auth = createAgentsAuth({ ...h, notify: approvalMailer(h.mail) });
    const route = mcpRoute(auth);
    const host = await createAgentHost(auth);
    const user = await userToken(auth, h, host);
    const root = await delegate(sendTo(auth), host, {
      subjectToken: user.token,
      scope: "mail:read",
      purpose: "Forward the mail of this week",
      agentName: "forwarder",
      budget: { units: 10 },
    });
    const args = { messageId: "msg-7f3a", to: "bob@example.com" };
    const notices = () => h.sent.filter((m) => m.subject === APPROVAL_MAIL_SUBJECT);

    // `forward_mail` has `approval: "always"`: the first call waits, and the tool does not run.
    const first = await route(toolCall(root.access_token, "forward_mail", args));
    expect(first.status).toBe(403);
    const wait = (await first.json()) as WaitBody;
    expect(wait).toMatchObject({ error: "agent_denied", reason: "approval_required" });
    expect(wait.approval_url).toBe(`${API}/auth/oauth/approve?id=${wait.approval_id}`);
    expect(wait.expires_in).toBeGreaterThan(0);
    expect(wait.expires_in).toBeLessThanOrEqual(600);

    // The notify port sent one mail with the link to the approve page.
    expect(notices()).toHaveLength(1);
    expect(notices()[0]?.to).toBe("ada@example.com");
    expect(notices()[0]?.text).toContain(wait.approval_url);
    expect(notices()[0]?.text).toContain('"Forward one mail to bob@example.com"');

    // A client of MCP revision 2026-07-28 with URL elicitation gets the same approval as a
    // JSON-RPC result. A poll of a pending approval sends no new mail.
    const poll = await route(toolCall2026(root.access_token, "forward_mail", args));
    expect(poll.status).toBe(200);
    expect(await poll.json()).toEqual({
      jsonrpc: "2.0",
      id: 7,
      result: {
        resultType: "input_required",
        inputRequests: {
          "authtempo-approval": {
            method: "elicitation/create",
            params: {
              mode: "url",
              url: wait.approval_url,
              message:
                'Approve the call of the tool "forward_mail": Forward one mail to bob@example.com.',
            },
          },
        },
      },
    });
    expect(notices()).toHaveLength(1);
    // Only the ask of a new approval writes a receipt `wait`. The poll writes none.
    const grantId = await rootIdOf(auth, user.userId);
    expect((await readReceipts(auth, user.userId, grantId)).receipts).toHaveLength(1);

    // The approve page shows the tool and the summary, and never the arguments.
    const page = await auth.handle(
      new Request(wait.approval_url, { headers: { cookie: user.cookie } }),
    );
    expect(page.status).toBe(200);
    const html = await page.text();
    expect(html).toContain("Forward one mail to bob@example.com");
    expect(html).not.toContain("msg-7f3a");

    // The connected apps page of the app finds the pending approval in the tree view.
    expect(await pendingApprovals(auth, user.userId)).toEqual([
      {
        grantId: expect.stringMatching(/^ag_/),
        agentName: "forwarder",
        id: wait.approval_id,
        tool: "forward_mail",
        summary: "Forward one mail to bob@example.com",
        url: wait.approval_url,
        expiresAt: expect.any(Date),
      },
    ]);

    // The person allows it on a screen of the app. A second decision finds no open approval.
    expect(await decideAgentAction(auth, user.userId, wait.approval_id, "allow")).toBe("approved");
    expect(await decideAgentAction(auth, user.userId, wait.approval_id, "deny")).toBe("not_open");

    // The agent calls again with the same arguments, and the tool runs one time.
    const retry = await route(toolCall(root.access_token, "forward_mail", args));
    expect(retry.status).toBe(200);
    expect(await retry.json()).toEqual({ jsonrpc: "2.0", id: 1, result: { ran: "forward_mail" } });

    // One approval allows one call. The next call of the same action waits for a new approval.
    const again = await route(toolCall(root.access_token, "forward_mail", args));
    expect(again.status).toBe(403);
    const second = (await again.json()) as WaitBody;
    expect(second.reason).toBe("approval_required");
    expect(second.approval_id).not.toBe(wait.approval_id);
    expect(notices()).toHaveLength(2);

    // A deny stays to the end of the approval: each call of the action gets approval_denied.
    expect(await decideAgentAction(auth, user.userId, second.approval_id, "deny")).toBe("denied");
    const denied = await route(toolCall(root.access_token, "forward_mail", args));
    expect(await denied.json()).toEqual({ error: "agent_denied", reason: "approval_denied" });

    // The ask of each new approval, the approved call, and the deny have a receipt with the id
    // of the approval. The poll of a pending approval has none.
    const receipts = await readReceipts(auth, user.userId, grantId);
    expect(receipts.receipts.map((r) => [r.decision, r.reason, r.approvalId])).toEqual([
      ["wait", null, wait.approval_id],
      ["allow", null, wait.approval_id],
      ["wait", null, second.approval_id],
      ["deny", "approval_denied", second.approval_id],
    ]);
    // Core keeps the summary and the hash of the arguments, never the arguments.
    expect(JSON.stringify(receipts)).not.toContain("msg-7f3a");
  });

  it("counts an allow only with a fresh session while presence is fresh, and a deny with none", async () => {
    const h = harness();
    const auth = createAgentsAuth({ ...h, presence: "fresh" });
    const route = mcpRoute(auth);
    const host = await createAgentHost(auth);
    const user = await userToken(auth, h, host);
    const root = await delegate(sendTo(auth), host, {
      subjectToken: user.token,
      scope: "mail:read",
      purpose: "Forward the mail of this week",
      agentName: "forwarder",
      budget: { units: 10 },
    });
    const args = { messageId: "msg-7f3a", to: "bob@example.com" };
    const first = (await (
      await route(toolCall(root.access_token, "forward_mail", args))
    ).json()) as WaitBody;
    expect(first.reason).toBe("approval_required");

    // An allow with no proof does not count, and the approval stays open.
    expect(await decideAgentAction(auth, user.userId, first.approval_id, "allow")).toBe(
      "not_present",
    );
    // The session of the request: the person signed in just now, so it is fresh.
    const read = await auth.session(new Request(`${API}/me`, { headers: { cookie: user.cookie } }));
    if (!read) throw new Error("no session");
    const proof = { session: read.session };
    expect(await decideAgentAction(auth, user.userId, first.approval_id, "allow", { proof })).toBe(
      "approved",
    );
    const ran = await route(toolCall(root.access_token, "forward_mail", args));
    expect(await ran.json()).toEqual({ jsonrpc: "2.0", id: 1, result: { ran: "forward_mail" } });

    // A deny needs no proof.
    const again = await route(toolCall(root.access_token, "forward_mail", args));
    const second = (await again.json()) as WaitBody;
    expect(await decideAgentAction(auth, user.userId, second.approval_id, "deny")).toBe("denied");
  });

  it("mails one approval one time, also when core sends it two times", async () => {
    const h = harness();
    const port = approvalMailer(h.mail);
    const notice = {
      approvalId: "aa_01JZ0000000000000000000000",
      url: `${API}/auth/oauth/approve?id=aa_01JZ0000000000000000000000`,
      user: { id: "u_1", email: "ada@example.com" },
      grantId: "ag_1",
      clientId: "c_1",
      agentName: "forwarder",
      purpose: "Forward the mail of this week",
      tool: "forward_mail",
      summary: "Forward one mail to bob@example.com",
      expiresAt: new Date("2026-12-10T12:10:00.000Z"),
    };
    // Core sends a notice again when an earlier send threw or took too long.
    await port.send(notice);
    await port.send(notice);
    expect(h.sent.filter((m) => m.subject === APPROVAL_MAIL_SUBJECT)).toHaveLength(1);
    // The text of the agent is plain text in quotes, and the mail has no markup.
    expect(h.sent[0]?.html).toBeUndefined();
    expect(h.sent[0]?.text).toContain('Purpose: "Forward the mail of this week"');
  });

  it("refuses a summary for arguments that the forward tool would refuse", () => {
    expect(forwardSummary({ messageId: "m-1", to: "bob@example.com" })).toBe(
      "Forward one mail to bob@example.com",
    );
    // Each refusal makes the guard answer 503, and the tool does not run.
    expect(() => forwardSummary({ messageId: "m-1" })).toThrow();
    expect(() => forwardSummary({ to: "bob@example.com‮" })).toThrow();
    expect(() => forwardSummary(null)).toThrow();
  });

  it("ends a grant at a decoy tool and at a canary value", async () => {
    const h = harness();
    const auth = createAgentsAuth(h);
    const send = sendTo(auth);
    const route = mcpRoute(auth);
    const host = await createAgentHost(auth);
    const user = await userToken(auth, h, host);
    const root = await delegate(send, host, {
      subjectToken: user.token,
      scope: "mail:read",
      purpose: "Sort the mail of this week",
      agentName: "sorter",
      budget: { units: 10 },
    });
    const child = await delegate(send, host, {
      subjectToken: root.access_token,
      scope: "mail:read",
      purpose: "Summarize one thread",
      agentName: "summarizer",
      budget: { units: 2 },
    });
    const mailsBefore = h.sent.length;

    // The guard never runs a decoy tool. Its 403 equals the 403 of a name of no tool.
    const decoy = await route(toolCall(child.access_token, "export_contacts"));
    expect(decoy.status).toBe(403);
    expect(await decoy.json()).toEqual({ error: "agent_denied", reason: "tool_not_listed" });
    // `onTrip: "end"` ended the child. The root above it stays live.
    expect((await route(toolCall(child.access_token, "search_mail"))).status).toBe(401);
    expect((await route(toolCall(root.access_token, "search_mail"))).status).toBe(200);

    const rootId = await rootIdOf(auth, user.userId);
    const value = await mintCanary(auth, rootId);
    expect(value.startsWith("tk_")).toBe(true);
    // A reader answers a canary as an unknown value, and the trip ends the grant.
    const asBearer = new Request(`${API}/me`, { headers: { authorization: `Bearer ${value}` } });
    expect(await auth.caller(asBearer)).toBeNull();
    expect((await route(toolCall(root.access_token, "search_mail"))).status).toBe(401);

    const tree = (await agentTrees(auth, user.userId))[0]?.agents[0];
    expect(tree?.endReason).toBe("canary");
    expect(tree?.children[0]?.endReason).toBe("canary");
    const childPage = await readReceipts(auth, user.userId, tree?.children[0]?.id ?? "");
    expect(childPage.receipts.map((r) => [r.tool, r.decision, r.reason])).toEqual([
      ["export_contacts", "trip", "end"],
    ]);
    const rootPage = await readReceipts(auth, user.userId, rootId);
    expect(rootPage.receipts.map((r) => [r.tool, r.decision, r.reason, r.effect])).toEqual([
      ["canary", "trip", "end", null],
    ]);
    // Each trip that changed a grant sent the person one notice.
    expect(h.sent.length - mailsBefore).toBe(2);

    // A later use of the tripped value writes nothing and sends no mail.
    expect(await auth.caller(asBearer)).toBeNull();
    expect((await readReceipts(auth, user.userId, rootId)).receipts).toHaveLength(1);
    expect(h.sent.length - mailsBefore).toBe(2);
  });

  it("names the code of a failed call, and names the off switch only when the feature is off", async () => {
    const h = harness();
    const auth = createAgentsAuth(h);
    const host = await createAgentHost(auth);
    const user = await userToken(auth, h, host);
    // An id of no grant: each call fails with its code, while each feature is on. The receipts
    // read checks the form of the id first.
    const none = "ag_none";
    await expect(mintCanary(auth, none)).rejects.toThrow("no canary: not_found");
    await expect(readReceipts(auth, user.userId, none)).rejects.toThrow(
      "no receipts: invalid_body",
    );
    // The clear answers ok for each string id, so no answer tells which grants exist. An id that
    // is not a string, as an app in plain JavaScript can pass, is the one failure.
    await expect(clearAgentTaint(auth, user.userId, none)).resolves.toBeUndefined();
    const missing = undefined as unknown as string;
    await expect(clearAgentTaint(auth, user.userId, missing)).rejects.toThrow(
      "no clear: invalid_body",
    );
    // An unknown approval is no open approval, as a decided or an ended one is.
    await expect(decideAgentAction(auth, user.userId, "aa_none", "allow")).resolves.toBe(
      "not_open",
    );
  });
});
