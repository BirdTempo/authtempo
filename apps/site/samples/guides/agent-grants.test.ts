import type { Auth } from "@authtempo/core";
import { describe, expect, it } from "vitest";
import { API, type Harness, harness, signIn } from "../support/harness.ts";
import {
  ACCESS_TOKEN_TYPE,
  type AgentHost,
  agentTrees,
  createAgentHost,
  createAgentsAuth,
  delegate,
  EXCHANGE_GRANT,
  endAgentGrant,
  HOST_REDIRECT,
  mcpRoute,
  RESOURCE,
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
  };
}

/** One JSON-RPC tool call to the MCP route, as an agent sends it. */
const toolCall = (token: string, name: string) =>
  new Request(RESOURCE, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name } }),
  });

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
});
