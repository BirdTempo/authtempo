import { createAuth, createMemoryAdapter, type MailMessage } from "@authtempo/core";
import { createVerifier } from "@authtempo/verify";
import { type McpSource, requireMcpAuth } from "@authtempo/verify/mcp";
import { describe, expect, it } from "vitest";

// An agent token of plan 14a through `requireMcpAuth` with a `tools` map, on
// workerd (CR29 of plan 14a Task 17). For an agent token the guard reads the
// body one time and gives the handler `new Request(request, { body })`. Before
// this file only Node ran that line. Core runs on the memory adapter here: the
// line under test is the guard's, not the store's.

const BASE = "https://agents.example.test";
const RESOURCE = `${BASE}/mcp`;
const REDIRECT = "https://agent-app.example.com/callback";
const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const SCOPE = "mcp:tools";
const form = { "content-type": "application/x-www-form-urlencoded" };

async function s256(text: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
  let bin = "";
  for (const b of d) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Core, a person signed in, a confidential client C, a resource server I, and an agent token of 1 unit. */
async function agentWorld() {
  const sent: MailMessage[] = [];
  const auth = createAuth({
    baseURL: BASE,
    secret: "0123456789abcdef".repeat(2),
    trustedOrigins: [BASE],
    storage: createMemoryAdapter(),
    mail: { send: async (m) => void sent.push(m) },
    jwtMint: {},
    oauth: {
      resources: [RESOURCE],
      scopes: { [SCOPE]: "Use the tools" },
      registration: { cimd: false, dynamic: false },
    },
  });
  const asked = await auth.api.requestMagicLink({ email: "grace@example.com", ip: null });
  if (!asked.ok) throw new Error(asked.code);
  const link = /token=([A-Za-z0-9_-]+)/.exec(sent.at(-1)?.text ?? "")?.[1] ?? "";
  const signed = await auth.api.verifyMagicLink({ token: link, ip: null, userAgent: null });
  if (!signed.ok || !("token" in signed.value)) throw new Error("no session");
  const cookie = `__Host-tempo_session=${signed.value.token}`;
  const clients = auth.api.oauth?.clients;
  if (!clients) throw new Error("oauth is off");
  const basic = async (input: Parameters<typeof clients.create>[0]) => {
    const made = await clients.create(input);
    if (!made.ok || !made.value.clientSecret) throw new Error("client create");
    const { id } = made.value.client;
    const secret = made.value.clientSecret;
    return { id, secret, header: `Basic ${btoa(`${id}:${secret}`)}` };
  };
  const c = await basic({
    name: "Agent app",
    authMethod: "client_secret_basic",
    redirectUris: [REDIRECT],
    grantTypes: ["authorization_code", EXCHANGE],
  });
  const rs = await basic({
    name: "Tool server",
    authMethod: "client_secret_basic",
    grantTypes: ["client_credentials"],
    credentialsScopes: [SCOPE],
    introspect: true,
  });
  const verifier = crypto.randomUUID() + crypto.randomUUID();
  const query = new URLSearchParams({
    response_type: "code",
    client_id: c.id,
    redirect_uri: REDIRECT,
    code_challenge: await s256(verifier),
    code_challenge_method: "S256",
    scope: SCOPE,
    resource: RESOURCE,
    state: "st",
  });
  const page = await auth.handle(
    new Request(`${BASE}/auth/oauth/authorize?${query}`, { headers: { cookie } }),
  );
  const id = /name="request_id" value="([^"]+)"/.exec(await page.text())?.[1] ?? "";
  const allowed = await auth.handle(
    new Request(`${BASE}/auth/oauth/authorize`, {
      method: "POST",
      headers: { ...form, origin: BASE, cookie },
      body: new URLSearchParams({ request_id: id, decision: "allow" }).toString(),
    }),
  );
  const code = new URL(allowed.headers.get("location") ?? "").searchParams.get("code") ?? "";
  const token = async (body: Record<string, string>) => {
    const res = await auth.handle(
      new Request(`${BASE}/auth/oauth/token`, {
        method: "POST",
        headers: { ...form, authorization: c.header },
        body: new URLSearchParams(body).toString(),
      }),
    );
    expect(res.status).toBe(200);
    return ((await res.json()) as { access_token: string }).access_token;
  };
  const user = await token({
    grant_type: "authorization_code",
    code,
    code_verifier: verifier,
    redirect_uri: REDIRECT,
    resource: RESOURCE,
  });
  const agent = await token({
    grant_type: EXCHANGE,
    subject_token: user,
    subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
    scope: SCOPE,
    purpose: "search the inbox",
    agent_name: "searcher",
    budget: JSON.stringify({ units: 1 }),
  });
  return { auth, rs, agent };
}

const CALL = JSON.stringify({
  jsonrpc: "2.0",
  id: 1,
  method: "tools/call",
  params: { name: "search", arguments: { q: "invoice" } },
});

/** One tools/call of search to `guard` with the bearer `token`, as a stream body. */
const search = (guard: (r: Request) => Promise<Response>, token: string) =>
  guard(
    new Request(RESOURCE, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
      body: new Blob([CALL]).stream(),
    }),
  );

describe("an agent token at an MCP route with a tools map, on workerd (plan 14a Task 17, CR29)", () => {
  it("runs on workerd", () => {
    expect(navigator.userAgent).toBe("Cloudflare-Workers");
  });

  it.each(["core", "verifier"] as const)(
    "the %s source: the guard asks the use check, the handler reads the same bytes, and the second call meets the budget",
    async (name) => {
      const { auth, rs, agent } = await agentWorld();
      const source: McpSource =
        name === "core"
          ? auth
          : createVerifier({
              issuer: `${BASE}/auth`,
              resources: [RESOURCE],
              accept: ["oauth"],
              fetch: (input, init) => auth.handle(new Request(input, init)),
              agentUse: { clientId: rs.id, clientSecret: rs.secret },
            });
      const guard = requireMcpAuth(
        source,
        async (request, caller) =>
          Response.json({ body: await request.text(), grantId: caller.agent?.grantId ?? null }),
        { resource: RESOURCE, scopes: [SCOPE], tools: { search: { effect: "read" } } },
      );
      const first = await search(guard, agent);
      expect(first.status).toBe(200);
      const got = (await first.json()) as { body: string; grantId: string | null };
      expect(got.body).toBe(CALL);
      expect(got.grantId).toMatch(/^ag_/);
      const second = await search(guard, agent);
      expect(second.status).toBe(403);
      expect(await second.json()).toEqual({ error: "agent_denied", reason: "budget_exhausted" });
    },
  );
});
