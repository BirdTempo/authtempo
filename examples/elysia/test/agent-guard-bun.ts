// An agent token of plan 14a at an MCP route with a tools map, through Bun's own
// server (plan 14a Task 17, CR29), for test/agent-guard.test.ts. Run:
// bun test/agent-guard-bun.ts. For an agent token the guard reads the body one
// time and gives the handler `new Request(request, { body })`, so that line
// runs here on Bun with a body that came from a socket. Core runs on the memory
// adapter. The file prints one JSON line: the runtime, its version, and each
// failure.
import { createAuth, createMemoryAdapter, type MailMessage } from "@authtempo/core";
import { requireMcpAuth } from "@authtempo/verify/mcp";

/** The part of Bun's API that this file uses (the package has no Bun types). */
interface BunApi {
  version: string;
  serve(options: { port: number; hostname: string; fetch(request: Request): Promise<Response> }): {
    port: number;
    stop(force: boolean): Promise<void>;
  };
}
const bun = (globalThis as unknown as { Bun?: BunApi }).Bun;

const failures: string[] = [];
let checks = 0;
function expectThat(ok: boolean, what: string): void {
  checks++;
  if (!ok) failures.push(what);
}

async function s256(text: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
  let bin = "";
  for (const b of d) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const SCOPE = "mcp:tools";
const REDIRECT = "http://127.0.0.1:1/callback";
const form = { "content-type": "application/x-www-form-urlencoded" };
const port = Number(process.argv[2]);
const BASE = `http://127.0.0.1:${port}`;
const RESOURCE = `${BASE}/mcp`;

let server: { stop(force: boolean): Promise<void> } | null = null;
try {
  if (!bun) throw new Error("this file runs on Bun only");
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
  // The handler answers the body that it got and the grant of the caller.
  const guard = requireMcpAuth(
    auth,
    async (request, caller) =>
      Response.json({ body: await request.text(), grantId: caller.agent?.grantId ?? null }),
    { resource: RESOURCE, scopes: [SCOPE], tools: { search: { effect: "read" } } },
  );
  server = bun.serve({
    port,
    hostname: "127.0.0.1",
    fetch: (request) =>
      new URL(request.url).pathname === "/mcp" ? guard(request) : auth.handle(request),
  });
  const post = (path: string, headers: Record<string, string>, body: string) =>
    fetch(`${BASE}${path}`, { method: "POST", headers, body, redirect: "manual" });

  // The user and its session, by a magic link.
  const asked = await auth.api.requestMagicLink({ email: "ada@example.com", ip: null });
  if (!asked.ok) throw new Error(asked.code);
  const link = /token=([A-Za-z0-9_-]+)/.exec(sent.at(-1)?.text ?? "")?.[1] ?? "";
  const signed = await auth.api.verifyMagicLink({ token: link, ip: null, userAgent: null });
  if (!signed.ok || !("token" in signed.value)) throw new Error("no session");
  const cookie = `__Host-tempo_session=${signed.value.token}`;

  // A confidential client that delegates, and its user token by the code flow over the socket.
  const made = await auth.api.oauth?.clients.create({
    name: "Agent app",
    authMethod: "client_secret_basic",
    redirectUris: [REDIRECT],
    grantTypes: ["authorization_code", EXCHANGE],
  });
  if (!made?.ok || !made.value.clientSecret) throw new Error("the client create failed");
  const id = made.value.client.id;
  const basic = `Basic ${btoa(`${id}:${made.value.clientSecret}`)}`;
  const verifier = crypto.randomUUID() + crypto.randomUUID();
  const query = new URLSearchParams({
    response_type: "code",
    client_id: id,
    redirect_uri: REDIRECT,
    code_challenge: await s256(verifier),
    code_challenge_method: "S256",
    scope: SCOPE,
    resource: RESOURCE,
    state: "st",
  });
  const page = await fetch(`${BASE}/auth/oauth/authorize?${query}`, { headers: { cookie } });
  const requestId = /name="request_id" value="([^"]+)"/.exec(await page.text())?.[1] ?? "";
  const allowed = await post(
    "/auth/oauth/authorize",
    { ...form, origin: BASE, cookie },
    new URLSearchParams({ request_id: requestId, decision: "allow" }).toString(),
  );
  const code = new URL(allowed.headers.get("location") ?? "http://x.invalid/").searchParams.get(
    "code",
  );
  const token = async (body: Record<string, string>) => {
    const res = await post(
      "/auth/oauth/token",
      { ...form, authorization: basic },
      new URLSearchParams(body).toString(),
    );
    if (res.status !== 200) throw new Error(`the token route answered ${res.status}`);
    return ((await res.json()) as { access_token: string }).access_token;
  };
  const user = await token({
    grant_type: "authorization_code",
    code: code ?? "",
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

  // Two tool calls over the socket: the use check allows the first, the budget stops the second.
  const call = JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: "search", arguments: { q: "invoice" } },
  });
  const mcp = () =>
    post("/mcp", { "content-type": "application/json", authorization: `Bearer ${agent}` }, call);
  const first = await mcp();
  const got = (await first.json().catch(() => ({}))) as { body?: string; grantId?: unknown };
  expectThat(first.status === 200, `the first tool call answered ${first.status}`);
  expectThat(got.body === call, "the handler got other bytes than the client sent");
  expectThat(typeof got.grantId === "string", "the handler got no agent caller");
  const second = await mcp();
  const denied = (await second.json().catch(() => ({}))) as { reason?: string };
  expectThat(
    second.status === 403 && denied.reason === "budget_exhausted",
    `the second tool call answered ${second.status} ${denied.reason}`,
  );
} catch (e) {
  failures.push(e instanceof Error ? e.message : String(e));
} finally {
  await server?.stop(true);
}
console.log(
  JSON.stringify({ runtime: bun ? "bun" : "other", version: bun?.version, checks, failures }),
);
