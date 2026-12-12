import { applyD1Migrations, env } from "cloudflare:test";
import type { MailMessage } from "@authtempo/core";
import { type McpTool, requireMcpAuth } from "@authtempo/verify/mcp";
// The seam rule (packages/mcp/test/sdk-seam.test.ts) holds for the files under src: there only
// src/mcp.ts imports the SDK. This test imports it to run a real SDK tool behind the guard.
import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { MCP_SCOPE } from "../src/auth.js";
import * as entry from "../src/index.js";
import worker, { createApp, createWorker, mailFor } from "../src/index.js";

/** The fixed line of mailFor on a BASE_URL that is not local: no user data, the action, and the docs URL. */
const NO_MAIL_LINE =
  "my-app: no mail transport: replace the body of send in mailFor of src/index.ts with a call to your mail provider (https://authtempo.com/docs/guides/mail-transport/)";
/** The start of the console line of a mail on a local run (LOCAL_MAIL_LINE of the CLI). */
const LOCAL_MAIL = "my-app: LOCAL DEV MAIL, NOT FOR A DEPLOY:";

it("exports a function or a handler object only, as workerd needs of the main module", () => {
  // workerd reads each named export of the main module as an entrypoint: a string
  // export stops the start with "Incorrect type for map entry" (wrangler 4.148.0).
  for (const [name, value] of Object.entries(entry))
    expect(typeof value === "function" || (typeof value === "object" && value !== null), name).toBe(
      true,
    );
});

// The values of wrangler.jsonc and vitest.config.ts, written out here, so a
// change on either side fails a test.
const BASE = "https://example.test";
const RESOURCE = `${BASE}/mcp`;
const METADATA = `${BASE}/.well-known/oauth-protected-resource/mcp`;
/** The client metadata document that the outbound service of vitest.config.ts serves. */
const CLIENT_ID = "https://agent.example.com/client.json";
const REDIRECT = "http://127.0.0.1:33418/callback";

// The migrations of @authtempo/adapter-d1 on the local D1 database, as
// `wrangler d1 migrations apply` writes them on a real one.
beforeAll(async () => {
  await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
});

/** The app with a mail port that keeps the mails. */
function start() {
  const sent: MailMessage[] = [];
  const app = createApp(env, {
    mail: {
      async send(m) {
        sent.push(m);
      },
    },
  });
  return { app, sent };
}

type App = ReturnType<typeof start>["app"];

const post = (path: string, headers: Record<string, string>, body: string) =>
  new Request(`${BASE}${path}`, { method: "POST", headers, body });

/** A person signed in by magic link: the session cookie and the user id. */
async function signIn(app: App, sent: MailMessage[]) {
  const json = { "content-type": "application/json" };
  const ask = await app.fetch(
    post("/auth/magic-link/request", json, JSON.stringify({ email: "ada@example.com" })),
  );
  expect(await ask.json()).toEqual({ sent: true });
  const link = /https:\/\/\S+/.exec(sent.at(-1)?.text ?? "")?.[0] ?? "";
  const token = new URL(link).searchParams.get("token") ?? "";
  const verify = await app.fetch(post("/auth/magic-link/verify", json, JSON.stringify({ token })));
  expect(verify.status).toBe(200);
  const cookie = (verify.headers.get("set-cookie") ?? "").split(";")[0] ?? "";
  const { user } = (await verify.json()) as { user: { id: string } };
  return { cookie, userId: user.id };
}

async function s256(text: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
  let bin = "";
  for (const b of d) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * An access token through the real flow of an MCP client with a metadata
 * document. The flow is the authorize request with PKCE S256, the consent,
 * and the code exchange. Core fetches the document through the guarded fetch.
 */
async function accessToken(app: App, cookie: string, scope: string): Promise<string> {
  const verifier = crypto.randomUUID() + crypto.randomUUID();
  const query = new URLSearchParams({
    response_type: "code",
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT,
    code_challenge: await s256(verifier),
    code_challenge_method: "S256",
    scope,
    resource: RESOURCE,
    state: "st",
  });
  const page = await app.fetch(
    new Request(`${BASE}/auth/oauth/authorize?${query}`, { headers: { cookie } }),
  );
  expect(page.status).toBe(200);
  const html = await page.text();
  expect(html).toContain("Agent");
  const id = /name="request_id" value="([^"]+)"/.exec(html)?.[1] ?? "";
  const form = { "content-type": "application/x-www-form-urlencoded" };
  const allowed = await app.fetch(
    post(
      "/auth/oauth/authorize",
      { ...form, origin: BASE, cookie },
      new URLSearchParams({ request_id: id, decision: "allow" }).toString(),
    ),
  );
  const location = new URL(allowed.headers.get("location") ?? "");
  expect(`${location.origin}${location.pathname}`).toBe(REDIRECT);
  expect(location.searchParams.get("state")).toBe("st");
  const tokens = await app.fetch(
    post(
      "/auth/oauth/token",
      form,
      new URLSearchParams({
        grant_type: "authorization_code",
        code: location.searchParams.get("code") ?? "",
        code_verifier: verifier,
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT,
        resource: RESOURCE,
      }).toString(),
    ),
  );
  expect(tokens.status).toBe(200);
  return ((await tokens.json()) as { access_token: string }).access_token;
}

/** One JSON-RPC message to the MCP route, with a bearer when one is given. */
function mcp(app: App, body: unknown, bearer?: string) {
  return app.fetch(
    new Request(RESOURCE, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        "mcp-protocol-version": "2025-06-18",
        ...(bearer === undefined ? {} : { authorization: `Bearer ${bearer}` }),
      },
      body: JSON.stringify(body),
    }),
  );
}

/** The JSON-RPC message of an answer: a 2025-era answer comes as one server-sent event. */
async function message(res: Response): Promise<unknown> {
  const text = await res.text();
  const data = text.split("\n").find((line) => line.startsWith("data: "));
  return JSON.parse(data === undefined ? text : data.slice("data: ".length));
}

const WHOAMI = {
  jsonrpc: "2.0",
  id: 1,
  method: "tools/call",
  params: { name: "whoami", arguments: {} },
};

describe("the MCP server example (plan 11e)", () => {
  it("signs a client in by its metadata document, and answers whoami with the caller", async () => {
    const { app, sent } = start();
    const { cookie, userId } = await signIn(app, sent);
    const token = await accessToken(app, cookie, "mcp:tools");
    const res = await mcp(app, WHOAMI, token);
    expect(res.status).toBe(200);
    const answer = (await message(res)) as {
      id: number;
      result: { structuredContent: unknown; isError?: boolean };
    };
    expect(answer.id).toBe(1);
    expect(answer.result.isError ?? false).toBe(false);
    expect(answer.result.structuredContent).toEqual({
      userId,
      clientId: CLIENT_ID,
      scopes: ["mcp:tools"],
    });
  });

  it("answers 401 with resource_metadata to a request with no token", async () => {
    const { app } = start();
    const res = await mcp(app, WHOAMI);
    expect(res.status).toBe(401);
    expect(res.headers.get("www-authenticate")).toBe(
      `Bearer resource_metadata="${METADATA}", scope="mcp:tools"`,
    );
    const doc = await app.fetch(new Request(METADATA));
    expect(doc.status).toBe(200);
    expect(await doc.json()).toMatchObject({
      resource: RESOURCE,
      scopes_supported: expect.arrayContaining(["mcp:tools"]),
    });
  });

  it("answers 403 with scope mcp:tools to a token with openid only", async () => {
    const { app, sent } = start();
    const { cookie } = await signIn(app, sent);
    const token = await accessToken(app, cookie, "openid");
    const res = await mcp(app, WHOAMI, token);
    expect(res.status).toBe(403);
    expect(res.headers.get("www-authenticate")).toBe(
      `Bearer error="insufficient_scope", scope="mcp:tools", resource_metadata="${METADATA}"`,
    );
  });

  it("has no dynamic registration: POST /auth/oauth/register answers not_found", async () => {
    const { app } = start();
    // With registration.dynamic false, core mounts no register route (src/http/routes/oauth.ts),
    // so its router answers 404 not_found, and the metadata names no registration_endpoint.
    const res = await app.fetch(
      post(
        "/auth/oauth/register",
        { "content-type": "application/json" },
        JSON.stringify({ client_name: "Agent", redirect_uris: [REDIRECT] }),
      ),
    );
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: "not_found" });
    const meta = await app.fetch(new Request(`${BASE}/.well-known/oauth-authorization-server`));
    expect(meta.status).toBe(200);
    expect(await meta.json()).not.toHaveProperty("registration_endpoint");
  });
});

/** The console lines of one call, by stream. Each argument of console.log or console.error, joined. */
async function consoleOf<T>(run: () => Promise<T>) {
  const log = vi.spyOn(console, "log").mockImplementation(() => {});
  const error = vi.spyOn(console, "error").mockImplementation(() => {});
  try {
    const result = await run();
    const lines = (spy: typeof log) => spy.mock.calls.map((c) => c.map(String).join(" "));
    return { result, logged: lines(log), errors: lines(error) };
  } finally {
    log.mockRestore();
    error.mockRestore();
  }
}

// Ruling T11 of the tutorials plan: mail.send of the scaffold. A sign-in link is a
// credential, so it goes to the console on a local BASE_URL only. A sign-in here is
// the person's sign-in at the auth app of this server: an MCP client sends the person
// there, and GET /auth/session then answers the user.
describe("the mail transport of the scaffold", () => {
  const LOCAL = "http://localhost:8787";
  // An address of each row: the D1 limiter counts the requests of each address
  // for the whole file, and the rows below sign ada@example.com in.
  const ask = (origin: string, email: string, headers: Record<string, string> = {}) =>
    new Request(`${origin}/auth/magic-link/request`, {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify({ email }),
    });

  /** The host of a deployed Worker: Cloudflare puts it in the request URL. */
  const DEPLOYED = "https://my-app.example.workers.dev";
  /** A new Worker of the default form, so no app of another row is in its cache. */
  const fresh = () => createWorker((e, servedLocally) => mailFor(e.BASE_URL, servedLocally));
  const noLink = (lines: string[], email: string) =>
    expect(lines.join("\n")).not.toMatch(new RegExp(`magic-link/verify|${email}`));

  it("writes the link to one loud console line when BASE_URL and the request URL are local, and the link signs the person in", async () => {
    const local = { ...env, BASE_URL: LOCAL };
    const app = createApp(local, { mail: mailFor(LOCAL, true) });
    const { result, logged, errors } = await consoleOf(() =>
      fresh().fetch(ask(LOCAL, "local@example.com"), local),
    );
    expect(result.status).toBe(200);
    expect(errors).toEqual([]);
    const line = logged.find((l) => l.startsWith(LOCAL_MAIL));
    expect(line).toMatch(
      /^my-app: LOCAL DEV MAIL, NOT FOR A DEPLOY: to local@example\.com: .*http:\/\/localhost:8787\/auth\/magic-link\/verify\?token=ml_\S+/,
    );
    const link = /http:\/\/\S+/.exec(line ?? "")?.[0] ?? "";
    const token = new URL(link).searchParams.get("token") ?? "";
    const verify = await app.fetch(
      new Request(`${LOCAL}/auth/magic-link/verify`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token }),
      }),
    );
    expect(verify.status).toBe(200);
    const cookie = (verify.headers.get("set-cookie") ?? "").split(";")[0] ?? "";
    const session = await app.fetch(new Request(`${LOCAL}/auth/session`, { headers: { cookie } }));
    expect(session.status).toBe(200);
    expect(((await session.json()) as { user: { email: string } }).user.email).toBe(
      "local@example.com",
    );
  });

  it("throws on any other BASE_URL with the docs URL, and logs a fixed line with no link", async () => {
    const { result, logged, errors } = await consoleOf(() =>
      worker.fetch(ask(BASE, "deploy@example.com"), env),
    );
    expect(result.status).toBe(500);
    expect([...logged, ...errors].join("\n")).not.toMatch(/magic-link\/verify|deploy@example\.com/);
    expect(errors).toContain(NO_MAIL_LINE);
    expect(NO_MAIL_LINE).toContain("https://authtempo.com/docs/guides/mail-transport/");
    const thrown = await mailFor(BASE, true)
      .send({
        to: "ada@example.com",
        subject: "s",
        text: `${BASE}/auth/magic-link/verify?token=ml_x`,
      })
      .catch((e: unknown) => e);
    // Core logs an unhandled error by its class name only: this name says which port failed.
    expect((thrown as Error).name).toBe("NoMailTransportError");
  });

  it("logs no link for a request whose Host is localhost when BASE_URL is not local", async () => {
    const { result, logged, errors } = await consoleOf(() =>
      worker.fetch(ask(LOCAL, "host@example.com", { host: "localhost:8787" }), env),
    );
    expect(env.BASE_URL).toBe(BASE);
    expect(result.status).toBe(500);
    expect([...logged, ...errors].join("\n")).not.toMatch(/magic-link\/verify|host@example\.com/);
    expect(errors).toContain(NO_MAIL_LINE);
  });

  it("T12: logs no link and answers 500 when BASE_URL is local and the request URL is not", async () => {
    const { result, logged, errors } = await consoleOf(() =>
      fresh().fetch(ask(DEPLOYED, "deployed@example.com"), { ...env, BASE_URL: LOCAL }),
    );
    expect(result.status).toBe(500);
    noLink([...logged, ...errors], "deployed@example.com");
    expect(errors).toContain(NO_MAIL_LINE);
  });

  it("T12: a forged Host header of localhost on a request URL that is not local changes nothing", async () => {
    const { result, logged, errors } = await consoleOf(() =>
      fresh().fetch(ask(DEPLOYED, "forged@example.com", { host: "localhost:8787" }), {
        ...env,
        BASE_URL: LOCAL,
      }),
    );
    expect(result.status).toBe(500);
    noLink([...logged, ...errors], "forged@example.com");
    expect(errors).toContain(NO_MAIL_LINE);
  });
});

/** The grant type and the token type of a delegation: a token exchange of RFC 8693. */
const EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN_URN = "urn:ietf:params:oauth:token-type:access_token";
/** The redirect URI of the confidential agent app. */
const AGENT_REDIRECT = "https://agent-app.example.com/callback";
/** The key of the approval in `inputRequests` and `inputResponses`. */
const INPUT_KEY = "authtempo-approval";

/**
 * An agent token through the real flow of the example's core. A confidential client gets a user
 * token for the MCP route by the code flow, and delegates it at the token route.
 */
async function agentToken(app: App, cookie: string): Promise<string> {
  const clients = app.auth.api.oauth?.clients;
  if (!clients) throw new Error("oauth is off");
  const made = await clients.create({
    name: "Agent app",
    authMethod: "client_secret_basic",
    redirectUris: [AGENT_REDIRECT],
    grantTypes: ["authorization_code", "refresh_token", EXCHANGE_GRANT],
  });
  if (!made.ok || !made.value.clientSecret) throw new Error("the client create failed");
  const basic = `Basic ${btoa(`${made.value.client.id}:${made.value.clientSecret}`)}`;
  const form = { "content-type": "application/x-www-form-urlencoded" };
  const verifier = crypto.randomUUID() + crypto.randomUUID();
  const query = new URLSearchParams({
    response_type: "code",
    client_id: made.value.client.id,
    redirect_uri: AGENT_REDIRECT,
    code_challenge: await s256(verifier),
    code_challenge_method: "S256",
    scope: MCP_SCOPE,
    resource: RESOURCE,
    state: "st",
  });
  const page = await app.fetch(
    new Request(`${BASE}/auth/oauth/authorize?${query}`, { headers: { cookie } }),
  );
  const id = /name="request_id" value="([^"]+)"/.exec(await page.text())?.[1] ?? "";
  const allowed = await app.fetch(
    post(
      "/auth/oauth/authorize",
      { ...form, origin: BASE, cookie },
      new URLSearchParams({ request_id: id, decision: "allow" }).toString(),
    ),
  );
  const code = new URL(allowed.headers.get("location") ?? "").searchParams.get("code") ?? "";
  const token = async (body: Record<string, string>) => {
    const res = await app.fetch(
      post(
        "/auth/oauth/token",
        { ...form, authorization: basic },
        new URLSearchParams(body).toString(),
      ),
    );
    expect(res.status, JSON.stringify(body.grant_type)).toBe(200);
    return ((await res.json()) as { access_token: string }).access_token;
  };
  const subject = await token({
    grant_type: "authorization_code",
    code,
    code_verifier: verifier,
    redirect_uri: AGENT_REDIRECT,
    resource: RESOURCE,
  });
  return token({
    grant_type: EXCHANGE_GRANT,
    subject_token: subject,
    subject_token_type: ACCESS_TOKEN_URN,
    scope: MCP_SCOPE,
    purpose: "send mail",
    agent_name: "sender",
  });
}

/**
 * The MCP route of the app with a guard that names `tools`, before a real server of the MCP
 * SDK. Each SDK tool of `tools` answers its name, and keeps the `inputResponses` that it got.
 */
function sdkRoute(app: App, tools: Record<string, McpTool>) {
  const inputs: unknown[] = [];
  const sdk = createMcpHandler(
    () => {
      const server = new McpServer(
        { name: "approval", version: "0.0.0" },
        { capabilities: { tools: {} } },
      );
      for (const name of Object.keys(tools))
        server.registerTool(name, { description: `The tool ${name}.` }, async (ctx) => {
          inputs.push(ctx.mcpReq.inputResponses);
          return { content: [{ type: "text" as const, text: name }] };
        });
      return server;
    },
    { legacy: "stateless" },
  );
  const route = requireMcpAuth(app.auth, (request) => sdk.fetch(request), {
    resource: RESOURCE,
    scopes: [MCP_SCOPE],
    tools,
  });
  return { route, inputs };
}

/** A `tools/call` of revision 2026-07-28 from a client that declares `elicitation.url`. */
function call2026(
  token: string,
  name: string,
  c: { id: number; args: unknown; params?: Record<string, unknown> },
) {
  const meta = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": { elicitation: { url: {} } },
    "io.modelcontextprotocol/clientInfo": { name: "c", version: "1" },
  };
  return post(
    "/mcp",
    {
      authorization: `Bearer ${token}`,
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      "mcp-protocol-version": "2026-07-28",
      "mcp-method": "tools/call",
      "mcp-name": name,
    },
    JSON.stringify({
      jsonrpc: "2.0",
      id: c.id,
      method: "tools/call",
      params: { name, arguments: c.args, _meta: meta, ...c.params },
    }),
  );
}

/**
 * The decision of the person through the real page of core: the GET of `url` with the session
 * cookie, the id of the hidden field, and the POST of the form with the `Origin` of the app.
 */
async function approve(app: App, cookie: string, url: string) {
  const page = await app.fetch(new Request(url, { headers: { cookie } }));
  expect(page.status).toBe(200);
  const id = /<input type="hidden" name="id" value="([^"]+)">/.exec(await page.text())?.[1] ?? "";
  const res = await app.fetch(
    post(
      "/auth/oauth/approve",
      { "content-type": "application/x-www-form-urlencoded", origin: BASE, cookie },
      new URLSearchParams({ id, decision: "allow" }).toString(),
    ),
  );
  expect(res.status).toBe(200);
}

// biome-ignore lint/suspicious/noExplicitAny: test reads loose JSON
type Loose = Record<string, any>;

// Moved from packages/verify/test/mcp-approval-e2e.test.ts ("hand-off 6"): verify must not
// depend on the SDK (the seam rule), and this example owns the seam. The rows run on workerd
// with the example's own core on D1.
describe("an approval of one call of a tool of the MCP server SDK behind the guard (@modelcontextprotocol/server 2.3.1)", () => {
  const rows: [string, Record<string, McpTool>, boolean][] = [
    ["approval always on a clean grant", { send: { effect: "write", approval: "always" } }, false],
    [
      "a write on a grant that an untrusted read tainted",
      { send: { effect: "write" }, fetch: { effect: "read", source: "untrusted" } },
      true,
    ],
  ];
  for (const [name, tools, taint] of rows)
    it(`${name}: input_required for revision 2026-07-28; the person allows on the page; the retry reaches the SDK tool, which runs one time and gets inputResponses with the key authtempo-approval`, async () => {
      const { app, sent } = start();
      const { cookie } = await signIn(app, sent);
      const token = await agentToken(app, cookie);
      const { route, inputs } = sdkRoute(app, tools);
      if (taint) {
        // An untrusted read through the guard taints the grant: the SDK tool runs.
        const read = await route(call2026(token, "fetch", { id: 1, args: { url: "x" } }));
        expect(read.status).toBe(200);
        expect(((await message(read)) as Loose).result.content).toEqual([
          { type: "text", text: "fetch" },
        ]);
        expect(inputs).toEqual([undefined]);
        inputs.length = 0;
      }
      const args = { to: "a@example.com" };
      const first = await route(call2026(token, "send", { id: 2, args }));
      expect(first.status).toBe(200);
      const wait = (await message(first)) as Loose;
      expect(wait.result.resultType).toBe("input_required");
      expect(inputs).toEqual([]);
      await approve(app, cookie, String(wait.result.inputRequests[INPUT_KEY].params.url));
      const answer = await route(
        call2026(token, "send", {
          id: 3,
          args,
          params: { inputResponses: { [INPUT_KEY]: { action: "accept" } } },
        }),
      );
      expect(answer.status).toBe(200);
      expect(await message(answer)).toMatchObject({
        jsonrpc: "2.0",
        id: 3,
        result: { content: [{ type: "text", text: "send" }] },
      });
      expect(inputs).toEqual([{ [INPUT_KEY]: { action: "accept" } }]);
    });
});
