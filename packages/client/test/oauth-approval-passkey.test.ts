import { SoftAuthenticator } from "@authtempo/core/testing";
import { describe, expect, it } from "vitest";
import { createClient } from "../src/client.js";
import type { BrowserWebAuthn } from "../src/webauthn.js";
import { APP_ORIGIN, BASE_URL, inProcessFetch, makeServer, tokenFromMail } from "./harness.js";

/**
 * The real call `oauth.approvalPasskey` against the real options route (plan 14d Task 5, review
 * M4). A server of core in mode `"passkey"`; a user signed in by a magic link, with a passkey
 * from the register routes and a `SoftAuthenticator`; a pending approval from a real ask at the
 * use route, of a grant from a real delegation. The app then passes the assertion to
 * `auth.api.oauth.decideApproval`, as the decide screen of an app does on its server.
 */

const RESOURCE = `${BASE_URL}/mcp`;
const ISSUER = `${BASE_URL}/auth`;
const REDIRECT = "https://client.example.com/callback";
const EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_URN = "urn:ietf:params:oauth:token-type:access_token";
/** A second app origin: trusted, but not an origin of the passkey RP. */
const OTHER_ORIGIN = "https://other.example.com";
// The origin of `baseURL` stands in `origins` too: mode "passkey" refuses a config without it,
// because the approve page of core runs its passkey prompt on that origin.
const RP = {
  rpID: "example.com",
  rpName: "Example",
  origins: [new URL(BASE_URL).origin, APP_ORIGIN],
};
const IP = "203.0.113.9";

const b64url = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");

/** A seam over the soft authenticator; the assertion names the origin `origin`. */
function softSeam(soft: SoftAuthenticator, origin: string): BrowserWebAuthn {
  return {
    create: async (options) => soft.register(options.challenge),
    get: async (options) => soft.authenticate(options.challenge, { origin }),
  };
}

/** A form post to the auth routes with `headers`. */
const formPost = (path: string, body: Record<string, string>, headers: Record<string, string>) =>
  new Request(`${ISSUER}${path}`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", ...headers },
    body: new URLSearchParams(body).toString(),
  });

async function json(res: Response) {
  if (res.status !== 200) throw new Error(`answered ${res.status}: ${await res.text()}`);
  return (await res.json()) as Record<string, unknown>;
}

/**
 * The world: the server, U signed in through the client at `origin` with a passkey of the
 * authenticator `soft`, and one pending approval of U.
 */
async function approvalWorld(origin: string) {
  const server = makeServer({
    trustedOrigins: [APP_ORIGIN, OTHER_ORIGIN],
    passkey: RP,
    oauth: {
      resources: [RESOURCE],
      scopes: { read: "Read your mail" },
      registration: { cimd: false, dynamic: true },
    },
    // Age 0: the rows register a passkey and use it at once; they test the client call, not the
    // age rule of core (rule A has its own rows in core `passkey-age.test.ts`).
    agents: { approval: { presence: "passkey", passkeyAgeMinutes: 0 } },
  });
  const oauth = server.auth.api.oauth;
  if (!oauth) throw new Error("oauth is off");
  const soft = await SoftAuthenticator.create({ rpID: RP.rpID, origin: APP_ORIGIN });
  // The registration runs at the origin of the RP.
  const app = inProcessFetch(server.auth, APP_ORIGIN);
  const registrar = createClient({
    baseURL: BASE_URL,
    fetch: app.fetch,
    webauthn: softSeam(soft, APP_ORIGIN),
  });
  await registrar.magicLink.request({ email: "ada@example.com" });
  const v = await registrar.magicLink.verify({
    token: tokenFromMail(server.mail.at(-1)?.text ?? ""),
  });
  if (!v.ok || "twoFactor" in v.value) throw new Error("no session");
  const userId = v.value.user.id;
  const reg = await registrar.passkey.register({ name: "laptop" });
  if (!reg.ok) throw new Error(reg.code);
  const cookie = [...app.jar].map(([k, val]) => `${k}=${val}`).join("; ");
  // The decide screen of the app at `origin`, with the same session.
  const screen = inProcessFetch(server.auth, origin);
  for (const [k, val] of app.jar) screen.jar.set(k, val);
  const client = createClient({
    baseURL: BASE_URL,
    fetch: screen.fetch,
    webauthn: softSeam(soft, origin),
  });
  // C delegates; I is the resource server that asks the use check.
  const made = async (input: Parameters<typeof oauth.clients.create>[0]) => {
    const r = await oauth.clients.create(input);
    if (!r.ok || !r.value.clientSecret) throw new Error("client create");
    const basic = `Basic ${btoa(`${r.value.client.id}:${r.value.clientSecret}`)}`;
    return { id: r.value.client.id, basic };
  };
  const c = await made({
    name: "Mail app",
    authMethod: "client_secret_basic",
    redirectUris: [REDIRECT],
    grantTypes: ["authorization_code", "refresh_token", EXCHANGE],
  });
  const rs = await made({
    name: "Mail server",
    authMethod: "client_secret_basic",
    grantTypes: ["client_credentials"],
    credentialsScopes: ["read"],
    introspect: true,
  });
  // The user token of C: the authorize step, the consent, and the code exchange.
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = b64url(
    new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))),
  );
  const query = new URLSearchParams({
    response_type: "code",
    client_id: c.id,
    redirect_uri: REDIRECT,
    code_challenge: challenge,
    code_challenge_method: "S256",
    scope: "read",
    resource: RESOURCE,
    state: "st-1",
  });
  const page = await server.auth.handle(
    new Request(`${ISSUER}/oauth/authorize?${query}`, { headers: { cookie } }),
  );
  let location = page.headers.get("location");
  if (page.status === 200) {
    const requestId = /name="request_id" value="([^"]+)"/.exec(await page.text())?.[1] ?? "";
    const allowed = await server.auth.handle(
      formPost(
        "/oauth/authorize",
        { request_id: requestId, decision: "allow" },
        {
          origin: BASE_URL,
          cookie,
        },
      ),
    );
    location = allowed.headers.get("location");
  }
  const code = new URL(location ?? "https://x.invalid/").searchParams.get("code") ?? "";
  const user = await json(
    await server.auth.handle(
      formPost(
        "/oauth/token",
        {
          grant_type: "authorization_code",
          code,
          code_verifier: verifier,
          redirect_uri: REDIRECT,
          resource: RESOURCE,
        },
        { authorization: c.basic },
      ),
    ),
  );
  const agent = await json(
    await server.auth.handle(
      formPost(
        "/oauth/token",
        {
          grant_type: EXCHANGE,
          subject_token: String(user.access_token),
          subject_token_type: ACCESS_URN,
          scope: "read",
          purpose: "sort mail",
          agent_name: "sorter",
        },
        { authorization: c.basic },
      ),
    ),
  );
  const asked = await json(
    await server.auth.handle(
      formPost(
        "/oauth/agents/use",
        {
          token: String(agent.access_token),
          tool: "send",
          effect: "write",
          approval: "always",
          details: JSON.stringify({ to: "a@example.com" }),
        },
        { authorization: rs.basic },
      ),
    ),
  );
  expect(asked.decision).toBe("wait");
  const approvalId = String(asked.approval_id);
  /** The state of the approval row. */
  const stateOf = async () =>
    (await server.storage.findOne("agentApproval", [{ field: "id", op: "eq", value: approvalId }]))
      ?.state;
  const decide = oauth.decideApproval;
  if (!decide) throw new Error("decideApproval is off");
  return { server, decide, client, userId, approvalId, stateOf };
}

describe("oauth.approvalPasskey against the options route of core (plan 14d Task 5, review M4)", () => {
  it("the decide screen of the app at an origin of the RP: the call answers the assertion; decideApproval with proof { passkey } and the ip answers approved", async () => {
    const w = await approvalWorld(APP_ORIGIN);
    const proved = await w.client.oauth.approvalPasskey({ id: w.approvalId });
    if (!proved.ok) throw new Error(proved.code);
    expect(await w.stateOf()).toBe("pending");
    expect(
      await w.decide({
        userId: w.userId,
        approvalId: w.approvalId,
        decision: "allow",
        proof: { passkey: proved.value.passkey },
        ip: IP,
      }),
    ).toEqual({ ok: true, value: { state: "approved" } });
    expect(await w.stateOf()).toBe("approved");
  });

  it("a decide screen at a trusted origin that is not an origin of the RP: the options answer, but the allow answers approval_presence_failed; the approval stays pending", async () => {
    // The rule of the docs: an own decide screen needs its origin in trustedOrigins (the options
    // route) and in passkey.origins (the check of the assertion).
    const w = await approvalWorld(OTHER_ORIGIN);
    const proved = await w.client.oauth.approvalPasskey({ id: w.approvalId });
    if (!proved.ok) throw new Error(proved.code);
    expect(
      await w.decide({
        userId: w.userId,
        approvalId: w.approvalId,
        decision: "allow",
        proof: { passkey: proved.value.passkey },
        ip: IP,
      }),
    ).toEqual({ ok: false, code: "approval_presence_failed", status: 403 });
    expect(await w.stateOf()).toBe("pending");
  });
});
