import { type Auth, createAuth, type MailPort, type StorageAdapter } from "@authtempo/core";
import { requireMcpAuth } from "@authtempo/verify/mcp";

/** The MCP resource of the app. Each agent token has it as its `aud`. */
export const RESOURCE = "https://api.example.com/mcp";
/** The issuer: `baseURL` plus `basePath`. The token endpoint is under it. */
const ISSUER = "https://api.example.com/auth";
/** The grant type of the delegation: the token exchange of RFC 8693. */
export const EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
/** The type of the subject token and of the issued token. */
export const ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";
/** The redirect URI of the agent host. */
export const HOST_REDIRECT = "https://host.example.com/callback";

export function createAgentsAuth(deps: {
  storage: StorageAdapter;
  mail: MailPort;
  secret: string;
}) {
  return createAuth({
    baseURL: "https://api.example.com",
    trustedOrigins: [],
    secret: deps.secret,
    storage: deps.storage,
    mail: deps.mail,
    oauth: {
      resources: [RESOURCE],
      scopes: { "mail:read": "Read your mail" },
      registration: { cimd: false },
    },
    // On by default while `oauth` is on. Each key here is its default but
    // `maxDepth`: a root and one level of children. `false` turns agents off.
    agents: { accessTtlMinutes: 5, maxDepth: 2, maxLifeHours: 24, budget: true },
  });
}

/** The client that delegates, with its client auth as an HTTP Basic header. */
export interface AgentHost {
  clientId: string;
  authorization: string;
}

/**
 * The agent host: a confidential client of `api.oauth.clients`. A client
 * gets the exchange grant only when its `grantTypes` name it. A public
 * client delegates only from a DPoP-bound token, and a client metadata
 * document never holds the grant.
 */
export async function createAgentHost(auth: Auth): Promise<AgentHost> {
  const r = await auth.api.oauth?.clients.create({
    name: "Mail agent host",
    authMethod: "client_secret_basic",
    redirectUris: [HOST_REDIRECT],
    grantTypes: ["authorization_code", "refresh_token", EXCHANGE_GRANT],
  });
  if (!r?.ok || !r.value.clientSecret) throw new Error("the client was not made");
  const pair = `${encodeURIComponent(r.value.client.id)}:${encodeURIComponent(r.value.clientSecret)}`;
  return { clientId: r.value.client.id, authorization: `Basic ${btoa(pair)}` };
}

/** The answer of a delegation. It has no `id_token`. */
export interface AgentTokens {
  access_token: string;
  issued_token_type: string;
  token_type: string;
  expires_in: number;
  scope: string;
  refresh_token?: string;
}

/**
 * The delegation, on the host. It changes an access token of the host into a
 * narrower grant. A user token gives a root; an agent token gives a child.
 */
export async function delegate(
  send: typeof fetch,
  host: AgentHost,
  input: {
    subjectToken: string;
    scope: string;
    purpose: string;
    agentName: string;
    budget?: { units: number; per_minute?: number };
  },
): Promise<AgentTokens> {
  const form = new URLSearchParams({
    grant_type: EXCHANGE_GRANT,
    subject_token: input.subjectToken,
    subject_token_type: ACCESS_TOKEN_TYPE,
    scope: input.scope,
    purpose: input.purpose,
    agent_name: input.agentName,
  });
  // The form takes the budget as one JSON object in a string.
  if (input.budget) form.set("budget", JSON.stringify(input.budget));
  const res = await send(`${ISSUER}/oauth/token`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      authorization: host.authorization,
    },
    body: form.toString(),
  });
  const body = (await res.json()) as AgentTokens & { error?: string };
  if (!res.ok) throw new Error(`the delegation answered ${body.error ?? res.status}`);
  return body;
}

/**
 * The MCP route. For an agent token, the guard reads the JSON-RPC body and
 * asks `auth.api.agents.use` at each `tools/call`. A tool that is not in
 * `tools` gets 403. A token of no grant skips the use check.
 */
export function mcpRoute(auth: Auth) {
  return requireMcpAuth(
    auth,
    async (request) => {
      const { id, params } = (await request.json()) as { id: number; params: { name: string } };
      return Response.json({ jsonrpc: "2.0", id, result: { ran: params.name } });
    },
    {
      resource: RESOURCE,
      scopes: ["mail:read"],
      tools: {
        search_mail: { effect: "read" },
        summarize: { effect: "read", units: 2 },
      },
    },
  );
}

/** The consents of a person, each with its agent trees, for a page of connected apps. */
export async function agentTrees(auth: Auth, userId: string) {
  const r = await auth.api.oauth?.grants({ userId });
  if (!r?.ok) throw new Error("oauth is off");
  return r.value;
}

/** Ends one agent grant of the person and each grant below it. */
export async function endAgentGrant(auth: Auth, userId: string, grantId: string): Promise<void> {
  const r = await auth.api.oauth?.revoke({ userId, grantId });
  if (!r?.ok) throw new Error("oauth is off");
}
