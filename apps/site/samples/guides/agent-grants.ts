import {
  type AgentReceiptJson,
  type Auth,
  createAuth,
  type MailPort,
  type StorageAdapter,
} from "@authtempo/core";
import {
  createVerifier,
  type ReceiptHeadCheck,
  type Verifier,
  type VerifierOptions,
} from "@authtempo/verify";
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
    agents: {
      accessTtlMinutes: 5,
      maxDepth: 2,
      maxLifeHours: 24,
      budget: true,
      // A trip of a canary or a decoy tool ends the grant and each grant below it.
      canary: { onTrip: "end" },
      // An untrusted read taints the grant, and a tainted grant refuses each write.
      taint: true,
      // A receipt for each write and each deny. The sweep deletes it after 90 days.
      receipts: { record: "writes", retainDays: 90 },
    },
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
 *
 * The guard sends the `arguments` of a call as `details`, and core keeps
 * only their hash. `summary` goes into the receipt: keep personal data out.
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
        // Mail from other people is content that a stranger wrote. A read of it taints the grant.
        read_inbox: { effect: "read", source: "untrusted", summary: "Read the new mail" },
        send_mail: { effect: "write", summary: "Send one mail" },
        // A decoy: no real tool has this name. The guard never runs it, and a call trips the grant.
        export_contacts: { effect: "read", canary: true },
      },
    },
  );
}

/**
 * A canary of the grant: a value in the form of an API token that no real
 * token has. The value shows once, so put it at once where only a hijacked
 * agent reads it. A reader that gets it trips the grant.
 */
export async function mintCanary(auth: Auth, grantId: string): Promise<string> {
  const r = await auth.api.agents?.canaries?.create({ grantId, shape: "api-token" });
  if (!r?.ok) throw new Error(`no canary: ${r?.error ?? "agents.canary is off"}`);
  return r.value.value;
}

/** One page of the receipts of one grant of the person. Pass `next` as `after` for the next page. */
export async function readReceipts(auth: Auth, userId: string, grantId: string, after?: string) {
  const r = await auth.api.oauth?.receipts?.({ userId, grantId, after });
  if (!r?.ok) throw new Error(`no receipts: ${r?.error ?? "agents.receipts is off"}`);
  return r.value;
}

/**
 * Clears the taint of one grant, so it can write again. A grant below it
 * keeps its own taint. The call applies no fresh rule: the connected apps
 * page calls `api.session.requireFresh` first. Never let an agent call it.
 */
export async function clearAgentTaint(auth: Auth, userId: string, grantId: string): Promise<void> {
  const r = await auth.api.oauth?.clearTaint?.({ userId, grantId });
  if (!r?.ok) throw new Error(`no clear: ${r?.error ?? "agents.taint is off"}`);
}

/**
 * A verifier of the MCP resource. It reads the key set of the auth app, and
 * it checks a receipt page against its head with that key set.
 */
export function createReceiptVerifier(fetch?: VerifierOptions["fetch"]): Verifier {
  return createVerifier({
    issuer: ISSUER,
    resources: [RESOURCE],
    accept: ["oauth"],
    // Tests pass the auth app in process. A deploy passes nothing.
    ...(fetch ? { fetch } : {}),
  });
}

/**
 * The answer of `checkPage`. `last` is the last number of the page, the
 * cursor of the next read, or null for an empty page. A failure names the
 * reason: one of `checkReceiptHead`, `no_head` for rows with no head,
 * `other_grant`, or `other_page`.
 */
export type PageCheck =
  | { ok: true; last: number | null }
  | {
      ok: false;
      reason:
        | Extract<ReceiptHeadCheck, { ok: false }>["reason"]
        | "no_head"
        | "other_grant"
        | "other_page";
    };

/**
 * The check of one page that you read with `asked`: the grant and the
 * cursor `after`. Each failure means: do not trust the page.
 *
 * 1. Only an empty page has no head. Core never sends rows with no head, and
 *    a party that changes the rows can also remove the head.
 * 2. `checkReceiptHead` checks the head against the rows.
 * 3. The head proves its rows, not the page that you asked for. So the grant
 *    must be yours, and the first number must follow your cursor.
 *
 * After the sweep removed the oldest receipts of a grant, a read with no
 * cursor starts after the number 1, and rule 3 fails it. Keep the last number
 * that you checked, and read on from it.
 */
export async function checkPage(
  verifier: Verifier,
  asked: { grantId: string; after?: string },
  page: { receipts: AgentReceiptJson[]; head: string | null },
): Promise<PageCheck> {
  if (page.head === null)
    return page.receipts.length === 0 ? { ok: true, last: null } : { ok: false, reason: "no_head" };
  const r = await verifier.checkReceiptHead({ head: page.head, receipts: page.receipts });
  if (!r.ok) return { ok: false, reason: r.reason };
  if (r.grantId !== asked.grantId) return { ok: false, reason: "other_grant" };
  const first = asked.after === undefined ? 1 : Number(asked.after) + 1;
  if (r.first !== first) return { ok: false, reason: "other_page" };
  return { ok: true, last: r.last };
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
