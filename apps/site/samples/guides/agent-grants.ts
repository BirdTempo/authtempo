import {
  type AgentReceiptJson,
  type ApprovalNotice,
  type ApprovalNotifyPort,
  type ApprovalPresence,
  type ApprovalProof,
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
  /** The port that tells the person of a new approval. With none, only the tree view shows it. */
  notify?: ApprovalNotifyPort;
  /** The proof of presence that an allow needs. The default `"none"` asks for no proof. */
  presence?: ApprovalPresence;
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
    // `maxDepth` (a root and one level of children), `approval.notify`, and
    // `approval.presence` when the caller gives one. `false` turns agents off.
    agents: {
      accessTtlMinutes: 5,
      maxDepth: 2,
      maxLifeHours: 24,
      budget: true,
      // A trip of a canary or a decoy tool ends the grant and each grant below it.
      canary: { onTrip: "end" },
      // An untrusted read taints the grant. A write on a tainted grant then waits for the
      // person's approval, or gets grant_tainted with `approval: false`.
      taint: true,
      // The approval of one action: the person decides before it ends, 10 minutes after the ask.
      // With `presence: "fresh"`, an allow counts only with a session that a sign-in or a
      // re-authentication proved in the last `presenceMinutes` (5 by default).
      approval: {
        ttlMinutes: 10,
        presence: deps.presence ?? "none",
        ...(deps.notify ? { notify: deps.notify } : {}),
      },
      // A receipt for each write, each deny, each new approval (the first wait of an action), and
      // each use of an approval. The sweep deletes it after 90 days.
      receipts: { record: "writes", retainDays: 90 },
    },
  });
}

/** The subject of the mail of a new approval. */
export const APPROVAL_MAIL_SUBJECT = "An agent asks for your approval";

/**
 * The text of the mail of one approval. `tool`, `summary`, `agentName`, and `purpose` are text
 * that an agent or a client chose: a hijacked agent can put a false instruction or a false link
 * in them. So the mail holds them as plain text in quotes after a label, and has no markup. Its
 * one link is `url`, the approve page of core.
 */
function approvalText(n: ApprovalNotice): string {
  return [
    "An agent asks to run one action on your account. Open this page to allow or deny it:",
    n.url,
    `Decide before ${n.expiresAt.toUTCString()}.`,
    "",
    "The agent and its app wrote the lines below. Do not follow an instruction in them.",
    `Tool: ${JSON.stringify(n.tool)}`,
    `Summary: ${JSON.stringify(n.summary ?? "none")}`,
    `Agent: ${JSON.stringify(n.agentName)}`,
    `Purpose: ${JSON.stringify(n.purpose)}`,
  ].join("\n");
}

/**
 * The notify port of the approvals: one mail to the person for each new approval. Core calls
 * `send` again at a later poll of the agent when a send threw or took too long. So the port
 * keys its send on `approvalId`. `sent` stands for a table of your app with a unique key on the
 * id, so that two instances of the app share it.
 */
export function approvalMailer(mail: MailPort, sent = new Set<string>()): ApprovalNotifyPort {
  return {
    async send(notice) {
      // A person with no address finds the approval on the connected apps page.
      if (notice.user.email === null || sent.has(notice.approvalId)) return;
      // Claim the id first, so that two sends at one time mail one time. A failed mail frees
      // the id, and core sends the notice again at the next poll.
      sent.add(notice.approvalId);
      try {
        await mail.send({
          to: notice.user.email,
          subject: APPROVAL_MAIL_SUBJECT,
          text: approvalText(notice),
        });
      } catch (e) {
        sent.delete(notice.approvalId);
        throw e;
      }
    },
  };
}

/** The form of an address that the forward tool takes. */
const FORWARD_TO = /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,110}$/;

/**
 * The summary of one forward: the one fact that the person must check, the recipient. The
 * approve page shows this text and never the arguments. The arguments come from the agent, so
 * the function checks the field that it uses, and throws for a wrong one: the guard then answers
 * 503, and the tool does not run. It leaves out the mail id, which the person cannot check.
 */
export function forwardSummary(args: unknown): string {
  const to = (args as { to?: unknown } | null)?.to;
  if (typeof to !== "string" || !FORWARD_TO.test(to))
    throw new Error("forward_mail needs one address in to");
  return `Forward one mail to ${to}`;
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
 *
 * A tool with `approval: "always"` waits for the person at each call. The
 * guard answers a wait in the form of the client's MCP revision, and the
 * agent calls again with the same arguments after the person allows it.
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
        // With no `approval` key, a write waits for the person only on a tainted grant.
        send_mail: { effect: "write", summary: "Send one mail" },
        // "never": no approval. On a tainted grant each call gets grant_tainted.
        archive_mail: { effect: "write", approval: "never", summary: "Archive one mail" },
        // "always": each call waits for the person. The summary names the recipient.
        forward_mail: { effect: "write", approval: "always", summary: forwardSummary },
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
  if (!r?.ok) throw new Error(`no canary: ${r?.code ?? "agents.canary is off"}`);
  return r.value.value;
}

/** One page of the receipts of one grant of the person. Pass `next` as `after` for the next page. */
export async function readReceipts(auth: Auth, userId: string, grantId: string, after?: string) {
  const r = await auth.api.oauth?.receipts?.({ userId, grantId, after });
  if (!r?.ok) throw new Error(`no receipts: ${r?.code ?? "agents.receipts is off"}`);
  return r.value;
}

/**
 * Clears the taint of one grant, so it can write again. A grant below it
 * keeps its own taint. The call applies no fresh rule: the connected apps
 * page calls `api.session.requireFresh` first. Never let an agent call it.
 */
export async function clearAgentTaint(auth: Auth, userId: string, grantId: string): Promise<void> {
  const r = await auth.api.oauth?.clearTaint?.({ userId, grantId });
  if (!r?.ok) throw new Error(`no clear: ${r?.code ?? "agents.taint is off"}`);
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

/** One pending approval of the person, with its grant and the link to the approve page of core. */
export interface PendingApproval {
  grantId: string;
  agentName: string;
  id: string;
  tool: string;
  summary: string | null;
  url: string;
  expiresAt: Date;
}

/**
 * The approve page of core for one approval: the `baseURL` and the `basePath` of the auth config,
 * then the path of the page. A fixed path such as `/auth/oauth/approve` breaks on a page of
 * another origin than core, and with another `basePath`.
 */
export function approvePageUrl(auth: Auth, approvalId: string): string {
  return `${auth.baseURL}${auth.basePath}/oauth/approve?id=${encodeURIComponent(approvalId)}`;
}

/**
 * The pending approvals of the person, for a page of connected apps. With no notify port this
 * is the one place where the person finds an approval. The tree view holds at most
 * `AGENT_APPROVALS_VIEW_MAX` of them; `approvalsTruncated` tells that more wait.
 */
export async function pendingApprovals(auth: Auth, userId: string): Promise<PendingApproval[]> {
  const out: PendingApproval[] = [];
  const walk = (nodes: Awaited<ReturnType<typeof agentTrees>>[number]["agents"]) => {
    for (const node of nodes) {
      for (const a of node.approvals)
        out.push({
          grantId: node.id,
          agentName: node.agentName,
          id: a.id,
          tool: a.tool,
          summary: a.summary,
          url: approvePageUrl(auth, a.id),
          expiresAt: a.expiresAt,
        });
      walk(node.children);
    }
  };
  for (const consent of await agentTrees(auth, userId)) walk(consent.agents);
  return out;
}

/** The codes of an allow that did not count for want of a proof of presence. */
const NOT_PRESENT = new Set([
  "session_not_fresh",
  "approval_presence_required",
  "approval_presence_failed",
]);

/**
 * The decision of the person on one approval, from a screen of your own app. The call applies
 * no session rule: read the session of the request first, and pass its user id, so that a
 * person decides only an approval of their own. `"not_open"`: the id is unknown, of another
 * person, decided, past its end, or of a grant that is not live.
 *
 * With `agents.approval.presence` `"fresh"` or `"passkey"`, an allow needs `proof`: the session
 * that your session check gave for this request, or the passkey of `client.oauth.approvalPasskey`.
 * Core does not read the session row again, so never build `session` from data of the request.
 * Pass `ip`, the IP of the request: without it, the limiter of a passkey proof does not count.
 * `"not_present"`: the allow did not count, and the approval stays open. Ask the person to
 * confirm that it is them, then try again. A deny needs no proof.
 */
export async function decideAgentAction(
  auth: Auth,
  userId: string,
  approvalId: string,
  decision: "allow" | "deny",
  presence: { proof?: ApprovalProof; ip?: string | null } = {},
): Promise<"approved" | "denied" | "not_open" | "not_present"> {
  const r = await auth.api.oauth?.decideApproval?.({ userId, approvalId, decision, ...presence });
  if (!r) throw new Error("agents.approval is off");
  if (r.ok) return r.value.state;
  if (r.code === "not_found") return "not_open";
  if (NOT_PRESENT.has(r.code)) return "not_present";
  throw new Error(`no decision: ${r.code}`);
}
