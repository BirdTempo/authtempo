import type { ResolvedConfig } from "../config.js";
import { clientRef } from "../redact.js";
import { fail, ok, type Result } from "../result.js";
import {
  AGENT_APPROVALS_VIEW_MAX,
  AGENT_GRANT_PREFIX,
  AGENT_TREE_LIST_MAX,
  type AgentApprovalRow,
  type AgentEndReason,
  type AgentGrantRow,
} from "../schema.js";
import { findManyIn, listChunks } from "../storage/batch.js";
import type { StorageAdapter } from "../storage/port.js";
import { endGrants, endHeldOf, grantLive } from "./agent-grants.js";
import { consentScopes } from "./oauth-authorize.js";
import {
  deleteFamilies,
  endFamilies,
  endTreesIn,
  type FamilyEnds,
  familyEnds,
} from "./oauth-family.js";

/**
 * The grants of a user (plan 9g final fix wave, review I-1). A grant is
 * the consent of one user for one client, with the refresh tokens that the
 * client holds for that user. An app lists them on a "connected apps" page,
 * and a person ends one there. A reset or a change of the password deletes
 * the refresh tokens and the codes, and keeps the consents (`deleteOAuthTokens`).
 */

export interface OAuthGrantSummary {
  clientId: string;
  /** The client's own claimed name, or null when it gave none. */
  clientName: string | null;
  /**
   * The scopes of the consent. While `agents` is on, `delegate` shows only
   * when the person approved the built-in text (`delegateAt`, ruling T17-R1).
   */
  scopes: string[];
  /** When the person first allowed the client. */
  createdAt: Date;
  /** The refresh tokens of the grant that are not spent and not expired. */
  refreshTokens: number;
  /**
   * The agent trees that hang on the consent (plan 14a Task 11): each grant
   * of the user whose `rootClientId` is the client, also a grant that another
   * client holds (Task 7). A subtree that this client holds below a root of
   * another client shows under the consent of that client. The roots come
   * newest first, and so do the children of each node. Empty while `agents`
   * is off: the rows are then inert.
   */
  agents: AgentGrantNode[];
  /**
   * True on each grant of the answer when the user has more than
   * `AGENT_TREE_LIST_MAX` grant rows in all (ruling T11-R1). The answer then
   * holds the newest 200 of all consents together, so a cut can hide rows of
   * each consent. A node whose parent is older than the 200 stays at the top
   * of `agents`, with its `parentId` set.
   */
  agentsTruncated: boolean;
  /**
   * True on each grant of the answer when the user has more than
   * `AGENT_APPROVALS_VIEW_MAX` pending approvals that are not past `expiresAt`
   * (plan 14c Task 7), also of grants that do not show or are not live. The
   * nodes then hold those of the 100 rows with the latest end whose grant
   * shows and is live, so a live row can be missing. False: each pending
   * approval of a live grant that shows is in its node. False while
   * `agents.approval` is off.
   */
  approvalsTruncated: boolean;
}

/**
 * One pending approval of an agent grant in the tree view (plan 14c, contract
 * section 6). The user decides it on the approve page. It holds no hash of
 * `details` and no user id. The list of a node is in the order of
 * `expiresAt`, the latest end first, then `id` desc. With one `ttlMinutes`
 * for each ask that is the newest first. A row of a longer `ttlMinutes`, or a
 * row whose end the end of its grant cut, is out of the order of creation.
 */
export interface AgentApprovalNode {
  id: string;
  tool: string;
  summary: string | null;
  createdAt: Date;
  expiresAt: Date;
}

/**
 * One agent grant of the tree view (plan 14a Task 11). It holds no token, no
 * key thumbprint, and no path. `clientId` is the client that holds the
 * grant, and `clientName` is the claimed name of that client, so the user
 * sees who holds it. An expired grant has `endedAt` null and `expiresAt` in
 * the past. `budget` is null for a grant with no units.
 */
export interface AgentGrantNode {
  id: string;
  /** The grant that made this one. Null: a root. */
  parentId: string | null;
  clientId: string;
  clientName: string | null;
  agentName: string;
  purpose: string;
  scopes: string[];
  resource: string;
  createdAt: Date;
  expiresAt: Date;
  endedAt: Date | null;
  endReason: AgentEndReason | null;
  /** The units at the start, the units left, and the most uses in one minute (null: no cap). */
  budget: { units: number; left: number; perMinute: number | null } | null;
  /**
   * When the grant became tainted, or null for a clean grant (plan 14b Task 7,
   * ruling C16: a `Date`, as `endedAt`; the JSON of the route holds ISO text).
   * A tainted grant refuses writes until the user clears it.
   */
  taintedAt: Date | null;
  /** The tool of the use that set the taint, `"canary"` for a trip, or the parent's value for a child. Null: clean. */
  taintedBy: string | null;
  /**
   * The last receipt number of the grant (`seq`), not the count of rows that the receipt read
   * answers: the sweep deletes receipts older than `retainDays`, and their numbers stay taken.
   */
  receipts: number;
  /**
   * The pending approvals of the grant that are not past `expiresAt`, the
   * latest end first (plan 14c Task 7, ruling A12; the order of
   * `AgentApprovalNode`). With no notify port, the user finds an approval
   * here. Empty while `agents.approval` is off, and for a grant that ended or
   * is past its `expiresAt`: the approve page refuses such an approval.
   */
  approvals: AgentApprovalNode[];
  children: AgentGrantNode[];
}

/**
 * Every consent of the user, newest first, with the client name, the count
 * of live refresh tokens, and the agent trees of the consent.
 *
 * The storage calls (ruling T11-R1): 1 for a user with no consent. Else 3
 * while `agents` is off: the consents, the live refresh rows, and the client
 * names, in chunks of 50 ids. While `agents` is on, 1 more (`treeRowsOf`,
 * rulings T11-R1 and T11-R2): the grant rows of the consents of the answer,
 * newest first, at most `AGENT_TREE_LIST_MAX` plus 1. A user with no grant
 * pays that one read. The names read takes 1 statement for each 50 ids: the
 * consent clients, and each client with no consent that holds a shown grant.
 * The holders add at most 4 statements, because at most 200 nodes show.
 * One read for each consent made the route stop at the D1 limit of 50
 * queries at 45 consents. While `agents.approval` is on and the tree read
 * found a row, 1 more (plan 14c Task 7): the pending approvals of the user
 * (`pendingOf`).
 */
export async function listGrants(
  config: ResolvedConfig,
  input: { userId: string },
): Promise<Result<OAuthGrantSummary[]>> {
  const { storage } = config;
  const consents = await storage.findMany(
    "oauthConsent",
    [{ field: "userId", op: "eq", value: input.userId }],
    {
      sort: [
        { field: "createdAt", dir: "desc" },
        { field: "id", dir: "desc" },
      ],
    },
  );
  if (consents.length === 0) return ok([]);
  const live = await storage.findMany("oauthToken", [
    { field: "userId", op: "eq", value: input.userId },
    { field: "usedAt", op: "eq", value: null },
    { field: "expiresAt", op: "gt", value: config.clock.now() },
  ]);
  const counts = new Map<string, number>();
  for (const t of live) counts.set(t.clientId, (counts.get(t.clientId) ?? 0) + 1);
  const rows =
    config.agents === null
      ? []
      : await treeRowsOf(
          storage,
          input.userId,
          consents.map((c) => c.clientId),
        );
  const truncated = rows.length > AGENT_TREE_LIST_MAX;
  // The newest rows of the cap, by the consent that each hangs on. The read
  // takes only the rows of the consents of the answer (review M1): a row of a
  // gone consent, which the end of that consent ended, takes no place in the cap.
  const byConsent = new Map<string, AgentGrantRow[]>(consents.map((c) => [c.clientId, []]));
  for (const row of rows.slice(0, AGENT_TREE_LIST_MAX)) byConsent.get(row.rootClientId)?.push(row);
  // With no grant row no node can hold an approval, so the read is skipped.
  const now = config.clock.now();
  const pending =
    config.agents === null || config.agents.approval === null || rows.length === 0
      ? []
      : await pendingOf(storage, input.userId, now);
  const approvalsTruncated = pending.length > AGENT_APPROVALS_VIEW_MAX;
  // Only a live grant shows its approvals: the approve page refuses an approval of a grant
  // that ended or is past its `expiresAt`, so its link would give the page "gone". The row
  // stays pending to its own end, and the read above still takes it.
  const liveGrants = new Set<string>();
  for (const shown of byConsent.values())
    for (const row of shown) if (grantLive(row, now)) liveGrants.add(row.id);
  const approvals = new Map<string, AgentApprovalNode[]>();
  for (const row of pending.slice(0, AGENT_APPROVALS_VIEW_MAX)) {
    if (!liveGrants.has(row.grantId)) continue;
    const list = approvals.get(row.grantId) ?? [];
    list.push(approvalNodeOf(row));
    approvals.set(row.grantId, list);
  }
  const ids = new Set(consents.map((c) => c.clientId));
  for (const shown of byConsent.values()) for (const row of shown) ids.add(row.clientId);
  // In chunks: D1 binds at most 100 parameters per statement.
  const clients = await findManyIn(storage, "oauthClient", "id", [...ids]);
  const names = new Map(clients.map((c) => [c.id, c.name]));
  return ok(
    consents.map((c) => ({
      clientId: c.clientId,
      clientName: names.get(c.clientId) ?? null,
      // The scopes that the consent gives (rulings T17-R1 and T19-R2). While `agents`
      // is on, the name `delegate` means the built-in scope, so the page would show
      // the built-in text, which the person did not approve. So a `delegate` with no
      // `delegateAt` does not show. The gap: the tokens of the client can still list
      // the name until the person approves the built-in text or revokes the client.
      // The other direction (ruling T19-R5 of plan 14a): while `agents` is off and the
      // config has an app scope `delegate`, a `delegate` with a date is the built-in
      // consent, so it does not show. The gate is then the next consent page, with
      // the app text. A token from before still lists the name until its family ends.
      scopes: consentScopes(config, c),
      createdAt: c.createdAt,
      refreshTokens: counts.get(c.clientId) ?? 0,
      agents: treeOf(byConsent.get(c.clientId) ?? [], names, approvals),
      agentsTruncated: truncated,
      approvalsTruncated,
    })),
  );
}

/**
 * The pending approvals of the user that are not past their end (plan 14c
 * Task 7, ruling A22): `userId` eq and `expiresAt` after now, which the index
 * `[userId, expiresAt]` serves, and `state` `pending`. A row past `expiresAt`
 * stays `pending` (ruling A9), so without the `expiresAt` term the read would
 * scan each old row of the user. With it the read scans only the rows of the
 * last `ttlMinutes`. The `userId` term keeps each row of another user out.
 *
 * At most `AGENT_APPROVALS_VIEW_MAX` plus 1 rows, the latest end first: the
 * one more row tells that the answer is cut. The order is `expiresAt` desc
 * alone, the order of the index, so each adapter walks the index backward
 * from its end with no sort step, and the limit bounds the rows that the
 * store reads (D1: no temp B-tree; the plan row in
 * `adapter-d1/test/agent-approval-budget.test.ts`). An order by `id` needed a
 * sort of each live row of the user before the limit. The state term is not
 * in the index, so the store also reads the live rows that are decided or
 * used and lie between those rows.
 *
 * The latest end first is the newest first while each row got the same
 * `ttlMinutes`. After a change of `ttlMinutes` between two asks, a row of the
 * longer value can end later than a newer row, and it shows first. An ask
 * near the end of its grant can also get an end before its creation time plus
 * `ttlMinutes`, so it shows after older rows. Two rows of one end come in the
 * order of the store; the code then orders them by `id` desc.
 *
 * The limit (review M1): pending rows of grants that the view does not show
 * count in the cap of `AGENT_APPROVALS_VIEW_MAX`, so a shown grant can have an
 * empty list while `approvalsTruncated` is true. Such grants are the grants
 * that ended or are past `expiresAt` (`listGrants` drops their rows after the
 * read), the ended grants of a gone consent, and the grants past the cap of
 * 200 nodes. Their rows can fill the 101 rows of the read and hide a live
 * pending row with an earlier end; the flag is then true. While the read holds
 * 100 rows or fewer, it holds each live pending row, and the flag is false.
 * The read has no `in` term of the live grant ids: 200 ids pass the 100 bound
 * parameters of one D1 query. The flag tells the truth, and the state lasts at
 * most `ttlMinutes`.
 */
async function pendingOf(
  storage: StorageAdapter,
  userId: string,
  now: Date,
): Promise<AgentApprovalRow[]> {
  const rows = await storage.findMany(
    "agentApproval",
    [
      { field: "userId", op: "eq", value: userId },
      { field: "expiresAt", op: "gt", value: now },
      { field: "state", op: "eq", value: "pending" },
    ],
    {
      sort: { field: "expiresAt", dir: "desc", notNull: true },
      limit: AGENT_APPROVALS_VIEW_MAX + 1,
    },
  );
  const end = (r: AgentApprovalRow) => r.expiresAt.getTime();
  return rows.sort((x, y) => end(y) - end(x) || (x.id < y.id ? 1 : x.id > y.id ? -1 : 0));
}

/** The node of one pending approval: no hash, no user id, no notice time. */
function approvalNodeOf(row: AgentApprovalRow): AgentApprovalNode {
  return {
    id: row.id,
    tool: row.tool,
    summary: row.summary,
    createdAt: row.createdAt,
    expiresAt: row.expiresAt,
  };
}

/**
 * The grant rows of the consents of the answer (ruling T11-R2): `userId` eq,
 * so a tree never holds a row of another user, and `rootClientId` in the
 * client ids of the consents. At most `AGENT_TREE_LIST_MAX` plus 1 rows,
 * newest first: the one more row tells that the answer is cut.
 *
 * The order is `id` desc alone. A delegation makes the id (`ag_` and a ULID,
 * which sorts by time) and `createdAt` from the same clock value
 * (`agent-delegate.ts:671` and `:695`), so the order is newest first. Two
 * grants of one millisecond come in the order of their ids. The index
 * `[userId, id]` of the version 19 files gives this order with no sort.
 * The `notNull` flag keeps the `IS NULL` term out of the order, so the index
 * serves it (the D1 plan row in `adapter-d1/test/oauth-grants-budget.test.ts`).
 *
 * The rows that the store reads: it walks the rows of the user newest first
 * by that index, until the 201st row that matches the `rootClientId` term.
 * So a newer row of a gone consent is read too, and the read skips it. Such a
 * row is ended, and the sweep deletes it 30 days after its end or expiry
 * (`AGENT_GRANT_KEEP_DAYS`). It takes no place in the cap of 200.
 *
 * One statement while the JSON list of the consent ids fits one list of the
 * port: at most `LIST_MAX` (2000) ids and `LIST_BYTES_MAX` (90 000) bytes,
 * about 1800 `cl_` ids or 40 metadata URLs of 2048 characters. A user with
 * more consents pays one statement for each such chunk. The code then merges
 * the chunks, sorts them by `id` desc, and keeps the newest 201 rows.
 */
async function treeRowsOf(
  storage: StorageAdapter,
  userId: string,
  clientIds: readonly string[],
): Promise<AgentGrantRow[]> {
  const chunks = listChunks(clientIds);
  const out: AgentGrantRow[] = [];
  for (const chunk of chunks)
    out.push(
      ...(await storage.findMany(
        "agentGrant",
        [
          { field: "userId", op: "eq", value: userId },
          { field: "rootClientId", op: "in", value: chunk },
        ],
        { sort: { field: "id", dir: "desc", notNull: true }, limit: AGENT_TREE_LIST_MAX + 1 },
      )),
    );
  if (chunks.length < 2) return out;
  return out
    .sort((x, y) => (x.id < y.id ? 1 : x.id > y.id ? -1 : 0))
    .slice(0, AGENT_TREE_LIST_MAX + 1);
}

/**
 * The tree of the shown rows of one consent. Each node goes below its parent
 * when the parent is shown, else at the top. So a node whose parent is past
 * the cap stays in the view with its `parentId` set, and the reader sees
 * that a parent is missing. The order of the rows stays: newest first.
 * `approvals` holds the pending approvals of each grant id, newest first.
 */
function treeOf(
  rows: readonly AgentGrantRow[],
  names: ReadonlyMap<string, string | null>,
  approvals: ReadonlyMap<string, AgentApprovalNode[]>,
): AgentGrantNode[] {
  const page = rows.map((row) => nodeOf(row, names, approvals.get(row.id) ?? []));
  const byId = new Map(page.map((node) => [node.id, node]));
  const agents: AgentGrantNode[] = [];
  for (const node of page) {
    const parent = node.parentId === null ? undefined : byId.get(node.parentId);
    (parent?.children ?? agents).push(node);
  }
  return agents;
}

function nodeOf(
  row: AgentGrantRow,
  names: ReadonlyMap<string, string | null>,
  approvals: AgentApprovalNode[],
): AgentGrantNode {
  return {
    id: row.id,
    parentId: row.parentId,
    clientId: row.clientId,
    clientName: names.get(row.clientId) ?? null,
    agentName: row.agentName,
    purpose: row.purpose,
    scopes: [...row.scopes],
    resource: row.resource,
    createdAt: row.createdAt,
    expiresAt: row.expiresAt,
    endedAt: row.endedAt,
    endReason: row.endReason,
    budget:
      row.unitsTotal === null || row.unitsLeft === null
        ? null
        : { units: row.unitsTotal, left: row.unitsLeft, perMinute: row.perMinute },
    taintedAt: row.taintedAt,
    taintedBy: row.taintedBy,
    receipts: row.seq,
    approvals,
    children: [],
  };
}

/** The input of `revokeUserGrant`: exactly one of `clientId` and `grantId`. */
export interface RevokeInput {
  userId: string;
  clientId?: string | undefined;
  grantId?: string | undefined;
}

/**
 * The revoke of a user (plan 14a Task 11): `clientId` ends the consent of one
 * client (`revokeGrant`), and `grantId` ends one agent grant with each grant
 * below it (`revokeAgentGrant`). Exactly one of the two, else `invalid_body`
 * and no write. A user id or an id that is not a string answers
 * `invalid_body` too. `api.oauth.revoke` and `POST /oauth/grants/revoke` call it.
 */
export async function revokeUserGrant(
  config: ResolvedConfig,
  input: RevokeInput,
): Promise<Result<{ ok: true }>> {
  if (typeof input?.userId !== "string") return fail("invalid_body");
  const { clientId, grantId } = input;
  if (grantId === undefined)
    return clientId === undefined
      ? fail("invalid_body")
      : revokeGrant(config, { userId: input.userId, clientId });
  if (clientId !== undefined || typeof grantId !== "string") return fail("invalid_body");
  return revokeAgentGrant(config, { userId: input.userId, grantId });
}

/** The form of a grant id: `ag_` and an id of `newId` (`agentGrantId`). */
export const GRANT_ID_RE = new RegExp(`^${AGENT_GRANT_PREFIX}[0-9A-HJKMNP-TV-Z]{26}$`);

/**
 * Ends one agent grant of the user and each grant below it, with the reason
 * `user` and `endedBy` the user id (plan 14a Task 11). The answer is
 * `{ ok: true }` for each string: a grant of the user, a grant of another
 * user, an unknown id, and an id of another form. So the answer tells no
 * caller that a grant of another user exists. An id of the grant id form
 * costs one read by id in each case, and the code compares `userId`. Only a
 * grant of the user then writes. An id of another form reads nothing: no row
 * can hold it, and its form alone shows that.
 *
 * The end runs two times (ruling R18): on Postgres one update does not see a
 * child that commits while it runs. A child that passed its parent check
 * committed before the first end, so the second run sees it. Each run that
 * ended rows emits one `agents.end` (final review M3). Each update commits
 * alone and writes `agentGrant` rows only, so no lock order applies (CR16).
 * The refresh rows of the grants stay until the sweep: a refresh of an ended
 * grant answers `invalid_grant`, and each reader refuses its access token.
 * The end does not read `config.agents` (ruling T10-R5).
 */
export async function revokeAgentGrant(
  config: ResolvedConfig,
  input: { userId: string; grantId: string },
): Promise<Result<{ ok: true }>> {
  if (!GRANT_ID_RE.test(input.grantId)) return ok({ ok: true });
  const row = await config.storage.findOne("agentGrant", [
    { field: "id", op: "eq", value: input.grantId },
  ]);
  if (row === null || row.userId !== input.userId) return ok({ ok: true });
  const where = { rootId: row.rootId, path: row.path };
  const end = () =>
    endGrants(config.storage, where, {
      reason: "user",
      by: input.userId,
      at: config.clock.now(),
    });
  // One `agents.end` for each run that ended rows, at once (final review M3).
  for (let run = 0; run < 2; run++) {
    const count = await end();
    if (count > 0) config.observe.emit({ name: "agents.end", reason: "user", count });
  }
  return ok({ ok: true });
}

/**
 * Clears the taint of one agent grant of the user (plan 14b Task 7, ruling
 * P-R7): `taintedAt` and `taintedBy` go back to null, and the grant can write
 * again. Only this grant: a child keeps its own mark, and the user clears it
 * alone. `api.oauth.clearTaint` and `POST /oauth/grants/clear-taint` call it.
 *
 * It applies no fresh rule (ruling C19): the route checks it, and an app that
 * calls the in-process api calls `api.session.requireFresh` first.
 *
 * The answer is `{ ok: true }` for each string: a tainted grant of the user,
 * a clean grant, a grant of another user, an unknown id, and an id of another
 * form. So no answer tells which grants exist. An id of another form reads
 * nothing, as at `revokeAgentGrant`. Else one read by id. An unknown grant, a
 * clean grant, and a grant of another user then write nothing: they cost the
 * one read. A tainted grant of the user gets one update, with `where` on
 * `id`, `userId`, and `taintedAt` not null: the `userId` term stays as a
 * second guard for a parallel change, and the `taintedAt` term emits no event
 * for a grant that a parallel clear cleared first. A changed row emits
 * `agents.taint` with `change: "clear"`. A user id or a grant id that is not
 * a string is a fault of the caller: `invalid_body`, with no read.
 */
export async function clearTaint(
  config: ResolvedConfig,
  input: { userId: string; grantId: string },
): Promise<Result<{ ok: true }>> {
  if (typeof input?.userId !== "string" || typeof input.grantId !== "string")
    return fail("invalid_body");
  if (!GRANT_ID_RE.test(input.grantId)) return ok({ ok: true });
  const row = await config.storage.findOne("agentGrant", [
    { field: "id", op: "eq", value: input.grantId },
  ]);
  // A row of another user returns here, as at `revokeAgentGrant`: the calls of the
  // port for it equal those for an unknown id, so no call count tells that it exists.
  if (row === null || row.userId !== input.userId || row.taintedAt === null)
    return ok({ ok: true });
  const n = await config.storage.update(
    "agentGrant",
    [
      { field: "id", op: "eq", value: input.grantId },
      { field: "userId", op: "eq", value: input.userId },
      { field: "taintedAt", op: "ne", value: null },
    ],
    { taintedAt: null, taintedBy: null },
  );
  if (n > 0) config.observe.emit({ name: "agents.taint", change: "clear" });
  return ok({ ok: true });
}

/**
 * Ends the grant of one client. It deletes the consent of the user for the
 * client. It also deletes every refresh token and every decided device row
 * of the user and the client. The answer is `{ ok: true }` also when nothing
 * existed, so it tells no caller which clients a user has. A code exchange
 * re-checks the consent (`exchangeCode`). A refresh in flight can still
 * see its spent row until the commit on Postgres, and write a new row. So
 * after the commit, each family of the user and the client ends with its
 * mark (`endFamilies`, ruling 43 of plan 12e). Then no refresh token
 * outlives the call.
 *
 * A user id or a client id that is not a string answers `invalid_body` and
 * writes nothing. With no client id the tree end would take each tree of the
 * user (review M6 of plan 14a Task 10).
 *
 * The subtrees that the client holds for the user below a root of another
 * client end too, with the reason `consent` (ruling F-R2): the delete takes
 * their refresh rows, and no end leaves a live grant with no refresh row
 * (S-R4). The held loop (`endHeldOf` with the user) runs before the
 * transaction, each update alone, so a call that D1 stops keeps the consent
 * and a retry goes on. It runs again after the commit (R18). One
 * `agents.end` for each committed page that ended rows.
 */
export async function revokeGrant(
  config: ResolvedConfig,
  input: { userId: string; clientId: string },
): Promise<Result<{ ok: true }>> {
  if (typeof input?.userId !== "string" || typeof input.clientId !== "string")
    return fail("invalid_body");
  const held = { clientId: input.clientId, userId: input.userId };
  const end = { reason: "consent" as const, at: config.clock.now() };
  const committed = (count: number) =>
    config.observe.emit({ name: "agents.end", reason: "consent", count });
  await endHeldOf(config.storage, held, end, { committed });
  // One transaction: a failed token delete leaves the consent in place, so
  // the grants list still shows the grant and the person can try again
  // (round 2 re-review). The consent first: a code exchange that runs
  // between the two deletes finds no consent and writes no refresh token.
  const ends = familyEnds();
  await config.storage.transaction(async (tx) => {
    await tx.delete("oauthConsent", [
      { field: "clientId", op: "eq", value: input.clientId },
      { field: "userId", op: "eq", value: input.userId },
    ]);
    await deleteFamilies(
      tx,
      [
        { field: "userId", op: "eq", value: input.userId },
        { field: "clientId", op: "eq", value: input.clientId },
      ],
      ends,
    );
    // A device row that the user decided is a code in another table (plan 12e).
    await tx.delete("oauthDevice", [
      { field: "userId", op: "eq", value: input.userId },
      { field: "clientId", op: "eq", value: input.clientId },
    ]);
    // The agent trees of the consent: each tree whose root client is this
    // client (plan 14a Task 10). A subtree of this client below a root of
    // another client ended in the held loop above (ruling F-R2).
    await endTreesIn(
      tx,
      config,
      ends,
      { userId: input.userId, rootClientId: input.clientId },
      "consent",
    );
  });
  await endFamilies(config, ends);
  // The second run of the held loop (R18): a held row that committed during the first one.
  await endHeldOf(config.storage, held, end, { committed });
  config.observe.emit({
    name: "oauth.revoke",
    clientRef: await clientRef(input.clientId),
    outcome: "success",
  });
  return ok({ ok: true });
}

/**
 * Deletes the user's OAuth access in the caller's transaction. A reset of
 * either kind and a password change call it (spec 8.7, the plan 9g final
 * fix wave). It deletes every refresh token, every `oauth-code` row, and
 * every decided device row of the user. A code from before the reset then
 * gives nothing. A device code that the user approved is such a code (plan
 * 12e). The consents stay, so the next authorize asks for no consent. But
 * each client must send the person through the authorize step again. Each
 * agent tree of the user ends with `reset` (plan 14a ruling R6). The caller
 * ends `ends` after its commit (`endFamilies`, ruling 43 of plan 12e): the
 * families, then the trees again.
 */
export async function deleteOAuthTokens(
  tx: StorageAdapter,
  config: ResolvedConfig,
  userId: string,
  ends: FamilyEnds,
): Promise<void> {
  await deleteFamilies(tx, [{ field: "userId", op: "eq", value: userId }], ends);
  await deleteOAuthCodes(tx, userId);
  await endTreesIn(tx, config, ends, { userId }, "reset");
}

/**
 * The OAuth codes of the user and the device grants that name the user, in
 * the caller's transaction: 2 statements. `deleteOAuthTokens` and the end
 * of one user's sessions in pages (plan 12f Task 7) call it.
 */
export async function deleteOAuthCodes(tx: StorageAdapter, userId: string): Promise<void> {
  await tx.delete("verification", [
    { field: "purpose", op: "eq", value: "oauth-code" },
    { field: "identifier", op: "eq", value: userId },
  ]);
  // A pending device row names no user yet, so it stays for the person who types its code.
  await tx.delete("oauthDevice", [{ field: "userId", op: "eq", value: userId }]);
}
