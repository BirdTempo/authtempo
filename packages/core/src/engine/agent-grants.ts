import { newId } from "../primitives/ids.js";
import { AGENT_GRANT_PREFIX, type AgentEndReason, type AgentGrantRow } from "../schema.js";
import { IN_CHUNK } from "../storage/batch.js";
import type { StorageAdapter } from "../storage/port.js";

/**
 * The rows of the agent grants and the end of a subtree (plan 14a). No
 * function here emits an event. Only `deleteTreesOf` opens a transaction,
 * one for each page. Each caller runs an end again after its commit (ruling
 * R18): on Postgres one update does not see a row that commits while it runs.
 */

export type { AgentEndReason };

/**
 * The most rows of one page of `deleteTreesPage` and of one read of
 * `endGrantsOfClient`: 50, as `IN_CHUNK`. A page of 50 ids is one `in` list
 * on each store, and a page of a tree costs 3 D1 statements, so one D1 call
 * deletes about 500 rows after the fixed steps of a client delete.
 */
export const AGENT_DELETE_PAGE = IN_CHUNK;

/** A grant id: `ag_` and the id of `newId`, so `idTime` of the rest reads `now`. */
export function agentGrantId(now: Date): string {
  return AGENT_GRANT_PREFIX + newId(now);
}

/**
 * The path of a new grant: the parent's path, then the id and a slash. A
 * root has the path `<id>/`. The slash at the end of each part keeps
 * `ag_A/` from a match with `ag_AB/`.
 */
export function childPath(parent: AgentGrantRow | null, id: string): string {
  return `${parent === null ? "" : parent.path}${id}/`;
}

/** True when the grant has no end and its expiry is after `now`. */
export function grantLive(row: AgentGrantRow, now: Date): boolean {
  return row.endedAt === null && row.expiresAt.getTime() > now.getTime();
}

/**
 * Ends the grant at `where.path` and each grant below it, in one update.
 * `rootId` is in the `where` because `startsWith` uses no index. The term
 * `endedAt` eq null keeps the first end of each row. Answers the count of
 * rows that this call ended. `by` is null for an end of core: a delegation
 * copies the end of its parent, and that end can be one of core (plan 14a Task 5).
 */
export function endGrants(
  tx: StorageAdapter,
  where: { rootId: string; path: string },
  end: { reason: AgentEndReason; by: string | null; at: Date },
): Promise<number> {
  return tx.update(
    "agentGrant",
    [
      { field: "rootId", op: "eq", value: where.rootId },
      { field: "path", op: "startsWith", value: where.path },
      { field: "endedAt", op: "eq", value: null },
    ],
    { endedAt: end.at, endReason: end.reason, endedBy: end.by, updatedAt: end.at },
  );
}

/**
 * Ends each live grant of a user, or of a user and one client of consent,
 * in one update. The index `[userId, rootClientId]` serves both forms. An
 * end of core: `endedBy` is null.
 */
export function endTreesOf(
  tx: StorageAdapter,
  where: { userId: string; rootClientId?: string },
  end: { reason: AgentEndReason; at: Date },
): Promise<number> {
  return tx.update(
    "agentGrant",
    [
      { field: "userId", op: "eq", value: where.userId },
      ...(where.rootClientId === undefined
        ? []
        : [{ field: "rootClientId" as const, op: "eq" as const, value: where.rootClientId }]),
      { field: "endedAt", op: "eq", value: null },
    ],
    { endedAt: end.at, endReason: end.reason, endedBy: null, updatedAt: end.at },
  );
}

/**
 * The D1 statements of `endGrantsOfClient` inside a transaction when the
 * client holds no row in a tree of another root client: 2 updates, each an
 * undo read and the update, and 1 read of the held rows. Outside a
 * transaction: 3. Each held subtree adds 1 update (2 in a D1 transaction).
 */
export const CLIENT_END_CALLS = 5;

/** `endGrantsOfClient` found more held subtrees than its caller's `maxTops`, before it ended any subtree. */
export class TooManySubtrees extends Error {
  constructor() {
    super("authtempo: the client holds more subtrees than this call can end");
    this.name = "TooManySubtrees";
  }
}

/**
 * Ends each live grant of the trees of a client, each live grant that the
 * client holds, and each live grant below a grant that it holds (rulings
 * T10-R1 and T10-R4). First one update by `rootClientId` and one by
 * `clientId`, each with `endedAt` eq null. Then a read, in pages of
 * `AGENT_DELETE_PAGE` by the index `[clientId]`, of the rows that the client
 * holds in a tree of another root client. Each such row is the top of a
 * subtree, and one `endGrants` update ends the subtree, also its rows of a
 * third client. A top below another top goes with that top. An end of core:
 * `endedBy` is null. Answers the count of rows that it ended.
 *
 * So the cost is 2 updates, 1 read for each page of held rows, and 1 update
 * for each held subtree. The two updates come first, before the work that
 * grows: a call that D1 stops at its 51st query leaves no live grant of the
 * trees of the client and none that it holds. With `maxTops`, more held
 * subtrees than that throw `TooManySubtrees` before any subtree update; the
 * caller rolls back its transaction (the client sweep).
 */
export async function endGrantsOfClient(
  tx: StorageAdapter,
  where: { clientId: string },
  end: { reason: AgentEndReason; at: Date },
  opts: { maxTops?: number } = {},
): Promise<number> {
  const data = { endedAt: end.at, endReason: end.reason, endedBy: null, updatedAt: end.at };
  let n = 0;
  for (const field of ["rootClientId", "clientId"] as const)
    n += await tx.update(
      "agentGrant",
      [
        { field, op: "eq", value: where.clientId },
        { field: "endedAt", op: "eq", value: null },
      ],
      data,
    );
  const tops: AgentGrantRow[] = [];
  let after: string | null = null;
  for (;;) {
    const page: AgentGrantRow[] = await tx.findMany(
      "agentGrant",
      [
        { field: "clientId", op: "eq", value: where.clientId },
        // A filter on the rows of the index [clientId]: no read goes by this term.
        { field: "rootClientId", op: "ne", value: where.clientId },
        ...(after === null ? [] : [{ field: "id" as const, op: "gt" as const, value: after }]),
      ],
      { sort: { field: "id", dir: "asc", notNull: true }, limit: AGENT_DELETE_PAGE },
    );
    tops.push(...page);
    if (opts.maxTops !== undefined && outerTops(tops).length > opts.maxTops)
      throw new TooManySubtrees();
    const last = page.at(-1);
    if (last === undefined || page.length < AGENT_DELETE_PAGE) break;
    after = last.id;
  }
  for (const top of outerTops(tops))
    n += await endGrants(tx, { rootId: top.rootId, path: top.path }, { ...end, by: null });
  return n;
}

/** The tops that no other top holds: a top below another top goes with that top. */
function outerTops(tops: readonly AgentGrantRow[]): AgentGrantRow[] {
  const kept: AgentGrantRow[] = [];
  for (const row of [...tops].sort((x, y) => x.depth - y.depth))
    if (!kept.some((k) => k.rootId === row.rootId && row.path.startsWith(k.path))) kept.push(row);
  return kept;
}

/**
 * Deletes the grants of a client (ruling R23): each row whose `rootClientId`
 * is the client, and each subtree whose top row the client holds below a root
 * of another client, with the refresh rows of those grants. Each page goes in
 * a transaction of its own (`deleteTreesPage`), so each call makes progress,
 * and a call that D1 stops at its 51st query keeps the pages that committed. A
 * later call goes on from there. Answers the count of rows that it deleted.
 * Do not call it inside a transaction.
 */
export async function deleteTreesOf(
  storage: StorageAdapter,
  where: { clientId: string },
): Promise<number> {
  let n = 0;
  for (;;) {
    const page = await storage.transaction((tx) => deleteTreesPage(tx, where));
    if (page === 0) return n;
    n += page;
  }
}

/**
 * One page of `deleteTreesOf`, in the caller's transaction: at most
 * `AGENT_DELETE_PAGE` rows. The refresh rows of the page go first, then its
 * grants: the lock order of plan 14a is `oauthToken` before `agentGrant` in
 * each transaction (CR16). Answers the count of grant rows, 0 when none is left.
 *
 * First the rows of the trees of the consent of the client, by the index
 * `[rootClientId]`: each row of such a tree has it, also a root that another
 * client holds (Task 7). Then, when none is left, one subtree that the
 * client holds in a tree of another root client (index `[clientId]`): its
 * rows by `rootId` and `path`, the deepest first, so the top goes last and a
 * later page still finds it. The D1 statements: 3 for a page of a tree (the
 * read and 2 deletes), 4 for a page of a subtree, and 2 at the end. So N
 * rows of trees cost 3 * ceil(N / 50) + 2 in all.
 */
export async function deleteTreesPage(
  tx: StorageAdapter,
  where: { clientId: string },
): Promise<number> {
  let rows: AgentGrantRow[] = await tx.findMany(
    "agentGrant",
    [{ field: "rootClientId", op: "eq", value: where.clientId }],
    { sort: { field: "id", dir: "asc", notNull: true }, limit: AGENT_DELETE_PAGE },
  );
  if (rows.length === 0) {
    const [top] = await tx.findMany(
      "agentGrant",
      [
        { field: "clientId", op: "eq", value: where.clientId },
        { field: "rootClientId", op: "ne", value: where.clientId },
      ],
      { sort: { field: "id", dir: "asc", notNull: true }, limit: 1 },
    );
    if (top === undefined) return 0;
    rows = await tx.findMany(
      "agentGrant",
      [
        { field: "rootId", op: "eq", value: top.rootId },
        { field: "path", op: "startsWith", value: top.path },
      ],
      { sort: { field: "depth", dir: "desc" }, limit: AGENT_DELETE_PAGE },
    );
  }
  const ids = rows.map((r) => r.id);
  await tx.delete("oauthToken", [{ field: "grantId", op: "in", value: ids }]);
  await tx.delete("agentGrant", [{ field: "id", op: "in", value: ids }]);
  return rows.length;
}
