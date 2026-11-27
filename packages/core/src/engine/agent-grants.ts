import { newId } from "../primitives/ids.js";
import { AGENT_GRANT_PREFIX, type AgentEndReason, type AgentGrantRow } from "../schema.js";
import { IN_CHUNK, listChunks } from "../storage/batch.js";
import type { StorageAdapter } from "../storage/port.js";

/**
 * The rows of the agent grants and the end of a subtree (plan 14a). No
 * function here emits an event or opens a transaction. Each caller runs an
 * end again after its commit (ruling R18): on Postgres one update does not
 * see a row that commits while it runs.
 */

export type { AgentEndReason };

/**
 * The most rows of one read of `deleteTreesOf`: 50, as `IN_CHUNK`. The page
 * keeps one read small. The bound of an `in` list does not set it: the port
 * takes a list of up to `LIST_MAX` values in one statement (port.ts, list rule).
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
 * The D1 statements of `endGrantsOfClient` inside a transaction: 2 updates,
 * each an undo read and the update. Outside a transaction: 2.
 */
export const CLIENT_END_CALLS = 4;

/**
 * Ends each live grant of the trees of a client and each live grant that the
 * client holds, in a fixed count of statements (ruling T10-R1): one update by
 * `rootClientId` and one by `clientId`, each with `endedAt` eq null, an end
 * of core (`endedBy` null). Answers the count of rows that it ended.
 *
 * The client delete and the client sweep run it right after the delete of
 * the client row, before any work that grows with the trees. So a call that
 * D1 stops at its 51st query leaves no live grant of the client, and a later
 * call finishes the delete. One kind of row stays live: a row of a third
 * client below a subtree that the client holds in a tree of another client.
 * The page work of `deleteTreesOf` deletes it.
 */
export async function endGrantsOfClient(
  tx: StorageAdapter,
  where: { clientId: string },
  end: { reason: AgentEndReason; at: Date },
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
  return n;
}

/**
 * Deletes the grants of a client, in the caller's transaction (ruling R23):
 * each row whose `rootClientId` is the client, and each subtree whose top row
 * the client holds below a root of another client, with the refresh rows of
 * those grants.
 *
 * Two reads find them. The first reads by `rootClientId`: every row of a
 * tree of the client's consent has it, also a root that another client holds
 * (Task 7 gives client B a root under the consent of C). No index has
 * `rootClientId` alone, so this read scans the table; it is an admin action,
 * not a request path. The delete of those trees goes by `rootId`. The second
 * reads by `clientId` (index `[clientId]`). A row of the client in a tree of
 * another client is the top of a subtree: its delete goes by `rootId` and
 * `path`.
 *
 * The lock order of plan 14a is `oauthToken` before `agentGrant` in each
 * transaction (CR16). So all reads come first, then every refresh delete,
 * then every grant delete. A refresh delete of a later page after a grant
 * delete of an earlier page would break the order. A user delete takes the
 * refresh rows of the user and then the grants of the user, so the two
 * transactions could then wait on each other on Postgres.
 *
 * The cost. Each read goes in pages of `AGENT_DELETE_PAGE` rows by `id`; a
 * page with fewer rows than the page size is the last. So R rows of the
 * consent of the client cost floor(R / 50) + 1 reads, and M rows that the
 * client holds floor(M / 50) + 1 more. The first read holds each row of the
 * trees, so only a subtree top needs a read of its rows: one each. Then one
 * refresh delete for each `LIST_MAX` deleted grants, one tree delete for each
 * `LIST_MAX` roots, and one delete for each subtree top. So a client with N
 * one-row trees, no subtree, and N at most 2000 costs 2 * floor(N / 50) + 4
 * calls, and 2 calls for N = 0. The ids of all the deleted grants stay in
 * memory until the deletes.
 */
export async function deleteTreesOf(
  tx: StorageAdapter,
  where: { clientId: string },
): Promise<void> {
  const roots = new Set<string>();
  const tops: AgentGrantRow[] = [];
  const ids: string[] = [];
  for (const row of await pagedRows(tx, "rootClientId", where.clientId)) {
    roots.add(row.rootId);
    ids.push(row.id);
  }
  for (const row of await pagedRows(tx, "clientId", where.clientId))
    if (row.rootClientId !== where.clientId) tops.push(row);
  if (roots.size === 0 && tops.length === 0) return;

  // A subtree top below another top goes with that top. The tops sort by
  // depth first, so an upper top comes before each top below it.
  tops.sort((x, y) => x.depth - y.depth);
  const kept: AgentGrantRow[] = [];
  for (const row of tops)
    if (!kept.some((k) => k.rootId === row.rootId && row.path.startsWith(k.path))) kept.push(row);
  const topWhere = (top: AgentGrantRow) => [
    { field: "rootId" as const, op: "eq" as const, value: top.rootId },
    { field: "path" as const, op: "startsWith" as const, value: top.path },
  ];

  // The lists of `listChunks`: at most `LIST_MAX` values and `LIST_BYTES_MAX`
  // bytes each, so each list is one statement on every store (port.ts, list rule).
  const rootLists = listChunks([...roots]);
  for (const top of kept)
    for (const row of await tx.findMany("agentGrant", topWhere(top))) ids.push(row.id);

  for (const list of listChunks(ids))
    await tx.delete("oauthToken", [{ field: "grantId", op: "in", value: list }]);
  for (const list of rootLists)
    await tx.delete("agentGrant", [{ field: "rootId", op: "in", value: list }]);
  for (const top of kept) await tx.delete("agentGrant", topWhere(top));
}

/** Each grant row with `field` equal to `value`, read in pages of `AGENT_DELETE_PAGE` by `id`. */
async function pagedRows(
  tx: StorageAdapter,
  field: "clientId" | "rootClientId",
  value: string,
): Promise<AgentGrantRow[]> {
  const rows: AgentGrantRow[] = [];
  let after: string | null = null;
  for (;;) {
    const page: AgentGrantRow[] = await tx.findMany(
      "agentGrant",
      [
        { field, op: "eq", value },
        ...(after === null ? [] : [{ field: "id" as const, op: "gt" as const, value: after }]),
      ],
      { sort: { field: "id", dir: "asc", notNull: true }, limit: AGENT_DELETE_PAGE },
    );
    rows.push(...page);
    const last = page.at(-1);
    if (last === undefined || page.length < AGENT_DELETE_PAGE) return rows;
    after = last.id;
  }
}
