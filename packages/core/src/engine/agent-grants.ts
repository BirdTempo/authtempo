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
 * Deletes the grants of a client, in the caller's transaction (ruling R23):
 * each tree whose root client is the client, and each subtree whose top row
 * the client holds. Then it deletes the refresh rows of the deleted grants.
 *
 * No index has `rootClientId` alone, so the reads go through `[clientId]`.
 * A root always holds its own consent client. So each row of a tree of the
 * client is in a tree whose root the read finds, and the delete goes by
 * `rootId`. A row of the client in a tree of another client is the top of a
 * subtree: its delete goes by `rootId` and `path`.
 *
 * The reads are pages of `AGENT_DELETE_PAGE` rows by `id`. A page costs one
 * read, one delete of its trees, one delete for each subtree top, and one
 * delete of refresh rows for each `LIST_MAX` deleted grants. A page with
 * fewer rows than the page size is the last. So a client with N trees, no
 * subtree, and at most 2000 deleted grants per page costs
 * 3 * (floor(N / 50) + 1) calls, less 2 when N is a multiple of 50.
 */
export async function deleteTreesOf(
  tx: StorageAdapter,
  where: { clientId: string },
): Promise<void> {
  let after: string | null = null;
  for (;;) {
    const page: AgentGrantRow[] = await tx.findMany(
      "agentGrant",
      [
        { field: "clientId", op: "eq", value: where.clientId },
        ...(after === null ? [] : [{ field: "id" as const, op: "gt" as const, value: after }]),
      ],
      { sort: { field: "id", dir: "asc", notNull: true }, limit: AGENT_DELETE_PAGE },
    );
    const last = page.at(-1);
    if (last === undefined) return;
    after = last.id;

    const roots = new Set<string>();
    const tops: AgentGrantRow[] = [];
    for (const row of page) {
      if (row.rootClientId === where.clientId) roots.add(row.rootId);
      else tops.push(row);
    }
    // A subtree top below another top of the page goes with that top. The
    // page is in id order, so the tops sort by depth first.
    tops.sort((x, y) => x.depth - y.depth);
    const kept: AgentGrantRow[] = [];
    for (const row of tops)
      if (!kept.some((k) => k.rootId === row.rootId && row.path.startsWith(k.path))) kept.push(row);

    const ids: string[] = [];
    if (roots.size > 0)
      for (const row of await tx.deleteRows("agentGrant", [
        { field: "rootId", op: "in", value: [...roots] },
      ]))
        ids.push(row.id);
    for (const top of kept)
      for (const row of await tx.deleteRows("agentGrant", [
        { field: "rootId", op: "eq", value: top.rootId },
        { field: "path", op: "startsWith", value: top.path },
      ]))
        ids.push(row.id);
    // The lists of `listChunks`: at most `LIST_MAX` ids and `LIST_BYTES_MAX`
    // bytes each, so each list is one statement on every store (port.ts, list rule).
    for (const list of listChunks(ids))
      await tx.delete("oauthToken", [{ field: "grantId", op: "in", value: list }]);

    if (page.length < AGENT_DELETE_PAGE) return;
  }
}
