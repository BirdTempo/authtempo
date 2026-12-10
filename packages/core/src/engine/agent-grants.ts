import { newId } from "../primitives/ids.js";
import {
  AGENT_CANARY_MARK,
  AGENT_GRANT_PREFIX,
  type AgentEndReason,
  type AgentGrantRow,
} from "../schema.js";
import { IN_CHUNK } from "../storage/batch.js";
import type { StorageAdapter, Where } from "../storage/port.js";

/**
 * The rows of the agent grants and the end of a subtree (plan 14a). No
 * function here emits an event. Only `deleteTreesOf` opens a transaction,
 * one for each page. `endHeldOf` sends each update alone. Each caller runs an end again after its commit (ruling
 * R18): on Postgres one update does not see a row that commits while it runs.
 */

export type { AgentEndReason };

/**
 * The most rows of one page of `deleteTreesPage` and of one read of
 * `endGrantsOfClient`: 50, as `IN_CHUNK`. A page of 50 ids is one `in` list
 * on each store, and a page of a tree costs 5 D1 statements (3 before the
 * canary delete of plan 14b, 4 before the approval delete of plan 14c), so
 * one D1 call deletes 50 rows for each 5 statements that stay after the
 * fixed steps of a client delete.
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
 * Taints the grant at `at.path` and each live grant below it, as `endGrants`
 * ends them (plan 14b). The term `endedAt` eq null skips an ended row, as
 * `endGrants` does: a trip of a grant that ended changes no grant. Answers
 * the count of rows that this call marked. Each caller runs it again after
 * its action (ruling R18).
 *
 * The first update marks the clean rows. Its term `taintedAt` eq null keeps
 * the first mark of each row (spec 6.7 item 1).
 *
 * With the mark `AGENT_CANARY_MARK` (a trip with `onTrip: "read-only"`), a
 * second update also marks each live row whose `taintedBy` is set and is not
 * that mark: a row that an untrusted read tainted with a tool name. It writes
 * the mark and the time of the trip. An untrusted read and then a decoy call
 * is the usual order of a prompt injection. With the tool name kept, a write
 * still got an approval request after the trip, and the page said nothing of
 * the trip. The port has no "is null or not equal" in one term (`ne` does not
 * match null), so the mark of a trip is two statements. The clean rows go
 * first: a use that taints a row between the two statements is caught by the
 * second. A row that has the mark does not change, so a repeat of a trip
 * answers 0, and the trip code tells a first trip from a repeat by that count.
 */
export async function taintGrants(
  storage: StorageAdapter,
  at: { rootId: string; path: string },
  mark: { at: Date; by: string },
): Promise<number> {
  const tree: Where<"agentGrant">[] = [
    { field: "rootId", op: "eq", value: at.rootId },
    { field: "path", op: "startsWith", value: at.path },
    { field: "endedAt", op: "eq", value: null },
  ];
  const data = { taintedAt: mark.at, taintedBy: mark.by, updatedAt: mark.at };
  const clean = await storage.update(
    "agentGrant",
    [...tree, { field: "taintedAt", op: "eq", value: null }],
    data,
  );
  if (mark.by !== AGENT_CANARY_MARK) return clean;
  const tainted = await storage.update(
    "agentGrant",
    [...tree, { field: "taintedBy", op: "ne", value: AGENT_CANARY_MARK }],
    data,
  );
  return clean + tainted;
}

/**
 * Ends each live grant of a user, or of a user and one client of consent,
 * in one update. The index `[userId, rootClientId, depth, expiresAt]` serves
 * the form with `rootClientId` by its prefix. The form by `userId` alone
 * takes that index or `[userId, id]`. An end of core: `endedBy` is null.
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
 * Ends each live grant of the trees of a client, in one update by
 * `rootClientId` with `endedAt` eq null (rulings T10-R1 and T10-R6, step 1).
 * Each row of such a tree has the root client of its root, so the update
 * also ends the rows of each other client in them. A fixed cost: 1 statement,
 * 2 in a D1 transaction (the undo read and the update). An end of core:
 * `endedBy` is null. Answers the count of rows that it ended.
 */
export function endTreesOfClient(
  tx: StorageAdapter,
  where: { clientId: string },
  end: { reason: AgentEndReason; at: Date },
): Promise<number> {
  return tx.update(
    "agentGrant",
    [
      { field: "rootClientId", op: "eq", value: where.clientId },
      { field: "endedAt", op: "eq", value: null },
    ],
    { endedAt: end.at, endReason: end.reason, endedBy: null, updatedAt: end.at },
  );
}

/** The result of `endHeldOf`: the rows that it ended, the storage calls that it sent, and true when no live held row is left. */
export interface HeldEnd {
  count: number;
  calls: number;
  done: boolean;
}

/**
 * Ends each live row that the client holds in a tree of another root client,
 * and each row below it (rulings T10-R4 and T10-R6, step 2). With `userId`,
 * only the rows of that user: the end of a consent of (user, client), ruling
 * F-R2. A loop: one read of a page of the live held rows (`clientId` eq,
 * `endedAt` eq null, `expiresAt` after `end.at`, `rootClientId` ne the
 * client, and `userId` eq when it is given), then one
 * `endGrants` update for each top of the page (a top below another top goes
 * with that top), then the next read. The read of a client uses the prefix
 * `clientId` of the index `[clientId, userId]`. The read of a consent revoke,
 * with the `userId` term, uses both columns. The rows of the trees of the
 * client are not read: one update by `rootClientId` ends them.
 * The loop ends at an empty page. No call opens a transaction, so each
 * update commits alone. An expired row is not read: a child never expires
 * after its parent, so no live row is below it (review R3-M3).
 *
 * Each row of a page ends in the updates of its page, so no later read finds
 * it again, and each page makes progress. A call that D1 stops at its query
 * limit keeps each subtree that it ended, and a later call reads only the
 * rows left.
 *
 * Right after the first `endGrants` of a top, the same update runs again: the
 * second run of ruling R18, in the order T1, T1, T2, T2, and so on. A
 * delegation below a top can read the top live before its first update
 * commits, and commit its child after the snapshot of that update. The child
 * can belong to a third client, so no later read by `clientId` finds it
 * (final review I2). The child passed its parent check before the first
 * update committed, so its insert committed before the second run starts,
 * and the second run sees it. A child that commits after the second run read
 * the ended top in its check after the insert, and ends itself
 * (`standsAfterInsert` in agent-delegate.ts). A stop between the two runs
 * leaves at most one top with no second run (review N3). The same count of
 * statements as two passes over the page.
 *
 * The D1 statements: 1 for each read and 2 for each top. With `maxCalls`,
 * the loop stops before a call that does not fit, with `done` false.
 * `committed` gets the count of each page that ended rows, also of a page
 * that a stop or `maxCalls` cut short, so the caller can emit it at once
 * (review R3-M2). Do not call it inside a transaction.
 */
export async function endHeldOf(
  storage: StorageAdapter,
  where: { clientId: string; userId?: string },
  end: { reason: AgentEndReason; at: Date },
  opts: { maxCalls?: number; committed?: (count: number) => void } = {},
): Promise<HeldEnd> {
  const max = opts.maxCalls ?? Number.POSITIVE_INFINITY;
  const committed = (n: number) => {
    if (n > 0) opts.committed?.(n);
  };
  let count = 0;
  let calls = 0;
  for (;;) {
    if (calls + 1 > max) return { count, calls, done: false };
    calls++;
    const page = await storage.findMany(
      "agentGrant",
      [
        { field: "clientId", op: "eq", value: where.clientId },
        { field: "endedAt", op: "eq", value: null },
        { field: "expiresAt", op: "gt", value: end.at },
        { field: "rootClientId", op: "ne", value: where.clientId },
        ...(where.userId === undefined
          ? []
          : [{ field: "userId" as const, op: "eq" as const, value: where.userId }]),
      ],
      // No order: each row of a page ends in it, so the next read never finds it again. A
      // sort would read each row of the client into a temp B-tree on SQLite (final review M2).
      { limit: AGENT_DELETE_PAGE },
    );
    if (page.length === 0) return { count, calls, done: true };
    let pageCount = 0;
    const all = outerTops(page);
    // A top starts only with room for both of its runs, so no ended top misses its second run.
    const tops = all.slice(0, Math.max(0, Math.floor((max - calls) / 2)));
    try {
      // The first run of each top, and its second run right after it (R18, review N3).
      for (const top of tops.flatMap((t) => [t, t])) {
        calls++;
        pageCount += await endGrants(
          storage,
          { rootId: top.rootId, path: top.path },
          { ...end, by: null },
        );
      }
    } finally {
      committed(pageCount);
    }
    count += pageCount;
    if (tops.length < all.length) return { count, calls, done: false };
  }
}

/**
 * Ends each live grant of a client: the trees of the client (`endTreesOfClient`),
 * then each live row that it holds with the rows below (`endHeldOf`), with
 * no bound. Each statement commits alone, so a stopped call keeps what it
 * ended and a later call goes on. No update by `clientId` alone: each live
 * row of the client is in a tree of the client, or a held row of step 2
 * (ruling T10-R6 item 3). `committed` gets the count of each committed step
 * that ended rows. Do not call it inside a transaction.
 */
export async function endGrantsOfClient(
  storage: StorageAdapter,
  where: { clientId: string },
  end: { reason: AgentEndReason; at: Date },
  committed?: (count: number) => void,
): Promise<number> {
  const trees = await endTreesOfClient(storage, where, end);
  if (trees > 0) committed?.(trees);
  return trees + (await endHeldOf(storage, where, end, committed ? { committed } : {})).count;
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
 *
 * Each page first reads its ids with no transaction (`treePageOf`), then
 * deletes the approvals of those grants with no transaction, then runs its
 * transaction (rulings A27 and A29 (1) of plan 14c). Each new ask deletes the
 * dead rows of its grant, so one grant holds about the rows of its last
 * window of `AGENT_APPROVAL_ASKS` (11 at `ttlMinutes` 10 and 41 at 60, with
 * the default window of the limiter family `agents-approval:grant` and a
 * shared limiter; an app can change the window in `limits.windows`), and the
 * default limiter adds one window for each isolate. On D1 a delete in a transaction reads each row back for the undo,
 * so its answer grows with those rows, and no fixed bound holds for it. No
 * transaction deletes an approval, so the lock order of ruling P-R10 does not
 * change. An empty page ends the loop with no
 * delete. When a transaction fails, the grants of its page stay for a later
 * call, and their approvals are gone: each grant of the page has an end, so
 * no person could decide them. A row that commits between the read and the
 * transaction waits for the next page, as before.
 */
export async function deleteTreesOf(
  storage: StorageAdapter,
  where: { clientId: string },
): Promise<number> {
  let n = 0;
  for (;;) {
    const ids = await treePageOf(storage, where);
    if (ids.length === 0) return n;
    await storage.delete("agentApproval", [{ field: "grantId", op: "in", value: ids }]);
    n += await storage.transaction((tx) => deleteTreesPage(tx, ids));
  }
}

/**
 * The ids of one page of `deleteTreesOf`, with no transaction: at most
 * `AGENT_DELETE_PAGE` rows, none when no row of the client is left.
 *
 * First the rows of the trees of the consent of the client, by the index
 * `[rootClientId]`: each row of such a tree has it, also a root that another
 * client holds (Task 7). Then, when none is left, one subtree that the
 * client holds in a tree of another root client (the prefix `clientId` of
 * the index `[clientId, userId]`): its
 * rows by `rootId` and `path`, the deepest first, so the top goes last and a
 * later page still finds it. The D1 statements of a page: 5 for a page of a
 * tree (the read, the approval delete, and 3 deletes in the transaction), 7
 * for a page of a subtree (the empty read by `rootClientId`, the top read,
 * the subtree read, the approval delete, and 3 deletes), and 2 at the end. So
 * N rows of trees cost 5 * ceil(N / 50) + 2 in all.
 */
export async function treePageOf(
  storage: StorageAdapter,
  where: { clientId: string },
): Promise<string[]> {
  // No order on the two reads by client: each row of a page goes in it, so the next read never
  // finds it again, and a sort would read each row of the client (final review M2).
  const rows: AgentGrantRow[] = await storage.findMany(
    "agentGrant",
    [{ field: "rootClientId", op: "eq", value: where.clientId }],
    { limit: AGENT_DELETE_PAGE },
  );
  if (rows.length > 0) return rows.map((r) => r.id);
  const [top] = await storage.findMany(
    "agentGrant",
    [
      { field: "clientId", op: "eq", value: where.clientId },
      { field: "rootClientId", op: "ne", value: where.clientId },
    ],
    { limit: 1 },
  );
  if (top === undefined) return [];
  const subtree = await storage.findMany(
    "agentGrant",
    [
      { field: "rootId", op: "eq", value: top.rootId },
      { field: "path", op: "startsWith", value: top.path },
    ],
    { sort: { field: "depth", dir: "desc" }, limit: AGENT_DELETE_PAGE },
  );
  return subtree.map((r) => r.id);
}

/**
 * One page of `deleteTreesOf`, in the caller's transaction: the grants
 * `ids` of `treePageOf`. The refresh rows of the page go first, then its
 * grants, then the canaries of its grants (plan 14b, ruling C14): the lock
 * order of ruling P-R10 is `oauthToken`, `agentGrant`, `agentCanary`,
 * `agentReceipt` in each transaction. The receipts stay for the user to
 * `retainDays` (ruling C4). Answers the count of grant rows that it deleted.
 */
export async function deleteTreesPage(tx: StorageAdapter, ids: string[]): Promise<number> {
  await tx.delete("oauthToken", [{ field: "grantId", op: "in", value: ids }]);
  const n = await tx.delete("agentGrant", [{ field: "id", op: "in", value: ids }]);
  await tx.delete("agentCanary", [{ field: "grantId", op: "in", value: ids }]);
  return n;
}
