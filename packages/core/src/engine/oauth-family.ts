import type { ResolvedConfig } from "../config.js";
import { sha256Hex } from "../primitives/crypto.js";
import { idTime, newId } from "../primitives/ids.js";
import type { AgentEndReason, OAuthTokenRow } from "../schema.js";
import { type StorageAdapter, StorageError, type Where } from "../storage/port.js";
import { endTreesOf } from "./agent-grants.js";
import { oauthOf } from "./oauth-result.js";

/**
 * The end of a refresh family (rulings 40 and 43 of plan 12e). A family
 * ends by its end mark, then the delete of its rows. A new refresh row
 * reads the mark after its write, so no row of an ended family stays live.
 */

const DAY_MS = 86_400_000;

const FAMILY_END = "oauth-family-end";

/** The `valueHash` of the end mark of a family: the SHA-256 hex of `oauth-family-end:<familyId>`. */
const familyEndHash = (familyId: string) => sha256Hex(`${FAMILY_END}:${familyId}`);

/** True when a reuse, a revoke, or a delete of a grant ended the family (rulings 40 and 43 of plan 12e). */
export async function familyEnded(config: ResolvedConfig, familyId: string): Promise<boolean> {
  return (
    (await config.storage.findOne("verification", [
      { field: "valueHash", op: "eq", value: await familyEndHash(familyId) },
      { field: "purpose", op: "eq", value: FAMILY_END },
    ])) !== null
  );
}

/**
 * The start of the family of a refresh row: the time of its family id, or
 * the time of the row when that is earlier. The family id is the id of the
 * code row or of the device row of the grant, a ULID of `newId`. So each row
 * of one family, a race row too, has the start of the grant. A family id of
 * another form gives the time of the row.
 */
export function familyStart(row: Pick<OAuthTokenRow, "familyId" | "createdAt">): Date {
  const grant = idTime(row.familyId);
  const own = row.createdAt.getTime();
  return new Date(grant === null ? own : Math.min(grant, own));
}

/**
 * Ends one authorization: it writes the end mark of the family, then
 * deletes every refresh row of the family (ruling 40 of plan 12e).
 *
 * Why a mark, not a row lock: D1 has no interactive transaction, so a lock
 * that spans two calls does not exist on every adapter. The mark needs only
 * what each adapter gives: a call outside a transaction commits before the
 * next call starts.
 *
 * The race it closes. A parallel request (the winner) writes a new row of
 * the family, then reads the mark (`stillGranted`). On Postgres, a DELETE
 * does not see a row that commits while the DELETE runs. Take the two
 * orders. The mark commits before the winner reads it: the winner sees it
 * and deletes its new row. Or the winner reads first. Then its new row
 * committed before the mark, so before the DELETE starts. The DELETE then
 * sees the row and deletes it. So in each order no row of the family is
 * live after the delete. A caller must not run this inside a transaction,
 * because the mark must commit before the DELETE starts.
 *
 * The mark lives `refreshTtlDays`, as long as the newest row of the family
 * can live. It holds the family id only, never a token.
 */
export async function revokeFamily(config: ResolvedConfig, familyId: string): Promise<void> {
  const now = config.clock.now();
  try {
    await config.storage.create("verification", {
      id: newId(now),
      purpose: FAMILY_END,
      identifier: familyId,
      valueHash: await familyEndHash(familyId),
      expiresAt: new Date(now.getTime() + oauthOf(config).refreshTtlDays * DAY_MS),
      consumedAt: null,
      data: null,
      // An unkeyed SHA-256: the version means nothing here.
      secretVersion: 1,
      createdAt: now,
      updatedAt: now,
    });
  } catch (e) {
    // A second reuse of one family finds the mark there already.
    if (!(e instanceof StorageError && e.code === "unique_violation")) throw e;
  }
  await config.storage.delete("oauthToken", [{ field: "familyId", op: "eq", value: familyId }]);
}

/**
 * One end of the agent trees of a user, or of a user and one client of
 * consent (plan 14a Task 10). `count` is the count of rows that the end
 * ended so far, over both runs.
 */
export interface TreeEnd {
  where: { userId: string; rootClientId?: string };
  reason: AgentEndReason;
  count: number;
}

/**
 * The families that a transaction deletes, to end after its commit (ruling
 * 43 of plan 12e). `scopes` holds each delete's where, so a second read
 * after the commit finds a family that a parallel request wrote meanwhile.
 * `trees` holds each end of the agent trees in the transaction, so
 * `endFamilies` runs it again after the commit (ruling R18 of plan 14a).
 */
export interface FamilyEnds {
  scopes: Where<"oauthToken">[][];
  ids: Set<string>;
  trees: TreeEnd[];
}

export const familyEnds = (): FamilyEnds => ({ scopes: [], ids: new Set(), trees: [] });

/**
 * The worst calls of one end of the agent trees, in D1 statements. In the
 * transaction: 2, the undo read and the update. After the commit, the
 * second run of `endFamilies`: 1. So a call budget keeps 3, also with
 * `agents` off (ruling T10-R5). Measured on the D1 binding, 2026-11-27: a ban
 * with a reserve of 2 ended the request at query 51.
 */
export const treeEndCalls = (_config: ResolvedConfig): { inTx: number; after: number } => ({
  inTx: 2,
  after: 1,
});

/** The calls that a budget keeps for one end of the agent trees: both runs. */
export const treeEndReserve = (config: ResolvedConfig): number => {
  const calls = treeEndCalls(config);
  return calls.inTx + calls.after;
};

/**
 * Inside a transaction, after its writes of `oauthToken` rows: ends the
 * agent trees of `where` in one update (`endTreesOf`), and notes the end in
 * `ends` for its second run after the commit. The refresh rows come first,
 * because the lock order of plan 14a is `oauthToken` before `agentGrant`
 * (CR16). The end runs also with `agents` off (ruling T10-R5 of plan 14a):
 * a setting must not be the only thing that keeps a promise, so a grant that
 * an end met while `agents` was off does not work again when `agents` goes on.
 */
export async function endTreesIn(
  tx: StorageAdapter,
  config: ResolvedConfig,
  ends: FamilyEnds,
  where: TreeEnd["where"],
  reason: AgentEndReason,
): Promise<void> {
  const count = await endTreesOf(tx, where, { reason, at: config.clock.now() });
  ends.trees.push({ where, reason, count });
}

/**
 * Inside a transaction: notes the families of the rows of `where`, then
 * deletes the rows. The caller calls `endFamilies` after the commit.
 */
export async function deleteFamilies(
  tx: StorageAdapter,
  where: Where<"oauthToken">[],
  ends: FamilyEnds,
): Promise<void> {
  for (const row of await tx.findMany("oauthToken", where)) ends.ids.add(row.familyId);
  ends.scopes.push(where);
  await tx.delete("oauthToken", where);
}

/**
 * After the commit of a transaction that ran `deleteFamilies`: reads each
 * scope again, then ends each family with `revokeFamily`. A delete inside
 * a transaction cannot end a family by itself. On Postgres, a refresh in
 * flight still sees its spent row until the commit. So it can write a new
 * row that the delete did not see. The mark of `revokeFamily` commits
 * before its own delete, so its argument covers that row too.
 *
 * The first run of each end of `ends.trees` committed with the caller's
 * transaction, so its count goes out at once in one `agents.end`. Then each
 * end runs again (ruling R18 of plan 14a), and its count goes out in one more
 * event (final review M3). No event for a count of 0. The trees come after
 * the families. A root of a delegation stays long only
 * while its read after the insert finds a live plain family (T5-R2). When
 * that read found a family that `revokeFamily` deletes here, the root
 * committed before this delete, so the second run sees it. The second run
 * also runs when a family end throws, and the throw then passes on.
 */
export async function endFamilies(config: ResolvedConfig, ends: FamilyEnds): Promise<void> {
  // The list empties first, so a second call runs and emits no end again.
  const trees = ends.trees.splice(0);
  const emit = (reason: AgentEndReason, count: number) => {
    if (count > 0) config.observe.emit({ name: "agents.end", reason, count });
  };
  for (const end of trees) emit(end.reason, end.count);
  try {
    for (const where of ends.scopes)
      for (const row of await config.storage.findMany("oauthToken", where))
        ends.ids.add(row.familyId);
    for (const id of ends.ids) await revokeFamily(config, id);
  } finally {
    for (const end of trees)
      emit(
        end.reason,
        await endTreesOf(config.storage, end.where, {
          reason: end.reason,
          at: config.clock.now(),
        }),
      );
  }
}
