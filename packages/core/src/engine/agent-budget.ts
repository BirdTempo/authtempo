import type { ResolvedConfig } from "../config.js";
import { AGENT_CHILDREN_MAX, type AgentGrantRow } from "../schema.js";
import type { StorageAdapter } from "../storage/port.js";
import { COUNT_MAX } from "./token-use.js";

/**
 * The budget of an agent grant (plan 14a Task 4). The units and the count of
 * the children are limits that the product sells. So the `where` terms of
 * core's own updates keep them, never a supplier. No code of this module adds
 * to `unitsLeft`: the units of a tree never go up. A reserve whose child
 * insert fails later does not give its units back.
 */

/**
 * The most tries of one reserve or one spend. It has the value and the reason
 * of `SPEND_TRIES` of token-use.ts. A try loses only when another call wrote
 * the row first, so in a burst of k calls each call needs at most k tries.
 * The worst call is 40 statements: 20 updates and 20 reads.
 */
const BUDGET_TRIES = 20;

/** True for a whole number from `min` to `COUNT_MAX`, the top of the Postgres `integer` column. */
function whole(n: unknown, min: number): n is number {
  return typeof n === "number" && Number.isSafeInteger(n) && n >= min && n <= COUNT_MAX;
}

/**
 * Counts one child of `parent`, the row as the caller read it, and takes
 * `units` from its budget. It answers the parent row after the write, or null
 * for a refusal: an ended parent, a parent at `AGENT_CHILDREN_MAX`, `units`
 * above `unitsLeft`, or `units` null below a parent with a budget. A parent
 * with no budget gives no unit, so its `unitsLeft` stays null. `units` is a
 * whole number from 1 to 2147483647 or null; another value answers null with
 * no write.
 *
 * Each try is one `update` with `where` on `id`, `unitsLeft` and `children`
 * as read, and `endedAt` null. Zero rows means that the row changed: read it
 * again and try again with the new row, at most `BUDGET_TRIES` times. A loss
 * with no change of the row answers null at once. A row that is gone answers
 * null. So a lost update never gives a child, and the count never goes below 0.
 */
export async function reserveUnits(
  tx: StorageAdapter,
  parent: AgentGrantRow,
  units: number | null,
): Promise<AgentGrantRow | null> {
  if (units !== null && !whole(units, 1)) return null;
  let current = parent;
  for (let tries = 0; tries < BUDGET_TRIES; tries++) {
    if (current.endedAt !== null) return null;
    if (current.children >= AGENT_CHILDREN_MAX) return null;
    const left = current.unitsLeft;
    // A child of a parent with a budget needs a budget of its own (review line 5).
    if (left !== null && units === null) return null;
    if (left !== null && units !== null && units > left) return null;
    const next =
      left === null || units === null
        ? { children: current.children + 1 }
        : { children: current.children + 1, unitsLeft: left - units };
    const n = await tx.update(
      "agentGrant",
      [
        { field: "id", op: "eq", value: current.id },
        { field: "unitsLeft", op: "eq", value: left },
        { field: "children", op: "eq", value: current.children },
        { field: "endedAt", op: "eq", value: null },
      ],
      next,
    );
    if (n === 1) return { ...current, ...next };
    const again = await tx.findOne("agentGrant", [{ field: "id", op: "eq", value: current.id }]);
    if (!again) return null;
    // A loss with no change of the row is no rival write, so a new try would lose again.
    if (again.unitsLeft === left && again.children === current.children && again.endedAt === null)
      return null;
    current = again;
  }
  return null;
}

/**
 * Spends `units` of the budget of `row`, the row as the caller read it.
 * `"spent"` with no storage call for `units` 0 or a grant with no budget.
 * `"ended"` for a row that is gone, ended, or past `expiresAt`. `"exhausted"`
 * for `unitsLeft` below `units`, with no write. `"busy"` after
 * `BUDGET_TRIES` lost tries, or for a loss with no change of the row (ruling
 * R22). So a lost update never allows a use, and the count never goes below 0.
 *
 * `units` is a whole number from 0 to 2147483647. Another value throws a
 * `RangeError`: it is a fault of the caller, and each answer has a meaning
 * at the use check, so no answer may stand for it.
 *
 * Each try is one `update` with `where` on `id`, `unitsLeft` as read,
 * `endedAt` null, and `expiresAt` after now. Zero rows means that the row
 * changed: read it again and try again with the new row.
 */
export async function spendUnits(
  config: ResolvedConfig,
  row: AgentGrantRow,
  units: number,
): Promise<"spent" | "exhausted" | "ended" | "busy"> {
  if (!whole(units, 0))
    throw new RangeError("spendUnits takes a whole number of units from 0 to 2147483647");
  if (units === 0) return "spent";
  let current = row;
  for (let tries = 0; tries < BUDGET_TRIES; tries++) {
    const left = current.unitsLeft;
    if (left === null) return "spent";
    const now = config.clock.now();
    if (current.endedAt !== null) return "ended";
    if (current.expiresAt.getTime() <= now.getTime()) return "ended";
    if (left < units) return "exhausted";
    const n = await config.storage.update(
      "agentGrant",
      [
        { field: "id", op: "eq", value: current.id },
        { field: "unitsLeft", op: "eq", value: left },
        { field: "endedAt", op: "eq", value: null },
        { field: "expiresAt", op: "gt", value: now },
      ],
      { unitsLeft: left - units },
    );
    if (n === 1) return "spent";
    const again = await config.storage.findOne("agentGrant", [
      { field: "id", op: "eq", value: current.id },
    ]);
    if (!again) return "ended";
    // A loss with no change of the row is no rival spend, so a new try would lose again.
    if (again.unitsLeft === left && again.endedAt === null) return "busy";
    current = again;
  }
  return "busy";
}
