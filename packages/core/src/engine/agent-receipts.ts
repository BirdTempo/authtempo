import type { ResolvedConfig } from "../config.js";
import { newId } from "../primitives/ids.js";
import { AGENT_RECEIPT_PREFIX, type AgentGrantRow, type AgentReceiptRow } from "../schema.js";
import type { StorageAdapter } from "../storage/port.js";
import { RECEIPT_TRIES } from "./agent-budget.js";

/**
 * The receipts of the agent grants (plan 14b, spec 6.9). A receipt number
 * comes from the update of the grant row's `seq`, and the insert of its row
 * is in the same transaction. So each number has its row, and the numbers of
 * a grant have no gap (ruling C6). Core never updates a receipt row: the
 * test "the receipts are append-only" reads the source of `engine/`.
 *
 * The lock order in each transaction (ruling P-R10): `oauthToken`,
 * `agentGrant`, `agentCanary`, `agentReceipt`. So the update of `seq` goes
 * before the insert. No function here catches an error inside a transaction.
 */

/**
 * The window of the limiter family `agents-deny:grant`, keyed by the grant id
 * (rulings C20 and C48 of plan 14b). It bounds the deny receipts of the use
 * check (Task 5) only. Past the cap, a deny writes no receipt and takes no
 * number; the event still counts it. Without it, a flood of denied calls of
 * one hijacked agent writes one row for each call. A tool trip whose action
 * changed no grant row counts on its own family, `agents-trip:grant`, with
 * `AGENT_TOOL_TRIPS` (engine/agent-trip.ts, ruling C48): so the denies of an
 * agent cannot use up the cap of its decoy calls.
 *
 * The number, set by Task 12 of plan 14b from the D1 counts of 2026-12-09
 * (head 16cd88421, Apple M5 Max, 18 cores, load 9.58, and again at head
 * 70bac441a with the fix round, load 13.30;
 * adapter-d1/test/agent-receipts-budget.test.ts): 60 stays. A deny with its
 * receipt sends more queries at the use route than a deny with none: 4 for a
 * root grant (12 against 8: the limiter call, and the number and the insert in
 * one transaction), and 5 for a child grant (the read of `actorsOf` too).
 * Past the cap it sends 1 more than a deny with none. One resource server can send 600 uses in a minute
 * (`AGENT_USE_PER_CLIENT`). So the cap keeps the receipt rows of one grant at
 * 60 a minute, 3600 an hour, a tenth of that flood, and the denies past it cost
 * 1 query each. A lower cap loses the evidence of a real burst of denies
 * sooner; a higher cap grows the rows of one hijacked agent with no gain.
 */
export const AGENT_DENY_RECEIPTS = { seconds: 60, max: 60 };

/**
 * The fields of a receipt that the caller decides. The caller makes the hash of `details`.
 * Plan 14c adds `approvalId`: the approval of the use, or null. `TripOwed` (schema.ts) holds
 * the same keys, and a test holds the two types equal.
 */
export type ReceiptDraft = Pick<
  AgentReceiptRow,
  | "tool"
  | "effect"
  | "source"
  | "units"
  | "detailsHash"
  | "summary"
  | "decision"
  | "reason"
  | "approvalId"
>;

/**
 * The agent names from the root to `row`, in path order (ruling P-R11). A
 * root sends no storage call. A child sends one read of the rows above it,
 * by `rootId` and the ids of `path`, as `actOf` (agent-delegate.ts) does. A
 * row that the read does not find leaves its name out: a deleted grant took
 * each grant below it with it. Call it before the transaction, and only when
 * a receipt is written.
 */
export async function actorsOf(config: ResolvedConfig, row: AgentGrantRow): Promise<string[]> {
  const above = row.path.split("/").filter((id) => id.length > 0 && id !== row.id);
  if (above.length === 0) return [row.agentName];
  const rows = await config.storage.findMany("agentGrant", [
    { field: "rootId", op: "eq", value: row.rootId },
    { field: "id", op: "in", value: above },
  ]);
  const names = new Map(rows.map((r) => [r.id, r.agentName]));
  const found = above.flatMap((id) => {
    const name = names.get(id);
    return name === undefined ? [] : [name];
  });
  return [...found, row.agentName];
}

/**
 * Inserts the receipt `seq` of `row` in the caller's transaction `tx`, after
 * the update that took the number. Each field of the draft is copied by its
 * name, so another key of the caller's object never reaches the row.
 */
export function insertReceipt(
  tx: StorageAdapter,
  row: AgentGrantRow,
  seq: number,
  actors: string[],
  draft: ReceiptDraft,
  now: Date,
): Promise<AgentReceiptRow> {
  return tx.create("agentReceipt", {
    id: AGENT_RECEIPT_PREFIX + newId(now),
    grantId: row.id,
    seq,
    rootId: row.rootId,
    userId: row.userId,
    clientId: row.clientId,
    actors,
    tool: draft.tool,
    effect: draft.effect,
    source: draft.source,
    units: draft.units,
    detailsHash: draft.detailsHash,
    summary: draft.summary,
    decision: draft.decision,
    reason: draft.reason,
    approvalId: draft.approvalId,
    createdAt: now,
    updatedAt: now,
  });
}

/**
 * Takes the number after `seq` of the grant `grantId` in the transaction
 * `tx`: one update of `seq` alone, with `where` on `id` and `seq` as read.
 * Answers the number. A lost update reads the row again in `tx`: `"gone"`
 * for no row, or the `seq` that the row holds now, for the caller to try
 * again. The read after a loss is the third statement of a try on D1 (the
 * comment of `RECEIPT_TRIES`).
 */
export async function takeNumber(
  tx: StorageAdapter,
  grantId: string,
  seq: number,
): Promise<{ took: number } | { seq: number } | "gone"> {
  const n = await tx.update(
    "agentGrant",
    [
      { field: "id", op: "eq", value: grantId },
      { field: "seq", op: "eq", value: seq },
    ],
    { seq: seq + 1 },
  );
  if (n === 1) return { took: seq + 1 };
  const again = await tx.findOne("agentGrant", [{ field: "id", op: "eq", value: grantId }]);
  return again === null ? "gone" : { seq: again.seq };
}

/**
 * Writes the receipt of a deny or a trip of `row`, the row as the caller
 * read it. It takes no unit and checks no end: an ended grant gets the
 * receipt of its deny. Each try is one transaction: the update of `seq`
 * alone, then the insert (`takeNumber`, `insertReceipt`). A lost try reads
 * again and tries with the new `seq`. Answers `"written"`, `"gone"` for a
 * grant that a delete removed, or `"busy"` after `opts.tries` lost tries,
 * or for a loss with no change of `seq`. So a lost update never leaves a
 * number with no row. An error of the insert undoes the number and goes to
 * the caller.
 *
 * `opts.tries`: the most tries, default `RECEIPT_TRIES`. The use check passes
 * the tries that stay in the query budget of the use (ruling C38). With 0 it
 * answers `"busy"` with no storage call. `opts.actors`: the actors that the
 * caller read already, so `actorsOf` runs one time for one use.
 */
export async function appendReceipt(
  config: ResolvedConfig,
  row: AgentGrantRow,
  draft: ReceiptDraft,
  opts: { tries?: number; actors?: string[] } = {},
): Promise<"written" | "gone" | "busy"> {
  const most = opts.tries ?? RECEIPT_TRIES;
  if (most <= 0) return "busy";
  const actors = opts.actors ?? (await actorsOf(config, row));
  let seq = row.seq;
  for (let tries = 0; tries < most; tries++) {
    const now = config.clock.now();
    const got = await config.storage.transaction(async (tx) => {
      const taken = await takeNumber(tx, row.id, seq);
      if (taken === "gone" || "seq" in taken) return taken;
      await insertReceipt(tx, row, taken.took, actors, draft, now);
      return "written" as const;
    });
    if (got === "written" || got === "gone") return got;
    // A loss with no change of `seq` is no rival number, so a new try would lose again.
    if (got.seq === seq) return "busy";
    seq = got.seq;
  }
  return "busy";
}

/**
 * A receipt lost each number try that it had (`appendReceipt` or the spend
 * answered "busy", or the query budget of the use left no try). Its name goes
 * to the line `agents.receipt_failed`.
 */
export class ReceiptBusyError extends Error {
  constructor() {
    super("the receipt lost each number try");
    this.name = "ReceiptBusyError";
  }
}

/** The grant row was gone at the receipt (`appendReceipt` answered "gone"). Its name goes to the log line. */
export class ReceiptGoneError extends Error {
  constructor() {
    super("appendReceipt answered gone");
    this.name = "ReceiptGoneError";
  }
}

/**
 * The fault line of one receipt that was not written (ruling C33): a trip
 * receipt, a deny receipt, or the receipt of a recorded spend. `failure` is
 * the thrown value or a `Receipt...Error`. A deny past the cap of C20 is a
 * rule, not a fault: it does not come here.
 */
export function receiptFailed(config: ResolvedConfig, grantId: string, failure: unknown): void {
  config.observe.emit({ name: "agents.receipt_failed", rowId: grantId, errorName: failure });
}

/**
 * `appendReceipt` for a receipt that follows a decision already made: a trip
 * (ruling C27) or a deny. A receipt that cannot be written (`"busy"`,
 * `"gone"`, or a throw) leaves the decision as it is and writes the line
 * `agents.receipt_failed`; nothing throws to the caller. The numbers keep no
 * gap: the insert and its number are one transaction.
 */
export async function appendOrReport(
  config: ResolvedConfig,
  row: AgentGrantRow,
  draft: ReceiptDraft,
  opts: { tries?: number; actors?: string[] } = {},
): Promise<void> {
  let failure: unknown = null;
  try {
    const answer = await appendReceipt(config, row, draft, opts);
    if (answer === "busy") failure = new ReceiptBusyError();
    else if (answer === "gone") failure = new ReceiptGoneError();
  } catch (e) {
    failure = e;
  }
  if (failure !== null) receiptFailed(config, row.id, failure);
}
