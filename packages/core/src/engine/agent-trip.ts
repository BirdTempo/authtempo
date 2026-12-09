import type { ResolvedConfig } from "../config.js";
import {
  AGENT_CANARY_MARK,
  type AgentGrantRow,
  type CanaryReader,
  type CanaryShape,
  type CanaryTripAction,
  type CanaryVia,
} from "../schema.js";
import type { StorageAdapter } from "../storage/port.js";
import { RECEIPT_TRIES } from "./agent-budget.js";
import { endGrants, taintGrants } from "./agent-grants.js";
import { actorsOf, insertReceipt, type ReceiptDraft, takeNumber } from "./agent-receipts.js";
import { runAfter } from "./hooks.js";
import { sendNotice } from "./notices.js";

/**
 * The trip of an agent grant (plan 14b, spec 6.6). A canary credential that
 * a reader finds after the real check fails, or a call of a decoy tool at
 * the use check, applies `agents.canary.onTrip` to the grant and each grant
 * below it. This file keeps the promise "a canary trip ends the grant": the
 * end commits before the event, the hook, and the notice, and none of them
 * can undo it.
 */

/**
 * One trip. `via`: a canary credential or a decoy tool. `reader`: the reader
 * that found it. `shape`: the form of a canary credential, null for a tool.
 * `canaryId`: the canary row of a credential, null for a tool. `use`: the
 * draft of the use of a decoy tool, null for a credential.
 */
export interface Trip {
  via: CanaryVia;
  reader: CanaryReader;
  shape: CanaryShape | null;
  canaryId: string | null;
  use: ReceiptDraft | null;
}

/** A parallel trip marked the canary first: a throw, so the transaction undoes each write of this trip. */
class LostTripError extends Error {}

/** No number after `RECEIPT_TRIES` tries: a throw, so the transaction undoes the action and the mark. */
class TripBusyError extends Error {
  constructor() {
    super("tripGrant: other receipts took each number of RECEIPT_TRIES tries");
    this.name = "TripBusyError";
  }
}

/**
 * The receipt of a trip (ruling P-R14). A credential: the tool
 * `AGENT_CANARY_MARK`, and no effect, source, summary, or hash. A tool: the
 * tool, effect, source, summary, and hash of the use. Both: units 0, the
 * decision `"trip"`, and the action as the reason.
 */
function tripReceipt(trip: Trip, action: CanaryTripAction): ReceiptDraft {
  const use = trip.use;
  return {
    tool: use === null ? AGENT_CANARY_MARK : use.tool,
    effect: use === null ? null : use.effect,
    source: use === null ? null : use.source,
    summary: use === null ? null : use.summary,
    detailsHash: use === null ? null : use.detailsHash,
    units: 0,
    decision: "trip",
    reason: action,
  };
}

/**
 * The next number of `row` in the trip transaction `tx`, or null for a grant
 * that a delete removed. Each lost try reads `seq` again in `tx`. After
 * `RECEIPT_TRIES` lost tries, or a loss with no change of `seq`, it throws,
 * and the trip fails as a whole. So no number goes without its row.
 */
async function tripNumber(tx: StorageAdapter, row: AgentGrantRow): Promise<number | null> {
  let seq = row.seq;
  for (let tries = 0; tries < RECEIPT_TRIES; tries++) {
    const taken = await takeNumber(tx, row.id, seq);
    if (taken === "gone") return null;
    if ("took" in taken) return taken.took;
    if (taken.seq === seq) break;
    seq = taken.seq;
  }
  throw new TripBusyError();
}

/** The event of each trip: also of a trip that does not signal (ruling P-R1). No `shape` for a tool (ruling C22). */
function emitTripped(config: ResolvedConfig, trip: Trip, action: CanaryTripAction): void {
  config.observe.emit({
    name: "agents.canary_tripped",
    via: trip.via,
    reader: trip.reader,
    action,
    ...(trip.via === "credential" && trip.shape !== null ? { shape: trip.shape } : {}),
  });
}

/** The event of one committed run of the action that changed rows (final review M3 of plan 14a). */
function emitChanged(config: ResolvedConfig, action: CanaryTripAction, count: number): void {
  if (count === 0) return;
  if (action === "end") config.observe.emit({ name: "agents.end", reason: "canary", count });
  else if (action === "read-only") config.observe.emit({ name: "agents.taint", change: "set" });
}

/**
 * Applies a trip to `row`, the grant row that the reader read, and answers
 * whether it signalled and the action. Ruling P-R1:
 *
 * - A credential trip signals when its update of `trippedAt` (where null)
 *   changes one row. One read of the canary goes first. A canary that
 *   tripped before, or that a delete removed, emits the event only and
 *   writes nothing, so a flood of a stolen value writes no row and sends no
 *   mail.
 * - A tool trip signals at each call. It sends the notice only when the
 *   action changed a grant row.
 *
 * One transaction, in the lock order of ruling P-R10 (`agentGrant`,
 * `agentCanary`, `agentReceipt`): the action (`endGrants` with the reason
 * `"canary"` and `endedBy` null, `taintGrants` with the mark
 * `AGENT_CANARY_MARK`, or nothing for `"report"`); the receipt number (with
 * `agents.receipts` on); the update of `trippedAt` of a credential; the
 * receipt insert. A credential that a parallel trip marked first undoes the
 * transaction and answers as a later trip. The read of `actorsOf` goes
 * before the transaction (ruling P-R11). A trip receipt does not pass the
 * limiter of a deny receipt (ruling C20).
 *
 * After the commit: the event of each run that changed rows, the second run
 * of the action (ruling R18 of plan 14a), the event `agents.canary_tripped`,
 * the hook `agents.tripped`, and the notice. A throw of the hook writes one
 * line and does not change the answer. The notice reads the user once; a
 * user that the account delete removed gets no mail (ruling C24), and
 * `account.notices: false` sends none.
 *
 * With `agents.canary` false (or `agents` off), no reader looks a value up,
 * and the use check applies no action (ruling P-R15). A call here then
 * writes nothing, emits nothing, and answers no signal with the action
 * `"report"`, the action that changes no grant.
 */
export async function tripGrant(
  config: ResolvedConfig,
  row: AgentGrantRow,
  trip: Trip,
): Promise<{ signal: boolean; action: CanaryTripAction }> {
  const agents = config.agents;
  if (agents === null || agents.canary === null) return { signal: false, action: "report" };
  const action = agents.canary.onTrip;
  const canaryId = trip.via === "credential" ? trip.canaryId : null;
  if (canaryId !== null) {
    const canary = await config.storage.findOne("agentCanary", [
      { field: "id", op: "eq", value: canaryId },
    ]);
    if (canary === null || canary.trippedAt !== null) {
      emitTripped(config, trip, action);
      return { signal: false, action };
    }
  }
  const record = agents.receipts !== null;
  const actors = record ? await actorsOf(config, row) : [];
  const draft = tripReceipt(trip, action);
  const now = config.clock.now();
  const tree = { rootId: row.rootId, path: row.path };
  const act = (s: StorageAdapter): Promise<number> =>
    action === "end"
      ? endGrants(s, tree, { reason: "canary", by: null, at: now })
      : action === "read-only"
        ? taintGrants(s, tree, { at: now, by: AGENT_CANARY_MARK })
        : Promise.resolve(0);
  let first: number;
  try {
    first = await config.storage.transaction(async (tx) => {
      const changed = await act(tx);
      const seq = record ? await tripNumber(tx, row) : null;
      if (canaryId !== null) {
        const n = await tx.update(
          "agentCanary",
          [
            { field: "id", op: "eq", value: canaryId },
            { field: "trippedAt", op: "eq", value: null },
          ],
          { trippedAt: now, updatedAt: now },
        );
        if (n === 0) throw new LostTripError();
      }
      if (seq !== null) await insertReceipt(tx, row, seq, actors, draft, now);
      return changed;
    });
  } catch (e) {
    if (!(e instanceof LostTripError)) throw e;
    emitTripped(config, trip, action);
    return { signal: false, action };
  }
  emitChanged(config, action, first);
  // Ruling R18: on Postgres one update does not see a child that commits while it runs.
  const second = action === "report" ? 0 : await act(config.storage);
  emitChanged(config, action, second);
  emitTripped(config, trip, action);
  await runAfter(
    config.observe,
    "agents.tripped",
    config.hooks.agents.tripped,
    {
      grantId: row.id,
      rootId: row.rootId,
      userId: row.userId,
      clientId: row.clientId,
      via: trip.via,
      reader: trip.reader,
      action,
      at: now,
    },
    row.id,
  );
  if (trip.via === "credential" || first + second > 0) await noticeOf(config, row.userId);
  return { signal: true, action };
}

/** The notice `agent_tripped`, after one read of the user. No user row, no mail (ruling C24). */
async function noticeOf(config: ResolvedConfig, userId: string): Promise<void> {
  if (config.account.notices === null) return;
  const user = await config.storage.findOne("user", [{ field: "id", op: "eq", value: userId }]);
  if (user === null) return;
  await sendNotice(config, {
    event: "agent_tripped",
    email: user.email,
    ip: null,
    userAgent: null,
  });
}
