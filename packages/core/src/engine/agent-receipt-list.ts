import type { ResolvedConfig } from "../config.js";
import {
  RECEIPT_HEAD_TYP,
  type ReceiptHeadClaims,
  receiptRowsHash,
} from "../primitives/canonical-json.js";
import { fail, ok, type Result } from "../result.js";
import { AGENT_RECEIPT_PAGE_MAX, type AgentReceiptJson, type AgentReceiptRow } from "../schema.js";
import { USE_UNITS_RE } from "./agent-use.js";
import { issuerOf, signToken } from "./jwt.js";
import { GRANT_ID_RE } from "./oauth-grants.js";

/**
 * The receipt read of plan 14b Task 8 (spec 6.9, contract sections 6 and
 * 7): the receipts of one agent grant of the user, by pages in `seq` order,
 * with a signed head for each page.
 */

/** One page of the receipt read. */
export interface ReceiptPage {
  /** At most `AGENT_RECEIPT_PAGE_MAX` rows, in `seq` order. */
  receipts: AgentReceiptJson[];
  /** The `seq` text of the last row when one more row exists; give it as `after`. Else null. */
  next: string | null;
  /** The signed head of the page. Null for a page with no row (ruling C17). */
  head: string | null;
}

/** The input of `listReceipts`: the form of `api.oauth.grants`, and the grant. */
export interface ReceiptPageInput {
  userId: string;
  grantId: string;
  /** The `seq` text after which the page starts, in the form of `USE_UNITS_RE`. Default `"0"`. */
  after?: string | undefined;
}

/**
 * The largest value of a 32-bit integer column. `seq` is such a column in
 * each adapter. `USE_UNITS_RE` takes up to 10 digits, so an `after` above
 * this value reads from this value: no row has a larger `seq`, and the read
 * binds no value that the column type cannot hold.
 */
const SEQ_MAX = 2_147_483_647;

/** A receipt row as the read answers it: each field by name, no `userId`, `createdAt` as ISO text. */
function jsonOf(row: AgentReceiptRow): AgentReceiptJson {
  return {
    id: row.id,
    grantId: row.grantId,
    seq: row.seq,
    rootId: row.rootId,
    clientId: row.clientId,
    actors: [...row.actors],
    tool: row.tool,
    effect: row.effect,
    source: row.source,
    units: row.units,
    detailsHash: row.detailsHash,
    summary: row.summary,
    decision: row.decision,
    reason: row.reason,
    approvalId: row.approvalId,
    createdAt: row.createdAt.toISOString(),
  };
}

/**
 * One page of the receipts of the grant `grantId` of the user `userId`,
 * after the number `after`.
 *
 * The read authorizes by `agentReceipt.userId` and reads no grant row
 * (ruling C4): a receipt outlives its grant row, so the user can still read
 * it after the sweep deletes the grant. A grant of another user, an unknown
 * grant, and a grant with no receipt after `after` give the same answer: no
 * row, `next` null, and `head` null. So the answer tells no caller that a
 * grant of another user exists. The code compares `userId` (ruling C34).
 *
 * The storage calls: one `findMany` of `agentReceipt` (`grantId` eq,
 * `seq` gt `after`, `seq` asc, `AGENT_RECEIPT_PAGE_MAX` + 1
 * rows), served by the unique key `[grantId, seq]`. The one more row sets
 * `next`. A page with rows then pays the key reads of `signToken`. A page
 * with no row signs nothing (ruling C17): core makes no signed statement
 * about rows that do not exist.
 *
 * The head is a compact JWS under the `jwtMint` key with `typ`
 * `RECEIPT_HEAD_TYP` (contract section 7). `first` and `seq` are the first
 * and the last number of the page. `rows` is `receiptRowsHash` of the
 * answered rows in their order: the one hash that `@authtempo/verify`
 * checks with `checkReceiptHead`.
 *
 * A `userId` that is not a string, a `grantId` not of the grant id form,
 * and an `after` not of the form of `USE_UNITS_RE` answer `invalid_body`
 * with no storage call.
 */
export async function listReceipts(
  config: ResolvedConfig,
  input: ReceiptPageInput,
): Promise<Result<ReceiptPage>> {
  const { userId, grantId, after } = input ?? {};
  if (typeof userId !== "string" || typeof grantId !== "string" || !GRANT_ID_RE.test(grantId))
    return fail("invalid_body");
  if (after !== undefined && (typeof after !== "string" || !USE_UNITS_RE.test(after)))
    return fail("invalid_body");
  const from = Math.min(Number(after ?? "0"), SEQ_MAX);
  // No `userId` term in the `where` (ruling C34). Each receipt of one grant holds
  // one `userId`, and the unique key `[grantId, seq]` serves this read. No index
  // holds `userId`: with the term, a read of the grant of another user scanned each
  // row of that grant, and the time grew with its size. Now the read of such a grant
  // stops at the limit. The code compares `userId` below.
  const found = await config.storage.findMany(
    "agentReceipt",
    [
      { field: "grantId", op: "eq", value: grantId },
      { field: "seq", op: "gt", value: from },
    ],
    { sort: { field: "seq", dir: "asc", notNull: true }, limit: AGENT_RECEIPT_PAGE_MAX + 1 },
  );
  // A grant of another user, or an unknown grant: the empty page, with no key read.
  if (found[0]?.userId !== userId) return ok({ receipts: [], next: null, head: null });
  // Per-row guard: no row of another `userId` is ever in an answer. Only a storage
  // fault makes such a row, because each receipt of a grant holds the `userId` of it.
  const rows = found.filter((r) => r.userId === userId);
  const receipts = rows.slice(0, AGENT_RECEIPT_PAGE_MAX).map(jsonOf);
  const first = receipts[0];
  const last = receipts.at(-1);
  if (first === undefined || last === undefined) return ok({ receipts, next: null, head: null });
  const claims: ReceiptHeadClaims = {
    iss: issuerOf(config),
    iat: Math.floor(config.clock.now().getTime() / 1000),
    gid: grantId,
    seq: last.seq,
    first: first.seq,
    rows: await receiptRowsHash(receipts),
  };
  const head = await signToken(config, RECEIPT_HEAD_TYP, { ...claims });
  return ok({
    receipts,
    next: rows.length > AGENT_RECEIPT_PAGE_MAX ? String(last.seq) : null,
    head,
  });
}
