import type { AgentReceiptJson } from "@authtempo/core";
import {
  decodeJws,
  RECEIPT_HEAD_TYP,
  receiptRowsHash,
  verifyJws,
} from "@authtempo/core/credentials";
import type { KeyCache } from "./jwks.js";

/**
 * The check of a signed receipt head (plan 14b Task 10, contract section 7).
 * Core signs a head over each page of the receipt read with the key of
 * `jwtMint`. A resource server or an auditor holds a page against its head
 * here, with the key set of the verifier. The rows hash comes from
 * `receiptRowsHash` of `@authtempo/core/credentials`, the one source that
 * core signs with.
 */

/** The input of `Verifier.checkReceiptHead`: the `head` and the `receipts` of one page. */
export interface ReceiptHeadInput {
  /** The head of the page. A page with `head` null has no rows, so it has nothing to check. */
  head: string;
  /** The rows of the page, in the order of the read. */
  receipts: readonly AgentReceiptJson[];
}

/**
 * The answer of `Verifier.checkReceiptHead`. `ok` names the grant and the
 * first and the last number of the page. Else the reason:
 * - `signature`: the head is no JWS that a key of the issuer signed.
 * - `claims`: the head is no receipt head of the issuer, or it covers
 *   another grant or other numbers. An empty page answers `claims` too.
 * - `rows`: the rows differ from the rows that the head covers.
 * - `gap`: the rows are the rows that the head covers, but a number of the
 *   page is not one more than the number before it. Core signed a page with
 *   a hole: the page is authentic but not whole.
 */
export type ReceiptHeadCheck =
  | { ok: true; grantId: string; first: number; last: number }
  | { ok: false; reason: "signature" | "claims" | "rows" | "gap" };

const fail = (reason: "signature" | "claims" | "rows" | "gap"): ReceiptHeadCheck => ({
  ok: false,
  reason,
});

/** A receipt number: a whole number from 1. */
const isSeq = (value: unknown): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 1;

/**
 * The check, in this order:
 * 1. An empty list answers `claims` (ruling C17): a head never covers no rows.
 * 2. The header `typ` is `RECEIPT_HEAD_TYP`, else `claims`. So an access
 *    token or a session JWT of the same key is never a head.
 * 3. The signature, by the path of the access token check: the key of the
 *    `kid` in the key set, and `verifyJws`. That needs the `alg` of the
 *    header to equal the `alg` of the key, so `none` and a key of another
 *    algorithm fail. Else `signature`.
 * 4. `iss` is the issuer of the verifier, and the claims have their forms,
 *    else `claims`.
 * 5. Each row names the grant `gid`; `first` and `seq` are the numbers of the
 *    first and the last row. Else `claims`: a head of another grant or of
 *    another page (a replay).
 * 6. `rows` equals `receiptRowsHash` of the list, else `rows`. So a row
 *    that was removed, added, or changed after core signed answers `rows`.
 * 7. Each number is one more than the number before it, else `gap`. The
 *    rows are the ones that core signed, so the page is authentic but not
 *    whole: on D1 and SQLite a failed insert can leave a number with no row.
 *
 * A key set that does not answer is no verdict: the promise rejects.
 */
export async function checkReceiptHead(
  input: ReceiptHeadInput,
  issuer: string,
  keys: KeyCache,
): Promise<ReceiptHeadCheck> {
  const { head, receipts } = input;
  if (!Array.isArray(receipts) || receipts.length === 0) return fail("claims");
  const d = typeof head === "string" ? decodeJws(head) : null;
  if (d === null) return fail("signature");
  if (d.header.typ !== RECEIPT_HEAD_TYP) return fail("claims");
  const k = await keys.key(d.header.kid);
  if (!k.ok)
    throw new Error(
      `authtempo verify: the key set did not answer (${k.code} ${k.status}), so the head has no verdict`,
    );
  if (k.value === null || !(await verifyJws(d, k.value))) return fail("signature");
  const { iss, iat, gid, first, seq, rows } = d.payload;
  if (
    iss !== issuer ||
    typeof iat !== "number" ||
    typeof gid !== "string" ||
    !isSeq(first) ||
    !isSeq(seq) ||
    seq < first ||
    typeof rows !== "string"
  )
    return fail("claims");
  const firstRow = receipts[0];
  const lastRow = receipts[receipts.length - 1];
  if (receipts.some((r) => r?.grantId !== gid) || firstRow?.seq !== first || lastRow?.seq !== seq)
    return fail("claims");
  // The rows come before the numbers (final review 1, finding 1). A removed or changed row then
  // answers `rows`, and `gap` means only that core signed these rows with a hole in them.
  let hash: string;
  try {
    hash = await receiptRowsHash(receipts);
  } catch {
    // A row with no canonical JSON form is no row that core signed.
    return fail("rows");
  }
  if (hash !== rows) return fail("rows");
  for (let i = 1; i < receipts.length; i++)
    if (receipts[i]?.seq !== (receipts[i - 1]?.seq as number) + 1) return fail("gap");
  return { ok: true, grantId: gid, first, last: seq };
}
