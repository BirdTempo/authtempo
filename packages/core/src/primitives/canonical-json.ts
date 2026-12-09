import { sha256Hex } from "./crypto.js";

/**
 * Canonical JSON (RFC 8785, the JSON Canonicalization Scheme) and the claims
 * of a signed receipt head (plan 14b Task 1, contract sections 5 and 7).
 * Core and `@authtempo/verify` hash with this one module, so the two sides
 * cannot drift. RFC 8785 sections 3.2 and Appendix B were read on 2026-12-09
 * (https://www.rfc-editor.org/rfc/rfc8785.txt).
 *
 * The rules of RFC 8785 section 3.2:
 * - 3.2.1: no white space between the tokens.
 * - 3.2.2.2: a string has the escapes of ECMAScript JSON.stringify only. A
 *   control character U+0000 to U+001F is `\b`, `\t`, `\n`, `\f`, `\r`, or a
 *   lowercase `\u00hh`; `"` and `\` take a backslash; each other character
 *   is raw. A lone surrogate has no form.
 * - 3.2.2.3: a number has the form of ECMAScript Number::toString. NaN and
 *   an infinity have no form. Minus zero is `0`.
 * - 3.2.3: object keys sort by their UTF-16 code units as unsigned integers,
 *   with no locale. Array order does not change.
 * - 3.2.4: the bytes are the UTF-8 of the text.
 *
 * The input is a parsed value. For a repeated key, JSON.parse keeps the last
 * value, so the hash covers the value that core read, not the sent text.
 */

/**
 * The deepest nesting of arrays and objects that has a canonical form. A value
 * that two places share and that is not a cycle has a form. The ancestor set
 * of the walk ends a cycle at its first repeat; the limit is the second bound.
 */
const MAX_DEPTH = 64;

/** One open array or object of the walk. `keys` is null for an array. */
interface Frame {
  node: object;
  keys: readonly string[] | null;
  at: number;
}

/** The state of one walk: the pieces, the bytes so far, the budget, and the open nodes. */
interface Walk {
  out: string[];
  bytes: number;
  maxBytes: number;
  stack: Frame[];
  ancestors: Set<object>;
}

/**
 * The RFC 8785 text of a JSON value, or null when the value has no JSON form:
 * `undefined` at any place (an array hole too), a function, a symbol, a
 * bigint, NaN, an infinity, a lone surrogate in a key or a string, an object
 * that is not plain or an array (a Date too), a cycle, or a depth above 64.
 * A getter that throws and a revoked Proxy also give null: the value has no
 * form that the walk can read.
 *
 * With `maxBytes`, the result is null as soon as the text passes `maxBytes`
 * UTF-8 bytes. The walk counts the bytes while it writes, so it stops early
 * and never builds a text much larger than the budget. Without `maxBytes`
 * the size has no limit.
 *
 * The walk uses a stack, so a deep value cannot overflow the call stack.
 */
export function canonicalJson(value: unknown, maxBytes?: number): string | null {
  try {
    return walk(value, maxBytes ?? Number.POSITIVE_INFINITY);
  } catch {
    // A getter or a Proxy trap threw. In-process values only.
    return null;
  }
}

function walk(value: unknown, maxBytes: number): string | null {
  const w: Walk = { out: [], bytes: 0, maxBytes, stack: [], ancestors: new Set() };
  if (!emit(value, w)) return null;
  const { stack, ancestors } = w;
  while (stack.length > 0) {
    const frame = stack[stack.length - 1] as Frame;
    const size = frame.keys === null ? (frame.node as unknown[]).length : frame.keys.length;
    if (frame.at === size) {
      if (!write(w, frame.keys === null ? "]" : "}")) return null;
      stack.pop();
      ancestors.delete(frame.node);
      continue;
    }
    if (frame.at > 0 && !write(w, ",")) return null;
    let item: unknown;
    if (frame.keys === null) {
      item = (frame.node as unknown[])[frame.at];
    } else {
      const key = frame.keys[frame.at] as string;
      const text = stringText(key);
      if (text === null || !write(w, text) || !write(w, ":")) return null;
      item = (frame.node as Record<string, unknown>)[key];
    }
    frame.at++;
    if (!emit(item, w)) return null;
  }
  return w.out.join("");
}

/** Adds a piece to the text. False when the text passes the byte budget. */
function write(w: Walk, piece: string): boolean {
  w.bytes += utf8Length(piece);
  if (w.bytes > w.maxBytes) return false;
  w.out.push(piece);
  return true;
}

/**
 * The UTF-8 bytes of a well-formed string. A pair of surrogates is one
 * character of four bytes. The callers pass no lone surrogate.
 */
function utf8Length(text: string): number {
  let bytes = 0;
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i);
    if (unit < 0x80) bytes += 1;
    else if (unit < 0x800) bytes += 2;
    else if (unit >= 0xd800 && unit <= 0xdbff) {
      bytes += 4;
      i++;
    } else bytes += 3;
  }
  return bytes;
}

/**
 * Writes a scalar, or opens an array or an object on the stack. False when
 * the value has no JSON form, or when the text passes the byte budget.
 */
function emit(value: unknown, w: Walk): boolean {
  switch (typeof value) {
    case "string": {
      const text = stringText(value);
      return text !== null && write(w, text);
    }
    case "number":
      if (!Number.isFinite(value)) return false;
      // Number::toString of ECMAScript (RFC 8785 section 3.2.2.3). It writes minus zero as "0".
      return write(w, String(value));
    case "boolean":
      return write(w, value ? "true" : "false");
    case "object": {
      if (value === null) return write(w, "null");
      if (w.stack.length === MAX_DEPTH) return false;
      // A node that is open already is a cycle. A shared node that is closed is not.
      if (w.ancestors.has(value)) return false;
      if (Array.isArray(value)) {
        if (!write(w, "[")) return false;
        w.stack.push({ node: value, keys: null, at: 0 });
      } else {
        const proto = Object.getPrototypeOf(value) as unknown;
        if (proto !== Object.prototype && proto !== null) return false;
        if (!write(w, "{")) return false;
        w.stack.push({ node: value, keys: Object.keys(value).sort(byCodeUnits), at: 0 });
      }
      w.ancestors.add(value);
      return true;
    }
    default:
      // undefined, a function, a symbol, and a bigint have no JSON form.
      return false;
  }
}

/**
 * The order of RFC 8785 section 3.2.3. The `<` of ECMAScript compares two
 * strings by their UTF-16 code units, with no locale.
 */
function byCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * The quoted text of a string, or null for a lone surrogate (RFC 8785
 * section 3.2.2.2). JSON.stringify of ECMAScript writes the escapes of that
 * section for a well-formed string; the test vectors of the RFC hold it.
 */
function stringText(value: string): string | null {
  if (/\p{Cs}/u.test(value)) return null;
  return JSON.stringify(value);
}

/** The UTF-8 bytes of a canonical text (RFC 8785 section 3.2.4). */
export function canonicalBytes(text: string): number {
  return new TextEncoder().encode(text).length;
}

/**
 * The SHA-256 hex of the canonical JSON of the `details` of a use, or null
 * when the value has no canonical form, or when its text passes `maxBytes`
 * UTF-8 bytes (see `canonicalJson`).
 */
export async function detailsHashOf(value: unknown, maxBytes?: number): Promise<string | null> {
  const text = canonicalJson(value, maxBytes);
  return text === null ? null : sha256Hex(text);
}

/**
 * The SHA-256 hex of the canonical JSON of the receipt rows of one page, in
 * the given order: the `rows` claim of a head. The callers pass the rows of
 * the read (`AgentReceiptJson`) in `seq` order. It throws a TypeError when
 * the rows have no canonical form, because a head must cover each row.
 */
export async function receiptRowsHash(rows: readonly object[]): Promise<string> {
  const text = canonicalJson(rows);
  if (text === null) throw new TypeError("the receipt rows have no canonical JSON form");
  return sha256Hex(text);
}

/** The header `typ` of a signed receipt head (contract section 7). */
export const RECEIPT_HEAD_TYP = "agent-receipts+jwt";

/**
 * The claims of a signed receipt head (contract section 7). A page with no
 * rows has no head (ruling C17), so each claim has a value.
 */
export interface ReceiptHeadClaims {
  /** The issuer: the instance that signs the head. */
  iss: string;
  /** The time of the signature, in seconds. */
  iat: number;
  /** The grant id of the page. */
  gid: string;
  /** The last `seq` of the page. */
  seq: number;
  /** The first `seq` of the page. */
  first: number;
  /** The SHA-256 hex of the canonical JSON of the page's rows, in `seq` order (`receiptRowsHash`). */
  rows: string;
}
