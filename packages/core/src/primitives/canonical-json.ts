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
 * The deepest nesting of arrays and objects that has a canonical form. The
 * limit also ends a cycle: a cycle nests with no end, so it passes the limit.
 * A value that two places share and that is not a cycle has a form.
 */
const MAX_DEPTH = 64;

/** One open array or object of the walk. `keys` is null for an array. */
interface Frame {
  node: object;
  keys: readonly string[] | null;
  at: number;
}

/**
 * The RFC 8785 text of a JSON value, or null when the value has no JSON form:
 * `undefined` at any place (an array hole too), a function, a symbol, a
 * bigint, NaN, an infinity, a lone surrogate in a key or a string, an object
 * that is not plain or an array (a Date too), a cycle, or a depth above 64.
 * The walk uses a stack, so a deep value cannot overflow the call stack.
 */
export function canonicalJson(value: unknown): string | null {
  const out: string[] = [];
  const stack: Frame[] = [];
  if (!emit(value, out, stack)) return null;
  while (stack.length > 0) {
    const frame = stack[stack.length - 1] as Frame;
    const size = frame.keys === null ? (frame.node as unknown[]).length : frame.keys.length;
    if (frame.at === size) {
      out.push(frame.keys === null ? "]" : "}");
      stack.pop();
      continue;
    }
    if (frame.at > 0) out.push(",");
    let item: unknown;
    if (frame.keys === null) {
      item = (frame.node as unknown[])[frame.at];
    } else {
      const key = frame.keys[frame.at] as string;
      const text = stringText(key);
      if (text === null) return null;
      out.push(text, ":");
      item = (frame.node as Record<string, unknown>)[key];
    }
    frame.at++;
    if (!emit(item, out, stack)) return null;
  }
  return out.join("");
}

/**
 * Writes a scalar, or opens an array or an object on the stack. False when
 * the value has no JSON form.
 */
function emit(value: unknown, out: string[], stack: Frame[]): boolean {
  switch (typeof value) {
    case "string": {
      const text = stringText(value);
      if (text === null) return false;
      out.push(text);
      return true;
    }
    case "number":
      if (!Number.isFinite(value)) return false;
      // Number::toString of ECMAScript (RFC 8785 section 3.2.2.3). It writes minus zero as "0".
      out.push(String(value));
      return true;
    case "boolean":
      out.push(value ? "true" : "false");
      return true;
    case "object": {
      if (value === null) {
        out.push("null");
        return true;
      }
      if (stack.length === MAX_DEPTH) return false;
      if (Array.isArray(value)) {
        out.push("[");
        stack.push({ node: value, keys: null, at: 0 });
      } else {
        const proto = Object.getPrototypeOf(value) as unknown;
        if (proto !== Object.prototype && proto !== null) return false;
        out.push("{");
        stack.push({ node: value, keys: Object.keys(value).sort(byCodeUnits), at: 0 });
      }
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
 * when the value has no canonical form.
 */
export async function detailsHashOf(value: unknown): Promise<string | null> {
  const text = canonicalJson(value);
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
