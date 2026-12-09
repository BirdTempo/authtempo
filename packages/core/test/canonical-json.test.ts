import { describe, expect, it } from "vitest";
import * as credentials from "../src/credentials.js";
import {
  canonicalBytes,
  canonicalJson,
  detailsHashOf,
  RECEIPT_HEAD_TYP,
  type ReceiptHeadClaims,
  receiptRowsHash,
} from "../src/primitives/canonical-json.js";
import { sha256Hex } from "../src/primitives/crypto.js";

/**
 * The vectors come from the text of RFC 8785 (JSON Canonicalization Scheme),
 * read on 2026-12-09 at https://www.rfc-editor.org/rfc/rfc8785.txt: the
 * samples of section 3.2 and the table of Appendix B.
 */

/** The double of an IEEE 754 bit pattern in 16 hex digits. */
function ieee(hex: string): number {
  const view = new DataView(new ArrayBuffer(8));
  view.setUint32(0, Number.parseInt(hex.slice(0, 8), 16));
  view.setUint32(4, Number.parseInt(hex.slice(8), 16));
  return view.getFloat64(0);
}

/**
 * The JSON escape of one UTF-16 code unit, in six characters. The test builds
 * each escape at run time, so an editor cannot turn it into the raw character.
 */
function u(hex: string): string {
  return `\\u${hex}`;
}

/** Appendix B, Table 1: the bit pattern and the JSON text. An empty text is a value with no JSON form. */
const APPENDIX_B: readonly (readonly [string, string])[] = [
  ["0000000000000000", "0"],
  ["8000000000000000", "0"],
  ["0000000000000001", "5e-324"],
  ["8000000000000001", "-5e-324"],
  ["7fefffffffffffff", "1.7976931348623157e+308"],
  ["ffefffffffffffff", "-1.7976931348623157e+308"],
  ["4340000000000000", "9007199254740992"],
  ["c340000000000000", "-9007199254740992"],
  ["4430000000000000", "295147905179352830000"],
  ["7fffffffffffffff", ""],
  ["7ff0000000000000", ""],
  ["44b52d02c7e14af5", "9.999999999999997e+22"],
  ["44b52d02c7e14af6", "1e+23"],
  ["44b52d02c7e14af7", "1.0000000000000001e+23"],
  ["444b1ae4d6e2ef4e", "999999999999999700000"],
  ["444b1ae4d6e2ef4f", "999999999999999900000"],
  ["444b1ae4d6e2ef50", "1e+21"],
  ["3eb0c6f7a0b5ed8c", "9.999999999999997e-7"],
  ["3eb0c6f7a0b5ed8d", "0.000001"],
  ["41b3de4355555553", "333333333.3333332"],
  ["41b3de4355555554", "333333333.33333325"],
  ["41b3de4355555555", "333333333.3333333"],
  ["41b3de4355555556", "333333333.3333334"],
  ["41b3de4355555557", "333333333.33333343"],
  ["becbf647612f3696", "-0.0000033333333333333333"],
  ["43143ff3c1cb0959", "1424953923781206.2"],
];

/** The input of RFC 8785 section 3.2.2, as JSON text. */
const SECTION_322_INPUT = `{
  "numbers": [333333333.33333329, 1E30, 4.50,
              2e-3, 0.000000000000000000000000001],
  "string": "${u("20ac")}$${u("000F")}${u("000a")}A'${u("0042")}${u("0022")}${u("005c")}\\\\\\"\\/",
  "literals": [null, true, false]
}`;

/** The canonical text of RFC 8785 section 3.2.3, with the line wrap of the RFC taken out. */
const SECTION_323_TEXT = `{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$${u("000f")}\\nA'B\\"\\\\\\\\\\"/"}`;

/** The UTF-8 bytes of RFC 8785 section 3.2.4, in hex. */
const SECTION_324_BYTES = [
  "7b 22 6c 69 74 65 72 61 6c 73 22 3a 5b 6e 75 6c 6c 2c 74 72",
  "75 65 2c 66 61 6c 73 65 5d 2c 22 6e 75 6d 62 65 72 73 22 3a",
  "5b 33 33 33 33 33 33 33 33 33 2e 33 33 33 33 33 33 33 2c 31",
  "65 2b 33 30 2c 34 2e 35 2c 30 2e 30 30 32 2c 31 65 2d 32 37",
  "5d 2c 22 73 74 72 69 6e 67 22 3a 22 e2 82 ac 24 5c 75 30 30",
  "30 66 5c 6e 41 27 42 5c 22 5c 5c 5c 5c 5c 22 2f 22 7d",
].join(" ");

/** The sort data of RFC 8785 section 3.2.3, as JSON text. */
const SECTION_323_SORT = `{
  "${u("20ac")}": "Euro Sign",
  "\\r": "Carriage Return",
  "${u("fb33")}": "Hebrew Letter Dalet With Dagesh",
  "1": "One",
  "${u("d83d")}${u("de00")}": "Emoji: Grinning Face",
  "${u("0080")}": "Control",
  "${u("00f6")}": "Latin Small Letter O With Diaeresis"
}`;

/** `n` arrays, each inside the next. */
function nested(n: number): unknown {
  let value: unknown = [];
  for (let i = 1; i < n; i++) value = [value];
  return value;
}

/** Two receipt rows in the JSON form of contract 3.2 (`AgentReceiptJson`). */
const ROW_1 = {
  id: "ar_01",
  grantId: "ag_01",
  seq: 1,
  rootId: "ag_01",
  clientId: "cl_01",
  actors: ["planner"],
  tool: "files.write",
  effect: "write",
  source: "trusted",
  units: 1,
  detailsHash: null,
  summary: "Write the plan",
  decision: "allow",
  reason: null,
  approvalId: null,
  createdAt: "2026-12-09T10:00:00.000Z",
};
const ROW_2 = {
  ...ROW_1,
  id: "ar_02",
  seq: 2,
  tool: "files.read",
  effect: "read",
  units: 0,
  summary: null,
  createdAt: "2026-12-09T10:00:01.000Z",
};

describe("canonical JSON (RFC 8785) and the receipt head claims (plan 14b Task 1)", () => {
  it("key order: sorts the keys of an object", () => {
    expect(canonicalJson({ b: 1, a: [true, null] })).toBe('{"a":[true,null],"b":1}');
  });

  it("UTF-16 order: sorts the keys by UTF-16 code units", () => {
    const text = canonicalJson({ "€": 1, "\r": 2, "😀": 3, "1": 4 });
    expect(text).toBe('{"\\r":2,"1":4,"€":1,"😀":3}');
  });

  it("numbers: writes each number in the ECMAScript form", () => {
    // The six values of the case row. Biome refuses the literal 333333333.33333329,
    // because it loses precision, so JSON.parse reads the same text.
    const values = JSON.parse("[1.0, -0, 1e21, 1e-7, 5e-324, 333333333.33333329]") as number[];
    expect(Object.is(values[1], -0)).toBe(true);
    expect(canonicalJson(values)).toBe("[1,0,1e+21,1e-7,5e-324,333333333.3333333]");
  });

  it("escapes: writes a control character as \\u00hh, and the other characters as they are", () => {
    const lineSeparator = String.fromCharCode(0x2028);
    const text = canonicalJson(`${String.fromCharCode(0x0f)}/${lineSeparator}é`);
    expect(text).toBe(`"${u("000f")}/${lineSeparator}é"`);
    expect(text?.length).toBe(11);
  });

  it("RFC vectors: Appendix B, byte for byte", () => {
    for (const [hex, json] of APPENDIX_B) {
      const value = ieee(hex);
      expect(canonicalJson(value), hex).toBe(json === "" ? null : json);
      expect(canonicalJson([value]), hex).toBe(json === "" ? null : `[${json}]`);
    }
  });

  it("RFC vectors: the samples of section 3.2, byte for byte", () => {
    const text = canonicalJson(JSON.parse(SECTION_322_INPUT));
    expect(text).toBe(SECTION_323_TEXT);
    const hex = Array.from(new TextEncoder().encode(text ?? ""), (b) =>
      b.toString(16).padStart(2, "0"),
    ).join(" ");
    expect(hex).toBe(SECTION_324_BYTES);
    // Object.keys puts the integer key "1" first, so read the order from the text.
    const sorted = canonicalJson(JSON.parse(SECTION_323_SORT)) ?? "";
    expect([...sorted.matchAll(/:"([^"]+)"/g)].map((m) => m[1])).toEqual([
      "Carriage Return",
      "One",
      "Control",
      "Latin Small Letter O With Diaeresis",
      "Euro Sign",
      "Emoji: Grinning Face",
      "Hebrew Letter Dalet With Dagesh",
    ]);
  });

  it("same hash: one hash for other key order and other escape forms", async () => {
    const a = await detailsHashOf({ x: "é", y: 2 });
    const escaped = `{"y":2.0,"x":"${u("00e9")}"}`;
    expect(escaped.length).toBe(22);
    const b = await detailsHashOf(JSON.parse(escaped));
    expect(a).toMatch(/^[0-9a-f]{64}$/);
    expect(b).toBe(a);
  });

  it("no form: null for each value that has no JSON form", async () => {
    const cycle: unknown[] = [];
    cycle.push(cycle);
    const cases: unknown[] = [
      undefined,
      { a: undefined },
      [Number.NaN],
      Number.POSITIVE_INFINITY,
      10n,
      new Date(0),
      `a${String.fromCharCode(0xd800)}b`,
      cycle,
      nested(65),
    ];
    for (const [i, value] of cases.entries()) {
      expect(canonicalJson(value), `case ${i}`).toBeNull();
      expect(await detailsHashOf(value), `case ${i}`).toBeNull();
    }
  });

  it("no form: null for the other values of the interface", () => {
    const cases: unknown[] = [
      () => 1,
      Symbol("s"),
      Number.NEGATIVE_INFINITY,
      { [`a${String.fromCharCode(0xdc00)}`]: 1 },
      new Map([["a", 1]]),
      new (class Point {
        x = 1;
      })(),
      // biome-ignore lint/suspicious/noSparseArray: the case is an array with a hole.
      [1, , 2],
    ];
    for (const [i, value] of cases.entries()) expect(canonicalJson(value), `case ${i}`).toBeNull();
  });

  it("depth edge: 64 nested arrays have a text", () => {
    expect(canonicalJson(nested(64))).toBe(`${"[".repeat(64)}${"]".repeat(64)}`);
  });

  it("shares a value that is not a cycle", () => {
    const shared = { a: 1 };
    expect(canonicalJson([shared, { b: shared }])).toBe('[{"a":1},{"b":{"a":1}}]');
  });

  it("a 100,000-deep value gives null, not a RangeError", () => {
    expect(canonicalJson(nested(100_000))).toBeNull();
  });

  it("budget: a text of exactly 8192 bytes passes maxBytes 8192 and not 8191", async () => {
    const value = "a".repeat(8190);
    const text = `"${value}"`;
    expect(canonicalBytes(text)).toBe(8192);
    expect(canonicalJson(value, 8192)).toBe(text);
    expect(canonicalJson(value, 8191)).toBeNull();
    expect(await detailsHashOf(value, 8192)).toBe(await sha256Hex(text));
    expect(await detailsHashOf(value, 8191)).toBeNull();
    expect(await detailsHashOf(value)).toBe(await sha256Hex(text));
  });

  it("budget: a two-byte character at the edge counts as 2", async () => {
    const value = `${"a".repeat(8188)}é`;
    expect(canonicalBytes(canonicalJson(value) ?? "")).toBe(8192);
    expect(canonicalJson(value, 8192)).toBe(`"${value}"`);
    expect(canonicalJson(value, 8191)).toBeNull();
    expect(await detailsHashOf(value, 8191)).toBeNull();
    // 8189 characters of one byte and one of two bytes: 8193 bytes.
    expect(canonicalJson(`${"a".repeat(8189)}é`, 8192)).toBeNull();
    // A four-byte character is one pair of code units.
    expect(canonicalJson(`${"a".repeat(8186)}😀`, 8192)).toBe(`"${"a".repeat(8186)}😀"`);
    expect(canonicalJson(`${"a".repeat(8186)}😀`, 8191)).toBeNull();
  });

  it("budget stops early: shared sub-values with a text above 1 MB give null fast", () => {
    let value: unknown = "xxxxxxxx";
    for (let i = 0; i < 18; i++) value = [value, value];
    const full = canonicalJson(value);
    expect(canonicalBytes(full ?? "")).toBeGreaterThan(1_000_000);
    expect(canonicalJson(value, 8192)).toBeNull();
    // The walk reads about 8192 / 12 leaves, and not the million of the full walk.
    let reads = 0;
    let counted: unknown = {
      get v() {
        reads++;
        return "xxxxxxxx";
      },
    };
    for (let i = 0; i < 22; i++) counted = [counted, counted];
    expect(canonicalJson(counted, 8192)).toBeNull();
    expect(reads).toBeLessThan(1000);
  });

  it("cycle: a self-cycle object with 100,000 keys reads each key one time", () => {
    // "self" sorts last, so the walk reads the 100,000 keys, then meets the cycle.
    // A walk that has the depth limit only reads them 64 times.
    let reads = 0;
    const cycle: Record<string, unknown> = {};
    for (let i = 0; i < 100_000; i++) {
      Object.defineProperty(cycle, `k${i}`, {
        enumerable: true,
        get: () => {
          reads++;
          return i;
        },
      });
    }
    cycle.self = cycle;
    expect(canonicalJson(cycle)).toBeNull();
    expect(reads).toBe(100_000);
  });

  it("cycle: a cycle through a shared sub-object ends at its first repeat", () => {
    // Key "a" counts each visit of `shared`; key "b" is the way back to the root.
    // The first repeat of the root ends the walk, so `shared` is read one time.
    // The depth limit alone reads it two times.
    let reads = 0;
    const shared: Record<string, unknown> = {
      get a() {
        reads++;
        return 1;
      },
    };
    let value: unknown = shared;
    for (let i = 0; i < 30; i++) value = [value, value];
    shared.b = value;
    expect(canonicalJson(value)).toBeNull();
    expect(reads).toBe(1);
  });

  it("cycle: a value that uses one sub-object two times has a text", () => {
    const shared = { a: [1, 2] };
    expect(canonicalJson({ x: shared, y: shared })).toBe('{"x":{"a":[1,2]},"y":{"a":[1,2]}}');
  });

  it("throw: a getter that throws and a revoked Proxy give null", async () => {
    const getter = {
      get a(): number {
        throw new Error("no");
      },
    };
    const { proxy, revoke } = Proxy.revocable({}, {});
    revoke();
    expect(canonicalJson(getter)).toBeNull();
    expect(canonicalJson(proxy)).toBeNull();
    expect(canonicalJson([proxy])).toBeNull();
    expect(await detailsHashOf(getter)).toBeNull();
  });

  it("bytes: counts the UTF-8 bytes of a canonical text", () => {
    expect(canonicalBytes(canonicalJson("é") ?? "")).toBe(4);
  });

  it("rows hash: the SHA-256 hex of the canonical JSON of the rows, in the given order", async () => {
    const hash = await receiptRowsHash([ROW_1, ROW_2]);
    expect(hash).toBe(await sha256Hex(canonicalJson([ROW_1, ROW_2]) ?? ""));
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
    expect(await receiptRowsHash([ROW_2, ROW_1])).not.toBe(hash);
    await expect(receiptRowsHash([{ a: undefined }])).rejects.toThrow(TypeError);
  });

  it("entry: @authtempo/core/credentials exports the names", () => {
    expect(credentials.canonicalJson).toBe(canonicalJson);
    expect(credentials.canonicalBytes).toBe(canonicalBytes);
    expect(credentials.detailsHashOf).toBe(detailsHashOf);
    expect(credentials.receiptRowsHash).toBe(receiptRowsHash);
    expect(credentials.RECEIPT_HEAD_TYP).toBe("agent-receipts+jwt");
    expect(RECEIPT_HEAD_TYP).toBe("agent-receipts+jwt");
    const claims: credentials.ReceiptHeadClaims = {
      iss: "https://auth.example.com",
      iat: 1_765_000_000,
      gid: "ag_01",
      seq: 2,
      first: 1,
      rows: "0".repeat(64),
    };
    // @ts-expect-error A head has each of the six claims.
    const short: ReceiptHeadClaims = { iss: "x", iat: 1, gid: "g", seq: 1, first: 1 };
    expect(Object.keys(claims)).toEqual(["iss", "iat", "gid", "seq", "first", "rows"]);
    expect(short.first).toBe(1);
  });

  it("repeated key: the hash covers the parsed value", () => {
    expect(canonicalJson(JSON.parse('{"a":1,"a":2}'))).toBe('{"a":2}');
  });
});
