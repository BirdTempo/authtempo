import { describe, expect, it } from "vitest";
import { validateEvent } from "../src/observe/events.js";
import { type HopSeen, type HopVerdict, judgeHop } from "../src/transport/judge.js";
import { POST_QUANTUM_GROUP, POST_QUANTUM_PROTOCOL } from "../src/transport/names.js";

/** Core's typecheck has no Node types; the specifier in a constant keeps node:fs out of it. */
interface ReadFs {
  readFileSync(file: URL, encoding: "utf8"): string;
}
const FS_MODULE = "node:fs";
const { readFileSync }: ReadFs = await import(/* @vite-ignore */ FS_MODULE);

// The two shapes that the measure saw on Node 26.10.0 and 24.21.0 (Homebrew,
// OpenSSL 3.6.5), 2026-12-12, `.superpowers/sdd/2026-12-12-q2/measure.md` M1.
// Each fixture is frozen: the judge reads its input and never writes to it.
const HYBRID = Object.freeze({ type: "TLSGroup", name: "X25519MLKEM768" });
const CLASSICAL = Object.freeze({ type: "ECDH", name: "X25519", size: 253 });
const P256 = Object.freeze({ type: "ECDH", name: "prime256v1", size: 256 });

const tls = (tlsVersion: unknown, keyInfo: unknown, local = false): HopSeen =>
  Object.freeze({ transport: "tls", local, tlsVersion, keyInfo });
const answer = (
  postQuantum: HopVerdict["postQuantum"],
  code: HopVerdict["code"],
  group: string | null,
  tlsVersion: HopVerdict["tlsVersion"],
): HopVerdict => ({ postQuantum, code, group, tlsVersion });

const UNNAMED_13 = answer("unknown", "group_not_named", null, "TLSv1.3");
const NO_VERSION = answer("unknown", "group_not_named", "X25519MLKEM768", null);

/** An own `name` getter that throws: a broken key read. */
const throwingName = Object.freeze(
  Object.defineProperty({ type: "TLSGroup" }, "name", {
    enumerable: true,
    get() {
      throw new Error("key read failed");
    },
  }),
);
/** An own `name` getter that answers the group: no runtime gives an accessor. */
const getterName = Object.freeze(
  Object.defineProperty({ type: "TLSGroup" }, "name", {
    enumerable: true,
    get: () => POST_QUANTUM_GROUP,
  }),
);
/** An object whose each read throws. */
const fail = () => {
  throw new Error("trap");
};
const hostileProxy = new Proxy(
  {},
  { get: fail, getOwnPropertyDescriptor: fail, has: fail, ownKeys: fail, getPrototypeOf: fail },
);

interface Row {
  id: string;
  text: string;
  seen: HopSeen;
  want: HopVerdict;
}

/**
 * The case table of plan q2 Task 2. A row with a letter is one value of a
 * plan row. Rows 4b, 5e to 5g, 6b, 6c, 7d to 7h, 10d to 10g, 11b, and 12b
 * to 12d add shapes of an older Node and hostile shapes.
 */
const ROWS: Row[] = [
  {
    id: "1",
    text: "hybrid",
    seen: tls("TLSv1.3", HYBRID),
    want: answer("yes", null, "X25519MLKEM768", "TLSv1.3"),
  },
  {
    id: "2",
    text: "classical",
    seen: tls("TLSv1.3", CLASSICAL),
    want: answer("no", "post_quantum_off", "X25519", "TLSv1.3"),
  },
  {
    id: "3",
    text: "old TLS",
    seen: tls("TLSv1.2", P256),
    want: answer("no", "post_quantum_off", "prime256v1", "TLSv1.2"),
  },
  { id: "4a", text: "no name: an empty object", seen: tls("TLSv1.3", {}), want: UNNAMED_13 },
  {
    id: "4b",
    text: "no name: the DH shape of Node, with no name",
    seen: tls("TLSv1.2", Object.freeze({ type: "DH", size: 2048 })),
    want: answer("unknown", "group_not_named", null, "TLSv1.2"),
  },
  { id: "5a", text: "no key data: null", seen: tls("TLSv1.3", null), want: UNNAMED_13 },
  { id: "5b", text: "no key data: undefined", seen: tls("TLSv1.3", undefined), want: UNNAMED_13 },
  {
    id: "5c",
    text: "no key data: the group as a bare string",
    seen: tls("TLSv1.3", "X25519MLKEM768"),
    want: UNNAMED_13,
  },
  {
    id: "5d",
    text: "a name of another type: a number",
    seen: tls("TLSv1.3", { name: 7 }),
    want: UNNAMED_13,
  },
  {
    id: "5e",
    text: "a name of another type: an array of the group",
    seen: tls("TLSv1.3", { name: ["X25519MLKEM768"] }),
    want: UNNAMED_13,
  },
  {
    id: "5f",
    text: "a name of another type: a String object",
    seen: tls("TLSv1.3", { name: new String("X25519MLKEM768") }),
    want: UNNAMED_13,
  },
  {
    id: "5g",
    text: "a name of another type: an object whose toString answers the group",
    seen: tls("TLSv1.3", { name: { toString: () => "X25519MLKEM768" } }),
    want: UNNAMED_13,
  },
  {
    id: "6a",
    text: "a name getter that throws",
    seen: tls("TLSv1.3", throwingName),
    want: UNNAMED_13,
  },
  {
    id: "6b",
    text: "a name getter that answers the group",
    seen: tls("TLSv1.3", getterName),
    want: UNNAMED_13,
  },
  {
    id: "6c",
    text: "key data whose each read throws",
    seen: tls("TLSv1.3", hostileProxy),
    want: UNNAMED_13,
  },
  { id: "7a", text: "no version: null", seen: tls(null, HYBRID), want: NO_VERSION },
  { id: "7b", text: 'no version: "unknown"', seen: tls("unknown", HYBRID), want: NO_VERSION },
  { id: "7c", text: 'no version: "SSLv3"', seen: tls("SSLv3", HYBRID), want: NO_VERSION },
  { id: "7d", text: "no version: undefined", seen: tls(undefined, HYBRID), want: NO_VERSION },
  {
    id: "7e",
    text: "no version: lower case text",
    seen: tls("tlsv1.3", HYBRID),
    want: NO_VERSION,
  },
  {
    id: "7f",
    text: "no version: a line end after the version",
    seen: tls("TLSv1.3\n", HYBRID),
    want: NO_VERSION,
  },
  {
    id: "7g",
    text: "no version: a String object",
    seen: tls(new String("TLSv1.3"), HYBRID),
    want: NO_VERSION,
  },
  {
    id: "7h",
    text: "no version: an array of the version",
    seen: tls(["TLSv1.3"], HYBRID),
    want: NO_VERSION,
  },
  {
    id: "8",
    text: "the hybrid name with old TLS",
    seen: tls("TLSv1.2", HYBRID),
    want: answer("no", "post_quantum_off", "X25519MLKEM768", "TLSv1.2"),
  },
  {
    id: "9",
    text: "a name of the prototype",
    seen: tls("TLSv1.3", Object.create({ name: "X25519MLKEM768" })),
    want: UNNAMED_13,
  },
  {
    id: "10a",
    text: "a hostile name: a line end after the group",
    seen: tls("TLSv1.3", { name: "X25519MLKEM768\n" }),
    want: UNNAMED_13,
  },
  {
    id: "10b",
    text: "a hostile name: 65 characters",
    seen: tls("TLSv1.3", { name: "X".repeat(65) }),
    want: UNNAMED_13,
  },
  {
    id: "10c",
    text: 'a hostile name: "P-256"',
    seen: tls("TLSv1.3", { type: "ECDH", name: "P-256" }),
    want: UNNAMED_13,
  },
  {
    id: "10d",
    text: "a hostile name: a NUL after the group",
    seen: tls("TLSv1.3", { name: "X25519MLKEM768\u0000" }),
    want: UNNAMED_13,
  },
  {
    id: "10e",
    text: "a hostile name: an escape sequence that clears a terminal",
    seen: tls("TLSv1.3", { name: "\u001b[2JX25519MLKEM768" }),
    want: UNNAMED_13,
  },
  {
    id: "10f",
    text: "a hostile name: the Kelvin sign, which toLowerCase maps to k",
    seen: tls("TLSv1.3", { name: "X25519MLKEM768" }),
    want: UNNAMED_13,
  },
  {
    id: "10g",
    text: "the limit of the kind: a name of 64 characters is kept",
    seen: tls("TLSv1.3", { name: "X".repeat(64) }),
    want: answer("no", "post_quantum_off", "X".repeat(64), "TLSv1.3"),
  },
  {
    id: "11a",
    text: "lower case",
    seen: tls("TLSv1.3", { type: "TLSGroup", name: "x25519mlkem768" }),
    want: answer("yes", null, "x25519mlkem768", "TLSv1.3"),
  },
  {
    id: "11b",
    text: "mixed case",
    seen: tls("TLSv1.3", { type: "TLSGroup", name: "X25519MlKem768" }),
    want: answer("yes", null, "X25519MlKem768", "TLSv1.3"),
  },
  {
    id: "12a",
    text: "a plain socket, with the hybrid values beside it",
    seen: { transport: "raw", local: false, tlsVersion: "TLSv1.3", keyInfo: HYBRID },
    want: answer("unknown", "socket_unseen", null, null),
  },
  {
    id: "12b",
    text: "a plain socket with no values",
    seen: { transport: "raw", local: false, tlsVersion: undefined, keyInfo: undefined },
    want: answer("unknown", "socket_unseen", null, null),
  },
  {
    id: "12c",
    text: "a transport outside the type, with the hybrid values",
    seen: {
      transport: "quic" as unknown as HopSeen["transport"],
      local: false,
      tlsVersion: "TLSv1.3",
      keyInfo: HYBRID,
    },
    want: answer("unknown", "socket_unseen", null, null),
  },
  {
    id: "12d",
    text: "a plain socket whose local mark is no boolean",
    seen: {
      transport: "raw",
      local: "true" as unknown as boolean,
      tlsVersion: undefined,
      keyInfo: undefined,
    },
    want: answer("unknown", "socket_unseen", null, null),
  },
  {
    id: "13",
    text: "a local plain socket, with the hybrid values beside it",
    seen: { transport: "raw", local: true, tlsVersion: "TLSv1.3", keyInfo: HYBRID },
    want: answer("unknown", "loopback", null, null),
  },
  {
    id: "14a",
    text: "http",
    seen: { transport: "plain", local: false, tlsVersion: "TLSv1.3", keyInfo: HYBRID },
    want: answer("no", "no_tls", null, null),
  },
  {
    id: "14b",
    text: "local http",
    seen: { transport: "plain", local: true, tlsVersion: "TLSv1.3", keyInfo: HYBRID },
    want: answer("no", "loopback", null, null),
  },
  {
    id: "15a",
    text: "local TLS, hybrid",
    seen: tls("TLSv1.3", HYBRID, true),
    want: answer("yes", null, "X25519MLKEM768", "TLSv1.3"),
  },
  {
    id: "15b",
    text: "local TLS, classical",
    seen: tls("TLSv1.3", CLASSICAL, true),
    want: answer("no", "post_quantum_off", "X25519", "TLSv1.3"),
  },
];

/** ASCII lower case only, as ruling J12 compares. */
const asciiLower = (text: string) => text.replace(/[A-Z]/g, (c) => c.toLowerCase());

describe("judgeHop: the judge of one hop (plan q2 Task 2, contract 2.3)", () => {
  it.each(ROWS)("row $id: $text", ({ seen, want }) => {
    expect(judgeHop(seen)).toEqual(want);
  });

  it("row 16: says yes only in rows 1, 11, and 15 (first part), each with both facts", () => {
    const yes = ROWS.filter((r) => judgeHop(r.seen).postQuantum === "yes").map((r) => r.id);
    expect(yes).toEqual(["1", "11a", "11b", "15a"]);
    for (const r of ROWS) {
      const v = judgeHop(r.seen);
      if (v.postQuantum !== "yes") continue;
      expect(v.tlsVersion, r.id).toBe(POST_QUANTUM_PROTOCOL);
      expect(asciiLower(v.group ?? ""), r.id).toBe(asciiLower(POST_QUANTUM_GROUP));
      expect(v.code, r.id).toBeNull();
    }
  });

  it("gives a verdict that the event keeps whole: the kind and its limit hold each field", () => {
    for (const r of ROWS) {
      const v = judgeHop(r.seen);
      const fields: Record<string, unknown> = {
        host: "idp.example.com",
        port: 443,
        source: "socket",
        postQuantum: v.postQuantum,
        ...(v.tlsVersion === null ? {} : { tlsVersion: v.tlsVersion }),
        ...(v.group === null ? {} : { group: v.group }),
        ...(v.code === null ? {} : { code: v.code }),
      };
      expect(validateEvent("outbound.key_agreement", fields), r.id).toEqual({
        fields,
        rejected: [],
      });
    }
  });

  it("imports no Node.js module: only the shared names and the field kinds", () => {
    const source = readFileSync(new URL("../src/transport/judge.ts", import.meta.url), "utf8");
    expect(source).not.toContain("node:");
    expect(source).not.toMatch(/\b(import|require)\s*\(/);
    const specifiers = [
      ...source.matchAll(/^(?:import|export)\s[^;]*?from\s+"([^"]+)"/gm),
      ...source.matchAll(/^import\s+"([^"]+)"/gm),
    ].map((m) => m[1]);
    expect(specifiers.sort()).toEqual(["../redact.js", "./names.js"]);
  });
});
