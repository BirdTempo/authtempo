import { afterEach, describe, expect, it, vi } from "vitest";
import { defaultOutput } from "../src/observe/default-output.js";
import { EVENTS, validateEvent } from "../src/observe/events.js";
import * as operatorSecret from "../src/operator-secret.js";
import {
  HOP_CODES,
  HOP_SOURCES,
  HOPS_MAX,
  isLoopbackHost,
  LOCAL_RULE_TEXT,
  OFFER_CODES,
  POST_QUANTUM_ANSWERS,
  POST_QUANTUM_GROUP,
  POST_QUANTUM_PROTOCOL,
  TLS_VERSIONS,
} from "../src/transport/names.js";

/** Core's typecheck has no Node types; the specifier in a constant keeps node:fs out of it. */
interface ReadFs {
  readFileSync(file: URL, encoding: "utf8"): string;
}
const FS_MODULE = "node:fs";
const { readFileSync }: ReadFs = await import(/* @vite-ignore */ FS_MODULE);

afterEach(() => {
  vi.restoreAllMocks();
});

describe("the shared names of the hop report (plan q2 Task 0, contract 2.2)", () => {
  it("exports the names with the values of the contract", () => {
    expect(POST_QUANTUM_GROUP).toBe("X25519MLKEM768");
    expect(POST_QUANTUM_PROTOCOL).toBe("TLSv1.3");
    expect(HOPS_MAX).toBe(1024);
    expect(POST_QUANTUM_ANSWERS).toEqual(["yes", "no", "unknown"]);
    expect(HOP_SOURCES).toEqual(["fetch", "socket"]);
    expect(TLS_VERSIONS).toEqual(["TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1"]);
    expect(HOP_CODES).toEqual([
      "post_quantum_off",
      "no_tls",
      "group_not_named",
      "loopback",
      "socket_unseen",
    ]);
    expect(OFFER_CODES).toEqual(["runtime_no_ml_kem", "curve_list"]);
  });

  it("keeps the local rule of the CLI, the same text and the same answers", () => {
    expect(LOCAL_RULE_TEXT).toBe(
      "this machine only: localhost, 127.0.0.0/8, 0.0.0.0, ::1, ::, and their IPv4-mapped forms",
    );
    for (const h of ["localhost", "LOCALHOST.", "127.1", "[::1]", "::ffff:127.0.0.1", "0.0.0.0"])
      expect(isLoopbackHost(h), h).toBe(true);
    for (const h of ["a.localhost", "127.0.0.1.", "127.0.0.010", "0x7f.1", "::1]#x", "::\t1"])
      expect(isLoopbackHost(h), JSON.stringify(h)).toBe(false);
  });

  it("gives the operator secret entry the four names of one source (ruling J2)", () => {
    expect(operatorSecret.POST_QUANTUM_GROUP).toBe(POST_QUANTUM_GROUP);
    expect(operatorSecret.POST_QUANTUM_PROTOCOL).toBe(POST_QUANTUM_PROTOCOL);
    expect(operatorSecret.LOCAL_RULE_TEXT).toBe(LOCAL_RULE_TEXT);
    expect(operatorSecret.isLoopbackHost).toBe(isLoopbackHost);
  });

  it("imports nothing, so the CLI and a Worker can read it", () => {
    const source = readFileSync(new URL("../src/transport/names.ts", import.meta.url), "utf8");
    expect(source).not.toMatch(/^\s*(import|export\s[^\n]*\sfrom\s)/m);
  });
});

describe("the two events of the hop report (contract 2.4)", () => {
  it("keeps each field of a hop", () => {
    expect(
      validateEvent("outbound.key_agreement", {
        host: "idp.example.com",
        port: 443,
        source: "fetch",
        postQuantum: "yes",
        tlsVersion: "TLSv1.3",
        group: "X25519MLKEM768",
      }),
    ).toEqual({
      fields: {
        host: "idp.example.com",
        port: 443,
        source: "fetch",
        postQuantum: "yes",
        tlsVersion: "TLSv1.3",
        group: "X25519MLKEM768",
      },
      rejected: [],
    });
  });

  it("names the hop fields in the order of the contract", () => {
    expect(EVENTS["outbound.key_agreement"].level).toBe("info");
    expect(Object.keys(EVENTS["outbound.key_agreement"].fields)).toEqual([
      "host",
      "port",
      "source",
      "postQuantum",
      "tlsVersion",
      "group",
      "code",
    ]);
    expect(EVENTS["outbound.offer_classical"].level).toBe("warn");
  });

  it("refuses a hop field outside its kind or its list", () => {
    expect(
      validateEvent("outbound.key_agreement", {
        host: "idp.example.com",
        port: 443,
        source: "socket",
        postQuantum: true,
        code: "binding",
        url: "https://h/p",
        group: "P-256",
      }),
    ).toEqual({
      fields: { host: "idp.example.com", port: 443, source: "socket" },
      rejected: ["postQuantum", "code", "url", "group"],
    });
  });

  it("writes the offer line with its code", () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const { fields } = validateEvent("outbound.offer_classical", { code: "curve_list" });
    defaultOutput(
      {
        name: "outbound.offer_classical",
        level: "warn",
        at: "",
        traceId: "",
        spanId: "",
        ...fields,
      },
      new Set(),
    );
    expect(EVENTS["outbound.offer_classical"].line.text).toBe(
      "authtempo: this process offers no post-quantum key agreement (<code>)",
    );
    expect(warn.mock.calls).toEqual([
      ["authtempo: this process offers no post-quantum key agreement (curve_list)"],
    ]);
  });
});
