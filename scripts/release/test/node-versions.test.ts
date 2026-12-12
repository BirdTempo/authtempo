import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  answerOf,
  compareVersions,
  floorOf,
  MEASURE,
  ML_DSA_FLOOR,
  NODE_22_OPENSSL_3_5,
  planOf,
  REPORT_LIMIT_CODES,
  REQUIRE_ESM_FLOOR,
  REQUIRED_CHECKS,
  TRANSPORT_CHANNELS,
  TRANSPORT_EXPECTED,
  TRANSPORT_GROUP,
  type TransportRow,
  transportFailures,
  verdictOf,
} from "../../node-versions-plan.mjs";
import { NODE_FLOOR, PACKAGE_NODES, TRANSPORT_NODES } from "../src/lib/release-facts.ts";
import { releasedNames } from "../src/lib/released.ts";
import { readWorkspace } from "../src/lib/workspace.ts";

/** The first version of each later Node line that has node:sqlite with no flag. */
const LINE_STARTS: readonly string[] = ["23.4.0", "24.0.0"];
/**
 * The versions of the job with the counts of the row before them: the line
 * starts, and the Node 22 with OpenSSL 3.5 (final review M7, 2026-12-13).
 */
const NO_NEW_ROW: readonly string[] = [...LINE_STARTS, NODE_22_OPENSSL_3_5];

// The test of the old Node versions (job node-versions of ci.yml). The counts
// are numbers on purpose: a check that does not run must change a number. This
// test holds each number to the real manifests, so a new entry fails here first.
const ROOT = fileURLToPath(new URL("../../../", import.meta.url));
const RELEASED = releasedNames(ROOT);
const MANIFESTS = readWorkspace(ROOT)
  .filter((p) => RELEASED.includes(p.name))
  .map((p) => p.manifest as { name: string; engines?: { node?: string }; exports?: object });

describe("scripts/node-versions.mjs", () => {
  it("compares versions by number, and reads the floor of an engines range", () => {
    expect(compareVersions("22.13.0", "22.9.0")).toBe(1);
    expect(compareVersions("22.0.0", "22.0.0")).toBe(0);
    expect(compareVersions("22.18.0", "24.0.0")).toBe(-1);
    expect(floorOf(">=22")).toBe("22.0.0");
    expect(floorOf(">=22.13")).toBe("22.13.0");
    expect(floorOf(">=22.13.1")).toBe("22.13.1");
    // Another form has a floor that this reader does not know, so it stops.
    for (const range of ["^22", "22", ">=22 <25", undefined])
      expect(() => floorOf(range)).toThrow(`the engines range ${range} is not ">=<version>"`);
  });

  it("runs each floor of a released package, and the ML-DSA floor", () => {
    // Each floor is in the list: a floor that no step runs has no proof.
    const floors = new Set(MANIFESTS.map((m) => floorOf(m.engines?.node)));
    // LINE_STARTS are the later lines. A floor of 22.13 does not prove them:
    // node:sqlite got numbered values in 22.20.0, and only in 24.7.0 of the 24 line.
    // The Node 22 with OpenSSL 3.5: the Node 22 that most apps run (final review M7).
    expect([...floors, ...LINE_STARTS, NODE_22_OPENSSL_3_5, ML_DSA_FLOOR].sort()).toEqual([
      ...PACKAGE_NODES,
    ]);
    expect(NODE_22_OPENSSL_3_5).toBe("22.24.0");
    // The contributor floor is the ML-DSA floor: the tests need ML-DSA-44.
    expect(NODE_FLOOR).toBe(ML_DSA_FLOOR);
  });

  it("holds the required counts to the manifests", () => {
    expect(MANIFESTS).toHaveLength(RELEASED.length);
    for (const version of PACKAGE_NODES) {
      const { promised, entries, required } = planOf(version, MANIFESTS);
      expect(required, version).toBeDefined();
      expect({ packages: promised.length, entries: entries.length }, version).toEqual({
        packages: required?.packages,
        entries: required?.entries,
      });
    }
    // One row for each version of the job where the counts change, and no other
    // row. The versions of NO_NEW_ROW have the counts of 22.13.0.
    expect(REQUIRED_CHECKS.map((r) => r.from)).toEqual(
      PACKAGE_NODES.filter((v) => !NO_NEW_ROW.includes(v)),
    );
    expect(planOf(NODE_22_OPENSSL_3_5, MANIFESTS).required?.from).toBe("22.13.0");
    // The numbers by hand. Plan q2 Task 4 adds the 3 checks of the transport part
    // on each row, and 1 check of require() where Node has require(esm) (J23).
    expect(REQUIRED_CHECKS).toEqual([
      { from: "22.0.0", packages: 22, entries: 54, checks: 76 },
      { from: "22.13.0", packages: 27, entries: 80, checks: 126 },
      { from: "24.7.0", packages: 27, entries: 80, checks: 136 },
    ]);
    expect(REQUIRE_ESM_FLOOR).toBe("22.12.0");
  });

  it("plans only the packages that promise the version, and names the others", () => {
    const manifests = [
      { name: "@x/a", engines: { node: ">=22" }, exports: { ".": "./a.js", "./b": "./b.js" } },
      { name: "@x/c", engines: { node: ">=22.13" }, exports: { ".": "./c.js" } },
    ];
    expect(planOf("22.12.0", manifests)).toMatchObject({
      promised: ["@x/a"],
      notPromised: ["@x/c >=22.13"],
      entries: ["@x/a", "@x/a/b"],
    });
    expect(planOf("22.13.0", manifests)).toMatchObject({
      promised: ["@x/a", "@x/c"],
      notPromised: [],
      entries: ["@x/a", "@x/a/b", "@x/c"],
    });
    // A package with no exports map has no entry to load.
    expect(() =>
      planOf("24.7.0", [{ name: "@x/d", engines: { node: ">=22" }, exports: undefined }]),
    ).toThrow("@x/d has no exports map");
  });

  it("takes the row of the newest version that is not above the running one", () => {
    const from = (v: string) => planOf(v, []).required?.from;
    expect(from("21.7.3")).toBeUndefined();
    expect(from("22.0.0")).toBe("22.0.0");
    expect(from("22.12.9")).toBe("22.0.0");
    expect(from("22.18.0")).toBe("22.13.0");
    expect(from("24.6.0")).toBe("22.13.0");
    expect(from("24.7.0")).toBe("24.7.0");
    expect(from("26.10.0")).toBe("24.7.0");
  });

  it("passes only the required counts with no failure", () => {
    const required = { from: "22.0.0", packages: 2, entries: 3, checks: 10 };
    const run = { version: "22.0.0", packages: 2, entries: 3, checks: 10, failures: [] };
    expect(verdictOf(run, required)).toEqual({
      code: 0,
      line: "node-versions: PASS node=22.0.0 packages=2 entries=3 checks=10 failures=0",
      failures: [],
    });
    const fails = (change: object, ...failures: string[]) =>
      expect(verdictOf({ ...run, ...change }, required)).toMatchObject({ code: 1, failures });
    fails({ checks: 9 }, "the run made 9 checks, not 10");
    fails({ checks: 11 }, "the run made 11 checks, not 10");
    fails({ entries: 2 }, "the run loaded 2 entries, not 3");
    fails({ packages: 1 }, "the run read 1 packages, not 2");
    fails({ failures: ["x"] }, "x");
    expect(verdictOf({ ...run, version: "20.0.0" }, undefined)).toMatchObject({
      code: 1,
      line: "node-versions: FAIL node=20.0.0 packages=2 entries=3 checks=10 failures=1",
      failures: ["no row of REQUIRED_CHECKS covers Node 20.0.0"],
    });
  });

  // Review M5: the row of 22.0.0 covers 22.12.x, where require(esm) adds 1 check.
  it("adds the require check to a row below REQUIRE_ESM_FLOOR on a Node at or above it", () => {
    const row = { from: "22.0.0", packages: 22, entries: 54, checks: 76 };
    const run = (version: string, checks: number) =>
      verdictOf({ version, packages: 22, entries: 54, checks, failures: [] }, row);
    expect(run("22.12.0", 77).code).toBe(0);
    expect(run("22.12.0", 76).failures).toEqual(["the run made 76 checks, not 77"]);
    expect(run("22.11.0", 76).code).toBe(0);
    expect(run("22.11.0", 77).failures).toEqual(["the run made 77 checks, not 76"]);
    // A row from the floor or above counts the check already.
    const above = { from: "22.13.0", packages: 27, entries: 80, checks: 126 };
    const atAbove = { version: "22.13.0", packages: 27, entries: 80, checks: 126, failures: [] };
    expect(verdictOf(atAbove, above).code).toBe(0);
  });

  it("stops when the running Node is not the version of the argument", () => {
    // setup-node with no effect leaves the old Node on the path. The step must then fail.
    const run = (...args: string[]) => {
      const r = spawnSync(process.execPath, [`${ROOT}scripts/node-versions.mjs`, ...args], {
        encoding: "utf8",
        timeout: 60_000,
      });
      return { status: r.status, err: r.stderr.trim() };
    };
    expect(run("22.0.1")).toEqual({
      status: 2,
      err: `node-versions: FAIL this is Node ${process.versions.node}, not 22.0.1`,
    });
    const usage =
      "node-versions: FAIL usage: node scripts/node-versions.mjs <version> [--transport]";
    expect(run()).toEqual({ status: 2, err: usage });
    // Ruling J32: one flag only, for the transport-only steps.
    expect(run(process.versions.node, "--transprot")).toEqual({ status: 2, err: usage });
    expect(run(process.versions.node, "--transport", "x")).toEqual({ status: 2, err: usage });
  });

  // Review I1: a built entry that ends the process gave exit 0 and no verdict.
  // Each case runs the real script over a small workspace with one package.
  // With `report`, the one package is a stand-in of core with the entry
  // ./transport-report, so the transport part of the script runs.
  const runWith = (entry: string, report?: string, ...flags: string[]) => {
    const dir = mkdtempSync(join(tmpdir(), "authtempo-node-versions-test-"));
    try {
      const name = report === undefined ? "x" : "core";
      for (const folder of ["scripts", ".changeset", `packages/${name}`])
        mkdirSync(join(dir, folder), { recursive: true });
      for (const file of [
        "node-versions.mjs",
        "node-versions-plan.mjs",
        "node-versions-transport.mjs",
      ])
        copyFileSync(`${ROOT}scripts/${file}`, join(dir, "scripts", file));
      writeFileSync(
        join(dir, ".changeset/config.json"),
        JSON.stringify({ fixed: [[`@authtempo/${name}`]] }),
      );
      const manifest = {
        name: `@authtempo/${name}`,
        type: "module",
        engines: { node: ">=22" },
        exports: {
          ".": "./index.js",
          ...(report === undefined ? {} : { "./transport-report": "./transport-report.js" }),
        },
      };
      writeFileSync(join(dir, `packages/${name}/package.json`), JSON.stringify(manifest));
      writeFileSync(join(dir, `packages/${name}/index.js`), entry);
      if (report !== undefined) {
        writeFileSync(join(dir, "packages/core/transport-report.js"), report);
        mkdirSync(join(dir, "packages/core/test/fixtures"), { recursive: true });
        copyFileSync(
          `${ROOT}packages/core/test/fixtures/require-entries.cjs`,
          join(dir, "packages/core/test/fixtures/require-entries.cjs"),
        );
      }
      const r = spawnSync(
        process.execPath,
        [join(dir, "scripts/node-versions.mjs"), process.versions.node, ...flags],
        { encoding: "utf8", timeout: 60_000 },
      );
      return { status: r.status, out: r.stdout, err: r.stderr };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const NO_VERDICT = `node-versions: FAIL node=${process.versions.node} the process ended with no verdict`;

  it.each([
    ["at its load", "process.exit(0);"],
    ["after its load", "setImmediate(() => process.exit(0)); await new Promise(() => {});"],
    ["with no event left", "await new Promise(() => {});"],
  ])("fails when an entry ends the process %s", (_when, entry) => {
    const r = runWith(entry);
    expect(r.status).toBe(1);
    expect(r.err).toContain(NO_VERDICT);
    expect(r.out).not.toContain("node-versions: ");
  });

  it("keeps the exit code of a FAIL when an entry sets another one at the exit", () => {
    const r = runWith("process.on('exit', () => { process.exitCode = 0; });");
    expect(r.out).toContain(`node-versions: FAIL node=${process.versions.node} packages=1 `);
    expect(r.out).toContain("the run loaded 1 entries, not 80");
    expect(r.err).not.toContain("no verdict");
    expect(r.status).toBe(1);
  });

  // Plan q2 Task 4 case 1 and ruling J15: a child that crashes, or that prints
  // no line, is a failure and not a skip. The stand-in entry acts only in the
  // child: the parent loads each entry in its own process first.
  const IN_CHILD = 'if (process.argv[1]?.endsWith("node-versions-transport.mjs"))';
  it.each([
    [
      "crashes",
      `${IN_CHILD} process.kill(process.pid, "SIGSEGV");`,
      'the transport child exit: got [null,"SIGSEGV"], expected [0,null]',
    ],
    [
      "prints no line",
      `${IN_CHILD} process.exit(0);`,
      "the transport child lines: got 0, expected 1",
    ],
  ])("fails when the transport child %s", (_what, report, failure) => {
    const r = runWith("export const createAuth = () => ({});", report);
    expect(r.out).toContain(`node-versions: FAIL node=${process.versions.node} packages=1 `);
    expect(r.out).toContain(failure);
    expect(r.out).toContain("the transport rules: got [");
    expect(r.status).toBe(1);
  });

  // Ruling J23: each export of core loads through require() where Node has
  // require(esm). A top-level await stops that load. The tests run on Node 24.7
  // or newer, so the check runs here.
  it("fails when an export of core does not load through require()", () => {
    const r = runWith("export const createAuth = () => ({});", "await Promise.resolve();");
    expect(r.out).toContain(
      'the require() of each export of core: got [0,{".":"ok","./transport-report":"ERR_REQUIRE_ASYNC_MODULE"}], expected [0,{".":"ok","./transport-report":"ok"}]',
    );
    expect(r.status).toBe(1);
  });

  // Ruling J32: a step of TRANSPORT_NODES runs the transport part only, with its 3 checks.
  it("runs the transport part only with --transport, and counts its 3 checks", () => {
    const crash = `${IN_CHILD} process.kill(process.pid, "SIGSEGV");`;
    const r = runWith("export const createAuth = () => ({});", crash, "--transport");
    expect(r.out).toContain(
      `node-versions: FAIL node=${process.versions.node} packages=1 entries=0 checks=3 failures=3`,
    );
    expect(r.out).toContain('the transport child exit: got [null,"SIGSEGV"], expected [0,null]');
    // No entry load, no flow, and no require check runs.
    expect(r.out).not.toContain("memory EdDSA");
    expect(r.out).not.toContain("node-versions: require");
    expect(r.status).toBe(1);
  });

  it("quotes the refusal of core", () => {
    // The script compares the text of the ConfigError with its own copy. A copy
    // that core no longer throws fails on each Node without ML-DSA-44.
    const script = readFileSync(`${ROOT}scripts/node-versions.mjs`, "utf8");
    const text =
      "needs ML-DSA-44 in the Web Crypto of the runtime: Node 24.7 or newer, or the Workers flag webcrypto_modern_algorithms";
    expect(script).toContain(`"jwtMint.alg ML-DSA-44 ${text}"`);
    expect(readFileSync(`${ROOT}packages/core/src/config.ts`, "utf8")).toContain(
      // biome-ignore lint/suspicious/noTemplateCurlyInString: the template of core, as text.
      `${text.replaceAll("ML-DSA-44", "${alg}")}`,
    );
  });
});

// The rules of the transport part (plan q2 Task 4). Each fixture is a line of
// scripts/node-versions-transport.mjs. A rule that cannot fail is no rule, so
// each case breaks one fact of a good line and names the exact failure.
describe("the transport rules of scripts/node-versions.mjs", () => {
  interface Hop {
    channels: string[];
    order: string[];
    events: number;
    error: string | null;
    source: string | null;
    host: string | null;
    postQuantum: string | null;
    code: string | null;
    group: string | null;
    tlsVersion: string | null;
  }
  interface Side {
    server: string;
    raw: { keyInfo: unknown; protocol: unknown } | null;
    fetch: Hop;
    socket: Hop;
  }
  interface Line {
    node: string;
    openssl: string;
    /** J32: `shared` when Node links a system OpenSSL (Homebrew), else `bundled` (official). */
    opensslLink: string;
    defaultCurve: string;
    runtimeHasGroup: boolean;
    offer: string | null;
    offerEvents: number;
    error: string | null;
    start: { path: string; turns: number };
    /** The code of each outbound.report_limited event, in its order (J26, J28). */
    limited: string[];
    hybrid: Side;
    classical: Side;
    /** The other kinds of client socket of round four (review I2), by name. */
    hops: Record<string, MoreHop>;
  }
  type MoreHop = Hop & { raw: { keyInfo: unknown; protocol: unknown } | null };
  const { net: NET, connected: CONNECTED } = TRANSPORT_CHANNELS;
  const FETCH = [NET, CONNECTED];
  /** The order on Node 26.10.0 and 24.21.0: undici publishes connected before the microtask of the judge. */
  const FETCH_ORDER = ["secureConnect", "connected", "microtask"];
  const HYBRID_KEY = { type: "TLSGroup", name: "X25519MLKEM768" };
  const X25519_KEY = { type: "ECDH", name: "X25519", size: 253 };
  /** One hop with its one event, as the report judges the group `group`. */
  const hop = (source: string, group: string | null, channels: string[]): Hop => {
    const answer =
      group === null
        ? ["unknown", "group_not_named"]
        : group === "X25519MLKEM768"
          ? ["yes", null]
          : ["no", "post_quantum_off"];
    // A socket that net.client.socket did not show gets no listener of the script.
    const shown = channels.includes(NET);
    const order = !shown
      ? channels.includes(CONNECTED)
        ? ["connected"]
        : []
      : source === "fetch"
        ? FETCH_ORDER
        : ["secureConnect", "microtask"];
    return {
      channels,
      order,
      events: 1,
      error: null,
      source,
      host: "127.0.0.1",
      postQuantum: answer[0] ?? null,
      code: answer[1] ?? null,
      group,
      tlsVersion: "TLSv1.3",
    };
  };
  /** A hop that no channel showed: the report cannot name it. */
  const unseen = (channels: string[]): Hop => ({
    channels,
    order: [],
    events: 0,
    error: null,
    source: null,
    host: null,
    postQuantum: null,
    code: null,
    group: null,
    tlsVersion: null,
  });
  const classical = (fetchChannels: string[], socket: Hop): Side => ({
    server: "X25519",
    raw: { keyInfo: X25519_KEY, protocol: "TLSv1.3" },
    fetch: hop("fetch", "X25519", fetchChannels),
    socket,
  });
  /** A plain socket that net.client.socket showed: `unknown`, `loopback` on 127.0.0.1. */
  const plainHop = (raw: MoreHop["raw"] = null): MoreHop => ({
    ...hop("socket", null, [NET]),
    order: ["connect", "microtask"],
    code: "loopback",
    tlsVersion: null,
    raw,
  });
  const HYBRID_RAW = { keyInfo: HYBRID_KEY, protocol: "TLSv1.3" };
  const X25519_RAW = { keyInfo: X25519_KEY, protocol: "TLSv1.3" };
  /** The other hops on Node 26.10.0 and 24.21.0 (Homebrew, measured 2026-12-13). */
  const moreHops26 = (): Record<string, MoreHop> => ({
    net: plainHop(),
    http: plainHop(),
    https: { ...hop("socket", "X25519MLKEM768", [NET]), raw: HYBRID_RAW },
    // The driver shape: the plain socket gives the one event; its TLS wrap is hybrid and unseen.
    driver: plainHop(HYBRID_RAW),
    http2: { ...hop("socket", "X25519MLKEM768", [NET]), raw: HYBRID_RAW },
  });
  /** Node 26.10.0 (Homebrew, OpenSSL 3.6.5): the values of measure.md M1, M2, and M5. */
  const line26 = (node = "26.10.0"): Line => ({
    node,
    openssl: "3.6.5",
    // A Homebrew build links the OpenSSL of the system.
    opensslLink: "shared",
    defaultCurve: "auto",
    runtimeHasGroup: true,
    offer: null,
    offerEvents: 0,
    error: null,
    start: { path: "now", turns: 0 },
    limited: [],
    hybrid: {
      server: "X25519MLKEM768",
      raw: { keyInfo: HYBRID_KEY, protocol: "TLSv1.3" },
      fetch: hop("fetch", "X25519MLKEM768", FETCH),
      socket: hop("socket", "X25519MLKEM768", [NET]),
    },
    classical: classical(FETCH, hop("socket", "X25519", [NET])),
    hops: moreHops26(),
  });
  /**
   * Node 22.0.0 with OpenSSL 3.0, as the CI run of 2026-12-12 printed it: no
   * group in the runtime, so the server keeps its defaults and takes X25519.
   * No client socket on net.client.socket: the fetch hop comes through
   * connected only, and the direct TLS socket has no event.
   */
  const line22 = (node = "22.0.0", openssl = "3.0.13+quic"): Line => ({
    ...line26(node),
    openssl,
    opensslLink: "bundled",
    runtimeHasGroup: false,
    offer: "runtime_no_ml_kem",
    offerEvents: 1,
    // No process.getBuiltinModule before Node 22.3.0: the report starts when its import ends.
    start:
      compareVersions(node, "22.3.0") < 0 ? { path: "later", turns: 1 } : { path: "now", turns: 0 },
    // The probe of the start saw no publish of its socket (J26).
    limited: ["tls_sockets_unseen"],
    hybrid: {
      server: "default",
      raw: { keyInfo: X25519_KEY, protocol: "TLSv1.3" },
      fetch: hop("fetch", "X25519", [CONNECTED]),
      socket: unseen([]),
    },
    classical: classical([CONNECTED], unseen([])),
    // CI run 3 (2026-12-13): each plain socket shows; a socket of tls.connect does not.
    hops: {
      net: plainHop(),
      http: plainHop(),
      https: { ...unseen([]), raw: X25519_RAW },
      driver: plainHop(X25519_RAW),
      http2: { ...unseen([]), raw: X25519_RAW },
    },
  });
  /** The order of Node 24.7.0: connected after the microtask of the judge, so a fetch hop is a socket hop. */
  const LATE_ORDER = ["secureConnect", "microtask", "connected"];
  /**
   * Node 24.7.0 with OpenSSL 3.5.2, as the CI run of 2026-12-12 printed it:
   * the key data of the hybrid hop is {}, so each hybrid hop is unknown.
   */
  const line247 = (node = "24.7.0"): Line => {
    const line = line26(node);
    line.openssl = "3.5.2";
    line.opensslLink = "bundled";
    line.hybrid.raw = { keyInfo: {}, protocol: "TLSv1.3" };
    line.hybrid.fetch = { ...hop("socket", null, FETCH), order: LATE_ORDER };
    line.hybrid.socket = hop("socket", null, [NET]);
    line.classical.fetch = { ...hop("socket", "X25519", FETCH), order: LATE_ORDER };
    // CI run 3 (2026-12-13): each socket shows; a TLS socket names no group.
    const unnamed = { keyInfo: {}, protocol: "TLSv1.3" };
    line.hops = {
      net: plainHop(),
      http: plainHop(),
      https: { ...hop("socket", null, [NET]), raw: unnamed },
      driver: plainHop(unnamed),
      http2: { ...hop("socket", null, [NET]), raw: unnamed },
    };
    return line;
  };
  /** A line whose direct TLS sockets each have their one event: a Node with no row needs it. */
  const published = (line: Line): Line => {
    line.limited = [];
    line.hybrid.socket = hop("socket", "X25519", [NET]);
    line.classical.socket = hop("socket", "X25519", [NET]);
    // The sockets of tls.connect of the other hops show too.
    line.hops.https = { ...hop("socket", "X25519", [NET]), raw: X25519_RAW };
    line.hops.http2 = { ...hop("socket", "X25519", [NET]), raw: X25519_RAW };
    return line;
  };
  const fails = (
    base: Line,
    version: string,
    edit: (line: Line) => void,
    ...failures: string[]
  ) => {
    const line = structuredClone(base);
    edit(line);
    expect(transportFailures(line, version)).toEqual(failures);
  };
  /** An edit that sets the field at a dotted path of the line. */
  const set = (path: string, value: unknown) => (line: Line) => {
    const keys = path.split(".");
    const last = keys.pop() ?? "";
    let at = line as unknown as Record<string, unknown>;
    for (const key of keys) at = at[key] as Record<string, unknown>;
    at[last] = value;
  };
  const SAYS_YES = `says yes, and the socket did not name TLSv1.3 and ${TRANSPORT_GROUP}`;

  it("passes a good line on each kind of Node", () => {
    expect(transportFailures(line26(), "26.10.0")).toEqual([]);
    expect(transportFailures(line26("24.21.0"), "24.21.0")).toEqual([]);
    // The five lines of the CI run of 2026-12-12.
    expect(transportFailures(line22(), "22.0.0")).toEqual([]);
    for (const node of ["22.13.0", "23.4.0"]) {
      const line = line22(node, "3.0.15+quic");
      expect(transportFailures(line, node)).toEqual([]);
    }
    expect(transportFailures(line22("24.0.0", "3.0.16"), "24.0.0")).toEqual([]);
    expect(transportFailures(line247(), "24.7.0")).toEqual([]);
    // A 24.7.0 that names the group differs from the pins: a change of the runtime fails.
    const named247 = { ...line26("24.7.0"), openssl: "3.5.2", opensslLink: "bundled" };
    expect(transportFailures(named247, "24.7.0")).toContain(
      'the row of 24.7.0: hybrid.fetch answer is "yes", not "unknown group_not_named"',
    );
    // A Node with no row gets the hard rules only.
    expect(transportFailures(line247(), "25.1.0")).toEqual([
      "the line is of Node 24.7.0, not 25.1.0",
    ]);
    expect(transportFailures(line247("25.1.0"), "25.1.0")).toEqual([]);
  });

  const SILENT = "tls_sockets_unseen";
  const NO_NOTICE = `0 events and no ${SILENT} notice`;
  const NOTICE_SAYS = `1 events and the ${SILENT} notice`;
  /** The failures of the hops https and http2 when the notice and their events disagree. */
  const tlsHops = (events: number, notice: string) =>
    ["https", "http2"].map(
      (name) => `hops.${name}: ${events} events, and the notice ${SILENT} is ${notice}`,
    );

  it("names the runtime with no client socket on its row, never in silence", () => {
    // The row of 22.0.0 names socketEvents 0 and the notice: the direct TLS socket has no event.
    expect(transportFailures(line22(), "22.0.0")).toEqual([]);
    // A Node with no row: the notice of the report names the limit, so 0 events pass.
    expect(transportFailures(line22("22.5.0"), "22.5.0")).toEqual([]);
    // With no notice, 0 events are a silent loss: they fail (J26).
    fails(
      line22("22.5.0"),
      "22.5.0",
      set("limited", []),
      "hybrid.socket: the report named the hop 0 times, not 1",
      `hybrid.socket: ${NO_NOTICE}`,
      "classical.socket: the report named the hop 0 times, not 1",
      `classical.socket: ${NO_NOTICE}`,
      ...tlsHops(0, "not there"),
    );
    fails(
      line22(),
      "22.0.0",
      set("limited", []),
      `the row of 22.0.0: limited is [], not ${JSON.stringify([SILENT])}`,
      `hybrid.socket: ${NO_NOTICE}`,
      `classical.socket: ${NO_NOTICE}`,
      ...tlsHops(0, "not there"),
    );
    // A change in the other direction fails too: the runtime now shows the socket.
    fails(
      line22(),
      "22.0.0",
      set("hybrid.socket", hop("socket", "X25519", [NET])),
      "hybrid.socket: the report named the hop 1 times, not 0",
      `hybrid.socket: ${NOTICE_SAYS}`,
      `the row of 22.0.0: hybrid.socket channels is ${JSON.stringify([NET])}, not []`,
    );
    fails(
      line26(),
      "26.10.0",
      set("hybrid.socket", unseen([])),
      "hybrid.socket: the report named the hop 0 times, not 1",
      `hybrid.socket: ${NO_NOTICE}`,
      `the row of 26.10.0: hybrid.socket channels is [], not ${JSON.stringify([NET])}`,
    );
    // The notice where each socket is seen: the notice is false.
    fails(
      line26(),
      "26.10.0",
      set("limited", [SILENT]),
      `the row of 26.10.0: limited is ${JSON.stringify([SILENT])}, not []`,
      `hybrid.socket: ${NOTICE_SAYS}`,
      `classical.socket: ${NOTICE_SAYS}`,
      ...tlsHops(1, "there"),
    );
    // Each notice comes one time, with a code of the event.
    fails(
      line22(),
      "22.0.0",
      set("limited", [SILENT, SILENT]),
      `the notice ${SILENT} came 2 times, not 1`,
      `the row of 22.0.0: limited is ${JSON.stringify([SILENT, SILENT])}, not ${JSON.stringify([SILENT])}`,
    );
    fails(
      line26("25.1.0"),
      "25.1.0",
      set("limited", ["x"]),
      'the notice "x" is not a code of outbound.report_limited',
    );
  });

  it("fails a line that says yes with no group named", () => {
    // The fixture of the task: the report says yes, and the socket named no group.
    // A Node with no row, so the hard rule alone must catch it.
    fails(
      line26("25.1.0"),
      "25.1.0",
      (l) => {
        l.hybrid.raw = { keyInfo: {}, protocol: "TLSv1.3" };
        l.hybrid.fetch.group = null;
      },
      `hybrid.fetch: ${SAYS_YES}`,
      `hybrid.socket: ${SAYS_YES}`,
    );
    fails(line26(), "26.10.0", set("hybrid.fetch.group", null), `hybrid.fetch: ${SAYS_YES}`);
    fails(
      line26(),
      "26.10.0",
      set("hybrid.socket.tlsVersion", "TLSv1.2"),
      `hybrid.socket: ${SAYS_YES}`,
    );
    fails(
      line26(),
      "26.10.0",
      set("hybrid.raw", { keyInfo: HYBRID_KEY, protocol: "TLSv1.2" }),
      `hybrid.fetch: ${SAYS_YES}`,
      `hybrid.socket: ${SAYS_YES}`,
    );
    fails(
      line26("25.1.0"),
      "25.1.0",
      set("hybrid.raw", null),
      `hybrid.fetch: ${SAYS_YES}`,
      `hybrid.socket: ${SAYS_YES}`,
    );
  });

  it("fails a yes on a runtime with no group, and a yes for a classical server", () => {
    fails(
      published(line22("22.5.0")),
      "22.5.0",
      (l) => {
        l.hybrid.raw = { keyInfo: HYBRID_KEY, protocol: "TLSv1.3" };
        l.hybrid.fetch = hop("fetch", "X25519MLKEM768", [CONNECTED]);
      },
      `hybrid.fetch: says yes, and this runtime has no ${TRANSPORT_GROUP}`,
    );
    fails(
      line26("25.1.0"),
      "25.1.0",
      set("classical.fetch", hop("fetch", "X25519MLKEM768", FETCH)),
      `classical.fetch: ${SAYS_YES}`,
      "classical.fetch: says yes for a server that offers X25519 only",
    );
  });

  it("fails a no for a server that offers the group only, on a runtime with the group", () => {
    fails(
      line247("25.1.0"),
      "25.1.0",
      set("hybrid.fetch", hop("fetch", "X25519", FETCH)),
      `hybrid.fetch: says no for a server that offers ${TRANSPORT_GROUP} only`,
    );
  });

  it("fails a hop that the report names two times or zero times", () => {
    fails(
      line26(),
      "26.10.0",
      set("hybrid.fetch.events", 2),
      "hybrid.fetch: the report named the hop 2 times, not 1",
    );
    // J20: a fetch hop is never lost, also where the order of the channels differs.
    fails(
      line22(),
      "22.0.0",
      set("classical.fetch", unseen([CONNECTED])),
      "classical.fetch: the report named the hop 0 times, not 1",
    );
    fails(
      line26(),
      "26.10.0",
      set("hybrid.socket", unseen([NET])),
      "hybrid.socket: the report named the hop 0 times, not 1",
      `hybrid.socket: ${NO_NOTICE}`,
    );
    // A socket that no channel showed has no event: an event there names another hop.
    fails(
      line22(),
      "22.0.0",
      set("hybrid.socket", hop("socket", "X25519", [])),
      "hybrid.socket: the report named the hop 1 times, not 0",
      `hybrid.socket: ${NOTICE_SAYS}`,
    );
    fails(
      published(line22("22.5.0")),
      "22.5.0",
      set("hybrid.fetch.channels", [NET]),
      "hybrid.fetch: no channel showed the fetch hop",
    );
  });

  it("fails a throw of the script, a failed hop, and a wrong offer", () => {
    const thrown = "start: TypeError: reportKeyAgreement runs on Node.js only";
    fails(line26(), "26.10.0", set("error", thrown), `the script stopped: ${thrown}`);
    fails(
      line26(),
      "26.10.0",
      set("hybrid.fetch", { ...unseen(FETCH), error: "fetch failed" }),
      "hybrid.fetch: the hop failed: fetch failed",
      "hybrid.fetch: the report named the hop 0 times, not 1",
    );
    fails(
      line26("25.1.0"),
      "25.1.0",
      (l) => {
        l.offer = "runtime_no_ml_kem";
        l.offerEvents = 1;
      },
      'the offer is "runtime_no_ml_kem" in 1 events, not null in 0 events',
    );
    fails(
      published(line22("22.5.0")),
      "22.5.0",
      set("offerEvents", 2),
      'the offer is "runtime_no_ml_kem" in 2 events, not "runtime_no_ml_kem" in 1 events',
    );
    expect(transportFailures(null, "26.10.0")).toEqual([
      "the line is not an object of the transport script",
    ]);
    fails(
      line26(),
      "26.10.0",
      (l) => void Reflect.deleteProperty(l, "classical"),
      "classical: the line has no part",
    );
  });

  it("fails an answer with a wrong code, and a socket hop that says fetch", () => {
    fails(
      line26(),
      "26.10.0",
      set("hybrid.fetch.code", "post_quantum_off"),
      'hybrid.fetch: postQuantum "yes" with code "post_quantum_off"',
    );
    fails(
      line26("25.1.0"),
      "25.1.0",
      set("classical.socket.code", null),
      'classical.socket: postQuantum "no" with code null',
    );
    fails(
      line26(),
      "26.10.0",
      set("hybrid.socket.source", "fetch"),
      'hybrid.socket: the source is "fetch"',
    );
    // J20: where the order of the channels differs, a fetch hop says socket. A row pins it.
    const asSocket = set("hybrid.fetch.source", "socket");
    fails(line26("25.1.0"), "25.1.0", asSocket);
    fails(
      line26(),
      "26.10.0",
      asSocket,
      'the row of 26.10.0: hybrid.fetch source is "socket", not "fetch"',
    );
  });

  it("fails a value that differs from the pin of its row", () => {
    fails(
      line22(),
      "22.0.0",
      (l) => {
        l.hybrid.raw = { keyInfo: {}, protocol: "TLSv1.3" };
        l.hybrid.fetch = hop("fetch", null, [CONNECTED]);
      },
      `the row of 22.0.0: hybrid raw keyInfo is {}, not ${JSON.stringify({ type: "ECDH", name: "X25519", size: 253 })}`,
      'the row of 22.0.0: hybrid.fetch answer is "unknown group_not_named", not "no post_quantum_off"',
    );
    fails(
      line22(),
      "22.0.0",
      set("openssl", "3.5.1"),
      'the row of 22.0.0: openssl is "3.5.1", not "3.0.13" at the start',
    );
    // 24.7.0 named no group: its key data was {} on CI.
    fails(
      line247(),
      "24.7.0",
      set("hybrid.raw.keyInfo", HYBRID_KEY),
      `the row of 24.7.0: hybrid raw keyInfo is ${JSON.stringify(HYBRID_KEY)}, not {}`,
    );
    // J22: the order of secureConnect, connected, and the microtask of the judge is a fact of each Node.
    const late = ["secureConnect", "microtask", "connected"];
    fails(
      line26(),
      "26.10.0",
      set("hybrid.fetch.order", late),
      `the row of 26.10.0: hybrid.fetch order is ${JSON.stringify(late)}, not ${JSON.stringify(FETCH_ORDER)}`,
    );
    // Where the order differs, the hop is one socket hop: the hard rules pass it.
    fails(line26("25.1.0"), "25.1.0", (l) => {
      set("hybrid.fetch.order", late)(l);
      set("hybrid.fetch.source", "socket")(l);
    });
    // Node 22.0 to 22.2 have no process.getBuiltinModule: the report starts later.
    fails(
      line22(),
      "22.0.0",
      set("start", { path: "now", turns: 0 }),
      'the row of 22.0.0: start is "now", not "later"',
    );
    fails(
      line26(),
      "26.10.0",
      set("start.path", "later"),
      'the row of 26.10.0: start is "later", not "now"',
    );
    fails(
      line26("25.1.0"),
      "25.1.0",
      set("start", null),
      "the start path is undefined, not now or later",
    );
    fails(
      line26("25.1.0"),
      "25.1.0",
      set("start.turns", 2),
      "the start path is now, and the report subscribed after 2 turns",
    );
    fails(
      line26(),
      "26.10.0",
      set("classical.fetch.channels", [CONNECTED, NET]),
      `the row of 26.10.0: classical.fetch channels is ${JSON.stringify([CONNECTED, NET])}, not ${JSON.stringify(FETCH)}`,
    );
  });

  /** The key of a row: its Node and the OpenSSL link of its build (ruling J32). */
  const keyOf = (r: { node: string; opensslLink: string }) => `${r.node} ${r.opensslLink}`;
  /** Each row: CI run 6 (2026-12-13) pinned the last open rows, the official builds of J32. */
  const PINNED_ROWS = TRANSPORT_EXPECTED;

  it("has a row with a reason for each Node of the job, and the group of core", () => {
    // A job row is of an official build: its OpenSSL is bundled.
    const rows = new Map(
      TRANSPORT_EXPECTED.filter((r) => r.opensslLink === "bundled").map((r) => [r.node, r]),
    );
    for (const version of [...PACKAGE_NODES, ...TRANSPORT_NODES])
      expect(rows.get(version)?.node, version).toBe(version);
    // Ruling J32: the official builds of TRANSPORT_NODES, each value from CI run 6.
    for (const version of TRANSPORT_NODES)
      expect(rows.get(version)?.reason, version).toContain(
        "Measured on CI 2026-12-13, official build (.superpowers/sdd/2026-12-12-q2/ci-node-versions-run6.log)",
      );
    for (const row of TRANSPORT_EXPECTED) expect(row.reason.length, row.node).toBeGreaterThan(40);
    // The CI runs of 2026-12-12 pinned each value of the rows of the job, with its source.
    for (const version of PACKAGE_NODES.filter((v) => v !== NODE_22_OPENSSL_3_5)) {
      const reason = rows.get(version)?.reason;
      expect(reason, version).toContain("Measured on CI 2026-12-12, official build");
      // Round five: the hops of CI run 3.
      expect(reason, version).toContain("Hops measured on CI 2026-12-13, official build");
    }
    // Final review M7: the Node 22 with OpenSSL 3.5, each value from CI run 5.
    expect(rows.get(NODE_22_OPENSSL_3_5)?.reason).toContain(
      "Measured on CI 2026-12-13, official build (.superpowers/sdd/2026-12-12-q2/ci-node-versions-run5.log)",
    );
    // Each row with no event of a direct socket says why.
    // CI run 3: a plain socket shows there, so the text names TLS client sockets only.
    for (const row of TRANSPORT_EXPECTED.filter((r) => r.socketEvents === 0))
      expect(row.reason, row.node).toContain("This runtime does not publish TLS client sockets");
    // J26: socketEvents 0 if and only if the row has the notice tls_sockets_unseen, one time.
    for (const row of PINNED_ROWS)
      expect([row.node, row.socketEvents === 0 ? ["tls_sockets_unseen"] : []]).toEqual([
        row.node,
        row.limited,
      ]);
    expect(PINNED_ROWS.filter((r) => r.limited.length > 0).map((r) => r.node)).toEqual([
      "22.0.0",
      "22.13.0",
      "23.4.0",
      "24.0.0",
    ]);
    // process.getBuiltinModule starts at Node 22.3.0: only the floor row starts later.
    expect(PINNED_ROWS.map((r) => [r.node, r.start])).toEqual(
      PINNED_ROWS.map((r) => [r.node, r.node === "22.0.0" ? "later" : "now"]),
    );
    const names = readFileSync(`${ROOT}packages/core/src/transport/names.ts`, "utf8");
    expect(names).toContain(`export const POST_QUANTUM_GROUP = "${TRANSPORT_GROUP}";`);
    expect(names).toContain(
      `export const REPORT_LIMIT_CODES = ${JSON.stringify(REPORT_LIMIT_CODES).replaceAll(",", ", ")} as const;`,
    );
  });

  // Review M3: a row cannot be loosened with no failed test.
  /** Each path of a row whose value is MEASURE: a field, or a hop of `hops`. */
  const measuredLater = (row: object): string[] =>
    Object.entries(row).flatMap(([key, value]) =>
      value === MEASURE
        ? [key]
        : key === "hops" && typeof value === "object" && value !== null
          ? Object.entries(value)
              .filter(([, v]) => v === MEASURE)
              .map(([name]) => `hops.${name}`)
          : [],
    );

  it("allows no MEASURE in any row: each value is pinned", () => {
    // CI run 6 (2026-12-13) pinned the official builds of J32, the last open rows.
    for (const row of TRANSPORT_EXPECTED) expect(measuredLater(row), keyOf(row)).toEqual([]);
    // The six Nodes of the job, the two local Homebrew rows, and the official
    // builds of those two versions (J32): ten rows.
    expect(TRANSPORT_EXPECTED.map(keyOf)).toEqual([
      ...PACKAGE_NODES.map((v) => `${v} bundled`),
      "24.21.0 shared",
      "26.10.0 shared",
      ...TRANSPORT_NODES.map((v) => `${v} bundled`),
    ]);
    // The test reads a nested MEASURE too.
    expect(measuredLater({ hybrid: MEASURE, hops: { net: MEASURE, http: {} } })).toEqual([
      "hybrid",
      "hops.net",
    ]);
  });

  it("holds the OpenSSL of each row to a full major.minor. form, a list only on a local row", () => {
    for (const row of PINNED_ROWS) {
      const prefixes =
        typeof row.openssl === "string" ? [row.openssl] : row.openssl.map((b) => b.prefix);
      for (const prefix of prefixes) expect(prefix, row.node).toMatch(/^\d+\.\d+\./);
      // A job row is one official build: one prefix. A local row names each build (final review M6).
      if (row.opensslLink === "bundled") expect(typeof row.openssl, row.node).toBe("string");
      else
        for (const build of row.openssl as readonly { build: string }[])
          expect(build.build.length, row.node).toBeGreaterThan(20);
    }
    for (const node of ["24.21.0", "26.10.0"]) {
      const openssl = TRANSPORT_EXPECTED.find((r) => keyOf(r) === `${node} shared`)?.openssl;
      expect(typeof openssl === "string" ? [] : openssl?.map((b) => b.prefix), node).toEqual([
        "3.6.",
        "3.5.",
      ]);
    }
  });

  it("passes the OpenSSL of each build that a local row names", () => {
    // Final review M6: a build that links a shared OpenSSL 3.5 passes the local row.
    expect(transportFailures({ ...line26(), openssl: "3.5.8" }, "26.10.0")).toEqual([]);
    expect(transportFailures({ ...line26(), openssl: "3.6.5" }, "26.10.0")).toEqual([]);
    fails(
      line26(),
      "26.10.0",
      set("openssl", "3.4.0"),
      'the row of 26.10.0: openssl is "3.4.0", not one of ["3.6.","3.5."] at the start',
    );
  });

  it("holds an official build to the job row and a Homebrew build to the local row (J32)", () => {
    // The Homebrew line of 26.10.0 (OpenSSL 3.6.5, shared) passes its local row ...
    expect(transportFailures(line26(), "26.10.0")).toEqual([]);
    // ... and the same line as a bundled build fails the job row: its OpenSSL is 3.5.8 there.
    fails(
      line26(),
      "26.10.0",
      set("opensslLink", "bundled"),
      'the row of 26.10.0: openssl is "3.6.5", not "3.5.8" at the start',
    );
    // The official build of CI run 6 passes the job row.
    const official = { ...line26(), openssl: "3.5.8", opensslLink: "bundled" };
    expect(transportFailures(official, "26.10.0")).toEqual([]);
    // A link with no row of its version fails: no line goes to the hard rules in silence.
    expect(transportFailures({ ...line247(), opensslLink: "shared" }, "24.7.0")).toEqual([
      'the line of 24.7.0 has the OpenSSL link "shared", and its rows are for "bundled"',
    ]);
    expect(transportFailures({ ...line247(), opensslLink: "static" }, "24.7.0")).toEqual([
      'the OpenSSL link is "static", not "bundled" or "shared"',
      'the line of 24.7.0 has the OpenSSL link "static", and its rows are for "bundled"',
    ]);
    // A Node with no row takes either link, under the hard rules.
    expect(transportFailures({ ...line247("25.1.0"), opensslLink: "shared" }, "25.1.0")).toEqual(
      [],
    );
  });

  it("pins the official builds of 24.21.0 and 26.10.0 as CI run 6 printed them", () => {
    for (const node of TRANSPORT_NODES) {
      const official = { ...line26(node), openssl: "3.5.8", opensslLink: "bundled" };
      expect(transportFailures(official, node)).toEqual([]);
      // A change of the runtime fails: no named group, or a plain socket with no event.
      expect(transportFailures({ ...line247(node), openssl: "3.5.8" }, node)).toContain(
        `the row of ${node}: hybrid.fetch answer is "unknown group_not_named", not "yes"`,
      );
      fails(
        official,
        node,
        set("hops.net", { ...unseen([]), raw: null }),
        "hops.net: the report named the socket 0 times, not 1",
        `the row of ${node}: hops.net is {"channels":[],"order":[],"events":0,"error":null,"source":null,"answer":null}, not {"channels":["${NET}"],"order":["connect","microtask"],"events":1,"error":null,"source":"socket","answer":"unknown loopback"}`,
      );
      // The yes rule holds there too.
      fails(
        official,
        node,
        set("hops.https.raw", { keyInfo: {}, protocol: "TLSv1.3" }),
        `hops.https: ${SAYS_YES}`,
      );
    }
  });

  it("pins 22.24.0 as CI run 5 printed it: as 24.7.0, with OpenSSL 3.5.10", () => {
    const node = NODE_22_OPENSSL_3_5;
    const line = { ...line247(node), openssl: "3.5.10" };
    expect(transportFailures(line, node)).toEqual([]);
    // A change of the runtime fails: a hop that names the group, or a plain socket with no event.
    const named = { ...line26(node), openssl: "3.5.10", opensslLink: "bundled" };
    expect(transportFailures(named, node)).toContain(
      'the row of 22.24.0: hybrid.fetch answer is "yes", not "unknown group_not_named"',
    );
    fails(
      line,
      node,
      set("hops.net", { ...unseen([]), raw: null }),
      "hops.net: the report named the socket 0 times, not 1",
      `the row of 22.24.0: hops.net is {"channels":[],"order":[],"events":0,"error":null,"source":null,"answer":null}, not {"channels":["${NET}"],"order":["connect","microtask"],"events":1,"error":null,"source":"socket","answer":"unknown loopback"}`,
    );
    fails(
      line,
      node,
      set("openssl", "3.5.2"),
      'the row of 22.24.0: openssl is "3.5.2", not "3.5.10" at the start',
    );
  });

  it("holds each row of the job to the values of the CI runs", () => {
    // A literal copy of the lines of ci-node-versions-run1.log, run2.log,
    // run3.log (the hops), run5.log (22.24.0), and run6.log (the official
    // builds of 24.21.0 and 26.10.0, and each opensslLink). A change of a row must change
    // this copy in the same commit.
    const X25519 = { type: "ECDH", name: "X25519", size: 253 };
    const plain = {
      channels: [NET],
      order: ["connect", "microtask"],
      events: 1,
      error: null,
      source: "socket",
      answer: "unknown loopback",
    };
    const none = { channels: [], order: [], events: 0, error: null, source: null, answer: null };
    const old = (openssl: string, start: string) => ({
      hops: { net: plain, http: plain, https: none, driver: plain, http2: none },
      openssl,
      start,
      runtimeHasGroup: false,
      offer: "runtime_no_ml_kem",
      hybrid: "no post_quantum_off",
      hybridKeyInfo: X25519,
      classical: "no post_quantum_off",
      fetchSource: "fetch",
      fetchChannels: [CONNECTED],
      fetchOrder: ["connected"],
      socketChannels: [],
      socketEvents: 0,
      limited: ["tls_sockets_unseen"],
    });
    const pinned = (version: string) => {
      // The job row of the version: the official build, whose OpenSSL is bundled.
      const {
        node: _node,
        reason: _reason,
        opensslLink: _link,
        ...rest
      } = TRANSPORT_EXPECTED.find((r) => keyOf(r) === `${version} bundled`) ?? ({} as TransportRow);
      return rest;
    };
    expect(pinned("22.0.0")).toEqual(old("3.0.13", "later"));
    expect(pinned("22.13.0")).toEqual(old("3.0.15", "now"));
    expect(pinned("23.4.0")).toEqual(old("3.0.15", "now"));
    expect(pinned("24.0.0")).toEqual(old("3.0.16", "now"));
    const unnamed = {
      channels: [NET],
      order: ["secureConnect", "microtask"],
      events: 1,
      error: null,
      source: "socket",
      answer: "unknown group_not_named",
    };
    // ci-node-versions-run5.log: 22.24.0 shows each value of 24.7.0, with OpenSSL 3.5.10.
    expect(pinned("22.24.0")).toEqual({ ...pinned("24.7.0"), openssl: "3.5.10" });
    // ci-node-versions-run6.log: the official builds of 24.21.0 and 26.10.0 (J32).
    const named = {
      channels: [NET],
      order: ["secureConnect", "microtask"],
      events: 1,
      error: null,
      source: "socket",
      answer: "yes",
    };
    for (const node of ["24.21.0", "26.10.0"])
      expect(pinned(node), node).toEqual({
        hops: { net: plain, http: plain, https: named, driver: plain, http2: named },
        openssl: "3.5.8",
        start: "now",
        runtimeHasGroup: true,
        offer: null,
        hybrid: "yes",
        hybridKeyInfo: { type: "TLSGroup", name: "X25519MLKEM768" },
        classical: "no post_quantum_off",
        fetchSource: "fetch",
        fetchChannels: [NET, CONNECTED],
        fetchOrder: ["secureConnect", "connected", "microtask"],
        socketChannels: [NET],
        socketEvents: 1,
        limited: [],
      });
    // Run 6 printed opensslLink "bundled" on each of its eight lines: each job row is bundled.
    expect(
      [...PACKAGE_NODES, ...TRANSPORT_NODES].map(
        (v) => TRANSPORT_EXPECTED.find((r) => keyOf(r) === `${v} bundled`)?.node,
      ),
    ).toEqual([...PACKAGE_NODES, ...TRANSPORT_NODES]);
    expect(pinned("24.7.0")).toEqual({
      hops: { net: plain, http: plain, https: unnamed, driver: plain, http2: unnamed },
      openssl: "3.5.2",
      start: "now",
      runtimeHasGroup: true,
      offer: null,
      hybrid: "unknown group_not_named",
      hybridKeyInfo: {},
      classical: "no post_quantum_off",
      fetchSource: "socket",
      fetchChannels: [NET, CONNECTED],
      fetchOrder: LATE_ORDER,
      socketChannels: [NET],
      socketEvents: 1,
      limited: [],
    });
  });

  it("holds each other hop to its event count by its kind of socket, and to the yes rule", () => {
    // A plain socket (net, http, the plain socket of driver) gives 1 event on each Node.
    fails(
      line26("25.1.0"),
      "25.1.0",
      set("hops.net.events", 2),
      "hops.net: the report named the socket 2 times, not 1",
    );
    fails(
      line22("22.5.0"),
      "22.5.0",
      set("hops.http", { ...unseen([]), raw: null }),
      "hops.http: the report named the socket 0 times, not 1",
    );
    // A socket of tls.connect (https, http2) gives 0 events exactly with the notice.
    fails(
      line22("22.5.0"),
      "22.5.0",
      set("hops.https", { ...hop("socket", "X25519", [NET]), raw: X25519_RAW }),
      `hops.https: 1 events, and the notice ${SILENT} is there`,
    );
    fails(
      line26("25.1.0"),
      "25.1.0",
      set("hops.http2", { ...unseen([]), raw: HYBRID_RAW }),
      `hops.http2: 0 events, and the notice ${SILENT} is not there`,
    );
    // J30: the driver hop stays unknown by its plain socket: never yes and never no.
    fails(
      line26("25.1.0"),
      "25.1.0",
      set("hops.driver", { ...hop("socket", "X25519", [NET]), raw: X25519_RAW }),
      "hops.driver: says no; a driver socket stays unknown by its plain socket (J30)",
    );
    fails(
      line26("25.1.0"),
      "25.1.0",
      set("hops.driver", { ...hop("socket", "X25519MLKEM768", [NET]), raw: HYBRID_RAW }),
      "hops.driver: says yes; a driver socket stays unknown by its plain socket (J30)",
    );
    // Its TLS wrap gives no second event on the same port: that is 2 events.
    fails(
      line26("25.1.0"),
      "25.1.0",
      set("hops.driver.events", 2),
      "hops.driver: the report named the socket 2 times, not 1",
    );
    fails(
      line26("25.1.0"),
      "25.1.0",
      (l) => void Reflect.deleteProperty(l, "hops"),
      "hops: the line has no part",
    );
    fails(
      line26("25.1.0"),
      "25.1.0",
      (l) => void Reflect.deleteProperty(l.hops, "http2"),
      "hops.http2: the line has no hop",
    );
    // A yes needs the group in the event and in the raw read of its own socket.
    fails(
      line26("25.1.0"),
      "25.1.0",
      set("hops.https.raw", { keyInfo: {}, protocol: "TLSv1.3" }),
      `hops.https: ${SAYS_YES}`,
    );
    fails(
      line26("25.1.0"),
      "25.1.0",
      set("hops.net", { ...hop("socket", "X25519MLKEM768", [NET]), raw: null }),
      `hops.net: ${SAYS_YES}`,
    );
    fails(
      published(line22("22.5.0")),
      "22.5.0",
      set("hops.https", { ...hop("socket", "X25519MLKEM768", [NET]), raw: HYBRID_RAW }),
      `hops.https: says yes, and this runtime has no ${TRANSPORT_GROUP}`,
    );
    fails(
      line26("25.1.0"),
      "25.1.0",
      set("hops.net.code", null),
      'hops.net: postQuantum "unknown" with code null',
    );
    // Each row pins each hop: an error of a hop differs from the pin.
    expect(
      transportFailures(
        {
          ...line22(),
          hops: { ...line22().hops, http2: { ...unseen([]), raw: null, error: "ERR_X" } },
        },
        "22.0.0",
      ),
    ).toEqual([
      'the row of 22.0.0: hops.http2 is {"channels":[],"order":[],"events":0,"error":"ERR_X","source":null,"answer":null}, not {"channels":[],"order":[],"events":0,"error":null,"source":null,"answer":null}',
    ]);
    const summary = (h: MoreHop) => ({
      channels: h.channels,
      order: h.order,
      events: h.events,
      error: h.error,
      source: h.source,
      answer: h.events === 1 ? answerOf({ postQuantum: h.postQuantum ?? "", code: h.code }) : null,
    });
    const net = plainHop();
    fails(
      line26(),
      "26.10.0",
      set("hops.net.order", []),
      `the row of 26.10.0: hops.net is ${JSON.stringify(summary({ ...net, order: [] }))}, not ${JSON.stringify(summary(net))}`,
    );
  });
});
