// The rules of scripts/node-versions.mjs with no side effect, so a test can
// import them (scripts/release/test/node-versions.test.ts). This file runs on
// Node 22.0.0, the lowest promise of a released package. So it is plain
// JavaScript: Node strips types by default only from 22.18.0.

// The versions that the promise covers. The engines ">=22" and ">=22.13" cover
// each newer line too: 23, 24, 25, 26, and later. The job runs the floors, the
// first version of the lines 23 and 24 with node:sqlite, 24.7.0, and the newest
// Node 22 with OpenSSL 3.5 (NODE_22_OPENSSL_3_5).
//
// The text ">=22.13" also covers Node 23.0.0 to 23.3.0, and SQLite does not
// work there: node:sqlite needs the flag --experimental-sqlite until 23.4.0. On
// 2026-12-04, this script failed on 23.0.0, 23.1.0, 23.2.0, and 23.3.0 for that
// cause only: each entry loads, and the memory flows pass. No step runs them.
// The owner kept engines as it is on 2026-12-06: Node 23 gets no more fixes, and
// only the SQLite entry fails there. The docs name 22.13 to 22.x and 23.4 or
// newer for node:sqlite instead.

/** The first Node with ML-DSA-44 in Web Crypto. Core names it in its ConfigError. */
export const ML_DSA_FLOOR = "24.7.0";

/**
 * A Node 22 with OpenSSL 3.5: the Node 22 that most apps run (final review M7,
 * 2026-12-13). nodejs.org/dist/index.json, read 2026-12-13 (01:33 local): the
 * first Node 22 with OpenSSL 3.5 is 22.20.0 (2025-09-24, OpenSSL 3.5.2); the
 * newest Node 22 is 22.24.0 (2026-12-07, OpenSSL 3.5.10). The job runs the
 * newest. It has the counts of the row of 22.13.0, so it adds no row of
 * REQUIRED_CHECKS.
 */
export const NODE_22_OPENSSL_3_5 = "22.24.0";

/**
 * What a run on each Node must count, from the newest row that is not above
 * the running version. The numbers are written by hand on purpose: a check
 * that does not run in silence gives another number, and the run fails. A new
 * released package or a new export changes `packages`, `entries`, and `checks`
 * here in the same commit, and node-versions.test.ts names the new numbers.
 *
 * `checks` is `entries` plus the checks of the flows. Counted 2026-12-04.
 * Plan q2 Task 3 (2026-12-12) adds the entry `@authtempo/core/transport-report`
 * on each row: one more entry, and so one more check. Core promises `>=22`,
 * and the entry loads on each Node: it loads its Node modules only on Node.
 *
 * A flow is one algorithm on one adapter: 6 checks.
 *
 * Plan q2 Task 4 (2026-12-12) adds the transport part on each row: 3 checks
 * (the exit of the child, its one line, and the rules of that line). It adds
 * 1 check of require() of each export of core from REQUIRE_ESM_FLOOR (J23).
 *
 * - 22.0.0: no node:sqlite and no CLI, because their floor is 22.13. So 3
 *   flows on the memory adapter, 1 ML-DSA refusal, and the transport part:
 *   54 + 18 + 1 + 3. No require(esm), so no require check.
 * - 22.13.0: 3 flows and 1 refusal on each of 2 adapters, 4 CLI checks, the
 *   transport part, and the require check: 80 + 36 + 2 + 4 + 3 + 1.
 * - 24.7.0: ML-DSA-44 is a fourth algorithm, and core refuses nothing:
 *   80 + 48 + 4 + 3 + 1.
 *
 * Node 22.12.x has require(esm) and the row of 22.0.0, so a run there counts
 * 77. The table allows no row that the job does not run, so verdictOf adds
 * the require check there (review M5).
 */
export const REQUIRED_CHECKS = [
  { from: "22.0.0", packages: 22, entries: 54, checks: 76 },
  { from: "22.13.0", packages: 27, entries: 80, checks: 126 },
  { from: "24.7.0", packages: 27, entries: 80, checks: 136 },
];

/**
 * The first Node 22 that loads an ES module through require() with no flag
 * (require(esm); 22.12.0 and 20.19.0, packages/core/test/fixtures/require-entries.cjs,
 * ruling J23 of plan q2). Below it the run prints a skip and counts no check.
 */
export const REQUIRE_ESM_FLOOR = "22.12.0";

/**
 * The checks of `node scripts/node-versions.mjs <version> --transport`: the 3
 * checks of the transport part, and no other (ruling J32, 2026-12-13).
 */
export const TRANSPORT_ONLY_CHECKS = 3;

/** -1, 0, or 1 for two versions of the form x.y.z. */
export function compareVersions(a, b) {
  const pa = a.split(".").map(Number);
  const pb = b.split(".").map(Number);
  for (let k = 0; k < 3; k++) {
    const d = (pa[k] ?? 0) - (pb[k] ?? 0);
    if (d !== 0) return Math.sign(d);
  }
  return 0;
}

/** "22.13.0" from ">=22.13". Another form stops the run: its floor is not known. */
export function floorOf(range) {
  const m = /^>=(\d+)(?:\.(\d+))?(?:\.(\d+))?$/.exec(range ?? "");
  if (m === null) throw new Error(`the engines range ${range} is not ">=<version>"`);
  return `${m[1]}.${m[2] ?? 0}.${m[3] ?? 0}`;
}

/**
 * The packages that promise `version`, each of their entries, the packages
 * that do not promise it, and the row that the run must reach.
 */
export function planOf(version, manifests) {
  const promised = [];
  const notPromised = [];
  const entries = [];
  for (const { name, engines, exports } of manifests) {
    if (compareVersions(floorOf(engines?.node), version) > 0) {
      notPromised.push(`${name} ${engines.node}`);
      continue;
    }
    const subpaths = Object.keys(exports ?? {});
    if (subpaths.length === 0) throw new Error(`${name} has no exports map`);
    promised.push(name);
    for (const subpath of subpaths) entries.push(name + subpath.slice(1));
  }
  const required = REQUIRED_CHECKS.filter((r) => compareVersions(r.from, version) <= 0).sort(
    (a, b) => compareVersions(b.from, a.from),
  )[0];
  return { promised, notPromised, entries, required };
}

/** The summary line, the failures, and the exit code of a run. */
export function verdictOf(run, required) {
  const failures = [...run.failures];
  if (required === undefined) failures.push(`no row of REQUIRED_CHECKS covers Node ${run.version}`);
  else {
    if (run.packages !== required.packages)
      failures.push(`the run read ${run.packages} packages, not ${required.packages}`);
    if (run.entries !== required.entries)
      failures.push(`the run loaded ${run.entries} entries, not ${required.entries}`);
    // Review M5: a row below REQUIRE_ESM_FLOOR does not count the require check,
    // and a Node from that floor (22.12.x under the row of 22.0.0) runs it.
    const requireCheck =
      compareVersions(run.version, REQUIRE_ESM_FLOOR) >= 0 &&
      compareVersions(required.from, REQUIRE_ESM_FLOOR) < 0
        ? 1
        : 0;
    const checks = required.checks + requireCheck;
    if (run.checks !== checks) failures.push(`the run made ${run.checks} checks, not ${checks}`);
  }
  const word = failures.length === 0 ? "PASS" : "FAIL";
  return {
    code: failures.length === 0 ? 0 : 1,
    line: `node-versions: ${word} node=${run.version} packages=${run.packages} entries=${run.entries} checks=${run.checks} failures=${failures.length}`,
    failures,
  };
}

// The transport part (plan q2 Task 4, 2026-12-12). scripts/node-versions-transport.mjs
// runs the key agreement report of the built core in a child process, against
// local TLS servers, and prints one line. transportFailures holds that line to
// the hard rules and to the row of its Node in TRANSPORT_EXPECTED.

/** The hybrid group. node-versions.test.ts holds it to POST_QUANTUM_GROUP of core. */
export const TRANSPORT_GROUP = "X25519MLKEM768";

/**
 * The value of a row that no run has measured. Only the hard rules hold it.
 * The CI runs of 2026-12-12 and 2026-12-13 pinned each value of the job rows,
 * and node-versions.test.ts allows it in no row. A new row may use it for one
 * CI run, with a dated open list in that test.
 */
export const MEASURE = "measure";

/**
 * The OpenSSL link of a build (ruling J32, 2026-12-13): an official build
 * carries its own OpenSSL (`bundled`); a Homebrew build links the OpenSSL of
 * the system (`shared`, node_shared_openssl true). A line names its link, and
 * the row of a line is the row of its Node and its link: an official build on
 * CI is held to the job row, a Homebrew build to the local row.
 */
export const OPENSSL_LINKS = ["bundled", "shared"];
const [BUNDLED, SHARED] = OPENSSL_LINKS;

/**
 * The two channels that the report reads (packages/core/src/transport-report.ts
 * at cd3f321ca: ruling J22 took out undici:client:beforeConnect).
 */
export const TRANSPORT_CHANNELS = {
  net: "net.client.socket",
  connected: "undici:client:connected",
};

const { net: NET, connected: CONNECTED } = TRANSPORT_CHANNELS;
/** The answer of a classical hop: TLS 1.3 with a named classical group. */
const NO = "no post_quantum_off";
/**
 * The start of the report. `now`: `process.getBuiltinModule` exists (from Node
 * 22.3.0, docs v24.24.0 process.html, read 2026-12-12), and the call
 * subscribes at once. `later`: the call answers at once and the report
 * subscribes when the import of its modules ends.
 */
const NOW = "now";
/** The key data of an X25519 hop, as Node names it (measure.md M1; each CI Node, 2026-12-12). */
const X25519_KEY = { type: "ECDH", name: "X25519", size: 253 };
/** Where the CI run of 2026-12-12 comes from: the job node-versions, the official build of nodejs.org. */
const ON_CI =
  "Measured on CI 2026-12-12, official build (.superpowers/sdd/2026-12-12-q2/ci-node-versions-run1.log; the notice in run2.log).";
/**
 * The other kinds of client socket of round four (review I2, 2026-12-13), by
 * the name of the line: a plain `net.connect`, `http.request`, `https.request`
 * with an agent, the driver shape (`net.connect`, then `tls.connect({ socket
 * })`), and `http2.connect`. Each is one socket to a server of its own.
 */
export const MORE_HOPS = ["net", "http", "https", "driver", "http2"];
/**
 * The hops whose socket `tls.connect` makes. Such a socket gives 0 events
 * exactly on a Node whose line has the notice, and 1 event without it. The
 * other hops make a plain socket (for `driver`, the plain socket under its TLS
 * wrap): 1 event on each Node (CI run 3, 2026-12-13).
 */
const TLS_HOPS = ["https", "http2"];
/** Where CI run 3 comes from: the hops of round four. */
const HOPS_ON_CI =
  "Hops measured on CI 2026-12-13, official build (.superpowers/sdd/2026-12-12-q2/ci-node-versions-run3.log).";
/** A hop whose socket no channel showed: no event. */
const UNSEEN_HOP = { channels: [], order: [], events: 0, error: null, source: null, answer: null };
const MEASURED_PLAIN = {
  channels: [NET],
  order: ["connect", "microtask"],
  events: 1,
  error: null,
  source: "socket",
  answer: "unknown loopback",
};
const MEASURED_TLS = {
  channels: [NET],
  order: ["secureConnect", "microtask"],
  events: 1,
  error: null,
  source: "socket",
  answer: "yes",
};
/**
 * The codes of `outbound.report_limited` (REPORT_LIMIT_CODES of
 * packages/core/src/transport/names.ts; node-versions.test.ts holds the two
 * equal). The report sends each one time at most (J26, J28).
 */
export const REPORT_LIMIT_CODES = ["module_refused", "tls_sockets_unseen"];
const SILENT = "tls_sockets_unseen";
/**
 * A row of a Node with OpenSSL 3.0 that publishes no client socket, as the CI
 * run read it. The fetch hop comes through connected only, and is a `fetch`
 * hop. `socketEvents: 0` is the named exception of the rule "one event for
 * each hop": a direct TLS socket gives no event, because no channel shows it.
 * The report says so itself: the probe of its start sees no publish of its
 * own socket, so it sends `tls_sockets_unseen` one time (J26).
 */
const OPENSSL_3_0 = {
  opensslLink: BUNDLED,
  // CI run 3: each plain socket shows on net.client.socket; a socket of tls.connect does not.
  hops: {
    net: MEASURED_PLAIN,
    http: MEASURED_PLAIN,
    https: UNSEEN_HOP,
    driver: MEASURED_PLAIN,
    http2: UNSEEN_HOP,
  },
  limited: [SILENT],
  start: NOW,
  runtimeHasGroup: false,
  offer: "runtime_no_ml_kem",
  hybrid: NO,
  hybridKeyInfo: X25519_KEY,
  classical: NO,
  fetchSource: "fetch",
  fetchChannels: [CONNECTED],
  fetchOrder: ["connected"],
  socketChannels: [],
  socketEvents: 0,
};
const OPENSSL_3_0_REASON = `has no ML-KEM, so the context with the group throws and the offer is runtime_no_ml_kem. The hybrid server keeps its defaults and takes X25519, which Node names as ECDH: each hop says no. This runtime does not publish TLS client sockets: net.client.socket fired for no socket that tls.connect makes (the fetch socket, the tls.connect socket, https, http2). So the fetch hop comes through connected only, and a direct TLS socket gives 0 events. ${ON_CI} The notice: the probe of the start calls the same Socket.prototype.connect as tls.connect, so it sees no publish and the report sends tls_sockets_unseen one time (code of f25a25898, socketChannelPublishes; CI run 2 showed it). ${HOPS_ON_CI} A plain socket (net.connect, http.request, the plain socket of the driver) does show: 1 event, unknown, loopback. https and http2 give 0 events.`;
/** A row of a local Node that measure.md read (Homebrew builds, OpenSSL 3.6.5, 2026-12-12). */
const MEASURED_HERE = {
  opensslLink: SHARED,
  // Final review M6: one prefix for each build of this version. Since J32 an
  // official build links its bundled OpenSSL and goes to the job row instead.
  openssl: [
    { prefix: "3.6.", build: "Homebrew (shared OpenSSL 3.6.5), measured here 2026-12-12" },
    {
      prefix: "3.5.",
      build:
        "a build that links a shared OpenSSL 3.5, as a Linux distribution can; not measured here",
    },
  ],
  start: NOW,
  runtimeHasGroup: true,
  offer: null,
  hybrid: "yes",
  hybridKeyInfo: { type: "TLSGroup", name: "X25519MLKEM768" },
  classical: NO,
  fetchSource: "fetch",
  fetchChannels: [NET, CONNECTED],
  fetchOrder: ["secureConnect", "connected", "microtask"],
  socketChannels: [NET],
  socketEvents: 1,
  limited: [],
  // Each socket shows on net.client.socket. A plain socket is unknown, loopback;
  // the driver gives one event for its plain socket, and its TLS wrap no event.
  hops: {
    net: MEASURED_PLAIN,
    http: MEASURED_PLAIN,
    https: MEASURED_TLS,
    driver: MEASURED_PLAIN,
    http2: MEASURED_TLS,
  },
};
const MEASURED_HERE_REASON =
  "measure.md M1, M2, M5 and the tests of Task 3 (Homebrew build, OpenSSL 3.6.5, 2026-12-12): the key data names TLSGroup X25519MLKEM768; a fetch fires net.client.socket, then connected in the secureConnect of undici, before the microtask of the judge; tls.connect fires net.client.socket. The hops of MORE_HOPS: measured with node-versions-transport.mjs on 2026-12-13. The OpenSSL pin names each build that links a shared OpenSSL: the Homebrew build links 3.6, which this machine measured. The official build of this version (OpenSSL 3.5.8 bundled, the release index) is held to the job row of TRANSPORT_NODES (ruling J32).";
/**
 * A row of an official Node with OpenSSL 3.5 that names no hybrid group, as CI
 * read it: 24.7.0 (runs 1 to 3, 2026-12-12 and 2026-12-13) and 22.24.0 (run 5,
 * 2026-12-13) show the same values. Each socket shows on net.client.socket,
 * so the probe sees its publish and no notice comes.
 */
const OPENSSL_3_5_UNNAMED = {
  opensslLink: BUNDLED,
  start: NOW,
  runtimeHasGroup: true,
  offer: null,
  hybrid: "unknown group_not_named",
  hybridKeyInfo: {},
  classical: NO,
  fetchSource: "socket",
  fetchChannels: [NET, CONNECTED],
  fetchOrder: ["secureConnect", "microtask", "connected"],
  socketChannels: [NET],
  socketEvents: 1,
  limited: [],
  hops: {
    net: MEASURED_PLAIN,
    http: MEASURED_PLAIN,
    https: { ...MEASURED_TLS, answer: "unknown group_not_named" },
    driver: MEASURED_PLAIN,
    http2: { ...MEASURED_TLS, answer: "unknown group_not_named" },
  },
};

/**
 * What the report says on each Node, with the reason. A field is an exact
 * value, or MEASURE where no run has read it. `openssl` is the start of the
 * version text. `start` is `now` or `later`. `hybrid` and `classical` are the
 * answer of each hop of that server that has an event: `postQuantum`, and the
 * code after one space. `hybridKeyInfo` is the raw key data of the hybrid
 * server. `fetchSource` is the source of each fetch hop; the channels are the
 * names that fire during one hop, in their order. `fetchOrder` is the order of
 * the secureConnect of the fetch socket, the channel connected, and a
 * microtask queued at that secureConnect: the report judges a hop in such a
 * microtask, so connected must come first for a `fetch` source (J22). Where
 * it does not, the hop is one `socket` hop. `socketEvents` is the count of
 * events of a direct TLS socket: 1, or 0 where the runtime publishes no
 * client socket. `limited` is the code of each `outbound.report_limited`
 * event, in its order.
 *
 * The rule of J26, held by node-versions.test.ts on each row and by
 * transportFailures on each line: `socketEvents: 0` if and only if `limited`
 * holds `tls_sockets_unseen` one time. A line with a socket hop of 0 events
 * and no notice fails (the report is silent), and a line with the notice and
 * a socket hop of 1 event fails (the notice is false). A Node with no row
 * expects 0 socket events with the notice, else 1.
 */
export const TRANSPORT_EXPECTED = [
  {
    node: "22.0.0",
    openssl: "3.0.13",
    ...OPENSSL_3_0,
    start: "later",
    reason: `OpenSSL 3.0.13 ${OPENSSL_3_0_REASON} No process.getBuiltinModule before 22.3.0, so the report started later, after 1 turn. The late start does not change the notice: the import of the modules ended (CI run 1 reported the fetch hops), so startLater sends no module_refused, and startReport runs the same probe, so one tls_sockets_unseen comes when the report starts. The script waits for that start before it reads the events.`,
  },
  {
    node: "22.13.0",
    openssl: "3.0.15",
    ...OPENSSL_3_0,
    reason: `OpenSSL 3.0.15 ${OPENSSL_3_0_REASON}`,
  },
  {
    // Final review M7: the newest Node 22, with OpenSSL 3.5.
    node: NODE_22_OPENSSL_3_5,
    openssl: "3.5.10",
    ...OPENSSL_3_5_UNNAMED,
    reason:
      "OpenSSL 3.5.10 has the group, so the offer check passes and the hybrid server takes the group. Each value is that of 24.7.0: the key data of the hybrid hop is {}, so the hybrid hop, https, and http2 are unknown, group_not_named; connected comes after the microtask of the judge, so the fetch hop is one socket hop; each of the five hops gives 1 event, and no notice comes. Measured on CI 2026-12-13, official build (.superpowers/sdd/2026-12-12-q2/ci-node-versions-run5.log).",
  },
  {
    node: "23.4.0",
    openssl: "3.0.15",
    ...OPENSSL_3_0,
    reason: `OpenSSL 3.0.15 ${OPENSSL_3_0_REASON}`,
  },
  {
    node: "24.0.0",
    openssl: "3.0.16",
    ...OPENSSL_3_0,
    reason: `OpenSSL 3.0.16 ${OPENSSL_3_0_REASON}`,
  },
  {
    node: "24.7.0",
    openssl: "3.5.2",
    ...OPENSSL_3_5_UNNAMED,
    reason: `OpenSSL 3.5.2 has the group, so the offer check passes and the hybrid server takes the group. The key data of the hybrid hop is {}: this Node names no TLSGroup (F2), so the hybrid hop is unknown, group_not_named. connected comes after the microtask of the judge, so the fetch hop is one socket hop. ${ON_CI} ${HOPS_ON_CI} Each of the five hops gives 1 event; https and http2 name no group either: unknown, group_not_named.`,
  },
  { node: "24.21.0", ...MEASURED_HERE, reason: MEASURED_HERE_REASON },
  { node: "26.10.0", ...MEASURED_HERE, reason: MEASURED_HERE_REASON },
  // Ruling J32: the official build of each version that only Homebrew had
  // measured (TRANSPORT_NODES of release-facts.ts). Open in each value for one
  // CI run (OPEN_UNTIL_NEXT_RUN of node-versions.test.ts, 2026-12-13).
  ...["24.21.0", "26.10.0"].map((node) => ({
    node,
    opensslLink: BUNDLED,
    openssl: MEASURE,
    start: MEASURE,
    runtimeHasGroup: MEASURE,
    offer: MEASURE,
    hybrid: MEASURE,
    hybridKeyInfo: MEASURE,
    classical: MEASURE,
    fetchSource: MEASURE,
    fetchChannels: MEASURE,
    fetchOrder: MEASURE,
    socketChannels: MEASURE,
    socketEvents: MEASURE,
    limited: MEASURE,
    hops: Object.fromEntries(MORE_HOPS.map((name) => [name, MEASURE])),
    reason: `Not measured yet: the official build of ${node} (OpenSSL 3.5.8 bundled, nodejs.org/dist/index.json read 2026-12-13). Only a Homebrew build of this version was measured, and no official build measured so far says yes. The next CI run measures each value; the hard rules hold the line until then.`,
  })),
];

const isObject = (value) => typeof value === "object" && value !== null;
const show = (value) => JSON.stringify(value) ?? String(value);
/** Lower case of A to Z only, as the judge of core compares the group (J12). */
const fold = (text) =>
  typeof text === "string" ? text.replace(/[A-Z]/g, (c) => c.toLowerCase()) : null;

/** The answer of one hop with its event: "yes", or the answer and its code. */
export function answerOf(hop) {
  return hop.code === null ? hop.postQuantum : `${hop.postQuantum} ${hop.code}`;
}

/**
 * The failures of one line of the transport script on Node `version`. The
 * hard rules hold on each Node: the script did not stop; the offer agrees with
 * the runtime; a fetch hop has one event; a socket hop has one event, or the
 * `socketEvents` of the row of `version`; a `yes` needs TLS 1.3 and the group,
 * both in the event and in the raw read of the socket; no `yes` without the
 * group in the runtime or from a classical server; no `no` from a server that
 * offers the group only. Then each value of the row of `version` that is not
 * MEASURE must be equal.
 */
export function transportFailures(line, version) {
  if (!isObject(line)) return ["the line is not an object of the transport script"];
  if (line.node !== version) return [`the line is of Node ${line.node}, not ${version}`];
  if (line.error !== null) return [`the script stopped: ${line.error}`];
  const failures = [];
  // J32: the row of the Node and of the OpenSSL link of its build.
  const link = line.opensslLink;
  if (!OPENSSL_LINKS.includes(link))
    failures.push(`the OpenSSL link is ${show(link)}, not "bundled" or "shared"`);
  const rows = TRANSPORT_EXPECTED.filter((r) => r.node === version);
  const row = rows.find((r) => r.opensslLink === link);
  // A version with rows for another build only: no line goes to the hard rules in silence.
  if (rows.length > 0 && row === undefined)
    failures.push(
      `the line of ${version} has the OpenSSL link ${show(link)}, and its rows are for ${rows.map((r) => show(r.opensslLink)).join(" and ")}`,
    );
  const pin = (field, actual, expected) => {
    if (row === undefined || expected === MEASURE || show(actual) === show(expected)) return;
    failures.push(`the row of ${version}: ${field} is ${show(actual)}, not ${show(expected)}`);
  };

  const hasGroup = line.runtimeHasGroup;
  if (typeof hasGroup !== "boolean")
    failures.push(`runtimeHasGroup is ${show(hasGroup)}, not true or false`);
  // J11. The script keeps tls.DEFAULT_ECDH_CURVE at "auto", so only the runtime decides.
  const offer = hasGroup === true ? null : "runtime_no_ml_kem";
  const offers = offer === null ? 0 : 1;
  if (line.offer !== offer || line.offerEvents !== offers)
    failures.push(
      `the offer is ${show(line.offer)} in ${line.offerEvents} events, not ${show(offer)} in ${offers} events`,
    );
  // A job row names one prefix; a local row a list, one for each build (final review M6).
  if (row !== undefined && row.openssl !== MEASURE) {
    const prefixes = Array.isArray(row.openssl) ? row.openssl.map((b) => b.prefix) : [row.openssl];
    if (!prefixes.some((prefix) => String(line.openssl).startsWith(prefix)))
      failures.push(
        `the row of ${version}: openssl is ${show(line.openssl)}, not ${prefixes.length === 1 ? show(prefixes[0]) : `one of ${show(prefixes)}`} at the start`,
      );
  }
  pin("runtimeHasGroup", hasGroup, row?.runtimeHasGroup);
  pin("offer", line.offer, row?.offer);
  const path = isObject(line.start) ? line.start.path : undefined;
  if (path !== "now" && path !== "later")
    failures.push(`the start path is ${show(path)}, not now or later`);
  else pin("start", path, row?.start);
  // With process.getBuiltinModule the call subscribes before it answers.
  if (path === "now" && line.start.turns !== 0)
    failures.push(
      `the start path is now, and the report subscribed after ${line.start.turns} turns`,
    );
  // J26, J28: each notice of the report comes one time at most, with a code of the event.
  const limited = Array.isArray(line.limited) ? line.limited : [];
  if (!Array.isArray(line.limited))
    failures.push(`the notices are ${show(line.limited)}, not a list`);
  for (const code of new Set(limited)) {
    const count = limited.filter((c) => c === code).length;
    if (!REPORT_LIMIT_CODES.includes(code))
      failures.push(`the notice ${show(code)} is not a code of outbound.report_limited`);
    else if (count !== 1) failures.push(`the notice ${code} came ${count} times, not 1`);
  }
  pin("limited", limited, row?.limited);
  const silent = limited.includes(SILENT);

  for (const side of ["hybrid", "classical"]) {
    const part = line[side];
    if (!isObject(part)) {
      failures.push(`${side}: the line has no part`);
      continue;
    }
    const raw = isObject(part.raw) ? part.raw : {};
    const rawName = isObject(raw.keyInfo) ? raw.keyInfo.name : null;
    if (side === "hybrid") pin("hybrid raw keyInfo", raw.keyInfo, row?.hybridKeyInfo);
    for (const kind of ["fetch", "socket"]) {
      const where = `${side}.${kind}`;
      const hop = part[kind];
      if (!isObject(hop)) {
        failures.push(`${where}: the line has no hop`);
        continue;
      }
      if (hop.error !== null) failures.push(`${where}: the hop failed: ${hop.error}`);
      const channels = Array.isArray(hop.channels) ? hop.channels : [];
      // J20: a fetch hop is reported one time, also when the order of the
      // channels differs. A direct TLS socket is reported one time, except on
      // a row that names socketEvents 0: there the runtime publishes no client
      // socket (CI 2026-12-12). A Node with no row expects 0 only with the
      // notice tls_sockets_unseen, so the exception is never silent.
      let expected = 1;
      if (kind === "fetch") {
        if (!channels.includes(CONNECTED))
          failures.push(`${where}: no channel showed the fetch hop`);
      }
      // An open row (J32) has no socketEvents yet: the notice decides, as with no row.
      else
        expected =
          row?.socketEvents === undefined || row.socketEvents === MEASURE
            ? silent
              ? 0
              : 1
            : row.socketEvents;
      if (hop.events !== expected)
        failures.push(`${where}: the report named the hop ${hop.events} times, not ${expected}`);
      // J26: never 0 socket events with no notice, and never the notice with a socket event.
      if (kind === "socket" && hop.events === 0 && !silent)
        failures.push(`${where}: 0 events and no ${SILENT} notice`);
      if (kind === "socket" && hop.events === 1 && silent)
        failures.push(`${where}: 1 events and the ${SILENT} notice`);
      pin(
        `${where} channels`,
        channels,
        kind === "fetch" ? row?.fetchChannels : row?.socketChannels,
      );
      if (hop.events !== 1) continue;
      // J22: where connected comes after the judge, the hop is one socket hop. A row pins the order.
      if (kind === "fetch") pin(`${where} order`, hop.order, row?.fetchOrder);

      const pq = hop.postQuantum;
      if (!["yes", "no", "unknown"].includes(pq) || (pq === "yes") !== (hop.code === null)) {
        failures.push(`${where}: postQuantum ${show(pq)} with code ${show(hop.code)}`);
        continue;
      }
      const sources = kind === "fetch" ? ["fetch", "socket"] : ["socket"];
      if (!sources.includes(hop.source))
        failures.push(`${where}: the source is ${show(hop.source)}`);
      if (kind === "fetch") pin(`${where} source`, hop.source, row?.fetchSource);
      if (pq === "yes") {
        const named =
          hop.tlsVersion === "TLSv1.3" &&
          fold(hop.group) === fold(TRANSPORT_GROUP) &&
          raw.protocol === "TLSv1.3" &&
          fold(rawName) === fold(TRANSPORT_GROUP);
        if (!named)
          failures.push(
            `${where}: says yes, and the socket did not name TLSv1.3 and ${TRANSPORT_GROUP}`,
          );
        if (side === "classical")
          failures.push(`${where}: says yes for a server that offers X25519 only`);
        if (hasGroup === false)
          failures.push(`${where}: says yes, and this runtime has no ${TRANSPORT_GROUP}`);
      }
      if (pq === "no" && side === "hybrid" && hasGroup === true)
        failures.push(`${where}: says no for a server that offers ${TRANSPORT_GROUP} only`);
      pin(`${where} answer`, answerOf(hop), row?.[side]);
    }
  }

  // The hops of MORE_HOPS (review I2, pinned from CI run 3 on 2026-12-13).
  // The hard rules on each Node: a socket of tls.connect (TLS_HOPS) gives 0
  // events exactly with the notice, and 1 event exactly without it; a plain
  // socket gives 1 event (for `driver`, its TLS wrap gives none, so a second
  // event on its port fails); the driver stays `unknown` (J30); a valid
  // answer; and the yes rule. Each row pins each hop, its error too.
  const more = line.hops;
  if (!isObject(more)) failures.push("hops: the line has no part");
  else
    for (const name of MORE_HOPS) {
      const where = `hops.${name}`;
      const hop = more[name];
      if (!isObject(hop)) {
        failures.push(`${where}: the line has no hop`);
        continue;
      }
      if (TLS_HOPS.includes(name)) {
        if (hop.events !== (silent ? 0 : 1))
          failures.push(
            `${where}: ${hop.events} events, and the notice ${SILENT} is ${silent ? "there" : "not there"}`,
          );
      } else if (row?.hops?.[name] === MEASURE) {
        // An open row (J32) allows 0 or 1 events of a plain socket: no run has
        // shown that its channel fires on that build.
        if (hop.events !== 0 && hop.events !== 1)
          failures.push(`${where}: the report named the socket ${hop.events} times, not 0 or 1`);
      } else if (hop.events !== 1)
        failures.push(`${where}: the report named the socket ${hop.events} times, not 1`);
      const answer = hop.events === 1 ? answerOf(hop) : null;
      pin(
        where,
        {
          channels: hop.channels,
          order: hop.order,
          events: hop.events,
          error: hop.error,
          source: hop.source,
          answer,
        },
        row?.hops?.[name],
      );
      if (hop.events !== 1) continue;
      const pq = hop.postQuantum;
      if (!["yes", "no", "unknown"].includes(pq) || (pq === "yes") !== (hop.code === null)) {
        failures.push(`${where}: postQuantum ${show(pq)} with code ${show(hop.code)}`);
        continue;
      }
      // J30: the report judges a driver hop by its plain socket, so it never says yes or no.
      if (name === "driver" && pq !== "unknown") {
        failures.push(
          `${where}: says ${pq}; a driver socket stays unknown by its plain socket (J30)`,
        );
        continue;
      }
      if (pq !== "yes") continue;
      const raw = isObject(hop.raw) ? hop.raw : {};
      const rawName = isObject(raw.keyInfo) ? raw.keyInfo.name : null;
      const named =
        hop.tlsVersion === "TLSv1.3" &&
        fold(hop.group) === fold(TRANSPORT_GROUP) &&
        raw.protocol === "TLSv1.3" &&
        fold(rawName) === fold(TRANSPORT_GROUP);
      if (!named)
        failures.push(
          `${where}: says yes, and the socket did not name TLSv1.3 and ${TRANSPORT_GROUP}`,
        );
      if (hasGroup === false)
        failures.push(`${where}: says yes, and this runtime has no ${TRANSPORT_GROUP}`);
    }
  return failures;
}
