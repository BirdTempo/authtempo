// The types of node-versions-plan.mjs for node-versions.test.ts.

/** The counts that a run on Node `from` and newer must reach. */
export interface RequiredChecks {
  from: string;
  packages: number;
  entries: number;
  checks: number;
}

export interface PlanManifest {
  name: string;
  engines?: { node?: string } | undefined;
  exports?: object | undefined;
}

export declare const ML_DSA_FLOOR: string;
/** The Node 22 with OpenSSL 3.5 that the job runs (final review M7). */
export declare const NODE_22_OPENSSL_3_5: string;
export declare const REQUIRED_CHECKS: readonly RequiredChecks[];
export declare function compareVersions(a: string, b: string): number;
export declare function floorOf(range: string | undefined): string;
export declare function planOf(
  version: string,
  manifests: readonly PlanManifest[],
): {
  promised: string[];
  notPromised: string[];
  entries: string[];
  required: RequiredChecks | undefined;
};
/** A value of a row of TRANSPORT_EXPECTED that no run has measured. */
export declare const MEASURE: "measure";
export declare const TRANSPORT_GROUP: string;
export declare const TRANSPORT_CHANNELS: { net: string; connected: string };
export declare const REQUIRE_ESM_FLOOR: string;
export declare const REPORT_LIMIT_CODES: readonly string[];
/** The other kinds of client socket of the transport line, by name. */
export declare const MORE_HOPS: readonly string[];
/** The OpenSSL links of a build: bundled (official) and shared (Homebrew), ruling J32. */
export declare const OPENSSL_LINKS: readonly string[];
/** The checks of a transport-only step (`--transport`), ruling J32. */
export declare const TRANSPORT_ONLY_CHECKS: number;

/** What the transport part must print on one Node and one build, with the reason. */
export interface TransportRow {
  node: string;
  /** The OpenSSL link of the build of the row: with `node`, the key of the row. */
  opensslLink: string;
  /** One prefix on a job row; on a local row, one prefix for each named build. */
  openssl: string | readonly { prefix: string; build: string }[];
  start: "now" | "later";
  runtimeHasGroup: boolean;
  offer: string | null;
  hybrid: string;
  /** The raw key data of the hybrid server, as the script read it. */
  hybridKeyInfo: unknown;
  classical: string;
  fetchSource: string;
  fetchChannels: readonly string[];
  fetchOrder: readonly string[];
  socketChannels: readonly string[];
  /** The events of a direct TLS socket: 0 where the runtime publishes no client socket. */
  socketEvents: 0 | 1;
  /** The code of each outbound.report_limited event, in its order. */
  limited: readonly string[];
  /** Each hop of MORE_HOPS by name: its pinned summary, or MEASURE. */
  hops: Readonly<Record<string, TransportHop | "measure">>;
  reason: string;
}

/** The pinned summary of one hop of MORE_HOPS. */
export interface TransportHop {
  channels: readonly string[];
  order: readonly string[];
  events: 0 | 1;
  error: string | null;
  source: string | null;
  answer: string | null;
}

export declare const TRANSPORT_EXPECTED: readonly TransportRow[];
export declare function answerOf(hop: { postQuantum: string; code: string | null }): string;
/** The failures of one line of scripts/node-versions-transport.mjs on Node `version`. */
export declare function transportFailures(line: unknown, version: string): string[];
export declare function verdictOf(
  run: {
    version: string;
    packages: number;
    entries: number;
    checks: number;
    failures: readonly string[];
  },
  required: RequiredChecks | undefined,
): { code: number; line: string; failures: string[] };
