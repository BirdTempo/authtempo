import {
  OUTBOUND_CURSOR_MAX_CHARS,
  OUTBOUND_HOST_MAX_CHARS,
  OUTBOUND_HOSTS_MAX,
  OUTBOUND_HOSTS_TOTAL_MAX,
  OUTBOUND_KINDS,
  OUTBOUND_PAGES_MAX,
  OUTBOUND_SOURCE_MAX_CHARS,
} from "@authtempo/core/operator-secret";
import type { DatabaseKeyAgreement, OutboundTarget } from "./checks.js";
import { Stop, UsageError } from "./errors.js";
import type { Io } from "./io.js";
import { HostError } from "./net.js";
import { OperatorStop, operatorCall } from "./operator-client.js";
import type { Ctx } from "./output.js";
import { CALLS_PER_HOUR } from "./rewrap-limits.js";

// The host list of `authtempo check --outbound` (plan q1): the hosts of the
// operator route, the database of `--target`, and `--outbound-host`. Each
// function gives `OutboundTarget` values, which hold a host, a port, a hop,
// and the sources, and never a URL. src/checks.ts judges each target.

/**
 * The probe of `CheckInput.outbound`: a `tls` hop goes to the TLS probe, a
 * `postgres` or `mysql` hop to the database probe with its preamble, each
 * with the time limit of the run. runChecks probes no `plain` hop and no
 * `binding`, so such a call is a fault of the CLI.
 */
export function outboundProbe(
  io: Pick<Io, "keyAgreement" | "databaseKeyAgreement">,
  timeoutMs: number,
): (t: OutboundTarget) => Promise<DatabaseKeyAgreement> {
  return (t) => {
    const at = { host: t.host, port: t.port, timeoutMs };
    if (t.hop === "tls") return io.keyAgreement(at);
    if (t.hop === "postgres" || t.hop === "mysql")
      return io.databaseKeyAgreement({ ...at, protocol: t.hop });
    throw new Error(`authtempo: no probe of a ${t.hop} hop`);
  };
}

/** The usage text of a bad `--outbound-host` value (contract H9). */
export const OUTBOUND_HOST_USAGE =
  "--outbound-host takes host[:port], https://host[:port], or http://host[:port], with a port from 1 to 65535";

/**
 * A DNS name in LDH form (RFC 1123 section 2.1), the rule of core's route
 * (`outboundHostOf`, contract H19 (1)): labels of 1 to 63 lower-case
 * letters, digits, and hyphens, joined by dots. A label starts and ends with
 * a letter or a digit. An IPv4 literal in dotted form has this form too.
 * Core does not export the pattern, so this is a second copy: the tests of
 * this file and of the route hold the same cases.
 */
const LDH_NAME = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
/** The text of an IPv6 literal after the URL parser: hex digits and colons, in lower case. */
const IPV6_TEXT = /^[0-9a-f:]{2,39}$/;
/** Visible ASCII only: no space, no control character, no text that a terminal reads. */
const VISIBLE = /^[\x21-\x7e]+$/;

/** True for a host of the route's form: an LDH name of at most 253 characters, or IPv6 text. */
function isHostText(host: string): boolean {
  if (host.includes(":")) return IPV6_TEXT.test(host);
  return host.length <= OUTBOUND_HOST_MAX_CHARS && LDH_NAME.test(host);
}

/**
 * The host of a URL as the route gives it, or null: no brackets on IPv6,
 * one trailing dot removed, and the rule of `isHostText`.
 */
function hostOfUrl(u: URL): string | null {
  const name = u.hostname;
  const host =
    name.startsWith("[") && name.endsWith("]")
      ? name.slice(1, -1)
      : name.endsWith(".")
        ? name.slice(0, -1)
        : name;
  return isHostText(host) ? host : null;
}

/**
 * One `--outbound-host` value (contract H9): `host[:port]`, `[v6]:port`, or
 * `https://host[:port]` is a TLS hop with the default port 443;
 * `http://host[:port]` is a `plain` hop with the default port 80, which the
 * check reports as `no_tls`. A path, a query, a user part, another scheme,
 * or a host that is not an LDH name or an IP literal is a usage error.
 */
export function parseOutboundHost(value: string): OutboundTarget {
  if (!VISIBLE.test(value)) throw new UsageError(OUTBOUND_HOST_USAGE);
  const scheme = /^([A-Za-z][A-Za-z0-9+.-]*):\/\//.exec(value)?.[1]?.toLowerCase() ?? null;
  if (scheme !== null && scheme !== "https" && scheme !== "http")
    throw new UsageError(OUTBOUND_HOST_USAGE);
  let u: URL;
  try {
    u = new URL(scheme === null ? `https://${value}` : value);
  } catch {
    throw new UsageError(OUTBOUND_HOST_USAGE);
  }
  if (
    u.username !== "" ||
    u.password !== "" ||
    u.pathname !== "/" ||
    u.search !== "" ||
    u.hash !== ""
  )
    throw new UsageError(OUTBOUND_HOST_USAGE);
  // A bare "h?" or "h#" leaves no search or hash in the URL; the value still holds the mark.
  if (/[?#]/.test(value)) throw new UsageError(OUTBOUND_HOST_USAGE);
  const host = hostOfUrl(u);
  if (host === null) throw new UsageError(OUTBOUND_HOST_USAGE);
  const plain = u.protocol === "http:";
  // The URL parser refuses a port over 65535 and keeps 0; it drops the default port of the scheme.
  const port = u.port === "" ? (plain ? 80 : 443) : Number(u.port);
  if (port < 1 || port > 65535) throw new UsageError(OUTBOUND_HOST_USAGE);
  return { host, port, hop: plain ? "plain" : "tls", sources: ["--outbound-host"] };
}

/** The usage text of a connection string that gives no host and port to probe. */
const NO_DATABASE_HOST =
  "--outbound reads no host and port from the connection string of the database: give a URL with one host";

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * The host of a URL with no brackets, in lower case: the URL parser keeps the
 * case of a host of `postgres:`, `mysql:`, and `libsql:`, and DNS ignores it.
 * So one host has one key in `mergeTargets`.
 */
const bare = (hostname: string) =>
  (hostname.startsWith("[") && hostname.endsWith("]")
    ? hostname.slice(1, -1)
    : hostname
  ).toLowerCase();

/**
 * The database hop of `--target` (contract H13), or null for a SQLite file,
 * which is no hop. `where` is the connection string or the libSQL URL, or
 * the D1 database name, or null for `--file`. The target has the source
 * `database` and no other part of the URL: no user, no password, no query.
 *
 * Postgres reads the host and the port as postgres.js 3.4.9 does
 * (src/index.js `parseOptions`, read 2026-12-11): the URL host, else
 * `PGHOST`, else `localhost`; the URL port, else `PGPORT`, else 5432. A host
 * with a slash is a socket path, which the check reports as `loopback`.
 * MySQL reads them as mysql2 3.24.5 does (`ConnectionConfig.parseUrl`): the
 * decoded URL host, else `localhost`; the URL port, else 3306. A libSQL URL
 * with `libsql:`, `https:`, or `wss:` is a TLS hop, default port 443; with
 * `http:` or `ws:`, a `plain` hop, default port 80. A D1 database is a
 * `binding`. A string with no host to probe, more than one host, or a port
 * of 0 (contract H20 (4)) is a usage error, so a strict run cannot pass with
 * a hop that it did not probe.
 *
 * When `PGHOST` or `PGPORT` gives the host or the port (a URL with no host
 * or no port), the source names the variable, such as `database from
 * PGPORT` (contract H20 (3)): the shell of this machine set it, and the
 * deployment reads its own environment.
 *
 * The TLS rule of the URL (contract H20 (2)) goes in `urlTls`. postgres.js
 * 3.4.9 (src/index.js:443-476 and src/connection.js:265-286, read
 * 2026-12-11) keeps the last value of each key. It reads that `sslmode` only
 * when it is not empty, else the last `ssl`; an empty value is no value
 * (contract H21 (1)). `sslrootcert=system` then sets `verify-full`, whatever
 * `sslmode` says (H21 (3)). `disable` and `false` turn TLS off; with no
 * value, the default `ssl` is false, so the app connects with no TLS unless
 * its code sets `ssl`; `prefer` falls back to no TLS when the server answers
 * `N`. `allow` and `prefer` are `optional` (they let a client of libpq
 * connect with no TLS), each other value requires TLS. mysql2 3.24.5
 * (lib/connection_config.js:146-149 and :334-359, read 2026-12-11) reads the
 * last `ssl` as JSON, so `ssl=false` turns TLS off, and no `ssl` leaves TLS
 * off (`optional`, H21 (4)); it reads no `ssl-mode`, but `ssl-mode=DISABLED`
 * states the same rule for another client, and another `ssl-mode` asks for TLS.
 */
export function databaseTargetOf(
  target: "postgres" | "mysql" | "sqlite" | "d1",
  where: string | null,
  env: Readonly<Record<string, string | undefined>> = {},
): OutboundTarget | null {
  const at = (
    host: string,
    port: number,
    hop: OutboundTarget["hop"],
    more: Partial<OutboundTarget> = {},
  ): OutboundTarget => ({ host, port, hop, sources: ["database"], ...more });
  if (target === "d1") return at(where ?? "d1", 0, "binding");
  if (where === null) return null;
  let u: URL;
  try {
    u = new URL(where);
  } catch {
    throw new UsageError(NO_DATABASE_HOST);
  }
  /** A port of the URL or of a variable, or the default: 1 to 65535, else a usage error. */
  const portOf = (text: string, fallback: number) => {
    const port = text === "" ? fallback : Number(text);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new UsageError(NO_DATABASE_HOST);
    return port;
  };
  /** The last value of a query key, as postgres.js and mysql2 read it. */
  const last = (key: string) => u.searchParams.getAll(key).at(-1);
  if (target === "sqlite") {
    const scheme = u.protocol.slice(0, -1);
    const tls = ["libsql", "https", "wss"].includes(scheme);
    if (!tls && scheme !== "http" && scheme !== "ws") throw new UsageError(NO_DATABASE_HOST);
    const host = bare(u.hostname);
    if (host === "") throw new UsageError(NO_DATABASE_HOST);
    return at(host, portOf(u.port, tls ? 443 : 80), tls ? "tls" : "plain");
  }
  if (target === "mysql") {
    let host: string;
    try {
      host = bare(decodeURIComponent(u.hostname));
    } catch {
      throw new UsageError(NO_DATABASE_HOST);
    }
    // H21 (1), (4): an empty value is no value, and a URL with no TLS value
    // is optional, because mysql2 has TLS off by default. The transport rule
    // of the seam (requireMysqlTransport) stops a remote URL with no verified
    // `ssl` in the schema read, before the outbound lines, so today only a
    // URL that requires TLS, or a local host, reaches the judge.
    const mode = last("ssl-mode") || undefined;
    const ssl = last("ssl") || undefined;
    const urlTls =
      mode?.toUpperCase() === "DISABLED"
        ? { rule: "off" as const, setting: "ssl-mode=DISABLED" }
        : ssl === "false"
          ? { rule: "off" as const, setting: "ssl=false" }
          : mode === undefined && ssl === undefined
            ? { rule: "optional" as const, setting: "no ssl" }
            : undefined;
    return at(host === "" ? "localhost" : host, portOf(u.port, 3306), "mysql", {
      ...(urlTls ? { urlTls } : {}),
    });
  }
  // postgres.js reads a list of hosts from the text between "//" and the first "/" or "?".
  const authority = where.slice(where.indexOf("://") + 3).split(/[?/]/)[0] ?? "";
  const hosts = authority.slice(authority.indexOf("@") + 1);
  const fromEnv: string[] = [];
  let host = bare(u.hostname);
  if (host === "" && env.PGHOST) {
    host = env.PGHOST;
    fromEnv.push("PGHOST");
  }
  if (host === "") host = "localhost";
  if (hosts.includes(",") || host.includes(",")) throw new UsageError(NO_DATABASE_HOST);
  let port = portOf(u.port, 5432);
  if (u.port === "" && env.PGPORT) {
    port = portOf(env.PGPORT, 5432);
    fromEnv.push("PGPORT");
  }
  // H21 (1): an empty last value is no value. postgres.js reads sslmode only when it is not empty.
  const sslmode = last("sslmode") || undefined;
  const [key, value] =
    sslmode !== undefined ? ["sslmode", sslmode] : ["ssl", last("ssl") || undefined];
  const urlTls =
    // H21 (3): postgres.js turns sslrootcert=system into verify-full after it reads sslmode.
    last("sslrootcert") === "system"
      ? undefined
      : value === undefined
        ? { rule: "optional" as const, setting: "no sslmode" }
        : value === "disable" || value === "false"
          ? { rule: "off" as const, setting: `${key}=${value}` }
          : value === "allow" || value === "prefer"
            ? { rule: "optional" as const, setting: `${key}=${value}` }
            : undefined;
  return at(host, port, "postgres", {
    ...(fromEnv.length > 0 ? { sources: [`database from ${fromEnv.join(" and ")}`] } : {}),
    ...(urlTls ? { urlTls } : {}),
  });
}

/**
 * One page of `GET /operator/outbound` (contract H8) as targets, or null for
 * a body that is not a page of this CLI. The page holds the members `hosts`
 * and `nextCursor` only; an entry holds `kind`, `host`, `port`, and
 * `source` only, each to the bounds of core's contract row, and a host of
 * the form of `isHostText`. A host or a source that a terminal could read as
 * text of another kind never reaches a line.
 */
export function routeTargetsOf(
  body: unknown,
): { targets: OutboundTarget[]; nextCursor: string | null } | null {
  if (!isRecord(body)) return null;
  const keys = Object.keys(body).sort();
  if (keys.length !== 2 || keys[0] !== "hosts" || keys[1] !== "nextCursor") return null;
  const { hosts, nextCursor } = body;
  if (!Array.isArray(hosts) || hosts.length > OUTBOUND_HOSTS_MAX) return null;
  if (
    nextCursor !== null &&
    (typeof nextCursor !== "string" ||
      nextCursor.length < 1 ||
      nextCursor.length > OUTBOUND_CURSOR_MAX_CHARS)
  )
    return null;
  const targets: OutboundTarget[] = [];
  for (const e of hosts) {
    if (!isRecord(e) || Object.keys(e).length !== 4) return null;
    const { kind, host, port, source } = e;
    if (!(OUTBOUND_KINDS as readonly unknown[]).includes(kind)) return null;
    if (typeof host !== "string" || !isHostText(host)) return null;
    if (typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535)
      return null;
    if (
      typeof source !== "string" ||
      source.length > OUTBOUND_SOURCE_MAX_CHARS ||
      !VISIBLE.test(source)
    )
      return null;
    targets.push({ host, port, hop: "tls", sources: [source] });
  }
  return { targets, nextCursor };
}

/**
 * One target for each host, port, and hop, in first-seen order (contract H5,
 * H17). The sources of a repeated target join the first one, each source once.
 * The route merges a repeated host on one page only, so the CLI merges the
 * hosts of all pages, the database, and the flags, and probes each host once.
 */
export function mergeTargets(list: readonly OutboundTarget[]): OutboundTarget[] {
  const byKey = new Map<string, OutboundTarget>();
  for (const t of list) {
    const key = `${t.hop} ${t.host} ${t.port}`;
    const seen = byKey.get(key);
    if (seen === undefined) byKey.set(key, { ...t, sources: [...t.sources] });
    else for (const s of t.sources) if (!seen.sources.includes(s)) seen.sources.push(s);
  }
  return [...byKey.values()];
}

/** The request of each stop text of the route: a path, never the URL or the cursor. */
const ROUTE = "GET /operator/outbound";

/**
 * Reads the hosts of `GET /operator/outbound`, page by page with
 * `nextCursor` (contract H8, H19 (2)). It reads at most `OUTBOUND_PAGES_MAX`
 * pages and keeps at most `OUTBOUND_HOSTS_TOTAL_MAX` entries. `truncated` is
 * true when it stops at either bound with more hosts left, or cuts a page.
 * So a run calls the route at most 16 times, which leaves more than 100 of
 * the 120 calls per IP per hour of the operator routes. Each stop text names
 * the route path, and never the URL or the cursor.
 */
export async function readRouteTargets(
  ctx: Ctx,
  call: { base: string; basePath: string; secret: string; ms: number },
): Promise<{ targets: OutboundTarget[]; truncated: boolean }> {
  const targets: OutboundTarget[] = [];
  let cursor: string | null = null;
  for (let pages = 1; ; pages++) {
    let body: unknown;
    try {
      body = await operatorCall(ctx, {
        ...call,
        path: "/operator/outbound",
        method: "GET",
        perHour: CALLS_PER_HOUR,
        ...(cursor === null ? {} : { query: { cursor } }),
      });
    } catch (e) {
      // Contract H20 (5): `why` names no URL. Only the text of a 429 adds the
      // advice "wait, then run it again", and it names no URL either.
      if (e instanceof OperatorStop)
        throw new Stop(
          `${ROUTE} answered ${e.status}: ${
            e.status === 404
              ? "the operator routes are off, or the core of the deployment has no outbound host list: set operator.secretHash, or update core"
              : e.status === 429
                ? e.message
                : e.why
          }`,
        );
      // A HostError names the request before its last colon: `GET <url>: no answer`.
      if (e instanceof HostError)
        throw new Stop(`${ROUTE}: ${e.message.slice(e.message.lastIndexOf(": ") + 2)}`);
      throw e;
    }
    const page = routeTargetsOf(body);
    if (page === null) throw new Stop(`${ROUTE}: the answer is not a host list of this CLI`);
    targets.push(...page.targets);
    if (targets.length > OUTBOUND_HOSTS_TOTAL_MAX)
      return { targets: targets.slice(0, OUTBOUND_HOSTS_TOTAL_MAX), truncated: true };
    if (page.nextCursor === null) return { targets, truncated: false };
    if (pages === OUTBOUND_PAGES_MAX || targets.length === OUTBOUND_HOSTS_TOTAL_MAX)
      return { targets, truncated: true };
    cursor = page.nextCursor;
  }
}
