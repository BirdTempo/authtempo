/**
 * The shared names of the key agreement of a hop (plan q2, contract 2.2). Core
 * is their one source (ruling J2): the hop report of core and the checks of
 * the CLI read them, and `@authtempo/core/operator-secret` exports them for
 * the CLI. This file imports nothing, so it loads in workerd, in a Worker, and
 * in the CLI with no Node.js module.
 */

/**
 * The one post-quantum key agreement that a check and the hop report accept:
 * the hybrid of X25519 and ML-KEM-768, TLS group 0x11EC. Chrome 131, Firefox
 * 132, and Safari 26 offer it first, and Cloudflare negotiates it by default
 * (developers.cloudflare.com/ssl/post-quantum-cryptography, read 2026-12-03).
 * The obsolete draft group X25519Kyber768Draft00 (0x6399) is no pass. The
 * probe of the CLI (src/key-agreement.ts) offers this name, so the group that
 * the CLI offers and the group that the check accepts cannot differ.
 */
export const POST_QUANTUM_GROUP = "X25519MLKEM768";

/** The one protocol version that has the group: TLS 1.2 has no hybrid key agreement. */
export const POST_QUANTUM_PROTOCOL = "TLSv1.3";

/**
 * The answer `postQuantum` of a hop (ruling J1). `yes` needs both facts from
 * the socket: `POST_QUANTUM_PROTOCOL` and `POST_QUANTUM_GROUP`. `unknown` is
 * an answer: the report never fills a gap with a guess.
 */
export const POST_QUANTUM_ANSWERS = ["yes", "no", "unknown"] as const;
export type PostQuantumAnswer = (typeof POST_QUANTUM_ANSWERS)[number];

/** `fetch`: the `fetch` of Node. `socket`: any other client socket (contract 2.4). */
export const HOP_SOURCES = ["fetch", "socket"] as const;
export type HopSource = (typeof HOP_SOURCES)[number];

/** The protocol names that an event keeps. Another text of the runtime gives no `tlsVersion`. */
export const TLS_VERSIONS = ["TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1"] as const;
export type TlsVersion = (typeof TLS_VERSIONS)[number];

/**
 * The code of a hop that is not a pass, in the order of contract 2.3.
 * `post_quantum_off`: a named classical group, or TLS below 1.3. `no_tls`: an
 * http `fetch` to another machine. `group_not_named`: TLS, but the runtime
 * named no group or no version. `loopback`: no TLS in sight, on this machine.
 * `socket_unseen`: a plain socket to another machine, such as the socket of a
 * database driver (ruling J4).
 */
export const HOP_CODES = [
  "post_quantum_off",
  "no_tls",
  "group_not_named",
  "loopback",
  "socket_unseen",
] as const;
export type HopCode = (typeof HOP_CODES)[number];

/**
 * The code of the offer event (ruling J11). `runtime_no_ml_kem`: the TLS
 * library of the process refuses the group. `curve_list`:
 * `tls.DEFAULT_ECDH_CURVE` is a list without the group.
 */
export const OFFER_CODES = ["runtime_no_ml_kem", "curve_list"] as const;
export type OfferCode = (typeof OFFER_CODES)[number];

/**
 * The code of `outbound.report_limited` (ruling J28, contract "Updates"): the
 * report runs, but it cannot see each hop, and it says so one time at each
 * start of a report.
 * `module_refused`: on Node 22.0 to 22.2 the import of a Node.js module of the
 * report failed, so it reports nothing. `tls_sockets_unseen` (ruling J31): the
 * runtime does not publish on `net.client.socket` a socket that `tls.connect`
 * makes, so a direct TLS socket, an `https` request, and an HTTP/2 session are
 * not seen. A `fetch` hop is still reported through undici, and a plain
 * socket is still reported as `unknown` (CI run 3 of the job `node-versions`,
 * Node 22.0.0, 22.13.0, 23.4.0, and 24.0.0, 2026-12-13).
 */
export const REPORT_LIMIT_CODES = ["module_refused", "tls_sockets_unseen"] as const;
export type ReportLimitCode = (typeof REPORT_LIMIT_CODES)[number];

/**
 * The most keys that one report holds (ruling J8). A key is the host, the
 * port, the source, the group, and the code of a hop. The host of a CIMD
 * client comes from an agent, so the set of hosts has no bound. The oldest
 * key leaves first, and a key that left is reported again.
 */
export const HOPS_MAX = 1024;

// The one local rule (contract H20 (1) and review I1 of plan q1 Task 3, moved
// from the CLI by ruling J2 of plan q2). It decides whether a host is this
// machine: the http base of a CLI command (`isLocalHost` of the CLI), the hop
// of the outbound check, the transport rule of the MySQL and libSQL seams of
// the CLI, and the `loopback` code of the hop report read this one function.

/**
 * The rule in words, for each user text that names it (contract H21 (5)):
 * the usage errors of an http base and of `--registry`, and the help.
 */
export const LOCAL_RULE_TEXT =
  "this machine only: localhost, 127.0.0.0/8, 0.0.0.0, ::1, ::, and their IPv4-mapped forms";

/** Text that can be a host and nothing more: no tab, space, `/`, `?`, `#`, `@`, `]`, or `%`. */
const HOST_TEXT = /^[0-9a-z.:-]+$/;

/**
 * The IPv6 text of this machine after the URL parser: `::1`, `::`,
 * `::ffff:0:0` (the IPv4-mapped form of 0.0.0.0), and `::ffff:7fXX:XXXX`
 * (the IPv4-mapped form of 127.0.0.0/8). The parser writes each group with
 * no leading zero, so a group of 127.x has four digits that start with 7f.
 */
const LOCAL_V6 = /^(::1|::|::ffff:0:0|::ffff:7f[0-9a-f]{2}:[0-9a-f]{1,4})$/;

/**
 * True when `host` is this machine: `localhost`, an address of
 * 127.0.0.0/8, `0.0.0.0`, `::1`, `::`, or an IPv4-mapped form of one of
 * them. A connect to each of these reaches this machine on Linux and macOS.
 *
 * The host is first normalized: lower case, the brackets of IPv6 removed,
 * and the trailing dot of `localhost.` removed (any other host with a
 * trailing dot is not local), then the WHATWG URL parser, which writes `127.1`,
 * `2130706433`, and `0` in dotted form and IPv6 in its shortest form. Two
 * forms stay not local, so the transport rule asks for TLS there: a part
 * with a leading zero (`127.0.0.010`, octal to the parser and no address to
 * `net.isIP`) and a hex part (`0x7f.1`). A resolver can read such text in
 * another way (the whole-branch review of plan 12n, open point 4). No other
 * name counts, such as `a.localhost`: resolvers differ for those names.
 */
export function isLoopbackHost(host: string): boolean {
  let h = host.toLowerCase();
  if (h.startsWith("[") && h.endsWith("]")) h = h.slice(1, -1);
  // Contract H21 (2): the trailing dot goes from a DNS name only. The one
  // local DNS name is localhost. A numeric form with a dot, such as
  // 127.0.0.1., is a DNS name to the resolver (ENOTFOUND on macOS, Node
  // 26.10.0, 2026-12-11), so DNS, not this machine, gives its address.
  if (h.endsWith(".")) {
    if (h !== "localhost.") return false;
    h = "localhost";
  }
  // WHATWG URL drops each tab, LF, and CR, and would read ::<tab>1 as ::1
  // (review of the Task 6 fix of plan 12n, L1). The pattern refuses them,
  // and refuses text such as ::1]#x, which closes the bracket early.
  if (!HOST_TEXT.test(h)) return false;
  const v6 = h.includes(":");
  if (!v6 && h.split(".").some((part) => /^0[0-9a-z]/.test(part))) return false;
  let name: string;
  try {
    // A host with no scheme against an http base gets the same host parser as
    // `http://<host>/`. The vendor scan of the site reads each URL in core and
    // refuses a template host with no literal domain, so the text names none.
    name = new URL(`//${v6 ? `[${h}]` : h}/`, "http://localhost/").hostname;
  } catch {
    return false;
  }
  if (v6) return LOCAL_V6.test(name.slice(1, -1));
  if (name === "localhost" || name === "0.0.0.0") return true;
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(name);
}
