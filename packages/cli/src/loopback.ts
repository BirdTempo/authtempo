// The one local rule of the CLI (contract H20 (1), review I1 of plan q1
// Task 3). It decides whether a host is this machine: the http base of a
// command (`isLocalHost` of src/net.ts), the hop of the outbound check, and
// the transport rule of the MySQL and libSQL seams (src/transport.ts) read
// this one function. It imports no Node.js module: src/checks.ts runs in
// workerd and reads it through src/net.ts.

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
 * The host is first normalized: lower case, the brackets of IPv6 and one
 * trailing dot removed, then the WHATWG URL parser, which writes `127.1`,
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
  if (h.endsWith(".")) h = h.slice(0, -1);
  // WHATWG URL drops each tab, LF, and CR, and would read ::<tab>1 as ::1
  // (review of the Task 6 fix of plan 12n, L1). The pattern refuses them,
  // and refuses text such as ::1]#x, which closes the bracket early.
  if (!HOST_TEXT.test(h)) return false;
  const v6 = h.includes(":");
  if (!v6 && h.split(".").some((part) => /^0[0-9a-z]/.test(part))) return false;
  let name: string;
  try {
    name = new URL(`http://${v6 ? `[${h}]` : h}/`).hostname;
  } catch {
    return false;
  }
  if (v6) return LOCAL_V6.test(name.slice(1, -1));
  if (name === "localhost" || name === "0.0.0.0") return true;
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(name);
}
