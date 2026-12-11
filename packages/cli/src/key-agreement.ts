import { isIP, type Socket } from "node:net";
import { connect, createSecureContext, type SecureContext } from "node:tls";
import { type KeyAgreement, POST_QUANTUM_GROUP } from "./checks.js";
import { HostError } from "./net.js";

// The TLS probe of the `key_agreement` check. It makes one handshake with
// the host of the base URL and reads the group that the two sides agreed on.
// It sends no HTTP request and no credential. src/checks.ts judges the
// answer, because that file runs in workerd and this file needs node:tls.
// This module holds each TLS read of the CLI: src/starttls.ts opens a
// database socket with its preamble and gives it to `probeKeyAgreementOn`.

/**
 * The classical groups that the probe offers after `POST_QUANTUM_GROUP`, in
 * the order of a browser. With them, a host with no post-quantum group still
 * completes the handshake, and the check names the group that it chose. With
 * the post-quantum group alone, such a host gives a handshake alert, which
 * the probe cannot tell from a host that refuses the connection.
 */
export const CLASSICAL_GROUPS = ["X25519", "prime256v1", "secp384r1"] as const;

export interface ProbeTarget {
  host: string;
  port: number;
  timeoutMs: number;
  /** The server name of the handshake. The default is `host`, and no name for an IP address. */
  servername?: string;
  /** The CA certificates in PEM. The default is the CA store of Node. A test gives its own CA. */
  ca?: string;
}

/**
 * Why a probe got no group. `certificate`: the handshake ran, and the
 * certificate failed the checks of Node, such as a private CA that the CA
 * store of Node does not hold. `timeout`: the time limit ended the probe.
 * `no_answer`: each other fault, such as a refused connection, a closed
 * socket, a handshake alert, or a preamble that does not parse.
 */
export type ProbeErrorReason = "no_answer" | "certificate" | "timeout";

/**
 * A probe fault. The message is the text of a HostError before plan q1,
 * byte for byte, so a bad certificate still says "no answer". `reason` tells
 * the faults apart for the outbound check. The message names the host and
 * the port only: the message of the cause can hold text of the peer.
 */
export class ProbeError extends HostError {
  readonly reason: ProbeErrorReason;
  constructor(message: string, reason: ProbeErrorReason) {
    super(message);
    this.name = "ProbeError";
    this.reason = reason;
  }
}

/** The start of each fault text of a probe: the host and the port. */
export function probeWhere(target: ProbeTarget): string {
  return `TLS handshake with ${target.host}:${target.port}`;
}

/**
 * A ProbeError for a port that is not a whole number from 1 to 65535, or
 * null. Each probe reads it before it opens a socket: `net.connect` throws a
 * RangeError for such a port and keeps a socket handle (review M2 of plan q1
 * Task 2). No host listens on such a port, so the reason is `no_answer`.
 */
export function portFault(target: ProbeTarget): ProbeError | null {
  const p = target.port;
  if (Number.isInteger(p) && p >= 1 && p <= 65535) return null;
  return new ProbeError(`${probeWhere(target)}: no answer`, "no_answer");
}

/**
 * The context of a handshake that offers `groups`, or null when OpenSSL
 * does not know one of them. Node throws ERR_CRYPTO_OPERATION_FAILED with
 * "Failed to set ECDH curve" for an unknown group (Node 26.10.0, seen
 * 2026-12-03). Every other error is a fault and leaves the function.
 */
function contextOf(groups: readonly string[], ca: string | undefined): SecureContext | null {
  try {
    return createSecureContext({
      ecdhCurve: groups.join(":"),
      ...(ca === undefined ? {} : { ca }),
    });
  } catch (e) {
    if ((e as { code?: unknown }).code === "ERR_CRYPTO_OPERATION_FAILED") return null;
    throw e;
  }
}

/**
 * The context of each probe: `POST_QUANTUM_GROUP` first and the classical
 * groups after it (H3). Null means `no_ml_kem`: OpenSSL takes the classical
 * groups and not the post-quantum one. That is a Node with OpenSSL before
 * 3.5, such as Node 22. A database probe reads it before it connects, so a
 * runtime with no group sends no preamble.
 */
export function probeContext(ca: string | undefined): SecureContext | null {
  const context = contextOf([POST_QUANTUM_GROUP, ...CLASSICAL_GROUPS], ca);
  if (context !== null) return context;
  // The classical groups alone must load. If they do not, the fault is not the missing group.
  if (contextOf(CLASSICAL_GROUPS, ca) === null)
    throw new Error("authtempo: OpenSSL takes no key agreement group of the TLS probe");
  return null;
}

/**
 * One TLS handshake under the time limit of `target`, over `socket` or
 * over a new connection. Each outcome destroys the TLS socket and `socket`.
 *
 * The group name comes from `getEphemeralKeyInfo`. Node 24.21.0 and Node
 * 26.10.0 answer `{ type: "TLSGroup", name: "X25519MLKEM768" }` for the
 * hybrid group and `{ type: "ECDH", name: "X25519" }` for a classical one
 * (seen 2026-12-03 against authtempo.com). An answer with no name gives
 * `group: null`, and the check then skips: it never guesses a group.
 *
 * The certificate check stays on (`rejectUnauthorized` is true by default).
 * Node sets `authorizationError` before it destroys the socket for a
 * certificate that fails the chain check or the name check
 * (`onConnectSecure` of lib/_tls_wrap.js, Node 26.10.0). Each other error
 * leaves it null. That is the reason `certificate`.
 *
 * The name check uses `servername`, then `host`, then the host of the
 * socket, then "localhost". A socket that connects to an IP has no host of
 * its own, so the TLS step over a preamble socket gives `host` too: without
 * it, Node checks the name "localhost" for each IP host (review I1 of plan q1
 * Task 2). `servername` is set only for a DNS name: it "must be a host name,
 * and not an IP address" (nodejs.org/api/tls.html, `tls.connect`, v26.15.0
 * docs, read 2026-12-11; RFC 6066 section 3 sends no literal IP as SNI).
 */
function handshake(
  target: ProbeTarget,
  context: SecureContext,
  socket: Socket | undefined,
): Promise<KeyAgreement> {
  const servername = target.servername ?? (isIP(target.host) === 0 ? target.host : undefined);
  const where = probeWhere(target);
  return new Promise((resolve, reject) => {
    const tls = connect({
      ...(socket === undefined
        ? { host: target.host, port: target.port }
        : { socket, host: target.host }),
      secureContext: context,
      ...(servername === undefined ? {} : { servername }),
    });
    let settled = false;
    const end = (outcome: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      tls.destroy();
      socket?.destroy();
      outcome();
    };
    const timer = setTimeout(() => {
      end(() =>
        reject(new ProbeError(`${where}: no answer in ${target.timeoutMs / 1000} s`, "timeout")),
      );
    }, target.timeoutMs);
    tls.once("secureConnect", () => {
      const info = tls.getEphemeralKeyInfo() as { name?: unknown } | null;
      const group = typeof info?.name === "string" ? info.name : null;
      const protocol = tls.getProtocol();
      end(() => resolve({ kind: "negotiated", protocol, group }));
    });
    // `on`, not `once`: an error after the end must not reach the process.
    tls.on("error", () => {
      const untrusted = (tls.authorizationError as unknown) != null;
      end(() =>
        reject(new ProbeError(`${where}: no answer`, untrusted ? "certificate" : "no_answer")),
      );
    });
    // A socket that closes with no error, such as `socket` destroyed by the time limit of a preamble.
    tls.once("close", () => {
      end(() => reject(new ProbeError(`${where}: no answer`, "no_answer")));
    });
  });
}

/**
 * One TLS handshake with `host`, with certificate checks. It offers
 * `POST_QUANTUM_GROUP` first and the classical groups after it, as a
 * browser does, so the answer is the group that a browser gets.
 *
 * A host that gives no answer, a certificate that fails its checks, and a
 * time limit each throw a ProbeError, which is a HostError, as a fetch of
 * the host throws.
 */
export function probeKeyAgreement(target: ProbeTarget): Promise<KeyAgreement> {
  const fault = portFault(target);
  if (fault !== null) return Promise.reject(fault);
  const context = probeContext(target.ca);
  if (context === null) return Promise.resolve({ kind: "no_ml_kem" });
  return handshake(target, context, undefined);
}

/**
 * The TLS read of `probeKeyAgreement` over a socket that a preamble opened
 * (src/starttls.ts), with the same groups and the same faults. The time
 * limit of `target` starts at the call. Each outcome destroys `socket`.
 */
export function probeKeyAgreementOn(socket: Socket, target: ProbeTarget): Promise<KeyAgreement> {
  const context = probeContext(target.ca);
  if (context === null) {
    socket.destroy();
    return Promise.resolve({ kind: "no_ml_kem" });
  }
  return handshake(target, context, socket);
}

/** The host and the port of an https base URL, as the probe needs them. An IPv6 host loses its brackets. */
export function probeTargetOf(base: string, timeoutMs: number): ProbeTarget {
  const u = new URL(base);
  return {
    host: u.hostname.replace(/^\[(.*)\]$/, "$1"),
    port: u.port === "" ? 443 : Number(u.port),
    timeoutMs,
  };
}
