import { isIP } from "node:net";
import { connect, createSecureContext, type SecureContext } from "node:tls";
import { type KeyAgreement, POST_QUANTUM_GROUP } from "./checks.js";
import { HostError } from "./net.js";

// The TLS probe of the `key_agreement` check. It makes one handshake with
// the host of the base URL and reads the group that the two sides agreed on.
// It sends no HTTP request and no credential. src/checks.ts judges the
// answer, because that file runs in workerd and this file needs node:tls.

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
 * One TLS handshake with `host`, with certificate checks. It offers
 * `POST_QUANTUM_GROUP` first and the classical groups after it, as a
 * browser does, so the answer is the group that a browser gets.
 *
 * `no_ml_kem`: OpenSSL takes the classical groups and not the post-quantum
 * one. That is a Node with OpenSSL before 3.5, such as Node 22.
 *
 * The group name comes from `getEphemeralKeyInfo`. Node 24.21.0 and Node
 * 26.10.0 answer `{ type: "TLSGroup", name: "X25519MLKEM768" }` for the
 * hybrid group and `{ type: "ECDH", name: "X25519" }` for a classical one
 * (seen 2026-12-03 against authtempo.com). An answer with no name gives
 * `group: null`, and the check then skips: it never guesses a group.
 *
 * A host that gives no answer, a certificate that fails its checks, and a
 * time limit each throw a HostError, as a fetch of the host does. The text
 * names the host and the port only: the message of the cause can hold text
 * of the peer.
 */
export function probeKeyAgreement(target: ProbeTarget): Promise<KeyAgreement> {
  const context = contextOf([POST_QUANTUM_GROUP, ...CLASSICAL_GROUPS], target.ca);
  if (context === null) {
    // The classical groups alone must load. If they do not, the fault is not the missing group.
    if (contextOf(CLASSICAL_GROUPS, target.ca) === null)
      throw new Error("authtempo: OpenSSL takes no key agreement group of the TLS probe");
    return Promise.resolve({ kind: "no_ml_kem" });
  }
  const servername = target.servername ?? (isIP(target.host) === 0 ? target.host : undefined);
  const where = `TLS handshake with ${target.host}:${target.port}`;
  return new Promise((resolve, reject) => {
    const socket = connect({
      host: target.host,
      port: target.port,
      secureContext: context,
      ...(servername === undefined ? {} : { servername }),
    });
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new HostError(`${where}: no answer in ${target.timeoutMs / 1000} s`));
    }, target.timeoutMs);
    socket.once("secureConnect", () => {
      clearTimeout(timer);
      const info = socket.getEphemeralKeyInfo() as { name?: unknown } | null;
      const group = typeof info?.name === "string" ? info.name : null;
      const protocol = socket.getProtocol();
      socket.destroy();
      resolve({ kind: "negotiated", protocol, group });
    });
    socket.once("error", () => {
      clearTimeout(timer);
      socket.destroy();
      reject(new HostError(`${where}: no answer`));
    });
  });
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
