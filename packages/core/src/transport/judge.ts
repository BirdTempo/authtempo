/**
 * The judge of one outbound hop (plan q2 Task 2, contract 2.3, ruling J1).
 * It decides when the hop report may say `yes`: only when the runtime itself
 * named `POST_QUANTUM_PROTOCOL` and `POST_QUANTUM_GROUP` for the socket after
 * its handshake. A pure function of plain values: it imports no Node.js
 * module, writes to no input, and never throws, also for a `seen` that it
 * cannot read. A value of a wrong shape gives `unknown`, never `yes`.
 */
import { FIELD_KINDS } from "../redact.js";
import {
  type HopCode,
  POST_QUANTUM_GROUP,
  POST_QUANTUM_PROTOCOL,
  type PostQuantumAnswer,
  TLS_VERSIONS,
  type TlsVersion,
} from "./names.js";

/** What the report saw of one client socket. Task 3 reads it; the judge reads nothing else. */
export interface HopSeen {
  /**
   * `tls`: a TLS socket after its handshake. `plain`: a `fetch` over http.
   * `raw`: any other client socket that is no TLS socket, such as the socket
   * that a database driver wraps later (ruling J4).
   */
  transport: "tls" | "plain" | "raw";
  /** The remote address of the socket is this machine (`isLoopbackHost`). */
  local: boolean;
  /** The answer of `getProtocol()`, as the runtime gave it. */
  tlsVersion: unknown;
  /** The answer of `getEphemeralKeyInfo()`, as the runtime gave it. */
  keyInfo: unknown;
}

/** The answer for one hop. Each non-null field passes its kind of `outbound.key_agreement`. */
export interface HopVerdict {
  postQuantum: PostQuantumAnswer;
  code: HopCode | null;
  group: string | null;
  tlsVersion: TlsVersion | null;
}

const verdict = (
  postQuantum: PostQuantumAnswer,
  code: HopCode | null,
  group: string | null,
  tlsVersion: TlsVersion | null,
): HopVerdict => ({ postQuantum, code, group, tlsVersion });

/**
 * Lower case of A to Z only (ruling J12). `toLowerCase` also maps letters
 * outside ASCII, such as the Kelvin sign U+212A to `k`.
 */
const asciiLower = (text: string): string =>
  text.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
const GROUP_FOLDED = asciiLower(POST_QUANTUM_GROUP);

/** The version when it is one of `TLS_VERSIONS` exactly, else null. */
function versionOf(value: unknown): TlsVersion | null {
  return TLS_VERSIONS.find((v) => v === value) ?? null;
}

/**
 * The own data property `name` of the key data when it passes the field
 * kind `identifier` (at most 64 characters of `[A-Za-z0-9_$]`), else null.
 * Node gives a plain object of data properties (`getEphemeralKeyInfo`, read
 * on Node 26.10.0 and 24.21.0, 2026-12-12, `measure.md` M1). So the judge
 * reads no getter and no prototype, and a read that throws gives null. The
 * judge reads no `type`: the name alone comes from the negotiated group
 * (ruling J1), as in the q1 judge of the CLI.
 */
function groupOf(keyInfo: unknown): string | null {
  if (typeof keyInfo !== "object" || keyInfo === null) return null;
  try {
    const own = Object.getOwnPropertyDescriptor(keyInfo, "name");
    if (own === undefined || !("value" in own)) return null;
    const kept = FIELD_KINDS.identifier(own.value);
    return typeof kept === "string" ? kept : null;
  } catch {
    return null;
  }
}

/**
 * The four fields of `seen`, each read one time in this one guarded place,
 * or null when `seen` is no object or a read throws (review M1 of Task 2).
 */
function readSeen(seen: unknown): HopSeen | null {
  if (typeof seen !== "object" || seen === null) return null;
  try {
    const { transport, local, tlsVersion, keyInfo } = seen as HopSeen;
    return { transport, local, tlsVersion, keyInfo };
  } catch {
    return null;
  }
}

/**
 * The verdict of one hop, in this order. A `seen` that cannot be read:
 * `unknown`, `socket_unseen`, because no transport is known (contract 2.3).
 * `plain`: `no`, with `loopback` on this machine, else `no_tls`. Any socket that is not `tls`: `unknown`, with
 * `loopback` on this machine, else `socket_unseen`; its key data is not read.
 * `tls`: no version or no group gives `unknown`, `group_not_named`; TLS 1.3
 * and the group (ASCII case aside) give `yes`; else `no`, `post_quantum_off`.
 * `local` changes nothing for `tls`.
 */
export function judgeHop(given: HopSeen): HopVerdict {
  const seen = readSeen(given);
  if (seen === null) return verdict("unknown", "socket_unseen", null, null);
  const local = seen.local === true;
  if (seen.transport === "plain") return verdict("no", local ? "loopback" : "no_tls", null, null);
  if (seen.transport !== "tls")
    return verdict("unknown", local ? "loopback" : "socket_unseen", null, null);
  const tlsVersion = versionOf(seen.tlsVersion);
  const group = groupOf(seen.keyInfo);
  if (tlsVersion === null || group === null)
    return verdict("unknown", "group_not_named", group, tlsVersion);
  if (tlsVersion === POST_QUANTUM_PROTOCOL && asciiLower(group) === GROUP_FOLDED)
    return verdict("yes", null, group, tlsVersion);
  return verdict("no", "post_quantum_off", group, tlsVersion);
}
