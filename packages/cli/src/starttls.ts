import { connect, type Socket } from "node:net";
import type { DatabaseKeyAgreement } from "./checks.js";
import {
  ProbeError,
  type ProbeErrorReason,
  type ProbeTarget,
  portFault,
  probeContext,
  probeKeyAgreementOn,
  probeWhere,
} from "./key-agreement.js";

// The database preambles of the outbound check (plan q1). A Postgres or a
// MySQL server starts TLS only after a preamble in clear text, so the probe
// sends the preamble, then gives the socket to `probeKeyAgreementOn`. The
// probe sends no credential and no query: no startup message, no user, no
// password. It reads only the bytes that the preamble needs, under a byte
// limit and one time limit for the preamble and the handshake. Each fault
// of the server is a typed answer or a ProbeError, never a hang or a crash.

/**
 * The code of the Postgres `SSLRequest`: 1234 in the high 16 bits and 5679
 * in the low 16 bits. The message is Int32(8), then Int32(80877103), each
 * big-endian. The server answers one byte: `S` to start TLS, `N` to refuse.
 * Read 2026-12-11: postgresql.org/docs/current/protocol-message-formats.html
 * ("SSLRequest") and protocol-flow.html ("SSL Session Encryption"),
 * PostgreSQL 19.
 */
export const POSTGRES_SSL_REQUEST_CODE = 80877103;

/**
 * The capability flag `CLIENT_SSL` (2048) of MySQL. A server that can start
 * TLS sets it in the capability flags of its HandshakeV10 greeting, and the
 * client sets it in its SSL request. Read 2026-12-11:
 * dev.mysql.com/doc/dev/mysql-server/latest/group__group__cs__capabilities__flags.html
 * (MySQL 26.10.0 source docs).
 */
export const MYSQL_CLIENT_SSL = 0x0800;

/**
 * The longest MySQL greeting payload that the probe reads. A HandshakeV10
 * greeting has about 100 bytes: a version text, a scramble of 20 bytes, the
 * flags, and the name of an auth plugin. A header that declares more is a
 * fault, and the probe stops at the header.
 */
export const MYSQL_GREETING_MAX_BYTES = 1024;

/** The flag of the 4.1 form of the SSL request: 4-byte flags and a 32-byte payload. Read 2026-12-11 (MySQL source docs). */
const MYSQL_CLIENT_PROTOCOL_41 = 0x0200;

/** The character set of the SSL request: utf8mb4_general_ci (45), which MySQL 5.5.3 and later know. */
const MYSQL_CHARSET = 45;

/** The maximum packet size of the SSL request: 16 MiB, as the mysql client sends. */
const MYSQL_MAX_PACKET = 0x0100_0000;

/** The `S` answer of Postgres. */
const PG_SSL_YES = 0x53;
/** The `N` answer of Postgres. */
const PG_SSL_NO = 0x4e;

/** One database host: the protocol picks the preamble. */
export interface DatabaseProbeTarget extends ProbeTarget {
  protocol: "postgres" | "mysql";
}

/** The SSLRequest of Postgres: 8 bytes, the length and the code. It holds no user name. */
function postgresSslRequest(): Buffer {
  const b = Buffer.alloc(8);
  b.writeInt32BE(8, 0);
  b.writeInt32BE(POSTGRES_SSL_REQUEST_CODE, 4);
  return b;
}

/**
 * The SSL request of MySQL (Protocol::SSLRequest, read 2026-12-11 at
 * dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_connection_phase_packets_protocol_ssl_request.html).
 * It is a handshake response cut before the user name: the header (length
 * 32, sequence 1, the answer to the greeting of sequence 0), then the flags
 * `CLIENT_PROTOCOL_41` and `CLIENT_SSL`, the maximum packet size, the
 * character set, and 23 zero bytes. 36 bytes in all.
 */
function mysqlSslRequest(): Buffer {
  const b = Buffer.alloc(36);
  b.writeUIntLE(32, 0, 3);
  b[3] = 1;
  b.writeUInt32LE(MYSQL_CLIENT_PROTOCOL_41 | MYSQL_CLIENT_SSL, 4);
  b.writeUInt32LE(MYSQL_MAX_PACKET, 8);
  b[12] = MYSQL_CHARSET;
  return b;
}

/**
 * The capability flags of a HandshakeV10 payload, or null when the payload
 * is not a greeting. Read 2026-12-11 at
 * dev.mysql.com/doc/dev/mysql-server/latest/page_protocol_connection_phase_packets_protocol_handshake_v10.html:
 * int<1> protocol version 10, string<NUL> server version, int<4> thread id,
 * string[8] auth-plugin-data-part-1, int<1> filler, int<2> the lower 2 bytes
 * of the flags. `CLIENT_SSL` is in those 2 bytes, so the probe reads no
 * further. An ERR packet starts with 0xFF and gives null too.
 */
function greetingFlags(payload: Buffer): number | null {
  if (payload[0] !== 10) return null;
  const nul = payload.indexOf(0, 1);
  if (nul === -1) return null;
  const at = nul + 1 + 4 + 8 + 1;
  if (payload.length < at + 2) return null;
  return payload.readUInt16LE(at);
}

/** The steps that a preamble can take. Each one settles the probe once. */
interface Steps {
  /** The server refuses TLS, or sent more bytes after its answer. */
  refuse(reason: "refused" | "cleartext_after_answer"): void;
  fail(reason: ProbeErrorReason): void;
  /** The preamble is done: the socket goes to the TLS read. */
  startTls(): void;
}

/**
 * The Postgres preamble: the SSLRequest, then one byte. More bytes in the
 * same read as `S` are the buffer-stuffing fault of CVE-2021-23222: the docs
 * say to treat it as a protocol violation (protocol-flow.html, read
 * 2026-12-11). The probe sees only the bytes of that one read. A byte in a
 * later read goes to OpenSSL as a TLS record: the handshake fails with
 * `no_answer`, and no byte reaches the probe as data. An ErrorMessage answer
 * is a server before SSL support; the probe does not show its text
 * (CVE-2024-10977).
 */
function postgresPreamble(socket: Socket, steps: Steps): () => void {
  const onData = (chunk: Buffer) => {
    if (chunk[0] === PG_SSL_NO) steps.refuse("refused");
    else if (chunk[0] !== PG_SSL_YES) steps.fail("no_answer");
    else if (chunk.length > 1) steps.refuse("cleartext_after_answer");
    else steps.startTls();
  };
  socket.once("data", onData);
  socket.write(postgresSslRequest());
  return () => socket.removeListener("data", onData);
}

/**
 * The MySQL preamble: one greeting packet under the cap, then the SSL
 * request when the greeting sets `CLIENT_SSL`. A greeting with the flag
 * clear gets no byte. The packet header is int<3> payload length and int<1>
 * sequence id (page_protocol_basic_packets.html, read 2026-12-11). The
 * server sends nothing more before the request, so a byte after the
 * greeting in a read of the preamble is the fault `cleartext_after_answer`,
 * as after a Postgres `S`. A byte after the request goes to OpenSSL.
 */
function mysqlPreamble(socket: Socket, steps: Steps): () => void {
  let held = Buffer.alloc(0);
  const onData = (chunk: Buffer) => {
    held = Buffer.concat([held, chunk]);
    if (held.length < 4) return;
    const length = held.readUIntLE(0, 3);
    // The cap reads the header alone. The buffer holds at most
    // 4 + MYSQL_GREETING_MAX_BYTES - 1 bytes and one more socket read (64 KiB in Node).
    if (length > MYSQL_GREETING_MAX_BYTES || held[3] !== 0) return steps.fail("no_answer");
    if (held.length < 4 + length) return;
    if (held.length > 4 + length) return steps.refuse("cleartext_after_answer");
    const flags = greetingFlags(held.subarray(4));
    if (flags === null) return steps.fail("no_answer");
    if ((flags & MYSQL_CLIENT_SSL) === 0) return steps.refuse("refused");
    socket.write(mysqlSslRequest());
    steps.startTls();
  };
  socket.on("data", onData);
  return () => socket.removeListener("data", onData);
}

/**
 * One probe of a database host: the preamble of `target.protocol`, then the
 * TLS read of `probeKeyAgreementOn`. One time limit, `target.timeoutMs`,
 * covers the connection, the preamble, and the handshake. A runtime with no
 * post-quantum group answers `no_ml_kem` and opens no connection.
 *
 * Faults: a refused connection, a closed socket, an answer that does not
 * parse, and a greeting over `MYSQL_GREETING_MAX_BYTES` give a ProbeError
 * with the reason `no_answer`; the time limit gives `timeout`; a certificate
 * that fails the checks of Node gives `certificate`. Each fault text names
 * the host and the port only.
 */
export function probeDatabaseKeyAgreement(
  target: DatabaseProbeTarget,
): Promise<DatabaseKeyAgreement> {
  const fault = portFault(target);
  if (fault !== null) return Promise.reject(fault);
  if (probeContext(target.ca) === null) return Promise.resolve({ kind: "no_ml_kem" });
  const where = probeWhere(target);
  return new Promise((resolve, reject) => {
    const socket = connect({ host: target.host, port: target.port });
    let settled = false;
    let stopPreamble: () => void = () => {};
    const finish = (outcome: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      outcome();
    };
    const timer = setTimeout(() => {
      // In the TLS read, the destroy closes the TLS socket, and its own promise settles with no effect.
      finish(() => {
        socket.destroy();
        reject(new ProbeError(`${where}: no answer in ${target.timeoutMs / 1000} s`, "timeout"));
      });
    }, target.timeoutMs);
    const onClose = () => steps.fail("no_answer");
    const onError = () => steps.fail("no_answer");
    const steps: Steps = {
      refuse: (reason) =>
        finish(() => {
          socket.destroy();
          resolve({ kind: "starttls_refused", reason });
        }),
      fail: (reason) =>
        finish(() => {
          socket.destroy();
          reject(new ProbeError(`${where}: no answer`, reason));
        }),
      startTls: () => {
        if (settled) return;
        // No listener of the preamble stays: each later byte and fault goes to the TLS read.
        stopPreamble();
        socket.removeListener("close", onClose);
        socket.removeListener("error", onError);
        socket.on("error", () => {});
        probeKeyAgreementOn(socket, target).then(
          (answer) => finish(() => resolve(answer)),
          (e: unknown) => finish(() => reject(e)),
        );
      },
    };
    // `on`, not `once`: an error after the end must not reach the process.
    socket.on("error", onError);
    socket.on("close", onClose);
    socket.once("connect", () => {
      stopPreamble = (target.protocol === "postgres" ? postgresPreamble : mysqlPreamble)(
        socket,
        steps,
      );
    });
  });
}
