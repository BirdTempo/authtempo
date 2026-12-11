import { readFileSync } from "node:fs";
import { type AddressInfo, createServer, type Socket } from "node:net";
import { join } from "node:path";
import { createSecureContext, createServer as createTlsServer, TLSSocket } from "node:tls";
import { afterAll, describe, expect, it, vi } from "vitest";
import { POST_QUANTUM_GROUP, POST_QUANTUM_PROTOCOL } from "../src/checks.js";
import { ProbeError, probeKeyAgreement } from "../src/key-agreement.js";
import {
  type DatabaseProbeTarget,
  MYSQL_CLIENT_SSL,
  MYSQL_GREETING_MAX_BYTES,
  POSTGRES_SSL_REQUEST_CODE,
  probeDatabaseKeyAgreement,
} from "../src/starttls.js";
import { PKG } from "./support/bin.js";
import { MYSQL_SERVERS } from "./support/mysql.js";
import { ADMIN_URL } from "./support/pg.js";

// The database preambles of the outbound check (plan q1 Task 2). Each local
// server is a node:net server of this process: it records each byte that the
// CLI sends before TLS, then starts TLS with the leaf and the CA of
// test/fixtures/tls, which name other.example. Rows 4 and 10 use the real
// test servers of the slot. On 2026-12-11 the Postgres 17.11 test server has
// `ssl = off`, so it answers N. The MySQL 8.4.11 and 9.7.2 test servers have
// TLS with a certificate of their own (`ssl_ca = ca.pem`), so the probe meets
// a certificate that Node does not trust. No test server proves a group: Task
// 5 of the plan probes a real host.

const TLS_DIR = join(PKG, "test/fixtures/tls");
const CA = readFileSync(join(TLS_DIR, "ca.crt"), "utf8");
const LEAF = {
  cert: readFileSync(join(TLS_DIR, "leaf.crt")),
  key: readFileSync(join(TLS_DIR, "leaf.key")),
};
/** The same test key with a certificate that names only IP:127.0.0.1. */
const IP_CERT = readFileSync(join(TLS_DIR, "leaf-ip.crt"));
/** The same test key with a certificate that names only DNS:localhost. */
const LOCALHOST_CERT = readFileSync(join(TLS_DIR, "leaf-localhost.crt"));

/** The SSLRequest of Postgres: length 8, then the code 80877103 (0x04d2162f), big-endian. */
const SSL_REQUEST_HEX = "0000000804d2162f";

/**
 * The SSL request of MySQL: the header (length 32, sequence 1), then the
 * capability flags CLIENT_PROTOCOL_41 and CLIENT_SSL (0x0a00), the maximum
 * packet size 16 MiB, the character set 45, and 23 zero bytes. It ends
 * before the user name field of a handshake response.
 */
const MYSQL_SSL_REQUEST_HEX = `20000001000a0000000000012d${"00".repeat(23)}`;

const CLIENT_PROTOCOL_41 = 0x0200;
const CLIENT_SECURE_CONNECTION = 0x8000;
const CLIENT_PLUGIN_AUTH = 0x0008_0000;
const CAPS_NO_SSL = CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH;
const CAPS_SSL = CAPS_NO_SSL | 0x0800;

const closers: { close(): void }[] = [];
afterAll(() => {
  for (const s of closers) s.close();
});

/** One connection as the server saw it. */
interface Seen {
  /** The bytes before the answer of the server: the preamble of the CLI. */
  before: Buffer;
  /** Each byte after the preamble that went to no TLS socket. */
  after: Buffer;
  /** Settles when the socket closes. */
  closed: Promise<void>;
}

/**
 * A TCP server of this process for one preamble. On each connection it
 * writes `greet`, reads `need` bytes into `before`, then writes `write`.
 * With `tls`, it then starts TLS as a server, ends the connection after the
 * handshake, and records no more bytes.
 *
 * Postgres: the client must wait for `S` before its ClientHello, so a byte
 * past the preamble in the same chunk is a fault, and the server waits.
 * MySQL (`pipelined`): the server sends no answer to the SSL request, so the
 * ClientHello can come in the same chunk, and those bytes go to TLS.
 */
async function preambleServer(o: {
  greet?: Buffer;
  /** Close the connection after the greeting. */
  end?: boolean;
  need: number;
  write?: Buffer | string;
  /** `cert` replaces the certificate of the leaf; the key stays the test key. */
  tls?: { ecdhCurve?: string; pipelined?: boolean; cert?: Buffer };
}): Promise<{ port: number; seen: Seen[] }> {
  const seen: Seen[] = [];
  const server = createServer((socket) => {
    socket.on("error", () => {});
    let closed: () => void = () => {};
    const s: Seen = {
      before: Buffer.alloc(0),
      after: Buffer.alloc(0),
      closed: new Promise((done) => {
        closed = done;
      }),
    };
    seen.push(s);
    socket.on("close", () => closed());
    const onData = (chunk: Buffer) => {
      const take = Math.max(0, o.need - s.before.length);
      const answerNow = take > 0 && chunk.length >= take;
      s.before = Buffer.concat([s.before, chunk.subarray(0, take)]);
      const rest = chunk.subarray(take);
      if (answerNow && rest.length > 0 && o.tls?.pipelined === true) return answer(socket, rest);
      s.after = Buffer.concat([s.after, rest]);
      // A byte past the preamble in the same chunk is a fault of the CLI: the server waits.
      if (answerNow && s.after.length === 0) answer(socket, rest);
    };
    const answer = (raw: Socket, rest: Buffer) => {
      if (o.write !== undefined) raw.write(o.write);
      if (o.tls === undefined) return;
      raw.removeListener("data", onData);
      // TLSSocket reads the bytes that wait in the stream of `raw` first.
      if (rest.length > 0) {
        raw.pause();
        raw.unshift(rest);
      }
      const t = new TLSSocket(raw, {
        isServer: true,
        secureContext: createSecureContext({
          ...LEAF,
          ...(o.tls.cert === undefined ? {} : { cert: o.tls.cert }),
          ...(o.tls.ecdhCurve === undefined ? {} : { ecdhCurve: o.tls.ecdhCurve }),
        }),
      });
      t.on("error", () => {});
      t.on("secure", () => t.end());
    };
    socket.on("data", onData);
    if (o.greet !== undefined) socket.write(o.greet);
    if (o.end === true) socket.end();
  });
  closers.push(server);
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  return { port: (server.address() as AddressInfo).port, seen };
}

/** A MySQL packet: the 3-byte length, little-endian, the sequence id, then the payload. */
function packet(payload: Buffer, sequence: number): Buffer {
  const header = Buffer.alloc(4);
  header.writeUIntLE(payload.length, 0, 3);
  header[3] = sequence;
  return Buffer.concat([header, payload]);
}

function u16(n: number): Buffer {
  const b = Buffer.alloc(2);
  b.writeUInt16LE(n & 0xffff);
  return b;
}

/** A HandshakeV10 greeting with the capability flags `caps`, in the form of MySQL 8.4. */
function greeting(caps: number, o: { version?: string; sequence?: number } = {}): Buffer {
  const payload = Buffer.concat([
    Buffer.from([10]),
    Buffer.from(`${o.version ?? "8.4.11"}\0`),
    Buffer.from([7, 0, 0, 0]), // the thread id
    Buffer.from("abcdefgh"), // auth-plugin-data-part-1
    Buffer.from([0]), // the filler
    u16(caps),
    Buffer.from([255]), // the character set
    u16(0x0002), // the status flags
    u16(caps >>> 16),
    Buffer.from([21]), // the length of the auth plugin data
    Buffer.alloc(10), // reserved
    Buffer.from("ijklmnopqrst\0"),
    Buffer.from("caching_sha2_password\0"),
  ]);
  return packet(payload, o.sequence ?? 0);
}

/**
 * A probe of a local server. `noCa` leaves the test CA out, so Node uses its
 * own CA store. `byHost` leaves `servername` out, as Task 3 does for a host
 * of a URL: Node then checks the certificate against the host 127.0.0.1.
 */
const probe = (
  protocol: DatabaseProbeTarget["protocol"],
  port: number,
  more: { timeoutMs?: number; noCa?: boolean; byHost?: boolean } = {},
) =>
  probeDatabaseKeyAgreement({
    protocol,
    host: "127.0.0.1",
    port,
    timeoutMs: more.timeoutMs ?? 5000,
    ...(more.byHost === true ? {} : { servername: "other.example" }),
    ...(more.noCa === true ? {} : { ca: CA }),
  });

/** The ProbeError of a probe that must fail. */
async function probeError(p: Promise<unknown>): Promise<ProbeError> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(ProbeError);
    return e as ProbeError;
  }
  throw new Error("the probe gave an answer, not a ProbeError");
}

const HYBRID = { kind: "negotiated", protocol: POST_QUANTUM_PROTOCOL, group: POST_QUANTUM_GROUP };

describe("the Postgres preamble", () => {
  it("names the hybrid group after S (row 1) and sends only the 8 bytes of the SSLRequest (row 12)", async () => {
    const { port, seen } = await preambleServer({ need: 8, write: "S", tls: {} });
    expect(await probe("postgres", port)).toEqual(HYBRID);
    expect(seen).toHaveLength(1);
    expect(seen[0]?.before.toString("hex")).toBe(SSL_REQUEST_HEX);
    expect(seen[0]?.after.length).toBe(0);
    expect(POSTGRES_SSL_REQUEST_CODE).toBe(80877103);
  });

  it("names the classical group of a server with no hybrid group (row 2)", async () => {
    const { port } = await preambleServer({ need: 8, write: "S", tls: { ecdhCurve: "X25519" } });
    expect(await probe("postgres", port)).toEqual({
      kind: "negotiated",
      protocol: "TLSv1.3",
      group: "X25519",
    });
  });

  it("gives starttls_refused for N and sends no byte after the 8 (row 3)", async () => {
    const { port, seen } = await preambleServer({ need: 8, write: "N" });
    expect(await probe("postgres", port)).toEqual({ kind: "starttls_refused", reason: "refused" });
    await seen[0]?.closed;
    expect(seen[0]?.before.toString("hex")).toBe(SSL_REQUEST_HEX);
    expect(seen[0]?.after.length).toBe(0);
  });

  it("gives starttls_refused for the real Postgres test server, which has no TLS (row 4)", async () => {
    const u = new URL(ADMIN_URL);
    expect(
      await probeDatabaseKeyAgreement({
        protocol: "postgres",
        host: u.hostname,
        port: Number(u.port || 5432),
        timeoutMs: 10_000,
      }),
    ).toEqual({ kind: "starttls_refused", reason: "refused" });
  });

  it("gives cleartext_after_answer for bytes after S, and sends no ClientHello (row 5)", async () => {
    const { port, seen } = await preambleServer({ need: 8, write: "Shello" });
    expect(await probe("postgres", port)).toEqual({
      kind: "starttls_refused",
      reason: "cleartext_after_answer",
    });
    await seen[0]?.closed;
    expect(seen[0]?.after.length).toBe(0);
  });

  it("gives no_answer for an error message, and the message holds no text of the peer", async () => {
    // A server before SSL support answers an ErrorResponse. The CLI must not show it (CVE-2024-10977).
    const { port } = await preambleServer({ need: 8, write: "E\0\0\0\x13SFATAL\0Mpeer-text\0\0" });
    const e = await probeError(probe("postgres", port));
    expect(e.reason).toBe("no_answer");
    expect(e.message).toBe(`TLS handshake with 127.0.0.1:${port}: no answer`);
  });

  it("gives no_answer when the server closes before its answer", async () => {
    const { port } = await preambleServer({ need: 8, end: true });
    expect((await probeError(probe("postgres", port))).reason).toBe("no_answer");
  });

  it("gives the reason certificate for a certificate that Node does not trust", async () => {
    const { port } = await preambleServer({ need: 8, write: "S", tls: {} });
    const e = await probeError(probe("postgres", port, { noCa: true }));
    expect(e.reason).toBe("certificate");
    expect(e.message).toBe(`TLS handshake with 127.0.0.1:${port}: no answer`);
  });
});

describe("the MySQL preamble", () => {
  it("names the hybrid group after the SSL request (row 6), which is 36 bytes with no user name (row 12)", async () => {
    const { port, seen } = await preambleServer({
      greet: greeting(CAPS_SSL),
      need: 36,
      tls: { pipelined: true },
    });
    expect(await probe("mysql", port)).toEqual(HYBRID);
    expect(seen[0]?.before.toString("hex")).toBe(MYSQL_SSL_REQUEST_HEX);
    expect(seen[0]?.after.length).toBe(0);
    const request = seen[0]?.before ?? Buffer.alloc(0);
    expect(request.readUIntLE(0, 3)).toBe(32);
    expect(request[3]).toBe(1);
    expect(request.readUInt32LE(4) & MYSQL_CLIENT_SSL).toBe(0x0800);
  });

  it("gives starttls_refused for a greeting with CLIENT_SSL clear, and writes no byte (row 7)", async () => {
    const { port, seen } = await preambleServer({ greet: greeting(CAPS_NO_SSL), need: 36 });
    expect(await probe("mysql", port)).toEqual({ kind: "starttls_refused", reason: "refused" });
    await seen[0]?.closed;
    expect(seen[0]?.before.length).toBe(0);
  });

  it("gives no_answer for an ERR packet first (row 8)", async () => {
    const err = packet(
      Buffer.concat([Buffer.from([0xff, 0x10, 0x04]), Buffer.from("Too many connections")]),
      0,
    );
    const { port, seen } = await preambleServer({ greet: err, need: 36 });
    const e = await probeError(probe("mysql", port));
    expect(e.reason).toBe("no_answer");
    expect(e.message).toBe(`TLS handshake with 127.0.0.1:${port}: no answer`);
    await seen[0]?.closed;
    expect(seen[0]?.before.length).toBe(0);
  });

  it("stops at the header of a greeting over the cap, and closes the socket (row 9)", async () => {
    // Only the header comes: a probe that waits for the 1025 bytes meets its time limit instead.
    const header = Buffer.from([0x01, 0x04, 0x00, 0x00]);
    const { port, seen } = await preambleServer({ greet: header, need: 36 });
    const e = await probeError(probe("mysql", port));
    expect(e.reason).toBe("no_answer");
    await seen[0]?.closed;
    expect(seen[0]?.before.length).toBe(0);
  });

  it("holds at most the cap and one read of a header over the cap with 1 MiB after it (review M3)", async () => {
    // The preamble joins each read to its buffer with Buffer.concat: the
    // largest result is the most that it held. One socket read of Node has at
    // most 64 KiB.
    const header = Buffer.from([0x01, 0x04, 0x00, 0x00]);
    const { port, seen } = await preambleServer({
      greet: Buffer.concat([header, Buffer.alloc(1024 * 1024, 0x61)]),
      need: 36,
    });
    const held: number[] = [];
    const concat = Buffer.concat;
    const spy = vi.spyOn(Buffer, "concat").mockImplementation((list, length) => {
      const joined = concat(list, length);
      held.push(joined.length);
      return joined;
    });
    try {
      const e = await probeError(probe("mysql", port));
      expect(e.reason).toBe("no_answer");
    } finally {
      spy.mockRestore();
    }
    expect(held.length).toBeGreaterThan(0);
    expect(Math.max(...held)).toBeLessThanOrEqual(4 + MYSQL_GREETING_MAX_BYTES - 1 + 64 * 1024);
    await seen[0]?.closed;
    expect(seen[0]?.before.length).toBe(0);
  });

  it("takes a greeting of exactly the cap", async () => {
    const base = greeting(CAPS_SSL, { version: "" }).length - 4;
    const version = "8".repeat(MYSQL_GREETING_MAX_BYTES - base);
    const full = greeting(CAPS_SSL, { version });
    expect(full.length).toBe(4 + MYSQL_GREETING_MAX_BYTES);
    const { port } = await preambleServer({ greet: full, need: 36, tls: { pipelined: true } });
    expect(await probe("mysql", port)).toEqual(HYBRID);
  });

  it("gives cleartext_after_answer for bytes after the greeting, and writes no byte", async () => {
    const { port, seen } = await preambleServer({
      greet: Buffer.concat([greeting(CAPS_SSL), Buffer.from("hello")]),
      need: 36,
    });
    expect(await probe("mysql", port)).toEqual({
      kind: "starttls_refused",
      reason: "cleartext_after_answer",
    });
    await seen[0]?.closed;
    expect(seen[0]?.before.length).toBe(0);
  });

  it("gives no_answer for a greeting with another sequence id, or with no end of the version", async () => {
    const wrongSequence = await preambleServer({
      greet: greeting(CAPS_SSL, { sequence: 1 }),
      need: 36,
    });
    expect((await probeError(probe("mysql", wrongSequence.port))).reason).toBe("no_answer");
    const cut = await preambleServer({
      greet: packet(Buffer.from([10, 0x38, 0x2e, 0x34]), 0),
      need: 36,
    });
    expect((await probeError(probe("mysql", cut.port))).reason).toBe("no_answer");
  });

  it.each(MYSQL_SERVERS)(
    "meets the certificate of the real MySQL $version, which took the SSL request (row 10)",
    async (server) => {
      const u = new URL(server.url);
      const e = await probeError(
        probeDatabaseKeyAgreement({
          protocol: "mysql",
          host: u.hostname,
          port: Number(u.port || 3306),
          timeoutMs: 10_000,
        }),
      );
      expect(e.reason).toBe("certificate");
    },
  );
});

describe("the time limit of a database probe (row 11)", () => {
  it.each(["postgres", "mysql"] as const)(
    "stops a %s probe when the server sends nothing",
    async (protocol) => {
      const { port } = await preambleServer({ need: Number.POSITIVE_INFINITY });
      const e = await probeError(probe(protocol, port, { timeoutMs: 200 }));
      expect(e.reason).toBe("timeout");
      expect(e.message).toBe(`TLS handshake with 127.0.0.1:${port}: no answer in 0.2 s`);
    },
  );

  it("stops in the handshake too, with the same text", async () => {
    // The server answers S and never answers the ClientHello.
    const { port } = await preambleServer({ need: 8, write: "S" });
    const e = await probeError(probe("postgres", port, { timeoutMs: 200 }));
    expect(e.reason).toBe("timeout");
    expect(e.message).toBe(`TLS handshake with 127.0.0.1:${port}: no answer in 0.2 s`);
  });
});

/** A TLS server for the direct probe. `cert` replaces the certificate of the leaf. */
async function tlsServer(o: { ecdhCurve?: string; cert?: Buffer } = {}): Promise<number> {
  const server = createTlsServer(
    {
      ...LEAF,
      ...(o.cert === undefined ? {} : { cert: o.cert }),
      ...(o.ecdhCurve === undefined ? {} : { ecdhCurve: o.ecdhCurve }),
    },
    (socket) => {
      socket.on("error", () => {});
      socket.end();
    },
  );
  server.on("tlsClientError", () => {});
  closers.push(server);
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  return (server.address() as AddressInfo).port;
}

describe("the name check of an IP host, with no servername (review I1)", () => {
  // Task 3 gives no servername, and Node sends no IP as SNI. The certificate
  // must then name the IP of the host, on each path.
  const direct = (port: number) =>
    probeKeyAgreement({ host: "127.0.0.1", port, timeoutMs: 5000, ca: CA });

  it("takes a leaf with IP:127.0.0.1 over the Postgres preamble and on the direct probe", async () => {
    const pg = await preambleServer({ need: 8, write: "S", tls: { cert: IP_CERT } });
    expect(await probe("postgres", pg.port, { byHost: true })).toEqual(HYBRID);
    expect(await direct(await tlsServer({ cert: IP_CERT }))).toEqual(HYBRID);
  });

  it("refuses a leaf with DNS:localhost only for the host 127.0.0.1, on each path", async () => {
    const pg = await preambleServer({ need: 8, write: "S", tls: { cert: LOCALHOST_CERT } });
    expect((await probeError(probe("postgres", pg.port, { byHost: true }))).reason).toBe(
      "certificate",
    );
    const port = await tlsServer({ cert: LOCALHOST_CERT });
    expect((await probeError(direct(port))).reason).toBe("certificate");
  });
});

describe("a port outside 1 to 65535 (review M2)", () => {
  /** The TCP sockets of this process that Node still holds. */
  const sockets = () =>
    process.getActiveResourcesInfo().filter((r) => r === "TCPSocketWrap").length;

  it.each([0, 70_000, 1.5])(
    "gives a ProbeError no_answer for port %s and keeps no socket",
    async (port) => {
      const before = sockets();
      const database = await probeError(probe("postgres", port));
      expect(database.reason).toBe("no_answer");
      expect(database.message).toBe(`TLS handshake with 127.0.0.1:${port}: no answer`);
      const direct = await probeError(
        probeKeyAgreement({ host: "127.0.0.1", port, timeoutMs: 5000, ca: CA }),
      );
      expect(direct.reason).toBe("no_answer");
      expect(sockets()).toBeLessThanOrEqual(before);
    },
  );
});

describe("the reasons of a ProbeError of the direct TLS probe", () => {
  const direct = (port: number, more: { servername?: string; noCa?: boolean } = {}) =>
    probeKeyAgreement({
      host: "127.0.0.1",
      port,
      timeoutMs: 5000,
      servername: more.servername ?? "other.example",
      ...(more.noCa === true ? {} : { ca: CA }),
    });

  it("gives certificate for a CA that Node does not trust, and for a name that the leaf does not hold", async () => {
    const port = await tlsServer();
    expect((await probeError(direct(port, { noCa: true }))).reason).toBe("certificate");
    expect((await probeError(direct(port, { servername: "api.example" }))).reason).toBe(
      "certificate",
    );
  });

  it("gives no_answer for a handshake that fails before a certificate", async () => {
    // The server takes only a group that the probe does not offer: a handshake alert.
    const port = await tlsServer({ ecdhCurve: "secp521r1" });
    expect((await probeError(direct(port))).reason).toBe("no_answer");
  });

  it("gives no_answer when no server listens, and timeout at the limit", async () => {
    const port = await tlsServer();
    closers.pop()?.close();
    expect((await probeError(direct(port))).reason).toBe("no_answer");
    const silent = await preambleServer({ need: Number.POSITIVE_INFINITY });
    const e = await probeError(
      probeKeyAgreement({ host: "127.0.0.1", port: silent.port, timeoutMs: 200, ca: CA }),
    );
    expect(e.reason).toBe("timeout");
    expect(e.message).toBe(`TLS handshake with 127.0.0.1:${silent.port}: no answer in 0.2 s`);
  });
});
