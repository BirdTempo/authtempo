import { readFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { createSecureContext, createServer, type TlsOptions } from "node:tls";
import { afterAll, describe, expect, it } from "vitest";
import { POST_QUANTUM_GROUP, POST_QUANTUM_PROTOCOL } from "../src/checks.js";
import { CLASSICAL_GROUPS, probeKeyAgreement, probeTargetOf } from "../src/key-agreement.js";
import { HostError } from "../src/net.js";
import { PKG } from "./support/bin.js";

// The TLS probe of the key_agreement check against real TLS servers of this
// process. No fake stands between the probe and OpenSSL, so a Node upgrade
// that changes the answer of getEphemeralKeyInfo fails here. The servers use
// the test CA and the leaf of test/fixtures/tls, which names other.example.

const TLS_DIR = join(PKG, "test/fixtures/tls");
const CA = readFileSync(join(TLS_DIR, "ca.crt"), "utf8");
const LEAF = {
  cert: readFileSync(join(TLS_DIR, "leaf.crt")),
  key: readFileSync(join(TLS_DIR, "leaf.key")),
};

/**
 * True when the OpenSSL of this Node knows the hybrid group. The test reads
 * it from OpenSSL and not from the probe, so a probe that always answers
 * no_ml_kem fails the tests below on a Node that has the group.
 */
const RUNTIME_HAS_GROUP = (() => {
  try {
    createSecureContext({ ecdhCurve: POST_QUANTUM_GROUP });
    return true;
  } catch {
    return false;
  }
})();

const servers: { close(): void }[] = [];
afterAll(() => {
  for (const s of servers) s.close();
});

/** A TLS server on a free port of this machine. It ends each connection after the handshake. */
async function served(options: TlsOptions): Promise<number> {
  const server = createServer({ ...LEAF, ...options }, (socket) => {
    socket.on("error", () => {});
    socket.end();
  });
  server.on("tlsClientError", () => {});
  servers.push(server);
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  return (server.address() as AddressInfo).port;
}

const probe = (port: number, more: { ca?: string; servername?: string } = {}) =>
  probeKeyAgreement({
    host: "127.0.0.1",
    port,
    timeoutMs: 5000,
    servername: "other.example",
    ca: CA,
    ...more,
  });

describe("the TLS probe of the key agreement", () => {
  it("runs on a Node that knows the hybrid group, as the CI Node does", () => {
    // Without this test, each test below passes on an old Node by its no_ml_kem branch.
    expect(
      RUNTIME_HAS_GROUP,
      `Node ${process.version} with OpenSSL ${process.versions.openssl}`,
    ).toBe(true);
  });

  it("names the hybrid group of a server that has it", async () => {
    const port = await served({});
    expect(await probe(port)).toEqual({
      kind: "negotiated",
      protocol: POST_QUANTUM_PROTOCOL,
      group: POST_QUANTUM_GROUP,
    });
  });

  it("names the classical group of a server with no hybrid group", async () => {
    const port = await served({ ecdhCurve: "X25519" });
    expect(await probe(port)).toEqual({
      kind: "negotiated",
      protocol: "TLSv1.3",
      group: "X25519",
    });
  });

  it("takes the hybrid group when the server lists it after a classical group", async () => {
    // OpenSSL chooses by the order of the client, and the probe offers the hybrid group first.
    const port = await served({ ecdhCurve: `X25519:${POST_QUANTUM_GROUP}` });
    expect(await probe(port)).toMatchObject({ group: POST_QUANTUM_GROUP });
  });

  it("names TLS 1.2 of a server with no TLS 1.3", async () => {
    const port = await served({ maxVersion: "TLSv1.2" });
    const answer = await probe(port);
    expect(answer).toMatchObject({ kind: "negotiated", protocol: "TLSv1.2" });
    expect(answer).not.toMatchObject({ group: POST_QUANTUM_GROUP });
  });

  it("stops with a HostError that holds no text of the peer, when the certificate fails its checks", async () => {
    const port = await served({});
    // The CA store of Node does not hold the test CA.
    const noCa = probeKeyAgreement({
      host: "127.0.0.1",
      port,
      timeoutMs: 5000,
      servername: "other.example",
    });
    await expect(noCa).rejects.toBeInstanceOf(HostError);
    await expect(noCa).rejects.toThrow(`TLS handshake with 127.0.0.1:${port}: no answer`);
    // The leaf names other.example only.
    await expect(probe(port, { servername: "api.example" })).rejects.toBeInstanceOf(HostError);
  });

  it("stops with a HostError when no server listens", async () => {
    const port = await served({});
    servers.pop()?.close();
    await expect(probe(port)).rejects.toThrow(`TLS handshake with 127.0.0.1:${port}: no answer`);
  });

  it("stops at the time limit when the host never completes the handshake", async () => {
    const { createServer: tcp } = await import("node:net");
    const silent = tcp((socket) => {
      socket.on("error", () => {});
    });
    servers.push(silent);
    await new Promise<void>((done) => silent.listen(0, "127.0.0.1", done));
    const port = (silent.address() as AddressInfo).port;
    await expect(
      probeKeyAgreement({ host: "127.0.0.1", port, timeoutMs: 200, ca: CA }),
    ).rejects.toThrow(`TLS handshake with 127.0.0.1:${port}: no answer in 0.2 s`);
  });

  it("offers the hybrid group first and each classical group once", () => {
    expect(CLASSICAL_GROUPS).not.toContain(POST_QUANTUM_GROUP);
    expect(new Set(CLASSICAL_GROUPS).size).toBe(CLASSICAL_GROUPS.length);
  });

  it("reads the host and the port of a base URL", () => {
    expect(probeTargetOf("https://api.example.com", 10_000)).toEqual({
      host: "api.example.com",
      port: 443,
      timeoutMs: 10_000,
    });
    expect(probeTargetOf("https://[2001:db8::1]:8443", 1000)).toEqual({
      host: "2001:db8::1",
      port: 8443,
      timeoutMs: 1000,
    });
  });
});
