import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { createAuth } from "../src/create-auth.js";
import type { AuthEvent } from "../src/observe/port.js";
import { createMemoryAdapter } from "../src/storage/memory.js";
import { reportKeyAgreement } from "../src/transport-report.js";
import { APP_ORIGIN, BASE_URL } from "./helpers.js";
import {
  CA,
  type ClientSocket,
  closed,
  net,
  next,
  tls,
  tlsServer,
  trustCa,
  untrustCa,
} from "./support/tls-world.js";

/**
 * A driver socket that upgrades to TLS after its connect, to a host that is
 * not this machine (plan q2 Task 3, ruling J30). Each server listens on
 * 127.0.0.1; the mock below makes the local rule answer false, so the report
 * judges each socket as a hop to another machine. No packet leaves this
 * machine. `tls.connect({ socket })` publishes no channel, and no channel of
 * Node 26.10.0 or 24.21.0 has `tls` in its name (built-in source, 2026-12-13).
 * So the report sees the plain socket only. Its event must not claim more than
 * that: `unknown`, `socket_unseen`, never a `no` about a hop that is in fact TLS.
 */
vi.mock("../src/transport/names.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../src/transport/names.js")>()),
  isLoopbackHost: () => false,
}));

beforeAll(() => trustCa());
afterAll(() => untrustCa());

const HYBRID = "X25519MLKEM768";

describe("a driver socket that upgrades to TLS, to another machine (J30)", () => {
  it("gives one event for the plain socket: unknown, socket_unseen, no version and no group; the hybrid wrap gives none", async () => {
    const events: AuthEvent[] = [];
    const auth = createAuth({
      baseURL: BASE_URL,
      secret: "0123456789abcdef0123456789abcdef",
      trustedOrigins: [APP_ORIGIN],
      storage: createMemoryAdapter(),
      mail: { send: async () => {} },
      observe: { sink: { write: (batch) => void events.push(...batch) } },
    });
    // postgres 3.4.9: new net.Socket(), then connect. mysql2 3.24.5: net.connect(port, host).
    const shapes: [string, (port: number) => ClientSocket][] = [
      ["postgres", (port) => new net.Socket().connect(port, "127.0.0.1")],
      ["mysql2", (port) => net.connect(port, "127.0.0.1")],
    ];
    const stop = reportKeyAgreement(auth);
    try {
      for (const [shape, open] of shapes) {
        const server = await tlsServer({ ecdhCurve: HYBRID });
        try {
          const plain = open(server.port);
          await next(plain, "connect");
          const wrap = tls.connect({ socket: plain, ca: CA, servername: "localhost" });
          const ended = closed(wrap);
          await next(wrap, "secureConnect");
          // The connection is in fact TLS 1.3 with the hybrid group.
          expect(wrap.getEphemeralKeyInfo(), shape).toMatchObject({ name: HYBRID });
          expect(wrap.getProtocol(), shape).toBe("TLSv1.3");
          wrap.end();
          await ended;
          await auth.observe.flush();
          await new Promise((resolve) => setTimeout(resolve, 0));
          const hops = events
            .filter((e) => e.name === "outbound.key_agreement" && e.port === server.port)
            .map(({ host, port, source, postQuantum, tlsVersion, group, code }) => ({
              host,
              port,
              source,
              postQuantum,
              tlsVersion,
              group,
              code,
            }));
          expect(hops, shape).toEqual([
            {
              host: "127.0.0.1",
              port: server.port,
              source: "socket",
              postQuantum: "unknown",
              tlsVersion: undefined,
              group: undefined,
              code: "socket_unseen",
            },
          ]);
        } finally {
          await server.close();
        }
      }
    } finally {
      stop();
    }
  });
});
