import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import type { AuthConfig } from "../src/config.js";
import { createAuth } from "../src/create-auth.js";
import { validateEvent } from "../src/observe/events.js";
import type { AuthEvent } from "../src/observe/port.js";
import { createMemoryAdapter } from "../src/storage/memory.js";
import { REPORT_LIMIT_CODES } from "../src/transport/names.js";
import * as entry from "../src/transport-report.js";
import { reportKeyAgreement } from "../src/transport-report.js";
import { APP_ORIGIN, BASE_URL } from "./helpers.js";
import {
  CA,
  CHANNEL_NAMES,
  type ClientSocket,
  type ClientTlsSocket,
  channels,
  closed,
  connectProxy,
  httpServer,
  httpsServer,
  NOT_A_CHANNEL,
  net,
  next,
  pipeServer,
  socksProxy,
  socksTlsProxy,
  tls,
  tlsServer,
  trustCa,
  untrustCa,
  type World,
} from "./support/tls-world.js";

/**
 * The hop report on Node 26.10.0 (plan q2 Task 3). Each server listens on
 * 127.0.0.1 with the fixtures of the CLI; no test reaches another machine.
 * The facts behind the values: `.superpowers/sdd/2026-12-12-q2/measure.md`
 * (2026-12-12, Node 26.10.0 and 24.21.0, OpenSSL 3.6.5).
 */

const TEXTS = {
  auth: "reportKeyAgreement takes an Auth from createAuth",
  sink: "reportKeyAgreement needs observe.sink: without a sink no one reads the report",
  runtime: "reportKeyAgreement runs on Node.js only: this runtime shows no TLS session",
} as const;

const HYBRID = "X25519MLKEM768";

/** The `process` of the test runner, with the members that a test reads or changes. */
interface TestProcess {
  versions: Record<string, string | undefined>;
  on(event: "uncaughtException", listener: (error: unknown) => void): void;
  off(event: "uncaughtException", listener: (error: unknown) => void): void;
  execPath: string;
  env: Record<string, string | undefined>;
}
const runner = (globalThis as unknown as { process: TestProcess }).process;

const base = (): AuthConfig => ({
  baseURL: BASE_URL,
  secret: "0123456789abcdef0123456789abcdef",
  trustedOrigins: [APP_ORIGIN],
  storage: createMemoryAdapter(),
  mail: { send: async () => {} },
});

/** Flushes, then yields one macrotask, so each detached flush of the report has written. */
async function drained(auth: { observe: { flush(): Promise<void> } }): Promise<void> {
  await auth.observe.flush();
  await new Promise((resolve) => setTimeout(resolve, 0));
}

/**
 * Node reads the key data of each client socket itself, one time, in
 * `onConnectSecure` before `secureConnect` (its `minDHSize` check; Node
 * 26.10.0 `internal/tls/wrap:1778`, read 2026-12-12). A stub leaves that first
 * read to the real method, so only the reads of the report get the stub.
 */
function stubKeyRead(stub: () => unknown): void {
  const real = tls.TLSSocket.prototype.getEphemeralKeyInfo;
  const readOnce = new WeakSet<object>();
  vi.spyOn(tls.TLSSocket.prototype, "getEphemeralKeyInfo").mockImplementation(function (
    this: object,
  ) {
    if (readOnce.has(this)) return stub();
    readOnce.add(this);
    return real.call(this);
  });
}

/** An Auth whose sink keeps each event, and a wait for the events of one port. */
function reported() {
  const events: AuthEvent[] = [];
  const waits: { done: () => boolean; resolve: () => void }[] = [];
  const auth = createAuth({
    ...base(),
    observe: {
      sink: {
        write(batch) {
          events.push(...batch);
          for (const wait of [...waits])
            if (wait.done()) {
              waits.splice(waits.indexOf(wait), 1);
              wait.resolve();
            }
        },
      },
    },
  });
  const hops = (port: number) =>
    events.filter((e) => e.name === "outbound.key_agreement" && e.port === port);
  /** Resolves when the sink holds `count` hop events of `port`. The test timeout ends a wait that never ends. */
  const until = (port: number, count: number) =>
    new Promise<AuthEvent[]>((resolve) => {
      const done = () => hops(port).length >= count;
      if (done()) resolve(hops(port));
      else waits.push({ done, resolve: () => resolve(hops(port)) });
    });
  /**
   * The hop events of `port` after the work of the test. A detached flush of
   * the report swaps the buffer first, so this flush can end before that one
   * writes. Each flush of an event with no address runs on microtasks only,
   * so one macrotask after it each write is done.
   */
  const settled = async (port: number) => {
    await drained(auth);
    return hops(port);
  };
  return { auth, events, hops, until, settled };
}

/** The fields of a hop event that the contract names (contract 2.4). */
function fieldsOf(event: AuthEvent | undefined) {
  if (event === undefined) return undefined;
  const { host, port, source, postQuantum, tlsVersion, group, code } = event;
  return { host, port, source, postQuantum, tlsVersion, group, code };
}

/** The subscriber marks of the two channels of the report, and of the channel that it must not hold. */
const hasSubscribers = () =>
  [...CHANNEL_NAMES, NOT_A_CHANNEL].map((name) => channels.channel(name).hasSubscribers);
const NONE = [false, false, false];
const BOTH = [true, true, false];

/** A direct TLS connect to the server of `world`, as the caller names it. */
function dial(world: World, options: Record<string, unknown> = {}): ClientTlsSocket {
  return tls.connect({
    port: world.port,
    host: "127.0.0.1",
    servername: "localhost",
    ca: CA,
    ...options,
  });
}

/** Opens a direct TLS socket, waits for its handshake and its close. */
async function dialed(world: World, options: Record<string, unknown> = {}) {
  const socket = dial(world, options);
  socket.on("error", () => {});
  const ended = closed(socket);
  await next(socket, "secureConnect");
  socket.end();
  await ended;
  return socket;
}

const stops: (() => void)[] = [];
const worlds: World[] = [];
/** Starts a report and stops it after the test. */
function start(auth: Parameters<typeof reportKeyAgreement>[0]): () => void {
  const stop = reportKeyAgreement(auth);
  stops.push(stop);
  return stop;
}
async function world(make: Promise<World>): Promise<World> {
  const w = await make;
  worlds.push(w);
  return w;
}

beforeAll(() => trustCa());
afterAll(() => untrustCa());
afterEach(async () => {
  for (const stop of stops.splice(0)) stop();
  await Promise.all(worlds.splice(0).map((w) => w.close()));
  vi.restoreAllMocks();
  // Each test starts with no subscriber: a report that a test forgot would count the next hops.
  expect(hasSubscribers()).toEqual(NONE);
});

describe("the hops of fetch (rows 1 to 4, 7, 16, 17)", () => {
  it("1. a hybrid fetch gives one event: localhost, the port, fetch, yes, TLSv1.3, the group", async () => {
    const { auth, until, settled } = reported();
    const server = await world(httpsServer({ ecdhCurve: HYBRID }));
    start(auth);
    const res = await fetch(`https://localhost:${server.port}/`);
    expect(res.status).toBe(200);
    await res.text();
    await until(server.port, 1);
    const hops = await settled(server.port);
    expect(hops.map(fieldsOf)).toEqual([
      {
        host: "localhost",
        port: server.port,
        source: "fetch",
        postQuantum: "yes",
        tlsVersion: "TLSv1.3",
        group: HYBRID,
        code: undefined,
      },
    ]);
    expect(server.connections()).toBe(1);
  });

  it("2. a classical fetch: no, post_quantum_off, X25519", async () => {
    const { auth, until } = reported();
    const server = await world(httpsServer({ ecdhCurve: "X25519" }));
    start(auth);
    await (await fetch(`https://localhost:${server.port}/`)).text();
    const [hop] = await until(server.port, 1);
    expect(fieldsOf(hop)).toMatchObject({
      source: "fetch",
      postQuantum: "no",
      code: "post_quantum_off",
      group: "X25519",
      tlsVersion: "TLSv1.3",
    });
  });

  it("3. old TLS: no, post_quantum_off, TLSv1.2", async () => {
    const { auth, until } = reported();
    const server = await world(httpsServer({ maxVersion: "TLSv1.2" }));
    start(auth);
    await (await fetch(`https://localhost:${server.port}/`)).text();
    const [hop] = await until(server.port, 1);
    expect(fieldsOf(hop)).toMatchObject({
      postQuantum: "no",
      code: "post_quantum_off",
      tlsVersion: "TLSv1.2",
    });
  });

  it("4. one event for each key: two hybrid hops give 1, a classical hop on the port gives a second, a hybrid hop then none", async () => {
    const { auth, until, settled } = reported();
    let server = await httpsServer({ ecdhCurve: HYBRID });
    const { port } = server;
    start(auth);
    for (let k = 0; k < 2; k++) await (await fetch(`https://localhost:${port}/`)).text();
    await until(port, 1);
    expect(server.connections()).toBe(2);
    expect(await settled(port)).toHaveLength(1);
    await server.close();
    server = await httpsServer({ ecdhCurve: "X25519", port });
    await (await fetch(`https://localhost:${port}/`)).text();
    const two = await until(port, 2);
    expect(two.map((e) => e.code)).toEqual([undefined, "post_quantum_off"]);
    await server.close();
    // The first key is still in the table (J8 holds 1024 keys), so the third hybrid hop sends nothing.
    server = await world(httpsServer({ ecdhCurve: HYBRID, port }));
    await (await fetch(`https://localhost:${port}/`)).text();
    expect(server.connections()).toBe(1);
    expect(await settled(port)).toHaveLength(2);
  });

  it("7. http: fetch, no, loopback, with no tlsVersion and no group", async () => {
    const { auth, until } = reported();
    const server = await world(httpServer());
    start(auth);
    await (await fetch(`http://127.0.0.1:${server.port}/`)).text();
    const [hop] = await until(server.port, 1);
    expect(fieldsOf(hop)).toEqual({
      host: "127.0.0.1",
      port: server.port,
      source: "fetch",
      postQuantum: "no",
      tlsVersion: undefined,
      group: undefined,
      code: "loopback",
    });
  });

  it("16. the sink gets the event with no request and no flush of the app, unscoped and with a trace", async () => {
    const { auth, until } = reported();
    const server = await world(httpsServer({ ecdhCurve: HYBRID }));
    start(auth);
    await (await fetch(`https://localhost:${server.port}/`)).text();
    // No call of auth.handle and no auth.observe.flush: only the flush of the report can write it.
    const [hop] = await until(server.port, 1);
    expect(hop?.rejected).toEqual(["unscoped"]);
    expect(hop?.traceId).toMatch(/^[0-9a-f]{32}$/);
  });

  it("17. a failed hop gives no event, and the fetch rejects", async () => {
    const { auth, settled } = reported();
    // The leaf of 127.0.0.1 does not name localhost: the client refuses the certificate.
    const server = await world(httpsServer({ ecdhCurve: HYBRID, leaf: "ip" }));
    start(auth);
    await expect(fetch(`https://localhost:${server.port}/`)).rejects.toThrow();
    expect(server.connections()).toBeGreaterThan(0);
    expect(await settled(server.port)).toEqual([]);
  });

  it("names a fetch hop that started before the report, at undici:client:connected", async () => {
    const { auth, until } = reported();
    const server = await world(httpsServer({ ecdhCurve: HYBRID }));
    // The report starts at the TCP accept: net.client.socket has fired, the handshake has not ended.
    server.onConnection(() => {
      if (stops.length === 0) start(auth);
    });
    await (await fetch(`https://localhost:${server.port}/`)).text();
    const [hop] = await until(server.port, 1);
    expect(fieldsOf(hop)).toMatchObject({ host: "localhost", source: "fetch", postQuantum: "yes" });
  });
});

describe("the hops of other sockets (rows 5, 6, 14; J13, J17)", () => {
  it("5. a direct TLS socket: one event, socket, the server name, yes", async () => {
    const { auth, until, settled } = reported();
    const server = await world(tlsServer({ ecdhCurve: HYBRID }));
    start(auth);
    await dialed(server);
    await until(server.port, 1);
    expect((await settled(server.port)).map(fieldsOf)).toEqual([
      {
        host: "localhost",
        port: server.port,
        source: "socket",
        postQuantum: "yes",
        tlsVersion: "TLSv1.3",
        group: HYBRID,
        code: undefined,
      },
    ]);
  });

  it("J17: a named host is the name, never the address it resolves to", async () => {
    const { auth, until } = reported();
    const server = await world(tlsServer({ ecdhCurve: HYBRID }));
    start(auth);
    // No servername option: the host is the name of the lookup.
    await dialed(server, { host: "localhost", servername: undefined });
    const [hop] = await until(server.port, 1);
    expect(hop?.host).toBe("localhost");
  });

  it("J17: a connect by address is that address", async () => {
    const { auth, until } = reported();
    const server = await world(tlsServer({ ecdhCurve: HYBRID, leaf: "ip" }));
    start(auth);
    await dialed(server, { servername: undefined });
    const [hop] = await until(server.port, 1);
    expect(fieldsOf(hop)).toMatchObject({
      host: "127.0.0.1",
      source: "socket",
      postQuantum: "yes",
    });
  });

  it("J17: the host is in lower case", async () => {
    const { auth, until } = reported();
    const server = await world(tlsServer({ ecdhCurve: HYBRID }));
    start(auth);
    await dialed(server, { servername: "LocalHost" });
    const [hop] = await until(server.port, 1);
    expect(hop?.host).toBe("localhost");
    expect(hop?.rejected).toEqual(["unscoped"]);
  });

  it("6. the driver shapes: the plain socket gives one unknown, loopback event; the TLS wrap gives none", async () => {
    const { auth, settled } = reported();
    // postgres 3.4.9: new net.Socket(), then connect, then tls.connect({ socket }).
    // mysql2 3.24.5: net.connect(port, host), then tls.connect({ socket }).
    const shapes: [string, (port: number) => ClientSocket][] = [
      ["postgres", (port) => new net.Socket().connect(port, "127.0.0.1")],
      ["mysql2", (port) => net.connect(port, "127.0.0.1")],
    ];
    start(auth);
    for (const [shape, open] of shapes) {
      const server = await world(tlsServer({ ecdhCurve: HYBRID }));
      const plain = open(server.port);
      await next(plain, "connect");
      const wrap = tls.connect({ socket: plain, ca: CA, servername: "localhost" });
      const ended = closed(wrap);
      await next(wrap, "secureConnect");
      // The wrap is a hybrid TLS hop: a report that read it would say yes.
      expect(wrap.getEphemeralKeyInfo(), shape).toMatchObject({ name: HYBRID });
      wrap.end();
      await ended;
      expect((await settled(server.port)).map(fieldsOf), shape).toEqual([
        {
          host: "127.0.0.1",
          port: server.port,
          source: "socket",
          postQuantum: "unknown",
          tlsVersion: undefined,
          group: undefined,
          code: "loopback",
        },
      ]);
    }
  });

  it("14. a hostile server name: one event with no host, and host in rejected", async () => {
    const { auth, until } = reported();
    const server = await world(tlsServer({ ecdhCurve: HYBRID }));
    start(auth);
    await dialed(server, { servername: "a b.example", rejectUnauthorized: false });
    const [hop] = await until(server.port, 1);
    expect(fieldsOf(hop)).toEqual({
      host: undefined,
      port: server.port,
      source: "socket",
      postQuantum: "yes",
      tlsVersion: "TLSv1.3",
      group: HYBRID,
      code: undefined,
    });
    expect(hop?.rejected).toEqual(["host", "unscoped"]);
  });

  it("J13: a pipe gives no event", async () => {
    const { auth, events } = reported();
    const pipe = await pipeServer();
    try {
      start(auth);
      const socket = new net.Socket().connect({ path: pipe.path });
      const ended = closed(socket);
      await next(socket, "connect");
      await ended;
      await drained(auth);
      expect(events.filter((e) => e.name === "outbound.key_agreement")).toEqual([]);
    } finally {
      await pipe.close();
    }
  });
});

describe("faults and sessions (rows 10, 11, 13; J15, J16)", () => {
  it("10. a key read that throws: the fetch answers 200, and one event unknown, group_not_named", async () => {
    const { auth, until } = reported();
    const server = await world(httpsServer({ ecdhCurve: HYBRID }));
    stubKeyRead(() => {
      throw new Error("the key read failed");
    });
    start(auth);
    const res = await fetch(`https://localhost:${server.port}/`);
    expect(res.status).toBe(200);
    await res.text();
    const [hop] = await until(server.port, 1);
    expect(fieldsOf(hop)).toMatchObject({
      postQuantum: "unknown",
      code: "group_not_named",
      tlsVersion: "TLSv1.3",
      group: undefined,
    });
  });

  it("11. a resumed session with the same key data gives no second event", async () => {
    const { auth, settled } = reported();
    const server = await world(tlsServer({ ecdhCurve: HYBRID }));
    start(auth);
    const first = dial(server) as ClientTlsSocket & { getSession(): unknown };
    let session: unknown;
    first.on("data", () => {
      session = first.getSession();
    });
    await closed(first);
    expect(session).toBeDefined();
    const second = dial(server, { session }) as ClientTlsSocket & { isSessionReused(): boolean };
    const ended = closed(second);
    await next(second, "secureConnect");
    expect(second.isSessionReused()).toBe(true);
    await ended;
    expect((await settled(server.port)).map((e) => e.group)).toEqual([HYBRID]);
  });

  it("11. a session with no key data (a stub) gives unknown, and never the group of the first hop", async () => {
    const { auth, until, settled } = reported();
    const server = await world(httpsServer({ ecdhCurve: HYBRID }));
    start(auth);
    await (await fetch(`https://localhost:${server.port}/`)).text();
    await until(server.port, 1);
    stubKeyRead(() => ({}));
    await (await fetch(`https://localhost:${server.port}/`)).text();
    const hops = await until(server.port, 2);
    expect(fieldsOf(hops[1])).toMatchObject({
      postQuantum: "unknown",
      code: "group_not_named",
      group: undefined,
    });
    // A third hop with no key data has the key of the second: no third event.
    vi.restoreAllMocks();
    stubKeyRead(() => null);
    await (await fetch(`https://localhost:${server.port}/`)).text();
    expect(await settled(server.port)).toHaveLength(2);
  });

  it("13. no secret of the URL or of a header reaches the event", async () => {
    const { auth, until } = reported();
    const server = await world(httpsServer({ ecdhCurve: HYBRID }));
    start(auth);
    const res = await fetch(
      `https://localhost:${server.port}/cb/s3cr3t-path-9f?token=s3cr3t-query-7k`,
      { headers: { authorization: "Bearer s3cr3t-head-2m" } },
    );
    await res.text();
    const [hop] = await until(server.port, 1);
    const json = JSON.stringify(hop);
    for (const secret of ["s3cr3t-path-9f", "s3cr3t-query-7k", "s3cr3t-head-2m", "/", "?"])
      expect(json).not.toContain(secret);
    expect(hop?.host).toBe("localhost");
  });

  it("J15: each key read comes after the handshake, never while the socket connects", async () => {
    const { auth, until } = reported();
    const server = await world(httpsServer({ ecdhCurve: HYBRID }));
    const direct = await world(tlsServer({ ecdhCurve: HYBRID }));
    const reads: { connecting: boolean; secured: boolean }[] = [];
    const real = tls.TLSSocket.prototype.getEphemeralKeyInfo;
    vi.spyOn(tls.TLSSocket.prototype, "getEphemeralKeyInfo").mockImplementation(function (
      this: ClientTlsSocket & { getCipher(): { name?: string } | null | undefined },
    ) {
      reads.push({
        connecting: this.connecting,
        secured: typeof this.getCipher()?.name === "string",
      });
      // The test reads no key data while the socket connects either: it ends the process.
      return this.connecting ? null : real.call(this);
    });
    start(auth);
    await (await fetch(`https://localhost:${server.port}/`)).text();
    await dialed(direct);
    await until(server.port, 1);
    await until(direct.port, 1);
    // Node's own read of each socket (see stubKeyRead) and the read of the report: 2 for each hop.
    expect(reads).toHaveLength(4);
    expect(reads.filter((r) => r.connecting || !r.secured)).toEqual([]);
  });

  it("J16: after its hop, only one close listener of the report stays, until the close; the socket stays open", async () => {
    const { auth, until } = reported();
    const server = await world(tlsServer({ ecdhCurve: HYBRID }));
    const EVENTS = ["lookup", "connect", "secureConnect", "close", "error"];
    const countsOf = async () => {
      const socket = dial(server, { host: "localhost" });
      const ended = closed(socket);
      await next(socket, "secureConnect");
      const counts = EVENTS.map((e) => socket.listenerCount(e));
      const destroyed = socket.destroyed;
      const data = new Promise<string>((resolve) => socket.once("data", (d) => resolve(String(d))));
      const text = await data;
      await ended;
      const afterClose = EVENTS.map((e) => socket.listenerCount(e));
      return { counts, afterClose, destroyed, text };
    };
    const without = await countsOf();
    const stop = start(auth);
    const watched = await countsOf();
    await until(server.port, 1);
    stop();
    // The close listener stays so that a new connect of the socket is new (final review M1).
    const [lookup, connect, secureConnect, close, error] = without.counts;
    expect(watched.counts).toEqual([lookup, connect, secureConnect, (close ?? 0) + 1, error]);
    expect(watched.afterClose).toEqual(without.afterClose);
    expect(watched).toMatchObject({ destroyed: false, text: "ok" });
  });

  it("J16: a hostile message on a channel throws nothing and sends nothing", async () => {
    const { auth, events } = reported();
    const thrown: unknown[] = [];
    const caught = (error: unknown) => void thrown.push(error);
    runner.on("uncaughtException", caught);
    try {
      start(auth);
      const trap = new Proxy(
        {},
        {
          get() {
            throw new Error("trap");
          },
          getPrototypeOf() {
            throw new Error("trap");
          },
        },
      );
      const messages: unknown[] = [
        null,
        undefined,
        7,
        {},
        trap,
        { socket: null },
        { socket: {} },
        { socket: trap },
        { connectParams: trap },
        { connectParams: { protocol: "https:", hostname: trap }, socket: trap },
        { connectParams: null, socket: new net.Socket() },
      ];
      for (const name of CHANNEL_NAMES)
        for (const message of messages) channels.channel(name).publish(message);
      await new Promise((resolve) => setTimeout(resolve, 0));
      await auth.observe.flush();
      expect(thrown).toEqual([]);
      expect(events).toEqual([]);
    } finally {
      runner.off("uncaughtException", caught);
    }
  });
});

/** The connect function of an undici dispatcher (undici `buildConnector`). */
type Connector = (
  options: { hostname: string; port: string | number; protocol: string },
  done: (error: Error | null, socket?: unknown) => void,
) => void;

/**
 * The `Agent` class of the built-in undici, the dispatcher of `fetch`. Node
 * keeps the global dispatcher at `Symbol.for("undici.globalDispatcher.2")`
 * (Node 26.10.0 and 24.21.0, built-in `lib/global.js`, read 2026-12-12).
 */
async function builtInAgent(): Promise<new (options: { connect: Connector }) => object> {
  const key = Symbol.for("undici.globalDispatcher.2");
  const global = globalThis as unknown as Record<symbol, unknown>;
  if (global[key] === undefined) await fetch("data:,").catch(() => undefined);
  const dispatcher = global[key];
  if (typeof dispatcher !== "object" || dispatcher === null)
    throw new Error("no global dispatcher of fetch");
  return dispatcher.constructor as new (options: {
    connect: Connector;
  }) => object;
}

/** A TLS socket that a test writes bytes to. */
type WritableTls = ClientTlsSocket & { write(data: Uint8Array): boolean };

/**
 * The connector of a SOCKS5 proxy over TLS, as undici's `Socks5ProxyAgent`
 * with `proxyTls` does it (built-in undici 8.10.2 `createSocks5Connection`,
 * read 2026-12-12): in the job of the connect of the target, it opens a TLS
 * socket to the proxy, with no undici message of its own. Then the SOCKS5
 * CONNECT, then the TLS of the target over the tunnel: `tls.connect({ socket })`.
 */
function socksTlsConnector(proxyPort: number): Connector {
  return (options, done) => {
    const proxy = tls.connect({
      port: proxyPort,
      host: "127.0.0.1",
      servername: "localhost",
      ca: CA,
    }) as WritableTls;
    proxy.once("error", (error) => done(error as Error));
    proxy.once("secureConnect", () => {
      proxy.write(Uint8Array.of(5, 1, 0));
      proxy.once("data", () => {
        const name = new TextEncoder().encode(options.hostname);
        const port = Number(options.port);
        proxy.write(Uint8Array.of(5, 1, 0, 3, name.length, ...name, port >> 8, port & 255));
        proxy.once("data", () => {
          const target = tls.connect({ socket: proxy, servername: options.hostname, ca: CA });
          target.once("error", (error) => done(error as Error));
          target.once("secureConnect", () => done(null, target));
        });
      });
    });
  };
}

/** The hop events of a test, sorted by port and source, with the fields of contract 2.4. */
const sortedHops = (events: AuthEvent[]) =>
  events
    .filter((e) => e.name === "outbound.key_agreement")
    .map(fieldsOf)
    .sort(
      (a, b) =>
        Number(a?.port) - Number(b?.port) || String(a?.source).localeCompare(String(b?.source)),
    );

describe("proxies, the order of the channels, and the key (J22, M2)", () => {
  it("J22: on this Node, undici:client:connected comes before a microtask that secureConnect or connect queued", async () => {
    const secure = await world(httpsServer({ ecdhCurve: HYBRID }));
    const plain = await world(httpServer());
    const log: string[] = [];
    const onSocket = (message: unknown) => {
      const socket = (message as { socket: ClientSocket & { encrypted?: boolean } }).socket;
      const ready = socket.encrypted === true ? "secureConnect" : "connect";
      socket.once(ready, () => {
        log.push(ready);
        queueMicrotask(() => log.push("microtask"));
      });
    };
    const onConnected = () => void log.push("connected");
    const dc = channels as unknown as {
      subscribe(name: string, f: (m: unknown) => void): void;
      unsubscribe(name: string, f: (m: unknown) => void): void;
    };
    dc.subscribe("net.client.socket", onSocket);
    dc.subscribe("undici:client:connected", onConnected);
    try {
      await (await fetch(`https://localhost:${secure.port}/`)).text();
      await (await fetch(`http://127.0.0.1:${plain.port}/`)).text();
    } finally {
      dc.unsubscribe("net.client.socket", onSocket);
      dc.unsubscribe("undici:client:connected", onConnected);
    }
    expect(log).toEqual([
      "secureConnect",
      "connected",
      "microtask",
      "connect",
      "connected",
      "microtask",
    ]);
  });

  it("J22: a connected message after the judge of a socket gives no second event and keeps the socket's own host", async () => {
    const { auth, until, settled } = reported();
    const server = await world(tlsServer({ ecdhCurve: HYBRID }));
    start(auth);
    // The socket stays open: its handshake is done when the late message comes.
    const socket = dial(server);
    const ended = closed(socket);
    await next(socket, "secureConnect");
    await until(server.port, 1);
    channels.channel("undici:client:connected").publish({
      connectParams: { hostname: "other.example", protocol: "https:", port: String(server.port) },
      socket,
    });
    socket.end();
    await ended;
    expect((await settled(server.port)).map(fieldsOf)).toEqual([
      expect.objectContaining({ host: "localhost", source: "socket", postQuantum: "yes" }),
    ]);
  });

  it("J22: a SOCKS5 proxy over TLS: the proxy hop has its own verdict; the target hop has the verdict of its own handshake, never the proxy's yes", async () => {
    const { auth, events } = reported();
    const target = await world(httpsServer({ ecdhCurve: "X25519" }));
    const proxy = await socksTlsProxy(HYBRID);
    try {
      const Agent = await builtInAgent();
      const dispatcher = new Agent({ connect: socksTlsConnector(proxy.port) });
      start(auth);
      const res = await fetch(`https://localhost:${target.port}/`, {
        dispatcher,
      } as unknown as RequestInit);
      expect(res.status).toBe(200);
      await res.text();
      await (dispatcher as { close(): Promise<void> }).close();
      expect(proxy.tunnels()).toBe(1);
      await drained(auth);
      expect(sortedHops(events)).toEqual(
        [
          // The tunnel of the proxy, a client socket of this thread too: plain, on this machine.
          {
            host: "127.0.0.1",
            port: target.port,
            source: "socket",
            postQuantum: "unknown",
            code: "loopback",
          },
          // The TLS of the target over the tunnel: its own handshake named X25519.
          {
            host: "localhost",
            port: target.port,
            source: "fetch",
            postQuantum: "no",
            tlsVersion: "TLSv1.3",
            group: "X25519",
            code: "post_quantum_off",
          },
          // The TLS socket to the proxy: a hop of its own, with the proxy's name and port.
          {
            host: "localhost",
            port: proxy.port,
            source: "socket",
            postQuantum: "yes",
            tlsVersion: "TLSv1.3",
            group: HYBRID,
          },
        ].sort((a, b) => a.port - b.port || a.source.localeCompare(b.source)),
      );
    } finally {
      await proxy.close();
    }
  });

  it("M2: a socket hop does not hide the first fetch event of the same host and port", async () => {
    const { auth, until } = reported();
    const server = await world(httpsServer({ ecdhCurve: HYBRID }));
    start(auth);
    await dialed(server);
    await until(server.port, 1);
    await (await fetch(`https://localhost:${server.port}/`)).text();
    const hops = await until(server.port, 2);
    expect(hops.map((e) => e.source)).toEqual(["socket", "fetch"]);
  });
});

/**
 * Makes `net.client.socket` publish nothing, as on Node 22.0.0, 22.13.0,
 * 23.4.0, and 24.0.0 for a direct `tls.connect` (CI job `node-versions`,
 * 2026-12-12). An own `publish` of the channel object hides the method of its
 * prototype; the answer puts the method back.
 */
function silenceSocketChannel(): () => void {
  const channel = channels.channel("net.client.socket") as unknown as Record<string, unknown>;
  channel.publish = () => {};
  return () => {
    delete channel.publish;
  };
}

/** The `outbound.report_limited` events of a sink. */
const limits = (events: AuthEvent[]) => events.filter((e) => e.name === "outbound.report_limited");

describe("the start-up notice of a limited report (J26, J28)", () => {
  it("J26: a runtime that publishes client sockets gives no report_limited event", async () => {
    const { auth, events } = reported();
    start(auth);
    await drained(auth);
    expect(limits(events)).toEqual([]);
  });

  it("J26: a runtime with no socket publish gives one tls_sockets_unseen event; a fetch hop still gives its event, a direct TLS socket none", async () => {
    const { auth, events, until, settled } = reported();
    const secure = await world(httpsServer({ ecdhCurve: HYBRID }));
    const direct = await world(tlsServer({ ecdhCurve: HYBRID }));
    const restore = silenceSocketChannel();
    try {
      start(auth);
      // A second call of the same auth answers the same report: no second notice.
      start(auth);
      await (await fetch(`https://localhost:${secure.port}/`)).text();
      await dialed(direct);
      expect((await until(secure.port, 1)).map(fieldsOf)).toEqual([
        expect.objectContaining({ host: "localhost", source: "fetch", postQuantum: "yes" }),
      ]);
      expect(await settled(direct.port)).toEqual([]);
    } finally {
      restore();
    }
    const [notice, ...more] = limits(events);
    expect(more).toEqual([]);
    expect(notice).toMatchObject({
      name: "outbound.report_limited",
      level: "warn",
      code: "tls_sockets_unseen",
      rejected: ["unscoped"],
    });
    // The notice holds no host and no path.
    expect(notice).not.toHaveProperty("host");
    expect(JSON.stringify(notice)).not.toContain("/");
  });

  it("J31: a runtime that publishes for net.connect() only still gives the notice: a plain socket is reported, a tls.connect socket is not seen", async () => {
    const { auth, events, until, settled } = reported();
    const plainServer = await world(httpServer());
    const direct = await world(tlsServer({ ecdhCurve: HYBRID }));
    // Node 22.0.0 to 24.0.0 publish for net.connect() and not for tls.connect (CI run 3 of the
    // job node-versions, 2026-12-13): the stub silences the publish of Socket.prototype.connect
    // and publishes in net.connect() itself.
    const restore = silenceSocketChannel();
    const channel = channels.channel("net.client.socket") as unknown as {
      publish(message: unknown): void;
    };
    const connect = net.connect;
    (net as { connect: typeof net.connect }).connect = (port: number, host: string) => {
      const socket = connect(port, host);
      // Read at the call: a subscribe swaps the prototype of the channel to its active class.
      const publish = Object.getPrototypeOf(channel).publish as (message: unknown) => void;
      publish.call(channel, { socket });
      return socket;
    };
    try {
      start(auth);
      const plain = net.connect(plainServer.port, "127.0.0.1");
      const ended = closed(plain);
      await next(plain, "connect");
      plain.end();
      await ended;
      await dialed(direct);
      expect((await until(plainServer.port, 1)).map(fieldsOf)).toEqual([
        expect.objectContaining({ host: "127.0.0.1", postQuantum: "unknown", code: "loopback" }),
      ]);
      expect(await settled(direct.port)).toEqual([]);
    } finally {
      (net as { connect: typeof net.connect }).connect = connect;
      restore();
    }
    expect(limits(events).map((e) => e.code)).toEqual(["tls_sockets_unseen"]);
  });

  it("J28: the event passes validateEvent with each code, and refuses another code", () => {
    for (const code of ["module_refused", "tls_sockets_unseen"])
      expect(validateEvent("outbound.report_limited", { code })).toEqual({
        fields: { code },
        rejected: [],
      });
    expect(validateEvent("outbound.report_limited", { code: "no_channel", host: "h" })).toEqual({
      fields: {},
      rejected: ["code", "host"],
    });
  });

  it("J26: a probe call that throws another error and publishes nothing: the start goes on, with tls_sockets_unseen", async () => {
    const { auth, events } = reported();
    const socketClass = net.Socket as unknown as {
      prototype: { connect(...a: unknown[]): unknown };
    };
    const spy = vi.spyOn(socketClass.prototype, "connect").mockImplementation(() => {
      throw new RangeError("another runtime");
    });
    expect(() => start(auth)).not.toThrow();
    spy.mockRestore();
    await drained(auth);
    expect(limits(events).map((e) => e.code)).toEqual(["tls_sockets_unseen"]);
  });

  it("J26: a probe call that neither throws nor publishes: the start goes on, and the probe socket is destroyed", async () => {
    const { auth, events } = reported();
    const socketClass = net.Socket as unknown as {
      prototype: { connect(...a: unknown[]): unknown; destroy(): unknown };
    };
    const connect = vi.spyOn(socketClass.prototype, "connect").mockImplementation(function (
      this: unknown,
    ) {
      return this;
    });
    const destroy = vi.spyOn(socketClass.prototype, "destroy");
    expect(() => start(auth)).not.toThrow();
    expect(destroy).toHaveBeenCalledTimes(1);
    connect.mockRestore();
    destroy.mockRestore();
    await drained(auth);
    expect(limits(events).map((e) => e.code)).toEqual(["tls_sockets_unseen"]);
  });

  it("J26: the probe leaves no active resource, no subscriber, and no throw", () => {
    const { auth } = reported();
    const resources = () =>
      (runner as unknown as { getActiveResourcesInfo(): string[] }).getActiveResourcesInfo().sort();
    const before = resources();
    const stop = reportKeyAgreement(auth);
    expect(resources()).toEqual(before);
    stop();
    expect(hasSubscribers()).toEqual(NONE);
  });

  it("M1: another subscriber of net.client.socket gets the probe socket, and then its close", async () => {
    const { auth } = reported();
    const seen: { socket: ClientSocket; closed: boolean }[] = [];
    const other = (message: unknown) => {
      const { socket } = message as { socket: ClientSocket };
      const entry = { socket, closed: false };
      seen.push(entry);
      socket.once("close", () => {
        entry.closed = true;
      });
    };
    const dc = channels as unknown as {
      subscribe(name: string, f: (m: unknown) => void): void;
      unsubscribe(name: string, f: (m: unknown) => void): void;
    };
    dc.subscribe("net.client.socket", other);
    try {
      start(auth);
      // The close of a destroy comes in a later tick.
      await new Promise((resolve) => setTimeout(resolve, 0));
    } finally {
      dc.unsubscribe("net.client.socket", other);
    }
    expect(seen.map((s) => ({ closed: s.closed, connecting: s.socket.connecting }))).toEqual([
      { closed: true, connecting: false },
    ]);
  });

  it("M4: the notice comes one time at each start of a report: two Auths give one each, and a stop and a new start give a second", async () => {
    const first = reported();
    const second = reported();
    const restore = silenceSocketChannel();
    try {
      const stop = reportKeyAgreement(first.auth);
      reportKeyAgreement(second.auth)();
      // The same report again: no notice.
      expect(reportKeyAgreement(first.auth)).toBe(stop);
      stop();
      start(first.auth);
    } finally {
      restore();
    }
    await drained(first.auth);
    await drained(second.auth);
    expect(limits(first.events).map((e) => e.code)).toEqual([
      "tls_sockets_unseen",
      "tls_sockets_unseen",
    ]);
    expect(limits(second.events).map((e) => e.code)).toEqual(["tls_sockets_unseen"]);
  });
});

/** The listener counts of a socket, for the events that the report listens to. */
const listenersOf = (socket: ClientSocket) =>
  ["lookup", "connect", "secureConnect", "close"].map((e) => socket.listenerCount(e));

describe("the final review (M1, M2, M3)", () => {
  it("M1: one socket that connects again after its close gives an event for each connect, and keeps no listener after its close", async () => {
    const { auth, until } = reported();
    const first = await world(httpServer());
    const second = await world(httpServer());
    start(auth);
    const socket = new net.Socket();
    for (const server of [first, second]) {
      const ended = closed(socket);
      socket.connect(server.port, "127.0.0.1");
      await next(socket, "connect");
      socket.end();
      await ended;
    }
    expect((await until(first.port, 1)).map((e) => e.port)).toEqual([first.port]);
    expect((await until(second.port, 1)).map((e) => e.port)).toEqual([second.port]);
    // After its last close, the socket holds no listener of the report (the set of sockets is a WeakSet).
    const twin = new net.Socket();
    expect(listenersOf(socket)).toEqual(listenersOf(twin));
  });

  it("M2: twelve reports add one set of listeners to a socket, print no warning, and each gets each hop one time", async () => {
    const warnings: string[] = [];
    const onWarning = (warning: unknown) => void warnings.push(String((warning as Error).name));
    const proc = runner as unknown as {
      on(event: "warning", f: (w: unknown) => void): void;
      off(event: "warning", f: (w: unknown) => void): void;
    };
    proc.on("warning", onWarning);
    try {
      const secure = await world(httpsServer({ ecdhCurve: HYBRID }));
      const direct = await world(tlsServer({ ecdhCurve: HYBRID }));
      /** The listener counts of a direct TLS socket at its secureConnect. */
      const countsAtHandshake = async () => {
        const socket = dial(direct);
        const ended = closed(socket);
        await next(socket, "secureConnect");
        const counts = listenersOf(socket);
        socket.end();
        await ended;
        return counts;
      };
      const baseline = await countsAtHandshake();
      const reports = Array.from({ length: 12 }, () => reported());
      for (const r of reports) start(r.auth);
      await (await fetch(`https://localhost:${secure.port}/`)).text();
      const counts = await countsAtHandshake();
      for (const r of reports) {
        expect((await r.settled(secure.port)).map((e) => e.source)).toEqual(["fetch"]);
        expect((await r.settled(direct.port)).map((e) => e.source)).toEqual(["socket"]);
      }
      // A process warning comes in a later tick.
      await new Promise((resolve) => setTimeout(resolve, 0));
      expect(warnings).toEqual([]);
      // One close listener of the report, which stays until the close, for twelve reports.
      const [lookup, connect, secureConnect, close] = baseline;
      expect(counts).toEqual([lookup, connect, secureConnect, (close ?? 0) + 1]);
    } finally {
      proc.off("warning", onWarning);
    }
  });

  it("M2: a stopped report gets no event, the others go on, and the last stop removes the subscribers", async () => {
    const server = await world(httpServer());
    const reports = Array.from({ length: 3 }, () => reported());
    const stops = reports.map((r) => reportKeyAgreement(r.auth));
    stops[0]?.();
    await (await fetch(`http://127.0.0.1:${server.port}/`)).text();
    expect((await reports[0]?.settled(server.port))?.length).toBe(0);
    expect((await reports[1]?.settled(server.port))?.length).toBe(1);
    expect((await reports[2]?.settled(server.port))?.length).toBe(1);
    stops[1]?.();
    expect(hasSubscribers()).toEqual(BOTH);
    stops[2]?.();
    expect(hasSubscribers()).toEqual(NONE);
  });

  it("M3: the entry exports the codes of outbound.report_limited, as it exports OFFER_CODES", () => {
    expect((entry as Record<string, unknown>).REPORT_LIMIT_CODES).toBe(REPORT_LIMIT_CODES);
    expect(REPORT_LIMIT_CODES).toEqual(["module_refused", "tls_sockets_unseen"]);
  });
});

/** The subscribe and unsubscribe of `node:diagnostics_channel`, for an app subscriber of a test. */
const appChannels = channels as unknown as {
  subscribe(name: string, f: (m: unknown) => void): void;
  unsubscribe(name: string, f: (m: unknown) => void): void;
};

describe("the final review, round 2 (I1, M2, M3)", () => {
  it("I1: an app subscriber that calls stop ??= reportKeyAgreement(auth) on net.client.socket gives one report, no RangeError, and its stop ends it", async () => {
    const { auth, events, until } = reported();
    const server = await world(httpServer());
    const thrown: unknown[] = [];
    const caught = (error: unknown) => void thrown.push(error);
    runner.on("uncaughtException", caught);
    let stop: (() => void) | undefined;
    let calls = 0;
    const app = () => {
      calls += 1;
      stop ??= reportKeyAgreement(auth);
    };
    appChannels.subscribe("net.client.socket", app);
    const hop = async () => {
      const socket = net.connect(server.port, "127.0.0.1");
      const ended = closed(socket);
      await next(socket, "connect");
      socket.end();
      await ended;
    };
    try {
      // The first hop starts the report inside its own publish: it was open at the call.
      await hop();
      await hop();
      // The two hop sockets and the one probe socket of the one start.
      expect(calls).toBe(3);
      expect((await until(server.port, 1)).length).toBe(1);
      stop?.();
    } finally {
      appChannels.unsubscribe("net.client.socket", app);
      runner.off("uncaughtException", caught);
    }
    expect(thrown).toEqual([]);
    expect(hasSubscribers()).toEqual(NONE);
    // The stop ended the one report: a new hop gives nothing.
    await (await fetch(`http://127.0.0.1:${server.port}/`)).text();
    await drained(auth);
    expect(events.filter((e) => e.name === "outbound.key_agreement").length).toBe(1);
  });

  it("I1: a start for another Auth inside the probe publish joins the start: its own report, its own offer notice one time, and no second probe", async () => {
    const first = reported();
    const second = reported();
    const server = await world(httpServer());
    // The publishes that come during the start call of the first report: the probe sockets.
    let inStart = false;
    let probes = 0;
    let stopSecond: (() => void) | undefined;
    const app = () => {
      if (inStart) probes += 1;
      stopSecond ??= reportKeyAgreement(second.auth);
    };
    const curve = tls.DEFAULT_ECDH_CURVE;
    tls.DEFAULT_ECDH_CURVE = "P-256:X25519";
    appChannels.subscribe("net.client.socket", app);
    try {
      inStart = true;
      start(first.auth);
      inStart = false;
      if (stopSecond) stops.push(stopSecond);
      await (await fetch(`http://127.0.0.1:${server.port}/`)).text();
      expect((await first.until(server.port, 1)).length).toBe(1);
      expect((await second.until(server.port, 1)).length).toBe(1);
    } finally {
      appChannels.unsubscribe("net.client.socket", app);
      tls.DEFAULT_ECDH_CURVE = curve;
    }
    // One probe for the whole start, seen by the app one time.
    expect(probes).toBe(1);
    await drained(first.auth);
    await drained(second.auth);
    const offers = (events: AuthEvent[]) =>
      events.filter((e) => e.name === "outbound.offer_classical").map((e) => e.code);
    expect(offers(first.events)).toEqual(["curve_list"]);
    expect(offers(second.events)).toEqual(["curve_list"]);
  });

  it("I1: a start that joins a probe that saw no publish gets its own tls_sockets_unseen one time", async () => {
    const first = reported();
    const second = reported();
    // The probe publish reaches the app only (as on a runtime that publishes for net.connect() only).
    const channel = channels.channel("net.client.socket") as unknown as Record<string, unknown>;
    let stopSecond: (() => void) | undefined;
    channel.publish = () => {
      stopSecond ??= reportKeyAgreement(second.auth);
    };
    try {
      start(first.auth);
      if (stopSecond) stops.push(stopSecond);
    } finally {
      delete channel.publish;
    }
    await drained(first.auth);
    await drained(second.auth);
    expect(limits(first.events).map((e) => e.code)).toEqual(["tls_sockets_unseen"]);
    expect(limits(second.events).map((e) => e.code)).toEqual(["tls_sockets_unseen"]);
  });

  it("I1: a publish that throws into connect (another runtime) does not break the start", async () => {
    const { auth, events } = reported();
    const channel = channels.channel("net.client.socket") as unknown as Record<string, unknown>;
    channel.publish = () => {
      throw new Error("a subscriber of another runtime threw");
    };
    try {
      expect(() => start(auth)).not.toThrow();
    } finally {
      delete channel.publish;
    }
    await drained(auth);
    expect(limits(events).map((e) => e.code)).toEqual(["tls_sockets_unseen"]);
  });

  it("M2: a socket destroyed at its connect and connected again in the same tick gives an event for each connect", async () => {
    const { auth, until } = reported();
    const first = await world(httpServer());
    const second = await world(httpServer());
    start(auth);
    const socket = new net.Socket();
    socket.connect(first.port, "127.0.0.1");
    await next(socket, "connect");
    socket.destroy();
    socket.connect(second.port, "127.0.0.1");
    await next(socket, "connect");
    // After a destroy and a new connect, end() sends no FIN (Node 26.10.0 and 24.21.0): destroy it.
    const ended = closed(socket);
    socket.destroy();
    await ended;
    expect((await until(first.port, 1)).map((e) => e.port)).toEqual([first.port]);
    expect((await until(second.port, 1)).map((e) => e.port)).toEqual([second.port]);
  });

  it("M3: each report has its own table: a report that starts later gets a key that an earlier report knows, and each report sends a key one time", async () => {
    const first = reported();
    const second = reported();
    const server = await world(httpServer());
    start(first.auth);
    await (await fetch(`http://127.0.0.1:${server.port}/`)).text();
    expect((await first.until(server.port, 1)).length).toBe(1);
    start(second.auth);
    // The same key again: the first report knows it, the second does not.
    await (await fetch(`http://127.0.0.1:${server.port}/`)).text();
    expect((await second.until(server.port, 1)).length).toBe(1);
    await (await fetch(`http://127.0.0.1:${server.port}/`)).text();
    expect((await first.settled(server.port)).length).toBe(1);
    expect((await second.settled(server.port)).length).toBe(1);
  });
});

describe("the entry (rows 8, 9, 15)", () => {
  it("J23: with no process.getBuiltinModule (Node 22.0 to 22.2), the call answers at once and the report starts when its import ends", async () => {
    const proc = runner as unknown as { getBuiltinModule?: unknown };
    const real = proc.getBuiltinModule;
    expect(typeof real).toBe("function");
    vi.resetModules();
    proc.getBuiltinModule = undefined;
    let fresh: {
      entry: typeof import("../src/transport-report.js");
      core: typeof import("../src/create-auth.js");
    };
    try {
      fresh = {
        entry: await import("../src/transport-report.js"),
        core: await import("../src/create-auth.js"),
      };
    } finally {
      proc.getBuiltinModule = real;
    }
    const events: AuthEvent[] = [];
    const auth = fresh.core.createAuth({
      ...base(),
      observe: { sink: { write: (batch) => void events.push(...batch) } },
    });
    /** Yields one macrotask at a time, at most 100, until the report holds its channels. */
    const subscribed = async () => {
      for (let k = 0; k < 100 && !hasSubscribers()[0]; k++)
        await new Promise((resolve) => setTimeout(resolve, 0));
      return hasSubscribers();
    };
    // A stop before the import ends: the report never starts.
    const early = fresh.entry.reportKeyAgreement(auth);
    expect(hasSubscribers()).toEqual(NONE);
    early();
    const later = fresh.entry.reportKeyAgreement(auth);
    expect(later).not.toBe(early);
    expect(hasSubscribers()).toEqual(NONE);
    expect(await subscribed()).toEqual(BOTH);
    const server = await world(httpsServer({ ecdhCurve: HYBRID }));
    await (await fetch(`https://localhost:${server.port}/`)).text();
    await drained(auth);
    expect(sortedHops(events)).toEqual([
      expect.objectContaining({ port: server.port, source: "fetch", postQuantum: "yes" }),
    ]);
    later();
    expect(hasSubscribers()).toEqual(NONE);
  });

  it("8. the stop function unsubscribes each channel, and a new report reports the hop again", async () => {
    const { auth, until, settled } = reported();
    const server = await world(httpsServer({ ecdhCurve: HYBRID }));
    expect(hasSubscribers()).toEqual(NONE);
    const stop = reportKeyAgreement(auth);
    expect(hasSubscribers()).toEqual(BOTH);
    await (await fetch(`https://localhost:${server.port}/`)).text();
    await until(server.port, 1);
    stop();
    expect(() => stop()).not.toThrow();
    expect(hasSubscribers()).toEqual(NONE);
    await (await fetch(`https://localhost:${server.port}/`)).text();
    expect(await settled(server.port)).toHaveLength(1);
    // A new report has an empty table: the same hop is new to it.
    start(auth);
    await (await fetch(`https://localhost:${server.port}/`)).text();
    expect(await until(server.port, 2)).toHaveLength(2);
  });

  it("9. the guards throw their texts, in order, and subscribe nothing", () => {
    const { auth } = reported();
    const silent = createAuth(base());
    const guarded = (input: unknown, text: string) => {
      expect(() => reportKeyAgreement(input as typeof auth)).toThrow(new TypeError(text));
      expect(hasSubscribers()).toEqual(NONE);
    };
    guarded({}, TEXTS.auth);
    guarded(null, TEXTS.auth);
    guarded(silent, TEXTS.sink);
    vi.stubGlobal("navigator", { userAgent: "Cloudflare-Workers" });
    guarded(auth, TEXTS.runtime);
    // The runtime guard comes before the sink guard.
    guarded(silent, TEXTS.runtime);
    vi.unstubAllGlobals();
    for (const [mark, value] of [
      ["bun", "1.4.3"],
      ["deno", "2.6.0"],
      ["node", undefined],
    ] as const) {
      const before = Object.getOwnPropertyDescriptor(runner.versions, mark);
      Object.defineProperty(runner.versions, mark, { value, configurable: true });
      try {
        guarded(auth, TEXTS.runtime);
      } finally {
        if (before) Object.defineProperty(runner.versions, mark, before);
        else delete runner.versions[mark];
      }
    }
  });

  it("9. a second call with one auth answers the same function, and a hop still gives one event", async () => {
    const { auth, until, settled } = reported();
    const server = await world(httpsServer({ ecdhCurve: HYBRID }));
    const stop = start(auth);
    expect(reportKeyAgreement(auth)).toBe(stop);
    await (await fetch(`https://localhost:${server.port}/`)).text();
    await until(server.port, 1);
    expect(await settled(server.port)).toHaveLength(1);
    stop();
    // After the stop, a call starts a new report with a new function.
    const again = start(auth);
    expect(again).not.toBe(stop);
  });

  it("15. the offer: curve_list for a list with no group, none for auto, runtime_no_ml_kem when the group is refused", async () => {
    const { auth, events } = reported();
    const offers = async () => {
      await drained(auth);
      return events.filter((e) => e.name === "outbound.offer_classical").map((e) => e.code);
    };
    const curve = tls.DEFAULT_ECDH_CURVE;
    try {
      tls.DEFAULT_ECDH_CURVE = "P-256:X25519";
      reportKeyAgreement(auth)();
      expect(await offers()).toEqual(["curve_list"]);
      // The compare of the group ignores ASCII case (J12).
      tls.DEFAULT_ECDH_CURVE = "P-256:x25519mlkem768";
      reportKeyAgreement(auth)();
      tls.DEFAULT_ECDH_CURVE = "auto";
      reportKeyAgreement(auth)();
      expect(await offers()).toEqual(["curve_list"]);
      vi.spyOn(tls, "createSecureContext").mockImplementation(() => {
        throw new Error("unknown group");
      });
      reportKeyAgreement(auth)();
      expect(await offers()).toEqual(["curve_list", "runtime_no_ml_kem"]);
    } finally {
      tls.DEFAULT_ECDH_CURVE = curve;
    }
    const [offer] = events.filter((e) => e.name === "outbound.offer_classical");
    expect(offer).toMatchObject({ level: "warn", rejected: ["unscoped"] });
  });
});

/**
 * The child of J15: the build of core in a new Node process. A key read on a
 * socket that still connects ends the process with SIGSEGV (exit 139) on Node
 * 26.10.0 and 24.21.0 (measure.md N1), and a `try` cannot catch it. So the
 * proof runs in a child: the vitest worker must not be the thing that dies.
 * The child imports dist, so the first test fails when a source file is newer
 * than its build. A turbo run of `test` builds first.
 */
describe("children of the build: J15, J22 proxies, J23 require, J24 threads, M1", () => {
  interface ChildCalls {
    execFile(
      file: string,
      args: string[],
      options: { env: Record<string, string | undefined>; maxBuffer: number },
      done: (
        error: (Error & { code?: number | null; signal?: string | null }) | null,
        stdout: string,
        stderr: string,
      ) => void,
    ): void;
    readdirSync(
      dir: string,
      options: { withFileTypes: true },
    ): { name: string; isDirectory(): boolean }[];
    statSync(path: string): { mtimeMs: number };
    readFileSync(path: string, encoding: "utf8"): string;
  }
  const CHILD_PROCESS_MODULE = "node:child_process";
  const FS_MODULE = "node:fs";
  const calls = async (): Promise<ChildCalls> => ({
    ...(await import(/* @vite-ignore */ CHILD_PROCESS_MODULE)),
    ...(await import(/* @vite-ignore */ FS_MODULE)),
  });
  const pathOf = (relative: string) =>
    decodeURIComponent(new URL(relative, import.meta.url).pathname);
  const SRC = pathOf("../src/");
  const DIST = pathOf("../dist/");

  it("reads the build of core that is newer than each source file", async () => {
    const fs = await calls();
    const files: { file: string; mtime: number }[] = [];
    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const path = `${dir}${entry.name}`;
        if (entry.isDirectory()) walk(`${path}/`);
        else if (entry.name.endsWith(".ts"))
          files.push({ file: path, mtime: fs.statSync(path).mtimeMs });
      }
    };
    walk(SRC);
    expect(files.length).toBeGreaterThan(100);
    const stale = files.filter(({ file, mtime }) => {
      const built = `${DIST}${file.slice(SRC.length).replace(/\.ts$/, ".js")}`;
      try {
        return fs.statSync(built).mtimeMs < mtime;
      } catch {
        return true;
      }
    });
    expect(stale.map((s) => s.file.slice(SRC.length))).toEqual([]);
  });

  /** Runs one fixture in a new Node process: its exit, its signal, its first JSON line, and its stderr. */
  const child = async (file: string, env: Record<string, string> = {}, args: string[] = []) => {
    const { execFile } = await calls();
    return new Promise<{
      code: number | null;
      signal: string | null;
      line: string | undefined;
      stderr: string;
    }>((resolve) =>
      execFile(
        runner.execPath,
        [pathOf(file), ...args],
        {
          env: {
            ...runner.env,
            NODE_EXTRA_CA_CERTS: pathOf("../../cli/test/fixtures/tls/ca.crt"),
            ...env,
          },
          maxBuffer: 1 << 20,
        },
        (error, stdout, stderr) =>
          resolve({
            code: error ? (error.code ?? null) : 0,
            signal: error ? (error.signal ?? null) : null,
            line: stdout.split("\n").find((l) => l.startsWith("{")),
            stderr: stderr.slice(0, 400),
          }),
      ),
    );
  };

  it("J23: require() loads each export of core from CommonJS", async () => {
    const { code, line } = await child("./fixtures/require-entries.cjs");
    expect(code).toBe(0);
    const loaded = JSON.parse(line ?? "{}") as Record<string, string>;
    const { exports } = JSON.parse(
      (await calls()).readFileSync(pathOf("../package.json"), "utf8"),
    ) as { exports: Record<string, unknown> };
    expect(Object.keys(loaded)).toEqual(Object.keys(exports));
    expect(Object.keys(loaded)).toContain("./transport-report");
    expect(Object.entries(loaded).filter(([, result]) => result !== "ok")).toEqual([]);
  });

  it("M1: the flush of the report does not hold the process: with a sink that never settles, the child ends before the flush timeout", async () => {
    const { code, signal, line } = await child("./fixtures/transport-report-unref-child.mjs");
    expect({ code, signal }).toEqual({ code: 0, signal: null });
    // A held process waits 10 s for the timeout of the flush, and then counts it as a drop.
    expect(JSON.parse(line ?? "null")).toEqual({
      writes: 1,
      dropped: { buffer_full: 0, sink_timeout: 0, sink_threw: 0 },
    });
  }, 60_000);

  it("J26: a child with no socket publish gives one tls_sockets_unseen notice and still its fetch hop; with the publish, no notice", async () => {
    const run = async (mode: string) => {
      const { code, signal, line, stderr } = await child(
        "./fixtures/transport-report-silent-child.mjs",
        {},
        [mode],
      );
      expect({ code, signal, stderr }).toEqual({ code: 0, signal: null, stderr: "" });
      return JSON.parse(line ?? "null");
    };
    expect(await run("silent")).toEqual({
      notices: [{ level: "warn", code: "tls_sockets_unseen" }],
      fetch: [{ source: "fetch", postQuantum: "yes" }],
      direct: [],
    });
    expect(await run("published")).toEqual({
      notices: [],
      fetch: [{ source: "fetch", postQuantum: "yes" }],
      direct: [{ source: "socket", postQuantum: "yes" }],
    });
  }, 60_000);

  it("J28: a failed import of a built-in module (Node 22.0 to 22.2) gives one module_refused notice, and a later call throws the runtime text", async () => {
    const { code, signal, line } = await child("./fixtures/transport-report-refused-child.mjs");
    expect({ code, signal }).toEqual({ code: 0, signal: null });
    expect(JSON.parse(line ?? "null")).toEqual({
      first: "function",
      events: [
        {
          name: "outbound.report_limited",
          level: "warn",
          code: "module_refused",
          rejected: ["unscoped"],
        },
      ],
      later: `TypeError: ${TEXTS.runtime}`,
      subscribed: [false, false],
    });
  }, 60_000);

  it("R-M2: a normal flush at the end of a script waits for the background write of the report", async () => {
    const { code, signal, line } = await child("./fixtures/transport-report-exit-child.mjs");
    expect({ code, signal }).toEqual({ code: 0, signal: null });
    // A flush that does not wait lets the process end with the write cut: settled 0.
    // A wait whose timer is not cleared leaves 1 timer and holds the process for flushTimeoutMs.
    expect(JSON.parse(line ?? "null")).toEqual({ started: 1, settled: 1, timersAfterFlush: 0 });
  }, 60_000);

  it("J22: a fetch through the SOCKS5 proxy of the environment: one plain hop to the proxy, one fetch hop with the target's own verdict", async () => {
    const target = await world(httpsServer({ ecdhCurve: "X25519" }));
    const proxy = await socksProxy();
    try {
      const run = await child(
        "./fixtures/transport-report-proxy-child.mjs",
        { NODE_USE_ENV_PROXY: "1", HTTPS_PROXY: `socks5://127.0.0.1:${proxy.port}`, NO_PROXY: "" },
        [String(target.port)],
      );
      expect({ code: run.code, signal: run.signal }).toEqual({ code: 0, signal: null });
      expect(proxy.tunnels()).toBe(1);
      const { status, hops } = JSON.parse(run.line ?? "null") as {
        status: number;
        hops: AuthEvent[];
      };
      expect(status).toBe(200);
      expect(
        sortedHops(hops.map((h) => ({ ...h, name: "outbound.key_agreement" }) as AuthEvent)),
      ).toEqual(
        [
          {
            host: "127.0.0.1",
            port: proxy.port,
            source: "socket",
            postQuantum: "unknown",
            code: "loopback",
          },
          {
            host: "localhost",
            port: target.port,
            source: "fetch",
            postQuantum: "no",
            tlsVersion: "TLSv1.3",
            group: "X25519",
            code: "post_quantum_off",
          },
        ].sort((a, b) => a.port - b.port),
      );
    } finally {
      await proxy.close();
    }
  }, 60_000);

  it("J22: a fetch through the http proxy of the environment: one fetch hop to the proxy, one fetch hop with the target's own verdict", async () => {
    const target = await world(httpsServer({ ecdhCurve: "X25519" }));
    const proxy = await connectProxy();
    try {
      const run = await child(
        "./fixtures/transport-report-proxy-child.mjs",
        { NODE_USE_ENV_PROXY: "1", HTTPS_PROXY: `http://127.0.0.1:${proxy.port}`, NO_PROXY: "" },
        [String(target.port)],
      );
      expect({ code: run.code, signal: run.signal, stderr: run.stderr }).toEqual({
        code: 0,
        signal: null,
        stderr: "",
      });
      expect(proxy.tunnels()).toBe(1);
      const { status, hops } = JSON.parse(run.line ?? "null") as {
        status: number;
        hops: AuthEvent[];
      };
      expect(status).toBe(200);
      expect(
        sortedHops(hops.map((h) => ({ ...h, name: "outbound.key_agreement" }) as AuthEvent)),
      ).toEqual(
        [
          // The CONNECT socket: undici's own client to the proxy, so undici names it, with the proxy's host.
          {
            host: "127.0.0.1",
            port: proxy.port,
            source: "fetch",
            postQuantum: "no",
            code: "loopback",
          },
          {
            host: "localhost",
            port: target.port,
            source: "fetch",
            postQuantum: "no",
            tlsVersion: "TLSv1.3",
            group: "X25519",
            code: "post_quantum_off",
          },
        ].sort((a, b) => a.port - b.port),
      );
    } finally {
      await proxy.close();
    }
  }, 60_000);

  it("J24: a fetch in a worker_threads Worker gives no event in the main thread, and its own event when the Worker calls the entry", async () => {
    interface Threads {
      Worker: new (
        file: URL,
        options: { workerData: unknown },
      ) => {
        once(event: "message" | "error", listener: (value: unknown) => void): void;
      };
    }
    const THREADS_MODULE = "node:worker_threads";
    const { Worker }: Threads = await import(/* @vite-ignore */ THREADS_MODULE);
    const { auth, settled } = reported();
    const server = await world(httpServer());
    start(auth);
    const inWorker = (report: boolean) =>
      new Promise<unknown>((resolve, reject) => {
        const worker = new Worker(
          new URL("./fixtures/transport-report-worker.mjs", import.meta.url),
          {
            workerData: { port: server.port, report },
          },
        );
        worker.once("message", resolve);
        worker.once("error", reject);
      });
    expect(await inWorker(false)).toEqual([]);
    expect(await inWorker(true)).toEqual([
      {
        host: "127.0.0.1",
        port: server.port,
        source: "fetch",
        postQuantum: "no",
        code: "loopback",
      },
    ]);
    // The report of the main thread sees neither hop: a channel belongs to its thread.
    expect(await settled(server.port)).toEqual([]);
  }, 60_000);

  it("the report of a child process reads no socket that connects: exit 0 and three yes events", async () => {
    const { code, signal, line, stderr } = await child("./fixtures/transport-report-child.mjs");
    expect({ code, signal, stderr }).toEqual({ code: 0, signal: null, stderr: "" });
    expect(JSON.parse(line ?? "null")).toEqual({
      hops: [
        { shape: "fetch", host: "localhost", source: "fetch", postQuantum: "yes", group: HYBRID },
        { shape: "socket", host: "localhost", source: "socket", postQuantum: "yes", group: HYBRID },
        { shape: "early", host: "localhost", source: "fetch", postQuantum: "yes", group: HYBRID },
      ],
    });
  }, 60_000);
});
