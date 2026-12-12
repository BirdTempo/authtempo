import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import type { AuthConfig } from "../src/config.js";
import { createAuth } from "../src/create-auth.js";
import type { AuthEvent } from "../src/observe/port.js";
import { createMemoryAdapter } from "../src/storage/memory.js";
import { reportKeyAgreement } from "../src/transport-report.js";
import { APP_ORIGIN, BASE_URL } from "./helpers.js";
import {
  CA,
  CHANNEL_NAMES,
  type ClientSocket,
  type ClientTlsSocket,
  channels,
  closed,
  httpServer,
  httpsServer,
  net,
  next,
  pipeServer,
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

const hasSubscribers = () => CHANNEL_NAMES.map((name) => channels.channel(name).hasSubscribers);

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
  expect(hasSubscribers()).toEqual([false, false, false]);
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

  it("J16: no listener of the report stays on a socket after its hop, and the socket stays open", async () => {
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
      return { counts, destroyed, text };
    };
    const without = await countsOf();
    const stop = start(auth);
    const watched = await countsOf();
    await until(server.port, 1);
    stop();
    expect(watched).toEqual(without);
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

describe("the entry (rows 8, 9, 15)", () => {
  it("8. the stop function unsubscribes each channel, and a new report reports the hop again", async () => {
    const { auth, until, settled } = reported();
    const server = await world(httpsServer({ ecdhCurve: HYBRID }));
    expect(hasSubscribers()).toEqual([false, false, false]);
    const stop = reportKeyAgreement(auth);
    expect(hasSubscribers()).toEqual([true, true, true]);
    await (await fetch(`https://localhost:${server.port}/`)).text();
    await until(server.port, 1);
    stop();
    expect(() => stop()).not.toThrow();
    expect(hasSubscribers()).toEqual([false, false, false]);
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
      expect(hasSubscribers()).toEqual([false, false, false]);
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
describe("J15 in a child process", () => {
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

  it("the report of a child process reads no socket that connects: exit 0 and three yes events", async () => {
    const { execFile } = await calls();
    const { code, signal, line, stderr } = await new Promise<{
      code: number | null;
      signal: string | null;
      line: string | undefined;
      stderr: string;
    }>((resolve) =>
      execFile(
        runner.execPath,
        [pathOf("./fixtures/transport-report-child.mjs")],
        {
          env: { ...runner.env, NODE_EXTRA_CA_CERTS: pathOf("../../cli/test/fixtures/tls/ca.crt") },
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
