/**
 * The local servers of the hop report tests (plan q2 Task 3). Each server
 * listens on 127.0.0.1 only, with the key, the leaf certificates, and the CA
 * of `packages/cli/test/fixtures/tls`, read by path. No test sends a packet to
 * another machine.
 *
 * Core's typecheck has no Node types, because core runs on Workers; vitest
 * runs in Node. So each Node module loads by a specifier in a constant, with
 * a local interface of the members that a test uses (as access.test.ts does).
 */

/** The members of a client socket that a test reads or calls. */
export interface ClientSocket {
  readonly connecting: boolean;
  readonly destroyed: boolean;
  readonly remoteAddress?: string;
  on(event: string, listener: (...args: unknown[]) => void): ClientSocket;
  once(event: string, listener: (...args: unknown[]) => void): ClientSocket;
  listenerCount(event: string): number;
  write(text: string): boolean;
  resume(): void;
  end(): void;
  destroy(): void;
}

/** A TLS client socket: the reads that the report also makes. */
export interface ClientTlsSocket extends ClientSocket {
  getProtocol(): string | null;
  getEphemeralKeyInfo(): unknown;
}

interface Listening {
  listen(port: number, host: string, done: () => void): void;
  address(): { port: number } | string | null;
  close(done?: (error?: Error) => void): void;
  on(event: string, listener: (...args: unknown[]) => void): void;
}

interface HttpServer extends Listening {
  closeAllConnections(): void;
}

interface ServerSocket {
  end(text?: string): void;
  destroy(): void;
  on(event: string, listener: (...args: unknown[]) => void): void;
}

interface Answer {
  writeHead(status: number, headers: Record<string, string>): void;
  end(text: string): void;
}

interface TlsServerOptions {
  key: string;
  cert: string;
  ecdhCurve?: string;
  maxVersion?: string;
  /** Off: the server gives no ticket, so no client can resume a session. */
  ticketKeys?: unknown;
}

export interface NodeTls {
  connect(options: Record<string, unknown>): ClientTlsSocket;
  createServer(options: TlsServerOptions, onSecure: (socket: ServerSocket) => void): Listening;
  setDefaultCACertificates(certs: string[]): void;
  getCACertificates(kind: "default"): string[];
  DEFAULT_ECDH_CURVE: string;
  createSecureContext(options: Record<string, unknown>): unknown;
  TLSSocket: { prototype: { getEphemeralKeyInfo(): unknown } };
}

export interface NodeNet {
  Socket: new () => ClientSocket & {
    connect(port: number, host: string): ClientSocket;
    connect(options: { path: string }): ClientSocket;
  };
  connect(port: number, host: string): ClientSocket;
  createServer(onConnection: (socket: ServerSocket) => void): Listening;
}

export interface NodeChannels {
  channel(name: string): { readonly hasSubscribers: boolean; publish(message: unknown): void };
}

interface NodeHttps {
  createServer(
    options: TlsServerOptions,
    onRequest: (request: unknown, answer: Answer) => void,
  ): HttpServer;
}

interface NodeHttp {
  createServer(onRequest: (request: unknown, answer: Answer) => void): HttpServer;
}

interface NodeFs {
  readFileSync(file: URL, encoding: "utf8"): string;
  mkdirSync(dir: URL, options: { recursive: true }): void;
  rmSync(file: URL, options: { force: true }): void;
}

/** The default export of a built-in module is its CommonJS object: a test can change a member there. */
const load = async <T>(specifier: string): Promise<T> =>
  ((await import(/* @vite-ignore */ specifier)) as { default: T }).default;

const TLS_MODULE = "node:tls";
const NET_MODULE = "node:net";
const CHANNELS_MODULE = "node:diagnostics_channel";
const HTTPS_MODULE = "node:https";
const HTTP_MODULE = "node:http";
const FS_MODULE = "node:fs";

export const tls = await load<NodeTls>(TLS_MODULE);
export const net = await load<NodeNet>(NET_MODULE);
export const channels = await load<NodeChannels>(CHANNELS_MODULE);
const https = await load<NodeHttps>(HTTPS_MODULE);
const http = await load<NodeHttp>(HTTP_MODULE);
const fs = await load<NodeFs>(FS_MODULE);

const FIXTURES = new URL("../../../cli/test/fixtures/tls/", import.meta.url);
const fixture = (name: string) => fs.readFileSync(new URL(name, FIXTURES), "utf8");

/** The CA of the fixtures, and the one key of both leaves. */
export const CA = fixture("ca.crt");
const KEY = fixture("leaf.key");
/** The leaf for the name `localhost`, and the leaf for the address 127.0.0.1. */
const LEAF = { localhost: fixture("leaf-localhost.crt"), ip: fixture("leaf-ip.crt") };

/** The two channels of the report, by name (ruling J22 withdrew `undici:client:beforeConnect`). */
export const CHANNEL_NAMES = ["net.client.socket", "undici:client:connected"] as const;
/** A channel that the report must not hold (ruling J22). */
export const NOT_A_CHANNEL = "undici:client:beforeConnect";

const DEFAULT_CAS = tls.getCACertificates("default");

/**
 * Adds the fixture CA to the default CA list of this process. Node 26.10.0
 * and 24.21.0 (2026-12-12, probe of Task 3) then trust it for `fetch` too.
 * `untrustCa` puts the default list back.
 */
export function trustCa(): void {
  tls.setDefaultCACertificates([...DEFAULT_CAS, CA]);
}
export function untrustCa(): void {
  tls.setDefaultCACertificates(DEFAULT_CAS);
}

export interface World {
  readonly port: number;
  /** The TCP connections that the server got. */
  readonly connections: () => number;
  /** Calls `listener` at each TCP accept, before the TLS handshake of that connection. */
  onConnection(listener: () => void): void;
  close(): Promise<void>;
}

async function listen(server: Listening, port: number): Promise<number> {
  await new Promise<void>((resolve) => server.listen(port, "127.0.0.1", resolve));
  const address = server.address();
  if (typeof address !== "object" || address === null) throw new Error("the server has no port");
  return address.port;
}

function counted(server: Listening): () => number {
  let connections = 0;
  server.on("connection", () => {
    connections += 1;
  });
  return () => connections;
}

export interface HttpsOptions {
  ecdhCurve?: string;
  maxVersion?: string;
  /** The leaf of the server: for `localhost` (the default) or for 127.0.0.1. */
  leaf?: "localhost" | "ip";
  /** The port to listen on again, for a server that starts again. */
  port?: number;
}

/**
 * An https server that answers each request 200 with `connection: close`,
 * so each request of a test opens a new connection.
 */
export async function httpsServer(options: HttpsOptions = {}): Promise<World> {
  const server = https.createServer(
    {
      key: KEY,
      cert: LEAF[options.leaf ?? "localhost"],
      ...(options.ecdhCurve === undefined ? {} : { ecdhCurve: options.ecdhCurve }),
      ...(options.maxVersion === undefined ? {} : { maxVersion: options.maxVersion }),
    },
    (_request, answer) => {
      answer.writeHead(200, { "content-type": "text/plain", connection: "close" });
      answer.end("ok");
    },
  );
  const connections = counted(server);
  const port = await listen(server, options.port ?? 0);
  return {
    port,
    connections,
    onConnection: (listener) => server.on("connection", () => listener()),
    close: () =>
      new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}

/** A plain http server that answers each request 200. */
export async function httpServer(): Promise<World> {
  const server = http.createServer((_request, answer) => {
    answer.writeHead(200, { "content-type": "text/plain", connection: "close" });
    answer.end("ok");
  });
  const connections = counted(server);
  const port = await listen(server, 0);
  return {
    port,
    connections,
    onConnection: (listener) => server.on("connection", () => listener()),
    close: () =>
      new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}

/**
 * A TLS server with no http: it answers each connection with `ok` and ends
 * it. A database driver speaks to such a server: it connects a plain
 * socket, then wraps it with `tls.connect({ socket })`.
 */
export async function tlsServer(options: HttpsOptions = {}): Promise<World> {
  const sockets = new Set<ServerSocket>();
  const server = tls.createServer(
    {
      key: KEY,
      cert: LEAF[options.leaf ?? "localhost"],
      ...(options.ecdhCurve === undefined ? {} : { ecdhCurve: options.ecdhCurve }),
    },
    (socket) => {
      sockets.add(socket);
      socket.on("error", () => {});
      socket.end("ok");
    },
  );
  const connections = counted(server);
  const port = await listen(server, options.port ?? 0);
  return {
    port,
    connections,
    onConnection: (listener) => server.on("connection", () => listener()),
    close: () =>
      new Promise((resolve) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => resolve());
      }),
  };
}

interface ProxySocket extends ServerSocket {
  once(event: string, listener: (data: Uint8Array) => void): void;
  write(data: Uint8Array | string): void;
  pipe(to: unknown): void;
}

/** A local proxy on 127.0.0.1, and the count of the tunnels that it opened. */
export interface Proxy {
  readonly port: number;
  readonly tunnels: () => number;
  close(): Promise<void>;
}

/** Opens the tunnel of a proxy to 127.0.0.1:`port`, then pipes both ways. */
function tunnel(client: ProxySocket, port: number, reply: Uint8Array | string): ProxySocket {
  const up = net.connect(port, "127.0.0.1") as unknown as ProxySocket;
  up.on("connect", () => {
    client.write(reply);
    client.pipe(up);
    up.pipe(client);
  });
  up.on("error", () => client.destroy());
  client.on("error", () => up.destroy());
  return up;
}

/** The SOCKS5 server of a proxy: no auth, CONNECT only, each target on 127.0.0.1 (RFC 1928). */
function socksSession(client: ProxySocket, opened: (up: ProxySocket) => void): void {
  client.once("data", () => {
    client.write(Uint8Array.of(5, 0));
    client.once("data", (request) => {
      // VER CMD RSV ATYP, then the address: 1 = IPv4 (4 bytes), 3 = a name (1 length byte), 4 = IPv6 (16 bytes).
      const at = request[3] === 1 ? 8 : request[3] === 3 ? 5 + (request[4] ?? 0) : 20;
      const port = ((request[at] ?? 0) << 8) | (request[at + 1] ?? 0);
      opened(tunnel(client, port, Uint8Array.of(5, 0, 0, 1, 0, 0, 0, 0, 0, 0)));
    });
  });
}

/** The proxy record: its port, its tunnels, and a close that ends each socket that it holds. */
async function proxyOf(server: Listening & { closeAllConnections?: () => void }) {
  const sockets = new Set<ProxySocket>();
  let tunnels = 0;
  const port = await listen(server, 0);
  const proxy: Proxy = {
    port,
    tunnels: () => tunnels,
    close: () =>
      new Promise((resolve) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => resolve());
        server.closeAllConnections?.();
      }),
  };
  const hold = (client: ProxySocket) => sockets.add(client);
  const opened = (up: ProxySocket) => {
    tunnels += 1;
    sockets.add(up);
  };
  return { proxy, hold, opened };
}

/** A SOCKS5 proxy on a plain socket. */
export async function socksProxy(): Promise<Proxy> {
  let session = (_c: ProxySocket) => {};
  const server = net.createServer((c) => session(c as ProxySocket));
  const { proxy, hold, opened } = await proxyOf(server);
  session = (c) => {
    hold(c);
    socksSession(c, opened);
  };
  return proxy;
}

/** A SOCKS5 proxy over TLS, with the leaf for `localhost` and the curve that the test names. */
export async function socksTlsProxy(ecdhCurve: string): Promise<Proxy> {
  let session = (_c: ProxySocket) => {};
  const server = tls.createServer({ key: KEY, cert: LEAF.localhost, ecdhCurve }, (c) =>
    session(c as ProxySocket),
  );
  const { proxy, hold, opened } = await proxyOf(server);
  session = (c) => {
    hold(c);
    socksSession(c, opened);
  };
  return proxy;
}

/** An http proxy that answers CONNECT only. */
export async function connectProxy(): Promise<Proxy> {
  const server = http.createServer((_request, answer) => answer.end(""));
  const { proxy, hold, opened } = await proxyOf(server);
  server.on("connect", (...args) => {
    const [request, client] = args as [{ url: string }, ProxySocket];
    hold(client);
    const port = Number(request.url.split(":").pop());
    opened(tunnel(client, port, "HTTP/1.1 200 Connection Established\r\n\r\n"));
  });
  return proxy;
}

/** A server on a Unix socket path: a pipe, with no host and no port. */
export async function pipeServer(): Promise<{ path: string; close(): Promise<void> }> {
  const dir = new URL("../../node_modules/.cache/transport-report/", import.meta.url);
  fs.mkdirSync(dir, { recursive: true });
  const file = new URL("pipe.sock", dir);
  fs.rmSync(file, { force: true });
  const server = net.createServer((socket) => socket.end("ok"));
  const path = decodeURIComponent(file.pathname);
  await new Promise<void>((resolve) =>
    (server as unknown as { listen(path: string, done: () => void): void }).listen(path, resolve),
  );
  return { path, close: () => new Promise((resolve) => server.close(() => resolve())) };
}

/** Resolves at the first `event` of `socket`, with its arguments. */
export function next(socket: ClientSocket, event: string): Promise<unknown[]> {
  return new Promise((resolve) => socket.once(event, (...args) => resolve(args)));
}

/**
 * Resolves when `socket` closes. A client socket of a test ends after the
 * server's `ok`. The socket reads in flowing mode: a paused socket never
 * emits its end, so it never closes.
 */
export function closed(socket: ClientSocket): Promise<void> {
  socket.resume();
  return new Promise((resolve) => socket.once("close", () => resolve()));
}
