/**
 * `@authtempo/core/transport-report`: the key agreement report of a running
 * Node.js process (plan q2 Task 3, contract 2.1). `reportKeyAgreement(auth)`
 * sends one `outbound.key_agreement` event for each outbound hop of the
 * process, and `outbound.offer_classical` when the process offers no
 * post-quantum group. An event says `yes` only for a hop whose socket showed
 * TLS 1.3 and the group (`judgeHop`). Each gap is `unknown`, never a guess.
 *
 * This is the one file of core that loads a Node.js module (ruling J10). It
 * loads `node:diagnostics_channel`, `node:tls`, and `node:net` by a
 * specifier in a constant, with local interfaces of the members that it uses,
 * because the typecheck of core has no Node types. It loads them only when
 * the runtime is Node.js, so the file also loads on Workers, Bun, and Deno;
 * there the call throws (J7). No other file of core imports it.
 *
 * The report reads sockets and changes none (Q3 option A): no write, no
 * destroy, no option, and no `error` listener. Each subscriber body is in a
 * `try`: a throw in a subscriber of a diagnostics channel reaches the process
 * as an uncaught exception, so a fault of the report gives no event, never a
 * failed `fetch` (J16).
 */
import { type Auth, onWorkers, reportHandleOf } from "./create-auth.js";
import type { EventInput } from "./observe/events.js";
import { FIELD_KINDS } from "./redact.js";
import { type HopSeen, type HopVerdict, judgeHop } from "./transport/judge.js";
import {
  HOP_CODES,
  HOP_SOURCES,
  HOPS_MAX,
  type HopCode,
  type HopSource,
  isLoopbackHost,
  OFFER_CODES,
  type OfferCode,
  POST_QUANTUM_ANSWERS,
  POST_QUANTUM_GROUP,
  type PostQuantumAnswer,
  TLS_VERSIONS,
  type TlsVersion,
} from "./transport/names.js";
import { createHopTable } from "./transport/table.js";

export type { HopCode, HopSource, OfferCode, PostQuantumAnswer, TlsVersion };
export { HOP_CODES, HOP_SOURCES, HOPS_MAX, OFFER_CODES, POST_QUANTUM_ANSWERS, TLS_VERSIONS };

type Listener = (...args: unknown[]) => void;
type OnMessage = (message: unknown, name: string | symbol) => void;

/**
 * The members of the three Node.js modules that the report uses. Each exists
 * in Node.js 22.0.0, the floor of core (docs v22.0.0, read 2026-12-12):
 * `diagnostics_channel.subscribe` and `unsubscribe` (from 18.7.0),
 * `tls.TLSSocket`, `tls.createSecureContext`, `tls.DEFAULT_ECDH_CURVE`, and
 * `net.Socket`.
 */
interface ChannelsModule {
  subscribe(name: string, onMessage: OnMessage): void;
  unsubscribe(name: string, onMessage: OnMessage): boolean;
}
interface TlsModule {
  TLSSocket: abstract new (...args: never[]) => object;
  DEFAULT_ECDH_CURVE: unknown;
  createSecureContext(options: { ecdhCurve: string }): unknown;
}
interface NetModule {
  Socket: abstract new (...args: never[]) => object;
}
interface NodeModules {
  channels: ChannelsModule;
  tls: TlsModule;
  net: NetModule;
}

/**
 * The members of a client socket that the report reads. `connecting` is from
 * 6.1.0, `getProtocol` from 5.7.0, `getEphemeralKeyInfo` from 5.0.0. The
 * `servername` of a TLS socket is not in the docs of v22.0.0, so the report
 * reads it as `unknown` and takes only a string.
 */
interface ClientSocket {
  readonly connecting?: unknown;
  readonly remoteAddress?: unknown;
  readonly remotePort?: unknown;
  on(event: string, listener: Listener): unknown;
  removeListener(event: string, listener: Listener): unknown;
}
interface TlsClientSocket extends ClientSocket {
  readonly servername?: unknown;
  getProtocol(): unknown;
  getEphemeralKeyInfo(): unknown;
  getCipher(): unknown;
}

const CHANNELS_MODULE = "node:diagnostics_channel";
const TLS_MODULE = "node:tls";
const NET_MODULE = "node:net";

/**
 * The three channels. `net.client.socket` shows each client socket of
 * `Socket.prototype.connect`, before its connect (Node 26.10.0
 * `net:1594`, 24.21.0 `net:1518`, read 2026-12-12; the docs v26.15.0 mark it
 * "Stability: 1 - Experimental"). undici, the `fetch` of Node, publishes
 * `undici:client:beforeConnect` and then, in the same job, calls its
 * connector, which calls `tls.connect` or `net.connect`; that publishes
 * `net.client.socket`. It publishes `undici:client:connected` after the
 * handshake (undici 8.10.2 of Node 26.10.0 and 7.29.1 of Node 24.21.0, read
 * 2026-12-12). `tls.connect({ socket })` publishes nothing (start fact F8).
 */
const BEFORE_CONNECT = "undici:client:beforeConnect";
const NET_SOCKET = "net.client.socket";
const CONNECTED = "undici:client:connected";

/** The default export of a built-in module: its CommonJS object, where a member can change. */
async function builtin<T>(specifier: string): Promise<T> {
  const module = (await import(/* @vite-ignore */ specifier)) as { default?: T };
  if (module.default === undefined) throw new TypeError(`${specifier} has no default export`);
  return module.default;
}

/**
 * True on Node.js (ruling J7): `process.versions.node` is a string, and no
 * mark of another runtime is there. Workers set `navigator.userAgent` to
 * `Cloudflare-Workers`; Bun and Deno set `process.versions.bun` and
 * `process.versions.deno` beside a `node` version. Read at each call, so a
 * test can set the marks.
 */
function onNode(): boolean {
  try {
    if (onWorkers()) return false;
    const versions = (globalThis as { process?: { versions?: unknown } }).process?.versions;
    if (typeof versions !== "object" || versions === null) return false;
    const marks = versions as Record<string, unknown>;
    return typeof marks.node === "string" && marks.bun === undefined && marks.deno === undefined;
  } catch {
    return false;
  }
}

async function loadNode(): Promise<NodeModules | null> {
  try {
    const [channels, tls, net] = await Promise.all([
      builtin<ChannelsModule>(CHANNELS_MODULE),
      builtin<TlsModule>(TLS_MODULE),
      builtin<NetModule>(NET_MODULE),
    ]);
    return { channels, tls, net };
  } catch {
    return null;
  }
}

/**
 * The three modules, loaded once at the load of this file, and only on
 * Node.js. The call is synchronous, and `process.getBuiltinModule` starts at
 * Node.js 22.3.0, above the floor 22.0.0 (J10). So the load is a top-level
 * `await` of a dynamic import.
 */
const NODE: NodeModules | null = onNode() ? await loadNode() : null;

const TEXT_AUTH = "reportKeyAgreement takes an Auth from createAuth";
const TEXT_RUNTIME = "reportKeyAgreement runs on Node.js only: this runtime shows no TLS session";
const TEXT_SINK = "reportKeyAgreement needs observe.sink: without a sink no one reads the report";

/** Lower case of A to Z only: `toLowerCase` also maps the Kelvin sign U+212A to `k`. */
const asciiLower = (text: string): string =>
  text.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
const GROUP_FOLDED = asciiLower(POST_QUANTUM_GROUP);

/**
 * The offer check (ruling J11), with no handshake. `runtime_no_ml_kem`: the
 * TLS library refuses the group (`ERR_CRYPTO_OPERATION_FAILED` for an unknown
 * name, Node 26.10.0 and 24.21.0, 2026-12-12, start fact F5). `curve_list`:
 * `tls.DEFAULT_ECDH_CURVE` is a list with no name equal to the group without
 * regard to ASCII case. With `auto` (the default, F5) the default list of
 * OpenSSL decides: the event of each hop is the evidence then.
 */
function offerFault(tls: TlsModule): OfferCode | null {
  try {
    tls.createSecureContext({ ecdhCurve: POST_QUANTUM_GROUP });
  } catch {
    return "runtime_no_ml_kem";
  }
  try {
    const curve = tls.DEFAULT_ECDH_CURVE;
    if (typeof curve !== "string" || curve === "auto") return null;
    return curve.split(":").some((name) => asciiLower(name) === GROUP_FOLDED) ? null : "curve_list";
  } catch {
    return null;
  }
}

/** What a `fetch` hop names of itself: the host of the URL, its port, and its scheme. */
interface FetchParams {
  host: string | null;
  port: number | null;
  tls: boolean;
}

const portNumber = (value: unknown): number | null => {
  const n = typeof value === "string" && /^\d{1,5}$/.test(value) ? Number(value) : value;
  return typeof n === "number" && Number.isInteger(n) && n >= 1 && n <= 65535 ? n : null;
};

/**
 * The `connectParams` of an undici message (J17). The host is `hostname` with
 * no brackets; the port is a string there (measure.md, F6 narrowed), and an
 * empty port is the default port of the scheme.
 */
function fetchParamsOf(message: unknown): FetchParams | null {
  if (typeof message !== "object" || message === null) return null;
  const params: unknown = (message as { connectParams?: unknown }).connectParams;
  if (typeof params !== "object" || params === null) return null;
  const { hostname, port, protocol } = params as Record<string, unknown>;
  if (protocol !== "https:" && protocol !== "http:") return null;
  const host =
    typeof hostname === "string"
      ? hostname.startsWith("[") && hostname.endsWith("]")
        ? hostname.slice(1, -1)
        : hostname
      : null;
  return {
    host,
    port: portNumber(port) ?? (protocol === "https:" ? 443 : 80),
    tls: protocol === "https:",
  };
}

/** One client socket that the report waits on. */
interface Watch {
  params: FetchParams | null;
  /** The host name of the first `lookup` event: the name that the caller gave. */
  lookupHost: string | null;
  /**
   * True when the watch began at `net.client.socket`, before any lookup. Only
   * then does no lookup mean that the caller gave an address, so only then
   * may the remote address be the host (J17).
   */
  fromStart: boolean;
}

const read = (get: () => unknown): unknown => {
  try {
    return get();
  } catch {
    return null;
  }
};

/**
 * True when the TLS handshake of `socket` has ended (ruling J15). A key read
 * on a socket that still connects ends the process with SIGSEGV (exit 139,
 * Node 26.10.0 and 24.21.0, 2026-12-12, measure.md N1), and a `try` cannot
 * catch it. `getProtocol()` names `TLSv1.3` before the handshake (N2), so it
 * proves nothing. `getCipher()` names a cipher only after the handshake, and
 * the read is safe while the socket connects (N1, N2).
 */
function handshakeDone(socket: TlsClientSocket): boolean {
  if (socket.connecting !== false) return false;
  const cipher = socket.getCipher();
  return (
    typeof cipher === "object" &&
    cipher !== null &&
    typeof (cipher as { name?: unknown }).name === "string"
  );
}

type ReportHandle = NonNullable<ReturnType<typeof reportHandleOf>>;

/** The stop function of each running report, by its Auth. */
const running = new WeakMap<Auth, () => void>();

/**
 * Starts the report of `auth` and answers its stop function. A second call
 * for the same `auth` answers the same function. Throws a `TypeError`, in this
 * order, for an object that `createAuth` did not make, on a runtime that is
 * not Node.js (J7), and for an `auth` with no `observe.sink` (J6).
 */
export function reportKeyAgreement(auth: Auth): () => void {
  const handle = reportHandleOf(auth);
  if (handle === undefined) throw new TypeError(TEXT_AUTH);
  if (NODE === null || !onNode()) throw new TypeError(TEXT_RUNTIME);
  if (!handle.sink) throw new TypeError(TEXT_SINK);
  const known = running.get(auth);
  if (known !== undefined) return known;
  const stop = startReport(NODE, handle, () => {
    if (running.get(auth) === stop) running.delete(auth);
  });
  running.set(auth, stop);
  return stop;
}

function startReport(node: NodeModules, handle: ReportHandle, forget: () => void): () => void {
  const { channels, tls, net } = node;
  const table = createHopTable(HOPS_MAX);
  let active = true;
  /** The params of the last `beforeConnect`, until the socket of its connector (J14, J18). */
  let pending: FetchParams | null = null;
  /** Each socket that this report took, so one socket gives one event (J14). It holds no socket. */
  const taken = new WeakSet<object>();
  /** The watch of each socket that this report waits on. It holds no socket. */
  const open = new WeakMap<object, Watch>();

  /** One event, then a flush that no one awaits: a hop has no request to flush it (J9). */
  function send(event: EventInput): void {
    handle.observe.emit(event);
    try {
      handle.flush().catch(() => {});
    } catch {
      // A flush that throws loses only this flush: the next event starts another.
    }
  }

  const socketOf = (message: unknown): ClientSocket | null => {
    if (typeof message !== "object" || message === null) return null;
    const socket: unknown = (message as { socket?: unknown }).socket;
    return socket instanceof net.Socket ? (socket as unknown as ClientSocket) : null;
  };
  const tlsOf = (socket: ClientSocket): TlsClientSocket | null =>
    socket instanceof tls.TLSSocket ? (socket as TlsClientSocket) : null;

  /** One event for the hop of `socket`, when its key is new to the table (J8). */
  /**
   * One event for the hop of `socket`. Each caller calls it only after the
   * handshake of a TLS socket (J15): at its secureConnect, or after
   * `handshakeDone`. The judge has no guard of its own, so each of those two
   * guards is the one guard of its path, and a test can break it.
   */
  function judge(socket: ClientSocket, watch: Watch): void {
    const secure = tlsOf(socket);
    const tlsVersion = secure !== null ? read(() => secure.getProtocol()) : null;
    const keyInfo = secure !== null ? read(() => secure.getEphemeralKeyInfo()) : null;
    const remotePort = portNumber(socket.remotePort);
    // J13: a pipe has no remote port, no host, and no network.
    if (remotePort === null) return;
    const remote = typeof socket.remoteAddress === "string" ? socket.remoteAddress : null;
    const { params } = watch;
    const seen: HopSeen = {
      transport: secure !== null ? "tls" : params !== null ? "plain" : "raw",
      local: remote !== null && isLoopbackHost(remote),
      tlsVersion,
      keyInfo,
    };
    let host: string | null;
    if (params !== null) host = params.host;
    else {
      const servername = secure !== null ? read(() => secure.servername) : null;
      host =
        typeof servername === "string" && servername !== ""
          ? servername
          : (watch.lookupHost ?? (watch.fromStart ? remote : null));
    }
    report(host, params?.port ?? remotePort, params !== null ? "fetch" : "socket", judgeHop(seen));
  }

  function report(host: string | null, port: number, source: HopSource, v: HopVerdict): void {
    // The kind `host` takes lower-case text only; a host that fails it is dropped and named in `rejected`.
    const name = host === null ? null : asciiLower(host);
    const hostKey = typeof FIELD_KINDS.host(name) === "string" ? name : "";
    // The group and the code both: a hop with no version and a pass can name one group.
    if (!table.firstSight(`${hostKey}|${port}|${v.group ?? ""}|${v.code ?? ""}`)) return;
    send({
      name: "outbound.key_agreement",
      host: name,
      port,
      source,
      postQuantum: v.postQuantum,
      ...(v.tlsVersion === null ? {} : { tlsVersion: v.tlsVersion }),
      ...(v.group === null ? {} : { group: v.group }),
      ...(v.code === null ? {} : { code: v.code }),
    });
  }

  /**
   * Waits for the handshake of a TLS socket, or for the connect of another
   * socket, then judges it. Each listener goes at the judge or at the close,
   * so no listener of the report stays on a socket (J16).
   */
  function watch(socket: ClientSocket, params: FetchParams | null, fromStart: boolean): void {
    const state: Watch = { params, lookupHost: null, fromStart };
    const ready = tlsOf(socket) !== null ? "secureConnect" : "connect";
    const onLookup: Listener = (...args) => {
      try {
        const host = args[3];
        if (state.lookupHost === null && typeof host === "string") state.lookupHost = host;
      } catch {
        // A lookup that the report cannot read names no host.
      }
    };
    const end = () => {
      try {
        open.delete(socket);
        socket.removeListener("lookup", onLookup);
        socket.removeListener(ready, onReady);
        socket.removeListener("close", end);
      } catch {
        // The socket keeps a listener that does nothing after the stop.
      }
    };
    const onReady: Listener = () => {
      try {
        end();
        if (active) judge(socket, state);
      } catch {
        // A fault of the report gives no event (J16).
      }
    };
    open.set(socket, state);
    socket.on("lookup", onLookup);
    // J15: the key data is read in onReady only, after secureConnect.
    socket.on(ready, onReady);
    socket.on("close", end);
  }

  const onBeforeConnect: OnMessage = (message) => {
    try {
      if (!active) return;
      const params = fetchParamsOf(message);
      pending = params;
      // The connector of undici calls connect in this job. A connector that
      // waits gets no mark: its socket is a `socket` hop (J14).
      if (params !== null)
        queueMicrotask(() => {
          if (pending === params) pending = null;
        });
    } catch {
      pending = null;
    }
  };

  const onSocket: OnMessage = (message) => {
    try {
      if (!active) return;
      const params = pending;
      pending = null;
      const socket = socketOf(message);
      if (socket === null || taken.has(socket)) return;
      taken.add(socket);
      watch(socket, params, true);
    } catch {
      // A socket that the report cannot read gives no event (J16).
    }
  };

  /**
   * A `fetch` socket that the report watches gets its params here, when its
   * connector waited. A socket that the report never saw (the report
   * started during its connect, or a TLS socket over a proxy tunnel) is
   * judged here after its handshake.
   */
  const onConnected: OnMessage = (message) => {
    try {
      if (!active) return;
      const socket = socketOf(message);
      if (socket === null) return;
      const params = fetchParamsOf(message);
      const watching = open.get(socket);
      if (watching !== undefined) {
        watching.params ??= params;
        return;
      }
      if (taken.has(socket)) return;
      taken.add(socket);
      const secure = tlsOf(socket);
      // J15: a TLS socket whose handshake has not ended is read at its secureConnect.
      const done = secure !== null ? handshakeDone(secure) : socket.connecting === false;
      if (done) judge(socket, { params, lookupHost: null, fromStart: false });
      else watch(socket, params, false);
    } catch {
      // A socket that the report cannot read gives no event (J16).
    }
  };

  const subscriptions: [string, OnMessage][] = [
    [BEFORE_CONNECT, onBeforeConnect],
    [NET_SOCKET, onSocket],
    [CONNECTED, onConnected],
  ];
  for (const [name, onMessage] of subscriptions) channels.subscribe(name, onMessage);
  try {
    const offer = offerFault(tls);
    if (offer !== null) send({ name: "outbound.offer_classical", code: offer });
  } catch {
    // The offer check is a fact for the operator: its fault does not stop the report.
  }

  let stopped = false;
  return function stop(): void {
    if (stopped) return;
    stopped = true;
    active = false;
    pending = null;
    for (const [name, onMessage] of subscriptions) channels.unsubscribe(name, onMessage);
    table.clear();
    forget();
  };
}
