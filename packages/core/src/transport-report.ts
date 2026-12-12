/**
 * `@authtempo/core/transport-report`: the key agreement report of a running
 * Node.js thread (plan q2 Task 3, contract 2.1). `reportKeyAgreement(auth)`
 * sends one `outbound.key_agreement` event for each new outbound hop that the
 * runtime shows to the thread that calls it, and `outbound.offer_classical`
 * when the process offers no post-quantum group. An event says `yes` only for a hop whose own socket
 * showed TLS 1.3 and the group (`judgeHop`). Each gap is `unknown`, never a guess.
 *
 * A diagnostics channel belongs to its thread (ruling J24): the report of the
 * main thread does not see a hop of a `worker_threads` Worker. A Worker that
 * makes outbound calls calls `reportKeyAgreement` with an `Auth` of its own.
 *
 * This is the one file of core that loads a Node.js module (ruling J10). It
 * loads `node:diagnostics_channel`, `node:tls`, and `node:net` by a
 * specifier in a constant, with local interfaces of the members that it uses,
 * because the typecheck of core has no Node types. It loads them only when
 * the runtime is Node.js, so the file also loads on Workers, Bun, and Deno;
 * there the call throws (J7). It has no top-level `await`, so `require()` of
 * the entry works where Node has `require(esm)` (J23). No other file of core
 * imports it.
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
  REPORT_LIMIT_CODES,
  type ReportLimitCode,
  TLS_VERSIONS,
  type TlsVersion,
} from "./transport/names.js";
import { createHopTable } from "./transport/table.js";

export type { HopCode, HopSource, OfferCode, PostQuantumAnswer, ReportLimitCode, TlsVersion };
export {
  HOP_CODES,
  HOP_SOURCES,
  HOPS_MAX,
  OFFER_CODES,
  POST_QUANTUM_ANSWERS,
  REPORT_LIMIT_CODES,
  TLS_VERSIONS,
};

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
/** The socket of the probe of J26: the report's own, never one of the app. */
interface ProbeSocket extends ClientSocket {
  connect(options: object): unknown;
  destroy(): unknown;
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
 * The two channels. On Node 24.7.0 and later of this measure, `net.client.socket`
 * shows each client socket of `Socket.prototype.connect`, before its connect
 * (the built-in `net` module of 26.10.0 and 24.21.0, read 2026-12-12 and
 * 2026-12-13; the docs v26.15.0 mark it "Stability: 1 - Experimental"). On
 * 22.0.0 to 24.0.0 it shows only the sockets of `net.connect()` (J31). undici, the `fetch` of Node, publishes
 * `undici:client:connected` with the socket of the connect and its
 * `connectParams`, in its own `secureConnect` (or `connect`) listener (undici
 * 8.10.2 of Node 26.10.0 and 7.29.1 of Node 24.21.0, read 2026-12-12).
 * `tls.connect({ socket })` publishes nothing (start fact F8). Only the socket
 * that `connected` names is a `fetch` hop (ruling J22): a proxy connector
 * opens its socket to the proxy inside the connect of the target, so an
 * earlier mark of "the next socket" gave the proxy socket the target's name.
 */
const NET_SOCKET = "net.client.socket";
const CONNECTED = "undici:client:connected";

interface ProcessLike {
  versions?: unknown;
  getBuiltinModule?: unknown;
}
const processOf = (): ProcessLike | undefined => (globalThis as { process?: ProcessLike }).process;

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
    const versions = processOf()?.versions;
    if (typeof versions !== "object" || versions === null) return false;
    const marks = versions as Record<string, unknown>;
    return typeof marks.node === "string" && marks.bun === undefined && marks.deno === undefined;
  } catch {
    return false;
  }
}

/** The three modules from `load`, or null when one is missing. */
function modulesOf(load: (specifier: string) => unknown): NodeModules | null {
  const channels = load(CHANNELS_MODULE) as ChannelsModule | undefined;
  const tls = load(TLS_MODULE) as TlsModule | undefined;
  const net = load(NET_MODULE) as NetModule | undefined;
  return channels && tls && net ? { channels, tls, net } : null;
}

/**
 * The modules at once, by `process.getBuiltinModule` (from Node 22.3.0 and
 * 20.16.0, docs v24.24.0 `process.html`, read 2026-12-12). It answers the
 * CommonJS object of a built-in module, where a member can change.
 */
function loadNow(): NodeModules | null {
  try {
    const node = processOf();
    const get = node?.getBuiltinModule;
    if (typeof get !== "function") return null;
    return modulesOf((specifier) => (get as (id: string) => unknown).call(node, specifier));
  } catch {
    return null;
  }
}

/**
 * The modules by a dynamic import, on Node 22.0.0 to 22.2.x. Its default
 * export is the CommonJS object. It throws when an import fails, as under a
 * loader hook or a policy that refuses a built-in module.
 */
async function loadLater(): Promise<NodeModules> {
  const loaded = new Map<string, unknown>();
  for (const specifier of [CHANNELS_MODULE, TLS_MODULE, NET_MODULE]) {
    const module = (await import(/* @vite-ignore */ specifier)) as { default?: unknown };
    loaded.set(specifier, module.default);
  }
  const modules = modulesOf((specifier) => loaded.get(specifier));
  if (modules === null) throw new TypeError("a Node.js module of the report has no default export");
  return modules;
}

/**
 * The three modules, and only on Node.js. No top-level `await` (J23): a
 * module with one cannot load through `require()` (`ERR_REQUIRE_ASYNC_MODULE`,
 * Node 26.10.0 and 24.21.0, review of Task 3, 2026-12-12). With
 * `process.getBuiltinModule` the modules load now. Else the import starts now
 * and `NODE` is set when it ends; it ends with null when an import failed. A
 * failed import sets `NODE_REFUSED`: each later call throws the runtime text
 * (re-review R-M1).
 */
let NODE: NodeModules | null = null;
let NODE_REFUSED = false;
let NODE_LOADING: Promise<NodeModules | null> | null = null;
if (onNode()) {
  NODE = loadNow();
  if (NODE === null)
    NODE_LOADING = loadLater().then(
      (modules) => {
        NODE = modules;
        return modules;
      },
      () => {
        NODE_REFUSED = true;
        return null;
      },
    );
}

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

/** What a `fetch` hop names of itself: the host of the URL and its port. */
interface FetchParams {
  host: string | null;
  port: number;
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
  return { host, port: portNumber(port) ?? (protocol === "https:" ? 443 : 80) };
}

/** One client socket that the report waits on. */
interface Watch {
  /** The params of the `connected` message that names this socket: then it is a `fetch` hop. */
  params: FetchParams | null;
  /** The host name of the first `lookup` event: the name that the caller gave. */
  lookupHost: string | null;
  /**
   * True when the watch began at `net.client.socket`, before any lookup. Only
   * then does no lookup mean that the caller gave an address, so only then
   * may the remote address be the host (J17).
   */
  fromStart: boolean;
  /**
   * True from the ready event (`secureConnect` or `connect`) of this watch. A
   * new publish of the socket before it is the same connect seen again; after
   * it, a new connect of the socket (final review 2, M2).
   */
  ready: boolean;
}

/** What the report read of one socket, at its handshake or its connect. */
interface Facts {
  secure: boolean;
  tlsVersion: unknown;
  keyInfo: unknown;
  servername: unknown;
  remotePort: number | null;
  remote: string | null;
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
 * Starts the report of `auth` for the thread that calls it, and answers its
 * stop function. A second call for the same `auth` answers the same function.
 * Throws a `TypeError`, in this order, for an object that `createAuth` did not
 * make, on a runtime that is not Node.js (J7), and for an `auth` with no
 * `observe.sink` (J6).
 *
 * On a runtime that is not Node.js the call throws "reportKeyAgreement runs on
 * Node.js only: this runtime shows no TLS session". The check reads marks, not
 * features: `navigator.userAgent` `Cloudflare-Workers`, `process.versions.bun`,
 * `process.versions.deno`, or no `process.versions.node`. The reason (J7): the
 * report was measured on Node.js only, so on another runtime it would claim to
 * watch hops that no one showed it can see. It does not test whether Bun or
 * Deno have the channels of Node.
 *
 * On Node 22.0 to 22.2 (no `process.getBuiltinModule`)
 * the call answers at once and the report starts when its import ends, a few
 * ticks later; a hop of those ticks gives no event. When that import fails,
 * the sink gets one `outbound.report_limited` event with `module_refused`,
 * and each later call throws the runtime text (J28). A runtime that does not
 * publish a socket that `tls.connect` makes gives one `outbound.report_limited`
 * event with `tls_sockets_unseen` at each start of a report (J26, J31): two
 * `Auth` objects give one each, and a stop and a new start give one more. On
 * such a runtime a direct TLS socket, an `https` request, and an HTTP/2
 * session give no event; a `fetch` hop is reported through undici, and a plain
 * socket is reported as `unknown`.
 *
 * Call it before the first outbound connection of the thread. A report gets
 * the hop of a socket whose connect or handshake ends after its start, when
 * the subscriber of the thread sees that socket. The subscriber sees it from
 * its connect call when another report of the thread ran then, or from
 * `fetch` when undici names it. Any other connection that is open at the call
 * gives no event while it stays open, also when a pool reuses it (ruling J29,
 * final review 2 M1). Such a pool is the keep-alive pool of `fetch` or a
 * database pool. The report cannot see such a connection at its start: an
 * idle keep-alive socket of `fetch` or of an `https.Agent` is `unref`, so
 * `process.getActiveResourcesInfo()` does not list it, and the accepted
 * socket of a server has the same name there as a client socket (measure of
 * round 3, Node 26.10.0 and 24.21.0, 2026-12-13).
 */
export function reportKeyAgreement(auth: Auth): () => void {
  const handle = reportHandleOf(auth);
  if (handle === undefined) throw new TypeError(TEXT_AUTH);
  if (NODE_REFUSED || (NODE === null && NODE_LOADING === null) || !onNode())
    throw new TypeError(TEXT_RUNTIME);
  if (!handle.sink) throw new TypeError(TEXT_SINK);
  const known = running.get(auth);
  if (known !== undefined) return known;
  // The stop is in `running` before the start (final review 2, I1). The probe of
  // the start publishes on `net.client.socket`, so an app subscriber of that
  // channel can call this function again inside the start. That call answers
  // this same stop and starts nothing, so no start nests in another.
  let inner: (() => void) | null = null;
  let stopped = false;
  const forget = () => {
    if (running.get(auth) === stop) running.delete(auth);
  };
  const stop = (): void => {
    if (stopped) return;
    stopped = true;
    inner?.();
    forget();
  };
  running.set(auth, stop);
  try {
    inner =
      NODE !== null
        ? startReport(NODE, handle, forget)
        : startLater(NODE_LOADING ?? Promise.resolve(null), handle, forget);
  } catch (error) {
    forget();
    throw error;
  }
  // A stop inside the start (from an app subscriber) ends the report now.
  if (stopped) inner();
  return stop;
}

/**
 * The report of Node 22.0 to 22.2: it starts when the import of the modules
 * ends. A stop before then cancels it. A failed import sends one
 * `outbound.report_limited` event with `module_refused` to the sink, so the
 * report is never silent where it seems to run (re-review R-M1, J28), and the
 * report forgets the `auth`.
 */
function startLater(
  loading: Promise<NodeModules | null>,
  handle: ReportHandle,
  forget: () => void,
): () => void {
  let stopped = false;
  let started: (() => void) | null = null;
  loading
    .then((modules) => {
      if (stopped) return;
      if (modules !== null) {
        started = startReport(modules, handle, () => {});
        return;
      }
      stopped = true;
      forget();
      handle.observe.emit({ name: "outbound.report_limited", code: "module_refused" });
      handle.flush().catch(() => {});
    })
    .catch(() => {});
  return function stop(): void {
    if (stopped) return;
    stopped = true;
    started?.();
    forget();
  };
}

/** One running report of one `Auth`: its own table of keys (J8) and its own sink. */
interface Report {
  table: ReturnType<typeof createHopTable>;
  handle: ReportHandle;
}

/**
 * One event to the sink of `report`, then a flush that no one awaits: a hop
 * has no request to flush it (J9). The flush is in the background: its timeout
 * timer does not hold the process open (review M1 of round 1).
 */
function send(report: Report, event: EventInput): void {
  report.handle.observe.emit(event);
  try {
    report.handle.flush().catch(() => {});
  } catch {
    // A flush that throws loses only this flush: the next event starts another.
  }
}

/**
 * The one subscriber of this thread, with one set of listeners on each
 * socket, and a fan-out of each hop to each running report (final review
 * M2). Eight `Auth` objects with a report each add one set of listeners to a
 * socket, not eight, so Node prints no `MaxListenersExceededWarning`. Each
 * report keeps its own table, so each gets the event of a hop one time. The
 * hub holds a report only while it runs; the last stop removes the
 * subscribers and the hub. A report that is not stopped holds its `Auth`, its
 * config, and its sink: a dev server that makes a new `Auth` at each reload
 * calls the stop function of the old report first (in its dispose hook).
 */
interface Hub {
  reports: Set<Report>;
  /** The probe sockets of the starts (J26): never a hop. A WeakSet: it holds no socket. */
  probes: WeakSet<object>;
  /**
   * While the probe of a start runs, the reports that wait for its answer;
   * else null (final review 2, I1). A start inside the probe (an app
   * subscriber of `net.client.socket` that starts a report for another
   * `Auth`) joins this list and runs no probe of its own. Each report of the
   * list gets the notice of that one probe.
   */
  probing: Report[] | null;
  /** Takes `report` out of the fan-out; the last one ends the hub. */
  leave(report: Report): void;
}

/** The hub of this thread, while a report runs. */
let HUB: Hub | null = null;

function hubOf(node: NodeModules): Hub {
  return HUB ?? createHub(node);
}

function createHub(node: NodeModules): Hub {
  const { channels, tls, net } = node;
  const reports = new Set<Report>();
  /**
   * Each socket whose hop the hub judged or watches, so `connected` gives no
   * second event (J14). A socket leaves at its close (final review M1).
   */
  const taken = new WeakSet<object>();
  const probes = new WeakSet<object>();
  /**
   * Each socket with a `close` listener of the hub that has not fired. A
   * socket that is destroyed at its connect and connects again in the same
   * tick gets the `close` of the first connect after the publish of the second
   * (Node 26.10.0 and 24.21.0, 2026-12-13). At that publish `destroyed` and
   * `closed` are true also when that `close` already came, so this set is the
   * one public way to know that a `close` is still due.
   */
  const closing = new WeakSet<object>();
  /** The watch of each socket that the hub has not judged yet. It holds no socket. */
  const open = new WeakMap<object, Watch>();
  /** True while this hub is the hub of the thread: a listener of an old hub does nothing. */
  const live = () => HUB === hub;

  const socketOf = (message: unknown): ClientSocket | null => {
    if (typeof message !== "object" || message === null) return null;
    const socket: unknown = (message as { socket?: unknown }).socket;
    return socket instanceof net.Socket ? (socket as unknown as ClientSocket) : null;
  };
  const tlsOf = (socket: ClientSocket): TlsClientSocket | null =>
    socket instanceof tls.TLSSocket ? (socket as TlsClientSocket) : null;

  /**
   * The facts of `socket`. Each caller calls it only after the handshake of a
   * TLS socket (J15): in its secureConnect listener, or after `handshakeDone`.
   * It has no guard of its own, so each of those two guards is the one guard of
   * its path, and a test can break it.
   */
  function factsOf(socket: ClientSocket): Facts {
    const secure = tlsOf(socket);
    return {
      secure: secure !== null,
      tlsVersion: secure !== null ? read(() => secure.getProtocol()) : null,
      keyInfo: secure !== null ? read(() => secure.getEphemeralKeyInfo()) : null,
      servername: secure !== null ? read(() => secure.servername) : null,
      remotePort: portNumber(read(() => socket.remotePort)),
      remote: ((r) => (typeof r === "string" ? r : null))(read(() => socket.remoteAddress)),
    };
  }

  /** One verdict for a hop, from its facts and its watch, to each running report (J8, M2). */
  function judge(facts: Facts, watch: Watch): void {
    // J13: a pipe has no remote port, no host, and no network.
    if (facts.remotePort === null) return;
    const { params } = watch;
    const seen: HopSeen = {
      transport: facts.secure ? "tls" : params !== null ? "plain" : "raw",
      local: facts.remote !== null && isLoopbackHost(facts.remote),
      tlsVersion: facts.tlsVersion,
      keyInfo: facts.keyInfo,
    };
    let host: string | null;
    if (params !== null) host = params.host;
    else
      host =
        typeof facts.servername === "string" && facts.servername !== ""
          ? facts.servername
          : (watch.lookupHost ?? (watch.fromStart ? facts.remote : null));
    report(
      host,
      params?.port ?? facts.remotePort,
      params !== null ? "fetch" : "socket",
      judgeHop(seen),
    );
  }

  function report(host: string | null, port: number, source: HopSource, v: HopVerdict): void {
    // The kind `host` takes lower-case text only; a host that fails it is dropped and named in `rejected`.
    const name = host === null ? null : asciiLower(host);
    const hostKey = typeof FIELD_KINDS.host(name) === "string" ? name : "";
    // The source: a socket hop must not hide the first fetch event of a host (review M2).
    // The group and the code both: a hop with no version and a pass can name one group.
    const key = `${hostKey}|${port}|${source}|${v.group ?? ""}|${v.code ?? ""}`;
    const event: EventInput = {
      name: "outbound.key_agreement",
      host: name,
      port,
      source,
      postQuantum: v.postQuantum,
      ...(v.tlsVersion === null ? {} : { tlsVersion: v.tlsVersion }),
      ...(v.group === null ? {} : { group: v.group }),
      ...(v.code === null ? {} : { code: v.code }),
    };
    // Each report has its own table: a report that started later gets a key that another report knows.
    for (const each of [...reports])
      try {
        if (each.table.firstSight(key)) send(each, event);
      } catch {
        // A fault of one report's sink loses only that report's event (J16).
      }
  }

  /**
   * Waits for the handshake of a TLS socket, or for the connect of another
   * socket. There it reads the facts, and judges them in a microtask. undici
   * publishes `connected` in its own listener of the same event, so the
   * `connected` of a `fetch` socket comes before that microtask (Node 26.10.0
   * and 24.21.0, review try 30 and a test row). If a Node gives another order,
   * the hop is judged one time as a `socket` hop with its own name, and the
   * late `connected` adds nothing. The `lookup` and ready listeners go at the
   * ready event; one `close` listener stays until the close (J16, M1).
   */
  function watch(
    socket: ClientSocket,
    params: FetchParams | null,
    fromStart: boolean,
    staleClose = false,
  ): void {
    const state: Watch = { params, lookupHost: null, fromStart, ready: false };
    const ready = tlsOf(socket) !== null ? "secureConnect" : "connect";
    const onLookup: Listener = (...args) => {
      try {
        const host = args[3];
        if (state.lookupHost === null && typeof host === "string") state.lookupHost = host;
      } catch {
        // A lookup that the report cannot read names no host.
      }
    };
    const detach = () => {
      try {
        socket.removeListener("lookup", onLookup);
        socket.removeListener(ready, onReady);
      } catch {
        // The socket keeps a listener that does nothing after the stop.
      }
    };
    const onReady: Listener = () => {
      try {
        state.ready = true;
        detach();
        if (!live()) return;
        const facts = factsOf(socket);
        queueMicrotask(() => {
          try {
            // A new connect of the socket may have a watch of its own by now.
            if (open.get(socket) === state) open.delete(socket);
            if (live()) judge(facts, state);
          } catch {
            // A fault of the report gives no event (J16).
          }
        });
      } catch {
        // A fault of the report gives no event (J16).
      }
    };
    open.set(socket, state);
    socket.on("lookup", onLookup);
    // J15: the key data is read in onReady only, after secureConnect.
    socket.on(ready, onReady);
    releaseAtClose(socket, detach, state, staleClose);
  }

  /**
   * At the close of `socket`, the hub forgets it (final review M1). Node lets a
   * `net.Socket` connect again after its `close`, and that new connect then
   * gives its own event. The listener removes itself, so no listener of the
   * report stays on a closed socket. A watch whose socket still owes the
   * `close` of an earlier connect skips that one `close` (final review 2, M2).
   * Each delete touches only the entry of its own watch.
   */
  function releaseAtClose(
    socket: ClientSocket,
    detach: () => void = () => {},
    state?: Watch,
    staleClose = false,
  ): void {
    let skip = staleClose;
    const onClose: Listener = () => {
      try {
        if (skip) {
          // The close of the connect before this one: this connect goes on.
          skip = false;
          closing.add(socket);
          return;
        }
        closing.delete(socket);
        if (state === undefined || open.get(socket) === state) open.delete(socket);
        if (!open.has(socket)) taken.delete(socket);
        detach();
        socket.removeListener("close", onClose);
      } catch {
        // A socket that the hub cannot release stays taken: no second event, never a fault.
      }
    };
    closing.add(socket);
    socket.on("close", onClose);
  }

  /**
   * Each client socket at its connect call. A probe socket of a start is never
   * a hop (I1 of final review 2). A socket whose watch has not reached its
   * ready event is the same connect seen again. Each other publish is a new
   * connect, also of a socket that the hub watched before (M1, M2).
   */
  const onSocket: OnMessage = (message) => {
    try {
      if (!live()) return;
      const socket = socketOf(message);
      if (socket === null || probes.has(socket)) return;
      const current = open.get(socket);
      if (current !== undefined && !current.ready) return;
      const staleClose =
        (socket as { destroyed?: unknown }).destroyed === true && closing.has(socket);
      taken.add(socket);
      watch(socket, null, true, staleClose);
    } catch {
      // A socket that the report cannot read gives no event (J16).
    }
  };

  /**
   * The socket that `connected` names is a `fetch` hop, with the host and the
   * port of its `connectParams` (J17, J22). A socket that the report watches
   * gets the params here, before its judge. A socket that the report never
   * saw (the report started during its connect, or the TLS of a target over a
   * proxy tunnel, which `tls.connect({ socket })` makes) is judged here after
   * its handshake, from its own key data.
   */
  const onConnected: OnMessage = (message) => {
    try {
      if (!live()) return;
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
      if (done) {
        releaseAtClose(socket);
        judge(factsOf(socket), { params, lookupHost: null, fromStart: false, ready: true });
      } else watch(socket, params, false);
    } catch {
      // A socket that the report cannot read gives no event (J16).
    }
  };

  const subscriptions: [string, OnMessage][] = [
    [NET_SOCKET, onSocket],
    [CONNECTED, onConnected],
  ];
  const hub: Hub = {
    reports,
    probes,
    probing: null,
    leave(report) {
      reports.delete(report);
      if (reports.size > 0 || HUB !== hub) return;
      HUB = null;
      for (const [name, onMessage] of subscriptions) channels.unsubscribe(name, onMessage);
    },
  };
  HUB = hub;
  for (const [name, onMessage] of subscriptions) channels.subscribe(name, onMessage);
  return hub;
}

/**
 * True when this runtime publishes on `net.client.socket` a socket that
 * `tls.connect` makes (rulings J26 and J31): a behaviour probe, not a
 * version table. It calls `connect({})` on a socket of the report's own,
 * which is `Socket.prototype.connect`: the method that `tls.connect` calls
 * (`tlssock.connect`, start fact F7). Node 26.10.0 and 24.21.0 publish in
 * that method first, then throw `ERR_MISSING_ARGS` before any handle,
 * lookup, timer, or packet (probe of 2026-12-12; the socket keeps only the
 * `end` listener of its constructor). Node 22.0.0, 22.13.0, 23.4.0, and
 * 24.0.0 publish for `net.connect()`, `http.request`, and the plain socket
 * of a driver, but not for `tls.connect`, `https`, or HTTP/2 (CI run 3 of
 * the job `node-versions`, 2026-12-13). So their publish is in `net.connect()`
 * itself, not in that method, and the probe sees no publish there. That is
 * the right answer: the probe asks the question of `tls.connect`, not of
 * `net.connect()`. Its answer matched the hop kinds on each of the five
 * Nodes of that run (the notice on the four, none on 24.7.0).
 * The probe socket is in `taken`, so `onSocket` does not watch it. After the
 * call, thrown or not, the report destroys its own probe socket. Another
 * subscriber of the channel (an APM, for example) then gets its `close`, so
 * no span or listener of that tool stays open (review M1 of round 3). On
 * Node 26.10.0 and 24.21.0 that destroy emits `close` only, with no `error`
 * and no handle. An `error` listener on the probe socket keeps an error of
 * another runtime from the process. Another behaviour never ends the start:
 * a throw of the constructor or of a member answers by what the probe saw.
 * So `tls_sockets_unseen` comes only when no publish came. It runs at a
 * start of a report, while the hub is subscribed. The probe socket is in
 * `probes` before it publishes, so no report and no start inside the publish
 * treats it as a hop (final review 2, I1).
 */
function socketChannelPublishes(node: NodeModules, probes: WeakSet<object>): boolean {
  const { channels, net } = node;
  let probe: object | null = null;
  let seen = false;
  const onProbe: OnMessage = (message) => {
    try {
      if (probe !== null && (message as { socket?: unknown } | null)?.socket === probe) seen = true;
    } catch {
      // A message that the probe cannot read is not its own socket.
    }
  };
  try {
    channels.subscribe(NET_SOCKET, onProbe);
    const socket = new (net.Socket as unknown as new () => ProbeSocket)();
    probe = socket;
    probes.add(socket);
    socket.on("error", () => {});
    try {
      socket.connect({});
    } catch {
      // ERR_MISSING_ARGS on Node 26.10.0 and 24.21.0: the expected end of the probe.
    }
    socket.destroy();
  } catch {
    // The answer is what the probe saw before the fault.
  } finally {
    try {
      channels.unsubscribe(NET_SOCKET, onProbe);
    } catch {
      // A subscriber that stays sees only the probe socket, which no one connects.
    }
  }
  return seen;
}

/**
 * Starts one report: it joins the hub of the thread, runs the probe and the
 * offer check for itself, and answers its stop function. The stop takes the
 * report out of the fan-out, so the hub holds its `Auth` no more.
 */
function startReport(node: NodeModules, handle: ReportHandle, forget: () => void): () => void {
  const hub = hubOf(node);
  const report: Report = { table: createHopTable(HOPS_MAX), handle };
  hub.reports.add(report);
  if (hub.probing !== null) {
    // A start inside the probe of another start (an app subscriber of the
    // channel): it joins that probe and gets its answer (final review 2, I1).
    hub.probing.push(report);
  } else {
    const waiting: Report[] = [report];
    hub.probing = waiting;
    let publishes = true;
    try {
      publishes = socketChannelPublishes(node, hub.probes);
    } catch {
      // The probe answers by what it saw; it never throws, and this keeps a start whole.
    } finally {
      hub.probing = null;
    }
    // Each report of the probe gets its own notice one time, while it runs.
    if (!publishes)
      for (const each of waiting)
        try {
          if (hub.reports.has(each))
            send(each, { name: "outbound.report_limited", code: "tls_sockets_unseen" });
        } catch {
          // The notice is a fact for the operator: its fault does not stop the report.
        }
  }
  try {
    const offer = offerFault(node.tls);
    if (offer !== null) send(report, { name: "outbound.offer_classical", code: offer });
  } catch {
    // The offer check is a fact for the operator: its fault does not stop the report.
  }

  let stopped = false;
  return function stop(): void {
    if (stopped) return;
    stopped = true;
    hub.leave(report);
    report.table.clear();
    forget();
  };
}
