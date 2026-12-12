// The key agreement report of the built core on one Node (plan q2 Task 4,
// 2026-12-12). scripts/node-versions.mjs starts this file as a child on each
// Node that core promises, and holds its one line to transportFailures of
// node-versions-plan.mjs. To run it alone on the Node of your PATH, after a
// build of core:
//
//   NODE_EXTRA_CA_CERTS=packages/cli/test/fixtures/tls/ca.crt node scripts/node-versions-transport.mjs
//
// The fetch of Node trusts the fixture CA only through NODE_EXTRA_CA_CERTS:
// tls.setDefaultCACertificates starts at Node 24.5.0 (start fact F10).
//
// It starts four https servers on 127.0.0.1, two for each kind of server: a
// hybrid server offers only X25519MLKEM768 when the runtime has it, else it
// keeps its defaults; a classical server offers only X25519. To each kind it
// makes one fetch and one tls.connect, one hop for each server. It prints one
// JSON line: the Node and OpenSSL versions, the start path of the report,
// whether the runtime has the group, the offer event, and for each hop the
// channels that fired, the order of secureConnect, connected, and a microtask
// queued at secureConnect, the count of events, and what the report said.
// `raw` is the read of this script's own tls.connect socket at its
// secureConnect, with no code of core.
//
// The start: on Node 22.0 to 22.2 (no process.getBuiltinModule) the call
// answers at once, and the report subscribes when the import of its modules
// ends. So the script waits, one macrotask at a time, until net.client.socket
// has a subscriber, and only then subscribes its own trace. The line names
// the path ("now" or "later") and the count of turns.
//
// `limited` is the code of each `outbound.report_limited` event of the run
// (J26, J28): `socket_channel_silent` when the probe of the start saw no
// publish of client sockets, `module_refused` when the late import failed.
//
// A crash (a key read while the socket connects ends the process with
// SIGSEGV, measure.md N1) prints no line: the parent counts that as a failure.
// This file runs on Node 22.0.0: plain JavaScript, no type stripping. No
// packet leaves this machine.
import { randomBytes } from "node:crypto";
import diagnostics from "node:diagnostics_channel";
import { readFileSync } from "node:fs";
import { createServer } from "node:https";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import tls from "node:tls";
import { fileURLToPath, pathToFileURL } from "node:url";
import { TRANSPORT_CHANNELS, TRANSPORT_GROUP } from "./node-versions-plan.mjs";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
/** The fixtures of the CLI: a CA, a leaf for the address 127.0.0.1, and its key. */
const TLS_DIR = join(ROOT, "packages/cli/test/fixtures/tls");
const CA_FILE = join(TLS_DIR, "ca.crt");
/** Node reads this variable at its start only, so this process cannot set it. */
const CA_ENV = "NODE_EXTRA_CA_CERTS";

if (resolve(process.env[CA_ENV] ?? "") !== CA_FILE) {
  console.error(`node-versions-transport: FAIL set ${CA_ENV}=${CA_FILE}`);
  process.exit(2);
}

// The parent names the two built entries, as the exports map of core resolves
// them. Alone, this file resolves them itself.
const resolveCore = (specifier) =>
  createRequire(join(ROOT, "packages/core/package.json")).resolve(specifier);
const coreFile = process.argv[2] ?? resolveCore("@authtempo/core");
const reportFile = process.argv[3] ?? resolveCore("@authtempo/core/transport-report");

const CHANNELS = Object.values(TRANSPORT_CHANNELS);

let runtimeHasGroup = false;
try {
  tls.createSecureContext({ ecdhCurve: TRANSPORT_GROUP });
  runtimeHasGroup = true;
} catch {
  // OpenSSL refuses the name: this runtime has no ML-KEM.
}

const line = {
  node: process.versions.node,
  openssl: process.versions.openssl ?? null,
  defaultCurve: String(tls.DEFAULT_ECDH_CURVE),
  runtimeHasGroup,
  offer: null,
  offerEvents: 0,
  error: null,
  start: null,
  limited: [],
  hybrid: null,
  classical: null,
};

const { net: NET, connected: CONNECTED } = TRANSPORT_CHANNELS;
/** A guard of a report that never subscribes: a count of turns, not a time. */
const START_TURNS_MAX = 1000;

/**
 * The name of each channel message during the hop that runs now, in its
 * order, and the order of secureConnect, connected, and a microtask queued at
 * secureConnect. The report judges a hop in such a microtask, so `connected`
 * before `microtask` makes it a fetch hop (ruling J22). The hops run one at a
 * time, and nothing else in this process connects, so each message of the
 * window is of that hop.
 */
let trace = [];
let order = [];
const onMessage = (message, name) => {
  trace.push(name);
  if (name === CONNECTED) order.push("connected");
  const socket = message?.socket;
  // No read here: the socket still connects (ruling J15). The listener only notes the time.
  if (name === NET && socket instanceof tls.TLSSocket)
    socket.once("secureConnect", () => {
      order.push("secureConnect");
      queueMicrotask(() => order.push("microtask"));
    });
};

const servers = [];
/** An https server with the curve `curve`, or its defaults, and its port. */
async function serve(key, cert, curve) {
  const server = createServer(
    { key, cert, ...(curve === null ? {} : { ecdhCurve: curve }) },
    (_q, a) => {
      a.writeHead(200, { connection: "close" });
      a.end("ok");
    },
  );
  servers.push(server);
  await new Promise((done, fail) => {
    server.once("error", fail);
    server.listen(0, "127.0.0.1", done);
  });
  return server.address().port;
}

/** Each event that the sink of the app got. */
const events = [];
let stage = "load";
try {
  const { createAuth, createMemoryAdapter } = await import(pathToFileURL(coreFile).href);
  const { reportKeyAgreement } = await import(pathToFileURL(reportFile).href);
  stage = "fixtures";
  const key = readFileSync(join(TLS_DIR, "leaf.key"), "utf8");
  const cert = readFileSync(join(TLS_DIR, "leaf-ip.crt"), "utf8");

  const auth = createAuth({
    baseURL: "https://api.example.com",
    // Fresh for each run, so this file holds no secret (as node-versions.mjs).
    secret: randomBytes(32).toString("hex"),
    trustedOrigins: [],
    storage: createMemoryAdapter(),
    mail: { send: async () => {} },
    observe: { sink: { write: (batch) => void events.push(...batch) } },
  });
  // The report flushes each event, detached. This flush and one macrotask let each write end.
  const settle = async () => {
    await auth.observe.flush();
    await new Promise((done) => setImmediate(done));
  };

  stage = "start";
  const path = typeof process.getBuiltinModule === "function" ? "now" : "later";
  const stop = reportKeyAgreement(auth);
  let turns = 0;
  while (!diagnostics.channel(NET).hasSubscribers && turns < START_TURNS_MAX) {
    await new Promise((done) => setImmediate(done));
    turns += 1;
  }
  line.start = { path, turns };
  if (!diagnostics.channel(NET).hasSubscribers)
    throw new Error(`the report did not subscribe in ${START_TURNS_MAX} turns`);
  for (const name of CHANNELS) diagnostics.subscribe(name, onMessage);
  await settle();
  const offers = events.filter((e) => e.name === "outbound.offer_classical");
  line.offerEvents = offers.length;
  line.offer = offers[0]?.code ?? null;

  /** The answer of the report for the hop to `port`, and the channels of the hop. */
  const hopOf = (port, error) => {
    const hops = events.filter((e) => e.name === "outbound.key_agreement" && e.port === port);
    const first = hops[0];
    return {
      channels: [...trace],
      order: [...order],
      events: hops.length,
      error,
      source: first?.source ?? null,
      host: first?.host ?? null,
      postQuantum: first?.postQuantum ?? null,
      code: first?.code ?? null,
      group: first?.group ?? null,
      tlsVersion: first?.tlsVersion ?? null,
    };
  };

  for (const [side, curve] of [
    ["hybrid", runtimeHasGroup ? TRANSPORT_GROUP : null],
    ["classical", "X25519"],
  ]) {
    stage = side;
    const fetchPort = await serve(key, cert, curve);
    const socketPort = await serve(key, cert, curve);

    trace = [];
    order = [];
    let fetchError = null;
    try {
      const answer = await fetch(`https://127.0.0.1:${fetchPort}/`);
      await answer.text();
    } catch (error) {
      fetchError = String(error?.cause ?? error);
    }
    await settle();
    const fetchHop = hopOf(fetchPort, fetchError);

    trace = [];
    order = [];
    let raw = null;
    let socketError = null;
    try {
      raw = await new Promise((done, fail) => {
        const socket = tls.connect({ port: socketPort, host: "127.0.0.1" });
        socket.once("error", fail);
        // After secureConnect the read is safe (ruling J15).
        socket.once("secureConnect", () => {
          const read = { keyInfo: socket.getEphemeralKeyInfo(), protocol: socket.getProtocol() };
          socket.end();
          done(read);
        });
      });
    } catch (error) {
      socketError = String(error);
    }
    await settle();
    const socketHop = hopOf(socketPort, socketError);
    line[side] = { server: curve ?? "default", raw, fetch: fetchHop, socket: socketHop };
  }
  stop();
} catch (error) {
  line.error = `${stage}: ${String(error?.stack ?? error).split("\n")[0]}`;
}
// J26, J28: each notice of the whole run, also one that came after a fault.
line.limited = events.filter((e) => e.name === "outbound.report_limited").map((e) => e.code);
for (const name of CHANNELS) diagnostics.unsubscribe(name, onMessage);
console.log(JSON.stringify(line));
for (const server of servers) {
  server.closeAllConnections();
  server.close();
}
