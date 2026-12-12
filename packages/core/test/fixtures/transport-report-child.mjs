// The hop report in a child process (plan q2 Task 3, ruling J15).
// transport-report.test.ts starts it with NODE_EXTRA_CA_CERTS set to the
// fixture CA and reads one JSON line. A key read on a TLS socket that still
// connects ends this process with SIGSEGV (exit 139) on Node 26.10.0 and
// 24.21.0 (measure.md N1). So the line and exit 0 prove that the report read
// no such socket. It imports the build: the test checks that dist is newer
// than src first. Each server listens on 127.0.0.1 only.
import diagnostics from "node:diagnostics_channel";
import { readFileSync } from "node:fs";
import https from "node:https";
import tls from "node:tls";

const dist = new URL("../../dist/", import.meta.url);
const { createAuth, createMemoryAdapter } = await import(new URL("index.js", dist).href);
const { reportKeyAgreement } = await import(new URL("transport-report.js", dist).href);

const fixtures = new URL("../../../cli/test/fixtures/tls/", import.meta.url);
const KEY = readFileSync(new URL("leaf.key", fixtures), "utf8");
const CERT = readFileSync(new URL("leaf-localhost.crt", fixtures), "utf8");

/** An https server that offers the hybrid group only, and its port. */
async function server() {
  const s = https.createServer({ key: KEY, cert: CERT, ecdhCurve: "X25519MLKEM768" }, (_q, a) => {
    a.writeHead(200, { connection: "close" });
    a.end("ok");
  });
  await new Promise((resolve) => s.listen(0, "127.0.0.1", resolve));
  return { server: s, port: s.address().port };
}

const events = [];
const auth = createAuth({
  baseURL: "https://api.example.com",
  secret: "0123456789abcdef0123456789abcdef",
  trustedOrigins: ["https://app.example.com"],
  storage: createMemoryAdapter(),
  mail: { send: async () => {} },
  observe: { sink: { write: (batch) => void events.push(...batch) } },
});

const shapes = { fetch: await server(), socket: await server(), early: await server() };

// "early": a socket that connects before the report starts, so net.client.socket
// showed it to no one. A connector that calls back before the handshake can make
// undici publish such a socket. The report must wait for its handshake.
const early = tls.connect({
  port: shapes.early.port,
  host: "127.0.0.1",
  servername: "localhost",
});
const earlyDone = new Promise((resolve) => early.once("secureConnect", resolve));
const stop = reportKeyAgreement(auth);
diagnostics.channel("undici:client:connected").publish({
  connectParams: { hostname: "localhost", protocol: "https:", port: String(shapes.early.port) },
  socket: early,
});
await earlyDone;
early.end();

// "fetch": the net.client.socket subscriber sees a TLS socket that connects.
const res = await fetch(`https://localhost:${shapes.fetch.port}/`);
await res.text();

// "socket": a direct TLS socket, also seen while it connects.
const direct = tls.connect({
  port: shapes.socket.port,
  host: "127.0.0.1",
  servername: "localhost",
});
await new Promise((resolve) => direct.once("secureConnect", resolve));
direct.end();

// A detached flush of the report swaps the buffer first, so this flush can end
// before that one writes. Each runs on microtasks only: one macrotask later each write is done.
await auth.observe.flush();
await new Promise((resolve) => setImmediate(resolve));
stop();
const hops = Object.entries(shapes).flatMap(([shape, { port }]) =>
  events
    .filter((e) => e.name === "outbound.key_agreement" && e.port === port)
    .map((e) => ({
      shape,
      host: e.host,
      source: e.source,
      postQuantum: e.postQuantum,
      group: e.group,
    })),
);
console.log(JSON.stringify({ hops }));
for (const { server: s } of Object.values(shapes)) {
  s.close();
  s.closeAllConnections();
}
