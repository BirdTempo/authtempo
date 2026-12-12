// The report on a runtime whose `net.client.socket` publishes nothing (plan
// q2 Task 3, rulings J26 and J28), as Node 22.0.0, 22.13.0, 23.4.0, and 24.0.0
// do for a direct `tls.connect` (CI job `node-versions`, 2026-12-12). With the
// argument `silent`, an own `publish` of the channel object hides the method
// of its prototype before the report starts. The child makes one `fetch` and
// one direct `tls.connect` to local servers, then prints one JSON line: the
// notices and the hop events. NODE_EXTRA_CA_CERTS names the fixture CA. It
// imports the build.
import diagnostics from "node:diagnostics_channel";
import { readFileSync } from "node:fs";
import https from "node:https";
import tls from "node:tls";

const silent = process.argv[2] === "silent";
if (silent) diagnostics.channel("net.client.socket").publish = () => {};

const dist = new URL("../../dist/", import.meta.url);
const { createAuth, createMemoryAdapter } = await import(new URL("index.js", dist).href);
const { reportKeyAgreement } = await import(new URL("transport-report.js", dist).href);

const fixtures = new URL("../../../cli/test/fixtures/tls/", import.meta.url);
const KEY = readFileSync(new URL("leaf.key", fixtures), "utf8");
const CERT = readFileSync(new URL("leaf-localhost.crt", fixtures), "utf8");

async function server() {
  const s = https.createServer({ key: KEY, cert: CERT }, (_q, a) => {
    a.writeHead(200, { connection: "close" });
    a.end("ok");
  });
  await new Promise((resolve) => s.listen(0, "127.0.0.1", resolve));
  return s;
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
const fetched = await server();
const direct = await server();
const stop = reportKeyAgreement(auth);
const res = await fetch(`https://localhost:${fetched.address().port}/`);
await res.text();
const socket = tls.connect({
  port: direct.address().port,
  host: "127.0.0.1",
  servername: "localhost",
});
socket.resume();
await new Promise((resolve) => socket.once("secureConnect", resolve));
socket.end();
await new Promise((resolve) => socket.once("close", resolve));
// A detached flush of the report swaps the buffer first: one macrotask after this flush, each write is done.
await auth.observe.flush();
await new Promise((resolve) => setImmediate(resolve));
stop();
const hopsOf = (port) =>
  events
    .filter((e) => e.name === "outbound.key_agreement" && e.port === port)
    .map(({ source, postQuantum }) => ({ source, postQuantum }));
console.log(
  JSON.stringify({
    notices: events
      .filter((e) => e.name === "outbound.report_limited")
      .map(({ level, code, host }) => ({ level, code, host })),
    fetch: hopsOf(fetched.address().port),
    direct: hopsOf(direct.address().port),
  }),
);
for (const s of [fetched, direct]) {
  s.close();
  s.closeAllConnections();
}
