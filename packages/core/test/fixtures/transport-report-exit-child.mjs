// A background flush in progress at the end of a script (plan q2 Task 3,
// re-review R-M2). The sink write of the report's flush waits on a timer that
// does not hold the process (`unref`), as a sink can. The script then awaits a
// normal `flush()`, as an app does before it ends. That flush must wait for
// the background write. At the exit, this child prints how many writes
// settled. No time is measured. It imports the build.
import { readFileSync } from "node:fs";
import tls from "node:tls";

const dist = new URL("../../dist/", import.meta.url);
const { createAuth, createMemoryAdapter } = await import(new URL("index.js", dist).href);
const { reportKeyAgreement } = await import(new URL("transport-report.js", dist).href);

const fixtures = new URL("../../../cli/test/fixtures/tls/", import.meta.url);
const KEY = readFileSync(new URL("leaf.key", fixtures), "utf8");
const CERT = readFileSync(new URL("leaf-localhost.crt", fixtures), "utf8");

let started = 0;
let settled = 0;
const auth = createAuth({
  baseURL: "https://api.example.com",
  secret: "0123456789abcdef0123456789abcdef",
  trustedOrigins: ["https://app.example.com"],
  storage: createMemoryAdapter(),
  mail: { send: async () => {} },
  observe: {
    sink: {
      write: () => {
        started += 1;
        return new Promise((resolve) => {
          setTimeout(() => {
            settled += 1;
            resolve();
          }, 50).unref();
        });
      },
    },
    flushTimeoutMs: 10_000,
  },
});
// The timers that are open right after the awaited flush: a timer of a flush that stays holds the
// process for flushTimeoutMs after its work (review M2). The server is closed then, so a
// `Timeout` there is a timer of a flush.
let timersAfterFlush = null;
process.on("exit", () => console.log(JSON.stringify({ started, settled, timersAfterFlush })));

const server = tls.createServer({ key: KEY, cert: CERT }, (socket) => socket.end("ok"));
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const stop = reportKeyAgreement(auth);
const socket = tls.connect({
  port: server.address().port,
  host: "127.0.0.1",
  servername: "localhost",
});
socket.resume();
await new Promise((resolve) => socket.once("close", resolve));
server.close();
stop();
// The end of the app: one normal flush, awaited.
await auth.observe.flush();
timersAfterFlush = process.getActiveResourcesInfo().filter((name) => name === "Timeout").length;
