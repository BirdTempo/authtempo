// A sink that never settles, and a script that ends (plan q2 Task 3, review M1).
// The report starts a flush that no one awaits. The timer of that flush must
// not hold the process open. At the exit, this child prints the drop counts.
// A flush whose timer held the process ends in a `sink_timeout` drop before
// the exit. A timer that does not hold it leaves the count at 0, and the sink
// write is still pending. No time is measured. It imports the build.
import { readFileSync } from "node:fs";
import tls from "node:tls";

const dist = new URL("../../dist/", import.meta.url);
const { createAuth, createMemoryAdapter } = await import(new URL("index.js", dist).href);
const { reportKeyAgreement } = await import(new URL("transport-report.js", dist).href);

const fixtures = new URL("../../../cli/test/fixtures/tls/", import.meta.url);
const KEY = readFileSync(new URL("leaf.key", fixtures), "utf8");
const CERT = readFileSync(new URL("leaf-localhost.crt", fixtures), "utf8");

let writes = 0;
const auth = createAuth({
  baseURL: "https://api.example.com",
  secret: "0123456789abcdef0123456789abcdef",
  trustedOrigins: ["https://app.example.com"],
  storage: createMemoryAdapter(),
  mail: { send: async () => {} },
  observe: {
    sink: {
      write: () => {
        writes += 1;
        return new Promise(() => {});
      },
    },
    flushTimeoutMs: 10_000,
  },
});
process.on("exit", () => {
  console.log(JSON.stringify({ writes, dropped: auth.observe.stats().dropped }));
});

const server = tls.createServer({ key: KEY, cert: CERT }, (socket) => socket.end("ok"));
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
reportKeyAgreement(auth);
const socket = tls.connect({
  port: server.address().port,
  host: "127.0.0.1",
  servername: "localhost",
});
socket.resume();
await new Promise((resolve) => socket.once("close", resolve));
server.close();
