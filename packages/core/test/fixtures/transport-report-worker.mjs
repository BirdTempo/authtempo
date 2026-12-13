// A worker_threads Worker that makes one fetch (plan q2 Task 3, ruling J24).
// A diagnostics channel belongs to its thread, so a report in the main thread
// does not see this hop. With `report: true` the Worker starts its own report.
// It posts the hop events of its own sink. It imports the build.
import { parentPort, workerData } from "node:worker_threads";

const dist = new URL("../../dist/", import.meta.url);
const { createAuth, createMemoryAdapter } = await import(new URL("index.js", dist).href);
const { reportKeyAgreement } = await import(new URL("transport-report.js", dist).href);

const events = [];
const auth = createAuth({
  baseURL: "https://api.example.com",
  secret: "0123456789abcdef0123456789abcdef",
  trustedOrigins: ["https://app.example.com"],
  storage: createMemoryAdapter(),
  mail: { send: async () => {} },
  observe: { sink: { write: (batch) => void events.push(...batch) } },
});
const stop = workerData.report ? reportKeyAgreement(auth) : () => {};
const res = await fetch(`http://127.0.0.1:${workerData.port}/`);
await res.text();
await auth.observe.flush();
await new Promise((resolve) => setImmediate(resolve));
stop();
parentPort.postMessage(
  events
    .filter((e) => e.name === "outbound.key_agreement")
    .map(({ host, port, source, postQuantum, code }) => ({
      host,
      port,
      source,
      postQuantum,
      code,
    })),
);
