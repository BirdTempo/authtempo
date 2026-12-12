// A fetch through the proxy of the environment, with the hop report on (plan q2
// Task 3, ruling J22). transport-report.test.ts starts it with
// NODE_USE_ENV_PROXY=1, HTTPS_PROXY set to a local proxy, and NODE_EXTRA_CA_CERTS
// set to the fixture CA; the port of the target is its argument (a test helper
// reads no server address from the env: apps/site/test/test-ports.test.ts).
// Node reads the proxy of the environment at start, so each proxy needs its
// own process. It prints one JSON line: the status of the fetch and each hop
// event. It imports the build.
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
const stop = reportKeyAgreement(auth);
const res = await fetch(`https://localhost:${Number(process.argv[2])}/`);
await res.text();
// A detached flush of the report swaps the buffer first: one macrotask after this flush, each write is done.
await auth.observe.flush();
await new Promise((resolve) => setImmediate(resolve));
stop();
const hops = events
  .filter((e) => e.name === "outbound.key_agreement")
  .map(({ host, port, source, postQuantum, tlsVersion, group, code }) => ({
    host,
    port,
    source,
    postQuantum,
    tlsVersion,
    group,
    code,
  }));
console.log(JSON.stringify({ status: res.status, hops }));
