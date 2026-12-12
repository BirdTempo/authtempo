// The report on a Node with no process.getBuiltinModule (22.0 to 22.2) whose
// import of a built-in module fails (plan q2 Task 3, re-review R-M1). A
// resolve hook refuses `node:net`, as a loader or a policy can. The call comes
// before the import ends, so it answers a stop function. The failure must
// then send one `outbound.report_limited` event with the code
// `module_refused` (ruling J28), and a later call must throw the runtime text:
// the report is never silent where it seems to run. It prints one JSON line.
// It imports the build.
import diagnostics from "node:diagnostics_channel";
import { registerHooks } from "node:module";

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "node:net") throw new Error("refused by a hook");
    return next(specifier, context);
  },
});
// Node 22.3.0 added process.getBuiltinModule; without it the entry imports its modules.
delete process.getBuiltinModule;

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
const first = typeof reportKeyAgreement(auth);
// Each macrotask lets the import and the flush of the report end; 100 is a bound of turns, not of time.
for (let k = 0; k < 100 && !events.some((e) => e.name === "outbound.report_limited"); k++)
  await new Promise((resolve) => setImmediate(resolve));
await auth.observe.flush();
await new Promise((resolve) => setImmediate(resolve));
let later;
try {
  later = typeof reportKeyAgreement(auth);
} catch (error) {
  later = `${error.name}: ${error.message}`;
}
console.log(
  JSON.stringify({
    first,
    events: events.map(({ name, level, code, rejected }) => ({ name, level, code, rejected })),
    later,
    subscribed: ["net.client.socket", "undici:client:connected"].map(
      (name) => diagnostics.channel(name).hasSubscribers,
    ),
  }),
);
