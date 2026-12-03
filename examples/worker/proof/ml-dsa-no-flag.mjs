// ML-DSA-44 on a Worker without the flag webcrypto_modern_algorithms (plan 17a Task 5).
//
// The start check of core is the one guard of a stored ML-DSA-44 key. Without
// it, the first mint on a runtime without ML-DSA-44 retires the key. So this
// proof runs in the workerd of `wrangler dev`, not in the test pool. It starts
// src/ml-dsa-worker.ts four times on one fresh local D1 database:
//
//   1. wrangler.jsonc, no flag, no key: each request stops, and no key row is written.
//   2. wrangler.ml-dsa.jsonc: the Worker mints, and the token verifies. One key row.
//   3. wrangler.jsonc, no flag, that key: each request stops, and the row does not change.
//      A verifier in the same Worker answers null for the valid token.
//   4. wrangler.ml-dsa.jsonc: the same key signs again.
//
// In the steps 1 and 3 the entry is an argument, so the flags are those of the
// deployed config. Only local processes: nothing is deployed.
import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { decodeJws, isPublicJwk, runtimeHasJwsAlg, verifyJws } from "@authtempo/core/credentials";
import { unstable_readConfig } from "wrangler";

const WORKER_DIR = fileURLToPath(new URL("..", import.meta.url));
const WRANGLER = join(WORKER_DIR, "node_modules/.bin/wrangler");
const NO_FLAG = "wrangler.jsonc";
const WITH_FLAG = "wrangler.ml-dsa.jsonc";
const FLAG = "webcrypto_modern_algorithms";
const ENTRY = "src/ml-dsa-worker.ts";
// The second ConfigError text of packages/core/src/config.ts.
const REFUSAL =
  "jwtMint.alg ML-DSA-44 needs ML-DSA-44 in the Web Crypto of the runtime: Node 24.7 or newer, or the Workers flag webcrypto_modern_algorithms";
// The BASE_URL of both configs. Core checks the origin of a POST against it.
const BASE = "https://example.test";
// What a full run does. A deleted step or check fails the run. Change a number only
// together with the step or the check that it counts.
const REQUIRED_STARTS = 4;
const REQUIRED_CHECKS = 27;
// Fresh for each run, so this file holds no secret. All four starts share it.
const SECRET = randomBytes(32).toString("hex");
// Wide limits for a loaded machine: a start takes about 3 s on a free one.
const START_LIMIT_MS = 60_000;
const STOP_LIMIT_MS = 10_000;
const COMMAND_LIMIT_MS = 120_000;
const FETCH_LIMIT_MS = 20_000;
// CI=1: wrangler takes the default of each question. The hidden banner skips the update
// check of wrangler: its socket can hold the child (seen 2026-10-18).
const ENV = {
  ...process.env,
  CI: "1",
  WRANGLER_SEND_METRICS: "false",
  WRANGLER_HIDE_BANNER: "true",
  NO_COLOR: "1",
};

const persist = mkdtempSync(join(tmpdir(), "authtempo-ml-dsa-"));
const failures = [];
let checks = 0;
let starts = 0;

/** Counts one check. A failed check does not stop the run, so one run shows each fault. */
function check(what, actual, expected) {
  checks += 1;
  if (!isDeepStrictEqual(actual, expected))
    failures.push(`${what}: got ${JSON.stringify(actual)}, expected ${JSON.stringify(expected)}`);
}

// The process group of the running wrangler dev, or null. Wrangler runs in its own group
// (detached), so a Ctrl-C of this script does not reach it. An exit of this script ends it.
let running = null;
function endGroup(signal) {
  try {
    if (running !== null) process.kill(-running, signal);
  } catch {
    // The group ended already.
  }
}
process.on("exit", () => {
  endGroup("SIGKILL");
  rmSync(persist, { recursive: true, force: true, maxRetries: 3 });
});
for (const [signal, code] of [
  ["SIGINT", 130],
  ["SIGTERM", 143],
  ["SIGHUP", 129],
])
  process.on(signal, () => process.exit(code));

/** Runs `use` against `wrangler dev` with one config, and answers the log of the run. */
async function withWorker(config, use) {
  const child = spawn(
    WRANGLER,
    [
      "dev",
      ENTRY,
      "--config",
      config,
      "--ip",
      "127.0.0.1",
      // Port 0: the system picks a free port, and wrangler prints it. The URL comes from
      // the log of this child, so it is never the Worker of another project.
      "--port",
      "0",
      "--inspector-port",
      "0",
      "--persist-to",
      persist,
      "--var",
      `AUTH_SECRET:${SECRET}`,
      "--var",
      "TEST_MODE:1",
    ],
    { cwd: WORKER_DIR, env: ENV, stdio: ["ignore", "pipe", "pipe"], detached: true },
  );
  running = child.pid ?? null;
  // "close" and not "exit": the log is complete only when its pipes end.
  const closed = new Promise((resolve) => child.once("close", resolve));
  let log = "";
  const ready = new Promise((resolve, reject) => {
    const timer = setTimeout(
      () => reject(new Error(`wrangler dev gave no URL in ${START_LIMIT_MS} ms:\n${log}`)),
      START_LIMIT_MS,
    );
    const read = (chunk) => {
      log += String(chunk);
      const url = /Ready on (http:\/\/127\.0\.0\.1:\d+)/.exec(log)?.[1];
      if (url === undefined) return;
      clearTimeout(timer);
      resolve(url);
    };
    child.stdout.on("data", read);
    child.stderr.on("data", read);
    child.once("error", reject);
    child.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`wrangler dev exited ${code} before it answered:\n${log}`));
    });
  });
  try {
    const url = await ready;
    starts += 1;
    await use((path, init = {}) =>
      fetch(`${url}${path}`, {
        redirect: "manual",
        signal: AbortSignal.timeout(FETCH_LIMIT_MS),
        ...init,
        // Core needs the origin for a POST. The cron path of wrangler dev refuses a foreign one.
        headers: { ...(init.method === "POST" ? { origin: BASE } : {}), ...init.headers },
      }),
    );
  } finally {
    // The signal goes to wrangler only, which then stops its workerd. A signal to the whole
    // group looks like a crash of workerd, and wrangler then starts a new one.
    child.kill("SIGTERM");
    const timer = setTimeout(() => endGroup("SIGKILL"), STOP_LIMIT_MS);
    // The pipes end with the last process of the group, so no workerd holds the database
    // of the next start.
    await closed;
    clearTimeout(timer);
    running = null;
  }
  return log;
}

function wrangler(...args) {
  return execFileSync(WRANGLER, [...args, "--local", "--persist-to", persist], {
    cwd: WORKER_DIR,
    env: ENV,
    encoding: "utf8",
    timeout: COMMAND_LIMIT_MS,
  });
}

/** Each column of each key row, read by wrangler and not by the Worker under test. */
function jwkRows() {
  const out = wrangler(
    "d1",
    "execute",
    "DB",
    "--config",
    NO_FLAG,
    "--json",
    "--command",
    "SELECT * FROM ta_jwk ORDER BY id",
  );
  return JSON.parse(out)[0].results;
}

/** The answer of a request that core's start check stops: the status, and the text in the answer. */
async function checkStopped(ask, path, init) {
  const res = await ask(path, init);
  const text = await res.text();
  check(`${path} without the flag`, [res.status, text.includes(REFUSAL)], [500, true]);
}

const verifyBody = (token, keys) => ({ method: "POST", body: JSON.stringify({ token, keys }) });
const runtimeOf = async (ask) => (await ask("/__proof/runtime")).json();
const refusalsIn = (log) => log.split(`ConfigError: ${REFUSAL}`).length - 1;

/** A session by magic link. Answers the cookie header. */
async function signIn(ask) {
  const sent = await ask("/auth/magic-link/request", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "ml-dsa-proof@example.com" }),
  });
  check("the magic link request", sent.status, 200);
  const { link } = await (await ask("/__test/last-link")).json();
  const verified = await ask("/auth/magic-link/verify", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ token: new URL(link).searchParams.get("token") }).toString(),
  });
  check("the magic link verify", verified.status, 302);
  return verified.headers
    .getSetCookie()
    .map((c) => c.split(";")[0])
    .join("; ");
}

async function mint(ask, cookie) {
  const res = await ask("/auth/token", { headers: { cookie } });
  check("GET /auth/token with the flag", res.status, 200);
  return (await res.json()).token;
}

async function main() {
  // Node verifies the tokens of workerd below.
  if (!runtimeHasJwsAlg("ML-DSA-44")) throw new Error("this proof needs Node 24.7 or newer");
  // The second config is a copy of the first one, apart from its entry and the flag. The
  // two path keys name the config file itself, so they always differ.
  const noFlag = unstable_readConfig({ config: join(WORKER_DIR, NO_FLAG) });
  const withFlag = unstable_readConfig({ config: join(WORKER_DIR, WITH_FLAG) });
  const own = new Set(["main", "compatibility_flags", "configPath", "userConfigPath"]);
  const drifted = [...new Set([...Object.keys(noFlag), ...Object.keys(withFlag)])].filter(
    (key) => !own.has(key) && !isDeepStrictEqual(noFlag[key], withFlag[key]),
  );
  check(`the keys that differ in ${NO_FLAG} and ${WITH_FLAG}`, drifted, []);
  check(`the flags of ${WITH_FLAG}`, withFlag.compatibility_flags, [
    ...noFlag.compatibility_flags,
    FLAG,
  ]);

  wrangler("d1", "migrations", "apply", "DB", "--config", NO_FLAG);

  // 1. No flag, and no key.
  let log = await withWorker(NO_FLAG, async (ask) => {
    await checkStopped(ask, "/auth/token");
    // The key set route writes a key with no session, so it is the hard case for "no key row".
    await checkStopped(ask, "/auth/jwks");
    check("SubtleCrypto.supports without the flag", await runtimeOf(ask), {
      supports: "undefined",
    });
  });
  check("the refusals in the log of step 1", refusalsIn(log), 2);
  check("the key rows after a start without the flag", jwkRows(), []);

  // 2. The flag: a mint, and a token that both runtimes verify.
  let cookie = "";
  let token = "";
  let keys = [];
  await withWorker(WITH_FLAG, async (ask) => {
    check("SubtleCrypto.supports with the flag", await runtimeOf(ask), { supports: "function" });
    cookie = await signIn(ask);
    token = await mint(ask, cookie);
    keys = (await (await ask("/auth/jwks")).json()).keys;
    const answer = await (await ask("/__proof/verify", verifyBody(token, keys))).json();
    check(
      "the verifier with the flag",
      [answer.ok, answer.value?.email],
      [true, "ml-dsa-proof@example.com"],
    );
  });
  const decoded = decodeJws(token);
  check("the algorithm of the token", decoded.header.alg, "ML-DSA-44");
  check("the bytes of the signature", decoded.signature.length, 2420);
  check("the key set holds public signing keys", keys.map(isPublicJwk), [true]);
  check("Node verifies the token of workerd", await verifyJws(decoded, keys[0]), true);
  const rows = jwkRows();
  check(
    "the key row after a mint",
    rows.map((r) => [r.id, r.slot, r.retired_at]),
    [[decoded.header.kid, "signing", null]],
  );

  // 3. No flag, and the stored key. The cookie is of a live session, so only the start check stops the mint.
  log = await withWorker(NO_FLAG, async (ask) => {
    await checkStopped(ask, "/auth/token", { headers: { cookie } });
    await checkStopped(ask, "/auth/jwks");
    // The cron sweeps old keys. wrangler dev answers only its outcome, and the text is in the log.
    const cron = await ask("/cdn-cgi/local/scheduled");
    check("the cron without the flag", [cron.status, await cron.text()], [500, "exception"]);
    // The verifier of another Worker that did not get the flag (ruling R10): no throw.
    const answer = await ask("/__proof/verify", verifyBody(token, keys));
    check(
      "the verifier without the flag",
      [answer.status, (await answer.text()).slice(0, 100)],
      [200, '{"ok":true,"value":null}'],
    );
  });
  // One for each request, and one or more for the cron: wrangler 4.148.0 logs a cron error twice.
  check("3 or more refusals in the log of step 3", refusalsIn(log) >= 3, true);
  check("the key row after a start without the flag", jwkRows(), rows);

  // 4. The flag again: the stored key still signs.
  await withWorker(WITH_FLAG, async (ask) => {
    const again = decodeJws(await mint(ask, cookie));
    check("the key of the second mint", again.header.kid, decoded.header.kid);
    check("the second token verifies", await verifyJws(again, keys[0]), true);
  });
  check("the key row after the second mint", jwkRows(), rows);
}

try {
  await main();
} catch (e) {
  failures.push(`the run stopped: ${e instanceof Error ? e.message : String(e)}`);
}
if (starts !== REQUIRED_STARTS || checks !== REQUIRED_CHECKS)
  failures.push(
    `the run made ${starts} starts and ${checks} checks, not ${REQUIRED_STARTS} and ${REQUIRED_CHECKS}`,
  );
if (failures.length > 0) {
  console.error(`ml-dsa-no-flag: FAIL, ${failures.length} faults:\n${failures.join("\n")}`);
  process.exit(1);
}
const workerd = JSON.parse(
  readFileSync(
    createRequire(createRequire(import.meta.url).resolve("wrangler")).resolve(
      "workerd/package.json",
    ),
    "utf8",
  ),
).version;
console.log(
  `ml-dsa-no-flag: PASS, ${checks} checks in ${starts} starts of wrangler dev (workerd ${workerd}, Node ${process.version})`,
);
