// The test of the built packages on one Node version (2026-12-04). The engines
// of the released packages promise Node 22 (22.13 for the packages that use
// node:sqlite), and the other tests run on the pinned Node of CI only. So a
// newer Node API in a built file passed every check. The job node-versions of
// ci.yml builds once and runs this file on each version of PACKAGE_NODES:
//
//   node scripts/node-versions.mjs <version>
//
// The version is the one that must run. Without it, a setup-node step with no
// effect tests the pinned Node again and passes.
//
// On that Node, for each released package that promises it:
// - it loads each public entry through the exports map of the built package;
// - it signs a person in, mints a JWT with each algorithm, and verifies it with
//   @authtempo/verify, on the memory adapter and on SQLite through node:sqlite;
// - it checks ML-DSA-44: core refuses it below ML_DSA_FLOOR and uses it above;
// - it runs the CLI: --version, and check against a local server;
// - it runs the key agreement report of core in a child process against
//   local TLS servers, prints its line, and holds the line to the rules and to
//   the row of this Node (scripts/node-versions-transport.mjs, plan q2 Task 4);
// - from REQUIRE_ESM_FLOOR, it loads each export of core through require() in
//   a child (packages/core/test/fixtures/require-entries.cjs, ruling J23).
//   Below that floor it prints "skipped: no require(esm)" and counts no check.
//
// No check is skipped in silence. The run prints the packages that do not
// promise the Node, and the counts must be the row of REQUIRED_CHECKS.
//
//   node scripts/node-versions.mjs <version> --transport
//
// runs the transport part only, with its 3 checks (TRANSPORT_ONLY_CHECKS): the
// steps of TRANSPORT_NODES, the official builds of versions that only a local
// Homebrew build had measured (ruling J32 of plan q2, 2026-12-13).
// This file runs on Node 22.0.0: no type stripping, and no import.meta.main.
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { closeSync, mkdtempSync, openSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { isDeepStrictEqual } from "node:util";
import {
  compareVersions,
  ML_DSA_FLOOR,
  planOf,
  REQUIRE_ESM_FLOOR,
  TRANSPORT_ONLY_CHECKS,
  transportFailures,
  verdictOf,
} from "./node-versions-plan.mjs";

const [wanted, flag, ...rest] = process.argv.slice(2);
const version = process.versions.node;
if (wanted === undefined || (flag !== undefined && flag !== "--transport") || rest.length > 0) {
  console.error(
    "node-versions: FAIL usage: node scripts/node-versions.mjs <version> [--transport]",
  );
  process.exit(2);
}
/** Ruling J32: the transport part only, for a step of TRANSPORT_NODES. */
const transportOnly = flag === "--transport";
if (wanted !== version) {
  console.error(`node-versions: FAIL this is Node ${version}, not ${wanted}`);
  process.exit(2);
}

// The exit code is 1 until the verdict sets it. Without this handler, an entry
// that calls process.exit(0) at its load, or leaves no event, ends the run with
// no verdict, and the step passes (review I1). The handler is the first one, so
// it runs before any handler of an entry.
let verdictPrinted = false;
process.on("exit", () => {
  if (verdictPrinted) return;
  console.error(`node-versions: FAIL node=${version} the process ended with no verdict`);
  process.exitCode = 1;
});

// The ConfigError text of packages/core/src/config.ts. node-versions.test.ts holds the two together.
const REFUSAL =
  "jwtMint.alg ML-DSA-44 needs ML-DSA-44 in the Web Crypto of the runtime: Node 24.7 or newer, or the Workers flag webcrypto_modern_algorithms";
/** The length of a JWS signature in bytes: it shows which algorithm signed. */
const SIGNATURE_BYTES = { EdDSA: 64, ES256: 64, RS256: 256, "ML-DSA-44": 2420 };
const FILES = "https://files.example.com";
// Fresh for each run, so this file holds no secret.
const SECRET = randomBytes(32).toString("hex");
const EMAIL = "ada@example.com";
/** A guard of a hung CLI. A run takes less than 1 second on a free machine. */
const CLI_LIMIT_MS = 60_000;

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));
const released = new Set(readJson(join(ROOT, ".changeset/config.json")).fixed[0]);
/** Each released package by its name, with its folder. */
const packages = new Map();
for (const folder of readdirSync(join(ROOT, "packages")).sort()) {
  const dir = join(ROOT, "packages", folder);
  let manifest;
  try {
    manifest = readJson(join(dir, "package.json"));
  } catch {
    continue;
  }
  if (released.has(manifest.name)) packages.set(manifest.name, { dir, manifest });
}

const failures = [];
let checks = 0;
let entries = 0;

/** Counts one check. A failed check does not stop the run, so one run shows each fault. */
function check(what, actual, expected) {
  checks += 1;
  if (!isDeepStrictEqual(actual, expected))
    failures.push(`${what}: got ${JSON.stringify(actual)}, expected ${JSON.stringify(expected)}`);
}

/** Runs one part. A throw ends the part only, and the count then shows the lost checks. */
async function part(what, run) {
  try {
    await run();
  } catch (error) {
    failures.push(`${what} stopped: ${String(error?.stack ?? error)}`);
  }
}

/**
 * The module of a public entry, from the dist folder. The package resolves its
 * own name, so the exports map of its package.json decides, as in an app. The
 * exports of the released packages have the conditions types and default only.
 */
function load(specifier) {
  const [scope, name] = specifier.split("/");
  const { dir } = packages.get(`${scope}/${name}`);
  const file = createRequire(join(dir, "package.json")).resolve(specifier);
  return import(pathToFileURL(file).href);
}

/** The storage of one flow, and the function that ends it. */
const stores = {
  memory: async () => {
    const { createMemoryAdapter } = await load("@authtempo/core");
    return { options: { storage: createMemoryAdapter() }, close() {} };
  },
  sqlite: async (file) => {
    const { DatabaseSync } = await import("node:sqlite");
    const { applySqliteMigrations, createSqliteAdapter, createSqliteLimiter } = await load(
      "@authtempo/adapter-sqlite",
    );
    const { nodeSqlite } = await load("@authtempo/adapter-sqlite/node");
    // Mode 0600, as the SQLite guide says: the file holds secrets.
    closeSync(openSync(file, "a", 0o600));
    const db = new DatabaseSync(file);
    db.exec("PRAGMA busy_timeout = 5000");
    const driver = nodeSqlite(db);
    await applySqliteMigrations(driver);
    return {
      options: { storage: createSqliteAdapter(driver), limiter: createSqliteLimiter(driver) },
      close: () => db.close(),
    };
  },
};

/** An app on `store`. Its mail list holds each message that core sends. */
async function makeApp(base, store, extra) {
  const { createAuth } = await load("@authtempo/core");
  const mail = [];
  const auth = createAuth({
    baseURL: base,
    secret: SECRET,
    trustedOrigins: [],
    mail: { send: async (message) => void mail.push(message) },
    clientIp: () => "192.0.2.1",
    ...store.options,
    ...extra,
  });
  return { auth, mail };
}

/** A sign-in by magic link, a mint with `alg`, and a verify: six checks. */
async function signInAndMint(where, store, alg) {
  const base = "https://api.example.com";
  const { auth, mail } = await makeApp(base, store, { jwtMint: { alg, audience: [FILES] } });
  const ask = (path, headers = {}, body) =>
    auth.handle(
      new Request(`${base}/auth${path}`, {
        method: body === undefined ? "GET" : "POST",
        headers: { "content-type": "application/json", origin: base, ...headers },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      }),
    );
  const sent = await ask("/magic-link/request", {}, { email: EMAIL });
  check(`${where}: the magic link request`, sent.status, 200);
  const token = /token=([A-Za-z0-9_-]+)/.exec(mail.at(-1)?.text ?? "")?.[1];
  const verified = await ask("/magic-link/verify", {}, { token });
  const cookie = (verified.headers.getSetCookie()[0] ?? "").split(";")[0] ?? "";
  check(
    `${where}: the session cookie of the sign-in`,
    [verified.status, cookie.split("=")[0]],
    [200, "__Host-tempo_session"],
  );
  const session = await (await ask("/session", { cookie })).json();
  check(`${where}: the person of the session`, session.user?.email, EMAIL);

  const minted = (await (await ask("/token", { cookie })).json()).token;
  const { decodeJws } = await load("@authtempo/core/credentials");
  const jws = decodeJws(minted);
  check(
    `${where}: the algorithm and the signature of the JWT`,
    [jws.header.alg, jws.signature.length],
    [alg, SIGNATURE_BYTES[alg]],
  );
  const { createVerifier } = await load("@authtempo/verify");
  const verifier = createVerifier({
    issuer: `${base}/auth`,
    audience: FILES,
    // No network: the verifier reads the key set from the app in this process.
    fetch: async (input, init) => auth.handle(new Request(input, init)),
  });
  const verify = async (bearer) =>
    verifier.verifyRequest(
      new Request(`${FILES}/`, { headers: { authorization: `Bearer ${bearer}` } }),
    );
  const good = await verify(minted);
  check(
    `${where}: the verifier accepts the JWT`,
    [good.ok, good.value?.kind, good.value?.userId],
    [true, "session-jwt", session.user?.id],
  );
  // One other byte in the middle of the signature. The verifier must refuse it.
  const at = minted.length - 20;
  const changed = `${minted.slice(0, at)}${minted[at] === "A" ? "B" : "A"}${minted.slice(at + 1)}`;
  check(`${where}: the verifier refuses a changed JWT`, await verify(changed), {
    ok: true,
    value: null,
  });
}

/** Core must refuse ML-DSA-44 at the start, with its exact text: one check. */
async function refuseMlDsa(where, store) {
  const { ConfigError } = await load("@authtempo/core");
  let error = null;
  try {
    await makeApp("https://api.example.com", store, { jwtMint: { alg: "ML-DSA-44" } });
  } catch (e) {
    error = e;
  }
  check(
    `${where}: core refuses ML-DSA-44`,
    [error instanceof ConfigError, error?.message],
    [true, REFUSAL],
  );
}

/** One run of the file `bin` on this Node, with `env` added to the environment. */
function runCli(bin, args, env = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [bin, ...args], {
      env: { ...process.env, NO_COLOR: "1", ...env },
      stdio: ["ignore", "pipe", "pipe"],
      timeout: CLI_LIMIT_MS,
    });
    let out = "";
    let err = "";
    child.stdout.on("data", (chunk) => {
      out += chunk;
    });
    child.stderr.on("data", (chunk) => {
      err += chunk;
    });
    child.once("error", reject);
    child.once("close", (status, signal) => resolve({ status, signal, out, err }));
  });
}

/**
 * The key agreement report of core on this Node: three checks. The child
 * imports the two built entries that the exports map of core names. A child
 * that crashes or prints no line fails here: it is never a skip (ruling J15:
 * a key read while a socket connects ends the process with SIGSEGV).
 */
async function transport() {
  const { dir } = packages.get("@authtempo/core");
  const resolveCore = (specifier) => createRequire(join(dir, "package.json")).resolve(specifier);
  const ran = await runCli(
    join(ROOT, "scripts/node-versions-transport.mjs"),
    [resolveCore("@authtempo/core"), resolveCore("@authtempo/core/transport-report")],
    { NODE_EXTRA_CA_CERTS: join(ROOT, "packages/cli/test/fixtures/tls/ca.crt") },
  );
  const lines = ran.out.split("\n").filter((text) => text.trim() !== "");
  for (const text of lines) console.log(`node-versions: transport ${text}`);
  // The stderr too: a warning of Node or a line of core there is a fact of this Node.
  for (const text of ran.err.split("\n").filter((t) => t.trim() !== ""))
    console.log(`node-versions: transport stderr ${text}`);
  check("the transport child exit", [ran.status, ran.signal], [0, null]);
  check("the transport child lines", lines.length, 1);
  let line = null;
  try {
    line = JSON.parse(lines[0] ?? "null");
  } catch {
    // Not JSON: the rules name the line as no object.
  }
  check("the transport rules", transportFailures(line, version), []);
}

/**
 * require() of each export of core in a CommonJS child: one check (ruling
 * J23). The fixture of the core tests is the one list of how an app does it:
 * the package resolves its own name, so the exports map decides. It prints
 * one JSON line of each export with "ok" or the error code.
 */
async function requireCore() {
  const { dir, manifest } = packages.get("@authtempo/core");
  const ran = await runCli(join(dir, "test/fixtures/require-entries.cjs"), []);
  console.log(`node-versions: require ${ran.out.trim()}`);
  let out = null;
  try {
    out = JSON.parse(ran.out);
  } catch {
    // Not JSON: the check shows the null.
  }
  const ok = Object.fromEntries(Object.keys(manifest.exports).map((entry) => [entry, "ok"]));
  check("the require() of each export of core", [ran.status, out], [0, ok]);
}

/** The CLI on a SQLite app behind a real local server: four checks. */
async function cli(dir) {
  const { dir: cliDir, manifest } = packages.get("@authtempo/cli");
  const bin = join(cliDir, manifest.bin.authtempo);
  const shown = await runCli(bin, ["--version"]);
  check(
    "the CLI --version",
    [shown.status, shown.out.startsWith(`authtempo ${manifest.version} (schema version `)],
    [0, true],
  );

  const file = join(dir, "cli.db");
  const store = await stores.sqlite(file);
  let handle = null;
  const server = createServer(async (req, res) => {
    try {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const hasBody = req.method !== "GET" && req.method !== "HEAD";
      const answer = await handle(
        new Request(new URL(req.url, "http://127.0.0.1"), {
          method: req.method,
          headers: Object.entries(req.headers).map(([k, v]) => [k, String(v)]),
          ...(hasBody ? { body: Buffer.concat(chunks) } : {}),
        }),
      );
      for (const [name, value] of answer.headers)
        if (name !== "set-cookie") res.setHeader(name, value);
      const cookies = answer.headers.getSetCookie();
      if (cookies.length > 0) res.setHeader("set-cookie", cookies);
      res.writeHead(answer.status);
      res.end(Buffer.from(await answer.arrayBuffer()));
    } catch (error) {
      res.writeHead(500).end(String(error));
    }
  });
  // Port 0: the system picks a free port, so the CLI reads this server only.
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  try {
    const base = `http://127.0.0.1:${server.address().port}`;
    const { auth } = await makeApp(base, store, { jwtMint: { audience: [FILES] } });
    handle = (request) => auth.handle(request);
    const args = ["check", base, "--json", "--target", "sqlite", "--file", file];
    const checked = await runCli(bin, args);
    const report = JSON.parse(checked.out || "null");
    check(`the CLI check (stderr: ${checked.err.trim()})`, checked.status, 0);
    check(
      "the results of the CLI check",
      report?.checks.map((c) => [c.id, c.code === null ? c.status : `${c.status} ${c.code}`]),
      [
        ["https", "pass"],
        ["key_agreement", "skip no_tls"],
        ["mount", "pass"],
        ["origin_rule", "pass"],
        ["cookie", "pass"],
        ["jwks", "pass"],
        ["well_known", "skip oauth_off"],
        ["schema_version", "pass"],
        ["schema_shape", "pass"],
        ["ready", "skip readiness_off"],
      ],
    );
    check("the count of the CLI check", report?.summary, { run: 10, pass: 7, fail: 0, skip: 3 });
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    store.close();
  }
}

const plan = planOf(
  version,
  [...packages.values()].map((p) => p.manifest),
);
for (const name of released)
  if (!packages.has(name)) failures.push(`${name} is released, and is not a package folder`);

for (const specifier of transportOnly ? [] : plan.entries) {
  entries += 1;
  let error = null;
  try {
    await load(specifier);
  } catch (e) {
    error = String(e).split("\n")[0];
  }
  check(`the load of ${specifier}`, error, null);
}

const dir = mkdtempSync(join(tmpdir(), "authtempo-node-versions-"));
try {
  // The version decides, not a probe of the runtime: a probe with a fault would hide the fault.
  const mlDsa = compareVersions(version, ML_DSA_FLOOR) >= 0;
  const algs = ["EdDSA", "ES256", "RS256", ...(mlDsa ? ["ML-DSA-44"] : [])];
  const promised = new Set(plan.promised);
  // J32: a transport-only step runs no flow, no CLI, and no require check.
  const storeNames = transportOnly
    ? []
    : ["memory", ...(promised.has("@authtempo/adapter-sqlite") ? ["sqlite"] : [])];
  for (const name of storeNames) {
    const withStore = (file, run) => async () => {
      const store = await stores[name](join(dir, file));
      try {
        await run(store);
      } finally {
        store.close();
      }
    };
    for (const alg of algs) {
      const where = `${name} ${alg}`;
      await part(
        where,
        withStore(`${alg}.db`, (store) => signInAndMint(where, store, alg)),
      );
    }
    if (!mlDsa)
      await part(
        name,
        withStore("refuse.db", (store) => refuseMlDsa(name, store)),
      );
  }
  if (!transportOnly && promised.has("@authtempo/cli")) await part("the CLI", () => cli(dir));
  // Core promises each Node of the job, so the part runs on each; the counts hold that.
  if (promised.has("@authtempo/core")) await part("the transport report", transport);
  // The version decides, as for ML-DSA: a probe with a fault would hide the fault.
  if (!transportOnly && promised.has("@authtempo/core")) {
    if (compareVersions(version, REQUIRE_ESM_FLOOR) >= 0)
      await part("the require of core", requireCore);
    else console.log(`node-versions: require skipped: no require(esm) before ${REQUIRE_ESM_FLOOR}`);
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}

for (const text of plan.notPromised) console.log(`node-versions: not promised: ${text}`);
const verdict = verdictOf(
  { version, packages: plan.promised.length, entries, checks, failures },
  transportOnly
    ? {
        from: version,
        packages: plan.promised.length,
        entries: 0,
        checks: TRANSPORT_ONLY_CHECKS,
      }
    : plan.required,
);
console.log(verdict.line);
for (const failure of verdict.failures) console.log(`  ${failure}`);
verdictPrinted = true;
// An exit handler of an entry must not change the code of the verdict.
process.removeAllListeners("exit");
process.exit(verdict.code);
