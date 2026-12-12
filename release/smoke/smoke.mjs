// The consumer smoke of plan 12j (spec 33 item 6). The dry run copies this
// folder out of the repository, installs each release tarball into it offline,
// and runs `node smoke.mjs <repository>/.changeset/config.json <phase>`. So each
// import resolves from node_modules, as in an app, and never from the workspace.
//
// The argument gives the released list, fixed[0] of the file. The installed
// @authtempo packages must be that list, so a dry run that installs 23 of 24
// packages fails.
//
// For each @authtempo dependency of package.json, it imports each entry of the
// exports map. An entry of exempt.json needs a runtime that plain Node does
// not give: React, Electron, a browser, or workerd. For such an entry, the
// smoke checks that its target file exists, and does not import it.
//
// The conformance kits of core and client import vitest, an optional peer of
// each package (ruling 14 of the plan 12j lane). kits.json names each kit entry
// and the package that it needs. The smoke runs in two phases (ruling 45):
//
// - apps: the dry run installs no devDependencies of this folder, as an app
//   that runs no kit. Each entry that is not a kit must load. Each kit must
//   fail with "Cannot find package" of its tool, so kits.json names no entry
//   that loads without the tool. A main entry that imports vitest fails here.
// - kits: the dry run installs the devDependencies, as an adapter, a limiter,
//   or an SDK does for its test run. Each kit must load.
//
// In the apps phase, it runs `authtempo --help` of the packed CLI. Then it
// does the tutorial path for each stack of STACKS of the packed CLI (Task 6
// of the tutorials plan, 2026-12-12): `authtempo init <tmp>/<stack> --stack
// <stack> --json`, the checks of the scaffold, and each step that init
// prints, in order. After the install it runs `pnpm typecheck`. Before the
// start step it runs `pnpm test` of the scaffold: the copy of the secrets file
// and the secret step are done then, as for a reader (finding F1 of T11). The
// start step must answer the path of the printed check (GET /auth/health) with
// 200 and a session read with 401. Then it does the first sign-in of the README
// of the scaffold (ruling T11 of the tutorials plan): the printed request of a
// magic link, the link from the console line of the local mail transport, the
// verify, and GET of the person with the session cookie.
// A printed step with no rule in runStep fails the stack, so a new step of
// init fails here until the smoke can run it. The line counts cli=<help and
// each init>, scaffolds, typecheck, started, signins, and tested. Each of the
// last five must be the count of STACKS.
//
// The smoke runs each printed step as printed (ruling Q3 of the tutorials
// plan, Task 5). It changes only what the release machine needs, and each
// item has its reason at its code:
// - the docker run step and the wait step: a new database on the Postgres of
//   the run (TEMPO_AUTH_PG_URL) stands in for the container, after a check
//   of the command (dockerRunFaults). Each later place that names the address
//   of that step (LOCAL_POSTGRES_URL of the packed CLI) gets the address of
//   the new database, after a check that it names it;
// - pnpm install gets --offline, and the overrides that name the tarballs go
//   at the end of the scaffold's own pnpm-workspace.yaml, whose allowBuilds
//   stays as init wrote it (a scaffold with no allowBuilds fails, as the
//   printed install of a reader fails);
// - each start gets a free port in place of the default port, and BASE_URL of
//   that port in its .env or .dev.vars, after a check that the file names the
//   origin of the printed check.
// The check request of the packed CLI (STACK_INFO[stack].check) is the first
// request of the start. No reader step is missing from this list.
//
// In the apps phase, it also starts the packed MCP server as an editor starts
// it: `authtempo-mcp --root <a new folder>` on stdio. It sends initialize, one
// docs.search, and one call of the tool scaffold, and each must answer. The
// tarballs of 0.1.0 to 0.9.0 held no docs index, and their binary stopped at
// its start (task 8 of the agent docs plan, 2026-12-12). The MCP part sets no
// timer. A binary that never answers holds this step until the step limit of
// the dry run ends it.
import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import { connect, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = fileURLToPath(new URL(".", import.meta.url));
const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));
const own = readJson(join(here, "package.json"));
/** { "<package>": { "<export subpath>": "<reason>" } } */
const exempt = readJson(join(here, "exempt.json"));
/** { "<package>": { "<export subpath>": "<the package that the kit needs>" } } */
const kits = readJson(join(here, "kits.json"));
const PHASES = ["apps", "kits"];
const phase = process.argv[3];
/**
 * --no-scaffolds: the apps phase runs init and its checks for each stack, and
 * no install, typecheck, or start. Only the dry run inside release:check at
 * the tag gives it: the step "Dry run the tarballs" of the same job runs the
 * whole scaffold part on the tarballs that npm receives (fix round 1 of Task 6
 * of the tutorials plan, ruling T2). The summary line then says skipped.
 */
const FLAGS = process.argv.slice(4);
const NO_SCAFFOLDS = FLAGS.includes("--no-scaffolds");

const failures = [];
const names = Object.keys({ ...own.dependencies, ...own.devDependencies })
  .filter((n) => n.startsWith("@authtempo/"))
  .sort();

const config = process.argv[2];
/** @type {string[]} */
const released = config === undefined ? [] : (readJson(config).fixed?.[0] ?? []);
if (config === undefined)
  failures.push("give the path of .changeset/config.json, whose fixed[0] is the released list");
else {
  if (released.length === 0) failures.push(`${config}: fixed[0] names no package`);
  if (names.length !== released.length)
    failures.push(
      `the smoke installs ${names.length} packages, and the group releases ${released.length}`,
    );
  for (const name of released)
    if (!names.includes(name)) failures.push(`${name}: released, and not installed`);
  for (const name of names)
    if (!released.includes(name)) failures.push(`${name}: installed, and not released`);
}

if (!PHASES.includes(phase)) failures.push(`give the phase, one of ${PHASES.join(", ")}`);
for (const flag of FLAGS)
  if (flag !== "--no-scaffolds") failures.push(`unknown argument ${flag}; give --no-scaffolds`);

let entries = 0;
let exempted = 0;
let kitCount = 0;
/** The kits that the apps phase loads last, each with the package that it needs. */
const deferred = [];

/** The file of an export entry that Node loads: the default, import, or node condition. */
function targetOf(entry) {
  if (typeof entry === "string") return entry;
  if (entry === null || typeof entry !== "object") return null;
  for (const key of ["node", "import", "default"])
    if (key in entry) {
      const t = targetOf(entry[key]);
      if (t !== null) return t;
    }
  return null;
}

for (const [name, subpaths] of Object.entries(exempt))
  for (const [subpath, reason] of Object.entries(subpaths))
    if (typeof reason !== "string" || reason.trim() === "")
      failures.push(`exempt.json: ${name} ${subpath} has no reason`);
const tools = new Set();
for (const [name, subpaths] of Object.entries(kits))
  for (const [subpath, tool] of Object.entries(subpaths)) {
    if (typeof tool !== "string" || tool.trim() === "")
      failures.push(`kits.json: ${name} ${subpath} names no package`);
    else tools.add(tool);
    if (exempt[name] !== undefined && subpath in exempt[name])
      failures.push(`${name} ${subpath} is in exempt.json and in kits.json`);
  }
/**
 * Where the install of this app holds `tool`, or null. pnpm puts each package
 * of an install under node_modules/.pnpm, and hoists each one into its hidden
 * node_modules/.pnpm/node_modules. A dependency then resolves the tool from
 * there, so a copy that a dependency brings counts too (rr-task3b N1 of plan 12j).
 */
function installedAt(tool) {
  if (existsSync(join(here, "node_modules", tool))) return "node_modules";
  const store = join(here, "node_modules", ".pnpm");
  if (existsSync(join(store, "node_modules", tool))) return "the hidden hoist of pnpm";
  const folder = `${tool.replace("/", "+")}@`;
  if (existsSync(store) && readdirSync(store).some((f) => f.startsWith(folder)))
    return "the store folder of pnpm";
  return null;
}
// A tool in the apps phase would let a main entry load through it.
if (phase === "apps")
  for (const tool of tools) {
    const at = installedAt(tool);
    if (at !== null)
      failures.push(`${tool} is installed in ${at}, so the apps phase proves nothing`);
  }
if (phase === "kits")
  for (const tool of tools)
    if (own.devDependencies?.[tool] === undefined)
      failures.push(`${tool}: a kit needs it, and package.json has no devDependency on it`);

for (const name of names) {
  const dir = join(here, "node_modules", name);
  const manifest = readJson(join(dir, "package.json"));
  const map =
    typeof manifest.exports === "string" ? { ".": manifest.exports } : (manifest.exports ?? {});
  const subpaths = Object.keys(map);
  if (subpaths.length === 0) failures.push(`${name} has no exports map`);
  const skip = exempt[name] ?? {};
  const kit = kits[name] ?? {};
  for (const subpath of Object.keys(skip))
    if (!(subpath in map)) failures.push(`exempt.json: ${name} has no export ${subpath}`);
  for (const subpath of Object.keys(kit))
    if (!(subpath in map)) failures.push(`kits.json: ${name} has no export ${subpath}`);
  for (const subpath of subpaths) {
    const specifier = subpath === "." ? name : `${name}${subpath.slice(1)}`;
    if (subpath in kit) {
      kitCount++;
      if (phase === "apps") deferred.push([specifier, kit[subpath]]);
      else {
        entries++;
        try {
          await import(specifier);
        } catch (error) {
          failures.push(`${specifier} does not load: ${String(error).split("\n")[0]}`);
        }
      }
      continue;
    }
    if (phase !== "apps") continue;
    if (subpath in skip) {
      exempted++;
      const target = targetOf(map[subpath]);
      if (target === null || !existsSync(join(dir, target)))
        failures.push(`${specifier} is exempt, and its target ${target} is not in the package`);
      continue;
    }
    entries++;
    try {
      await import(specifier);
    } catch (error) {
      failures.push(`${specifier} does not load: ${String(error).split("\n")[0]}`);
    }
  }
}
for (const name of Object.keys(kits))
  if (!names.includes(name)) failures.push(`kits.json: ${name} is not installed`);

// The kits of the apps phase load last. A kit that fails to link leaves no
// other entry of this run half loaded.
for (const [specifier, tool] of deferred) {
  let error = null;
  try {
    await import(specifier);
  } catch (e) {
    error = e;
  }
  if (error === null) failures.push(`${specifier} is a kit, and loads with no ${tool}`);
  else if (!String(error).includes(`Cannot find package '${tool}'`))
    failures.push(
      `${specifier} fails with no ${tool} for another cause: ${String(error).split("\n")[0]}`,
    );
}
if (names.length === 0) failures.push("package.json names no @authtempo package");

// The packed CLI, run as an app runs it, in the apps phase only.
let cliRuns = 0;
/** The stacks whose scaffold passed checkInit, passed pnpm typecheck, and answered both requests. */
let scaffolds = 0;
let typechecked = 0;
let started = 0;
/** The stacks whose started app passed the first sign-in of its README (ruling T11). */
let signins = 0;
/** The stacks whose own test passed before the start (finding F1 of T11). */
let tested = 0;
/** The files that init wrote for each stack. The MCP part compares the tool scaffold with them. */
const initFiles = new Map();

/**
 * The allowed form of the docker run step, one pattern and one text for each
 * word (review 2 of Task 5, R2-M7). Each other flag, such as a second -p or
 * --network host, changes the count of the words or a word of this list.
 */
const DOCKER_FORM = [
  [/^docker$/, "docker"],
  [/^run$/, "run"],
  [/^-d$/, "-d"],
  [/^--name$/, "--name"],
  [/^[A-Za-z0-9][\w.-]*$/, "<name>"],
  [/^-e$/, "-e"],
  [/^POSTGRES_USER=\S+$/, "POSTGRES_USER=<user>"],
  [/^-e$/, "-e"],
  [/^POSTGRES_PASSWORD=\S+$/, "POSTGRES_PASSWORD=<password>"],
  [/^-e$/, "-e"],
  [/^POSTGRES_DB=\S+$/, "POSTGRES_DB=<database>"],
  [/^-p$/, "-p"],
  [/^127\.0\.0\.1:\d+:5432$/, "127.0.0.1:<port>:5432"],
  [/^postgres:\d+\.\d+(?:\.\d+)?-alpine$/, "postgres:<x.y>-alpine"],
];

/**
 * The origin of wrangler dev with no flag: port 8787 on localhost (wrangler
 * 4.148.0, wrangler-dist/cli.js, read 2026-12-12). The check request of a
 * Worker stack must name it, as a reader runs `pnpm dev` with no flag.
 */
const WRANGLER_ORIGIN = "http://localhost:8787";

/**
 * The limits of the children of the scaffold part, in ms. Each one ends the
 * process group of its child. On 2026-12-12, on one host with 18 cores and a
 * 1-minute load of 13 to 46, the offline install of a scaffold took at most
 * 3 s, its typecheck 1 s, a D1 migration 16 s, and a start with its two
 * requests and its stop 4 s. The whole scaffold part took 68 s (log:
 * the report of Task 6 of the tutorials plan). The limits leave room for a
 * cold store and a 4-core runner. The step limit of the dry run, 20 minutes,
 * ends a smoke that hangs in more than one child. Only a
 * test sets AUTHTEMPO_SMOKE_START_MS: the dry run gives no such key to the
 * smoke (KEPT_ENV of dry-run.ts), so a release run keeps 90 s.
 */
const LIMITS = {
  init: 60_000,
  install: 300_000,
  typecheck: 180_000,
  step: 120_000,
  start: Number(process.env.AUTHTEMPO_SMOKE_START_MS ?? 90_000),
  // The own test of a scaffold: the Workers pool with its migrations, or the e2e of Node and Bun.
  test: 300_000,
  stop: 10_000,
  // Below STEP_TIMEOUT_MS of scripts/release/src/lib/run-sync.ts, 20 minutes.
  // A test sets AUTHTEMPO_SMOKE_TOTAL_MS, as for the start.
  total: Number(process.env.AUTHTEMPO_SMOKE_TOTAL_MS ?? 900_000),
};

/** The Postgres of the run. The dry run gives it to this child only. */
const PG_URL = process.env.TEMPO_AUTH_PG_URL;
const PG_MISSING = "TEMPO_AUTH_PG_URL is not set, so no Postgres stack can start";

/**
 * The env of each child of the scaffold part: the env of the smoke with no
 * TEMPO_AUTH_PG_URL. A stack gets the address of its own database only.
 */
const appEnv = { ...process.env, NO_COLOR: "1" };
delete appEnv.TEMPO_AUTH_PG_URL;
delete appEnv.AUTHTEMPO_SMOKE_START_MS;
delete appEnv.AUTHTEMPO_SMOKE_TOTAL_MS;

/** A measured time, such as 1.2. */
const seconds = (ms) => (ms / 1000).toFixed(1);
/** A limit, such as 90 s. */
const limitText = (ms) => `${ms / 1000} s`;
const nonEmpty = (text) =>
  text
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l !== "");
/** The first four lines of stderr, or the last line of stdout: pnpm names the package on the lines after the code. */
const errorText = (r) => {
  const err = nonEmpty(r.stderr).slice(0, 4);
  const text = err.length > 0 ? err.join(" | ") : (nonEmpty(r.stdout).at(-1) ?? "no output");
  return text.length > 800 ? `${text.slice(0, 800)}...` : text;
};

/** Sends `signal` to each process of the group of `pid`. A group that is gone is no error. */
function signalGroup(pid, signal) {
  try {
    process.kill(-pid, signal);
  } catch {}
}

/** True while a process of the group of `pid` lives. */
function groupAlive(pid) {
  try {
    process.kill(-pid, 0);
    return true;
  } catch {
    return false;
  }
}

/**
 * Each process of this user whose command names the folder `app`, as [pid,
 * command], from ps of macOS and of Linux. The smoke process itself is never
 * one. The smoke only reports such a process: it stops a process only by the
 * pid or the process group of a child that it started.
 */
function processesOf(app) {
  const r = spawnSync("ps", ["-axo", "pid=,uid=,command="], { encoding: "utf8", timeout: 10_000 });
  const uid = process.getuid?.();
  return nonEmpty(r.stdout ?? "")
    .map((line) => /^(\d+)\s+(\d+)\s+(.*)$/.exec(line))
    .filter(
      (m) =>
        m !== null &&
        Number(m[1]) !== process.pid &&
        (uid === undefined || Number(m[2]) === uid) &&
        m[3].includes(`${app}/`),
    )
    .map((m) => [Number(m[1]), m[3]]);
}

/**
 * The process group of each child of the scaffold part that has not ended.
 * Each child starts with detached: true, so a Ctrl-C of the terminal does
 * not reach it. The cleanup of a signal ends each group of this set.
 */
const liveGroups = new Set();
/** True from the start of the cleanup of a signal or of the total limit. No new child starts. */
let ending = false;

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

/** Waits for `ok` to give true, at most `ms`. Answers the last value of `ok`. */
async function until(ok, ms) {
  const end = Date.now() + ms;
  for (;;) {
    if (await ok()) return true;
    if (Date.now() >= end) return false;
    await sleep(100);
  }
}

/** True when a process accepts a connection on the port. */
const listens = (port) =>
  new Promise((done) => {
    const socket = connect({ host: "127.0.0.1", port });
    socket.once("connect", () => {
      socket.destroy();
      done(true);
    });
    socket.once("error", () => done(false));
  });

/** A port where nothing listens now. */
const freePort = () =>
  new Promise((done, fail) => {
    const server = createServer();
    server.once("error", fail);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => done(port));
    });
  });

/**
 * Runs one child in its own process group, and collects its output. At `ms`
 * the group gets SIGKILL. After the child ends, each process left in its
 * group gets SIGKILL too, so no step leaves a process behind.
 */
function runLimited(cmd, args, cwd, env, ms) {
  if (ending)
    return Promise.resolve({ status: null, stdout: "", stderr: "the smoke ends", timedOut: false });
  return new Promise((done) => {
    const child = spawn(cmd, args, { cwd, env, detached: true, stdio: ["ignore", "pipe", "pipe"] });
    liveGroups.add(child.pid);
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    child.stdout.setEncoding("utf8").on("data", (d) => {
      stdout += d;
    });
    child.stderr.setEncoding("utf8").on("data", (d) => {
      stderr += d;
    });
    const timer = setTimeout(() => {
      timedOut = true;
      signalGroup(child.pid, "SIGKILL");
    }, ms);
    child.once("error", (error) => {
      clearTimeout(timer);
      liveGroups.delete(child.pid);
      done({ status: null, stdout, stderr: `${stderr}${String(error)}`, timedOut });
    });
    child.once("close", (code, signal) => {
      clearTimeout(timer);
      signalGroup(child.pid, "SIGKILL");
      liveGroups.delete(child.pid);
      done({ status: code ?? signal, stdout, stderr, timedOut });
    });
  });
}

/**
 * Runs `pnpm <args>` in the app. A failure names the stack, the command, and
 * the exit code or the limit. Answers the result, or null after a failure.
 */
async function pnpmStep(stack, app, args, env, ms) {
  const r = await runLimited("pnpm", args, app, env, ms);
  const label = `pnpm ${args.join(" ")}`;
  if (r.timedOut) failures.push(`${stack}: ${label} did not end in ${limitText(ms)}`);
  else if (r.status !== 0) failures.push(`${stack}: ${label} exited ${r.status}: ${errorText(r)}`);
  else return r;
  return null;
}

/** Sets `key=value` in the text of an env file: the line of the key, or a new line. */
function setKey(text, key, value) {
  const line = new RegExp(`^${key}=.*$`, "m");
  return line.test(text)
    ? text.replace(line, () => `${key}=${value}`)
    : `${text}${text.endsWith("\n") ? "" : "\n"}${key}=${value}\n`;
}

/** The databases that the scaffold part made. Each one goes at the end of the part. */
const databases = [];
let pgReported = false;

/**
 * The postgres driver of the packed CLI, the one Postgres client of the
 * install. pnpm links node_modules/@authtempo/cli to its store folder, and the
 * driver is beside it there, so the lookup starts at the real path.
 */
async function pgDriver() {
  const from = createRequire(realpathSync(join(here, "node_modules/@authtempo/cli/package.json")));
  return (await import(pathToFileURL(from.resolve("postgres")).href)).default;
}

/**
 * A new database on the Postgres of the run, for one stack, and its address.
 * Answers null after a failure. Without TEMPO_AUTH_PG_URL, the run fails once:
 * a skip of a stack would look like a pass.
 */
async function newDatabase(stack) {
  if (PG_URL === undefined || PG_URL === "") {
    if (!pgReported) failures.push(PG_MISSING);
    pgReported = true;
    return null;
  }
  if (ending) return null;
  const name = `smoke_${stack.replaceAll("-", "_")}_${process.pid}_${Date.now().toString(36)}`;
  // The name goes to the list before the CREATE, and the drop waits for each
  // CREATE in flight, so a signal during a CREATE leaves no database.
  databases.push(name);
  const create = (async () => {
    try {
      const postgres = await pgDriver();
      const sql = postgres(PG_URL, { max: 1 });
      try {
        await sql.unsafe(`CREATE DATABASE "${name}"`);
      } finally {
        await sql.end({ timeout: 5 });
      }
      return null;
    } catch (error) {
      return String(error).split("\n")[0];
    }
  })();
  creating.add(create);
  const error = await create;
  creating.delete(create);
  if (error !== null) {
    failures.push(`${stack}: CREATE DATABASE failed: ${error}`);
    return null;
  }
  const url = new URL(PG_URL);
  url.pathname = `/${name}`;
  return url.toString();
}

/** Each CREATE DATABASE in flight. */
const creating = new Set();
/** The one drop of the run, or null before it starts. */
let dropping = null;

/**
 * Drops each database of the scaffold part, also when a connection to it is
 * open. Answers the failure lines of the drop. The end of the scaffold part
 * and the cleanup of a signal both call it, and both await one promise: on
 * 2026-12-12 a review saw the main flow take the names, and the cleanup exit
 * before the DROP ended, so the databases stayed.
 */
const dropDatabases = () => {
  dropping ??= (async () => {
    await Promise.all(creating);
    if (databases.length === 0) return [];
    try {
      const postgres = await pgDriver();
      const sql = postgres(PG_URL, { max: 1 });
      try {
        for (const name of databases.splice(0))
          await sql.unsafe(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
      } finally {
        await sql.end({ timeout: 5 });
      }
      return [];
    } catch (error) {
      return [`DROP DATABASE failed: ${String(error).split("\n")[0]}`];
    }
  })();
  return dropping;
};

/** One request: its status, its headers, and its text, or null when no answer came in 10 s. */
async function request(url, init = {}) {
  try {
    const res = await fetch(url, { ...init, signal: AbortSignal.timeout(10_000) });
    return { status: res.status, headers: res.headers, text: await res.text() };
  } catch {
    return null;
  }
}

/**
 * The first sign-in of the README of the scaffold, on the started app (ruling
 * T11 of the tutorials plan): the printed request of a magic link, the link
 * from the console line of the local mail transport of the scaffold, the
 * verify, and the read of the signed-in person. `output` answers the output
 * of the app so far. The failure lines name no link and no token: each is a
 * credential. Answers true when each part passed.
 */
async function signInOnce(stack, base, output, plan) {
  // The cookie goes to `${base}${whoami}`: a value such as @evil.example/me names another host.
  if (!/^\/[a-z/]+$/.test(plan.whoami ?? "")) {
    failures.push(
      `${stack}: the path of the signed-in person is no path of the app: ${plan.whoami}`,
    );
    return false;
  }
  const printed =
    /^curl -i -X POST (\S+)(\/auth\/magic-link\/request) -H 'content-type: application\/json' -d '(\{[^']*\})'$/.exec(
      plan.signIn ?? "",
    );
  let email;
  try {
    email = printed === null ? undefined : JSON.parse(printed[3]).email;
  } catch {}
  if (printed === null || printed[1] !== plan.origin || typeof email !== "string") {
    failures.push(
      `${stack}: the printed sign-in is no POST of an email to /auth/magic-link/request of ${plan.origin}`,
    );
    return false;
  }
  const json = { "content-type": "application/json" };
  const ask = await request(`${base}${printed[2]}`, {
    method: "POST",
    headers: json,
    body: printed[3],
  });
  if (ask?.status !== 200) {
    failures.push(`${stack}: the sign-in request answered ${ask?.status ?? "nothing"}, not 200`);
    return false;
  }
  let line;
  await until(() => {
    line = nonEmpty(output()).find((l) => l.includes(plan.mailLine));
    return line !== undefined;
  }, 10_000);
  if (line === undefined) {
    failures.push(
      `${stack}: the app wrote no line with "${plan.mailLine}" after the sign-in request`,
    );
    return false;
  }
  let link = null;
  try {
    link = new URL(/https?:\/\/[^\s"']+/.exec(line.slice(line.indexOf(plan.mailLine)))?.[0] ?? "");
  } catch {}
  const token = link?.searchParams.get("token") ?? "";
  if (link?.origin !== base || link.pathname !== "/auth/magic-link/verify" || token === "") {
    failures.push(`${stack}: the mail line holds no link of ${base}/auth/magic-link/verify`);
    return false;
  }
  const verify = await request(`${base}/auth/magic-link/verify`, {
    method: "POST",
    headers: json,
    body: JSON.stringify({ token }),
  });
  if (verify?.status !== 200) {
    failures.push(
      `${stack}: the verify of the link answered ${verify?.status ?? "nothing"}, not 200`,
    );
    return false;
  }
  const cookie = verify.headers
    .getSetCookie()
    .map((c) => c.split(";")[0] ?? "")
    .find((c) => c.startsWith(`${plan.cookie}=`));
  if (cookie === undefined) {
    failures.push(`${stack}: the verify set no cookie ${plan.cookie}, which the README names`);
    return false;
  }
  const me = await request(`${base}${plan.whoami}`, { headers: { cookie } });
  if (me?.status !== 200 || !me.text.includes(`"${email}"`)) {
    failures.push(
      `${stack}: GET ${plan.whoami} with the session answered ${me?.status ?? "nothing"}, not 200 with ${email}`,
    );
    return false;
  }
  return true;
}

/** Answers the status of one GET, or null when no answer came in `ms`. */
async function get(url, headers, ms) {
  try {
    const res = await fetch(url, { headers, signal: AbortSignal.timeout(ms) });
    await res.arrayBuffer();
    return res.status;
  } catch {
    return null;
  }
}

/**
 * Starts the app with the start step, waits for the path of the printed
 * check (GET /auth/health) to answer, and sends the two requests.
 * /auth/ready is off in each scaffold (observe.readiness is false by
 * default, packages/core/src/observe/config.ts), so the second request is a
 * session read with a bearer of the right form. Core reads the session table
 * for it, so it answers 401 only after the migration, and 500 before it.
 * Then the first sign-in of the README (signInOnce, ruling T11), with `plan`:
 * the printed request, the origin of the check, the path of the person, the
 * mail line, and the name of the session cookie.
 * Then the smoke ends the process group and waits for the port to close.
 * Answers true when each part passed.
 */
async function startApp(stack, app, cmd, args, env, port, path, plan) {
  if (ending) return false;
  const label = [cmd, ...args].join(" ");
  const child = spawn(cmd, args, {
    cwd: app,
    env,
    detached: true,
    stdio: ["ignore", "pipe", "pipe"],
  });
  liveGroups.add(child.pid);
  let output = "";
  let exit = null;
  const keep = (d) => {
    if (output.length < 65_536) output += d;
  };
  child.stdout.setEncoding("utf8").on("data", keep);
  child.stderr.setEncoding("utf8").on("data", keep);
  child.once("exit", (code, signal) => {
    exit = code ?? signal;
  });
  child.once("error", (error) => {
    output += String(error);
    exit = "with an error";
  });
  const base = `http://127.0.0.1:${port}`;
  let passed = false;
  try {
    const end = Date.now() + LIMITS.start;
    let health = null;
    while (exit === null && Date.now() < end) {
      health = await get(`${base}${path}`, {}, 2_000);
      if (health !== null) break;
      await sleep(250);
    }
    if (health === null) {
      if (exit !== null)
        failures.push(
          `${stack}: ${label} exited ${exit} before it answered ${path}: ${nonEmpty(output)[0] ?? "no output"}`,
        );
      else failures.push(`${stack}: no answer from ${path} in ${limitText(LIMITS.start)}`);
      return false;
    }
    if (health !== 200) {
      failures.push(`${stack}: GET ${path} answered ${health}, not 200`);
      return false;
    }
    // A session token of the form of core, made at run time: ts_ and 43 characters.
    const bearer = `Bearer ts_${randomBytes(32).toString("base64url")}`;
    const session = await get(`${base}/auth/session`, { authorization: bearer }, 10_000);
    if (session !== 401) {
      failures.push(`${stack}: GET /auth/session answered ${session ?? "nothing"}, not 401`);
      return false;
    }
    passed = true;
    if (await signInOnce(stack, base, () => output, plan)) signins++;
    return true;
  } finally {
    signalGroup(child.pid, "SIGTERM");
    if (!(await until(() => !groupAlive(child.pid), LIMITS.stop))) {
      signalGroup(child.pid, "SIGKILL");
      if (!(await until(() => !groupAlive(child.pid), LIMITS.stop))) {
        failures.push(`${stack}: a process of the group of ${label} lives after SIGKILL`);
        passed = false;
      }
    }
    liveGroups.delete(child.pid);
    // A child can start its own process group: on 2026-12-12 a pnpm exec
    // wrangler dev of another project ran workerd in a group of its own. Its
    // command names the binary in the node_modules of the app, so this read
    // finds such a process by the folder of the app. The smoke stops no
    // process by a name: the failure line gives each pid to the person.
    const left = processesOf(app);
    if (left.length > 0) {
      failures.push(
        `${stack}: ${left.length} processes of the app folder lived after the stop: ${left.map(([pid, command]) => `${pid} ${command}`).join("; ")}`,
      );
      passed = false;
    }
    if (!(await until(async () => !(await listens(port)), LIMITS.stop))) {
      failures.push(`${stack}: the port ${port} still listens after the stop`);
      passed = false;
    }
    if (passed) started++;
  }
}

/** Runs the packed CLI, then the tutorial path of each stack of the packed CLI. */
async function runCli() {
  const cli = join(here, "node_modules", ".bin", "authtempo");
  const cliVersion = existsSync(join(here, "node_modules/@authtempo/cli/package.json"))
    ? readJson(join(here, "node_modules/@authtempo/cli/package.json")).version
    : null;
  // A CLI that does not start gives an error and no output. The line of the
  // failure then names the error, never a stack.
  const run = (args, cwd) => {
    cliRuns++;
    const r = spawnSync(cli, args, {
      cwd,
      encoding: "utf8",
      env: appEnv,
      timeout: LIMITS.init,
      killSignal: "SIGKILL",
    });
    return {
      status: r.status,
      stdout: r.stdout ?? "",
      stderr: `${r.stderr ?? ""}${r.error === undefined ? "" : String(r.error)}`,
    };
  };
  const help = run(["--help"], here);
  if (help.status !== 0 || !help.stdout.includes("authtempo"))
    failures.push(`authtempo --help exited ${help.status}: ${help.stderr.trim()}`);

  /** A step that runs the CLI: the word authtempo, or a path that ends in authtempo.js. */
  const RUNS_CLI = /(^|[\s/])authtempo(\.js)?(\s|$)/;
  let cliStepSeen = false;

  /**
   * Checks one scaffold against the published branch of plan 12j Task 11. No
   * step gives the run form of a clone, and each authtempo step runs through
   * pnpm exec. Each @authtempo range of the app is the exact version of the
   * packed CLI. Answers the app folder and the init document, or null after a
   * failure, so a wrong scaffold is never installed.
   */
  function checkInit(tmp, stack) {
    const app = join(tmp, stack);
    const init = run(["init", app, "--stack", stack, "--json"], tmp);
    if (init.status !== 0) {
      failures.push(`authtempo init --stack ${stack} exited ${init.status}: ${init.stderr.trim()}`);
      return null;
    }
    let out;
    try {
      out = JSON.parse(init.stdout);
    } catch {
      failures.push(`authtempo init --stack ${stack} --json printed no JSON document`);
      return null;
    }
    const before = failures.length;
    if (`${out.next.join("\n")}\n${init.stderr}`.includes("/path/to/authtempo"))
      failures.push(`${stack}: authtempo init gives the run form of a clone: /path/to/authtempo`);
    const cliSteps = out.next.filter((step) => RUNS_CLI.test(step));
    if (cliSteps.length > 0) cliStepSeen = true;
    for (const step of cliSteps)
      if (!step.startsWith("pnpm exec authtempo "))
        failures.push(`${stack}: the step ${step} does not run pnpm exec authtempo`);
    const scaffold = readJson(join(app, "package.json"));
    const ranges = { ...scaffold.dependencies, ...scaffold.devDependencies };
    if (scaffold.devDependencies?.["@authtempo/cli"] === undefined)
      failures.push(`${stack}: the scaffold has no @authtempo/cli in devDependencies`);
    for (const [dep, range] of Object.entries(ranges))
      if (dep.startsWith("@authtempo/") && range !== cliVersion)
        failures.push(`${stack}: the scaffold names ${dep} as ${range}, not ${cliVersion}`);
    return failures.length === before ? { app, out } : null;
  }

  /**
   * The facts of the packed CLI (@authtempo/cli/stacks): the check request of
   * each stack, and the address and the command of the local Postgres.
   */
  let facts = null;

  /**
   * The faults of the printed docker run step, as text after "the docker run
   * step". The smoke does not run the command, so it checks what the reader
   * gets. The command must have exactly the words of DOCKER_FORM (review 2
   * of Task 5, R2-M7): so the port binds 127.0.0.1 only (the password is a
   * known value), no second -p or --network opens it, -d keeps the
   * terminal free, and the image has a full version tag. Then the container
   * is the one of the wait step, and the values are those of LOCAL_POSTGRES_URL.
   */
  function dockerRunFaults(step) {
    const words = step.split(" ");
    if (words.length !== DOCKER_FORM.length)
      return [
        `has ${words.length} words, not the ${DOCKER_FORM.length} of ${DOCKER_FORM.map(([, text]) => text).join(" ")}`,
      ];
    const faults = [];
    for (const [i, [pattern, text]] of DOCKER_FORM.entries()) {
      const word = words[i] ?? "";
      if (pattern.test(word)) continue;
      // A fault names no password.
      const shown = word.startsWith("POSTGRES_PASSWORD=") ? "POSTGRES_PASSWORD=<hidden>" : word;
      faults.push(`has ${shown} as word ${i + 1}, not ${text}`);
    }
    if (faults.length > 0) return faults;
    const name = words[4];
    const waits = /^docker exec (\S+) /.exec(facts.wait)?.[1];
    if (name !== waits)
      faults.push(`names the container ${name}, and the wait step ${waits ?? "none"}`);
    const url = new URL(facts.url);
    const value = (i) => (words[i] ?? "").slice((words[i] ?? "").indexOf("=") + 1);
    const port = /^127\.0\.0\.1:(\d+):5432$/.exec(words[12] ?? "")?.[1];
    const given = [value(6), value(8), value(10), port, "127.0.0.1"];
    const named = [url.username, url.password, url.pathname.slice(1), url.port, url.hostname];
    // The failure names no value: one of them is a password.
    if (given.join(" ") !== named.join(" "))
      faults.push("gives another user, password, database, port, or host than LOCAL_POSTGRES_URL");
    return faults;
  }

  /**
   * The env file of a server stack before its start, as the start reads it.
   * DATABASE_URL must name the address of the docker run step, and BASE_URL
   * the origin of the printed check. The smoke then gives the new database,
   * a free port, and BASE_URL of that port. Answers false after a failure.
   */
  function prepareEnvFile(stack, app, state) {
    const file = join(app, ".env");
    let text = readFileSync(file, "utf8");
    const db = /^DATABASE_URL=(.*)$/m.exec(text)?.[1];
    const base = /^BASE_URL=(.*)$/m.exec(text)?.[1];
    if (db !== facts.url) {
      failures.push(
        `${stack}: DATABASE_URL of .env is ${db ?? "missing"}, not the address of the docker run step ${facts.url}`,
      );
      return false;
    }
    if (base !== state.origin) {
      failures.push(
        `${stack}: BASE_URL of .env is ${base ?? "missing"}, not the origin of the check ${state.origin}`,
      );
      return false;
    }
    if (state.db === null) {
      failures.push(`${stack}: the start came before the docker run step`);
      return false;
    }
    text = setKey(text, "DATABASE_URL", state.db);
    text = setKey(text, "BASE_URL", `http://127.0.0.1:${state.port}`);
    text = setKey(text, "PORT", String(state.port));
    writeFileSync(file, text);
    // node --env-file and Bun keep a key of the env over the line of the file,
    // so the start gets no key that the file sets.
    state.fileKeys = [...text.matchAll(/^([A-Za-z_][A-Za-z0-9_]*)=/gm)].map((m) => m[1]);
    return true;
  }

  /**
   * The .dev.vars of a Worker stack before pnpm dev (ruling T11). BASE_URL must
   * be the origin of the printed check: wrangler dev reads it over the vars of
   * wrangler.jsonc, and the local mail transport writes the link of that origin.
   * The smoke then gives BASE_URL of the free port of the start. Answers false
   * after a failure.
   */
  function prepareDevVars(stack, app, state) {
    const file = join(app, ".dev.vars");
    const text = existsSync(file) ? readFileSync(file, "utf8") : "";
    const base = /^BASE_URL=(.*)$/m.exec(text)?.[1];
    if (base !== state.origin) {
      failures.push(
        `${stack}: BASE_URL of .dev.vars is ${base ?? "missing"}, not the origin of the check ${state.origin}`,
      );
      return false;
    }
    writeFileSync(file, setKey(text, "BASE_URL", `http://127.0.0.1:${state.port}`));
    return true;
  }

  /**
   * Runs one printed step in the app, as the reader does. Answers false when
   * the stack must stop. `state` holds the env of the later steps, the
   * database, the port of the start, and the times.
   */
  async function runStep(stack, app, step, state) {
    const cd = /^cd (.+)$/.exec(step);
    if (cd !== null) {
      if (resolve(state.tmp, cd[1].replace(/^'(.*)'$/, "$1")) !== app) {
        failures.push(`${stack}: the step ${step} does not name the folder of init`);
        return false;
      }
      return true;
    }
    if (step === "git init") {
      // As printed: the secret step writes only in a git work tree. The temp
      // folder of the smoke is in no work tree, so init prints git init, and
      // the smoke runs the case outside a repository (ruling T6 of Task 5).
      // Inside a work tree init prints no such step, and the other rules of
      // this function run the rest the same way.
      const r = await runLimited("git", ["init"], app, appEnv, LIMITS.step);
      if (r.timedOut || r.status !== 0) {
        failures.push(`${stack}: git init exited ${r.status}: ${errorText(r)}`);
        return false;
      }
      return true;
    }
    if (step === facts.run) {
      // The reader's container listens on port 5439 of the reader's machine.
      // The smoke starts no container: a new database on the Postgres of the
      // run stands in for it. Each later place that names facts.url gets it.
      // The command must still hold what keeps the reader safe and the steps
      // in agreement (fix round 1 of Task 5, I1).
      const wrong = dockerRunFaults(step);
      if (wrong.length > 0) {
        for (const w of wrong) failures.push(`${stack}: the docker run step ${w}`);
        return false;
      }
      state.db = await newDatabase(stack);
      return state.db !== null;
    }
    if (step === facts.wait) {
      // The wait of the reader. The database of the run answered its CREATE DATABASE.
      if (state.db === null) {
        failures.push(`${stack}: the step ${step} came before the docker run step`);
        return false;
      }
      return true;
    }
    if (step === "pnpm install") {
      // The overrides of the smoke install name the tarballs, because the
      // exact versions are on no registry yet (the dry run writes the file).
      // The pnpm-workspace.yaml of the scaffold stays, and gets the overrides at
      // its end. The install gets no --allow-build flag, so the smoke proves
      // the file that a reader gets (review 2 of Task 5, R2-M9: a scaffold with
      // no allowBuilds fails here, as the reader's printed pnpm install fails
      // with ERR_PNPM_IGNORED_BUILDS on pnpm 12.8.1).
      const overrides = join(here, "pnpm-workspace.yaml");
      const ownFile = join(app, "pnpm-workspace.yaml");
      const own = existsSync(ownFile) ? readFileSync(ownFile, "utf8") : null;
      if (own === null || !/^allowBuilds:/m.test(own)) {
        failures.push(
          `${stack}: the scaffold has no allowBuilds, so the printed pnpm install fails`,
        );
        return false;
      }
      if (/^overrides:/m.test(own)) {
        failures.push(
          `${stack}: the pnpm-workspace.yaml of the scaffold has overrides, so the smoke cannot add the tarballs`,
        );
        return false;
      }
      if (existsSync(overrides)) {
        const add = readFileSync(overrides, "utf8");
        writeFileSync(ownFile, `${own}${own.endsWith("\n") ? "" : "\n"}${add}`);
      }
      let at = Date.now();
      // --offline: the smoke sends no request to a registry.
      if (!(await pnpmStep(stack, app, ["install", "--offline"], appEnv, LIMITS.install)))
        return false;
      state.times.push(`install ${seconds(Date.now() - at)} s`);
      // Each @authtempo package of the install is the packed version: the
      // tarball of the run, not a copy of a registry.
      const scaffold = readJson(join(app, "package.json"));
      for (const dep of Object.keys({ ...scaffold.dependencies, ...scaffold.devDependencies })) {
        if (!dep.startsWith("@authtempo/")) continue;
        const file = join(app, "node_modules", dep, "package.json");
        const got = existsSync(file) ? readJson(file).version : "no package";
        if (got !== cliVersion) {
          failures.push(`${stack}: the install gave ${dep} ${got}, not the packed ${cliVersion}`);
          return false;
        }
      }
      // Not a printed step: the proof that the scaffold compiles with the packed types.
      at = Date.now();
      const tc = await runLimited("pnpm", ["typecheck"], app, appEnv, LIMITS.typecheck);
      state.times.push(`typecheck ${seconds(Date.now() - at)} s`);
      if (tc.timedOut)
        failures.push(`${stack}: pnpm typecheck did not end in ${limitText(LIMITS.typecheck)}`);
      else if (tc.status !== 0) {
        const lines = nonEmpty(`${tc.stdout}\n${tc.stderr}`);
        const first = lines.find((l) => /error/i.test(l)) ?? errorText(tc);
        failures.push(`${stack}: pnpm typecheck exited ${tc.status}: ${first}`);
      } else typechecked++;
      return true;
    }
    const cp = /^cp (\S+) (\S+)$/.exec(step);
    if (cp !== null) {
      const [, from = "", to = ""] = cp;
      copyFileSync(join(app, from), join(app, to));
      return true;
    }
    const secret = /^pnpm exec authtempo secret --write-env (\S+)$/.exec(step);
    if (secret !== null) {
      // As printed. The value goes into the file only: no line of the step may
      // hold it, and the smoke never prints it.
      const r = await pnpmStep(stack, app, step.split(" ").slice(1), appEnv, LIMITS.step);
      if (r === null) return false;
      const file = join(app, secret[1]);
      const value = existsSync(file)
        ? /^AUTH_SECRET=([A-Za-z0-9_-]{43})$/m.exec(readFileSync(file, "utf8"))?.[1]
        : undefined;
      if (value === undefined) {
        failures.push(`${stack}: ${step} wrote no AUTH_SECRET of 43 characters into ${secret[1]}`);
        return false;
      }
      if (`${r.stdout}${r.stderr}`.includes(value)) {
        failures.push(`${stack}: ${step} printed the value of AUTH_SECRET`);
        return false;
      }
      const mode = statSync(file).mode & 0o777;
      if (mode !== 0o600) {
        failures.push(`${stack}: ${secret[1]} has mode ${mode.toString(8)} after ${step}, not 600`);
        return false;
      }
      return true;
    }
    const exported = /^export DATABASE_URL=(.+)$/.exec(step);
    if (exported !== null) {
      // A reader's pnpm dev connects to the localConnectionString of
      // wrangler.jsonc, and this address feeds only the migration. So a real
      // address here must be that one, or the app runs on another database than
      // the migration. A placeholder (…) stands for the address of the
      // tutorial, which is the localConnectionString.
      const printed = (exported[1] ?? "").replace(/^'(.*)'$/, "$1").replace(/^"(.*)"$/, "$1");
      const config = existsSync(join(app, "wrangler.jsonc"))
        ? readFileSync(join(app, "wrangler.jsonc"), "utf8")
        : "";
      const local = /"localConnectionString"\s*:\s*"([^"]+)"/.exec(config)?.[1];
      if (local !== undefined && !printed.includes("…") && printed !== local) {
        failures.push(
          `${stack}: the printed DATABASE_URL names ${printed}, and pnpm dev connects to the localConnectionString ${local} of wrangler.jsonc: the app would run on another database than the migration`,
        );
        return false;
      }
      // A real address must also be that of the docker run step (Task 5).
      if (!printed.includes("…") && printed !== facts.url) {
        failures.push(
          `${stack}: the step ${step} names ${printed}, not the address of the docker run step ${facts.url}`,
        );
        return false;
      }
      // The database of the docker run step, or, with no such step, a new one
      // in place of the reader's.
      const url = state.db ?? (await newDatabase(stack));
      if (url === null) return false;
      state.env.DATABASE_URL = url;
      return true;
    }
    if (/^pnpm exec authtempo migrate --target \S+$/.test(step)) {
      const at = Date.now();
      const ok = await pnpmStep(
        stack,
        app,
        step.split(" ").slice(1),
        { ...appEnv, ...state.env },
        LIMITS.step,
      );
      state.times.push(`migrate ${seconds(Date.now() - at)} s`);
      return ok !== null;
    }
    let start = null;
    if (step === "pnpm dev") {
      if (state.origin !== WRANGLER_ORIGIN) {
        failures.push(
          `${stack}: the check names the origin ${state.origin}, not ${WRANGLER_ORIGIN} of pnpm dev`,
        );
        return false;
      }
      state.port = await freePort();
      if (!prepareDevVars(stack, app, state)) return false;
      const env = { ...appEnv, ...state.env };
      // wrangler 4.148.0 reads the local address of a Hyperdrive binding from
      // CLOUDFLARE_HYPERDRIVE_LOCAL_CONNECTION_STRING_<binding> before the
      // localConnectionString of wrangler.jsonc (read 2026-12-12 in
      // wrangler-dist/cli.js, applyHyperdriveEnvVars). The scaffold names the
      // address of the docker run step; the database of the run has another.
      // The key stands for that address only: the export step above holds the
      // reader's migration to the same address as the reader's pnpm dev.
      const config = existsSync(join(app, "wrangler.jsonc"))
        ? readFileSync(join(app, "wrangler.jsonc"), "utf8")
        : "";
      const binding = /"hyperdrive"\s*:\s*\[[\s\S]*?"binding"\s*:\s*"(\w+)"/.exec(config)?.[1];
      if (binding !== undefined) {
        const local = /"localConnectionString"\s*:\s*"([^"]*)"/.exec(config)?.[1];
        // The migration ran on the export address. The app must run on the same one.
        if (local !== facts.url || state.env.DATABASE_URL === undefined) {
          failures.push(
            `${stack}: localConnectionString of wrangler.jsonc is ${local ?? "missing"}, and the export step names ${facts.url}: pnpm dev would run on another database`,
          );
          return false;
        }
        env[`CLOUDFLARE_HYPERDRIVE_LOCAL_CONNECTION_STRING_${binding}`] = state.env.DATABASE_URL;
      }
      start = ["pnpm", ["dev", "--port", String(state.port), "--ip", "127.0.0.1"], env];
    } else if (/^node \S/.test(step) || /^pnpm exec bun \S/.test(step)) {
      // As printed: node, or the bun of the scaffold through pnpm exec.
      const [cmd = "", ...args] = step.split(" ");
      state.port = await freePort();
      if (!prepareEnvFile(stack, app, state)) return false;
      start = [cmd, args, appEnv];
    }
    if (start === null) {
      failures.push(`${stack}: the smoke has no rule for the printed step ${step}`);
      return false;
    }
    // Finding F1 of T11: the own test of the scaffold, after the copy of the secrets file
    // and the secret step, as a reader runs it at that point. Not a printed step. A test
    // that reads the reader's .dev.vars or .env in place of its own values fails here.
    // A Postgres stack gives the test the database of its docker run step.
    let at = Date.now();
    const own = await runLimited(
      "pnpm",
      ["test"],
      app,
      { ...appEnv, ...(state.db === null ? {} : { TEMPO_AUTH_PG_URL: state.db }) },
      LIMITS.test,
    );
    state.times.push(`test ${seconds(Date.now() - at)} s`);
    if (own.timedOut || own.status !== 0) {
      const first =
        nonEmpty(`${own.stdout}\n${own.stderr}`).find((l) => /fail/i.test(l)) ?? errorText(own);
      failures.push(
        own.timedOut
          ? `${stack}: pnpm test of the scaffold did not end in ${limitText(LIMITS.test)}`
          : `${stack}: pnpm test of the scaffold exited ${own.status} after the copy and the secret step: ${first}`,
      );
      return false;
    }
    tested++;
    const env = { ...start[2] };
    for (const key of state.fileKeys) delete env[key];
    at = Date.now();
    state.started = true;
    await startApp(stack, app, start[0], start[1], env, state.port, state.path, {
      signIn: facts.info?.[stack]?.signIn,
      whoami: facts.info?.[stack]?.whoami,
      origin: state.origin,
      mailLine: facts.mailLine,
      cookie: facts.cookie,
    });
    state.times.push(`start ${seconds(Date.now() - at)} s`);
    return false;
  }

  let stacks;
  try {
    const m = await import("@authtempo/cli/stacks");
    stacks = m.STACKS;
    facts = {
      info: m.STACK_INFO,
      url: m.LOCAL_POSTGRES_URL,
      run: m.LOCAL_POSTGRES_RUN,
      wait: m.LOCAL_POSTGRES_WAIT,
      mailLine: m.LOCAL_MAIL_LINE,
      cookie: m.SESSION_COOKIE,
    };
  } catch (error) {
    failures.push(`@authtempo/cli/stacks does not load: ${String(error).split("\n")[0]}`);
    return;
  }
  if (!Array.isArray(stacks) || stacks.length === 0) {
    failures.push("@authtempo/cli/stacks names no stack");
    return;
  }
  if (
    typeof facts.url !== "string" ||
    typeof facts.run !== "string" ||
    typeof facts.wait !== "string" ||
    typeof facts.mailLine !== "string" ||
    typeof facts.cookie !== "string"
  ) {
    failures.push(
      "@authtempo/cli/stacks gives no LOCAL_POSTGRES_URL, LOCAL_POSTGRES_RUN, LOCAL_POSTGRES_WAIT, LOCAL_MAIL_LINE, or SESSION_COOKIE",
    );
    return;
  }
  // The real path: wrangler starts workerd by its real path, and macOS links
  // /var to /private/var. processesOf then finds each process of an app.
  const tmp = realpathSync(mkdtempSync(join(tmpdir(), "authtempo-smoke-")));
  scaffoldTmp = tmp;
  scaffoldRoot = tmp;
  // Each child of the scaffold part gets a TMPDIR inside the temp folder, so
  // the removal of the folder also removes what a child leaves there. On
  // 2026-12-12 a review saw wrangler leave 2 to 4 miniflare-* folders in the
  // TMPDIR of each run.
  appEnv.TMPDIR = join(tmp, ".tmp");
  mkdirSync(appEnv.TMPDIR);
  const at = Date.now();
  try {
    for (const stack of stacks) {
      const init = checkInit(tmp, stack);
      if (init === null) continue;
      scaffolds++;
      initFiles.set(stack, init.out.files);
      // --no-scaffolds: init and its checks only. The summary line says skipped.
      if (NO_SCAFFOLDS) continue;
      // The printed check: `curl -i <url>`. The start must answer its path.
      const check = /^curl -i (http:\/\/[^\s/]+)(\/\S*)$/.exec(facts.info?.[stack]?.check ?? "");
      if (check === null) {
        failures.push(`${stack}: @authtempo/cli/stacks gives no check of the form curl -i <url>`);
        continue;
      }
      const state = {
        tmp,
        env: {},
        db: null,
        port: null,
        origin: check[1],
        path: check[2],
        fileKeys: [],
        times: [],
        started: false,
      };
      const next = init.out.next;
      for (const [i, step] of next.entries()) {
        if (await runStep(stack, init.app, step, state)) continue;
        // The start ends the app, so a later printed step would not run: a silent skip.
        if (state.started && i < next.length - 1)
          failures.push(`${stack}: the smoke runs no printed step after the start: ${next[i + 1]}`);
        break;
      }
      console.error(`smoke: ${stack} ${state.times.join(", ")}`);
    }
  } finally {
    failures.push(...(await dropDatabases()));
    rmSync(tmp, { recursive: true, force: true });
    scaffoldTmp = null;
  }
  console.error(
    NO_SCAFFOLDS
      ? "smoke: the install, the typecheck, and the start of each scaffold did not run (--no-scaffolds)"
      : `smoke: the scaffold part took ${seconds(Date.now() - at)} s`,
  );
  if (!cliStepSeen)
    failures.push("no next step of any stack runs authtempo, so the step rule proves nothing");
  // A stack that stopped early has its own failure. This line also catches a
  // part that did not run at all, which would otherwise look like a pass.
  const n = stacks.length;
  if (NO_SCAFFOLDS) {
    if (scaffolds !== n)
      failures.push(`the smoke counts scaffolds=${scaffolds} for ${n} stacks of the packed CLI`);
  } else if (scaffolds !== n || typechecked !== n || started !== n || signins !== n || tested !== n)
    failures.push(
      `the smoke counts scaffolds=${scaffolds} typecheck=${typechecked} started=${started} signins=${signins} tested=${tested} for ${n} stacks of the packed CLI`,
    );
}

/** The answers of the packed MCP server. */
let mcpAnswers = 0;
/** The temp folder of the scaffolds while it exists. Its app folders hold an env file with a secret. */
let scaffoldTmp = null;
/** The same folder, also after its removal: the cleanup of a signal reads ps for it. */
let scaffoldRoot = null;
/** The child and the root folder of the MCP part while they exist. */
let mcpChild = null;
let mcpRoot = null;

/** The summary line, then each failure line of `list`. */
function printReport(list = failures) {
  const verdict = list.length === 0 ? "PASS" : "FAIL";
  const skipped = (count) => (NO_SCAFFOLDS && phase === "apps" ? "skipped" : count);
  console.log(
    `smoke: ${verdict} phase=${phase} packages=${names.length} released=${released.length} entries=${entries} kits=${kitCount} exempt=${exempted} cli=${cliRuns} mcp=${mcpAnswers} scaffolds=${scaffolds} typecheck=${skipped(typechecked)} started=${skipped(started)} signins=${skipped(signins)} tested=${skipped(tested)} failures=${list.length}`,
  );
  for (const failure of list) console.log(`  ${failure}`);
}

/**
 * The cleanup of a signal or of the total limit, as the finally blocks do it
 * on a normal end. It ends each live group of a child of the smoke and the
 * MCP child, by their own pids, drops the databases, and removes the temp
 * folders. Then it prints the report and exits with `code`.
 */
async function end(reason, code) {
  if (ending) return;
  ending = true;
  failures.push(reason);
  // The failures up to the signal, and those of this cleanup. The main flow
  // runs on while the cleanup waits, and its later lines, such as a count
  // line, follow from the cleanup itself.
  const said = [...failures];
  for (const pid of liveGroups) signalGroup(pid, "SIGKILL");
  mcpChild?.kill("SIGKILL");
  await until(() => [...liveGroups].every((pid) => !groupAlive(pid)), LIMITS.stop);
  // A child can start a group of its own, which the group kills above do not
  // reach. As on the normal path, the smoke reads ps for the folder of the
  // scaffolds and reports each pid. It stops only its own children.
  if (scaffoldRoot !== null) {
    const left = processesOf(scaffoldRoot);
    if (left.length > 0)
      said.push(
        `${left.length} processes of the scaffold folder lived after the stop: ${left.map(([pid, command]) => `${pid} ${command}`).join("; ")}`,
      );
  }
  said.push(...(await dropDatabases()));
  for (const dir of [scaffoldTmp, mcpRoot])
    if (dir !== null) rmSync(dir, { recursive: true, force: true });
  printReport(said);
  process.exit(code);
}

// Each child starts in its own process group, so a signal to the smoke does
// not reach it. Without these handlers, a Ctrl-C leaves a server, an app
// folder with a secret, and the databases.
for (const [signal, code] of [
  ["SIGINT", 130],
  ["SIGTERM", 143],
  ["SIGHUP", 129],
])
  process.on(signal, () => void end(`the smoke ended on ${signal}`, code));
// The dry run kills its step with SIGKILL at STEP_TIMEOUT_MS (20 minutes),
// and a SIGKILL runs no cleanup. So the smoke ends itself first.
const totalTimer = setTimeout(
  () => void end(`the smoke did not end in its total limit of ${limitText(LIMITS.total)}`, 1),
  LIMITS.total,
);

// After each declaration of the scaffold part, which runCli reads.
if (phase === "apps") await runCli();

/** The package of the MCP server, and the words of its docs.search. */
const MCP = "@authtempo/mcp";
const MCP_QUERY = "magic link";
/** The folder of the tool scaffold, inside the root of the server. */
const MCP_DIR = "app";

// The packed MCP server, run as an editor runs it, in the apps phase only.
if (phase === "apps" && names.includes(MCP)) await runMcp();

/**
 * Starts the binary of the install with a new folder as its root. It sends
 * initialize, one docs.search, and one call of the tool scaffold, one request
 * at a time. Each answer counts in mcp=<n>. A binary that stops, an error, an
 * empty search, or a scaffold that differs from init is a failure.
 */
async function runMcp() {
  if (ending) return;
  const bin = join(here, "node_modules", ".bin", "authtempo-mcp");
  const version = readJson(join(here, "node_modules", MCP, "package.json")).version;
  const root = mkdtempSync(join(tmpdir(), "authtempo-smoke-mcp-"));
  mcpRoot = root;
  const child = spawn(bin, ["--root", root], {
    stdio: ["pipe", "pipe", "pipe"],
    env: { ...process.env, NO_COLOR: "1" },
  });
  mcpChild = child;
  let stderr = "";
  let rest = "";
  let exit = null;
  /** The answer of each open request by its id. A stop answers each with null. */
  const waiting = new Map();
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (d) => {
    stderr += d;
  });
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (d) => {
    const lines = (rest + d).split("\n");
    rest = lines.pop() ?? "";
    for (const line of lines) {
      let m;
      try {
        m = JSON.parse(line);
      } catch {
        continue;
      }
      waiting.get(m.id)?.(m);
      waiting.delete(m.id);
    }
  });
  // A write after the stop gets EPIPE. The stop is the failure, not the write.
  child.stdin.on("error", () => {});
  const closed = new Promise((done) => {
    const stop = (code) => {
      if (exit !== null) return;
      exit = code;
      for (const answer of waiting.values()) answer(null);
      waiting.clear();
      done();
    };
    child.on("close", (code, signal) => stop(code ?? signal ?? "with no code"));
    child.on("error", (error) => {
      stderr += `${String(error)}\n`;
      stop("with an error");
    });
  });
  let id = 0;
  const request = (method, params) => {
    id++;
    if (exit !== null) return Promise.resolve(null);
    const answer = new Promise((done) => waiting.set(id, done));
    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    return answer;
  };
  const firstErrorLine = () =>
    (stderr.split("\n").find((l) => l.trim() !== "") ?? "no output on stderr").trim();
  const stopped = (what) =>
    failures.push(`authtempo-mcp exited ${exit} before it answered ${what}: ${firstErrorLine()}`);
  try {
    const init = await request("initialize", {
      protocolVersion: "2025-06-18",
      capabilities: {},
      clientInfo: { name: "authtempo-smoke", version: "0.0.0" },
    });
    if (init === null) return stopped("initialize");
    if (init.result === undefined)
      return failures.push(`authtempo-mcp: initialize answered ${JSON.stringify(init.error)}`);
    const served = init.result.serverInfo?.version;
    if (served !== version)
      return failures.push(
        `authtempo-mcp: initialize names the server version ${served}, not the packed version ${version}`,
      );
    mcpAnswers++;
    child.stdin.write(
      `${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`,
    );
    const search = await request("tools/call", {
      name: "docs.search",
      arguments: { query: MCP_QUERY },
    });
    if (search === null) return stopped("docs.search");
    const result = search.result ?? {};
    const hits = result.structuredContent?.results;
    if (search.result === undefined || result.isError === true || !Array.isArray(hits))
      return failures.push(
        `docs.search "${MCP_QUERY}" answered an error: ${JSON.stringify(search.error ?? result.content)}`,
      );
    if (hits.length === 0)
      return failures.push(
        `docs.search "${MCP_QUERY}" answered no result from the packed docs index`,
      );
    const stray = hits.find((h) => typeof h?.path !== "string" || !h.path.startsWith("/docs/"));
    if (stray !== undefined)
      return failures.push(
        `docs.search "${MCP_QUERY}" answered a hit with no docs path: ${JSON.stringify(stray)}`,
      );
    mcpAnswers++;
    // The tool scaffold writes a stack into a plain folder of the root, with
    // the templates of the installed CLI (Task 6 of the tutorials plan).
    const made = await request("tools/call", {
      name: "scaffold",
      arguments: { dir: MCP_DIR, stack: "node" },
    });
    if (made === null) return stopped("scaffold");
    const tool = made.result ?? {};
    if (made.result === undefined || tool.isError === true) {
      const text = Array.isArray(tool.content)
        ? tool.content.map((c) => c?.text ?? "").join(" ")
        : JSON.stringify(made.error);
      return failures.push(`authtempo-mcp: scaffold answered an error: ${text}`);
    }
    if (!existsSync(join(root, MCP_DIR, "package.json")))
      return failures.push(
        `authtempo-mcp: scaffold answered, and wrote no ${MCP_DIR}/package.json in its root`,
      );
    const listed = tool.structuredContent?.files;
    const wrote = initFiles.get("node");
    // The run has a failure of init when it has no list of init to compare.
    if (
      wrote !== undefined &&
      (!Array.isArray(listed) || [...listed].sort().join("\n") !== [...wrote].sort().join("\n"))
    )
      return failures.push(
        `authtempo-mcp: scaffold wrote ${Array.isArray(listed) ? listed.length : "no"} files for the node stack, and authtempo init wrote ${wrote.length}`,
      );
    mcpAnswers++;
  } finally {
    child.stdin.end();
    await closed;
    mcpChild = null;
    rmSync(root, { recursive: true, force: true });
    mcpRoot = null;
  }
}

// A signal or the total limit runs end(), which prints the report and exits.
if (ending) await new Promise(() => {});
clearTimeout(totalTimer);
printReport();
if (failures.length > 0) process.exit(1);
