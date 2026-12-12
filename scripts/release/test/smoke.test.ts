import { spawnSync } from "node:child_process";
import {
  chmodSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

// release/smoke/smoke.mjs in the apps phase: an app that runs no kit holds
// no kit tool. The phase read node_modules/<tool> at the top level only, so a
// tool that a dependency brings into the hidden hoist of pnpm passed
// (rr-task3b N1 of plan 12j).
const SMOKE = fileURLToPath(new URL("../../../release/smoke/", import.meta.url));
const made: string[] = [];
afterEach(() => {
  for (const dir of made.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/**
 * Each output line of smoke.mjs in the apps phase, in a copy of the smoke app
 * after `edit`. An edit can give keys for the env of the smoke. The env of the
 * test run holds no TEMPO_AUTH_PG_URL, so a test gives it on purpose.
 */
function appsRun(edit: (app: string, temp: string) => unknown): string[] {
  const temp = mkdtempSync(join(tmpdir(), "authtempo-smoke-test-"));
  made.push(temp);
  const app = join(temp, "smoke-apps");
  cpSync(SMOKE, app, { recursive: true });
  mkdirSync(join(app, "node_modules/.pnpm"), { recursive: true });
  const given = edit(app, temp);
  const more = typeof given === "object" && given !== null ? (given as Record<string, string>) : {};
  const config = join(temp, "config.json");
  writeFileSync(config, JSON.stringify({ fixed: [[]] }));
  const env: NodeJS.ProcessEnv = { ...process.env, ...more };
  if (more.TEMPO_AUTH_PG_URL === undefined) delete env.TEMPO_AUTH_PG_URL;
  const r = spawnSync(process.execPath, ["smoke.mjs", config, "apps"], {
    cwd: app,
    encoding: "utf8",
    env,
  });
  return r.stdout.split("\n");
}

/** The failure lines of smoke.mjs in the apps phase, in a copy of the smoke app after `edit`. */
const appsPhase = (edit: (app: string) => void): string[] =>
  appsRun(edit).filter((l) => l.startsWith("  "));

const has = (lines: string[], text: string) => lines.some((l) => l.includes(text));

describe("the apps phase of the smoke", () => {
  it("fails a kit tool at the top level, in the hidden hoist, or in the store folder", () => {
    const tool = (path: string) => (app: string) => mkdirSync(join(app, path), { recursive: true });
    expect(
      has(
        appsPhase(() => {}),
        "vitest is installed",
      ),
    ).toBe(false);
    expect(
      has(
        appsPhase(tool("node_modules/vitest")),
        "vitest is installed in node_modules, so the apps phase proves nothing",
      ),
    ).toBe(true);
    expect(
      has(
        appsPhase(tool("node_modules/.pnpm/node_modules/vitest")),
        "vitest is installed in the hidden hoist of pnpm, so the apps phase proves nothing",
      ),
    ).toBe(true);
    expect(
      has(
        appsPhase(tool("node_modules/.pnpm/vitest@5.0.3/node_modules/vitest")),
        "vitest is installed in the store folder of pnpm, so the apps phase proves nothing",
      ),
    ).toBe(true);
  });
});

// The packed MCP server, started as an editor starts it (task 8 of the agent
// docs plan). The tarballs of 0.1.0 to 0.9.0 held no docs index, and their
// binary stopped at its start. The apps phase now starts the binary of the
// install, and asks it for initialize and one docs.search on stdio.

/** The stop line of the binary of 0.9.0, with no docs index. */
const STOP_090 =
  "authtempo-mcp: the docs index /app/node_modules/@authtempo/mcp/dist/agent/index.json is missing: run pnpm turbo run index --filter=@authtempo/mcp";

/**
 * An edit that installs a fake @authtempo/mcp at 0.1.0 with `body` as the
 * code of its binary, in the place where pnpm links a binary of a dependency.
 */
const withMcp = (body: string) => (app: string) => {
  const manifest = JSON.parse(readFileSync(join(app, "package.json"), "utf8")) as Record<
    string,
    unknown
  >;
  manifest.dependencies = { "@authtempo/mcp": "0.1.0" };
  writeFileSync(join(app, "package.json"), JSON.stringify(manifest));
  const pkg = join(app, "node_modules/@authtempo/mcp");
  mkdirSync(pkg, { recursive: true });
  writeFileSync(
    join(pkg, "package.json"),
    JSON.stringify({ name: "@authtempo/mcp", version: "0.1.0", exports: {} }),
  );
  mkdirSync(join(app, "node_modules/.bin"), { recursive: true });
  const bin = join(app, "node_modules/.bin/authtempo-mcp");
  writeFileSync(bin, `#!/usr/bin/env node\n${body}\n`);
  chmodSync(bin, 0o755);
};

/** What the fake server does for the tool scaffold. */
interface ScaffoldAnswer {
  /** The files that the answer lists. */
  files: string[];
  /** Write each listed file under <root>/<dir>. */
  write: boolean;
  /** Answer the error of the tool with this text in place of the files. */
  error?: string;
}

/** The answer of the tool scaffold of @authtempo/mcp 0.10.0 for the node stack: 11 files. */
const NODE_FILES = [
  ".env.example",
  ".gitignore",
  "README.md",
  "package.json",
  "src/app.ts",
  "src/main.ts",
  "src/server-bun.ts",
  "src/server-node.ts",
  "test/e2e.ts",
  "tsconfig.base.json",
  "tsconfig.json",
];

/**
 * The code of a fake server on stdio. It answers initialize with `version`,
 * docs.search with `results`, and the tool scaffold as `scaffold` says. It
 * writes its arguments to args.json beside itself, so a test reads the root
 * that the smoke gave.
 */
const server = (
  version: string,
  results: unknown[],
  scaffold: ScaffoldAnswer = { files: NODE_FILES, write: true },
) => `
const { mkdirSync, writeFileSync } = await import("node:fs");
const { dirname, join } = await import("node:path");
writeFileSync(process.argv[1] + ".args.json", JSON.stringify(process.argv.slice(2)));
const scaffold = ${JSON.stringify(scaffold)};
let rest = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (d) => {
  const lines = (rest + d).split("\\n");
  rest = lines.pop();
  for (const line of lines) {
    if (line.trim() === "") continue;
    const m = JSON.parse(line);
    if (m.id === undefined) continue;
    let result;
    if (m.method === "initialize")
      result = { protocolVersion: "2025-06-18", capabilities: {}, serverInfo: { name: "authtempo", version: ${JSON.stringify(version)} } };
    else if (m.params.name === "scaffold") {
      writeFileSync(process.argv[1] + ".scaffold.json", JSON.stringify(m.params.arguments));
      const dir = join(process.argv[3], m.params.arguments.dir);
      if (scaffold.error !== undefined)
        result = { isError: true, content: [{ type: "text", text: scaffold.error }] };
      else {
        if (scaffold.write)
          for (const f of scaffold.files) {
            mkdirSync(dirname(join(dir, f)), { recursive: true });
            writeFileSync(join(dir, f), "");
          }
        result = { content: [], structuredContent: { stack: m.params.arguments.stack, dir, files: scaffold.files, exit: 0, stopped: null } };
      }
    } else result = { content: [], structuredContent: { version: "0.1", results: ${JSON.stringify(results)} } };
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: m.id, result }) + "\\n");
  }
});`;

const HIT = { path: "/docs/guides/magic-link/", title: "Magic link", heading: "Send the link" };
const mcpLines = (lines: string[]) =>
  lines.filter((l) => l.startsWith("  authtempo-mcp") || l.startsWith("  docs.search"));

describe("the packed MCP server in the apps phase", () => {
  it("fails a binary that stops before it answers, as the binary of 0.9.0 did", () => {
    const body = `process.stderr.write(${JSON.stringify(`${STOP_090}\n`)}); process.exit(2);`;
    expect(mcpLines(appsPhase(withMcp(body)))).toEqual([
      `  authtempo-mcp exited 2 before it answered initialize: ${STOP_090}`,
    ]);
  });

  it("fails a docs.search with no result, and a server of another version", () => {
    expect(mcpLines(appsPhase(withMcp(server("0.1.0", []))))).toEqual([
      '  docs.search "magic link" answered no result from the packed docs index',
    ]);
    // Fix round 1 of task 8, M3: a hit outside the docs is no answer from the docs index.
    const blog = { path: "/blog/x/", title: "X", heading: "X" };
    expect(mcpLines(appsPhase(withMcp(server("0.1.0", [HIT, blog]))))).toEqual([
      `  docs.search "magic link" answered a hit with no docs path: ${JSON.stringify(blog)}`,
    ]);
    expect(mcpLines(appsPhase(withMcp(server("0.0.0", [HIT]))))).toEqual([
      "  authtempo-mcp: initialize names the server version 0.0.0, not the packed version 0.1.0",
    ]);
  });

  it("passes a server that answers the three calls, and counts the three answers", () => {
    let app = "";
    const lines = appsRun((dir) => {
      app = dir;
      withMcp(server("0.1.0", [HIT]))(dir);
    });
    expect(mcpLines(lines.filter((l) => l.startsWith("  ")))).toEqual([]);
    expect(lines[0]).toMatch(/ mcp=3 /);
    // The root is a new folder outside the app, as a scratch app of a person.
    const args = JSON.parse(
      readFileSync(join(app, "node_modules/.bin/authtempo-mcp.args.json"), "utf8"),
    ) as string[];
    expect(args[0]).toBe("--root");
    expect(args).toHaveLength(2);
    expect((args[1] ?? "").startsWith(app)).toBe(false);
    // The tool scaffold writes the node stack into a plain folder of the root.
    expect(
      JSON.parse(readFileSync(join(app, "node_modules/.bin/authtempo-mcp.scaffold.json"), "utf8")),
    ).toEqual({ dir: "app", stack: "node" });
  });

  // Task 6 of the tutorials plan: the tool scaffold works outside the repo,
  // with the templates of the installed CLI.
  it("fails a scaffold call that answers an error, or that writes no package.json", () => {
    const error = "ENOENT: no such file or directory, open '/x/@authtempo/cli/dist/templates.json'";
    expect(
      mcpLines(appsPhase(withMcp(server("0.1.0", [HIT], { files: [], write: false, error })))),
    ).toEqual([`  authtempo-mcp: scaffold answered an error: ${error}`]);
    expect(
      mcpLines(appsPhase(withMcp(server("0.1.0", [HIT], { files: NODE_FILES, write: false })))),
    ).toEqual(["  authtempo-mcp: scaffold answered, and wrote no app/package.json in its root"]);
  });
});

// Task 6 of the tutorials plan: the apps phase scaffolds each stack of the
// packed CLI, installs it offline, typechecks it, starts it, and asks it for
// two answers. These tests give the smoke a fake packed CLI with the one stack
// node, a fake pnpm on the PATH, and a fake Postgres driver. Each fake writes
// a line to calls.log or sql.log in the record folder, so a test reads what ran.

/** The version of the fake packed CLI. */
const CLI = "0.1.0";

/** The steps that `authtempo init <dir> --stack node` prints after `cd <dir>`. */
const NODE_STEPS = ["pnpm install", "cp .env.example .env", "node --env-file=.env src/main.ts"];

/** How the fixture scaffold of node goes wrong, or "ok". */
type Mode =
  | "ok"
  | "workspace"
  | "install"
  | "typecheck"
  | "sleep"
  | "status"
  | "step"
  | "escape"
  | "after";

/**
 * The server of the fixture scaffold: plain JavaScript, so Node runs the .ts
 * file as it is. It records the env that node --env-file gave it, with the
 * length of the secret in place of the secret. It reads its port from its
 * .env file, so no test file reads a server address from the env (the scan
 * of apps/site/test/test-ports.test.ts).
 */
const MAIN = `
import { spawn } from "node:child_process";
import { appendFileSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
const record = process.env.SMOKE_TEST_RECORD;
const secret = process.env.AUTH_SECRET ?? "";
writeFileSync(record + "/main-env.json", JSON.stringify({ ...process.env, AUTH_SECRET: secret.length }));
const port = Number(/^PORT=(\\d+)$/m.exec(readFileSync(".env", "utf8"))?.[1] ?? "3000");
appendFileSync(record + "/pids", process.pid + "\\n");
appendFileSync(record + "/app", process.cwd() + "\\n");
if (existsSync("ESCAPE")) {
  // A process in a group of its own, whose command names a file of the app.
  const child = spawn(process.execPath, [process.cwd() + "/ESCAPE", "idle"], { stdio: "ignore", detached: true });
  appendFileSync(record + "/pids", child.pid + "\\n");
}
if (existsSync("SLEEP")) {
  // A start that never listens, with a second process in its group.
  const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });
  appendFileSync(record + "/pids", child.pid + "\\n");
  setInterval(() => {}, 1000);
} else {
  createServer((req, res) => {
    appendFileSync(record + "/requests", req.method + " " + req.url + " " + (req.headers.authorization ?? "") + "\\n");
    let status = 404;
    if (req.url === "/auth/health") status = 200;
    if (req.url === "/auth/session")
      status = existsSync("STATUS") ? 500 : /^Bearer ts_[A-Za-z0-9_-]{43}$/.test(req.headers.authorization ?? "") ? 401 : 400;
    res.writeHead(status, { "content-type": "application/json" });
    res.end("{}");
  }).listen(port, "127.0.0.1");
}
`;

/**
 * An edit that installs a fake packed CLI with the one stack node. Its init
 * copies the fixture scaffold of `mode`. It also puts a fake pnpm first on the
 * PATH and a fake Postgres driver under the CLI, and gives the env of the smoke.
 */
const withCli =
  (mode: Mode, pg = "postgres://tempo:tempo@127.0.0.1:1/tempo_auth", more = {}) =>
  (app: string, temp: string): Record<string, string> => {
    const record = join(temp, "record");
    const bin = join(temp, "bin");
    const tmp = join(temp, "tmp");
    for (const d of [record, bin, tmp]) mkdirSync(d, { recursive: true });
    const cli = join(app, "node_modules/@authtempo/cli");
    const file = (path: string, text: string, exec = false) => {
      mkdirSync(join(path, ".."), { recursive: true });
      writeFileSync(path, text);
      if (exec) chmodSync(path, 0o755);
    };
    file(
      join(cli, "package.json"),
      JSON.stringify({
        name: "@authtempo/cli",
        version: CLI,
        type: "module",
        exports: { "./stacks": "./stacks.js" },
      }),
    );
    file(join(cli, "stacks.js"), 'export const STACKS = ["node"];\n');
    // The driver of the CLI, which the smoke uses to make and drop its database.
    file(
      join(cli, "node_modules/postgres/package.json"),
      JSON.stringify({ name: "postgres", type: "module", main: "index.js" }),
    );
    file(
      join(cli, "node_modules/postgres/index.js"),
      `import { appendFileSync } from "node:fs";
export default function postgres(url) {
  return {
    unsafe: async (q) => { appendFileSync(process.env.SMOKE_TEST_RECORD + "/sql.log", url + " " + q + "\\n"); return []; },
    end: async () => {},
  };
}
`,
    );
    // The scaffold of node that the fake init copies.
    const scaffold = join(cli, "fixture/node");
    file(
      join(scaffold, "package.json"),
      JSON.stringify({
        name: "my-app",
        type: "module",
        scripts: { typecheck: "node typecheck.mjs" },
        dependencies: { "@authtempo/core": mode === "workspace" ? "workspace:*" : CLI },
        devDependencies: { "@authtempo/cli": CLI },
      }),
    );
    file(
      join(scaffold, "typecheck.mjs"),
      `import { existsSync } from "node:fs";
if (existsSync("TYPE_ERROR")) {
  console.log("src/main.ts(3,10): error TS2305: Module '\\"@authtempo/core\\"' has no exported member 'createAuth'.");
  console.log("src/main.ts(9,1): error TS2304: Cannot find name 'createAuth'.");
  process.exit(2);
}
`,
    );
    file(
      join(scaffold, ".env.example"),
      "# The settings of the server.\nAUTH_SECRET=\nDATABASE_URL=\nBASE_URL=http://127.0.0.1:3000\n",
    );
    file(join(scaffold, "src/main.ts"), MAIN);
    const marker = {
      install: "FAIL_INSTALL",
      typecheck: "TYPE_ERROR",
      sleep: "SLEEP",
      status: "STATUS",
    }[mode as string];
    if (marker !== undefined) file(join(scaffold, marker), "");
    if (mode === "escape") file(join(scaffold, "ESCAPE"), "setInterval(() => {}, 1000);\n");
    const steps =
      mode === "step"
        ? [...NODE_STEPS.slice(0, 2), "deno run main.ts"]
        : mode === "after"
          ? [...NODE_STEPS, "curl http://127.0.0.1:3000/auth/health"]
          : NODE_STEPS;
    file(
      join(app, "node_modules/.bin/authtempo"),
      `#!/usr/bin/env node
import { appendFileSync, cpSync, readdirSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { join, relative, resolve } from "node:path";
const args = process.argv.slice(2);
appendFileSync(process.env.SMOKE_TEST_RECORD + "/calls.log", "authtempo " + args.join(" ") + "\\n");
if (args[0] === "--help") {
  console.log("authtempo: the fake packed CLI");
  process.exit(0);
}
if (args[0] === "init") {
  const dir = resolve(args[1]);
  cpSync(${JSON.stringify(scaffold)}, dir, { recursive: true });
  const files = readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile())
    .map((e) => relative(dir, join(e.parentPath, e.name)))
    .sort();
  const next = ["cd " + args[1], ...${JSON.stringify(steps)}];
  console.log(JSON.stringify({ stack: args[3], dir, files, next, exit: 0, stopped: null }));
  process.exit(0);
}
if (args[0] === "secret") {
  writeFileSync(args[args.indexOf("--out") + 1], randomBytes(32).toString("base64url") + "\\n", { mode: 0o600, flag: "wx" });
  process.exit(0);
}
process.exit(2);
`,
      true,
    );
    file(
      join(bin, "pnpm"),
      `#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { appendFileSync, existsSync, readFileSync } from "node:fs";
const args = process.argv.slice(2);
appendFileSync(process.env.SMOKE_TEST_RECORD + "/calls.log", "pnpm " + args.join(" ") + "\\n");
const run = (cmd, rest) => process.exit(spawnSync(cmd, rest, { stdio: "inherit" }).status ?? 1);
if (args[0] === "install") {
  if (existsSync("FAIL_INSTALL")) {
    console.error("Error: ERR_PNPM_NO_OFFLINE_TARBALL");
    console.error("  Failed to fetch tarball for left-pad@1.3.0");
    process.exit(1);
  }
  process.exit(0);
}
if (args[0] === "exec" && args[1] === "authtempo") run(${JSON.stringify(join(app, "node_modules/.bin/authtempo"))}, args.slice(2));
if (args[0] === "exec") process.exit(127);
const script = JSON.parse(readFileSync("package.json", "utf8")).scripts?.[args[0]];
if (script === undefined) process.exit(1);
run("sh", ["-c", script + ' "$@"', "sh", ...args.slice(1)]);
`,
      true,
    );
    return {
      PATH: `${bin}:${process.env.PATH ?? ""}`,
      TMPDIR: tmp,
      SMOKE_TEST_RECORD: record,
      ...(pg === "" ? {} : { TEMPO_AUTH_PG_URL: pg }),
      ...more,
    };
  };

/** One run of the apps phase with the fake CLI: its lines and the record folder. */
function scaffoldRun(mode: Mode, pg?: string, more?: Record<string, string>) {
  let temp = "";
  const lines = appsRun((app, t) => {
    temp = t;
    return withCli(mode, pg, more)(app, t);
  });
  const record = join(temp, "record");
  const read = (name: string) => {
    try {
      return readFileSync(join(record, name), "utf8").split("\n").filter(Boolean);
    } catch {
      return [];
    }
  };
  return { lines, record, read, temp, failures: lines.filter((l) => l.startsWith("  ")) };
}

/** The failure lines of the scaffold part: each names the node stack or the Postgres key. */
const nodeLines = (lines: string[]) =>
  lines.filter((l) => l.startsWith("  node:") || l.includes("TEMPO_AUTH_PG_URL"));

const alive = (pid: number) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

describe("the scaffold part of the apps phase", () => {
  it("scaffolds, installs, typechecks, and starts each stack, and leaves no file", () => {
    const run = scaffoldRun("ok");
    expect(nodeLines(run.failures)).toEqual([]);
    expect(run.lines[0]).toMatch(/ cli=2 mcp=0 scaffolds=1 typecheck=1 started=1 failures=\d+$/);
    // The printed steps, with what a reader adds: the offline install with the
    // build scripts of the stack, and the secret of the tutorial before the start.
    const app = /^authtempo init (\S+) --stack node --json$/.exec(run.read("calls.log")[1] ?? "");
    expect(run.read("calls.log")).toEqual([
      "authtempo --help",
      `authtempo init ${app?.[1]} --stack node --json`,
      "pnpm install --offline --allow-build=bun",
      "pnpm typecheck",
      "pnpm exec authtempo secret --version 1 --out secret.txt",
      "authtempo secret --version 1 --out secret.txt",
    ]);
    // The .env of the start: the secret of the CLI, a new database, and a free port.
    const env = JSON.parse(readFileSync(join(run.record, "main-env.json"), "utf8")) as Record<
      string,
      unknown
    >;
    const sql = run.read("sql.log");
    const db = /^\S+ CREATE DATABASE "(smoke_node_[a-z0-9_]+)"$/.exec(sql[0] ?? "")?.[1];
    const port = String(env.PORT);
    expect([env.AUTH_SECRET, env.DATABASE_URL, env.BASE_URL, port]).toEqual([
      43,
      `postgres://tempo:tempo@127.0.0.1:1/${db}`,
      `http://127.0.0.1:${port}`,
      expect.stringMatching(/^\d+$/),
    ]);
    // The app gets the address of its own database, not the Postgres of the run.
    expect(Object.keys(env)).not.toContain("TEMPO_AUTH_PG_URL");
    // The two requests: the probe, and a session read that needs the tables of the migration.
    expect(run.read("requests").map((l) => l.replace(/ts_\S{43}/, "ts_<43>"))).toEqual([
      "GET /auth/health ",
      "GET /auth/session Bearer ts_<43>",
    ]);
    // Row 8: the database and the app folder are gone, and no process of the app lives.
    expect(sql).toEqual([
      `postgres://tempo:tempo@127.0.0.1:1/tempo_auth CREATE DATABASE "${db}"`,
      `postgres://tempo:tempo@127.0.0.1:1/tempo_auth DROP DATABASE IF EXISTS "${db}" WITH (FORCE)`,
    ]);
    expect(readdirSync(join(run.temp, "tmp"))).toEqual([]);
    expect(run.read("pids").map(Number).filter(alive)).toEqual([]);
  });

  it("fails a scaffold that names a workspace range, and does not install it", () => {
    const run = scaffoldRun("workspace");
    expect(nodeLines(run.failures)).toEqual([
      "  node: the scaffold names @authtempo/core as workspace:*, not 0.1.0",
    ]);
    expect(run.read("calls.log").filter((l) => l.startsWith("pnpm "))).toEqual([]);
    expect(run.lines[0]).toMatch(/ scaffolds=0 typecheck=0 started=0 /);
  });

  it("fails an install that exits with an error, with the first lines of the error", () => {
    const run = scaffoldRun("install");
    expect(nodeLines(run.failures)).toEqual([
      "  node: pnpm install --offline --allow-build=bun exited 1: Error: ERR_PNPM_NO_OFFLINE_TARBALL | Failed to fetch tarball for left-pad@1.3.0",
    ]);
    expect(run.lines[0]).toMatch(/ scaffolds=1 typecheck=0 started=0 /);
  });

  it("fails a scaffold that does not typecheck, with the first error line", () => {
    const run = scaffoldRun("typecheck");
    expect(nodeLines(run.failures)).toEqual([
      "  node: pnpm typecheck exited 2: src/main.ts(3,10): error TS2305: Module '\"@authtempo/core\"' has no exported member 'createAuth'.",
    ]);
    expect(run.lines[0]).toMatch(/ scaffolds=1 typecheck=0 started=1 /);
  });

  it("fails with no Postgres of the run, and starts no Postgres stack", () => {
    const run = scaffoldRun("ok", "");
    expect(nodeLines(run.failures)).toEqual([
      "  TEMPO_AUTH_PG_URL is not set, so no Postgres stack can start",
    ]);
    expect(run.lines[0]).toMatch(/ scaffolds=1 typecheck=1 started=0 /);
    expect(run.read("sql.log")).toEqual([]);
  });

  it("ends a server that never answers at its limit, with each process of its group", () => {
    const run = scaffoldRun("sleep", undefined, { AUTHTEMPO_SMOKE_START_MS: "2000" });
    expect(nodeLines(run.failures)).toEqual(["  node: no answer from /auth/health in 2 s"]);
    const pids = run.read("pids").map(Number);
    expect(pids).toHaveLength(2);
    expect(pids.filter(alive)).toEqual([]);
    expect(run.read("sql.log")).toHaveLength(2);
  });

  it("ends a process of the app folder that left the group of the start", () => {
    const run = scaffoldRun("escape");
    const pids = run.read("pids").map(Number);
    expect(pids).toHaveLength(2);
    expect(nodeLines(run.failures)).toEqual([
      `  node: 1 processes of the app folder lived after the stop, such as ${process.execPath} ${run.read("app")[0]}/ESCAPE idle`,
    ]);
    expect(pids.filter(alive)).toEqual([]);
    expect(run.lines[0]).toMatch(/ started=0 /);
  });

  it("fails on a wrong status of the session read", () => {
    const run = scaffoldRun("status");
    expect(nodeLines(run.failures)).toEqual(["  node: GET /auth/session answered 500, not 401"]);
    expect(run.lines[0]).toMatch(/ started=0 /);
  });

  it("fails on a printed step that it cannot run, and on a count below the stacks", () => {
    const run = scaffoldRun("step");
    expect(nodeLines(run.failures)).toEqual([
      "  node: the smoke has no rule for the printed step deno run main.ts",
    ]);
    expect(run.failures).toContain(
      "  the smoke counts scaffolds=1 typecheck=1 started=0 for 1 stacks of the packed CLI",
    );
  });

  it("fails a printed step after the start, which it cannot run on a stopped app", () => {
    const run = scaffoldRun("after");
    expect(nodeLines(run.failures)).toEqual([
      "  node: the smoke runs no printed step after the start: curl http://127.0.0.1:3000/auth/health",
    ]);
  });

  it("compares the files of the MCP tool scaffold with the files of init", () => {
    const lines = appsRun((app, temp) => {
      const env = withCli("ok")(app, temp);
      withMcp(server("0.1.0", [HIT], { files: ["package.json"], write: true }))(app);
      return env;
    });
    expect(mcpLines(lines)).toEqual([
      "  authtempo-mcp: scaffold wrote 1 files for the node stack, and authtempo init wrote 4",
    ]);
  });
});
