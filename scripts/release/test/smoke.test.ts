import { spawn, spawnSync } from "node:child_process";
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
import { afterEach, describe, expect, it, vi } from "vitest";
import { TEST_URL_NAME } from "../../../apps/site/src/data/npm-only.js";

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
function appsRun(edit: (app: string, temp: string) => unknown, flags: string[] = []): string[] {
  const { app, args, env } = appsSetup(edit, flags);
  const r = spawnSync(process.execPath, args, { cwd: app, encoding: "utf8", env });
  return r.stdout.split("\n");
}

/** A copy of the smoke app after `edit`, and the arguments and the env of its apps phase. */
function appsSetup(edit: (app: string, temp: string) => unknown, flags: string[]) {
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
  return { app, temp, env, args: ["smoke.mjs", config, "apps", ...flags] };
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

/**
 * The local Postgres of the fake packed CLI, the values of @authtempo/cli/stacks.
 * The one copy of the reader's URL in this file: the fake stacks entry, the
 * fixture .env.example, and the fixture wrangler.jsonc of workers-postgres
 * each take it from here. The scan of apps/site/test/test-ports.test.ts
 * exempts these two lines: the reader's database, not a slot of the test servers.
 */
const LOCAL_URL = "postgres://tempo:tempo@127.0.0.1:5439/tempo_auth";
const LOCAL_RUN =
  "docker run -d --name my-app-postgres -e POSTGRES_USER=tempo -e POSTGRES_PASSWORD=tempo -e POSTGRES_DB=tempo_auth -p 127.0.0.1:5439:5432 postgres:17.12-alpine";
const LOCAL_WAIT =
  "docker exec my-app-postgres timeout 30 sh -c 'until pg_isready -h 127.0.0.1 -U tempo -q; do sleep 1; done'";
/**
 * The docker run steps that the smoke refuses (review 2, R2-M7), by mode: a
 * bind on each interface with a major tag, a second -p, --network host, and
 * no -d. Each opens the known password or blocks the terminal of the reader.
 */
/** The host and container ports of the bind of LOCAL_RUN, such as <port>:5432: taken from the one copy. */
const PORTS = /-p 127\.0\.0\.1:(\S+) /.exec(LOCAL_RUN)?.[1] ?? "";
const BAD_RUNS = {
  docker: LOCAL_RUN.replace("-p 127.0.0.1:", "-p ").replace(
    "postgres:17.12-alpine",
    "postgres:17-alpine",
  ),
  "docker-port": LOCAL_RUN.replace(" postgres:", ` -p ${PORTS} postgres:`),
  "docker-network": LOCAL_RUN.replace(" postgres:", " --network host postgres:"),
  "docker-detach": LOCAL_RUN.replace(" -d ", " "),
} as const;
/** The check of the node stack of the fake packed CLI. */
const NODE_CHECK = "curl -i http://127.0.0.1:3000/auth/health";

/** The steps that `authtempo init <dir> --stack node` prints after `cd <dir>` (ruling Q3). */
const NODE_STEPS = [
  "git init",
  LOCAL_RUN,
  "pnpm install",
  LOCAL_WAIT,
  "cp .env.example .env",
  "pnpm exec authtempo secret --write-env .env",
  "node --env-file=.env src/main.ts",
];

/** How the fixture scaffold goes wrong, or "ok". "hyperdrive" and "differ" give the stack workers-postgres. */
type Mode =
  | "ok"
  | "workspace"
  | "install"
  | "typecheck"
  | "sleep"
  | "status"
  | "step"
  | "escape"
  | "escape-sleep"
  | "after"
  | "version"
  | "yaml"
  | "no-yaml"
  | "yaml-no-allow"
  | "hyperdrive"
  | "differ"
  | "url"
  | "shown"
  | "export"
  | "local-other"
  | "wide"
  // Ruling T11: the first sign-in of the README.
  | "no-base"
  | "mail-500"
  | "no-mail-line"
  | "link-other"
  | "me-401"
  | "printed-other"
  | "whoami-host"
  // Finding F1 of T11: the own test of the scaffold after the copy and the secret step.
  | "own-test-fails"
  | keyof typeof BAD_RUNS;
/** The overrides of the smoke app, as the dry run writes them. */
const OVERRIDES = 'overrides:\n  "@authtempo/core": "file:/x/authtempo-core-0.1.0.tgz"\n';

/** The local mail line of the fake scaffolds: LOCAL_MAIL_LINE of the fake packed CLI. */
const MAIL_LINE = "my-app: LOCAL DEV MAIL, NOT FOR A DEPLOY:";
/** The printed sign-in request of an origin, as STACK_INFO of the CLI gives it (ruling T11). */
const signInOf = (origin: string) =>
  `curl -i -X POST ${origin}/auth/magic-link/request -H 'content-type: application/json' -d '{"email":"you@example.com"}'`;

/**
 * The sign-in routes of the fake scaffolds, as the mail transport of a real
 * scaffold acts on a local BASE_URL: the request writes the mail line with the
 * link of BASE_URL of `ENV_FILE` to stdout, the verify sets the session cookie,
 * and /me answers the person. A marker file of the app changes one part.
 */
const SIGN_IN_FAKE = `
let signedIn = "";
const baseOf = () => /^BASE_URL=(.*)$/m.exec(readFileSync(ENV_FILE, "utf8"))?.[1] ?? "";
function signInAnswer(req, body) {
  if (req.method === "POST" && req.url === "/auth/magic-link/request") {
    if (existsSync("MAIL_500")) return { status: 500, body: '{"error":"internal"}' };
    signedIn = JSON.parse(body).email;
    const origin = existsSync("LINK_OTHER") ? "http://localhost:9" : baseOf();
    if (!existsSync("NO_MAIL_LINE"))
      console.log(${JSON.stringify(MAIL_LINE)} + " to " + signedIn + ": Open this link to sign in. " + origin + "/auth/magic-link/verify?token=ml_fixture");
    return { status: 200, body: '{"sent":true}' };
  }
  if (req.method === "POST" && req.url === "/auth/magic-link/verify") {
    if (JSON.parse(body).token !== "ml_fixture") return { status: 400, body: "{}" };
    return { status: 200, headers: { "set-cookie": "__Host-tempo_session=ts_fixture; Path=/; HttpOnly; Secure; SameSite=Lax" }, body: "{}" };
  }
  if (req.method === "GET" && req.url === "/me") {
    const ok = req.headers.cookie === "__Host-tempo_session=ts_fixture" && !existsSync("ME_401");
    return ok ? { status: 200, body: JSON.stringify({ email: signedIn }) } : { status: 401, body: '{"error":"unauthorized"}' };
  }
  return null;
}
`;

/**
 * The fake wrangler dev of the fixture workers-postgres: pnpm dev runs it. It
 * records its env and answers as the server of node does.
 */
const DEV = `
import { appendFileSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
const ENV_FILE = ".dev.vars";
${SIGN_IN_FAKE}
const record = process.env.SMOKE_TEST_RECORD;
writeFileSync(record + "/dev-env.json", JSON.stringify(process.env));
appendFileSync(record + "/pids", process.pid + "\\n");
const port = Number(process.argv[process.argv.indexOf("--port") + 1]);
createServer((req, res) => {
  let body = "";
  req.on("data", (d) => { body += d; });
  req.on("end", () => {
    const answer = signInAnswer(req, body);
    if (answer !== null) {
      res.writeHead(answer.status, { "content-type": "application/json", ...answer.headers });
      res.end(answer.body);
      return;
    }
    let status = 404;
    if (req.url === "/auth/health") status = 200;
    if (req.url === "/auth/session") status = 401;
    res.writeHead(status);
    res.end("{}");
  });
}).listen(port, "127.0.0.1");
`;

/**
 * The server of the fixture scaffold: plain JavaScript, so Node runs the .ts
 * file as it is. It records the env that node --env-file gave it, with the
 * length of the secret in place of the secret. It reads its port from its
 * .env file, so no test file reads a server address from the env (the scan
 * of apps/site/test/test-ports.test.ts).
 */
const MAIN = `
import { spawn } from "node:child_process";
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
const ENV_FILE = ".env";
${SIGN_IN_FAKE}
const record = process.env.SMOKE_TEST_RECORD;
// A folder in the TMPDIR of the app, as wrangler writes its miniflare-* folders.
mkdirSync(process.env.TMPDIR + "/miniflare-fixture", { recursive: true });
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
    let body = "";
    req.on("data", (d) => { body += d; });
    req.on("end", () => {
      appendFileSync(record + "/requests", req.method + " " + req.url + " " + (req.headers.authorization ?? "") + (req.headers.cookie ? "cookie" : "") + "\\n");
      const answer = signInAnswer(req, body);
      if (answer !== null) {
        res.writeHead(answer.status, { "content-type": "application/json", ...answer.headers });
        res.end(answer.body);
        return;
      }
      let status = 404;
      if (req.url === "/auth/health") status = 200;
      if (req.url === "/auth/session")
        status = existsSync("STATUS") ? 500 : /^Bearer ts_[A-Za-z0-9_-]{43}$/.test(req.headers.authorization ?? "") ? 401 : 400;
      res.writeHead(status, { "content-type": "application/json" });
      res.end("{}");
    });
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
    const stack =
      mode === "hyperdrive" || mode === "differ" || mode === "no-base"
        ? "workers-postgres"
        : "node";
    /** The docker run step of a mode of BAD_RUNS, or undefined. */
    const badRun: string | undefined = (BAD_RUNS as Record<string, string>)[mode];
    // The facts of the stacks entry that the smoke reads: the check of each stack and the local Postgres.
    const WORKER_CHECK = "curl -i http://localhost:8787/auth/health";
    const checks = {
      node: mode === "local-other" ? WORKER_CHECK : NODE_CHECK,
      "workers-postgres": WORKER_CHECK,
    };
    // The sign-in of each stack (ruling T11): the printed request names the origin of the check.
    const originOf = (check: string) => /^curl -i (\S+)\/auth\/health$/.exec(check)?.[1] ?? "";
    const info = {
      node: {
        check: checks.node,
        signIn: signInOf(
          mode === "printed-other" ? "http://127.0.0.1:4000" : originOf(checks.node),
        ),
        // Mode whoami-host: a path that would send the cookie to another host (R4-M4 of T11).
        whoami: mode === "whoami-host" ? "@evil.example/me" : "/me",
      },
      "workers-postgres": {
        check: checks["workers-postgres"],
        signIn: signInOf(originOf(checks["workers-postgres"])),
        whoami: "/me",
      },
    };
    file(
      join(cli, "stacks.js"),
      [
        `export const STACKS = [${JSON.stringify(stack)}];`,
        `export const STACK_INFO = ${JSON.stringify(info)};`,
        `export const LOCAL_MAIL_LINE = ${JSON.stringify(MAIL_LINE)};`,
        'export const SESSION_COOKIE = "__Host-tempo_session";',
        `export const LOCAL_POSTGRES_URL = ${JSON.stringify(LOCAL_URL)};`,
        `export const LOCAL_POSTGRES_RUN = ${JSON.stringify(badRun ?? LOCAL_RUN)};`,
        `export const LOCAL_POSTGRES_WAIT = ${JSON.stringify(LOCAL_WAIT)};`,
        "",
      ].join("\n"),
    );
    // The overrides that the dry run writes beside smoke.mjs.
    file(join(app, "pnpm-workspace.yaml"), OVERRIDES);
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
    // A query takes 200 ms, as a real one takes time: an exit during it loses the line.
    unsafe: async (q) => {
      appendFileSync(process.env.SMOKE_TEST_RECORD + "/sql-start.log", q + "\\n");
      await new Promise((done) => setTimeout(done, 200));
      appendFileSync(process.env.SMOKE_TEST_RECORD + "/sql.log", url + " " + q + "\\n");
      return [];
    },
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
        scripts: { typecheck: "node typecheck.mjs", test: "node own-test.mjs" },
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
      `# The settings of the server.\nAUTH_SECRET=\nDATABASE_URL=${mode === "url" ? "postgres://tempo:tempo@localhost:5432/other" : LOCAL_URL}\nBASE_URL=http://127.0.0.1:3000\n`,
    );
    // The build list of the scaffold, as init writes it since Task 5: the smoke keeps it,
    // and adds its overrides after it. Mode no-yaml is a scaffold from before Task 5.
    // Mode yaml-no-allow is a pnpm-workspace.yaml with no allowBuilds (R3-M7).
    if (mode === "yaml-no-allow") file(join(scaffold, "pnpm-workspace.yaml"), "packages: []\n");
    else if (mode !== "no-yaml")
      file(join(scaffold, "pnpm-workspace.yaml"), "allowBuilds:\n  bun: true\n");
    if (mode === "shown") file(join(scaffold, "SHOWN"), "");
    if (mode === "wide") file(join(scaffold, "WIDE"), "");
    // A Worker whose wrangler dev reads another database than the migration.
    if (mode === "local-other")
      file(
        join(scaffold, "wrangler.jsonc"),
        '{ "hyperdrive": [{ "binding": "HYPERDRIVE", "localConnectionString": "postgres://tempo:tempo@localhost:5432/other" }] }\n',
      );
    file(join(scaffold, "src/main.ts"), MAIN);
    const marker = {
      install: "FAIL_INSTALL",
      typecheck: "TYPE_ERROR",
      sleep: "SLEEP",
      "escape-sleep": "SLEEP",
      status: "STATUS",
      version: "WRONG_VERSION",
    }[mode as string];
    if (marker !== undefined) file(join(scaffold, marker), "");
    if (mode === "escape" || mode === "escape-sleep")
      file(join(scaffold, "ESCAPE"), "setInterval(() => {}, 1000);\n");
    // A scaffold with its own pnpm-workspace.yaml, such as a fix of the install of Task 5.
    if (mode === "yaml") file(join(scaffold, "pnpm-workspace.yaml"), "allowBuilds:\n  bun: true\n");
    // The scaffold of workers-postgres: the Hyperdrive binding of the reader's Postgres.
    const worker = join(cli, "fixture/workers-postgres");
    file(
      join(worker, "package.json"),
      JSON.stringify({
        name: "my-app",
        type: "module",
        scripts: { typecheck: "node -e 0", dev: "node dev.mjs", test: "node own-test.mjs" },
        dependencies: { "@authtempo/core": CLI },
        devDependencies: { "@authtempo/cli": CLI },
      }),
    );
    // The origin of wrangler dev, as init writes it since ruling T11. Mode no-base is a
    // scaffold from before: with no BASE_URL, the link of the mail names the vars origin.
    file(
      join(worker, ".dev.vars.example"),
      mode === "no-base" ? "AUTH_SECRET=\n" : "AUTH_SECRET=\nBASE_URL=http://localhost:8787\n",
    );
    // The own test of each fixture scaffold (finding F1 of T11): it records the env file and
    // whether the Postgres key is set (never its value), and fails with the lines of vitest in
    // mode own-test-fails. TEST_URL_NAME keeps the name of the key out of this file, as in
    // packages/cli/test/init.test.ts, so the port scan of the site reads no helper here.
    const ownTest = `import { appendFileSync, existsSync, readFileSync } from "node:fs";
const file = existsSync(".dev.vars") ? ".dev.vars" : ".env";
const text = existsSync(file) ? readFileSync(file, "utf8") : "";
const pg = Object.keys(process.env).includes(${JSON.stringify(TEST_URL_NAME)});
appendFileSync(process.env.SMOKE_TEST_RECORD + "/own-test.log", [file, /^AUTH_SECRET=\\S{43}$/m.test(text) ? "secret" : "no-secret", pg ? "pg" : "no-pg"].join(" ") + "\\n");
if (existsSync("OWN_TEST_FAILS")) {
  console.log(" FAIL  test/sign-in.test.ts > the mail transport of the scaffold");
  console.log("      Tests  5 failed | 18 passed (23)");
  process.exit(1);
}
`;
    file(join(scaffold, "own-test.mjs"), ownTest);
    file(join(worker, "own-test.mjs"), ownTest);
    for (const [m, marker] of [
      ["mail-500", "MAIL_500"],
      ["no-mail-line", "NO_MAIL_LINE"],
      ["link-other", "LINK_OTHER"],
      ["me-401", "ME_401"],
      ["own-test-fails", "OWN_TEST_FAILS"],
    ] as const)
      if (mode === m) {
        file(join(scaffold, marker), "");
        file(join(worker, marker), "");
      }
    // The build list of a Worker scaffold since Task 5: with none, the smoke fails the install.
    file(join(worker, "pnpm-workspace.yaml"), "allowBuilds:\n  esbuild: true\n  workerd: true\n");
    file(
      join(worker, "wrangler.jsonc"),
      `{\n  "hyperdrive": [\n    {\n      "binding": "HYPERDRIVE",\n      "localConnectionString": "${LOCAL_URL}"\n    }\n  ]\n}\n`,
    );
    file(join(worker, "dev.mjs"), DEV);
    const exported = mode === "differ" ? LOCAL_URL.replace("tempo_auth", "other") : "postgres://…";
    const exportStep = (url: string) => `export DATABASE_URL='${url}'`;
    // The steps up to the secret step: git init, the Postgres, the install, the wait, cp, the secret.
    const upToSecret = NODE_STEPS.slice(0, 6);
    const steps =
      stack === "workers-postgres"
        ? [
            "pnpm install",
            "cp .dev.vars.example .dev.vars",
            `export DATABASE_URL='${exported}'`,
            "pnpm exec authtempo migrate --target postgres",
            "pnpm dev",
          ]
        : mode === "step"
          ? [...NODE_STEPS.slice(0, 4), "deno run main.ts"]
          : mode === "after"
            ? [...NODE_STEPS, "curl http://127.0.0.1:3000/auth/health"]
            : mode === "export"
              ? [...upToSecret, exportStep("postgres://tempo:tempo@localhost:5432/other")]
              : mode === "local-other"
                ? [...upToSecret, exportStep(LOCAL_URL), "pnpm dev"]
                : badRun !== undefined
                  ? NODE_STEPS.map((s) => (s === LOCAL_RUN ? badRun : s))
                  : NODE_STEPS;
    file(
      join(app, "node_modules/.bin/authtempo"),
      `#!/usr/bin/env node
import { appendFileSync, chmodSync, cpSync, existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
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
  cpSync(join(${JSON.stringify(join(cli, "fixture"))}, args[3]), dir, { recursive: true });
  const files = readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile())
    .map((e) => relative(dir, join(e.parentPath, e.name)))
    .sort();
  const next = ["cd " + args[1], ...${JSON.stringify(steps)}];
  console.log(JSON.stringify({ stack: args[3], dir, files, next, exit: 0, stopped: null }));
  process.exit(0);
}
if (args[0] === "secret") {
  // --write-env: the value into the AUTH_SECRET line, mode 0600, and no value on screen.
  // As the real CLI, it refuses a folder with no git work tree, so the ok row proves git init.
  if (!existsSync(".git")) {
    console.error("stopped: no git work tree holds " + process.cwd());
    process.exit(2);
  }
  const file = args[args.indexOf("--write-env") + 1];
  const value = randomBytes(32).toString("base64url");
  writeFileSync(file, readFileSync(file, "utf8").replace(/^AUTH_SECRET=$/m, "AUTH_SECRET=" + value), { mode: 0o600 });
  chmodSync(file, existsSync("WIDE") ? 0o644 : 0o600);
  if (existsSync("SHOWN")) console.error("wrote " + value);
  process.exit(0);
}
if (args[0] === "migrate") {
  writeFileSync(process.env.SMOKE_TEST_RECORD + "/migrate-env.json", JSON.stringify(process.env));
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
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
const args = process.argv.slice(2);
const record = process.env.SMOKE_TEST_RECORD;
appendFileSync(record + "/calls.log", "pnpm " + args.join(" ") + "\\n");
const run = (cmd, rest) => process.exit(spawnSync(cmd, rest, { stdio: "inherit" }).status ?? 1);
if (args[0] === "install") {
  // The workspace file that the install reads, for the test to compare.
  appendFileSync(process.env.SMOKE_TEST_RECORD + "/workspace.yaml", readFileSync("pnpm-workspace.yaml", "utf8"));
  if (existsSync("FAIL_INSTALL")) {
    console.error("Error: ERR_PNPM_NO_OFFLINE_TARBALL");
    console.error("  Failed to fetch tarball for left-pad@1.3.0");
    process.exit(1);
  }
  if (existsSync("pnpm-workspace.yaml"))
    writeFileSync(record + "/install-yaml", readFileSync("pnpm-workspace.yaml", "utf8"));
  // Each @authtempo package of the app, at the packed version or at another one.
  const pkg = JSON.parse(readFileSync("package.json", "utf8"));
  for (const name of Object.keys({ ...pkg.dependencies, ...pkg.devDependencies }))
    if (name.startsWith("@authtempo/")) {
      mkdirSync("node_modules/" + name, { recursive: true });
      const version = existsSync("WRONG_VERSION") ? "0.0.9" : ${JSON.stringify(CLI)};
      writeFileSync("node_modules/" + name + "/package.json", JSON.stringify({ name, version }));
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
function scaffoldRun(mode: Mode, pg?: string, more?: Record<string, string>, flags: string[] = []) {
  let temp = "";
  const lines = appsRun((app, t) => {
    temp = t;
    return withCli(mode, pg, more)(app, t);
  }, flags);
  return { lines, ...recordOf(temp), temp, failures: lines.filter((l) => l.startsWith("  ")) };
}

/** The record folder of a run in `temp`, and a reader of its line files. */
function recordOf(temp: string) {
  const record = join(temp, "record");
  const read = (name: string) => {
    try {
      return readFileSync(join(record, name), "utf8").split("\n").filter(Boolean);
    } catch {
      return [];
    }
  };
  const json = (name: string) =>
    JSON.parse(readFileSync(join(record, name), "utf8")) as Record<string, unknown>;
  return { record, read, json };
}

/** The failure lines of the scaffold part: each names a stack or the Postgres key. */
const nodeLines = (lines: string[]) =>
  lines.filter(
    (l) =>
      l.startsWith("  node:") ||
      l.startsWith("  workers-postgres:") ||
      l.includes("TEMPO_AUTH_PG_URL"),
  );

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
    expect(run.lines[0]).toMatch(
      / cli=2 mcp=0 scaffolds=1 typecheck=1 started=1 signins=1 tested=1 failures=\d+$/,
    );
    // The printed steps as printed (ruling Q3): the install adds --offline only,
    // and the secret step is the one that init printed. After the secret step the
    // own test of the scaffold runs (finding F1 of T11).
    const app = /^authtempo init (\S+) --stack node --json$/.exec(run.read("calls.log")[1] ?? "");
    expect(run.read("calls.log")).toEqual([
      "authtempo --help",
      `authtempo init ${app?.[1]} --stack node --json`,
      "pnpm install --offline",
      "pnpm typecheck",
      "pnpm exec authtempo secret --write-env .env",
      "authtempo secret --write-env .env",
      "pnpm test",
    ]);
    // The own test saw the copy with the secret, and the database of the stack.
    expect(run.read("own-test.log")).toEqual([".env secret pg"]);
    // The install read the build list of the scaffold, with the overrides after it.
    expect(run.read("workspace.yaml")).toEqual([
      "allowBuilds:",
      "  bun: true",
      ...OVERRIDES.split("\n").filter(Boolean),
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
    // Its TMPDIR is in the temp folder of the smoke, so the removal of that folder
    // removes what the app writes there (R2 of the re-review).
    expect(String(env.TMPDIR)).toMatch(/\/authtempo-smoke-[^/]+\/\.tmp$/);
    // The probe, a session read that needs the tables of the migration, and the first
    // sign-in of the README (ruling T11): the request, the verify, and /me with the cookie.
    expect(run.read("requests").map((l) => l.replace(/ts_\S{43}/, "ts_<43>"))).toEqual([
      "GET /auth/health ",
      "GET /auth/session Bearer ts_<43>",
      "POST /auth/magic-link/request ",
      "POST /auth/magic-link/verify ",
      "GET /me cookie",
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
      "  node: pnpm install --offline exited 1: Error: ERR_PNPM_NO_OFFLINE_TARBALL | Failed to fetch tarball for left-pad@1.3.0",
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
    // The docker run step comes first, so the stack stops before its install.
    expect(run.lines[0]).toMatch(/ scaffolds=1 typecheck=0 started=0 /);
    expect(run.read("sql.log")).toEqual([]);
  });

  it("fails an env file whose DATABASE_URL is not the address of the docker run step", () => {
    const run = scaffoldRun("url");
    expect(nodeLines(run.failures)).toEqual([
      `  node: DATABASE_URL of .env is postgres://tempo:tempo@localhost:5432/other, not the address of the docker run step ${LOCAL_URL}`,
    ]);
    expect(run.lines[0]).toMatch(/ started=0 /);
  });

  it("fails an export step or a wrangler.jsonc that names another database than the docker run step", () => {
    expect(nodeLines(scaffoldRun("export").failures)).toEqual([
      `  node: the step export DATABASE_URL='postgres://tempo:tempo@localhost:5432/other' names postgres://tempo:tempo@localhost:5432/other, not the address of the docker run step ${LOCAL_URL}`,
    ]);
    // The migration would run on the export address, and pnpm dev on localConnectionString.
    // The check of Task 6 at the export step finds it first.
    expect(nodeLines(scaffoldRun("local-other").failures)).toEqual([
      `  node: the printed DATABASE_URL names ${LOCAL_URL}, and pnpm dev connects to the localConnectionString postgres://tempo:tempo@localhost:5432/other of wrangler.jsonc: the app would run on another database than the migration`,
    ]);
  });

  it("fails a secret step that prints the value", () => {
    const run = scaffoldRun("shown");
    expect(nodeLines(run.failures)).toEqual([
      "  node: pnpm exec authtempo secret --write-env .env printed the value of AUTH_SECRET",
    ]);
    // The failure line names the step, never the value.
    expect(run.lines.join("\n")).not.toMatch(/[A-Za-z0-9_-]{43}/);
    expect(nodeLines(scaffoldRun("wide").failures)).toEqual([
      "  node: .env has mode 644 after pnpm exec authtempo secret --write-env .env, not 600",
    ]);
  });

  it("fails a docker run step that binds each interface or names a major tag only", () => {
    const run = scaffoldRun("docker");
    expect(nodeLines(run.failures)).toEqual([
      `  node: the docker run step has ${PORTS} as word 13, not 127.0.0.1:<port>:5432`,
      "  node: the docker run step has postgres:17-alpine as word 14, not postgres:<x.y>-alpine",
    ]);
    // The stack stops before its install, and no database is made.
    expect(run.lines[0]).toMatch(/ scaffolds=1 typecheck=0 started=0 /);
    expect(run.read("sql.log")).toEqual([]);
  });

  // The allowed form of the docker run step: each other flag fails (review 2, R2-M7).
  const FORM =
    "docker run -d --name <name> -e POSTGRES_USER=<user> -e POSTGRES_PASSWORD=<password> -e POSTGRES_DB=<database> -p 127.0.0.1:<port>:5432 postgres:<x.y>-alpine";
  for (const [mode, words] of [
    ["docker-port", 16],
    ["docker-network", 16],
    ["docker-detach", 13],
  ] as const)
    it(`fails a docker run step with another form: ${mode}`, () => {
      const run = scaffoldRun(mode);
      expect(nodeLines(run.failures)).toEqual([
        `  node: the docker run step has ${words} words, not the 14 of ${FORM}`,
      ]);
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

  it("fails on a process of the app folder that left the group of the start, by its pid", () => {
    const run = scaffoldRun("escape");
    const [main, escaped] = run.read("pids").map(Number);
    if (main === undefined || escaped === undefined)
      throw new Error("the fixture recorded no pids");
    expect(nodeLines(run.failures)).toEqual([
      `  node: 1 processes of the app folder lived after the stop: ${escaped} ${process.execPath} ${run.read("app")[0]}/ESCAPE idle`,
    ]);
    expect(run.lines[0]).toMatch(/ started=0 /);
    // The smoke stops no process by a name: the process of the fixture lives,
    // and this test ends it by the pid that the fixture recorded.
    expect([alive(main), alive(escaped)]).toEqual([false, true]);
    process.kill(escaped, "SIGKILL");
  });

  it("fails an install that gives another version than the packed one", () => {
    const run = scaffoldRun("version");
    expect(nodeLines(run.failures)).toEqual([
      "  node: the install gave @authtempo/core 0.0.9, not the packed 0.1.0",
    ]);
    expect(run.lines[0]).toMatch(/ scaffolds=1 typecheck=0 started=0 /);
  });

  it("keeps the pnpm-workspace.yaml of a scaffold, and gives no flag when it allows the builds", () => {
    const run = scaffoldRun("yaml");
    expect(nodeLines(run.failures)).toEqual([]);
    expect(run.read("calls.log")).toContain("pnpm install --offline");
    expect(readFileSync(join(run.record, "install-yaml"), "utf8")).toBe(
      `allowBuilds:\n  bun: true\n${OVERRIDES}`,
    );
  });

  it("fails a scaffold with no allowBuilds, as the printed pnpm install of a reader fails", () => {
    // Review 2, R2-M9: the smoke gives no --allow-build flag of its own. Since Task 5
    // each scaffold of init has the file, so mode no-yaml stands for one without it.
    const run = scaffoldRun("no-yaml");
    expect(nodeLines(run.failures)).toEqual([
      "  node: the scaffold has no allowBuilds, so the printed pnpm install fails",
    ]);
    expect(run.read("calls.log").filter((l) => l.startsWith("pnpm install"))).toEqual([]);
    expect(run.lines[0]).toMatch(/ scaffolds=1 typecheck=0 started=0 /);
  });

  it("fails a scaffold whose pnpm-workspace.yaml has no allowBuilds (R3-M7)", () => {
    const run = scaffoldRun("yaml-no-allow");
    expect(nodeLines(run.failures)).toEqual([
      "  node: the scaffold has no allowBuilds, so the printed pnpm install fails",
    ]);
    expect(run.read("calls.log").filter((l) => l.startsWith("pnpm install"))).toEqual([]);
    expect(run.lines[0]).toMatch(/ scaffolds=1 typecheck=0 started=0 /);
  });

  it("runs the migration and the app of workers-postgres on one database", () => {
    const run = scaffoldRun("hyperdrive");
    expect(nodeLines(run.failures)).toEqual([]);
    expect(run.lines[0]).toMatch(/ scaffolds=1 typecheck=1 started=1 /);
    const db = /^\S+ CREATE DATABASE "(smoke_workers_postgres_[a-z0-9_]+)"$/.exec(
      run.read("sql.log")[0] ?? "",
    )?.[1];
    const url = `postgres://tempo:tempo@127.0.0.1:1/${db}`;
    expect(run.json("migrate-env.json").DATABASE_URL).toBe(url);
    expect(run.json("dev-env.json").CLOUDFLARE_HYPERDRIVE_LOCAL_CONNECTION_STRING_HYPERDRIVE).toBe(
      url,
    );
    expect(run.read("calls.log").filter((l) => l.startsWith("pnpm dev "))).toEqual([
      expect.stringMatching(/^pnpm dev --port \d+ --ip 127\.0\.0\.1$/),
    ]);
  });

  it("fails a printed DATABASE_URL that differs from the address of pnpm dev", () => {
    const run = scaffoldRun("differ");
    const other = LOCAL_URL.replace("tempo_auth", "other");
    expect(nodeLines(run.failures)).toEqual([
      `  workers-postgres: the printed DATABASE_URL names ${other}, and pnpm dev connects to the localConnectionString ${LOCAL_URL} of wrangler.jsonc: the app would run on another database than the migration`,
    ]);
    expect(run.read("sql.log")).toEqual([]);
  });

  it("runs init and its checks only with --no-scaffolds, and names the skip", () => {
    const run = scaffoldRun("ok", "", undefined, ["--no-scaffolds"]);
    expect(run.lines[0]).toMatch(
      / cli=2 mcp=0 scaffolds=1 typecheck=skipped started=skipped signins=skipped tested=skipped failures=\d+$/,
    );
    expect(nodeLines(run.failures)).toEqual([]);
    expect(run.read("calls.log").filter((l) => l.startsWith("pnpm "))).toEqual([]);
  });

  /**
   * Starts the smoke as a child of this test in `mode`, waits until the app
   * recorded `pids` pids, and sends SIGINT to the smoke, the child of this
   * test, by its pid. Answers the exit code, the failure lines, and the record.
   */
  async function sigintRun(
    mode: Mode,
    pids: number,
    ready = (run: ReturnType<typeof recordOf>) => expect(run.read("pids")).toHaveLength(pids),
  ) {
    let temp = "";
    const { app, args, env } = appsSetup((dir, t) => {
      temp = t;
      return withCli(mode)(dir, t);
    }, []);
    const child = spawn(process.execPath, args, {
      cwd: app,
      env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    child.stdout.setEncoding("utf8").on("data", (d) => {
      stdout += d;
    });
    const exited = new Promise<number | null>((done) => child.once("exit", (code) => done(code)));
    const run = recordOf(temp);
    // By default: the app and its other processes have started, and the start waits for a health answer.
    await vi.waitFor(() => ready(run), { timeout: 20_000 });
    child.kill("SIGINT");
    const code = await exited;
    // The lines of the signal path. The fixture smoke app installs no package, so it has others.
    const failures = stdout
      .split("\n")
      .filter((l) => l.startsWith("  the smoke") || l.includes("processes of the scaffold folder"));
    return { code, failures, temp, ...run };
  }

  it("ends each child, the folders, and the databases on SIGINT", async () => {
    const run = await sigintRun("sleep", 2);
    expect(run.code).toBe(130);
    expect(run.failures).toEqual(["  the smoke ended on SIGINT"]);
    expect(run.read("pids").map(Number).filter(alive)).toEqual([]);
    // No folder stays: also no miniflare-* folder of an app (R2 of the re-review).
    expect(readdirSync(join(run.temp, "tmp"))).toEqual([]);
    // The DROP ends before the exit (R1 of the re-review): the fake query takes 200 ms.
    expect(run.read("sql.log").map((l) => l.split(" ").slice(1, 3).join(" "))).toEqual([
      "CREATE DATABASE",
      "DROP DATABASE",
    ]);
  });

  it("ends the DROP that the main flow started before it exits on SIGINT", async () => {
    // R1 of the re-review: the main flow took the names, and the cleanup exited
    // before that DROP ended. The signal comes when the DROP has started.
    const run = await sigintRun("ok", 0, (r) =>
      expect(r.read("sql-start.log").some((l) => l.startsWith("DROP DATABASE"))).toBe(true),
    );
    expect(run.code).toBe(130);
    expect(run.read("sql.log").map((l) => l.split(" ").slice(1, 3).join(" "))).toEqual([
      "CREATE DATABASE",
      "DROP DATABASE",
    ]);
  });

  it("reports a process in a group of its own on SIGINT, by its pid, and stops it not", async () => {
    // R3 of the re-review: the cleanup of a signal reads ps for the scaffold folder.
    const run = await sigintRun("escape-sleep", 3);
    const [, escaped] = run.read("pids").map(Number);
    if (escaped === undefined) throw new Error("the fixture recorded no escaped pid");
    try {
      expect(run.code).toBe(130);
      expect(run.failures).toEqual([
        "  the smoke ended on SIGINT",
        `  1 processes of the scaffold folder lived after the stop: ${escaped} ${process.execPath} ${run.read("app")[0]}/ESCAPE idle`,
      ]);
      // Its own children are gone; the process of the fixture lives.
      expect(run.read("pids").map(Number).filter(alive)).toEqual([escaped]);
    } finally {
      // This test ends the process of its fixture by the pid that the fixture recorded.
      if (alive(escaped)) process.kill(escaped, "SIGKILL");
    }
  });

  it("ends itself at its total limit, before the step limit of the dry run", () => {
    const run = scaffoldRun("sleep", undefined, { AUTHTEMPO_SMOKE_TOTAL_MS: "3000" });
    expect(run.failures).toContain("  the smoke did not end in its total limit of 3 s");
    expect(run.read("pids").map(Number).filter(alive)).toEqual([]);
    expect(readdirSync(join(run.temp, "tmp"))).toEqual([]);
    expect(run.read("sql.log")).toHaveLength(2);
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
      "  the smoke counts scaffolds=1 typecheck=1 started=0 signins=0 tested=0 for 1 stacks of the packed CLI",
    );
  });

  it("fails a stack whose own test fails after the copy and the secret step (finding F1 of T11)", () => {
    const run = scaffoldRun("own-test-fails");
    expect(nodeLines(run.failures)).toEqual([
      "  node: pnpm test of the scaffold exited 1 after the copy and the secret step: FAIL  test/sign-in.test.ts > the mail transport of the scaffold",
    ]);
    expect(run.lines[0]).toMatch(/ tested=0 /);
    expect(run.failures.some((l) => l.startsWith("  the smoke counts "))).toBe(true);
  });

  it("runs the own test of a Worker scaffold with its .dev.vars, and no Postgres key for it", () => {
    const run = scaffoldRun("hyperdrive");
    expect(run.lines[0]).toMatch(/ tested=1 /);
    // The Postgres stack gets the database of its docker run step; the fake has no such step.
    expect(run.read("own-test.log")).toEqual([".dev.vars no-secret no-pg"]);
  });

  // Ruling T11: each started stack must pass the first sign-in of its README.
  const signInFails: [Mode, string][] = [
    ["mail-500", "  node: the sign-in request answered 500, not 200"],
    [
      "no-mail-line",
      '  node: the app wrote no line with "my-app: LOCAL DEV MAIL, NOT FOR A DEPLOY:" after the sign-in request',
    ],
    [
      "whoami-host",
      "  node: the path of the signed-in person is no path of the app: @evil.example/me",
    ],
    [
      "link-other",
      "  node: the mail line holds no link of http://127.0.0.1:<port>/auth/magic-link/verify",
    ],
    ["me-401", "  node: GET /me with the session answered 401, not 200 with you@example.com"],
    [
      "printed-other",
      "  node: the printed sign-in is no POST of an email to /auth/magic-link/request of http://127.0.0.1:3000",
    ],
    [
      "no-base",
      "  workers-postgres: BASE_URL of .dev.vars is missing, not the origin of the check http://localhost:8787",
    ],
  ];
  for (const [mode, line] of signInFails)
    it(`fails a stack whose first sign-in does not pass: ${mode}`, () => {
      const run = scaffoldRun(mode);
      expect(
        nodeLines(run.failures).map((l) => l.replace(/127\.0\.0\.1:\d+\//, "127.0.0.1:<port>/")),
      ).toEqual([line]);
      expect(run.lines[0]).toMatch(/ signins=0 /);
      expect(run.failures.some((l) => l.startsWith("  the smoke counts "))).toBe(true);
      // No failure line holds the link or the session: each is a credential.
      expect(run.lines.join("\n")).not.toMatch(/ml_fixture|ts_fixture/);
    });

  it("signs in once on a Worker stack, with BASE_URL of .dev.vars at the port of the start", () => {
    const run = scaffoldRun("hyperdrive");
    expect(run.lines[0]).toMatch(/ started=1 signins=1 /);
    expect(run.lines.join("\n")).not.toMatch(/ml_fixture|ts_fixture/);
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
      // Six fixture files since finding F1 of T11 added own-test.mjs.
      "  authtempo-mcp: scaffold wrote 1 files for the node stack, and authtempo init wrote 6",
    ]);
  });
});
