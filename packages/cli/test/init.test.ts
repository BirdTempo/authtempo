import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { createAuth, createMemoryAdapter } from "@authtempo/core";
import { DEFAULT_COOKIE_NAME } from "@authtempo/core/credentials";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
// The rules of check-npm-only of the site (one source). The file imports no
// Node module. A change of it does not reach the turbo key of this test, and
// the release runs keep the cache off. TEST_URL_NAME keeps the name of the
// test variable out of this file, so the scan of the serverUrl copies
// (apps/site/test/test-ports.test.ts) reads no helper here.
import { NPM_ONLY_RULES, TEST_URL_NAME } from "../../../apps/site/src/data/npm-only.js";
import { INIT_JSON_KEYS } from "../src/json.js";
import {
  LOCAL_MAIL_LINE,
  LOCAL_POSTGRES_RUN,
  LOCAL_POSTGRES_URL,
  LOCAL_POSTGRES_WAIT,
  SESSION_COOKIE,
} from "../src/stacks.js";
import {
  exampleFiles,
  extraFiles,
  nextSteps,
  renderAll,
  renderStack,
  rewrite,
  STACK_INFO,
  STACKS,
  type Stack,
  type TemplateFile,
  UNPUBLISHED,
  UNPUBLISHED_NOTE,
} from "../src/templates.js";
import { assertFreshBuild, linesOf, PKG, REPO, runBin } from "./support/bin.js";

const VERSION = (JSON.parse(readFileSync(join(PKG, "package.json"), "utf8")) as { version: string })
  .version;
const TEST_SECRET = "0123456789abcdef0123456789abcdef";
/**
 * The name of the env value that wrangler reads for the local connection
 * string of the binding HYPERDRIVE. The workerd test of the Postgres stack
 * sets it. It is a name, not a value, and it is longer than 32 characters.
 * The scan lets this one text pass, so a real token of that shape still fails.
 */
const WRANGLER_ENV_NAME = "CLOUDFLARE_HYPERDRIVE_LOCAL_CONNECTION_STRING_HYPERDRIVE";
let templates: Record<Stack, TemplateFile[]>;
const PKG_JSON = JSON.parse(readFileSync(join(PKG, "package.json"), "utf8")) as {
  version: string;
};

/**
 * The top folder of a git work tree that ignores nothing, for the folders of
 * fresh(): init prints no git init there. Not .scaffold of this package: the
 * repository ignores .scaffold, so init prints git init there (R3-M4).
 */
const TOP = realpathSync(mkdtempSync(join(tmpdir(), "authtempo-init-work-")));
spawnSync("git", ["init", "-q"], { cwd: TOP });
/** The folders that this file made, and those of a failed test, kept for diagnosis. */
const made: string[] = [];
const kept = new Set<string>();
const fresh = (name: string) => {
  const dir = join(TOP, `${name}-${crypto.randomUUID().slice(0, 8)}`);
  made.push(dir);
  return dir;
};
/** A new folder outside each git work tree: under the system temp folder (ruling T6 of Task 5). */
const outside = (name: string) => {
  const dir = join(realpathSync(mkdtempSync(join(tmpdir(), "authtempo-init-"))), name);
  made.push(dirname(dir));
  return dir;
};

const INSIDE_LINE = `No git init: the app is inside the git repository at ${TOP}.`;
/** The steps of a folder inside a work tree: the printed steps with no git init. */
const insideSteps = (stack: Stack) =>
  nextSteps(stack, !UNPUBLISHED).filter((s) => s !== "git init");

beforeEach(({ onTestFailed }) => {
  const start = made.length;
  onTestFailed(() => {
    for (const dir of made.slice(start)) kept.add(dir);
  });
});

afterAll(() => {
  for (const dir of made) if (!kept.has(dir)) rmSync(dir, { recursive: true, force: true });
  if (kept.size > 0) console.error(`kept for diagnosis: ${[...kept].join(", ")}`);
  else rmSync(TOP, { recursive: true, force: true });
});

beforeAll(() => {
  assertFreshBuild();
  templates = JSON.parse(readFileSync(join(PKG, "dist/templates.json"), "utf8")) as Record<
    Stack,
    TemplateFile[]
  >;
});

/**
 * A path part of a cited page, such as 2026-07-28-improved-record-display-format.
 * It has two or more parts joined by hyphens. Each part is all lowercase letters
 * or all digits. A random key part mixes letters and digits, so a UUID, a Mailchimp
 * key (<32 hex>-us21), and a Mailgun key (key-<32 characters>) are no slug. A key
 * part of letters only would pass; the scan accepts that rare case for a cited URL.
 * The test "writes no secret into any file" holds these shapes as probes.
 */
function isSlug(text: string): boolean {
  return /^(?:[a-z]+|\d+)(?:-(?:[a-z]+|\d+))+$/.test(text);
}

/**
 * The secrets that a file must not hold (spec 19): a private key, a filled
 * AUTH_SECRET or DATABASE_URL line, a URL with a password on a host other
 * than this machine, and a long token other than the documented test
 * secret and the all-zero placeholder ids of the examples.
 */
function secretsIn(path: string, text: string): string[] {
  const found: string[] = [];
  if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text)) found.push(`${path}: a private key`);
  // The one value that a file may give: the local Postgres of the docker run
  // step, a container on this machine (ruling Q3 of the tutorials plan).
  for (const m of text.matchAll(/^(AUTH_SECRET|DATABASE_URL)=(\S+)/gm))
    if (!(m[1] === "DATABASE_URL" && m[2] === LOCAL_POSTGRES_URL))
      found.push(`${path}: ${m[1]} holds a value`);
  for (const m of text.matchAll(/[a-z][a-z0-9+.-]*:\/\/[^\s:@/"'`]+:[^\s@/"'`]+@([^\s/:"'`]+)/gi))
    if (m[1] !== "localhost" && m[1] !== "127.0.0.1") found.push(`${path}: a password for ${m[1]}`);
  for (const m of text.matchAll(/[A-Za-z0-9_-]{32,}/g))
    if (
      m[0] !== TEST_SECRET &&
      m[0] !== WRANGLER_ENV_NAME &&
      !/^[0-]+$/.test(m[0]) &&
      !isSlug(m[0])
    )
      found.push(`${path}: ${m[0].slice(0, 8)}… looks like a token`);
  return found;
}

describe("the init templates (spec 19, the one-source rule)", () => {
  it("holds dist/templates.json equal to a fresh render of the examples", () => {
    for (const stack of STACKS)
      expect(templates[stack], stack).toEqual(renderStack(stack, REPO, VERSION));
  });

  it("gives each stack the example's files, the base config, and the four files of the stack", () => {
    for (const stack of STACKS) {
      const example = exampleFiles(join(REPO, "examples", STACK_INFO[stack].example));
      const extras = extraFiles(stack, !UNPUBLISHED).map((f) => f.path);
      expect(templates[stack].map((f) => f.path)).toEqual(
        [...example, "tsconfig.base.json", ...extras].sort(),
      );
      expect(extras.sort()).toEqual(
        [".gitignore", "README.md", "pnpm-workspace.yaml", STACK_INFO[stack].secrets].sort(),
      );
    }
  });

  it("changes no byte of an example but the declared rewrites", () => {
    const pinned = (deps: Record<string, string> | undefined) =>
      deps &&
      Object.fromEntries(
        Object.entries(deps).map(([k, v]) => [k, v === "workspace:*" ? VERSION : v]),
      );
    // A published scaffold also takes the CLI at its version as a dev dependency.
    const cli = UNPUBLISHED ? {} : { "@authtempo/cli": VERSION };
    const dev = (deps: Record<string, string> | undefined) =>
      deps || !UNPUBLISHED ? { devDependencies: { ...pinned(deps), ...cli } } : {};
    for (const stack of STACKS) {
      const dir = join(REPO, "examples", STACK_INFO[stack].example);
      for (const path of exampleFiles(dir)) {
        const original = readFileSync(join(dir, path), "utf8");
        const out = rewrite(stack, path, original, VERSION, !UNPUBLISHED);
        if (path === "package.json") {
          const pkg = JSON.parse(original) as {
            scripts: Record<string, string>;
            dependencies?: Record<string, string>;
            devDependencies?: Record<string, string>;
          };
          expect(JSON.parse(out), `${stack} ${path}`).toEqual({
            ...pkg,
            name: "my-app",
            ...(pkg.dependencies ? { dependencies: pinned(pkg.dependencies) } : {}),
            ...dev(pkg.devDependencies),
            scripts: {
              ...pkg.scripts,
              ...(stack === "workers-d1" || stack === "mcp-server" ? { test: "vitest run" } : {}),
              ...(stack === "bun" ? { start: "bun src/main.ts" } : {}),
            },
          });
        } else if (/^tsconfig[^/]*\.json$/.test(path))
          expect(out, `${stack} ${path}`).toBe(
            original.replace(
              '"extends": "../../tsconfig.base.json"',
              '"extends": "./tsconfig.base.json"',
            ),
          );
        else expect(out, `${stack} ${path}`).toBe(original);
      }
    }
  });

  it("writes no secret into any file", () => {
    const found = STACKS.flatMap((stack) =>
      templates[stack].flatMap((f) => secretsIn(`${stack}/${f.path}`, f.text)),
    );
    expect(found).toEqual([]);
    expect(secretsIn("probe", "AUTH_SECRET=abc")).toHaveLength(1);
    expect(secretsIn("probe", "postgres://u:p@db.example.com/x")).toHaveLength(1);
    expect(secretsIn("probe", "tk_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")).toHaveLength(1);
    expect(secretsIn("probe", "0f8fad5b-d9cb-469f-a165-70867728950e")).toHaveLength(1);
    expect(secretsIn("probe", "q7x2k9m4p1w8z3r6t5y0u2i9o4a7s1d6")).toHaveLength(1);
    // The two key shapes beside mail.send, where the tutorial puts the key of a mail provider.
    const send = (key: string) =>
      `  async send(m) {\n    await fetch(api, { headers: { authorization: "Bearer ${key}" } });\n  },`;
    expect(secretsIn("probe", send("3fa9c1d27b8e4f6a0c5d2e9b7a1f3c84-us21"))).toHaveLength(1);
    expect(secretsIn("probe", send("key-3ax6xnjp29jd6fds4gc373sgvjxteol0"))).toHaveLength(1);
    expect(secretsIn("probe", "post/2026-07-28-improved-record-display-format/")).toEqual([]);
    expect(secretsIn("probe", "post/2025-01-28-nodejs-compat-improvements/")).toEqual([]);
  });
});

describe("the dot files of an example", () => {
  it("stops the render at a dot file off the allowlist, such as a .dev.vars or a .DS_Store", () => {
    const dir = fresh("dot-files");
    mkdirSync(join(dir, "src"), { recursive: true });
    for (const f of [
      "package.json",
      "src/index.ts",
      ".gitignore",
      ".dev.vars.example",
      ".env.example",
    ])
      writeFileSync(join(dir, f), "x\n");
    expect(exampleFiles(dir)).toEqual([
      ".dev.vars.example",
      ".env.example",
      ".gitignore",
      "package.json",
      "src/index.ts",
    ]);
    writeFileSync(join(dir, ".dev.vars"), "AUTH_SECRET=x\n");
    expect(() => exampleFiles(dir)).toThrow(`${join(dir, ".dev.vars")}: no template may hold`);
    rmSync(join(dir, ".dev.vars"));
    writeFileSync(join(dir, "src", ".DS_Store"), "x");
    expect(() => exampleFiles(dir)).toThrow(
      `${join(dir, "src", ".DS_Store")}: no template may hold`,
    );
  });
});

describe("authtempo init (spec 19)", () => {
  it("writes the files of each stack, and prints each file and the next steps", () => {
    for (const stack of STACKS) {
      const dir = fresh(`init-${stack}`);
      const r = runBin(["init", dir, "--stack", stack]);
      expect(r.status, r.stderr).toBe(0);
      const files = templates[stack];
      expect(linesOf(r.stderr)[0]).toBe(`writing ${files.length} files to ${dir}`);
      expect(
        linesOf(r.stdout)
          .filter((l) => l.startsWith("wrote "))
          .map((l) => l.slice("wrote ".length)),
      ).toEqual(files.map((f) => f.path));
      for (const f of files) expect(readFileSync(join(dir, f.path), "utf8"), f.path).toBe(f.text);
      // The folder is inside the work tree of this repository: init prints no git init.
      expect(r.stdout).toContain(
        `\nNext:\n  cd ${dir}\n  ${insideSteps(stack).join("\n  ")}\n${INSIDE_LINE}\n`,
      );
      expect(linesOf(r.stdout).at(-1)).toBe(
        `Docs: https://authtempo.com/docs/start/${STACK_INFO[stack].page}/`,
      );
      expect(r.stdout).not.toContain(UNPUBLISHED_NOTE);
      expect(linesOf(r.stderr).at(-1)).toBe(
        UNPUBLISHED ? UNPUBLISHED_NOTE : `writing ${files.length} files to ${dir}`,
      );
      const readme = readFileSync(join(dir, "README.md"), "utf8");
      expect(readme.includes(UNPUBLISHED_NOTE)).toBe(UNPUBLISHED);
    }
  });

  it("writes the mcp-server stack: the MCP example on D1, with its steps and its page", () => {
    const dir = fresh("init-mcp-server");
    const r = runBin(["init", dir, "--stack", "mcp-server"]);
    expect(r.status, r.stderr).toBe(0);
    // A published scaffold runs each authtempo step with pnpm exec (spec 33 item 11).
    const exec = UNPUBLISHED ? "" : "pnpm exec ";
    expect(r.stdout).toContain(
      `\nNext:\n  cd ${dir}\n  pnpm install\n  cp .dev.vars.example .dev.vars\n  ${exec}authtempo secret --write-env .dev.vars\n  ${exec}authtempo migrate --target d1\n  pnpm dev\n${INSIDE_LINE}\nCheck, in a second terminal:\n  curl -i http://localhost:8787/auth/health\n`,
    );
    expect(linesOf(r.stdout).at(-1)).toBe("Docs: https://authtempo.com/docs/start/mcp-server/");
    for (const path of [
      "wrangler.jsonc",
      "src/index.ts",
      "src/auth.ts",
      "src/mcp.ts",
      "src/fetch.ts",
      "test/mcp.test.ts",
      ".dev.vars.example",
    ])
      expect(existsSync(join(dir, path)), path).toBe(true);
    const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8")) as {
      name: string;
      scripts: Record<string, string>;
      dependencies: Record<string, string>;
    };
    expect(pkg.name).toBe("my-app");
    // The repo's bundle proof is no file of the app, so the scaffold's test drops it.
    expect(pkg.scripts.test).toBe("vitest run");
    expect(pkg.dependencies["@modelcontextprotocol/server"]).toBe("2.3.1");
    expect(pkg.dependencies["@authtempo/verify"]).toBe(VERSION);
  });

  it("names the install note only while the CLI is unpublished", () => {
    expect(UNPUBLISHED).toBe(PKG_JSON.version === "0.0.0");
  });

  it("quotes a folder with a space or a character of the shell in the cd step", () => {
    const dir = fresh("init a b");
    const r = runBin(["init", dir, "--stack", "node"]);
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toContain(`\nNext:\n  cd '${dir}'\n  ${LOCAL_POSTGRES_RUN}\n  pnpm install\n`);
    const odd = fresh("init-it's");
    const j = runBin(["init", odd, "--stack", "node", "--json"]);
    expect(j.status, j.stderr).toBe(0);
    expect((JSON.parse(j.stdout) as { next: string[] }).next[0]).toBe(
      `cd '${odd.replace("'", "'\\''")}'`,
    );
  });

  it("prints one JSON document with --json", () => {
    const dir = fresh("init-json");
    const r = runBin(["init", dir, "--stack", "node", "--json"]);
    expect(r.status).toBe(0);
    expect(linesOf(r.stdout)).toHaveLength(1);
    const doc = JSON.parse(r.stdout) as { files: string[]; next: string[] } & Record<
      string,
      unknown
    >;
    expect(Object.keys(doc).sort()).toEqual(Object.keys(INIT_JSON_KEYS).sort());
    expect(doc).toMatchObject({ stack: "node", dir });
    expect(doc.files).toEqual(templates.node.map((f) => f.path));
    expect(doc.next).toEqual([`cd ${dir}`, ...insideSteps("node")]);
  });

  it("writes nothing into a folder that holds one of its files", () => {
    const dir = fresh("init-taken");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "package.json"), '{ "name": "other" }\n');
    const r = runBin(["init", dir, "--stack", "workers-d1"]);
    expect(r.status).toBe(2);
    expect(linesOf(r.stderr)).toContain(`exists: ${join(dir, "package.json")}`);
    expect(linesOf(r.stderr).at(-1)).toBe(
      `stopped: init writes no file over a file; the folder ${dir} holds 1 of its files`,
    );
    expect(readdirSync(dir)).toEqual(["package.json"]);
    expect(readFileSync(join(dir, "package.json"), "utf8")).toBe('{ "name": "other" }\n');

    const again = fresh("init-again");
    expect(runBin(["init", again, "--stack", "node"]).status).toBe(0);
    rmSync(join(again, "README.md"));
    expect(runBin(["init", again, "--stack", "node"]).status).toBe(2);
    expect(existsSync(join(again, "README.md"))).toBe(false);
  });

  it("names every stack of STACKS in each written stack list: the help, the usage error, the page", () => {
    // Each list is read where a person reads it: the built help, the printed usage error,
    // and the --stack row of the reference page. A new stack fails here until each list follows.
    const help = linesOf(runBin(["init", "--help"]).stdout);
    const usage = help.find((l) => l.includes("authtempo init [dir] --stack <")) ?? "";
    const flag = help.find((l) => l.trim().startsWith("--stack <stack>")) ?? "";
    const error = linesOf(runBin(["init", fresh("init-lists")]).stderr)[0] ?? "";
    const page = readFileSync(
      join(REPO, "apps/site/src/content/docs/docs/reference/cli/init.md"),
      "utf8",
    );
    const row = page.split("\n").find((l) => l.startsWith("| `--stack <stack>` |")) ?? "";
    const lists = { usage, flag, error, row };
    for (const [name, text] of Object.entries(lists)) {
      expect(text, `${name} is missing`).not.toBe("");
      for (const stack of STACKS)
        expect(
          new RegExp(`(^|[^a-z0-9-])${stack}([^a-z0-9-]|$)`).test(text),
          `${name}: ${stack}`,
        ).toBe(true);
    }
  });

  it("needs a stack, and names the near stack of a typo", () => {
    const none = runBin(["init", fresh("init-none")]);
    expect(none.status).toBe(2);
    expect(linesOf(none.stderr)[0]).toBe(
      "name a stack: --stack workers-d1, workers-postgres, node, bun, or mcp-server",
    );
    const typo = runBin(["init", fresh("init-typo"), "--stack", "worker-d1"]);
    expect(typo.status).toBe(2);
    expect(linesOf(typo.stderr)[0]).toBe(
      "--stack is one of workers-d1, workers-postgres, node, bun, mcp-server. Did you mean workers-d1?",
    );
  });
});

/**
 * The steps that a published init prints after `cd`, for each stack (ruling
 * Q3 of the tutorials plan): each one runs as printed. The release smoke runs
 * them from the packed CLI; this table holds the text.
 */
const SECRET_D1 = "pnpm exec authtempo secret --write-env .dev.vars";
const SECRET_ENV = "pnpm exec authtempo secret --write-env .env";
const PRINTED: Readonly<Record<Stack, readonly string[]>> = {
  "workers-d1": [
    "git init",
    "pnpm install",
    "cp .dev.vars.example .dev.vars",
    SECRET_D1,
    "pnpm exec authtempo migrate --target d1",
    "pnpm dev",
  ],
  "workers-postgres": [
    "git init",
    LOCAL_POSTGRES_RUN,
    "pnpm install",
    LOCAL_POSTGRES_WAIT,
    "cp .dev.vars.example .dev.vars",
    SECRET_D1,
    `export DATABASE_URL='${LOCAL_POSTGRES_URL}'`,
    "pnpm exec authtempo migrate --target postgres",
    "pnpm dev",
  ],
  node: [
    "git init",
    LOCAL_POSTGRES_RUN,
    "pnpm install",
    LOCAL_POSTGRES_WAIT,
    "cp .env.example .env",
    SECRET_ENV,
    "node --env-file=.env src/main.ts",
  ],
  bun: [
    "git init",
    LOCAL_POSTGRES_RUN,
    "pnpm install",
    LOCAL_POSTGRES_WAIT,
    "cp .env.example .env",
    SECRET_ENV,
    "pnpm exec bun --env-file=.env src/main.ts",
  ],
  "mcp-server": [
    "git init",
    "pnpm install",
    "cp .dev.vars.example .dev.vars",
    SECRET_D1,
    "pnpm exec authtempo migrate --target d1",
    "pnpm dev",
  ],
};

/** The request of the check after the start: wrangler dev answers on 8787, the server on BASE_URL. */
const CHECKS: Readonly<Record<Stack, string>> = {
  "workers-d1": "curl -i http://localhost:8787/auth/health",
  "workers-postgres": "curl -i http://localhost:8787/auth/health",
  node: "curl -i http://127.0.0.1:3000/auth/health",
  bun: "curl -i http://127.0.0.1:3000/auth/health",
  "mcp-server": "curl -i http://localhost:8787/auth/health",
};

/** The warning lines that init prints after the check of a Postgres stack (review 2), 20 words or less each. */
const WARNINGS = [
  "The local Postgres is for development only: its password tempo is public.",
  "Put no real user data in it, and keep its bind to 127.0.0.1.",
  "Deploy with a database that has its own strong password.",
  "When you finish, remove the container and its data: docker rm -f -v my-app-postgres",
];

/**
 * The local sign-in of each stack (ruling T11): the origin of the run, the
 * path that answers the signed-in person, and the file of mailFor. The MCP
 * server has no /me: its sign-in is the person's sign-in at its auth app.
 */
const SIGN_IN: Readonly<Record<Stack, { origin: string; whoami: string; mail: string }>> = {
  "workers-d1": { origin: "http://localhost:8787", whoami: "/me", mail: "src/index.ts" },
  "workers-postgres": { origin: "http://localhost:8787", whoami: "/me", mail: "src/index.ts" },
  node: { origin: "http://127.0.0.1:3000", whoami: "/me", mail: "src/app.ts" },
  bun: { origin: "http://127.0.0.1:3000", whoami: "/me", mail: "src/app.ts" },
  "mcp-server": { origin: "http://localhost:8787", whoami: "/auth/session", mail: "src/index.ts" },
};
/** The sign-in request of a stack, as init prints it and the README gives it. */
const signInRequest = (stack: Stack) =>
  `curl -i -X POST ${SIGN_IN[stack].origin}/auth/magic-link/request -H 'content-type: application/json' -d '{"email":"you@example.com"}'`;
/** The lines that init prints after the check. */
const signInLines = (stack: Stack) => [
  "Sign in, in the second terminal:",
  `  ${signInRequest(stack)}`,
  'The first terminal then prints a line that starts with "my-app: LOCAL DEV MAIL, NOT FOR A DEPLOY:" and holds the link. README.md, part "Sign in on this machine", gives the steps after it.',
];

/** The text of one file of a stack at the version of this package. */
const fileText = (stack: Stack, path: string) =>
  templates[stack].find((f) => f.path === path)?.text ?? "";

describe("the next steps run as printed (ruling Q3 of the tutorials plan)", () => {
  it("prints the steps of each stack: the Postgres, the install, the env file, the secret, and the start", () => {
    for (const stack of STACKS) expect(nextSteps(stack, true), stack).toEqual(PRINTED[stack]);
    // An unpublished scaffold keeps the bare authtempo form.
    expect(nextSteps("node", false)).toContain("authtempo secret --write-env .env");
  });

  it("ignores each copy of the secrets file and its temp file, and keeps the examples", () => {
    for (const stack of STACKS)
      expect(fileText(stack, ".gitignore"), stack).toBe(
        "node_modules\n.wrangler/\n.dev.vars*\n!.dev.vars.example\n.env*\n!.env.example\ndist\n",
      );
  });

  // Final review M2 of the tutorials plan: the row below proves from the built bin that the
  // line comes after the last step, so the reference page says so, and not "in its place".
  it("tells on the reference page that the No git init line comes after the steps", () => {
    const page = readFileSync(
      join(REPO, "apps/site/src/content/docs/docs/reference/cli/init.md"),
      "utf8",
    );
    expect(page).toContain(
      "After the steps, it prints `No git init: the app is inside the git repository at <top folder>.`",
    );
    expect(page).not.toContain("in its place");
  });

  it("prints the check after the steps, and the README says the same", () => {
    for (const stack of STACKS) {
      expect(STACK_INFO[stack].check, stack).toBe(CHECKS[stack]);
      const dir = fresh(`init-check-${stack}`);
      const r = runBin(["init", dir, "--stack", stack]);
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout, stack).toContain(
        `\n  ${PRINTED[stack].at(-1)}\n${INSIDE_LINE}\nCheck, in a second terminal:\n  ${CHECKS[stack]}\n`,
      );
      // The sign-in lines (ruling T11), then the warning lines of the local Postgres,
      // between the check and the Docs line (review 2).
      const lines = linesOf(r.stdout);
      const after = lines.slice(lines.indexOf(`  ${CHECKS[stack]}`) + 1, -1);
      expect(after, stack).toEqual([
        ...signInLines(stack),
        ...(PRINTED[stack].includes(LOCAL_POSTGRES_RUN) ? WARNINGS : []),
      ]);
      const readme = fileText(stack, "README.md");
      PRINTED[stack].forEach((step, i) => {
        expect(readme, `${stack} ${step}`).toContain(`\n${i + 1}. Run \`${step}\`.\n`);
      });
      expect(readme, stack).toContain(`Then, in a second terminal, run \`${CHECKS[stack]}\`.`);
    }
  });

  it("prints git init outside each git work tree, and no line about it (ruling T6)", () => {
    const dir = outside("my-app");
    const r = runBin(["init", dir, "--stack", "workers-d1", "--json"]);
    expect(r.status, r.stderr).toBe(0);
    expect((JSON.parse(r.stdout) as { next: string[] }).next).toEqual([
      `cd ${dir}`,
      ...nextSteps("workers-d1", !UNPUBLISHED),
    ]);
    expect(nextSteps("workers-d1", !UNPUBLISHED)[0]).toBe("git init");
    // With --json the step lines go to stderr; neither line of a condition is there.
    expect(
      linesOf(r.stderr).filter((l) => l.startsWith("No git init") || l.startsWith("Skip git init")),
    ).toEqual([]);
  });

  it("prints no git init inside a git work tree, and names its top folder (ruling T6)", () => {
    const dir = fresh("init-inside");
    const r = runBin(["init", dir, "--stack", "node", "--json"]);
    expect(r.status, r.stderr).toBe(0);
    expect((JSON.parse(r.stdout) as { next: string[] }).next).not.toContain("git init");
    expect(linesOf(r.stderr)).toContain(INSIDE_LINE);
  });

  it("prints git init when the repository around the folder ignores the app, such as a home folder with a .gitignore of * (R3-M4, R4-M5)", () => {
    // R4-M5: the allow-list form ignores each file but no folder.
    for (const ignore of ["*\n", "*\n!*/\n!.zshrc\n"]) {
      const home = outside("home");
      mkdirSync(home);
      spawnSync("git", ["init", "-q"], { cwd: home });
      writeFileSync(join(home, ".gitignore"), ignore);
      const dir = join(home, "code", "my-app");
      const r = runBin(["init", dir, "--stack", "workers-d1"], { env: { HOME: home } });
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout, ignore).toContain(`\nNext:\n  cd ${dir}\n  git init\n  pnpm install\n`);
      expect(linesOf(r.stdout), ignore).toContain(
        `Run git init: the git repository at ${home} ignores package.json of this app, so it does not keep the app.`,
      );
      expect(linesOf(r.stdout).filter((l) => l.startsWith("No git init"))).toEqual([]);
    }
  });

  it("prints git init with a condition when git cannot answer (ruling T6)", () => {
    const dir = fresh("init-no-git");
    // A PATH with no git: the bin runs by the absolute path of node.
    const empty = outside("empty");
    mkdirSync(empty);
    const r = runBin(["init", dir, "--stack", "workers-d1"], { env: { PATH: empty } });
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toContain(`\nNext:\n  cd ${dir}\n  git init\n  pnpm install\n`);
    expect(linesOf(r.stdout)).toContain(
      "Skip git init when the folder is inside a git repository of your own: git could not answer here.",
    );
  });

  it("starts a Postgres with the values that the scaffold names, in each place", () => {
    const run = LOCAL_POSTGRES_RUN;
    // The exact word list: a second -p, --network, no -d, or any other flag fails (review 2, R2-M7).
    // Bound to this machine only: the password is a known test value. A full version tag, so the
    // image does not move; a name, so the wait step and a removal find it.
    const words = run.split(" ");
    expect(words).toHaveLength(14);
    expect(words.slice(0, 4)).toEqual(["docker", "run", "-d", "--name"]);
    expect(words.filter((w, i) => i > 3 && w.startsWith("-"))).toEqual(["-e", "-e", "-e", "-p"]);
    const [, , , , name, , user, , password, , db, , bind, image] = words;
    expect(name).toBe("my-app-postgres");
    expect(image).toMatch(/^postgres:\d+\.\d+-alpine$/);
    const port = /^127\.0\.0\.1:(\d+):5432$/.exec(bind ?? "")?.[1];
    const value = (word = "", key = "") =>
      word.startsWith(`${key}=`) ? word.slice(key.length + 1) : "?";
    // The URL names the address that the bind opens: 127.0.0.1, not localhost (R2-M10).
    expect(
      `postgres://${value(user, "POSTGRES_USER")}:${value(password, "POSTGRES_PASSWORD")}@127.0.0.1:${port}/${value(db, "POSTGRES_DB")}`,
    ).toBe(LOCAL_POSTGRES_URL);
    expect(LOCAL_POSTGRES_WAIT).toBe(
      `docker exec ${name} timeout 30 sh -c 'until pg_isready -h 127.0.0.1 -U ${value(user, "POSTGRES_USER")} -q; do sleep 1; done'`,
    );
    // The removal takes the volume too, so no data of the app stays on the disk (R2-M6).
    for (const stack of ["workers-postgres", "node", "bun"] as const) {
      const readme = fileText(stack, "README.md");
      for (const line of WARNINGS.slice(0, 3)) expect(readme, stack).toContain(line);
      expect(readme, stack).toContain(`\`docker rm -f -v ${name}\``);
    }
    expect(WARNINGS.at(-1)).toBe(
      `When you finish, remove the container and its data: docker rm -f -v ${name}`,
    );
    // wrangler dev reads localConnectionString; the migration reads the export step. One address.
    expect(fileText("workers-postgres", "wrangler.jsonc")).toContain(
      `"localConnectionString": "${LOCAL_POSTGRES_URL}"`,
    );
    for (const stack of ["node", "bun"] as const)
      expect(fileText(stack, ".env.example"), stack).toContain(
        `\nDATABASE_URL=${LOCAL_POSTGRES_URL}\n`,
      );
  });

  it("gives a first sign-in on the local origin: the secrets file, the mail line, and the README steps (ruling T11)", async () => {
    // The life of a link, from the default mail text of core (core exports no constant of it).
    const sent: string[] = [];
    const auth = createAuth({
      baseURL: "https://api.example.com",
      secret: "0123456789abcdef0123456789abcdef",
      trustedOrigins: ["https://api.example.com"],
      storage: createMemoryAdapter(),
      mail: { send: async (m) => void sent.push(m.text) },
    });
    await auth.handle(
      new Request("https://api.example.com/auth/magic-link/request", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email: "life@example.com" }),
      }),
    );
    const minutes = /valid for (\d+) minutes/.exec(sent.join("\n"))?.[1];
    expect(minutes).toBe("15");
    for (const stack of STACKS) {
      const { origin, whoami, mail } = SIGN_IN[stack];
      expect(STACK_INFO[stack].check, stack).toBe(`curl -i ${origin}/auth/health`);
      expect(STACK_INFO[stack].signIn, stack).toBe(signInRequest(stack));
      expect(STACK_INFO[stack].whoami, stack).toBe(whoami);
      // The secrets file names the origin of the check, so the link of the mail opens there.
      expect(fileText(stack, STACK_INFO[stack].secrets), stack).toContain(`\nBASE_URL=${origin}\n`);
      // The mail transport of the scaffold writes the line that the README names.
      const code = fileText(stack, mail);
      // Ruling T12: a local run needs a local BASE_URL and a second local sign.
      expect(code, stack).toContain(
        "export function mailFor(baseURL: string, servedLocally: boolean): MailPort {",
      );
      expect(code, stack).toContain(
        `console.log(\`${LOCAL_MAIL_LINE} to \${message.to}: \${text}\`)`,
      );
      expect(code, stack).toContain('new Set(["localhost", "127.0.0.1", "[::1]"])');
      expect(code, stack).toContain("(https://authtempo.com/docs/guides/mail-transport/)");
      const readme = fileText(stack, "README.md");
      const at = readme.indexOf("\n## Sign in on this machine\n");
      expect(at, stack).toBeGreaterThan(0);
      const part = readme.slice(at, readme.indexOf("\n## ", at + 1));
      const steps = [
        `1. Run \`${signInRequest(stack)}\`. It answers 200 with \`{"sent":true}\`.`,
        `2. In the first terminal, find the line that starts with \`${LOCAL_MAIL_LINE}\`. Copy the token of its link: the text after \`token=\`.`,
        `3. Run \`curl -i -X POST ${origin}/auth/magic-link/verify -H 'content-type: application/json' -d '{"token":"<token>"}'\`. It answers 200 with a \`set-cookie\` line.`,
        `4. Run \`curl -i ${origin}${whoami} -H 'cookie: __Host-tempo_session=<value>'\`, with the \`ts_\` value of that line. It answers 200 with \`you@example.com\`.`,
      ];
      for (const line of steps) expect(part, `${stack}: ${line}`).toContain(`\n${line}\n`);
      // F2: the printed line names this part; its first step is the printed request, and
      // the steps after it are each numbered step of the part, with no other.
      expect(
        [...part.matchAll(/^(\d+)\. /gm)].map((m) => m[1]),
        stack,
      ).toEqual(["1", "2", "3", "4"]);
      expect(part, stack).toContain(`\`mailFor\` of \`${mail}\``);
      const sentences =
        STACK_INFO[stack].secrets === ".dev.vars.example"
          ? [
              "The transport writes the link only when `BASE_URL` is local and the request comes to a local host. A deployed Worker gets the host that Cloudflare routed, so it writes no link, also with a local `BASE_URL`.",
              "With a route in `wrangler.jsonc`, `wrangler dev` gives the Worker the host of the route, and the sign-in request answers 500. Then run `pnpm dev --local-upstream localhost:8787`.",
              `\`wrangler dev\` also writes the line to a log file in the \`logs\` folder of its config folder, such as \`~/Library/Preferences/.wrangler/logs/\` on macOS. On an error it names the file: "Logs were written to …". A link works once and for ${minutes} minutes: do not share that file in that time.`,
            ]
          : [
              "The transport writes the link only when `BASE_URL` is local and the server listens on a loopback address (`HOST`, `127.0.0.1` by default). At the start, the server then prints `main: LOCAL DEV MAIL is on`.",
              `A proxy on the same machine can still reach such a server. Never run it with a local \`BASE_URL\` where others can reach it, also not through a proxy. A link works once and for ${minutes} minutes.`,
            ];
      for (const s of sentences) expect(part, `${stack}: ${s}`).toContain(`\n${s}\n`);
    }
    // M1: the start line of the node and bun server when the local transport is on.
    for (const stack of ["node", "bun"] as const)
      expect(fileText(stack, "src/main.ts"), stack).toContain(
        '"main: LOCAL DEV MAIL is on: each sign-in link goes to this console. Never run this server where others can reach it, also not through a proxy."',
      );
    expect(LOCAL_MAIL_LINE).toBe("my-app: LOCAL DEV MAIL, NOT FOR A DEPLOY:");
    // The cookie that README step 4 names is the session cookie of core.
    expect(SESSION_COOKIE).toBe(DEFAULT_COOKIE_NAME);
  });

  it("keeps AUTH_SECRET empty, and names the secret step in each secrets file", () => {
    for (const stack of STACKS) {
      const name = STACK_INFO[stack].secrets;
      const text = fileText(stack, name);
      expect(
        text.split("\n").filter((l) => l.startsWith("AUTH_SECRET")),
        stack,
      ).toEqual(["AUTH_SECRET="]);
      expect(text, stack).toContain(
        `pnpm exec authtempo secret --write-env ${name.replace(/\.example$/, "")}`,
      );
      expect(text, stack).not.toContain("openssl");
    }
  });

  it("allows the build scripts that each install needs, each one allowed in the repo too", () => {
    const root = readFileSync(join(REPO, "pnpm-workspace.yaml"), "utf8");
    for (const stack of STACKS) {
      const yaml = fileText(stack, "pnpm-workspace.yaml");
      const names = [...yaml.matchAll(/^ {2}([a-z@/.-]+): true\b/gm)].map((m) => m[1]);
      expect(names, stack).toEqual([...STACK_INFO[stack].builds]);
      expect(yaml, stack).toMatch(/^allowBuilds:$/m);
      for (const name of names)
        expect(root, `${stack} ${name}`).toMatch(new RegExp(`^ {2}${name}: true\\b`, "m"));
    }
    expect(STACK_INFO["workers-d1"].builds).toEqual(["esbuild", "workerd"]);
    expect(STACK_INFO.node.builds).toEqual(["bun"]);
  });

  it("names no folder and no script of the authtempo repo in any file (plan row 1)", () => {
    const rules = NPM_ONLY_RULES.filter((r) => ["examples", "repo", "clone"].includes(r.id));
    expect(rules).toHaveLength(3);
    const all = renderAll(REPO, VERSION);
    const found: string[] = [];
    for (const stack of STACKS)
      for (const f of all[stack]) {
        for (const rule of rules)
          if (rule.pattern.test(f.text)) found.push(`${stack}/${f.path}: ${rule.id}`);
        if (f.text.includes("test-servers")) found.push(`${stack}/${f.path}: test-servers`);
      }
    expect(found).toEqual([]);
  });

  it("gives the reader an action when the test has no Postgres (plan row 3)", () => {
    const env = Object.fromEntries(
      Object.entries(process.env).filter(([name]) => name !== TEST_URL_NAME),
    );
    const r = spawnSync(process.execPath, ["test/e2e.ts"], {
      cwd: join(REPO, "examples/node"),
      encoding: "utf8",
      env,
      timeout: 60_000,
    });
    expect(r.status, r.stderr).toBe(1);
    // SCAFFOLD_HINT of scripts/test-ports.mjs, which a package cannot import.
    expect(r.stderr).toContain(
      `${TEST_URL_NAME} is not set. Set it to the URL of a local Postgres where the test may make a database: the docker run step of README.md starts one.`,
    );
  });

  it("shows the printed steps of each stack on the reference page, in order", () => {
    const page = readFileSync(
      join(REPO, "apps/site/src/content/docs/docs/reference/cli/init.md"),
      "utf8",
    );
    for (const stack of STACKS) {
      const at = page.indexOf(`### \`${stack}\`\n`);
      expect(at, `${stack} has no section`).toBeGreaterThan(-1);
      const fence = /```sh\n([\s\S]*?)\n```/.exec(page.slice(at))?.[1] ?? "";
      expect(fence.split("\n"), stack).toEqual(["cd my-app", ...PRINTED[stack]]);
      const section = page.slice(at, page.indexOf("\n#", at + 1));
      expect(section, stack).toContain(`\`${CHECKS[stack]}\``);
    }
  });
});
