import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import {
  LOCAL_MAIL_LINE,
  LOCAL_POSTGRES_RUN,
  LOCAL_POSTGRES_URL,
  SESSION_COOKIE,
  SIGN_IN_EMAIL,
  STACK_INFO,
  STACKS,
  type Stack,
  type StackInfo,
} from "./stacks.js";
import { CLI_VERSION } from "./version.js";

/**
 * The init templates (spec 19, the one-source rule). Each stack is an
 * example app of the docs site (plan 11a) with the declared rewrites below
 * and nothing else, so a tutorial page, its example, and a scaffold cannot
 * drift. The build renders them into dist/templates.json; a test renders
 * them again and compares. `init` takes the stack list and the steps from
 * this file, and the files from the JSON. The stack names and STACK_INFO
 * live in stacks.ts, which imports nothing.
 */
export { STACK_INFO, STACKS, type Stack, type StackInfo };

/** The folders that an example holds after an install or a run: never part of a template. */
const SKIP = new Set(["node_modules", ".wrangler", "dist", ".turbo"]);

/**
 * The dot files that an example may hold. The walker reads the file system,
 * not git, so a git-ignored .dev.vars or .env with a real secret, or a
 * .DS_Store, could reach dist/templates.json and the pack. Any other dot
 * file or folder stops the build. An allowlist, not `git ls-files`: the
 * build and the drift test then need no git checkout, and a stray file
 * fails loudly instead of being dropped with no message.
 */
const DOT_ALLOWED = new Set([".gitignore", ".dev.vars.example", ".env.example"]);

/** The files of an example app, relative and sorted. */
export function exampleFiles(dir: string): string[] {
  const out: string[] = [];
  const walk = (d: string) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      if (SKIP.has(e.name)) continue;
      const p = join(d, e.name);
      if (e.name.startsWith(".") && !DOT_ALLOWED.has(e.name))
        throw new Error(
          `${p}: no template may hold this dot file; remove it, or add it to DOT_ALLOWED in src/templates.ts`,
        );
      if (e.isDirectory()) walk(p);
      else out.push(relative(dir, p));
    }
  };
  walk(dir);
  return out.sort();
}

/**
 * True for the version of a package that no release published: 0.0.0. Each
 * package holds it until the first `changeset version`, which writes 0.1.0
 * or higher.
 */
export function isUnpublished(version: string): boolean {
  return version === "0.0.0";
}

/**
 * True while the CLI is unpublished. The note below then goes into the next
 * steps and the scaffold README; it removes itself at publication. The
 * release copy has no private key and main keeps private: true, so private
 * says nothing about publication (plan 12j).
 */
export const UNPUBLISHED: boolean = isUnpublished(CLI_VERSION);
/**
 * The scaffold does not depend on @authtempo/cli, so `authtempo` in the next
 * steps is on no path until publication. The note gives the documented run
 * form (test/documented-run.test.ts holds it to the docs page): node with the
 * absolute path of the clone, run in the folder of the app, so each relative
 * path resolves there and exit 2 stays exit 2.
 */
export const UNPUBLISHED_NOTE =
  "The packages are not on a registry yet: pnpm install works only inside the authtempo workspace until they are published. Until then, run each authtempo step as node /path/to/authtempo/packages/cli/dist/bin/authtempo.js in the folder of the app. Write the path of your clone in place of /path/to/authtempo.";

const BASE_EXTENDS = '"extends": "../../tsconfig.base.json"';
/** The test script of the D1 examples: its bundle proof is a file of the repo, not of the app. */
const D1_TEST = "vitest run && node ../worker/proof/bundle-no-node.mjs .";
/** The stacks whose example has D1_TEST as its test script. */
const D1_STACKS: ReadonlySet<Stack> = new Set(["workers-d1", "mcp-server"]);

interface PackageJson {
  name?: string;
  scripts?: Record<string, string>;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
}

/**
 * The six declared rewrites (plan 11c, deviation 5; plan 12j). A scaffold
 * lives outside the repo, so its name is my-app. Each workspace:* is the
 * CLI's version, because the packages release together. A published
 * scaffold takes the CLI at that version as a dev dependency, so each step
 * runs with pnpm exec. Each tsconfig extends the scaffold's own copy of the
 * base config. The test script of a D1 stack drops the repo's bundle proof.
 * The Bun stack starts with bun. A rewrite that finds an unexpected text
 * throws, so a change of an example fails the build, not the scaffold.
 */
export function rewrite(
  stack: Stack,
  path: string,
  text: string,
  version: string,
  published: boolean,
): string {
  if (path === "package.json") {
    const pkg = JSON.parse(text) as PackageJson;
    pkg.name = "my-app";
    for (const deps of [pkg.dependencies, pkg.devDependencies])
      if (deps)
        for (const [k, v] of Object.entries(deps)) if (v === "workspace:*") deps[k] = version;
    if (published)
      pkg.devDependencies = sortKeys({ ...pkg.devDependencies, "@authtempo/cli": version });
    if (D1_STACKS.has(stack)) {
      if (pkg.scripts?.test !== D1_TEST)
        throw new Error(
          `examples/${STACK_INFO[stack].example}: the test script is not "${D1_TEST}"`,
        );
      pkg.scripts.test = "vitest run";
    }
    if (stack === "bun") {
      if (pkg.scripts?.start !== "node src/main.ts")
        throw new Error('examples/node: the start script is not "node src/main.ts"');
      pkg.scripts.start = "bun src/main.ts";
    }
    return `${JSON.stringify(pkg, null, 2)}\n`;
  }
  if (/^tsconfig[^/]*\.json$/.test(path)) {
    if (!text.includes(BASE_EXTENDS))
      throw new Error(`${path} of ${stack} does not extend the repo's base config`);
    return text.replace(BASE_EXTENDS, '"extends": "./tsconfig.base.json"');
  }
  return text;
}

/** The keys of a dependency list in the order of pnpm. */
function sortKeys(deps: Record<string, string>): Record<string, string> {
  return Object.fromEntries(Object.entries(deps).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
}

/**
 * The steps after `cd`: the start of the local Postgres of a Postgres stack,
 * the install, and the steps of the stack. Each one runs as printed (ruling
 * Q3 of the tutorials plan), and the release smoke runs them from the packed
 * CLI. A published scaffold has the CLI as a dev dependency, so each
 * authtempo step runs with pnpm exec. An unpublished one keeps the bare form,
 * and UNPUBLISHED_NOTE gives the run form of a clone.
 */
export function nextSteps(stack: Stack, published: boolean): string[] {
  const info = STACK_INFO[stack];
  const steps = info.next.map((s) =>
    published && s.startsWith("authtempo ") ? `pnpm exec ${s}` : s,
  );
  return [...info.before, "pnpm install", ...steps];
}

/**
 * The reason of each name of allowBuilds, as a comment of the scaffold's
 * pnpm-workspace.yaml. The root pnpm-workspace.yaml gives the same names,
 * with the read of each install script (test/init.test.ts holds each name there).
 */
const BUILD_REASONS: Readonly<Record<string, string>> = {
  esbuild: "its install script links the esbuild binary that wrangler bundles with",
  workerd: "its install script links the workerd binary that wrangler dev runs",
  bun: "its install script links the Bun binary that pnpm exec bun runs",
};

/**
 * The life of a magic link in minutes: the default of core (magicLink.ttlMinutes).
 * Core exports no constant of it, so test/init.test.ts reads it from the default
 * mail text of core and holds this value to it.
 */
const LINK_MINUTES = 15;

/** The name of the container of the local Postgres, from the one command (stacks.ts). */
const CONTAINER = /--name (\S+) /.exec(LOCAL_POSTGRES_RUN)?.[1] ?? "";

/**
 * The warning lines of the local Postgres (review 2 of Task 5). `init`
 * prints them after the check of a Postgres stack, and the README holds
 * them. The bind to 127.0.0.1 keeps other hosts out, not other users or
 * containers of the same machine, so the database is for local development
 * only. Each line has 20 words or less.
 */
export const POSTGRES_WARNINGS: readonly string[] = [
  "The local Postgres is for development only: its password tempo is public.",
  "Put no real user data in it, and keep its bind to 127.0.0.1.",
  "Deploy with a database that has its own strong password.",
  `When you finish, remove the container and its data: docker rm -f -v ${CONTAINER}`,
];

/**
 * The four files that each stack adds: the README, the ignore list, the list
 * of the secrets, and the build list of pnpm. AUTH_SECRET stays empty: the
 * secret step fills the copy. DATABASE_URL of .env.example names the local
 * Postgres of the docker run step, a container on this machine.
 */
export function extraFiles(stack: Stack, published: boolean): TemplateFile[] {
  const info = STACK_INFO[stack];
  const steps = nextSteps(stack, published);
  const copy = info.secrets.replace(/\.example$/, "");
  const container = CONTAINER;
  const postgres = !info.before.includes(LOCAL_POSTGRES_RUN)
    ? []
    : [
        info.secrets === ".env.example"
          ? `The \`docker run\` step starts a local Postgres in Docker, on 127.0.0.1 only. \`DATABASE_URL\` of \`${info.secrets}\` names it. For another Postgres, change that line of \`${copy}\`.`
          : "The `docker run` step starts a local Postgres in Docker, on 127.0.0.1 only. The `export` step and `localConnectionString` of `wrangler.jsonc` name it. For another Postgres, change both.",
        "The `docker exec` step waits until the database answers, at most 30 seconds.",
        "",
        ...POSTGRES_WARNINGS.slice(0, -1),
        `When you finish, remove the container and its data: \`docker rm -f -v ${container}\``,
        "",
      ];
  const builds = info.builds.join(" and ");
  // Ruling T11 of the tutorials plan: the first sign-in on this machine, with the
  // local mail transport of the scaffold. The release smoke does these steps.
  const signIn = [
    "## Sign in on this machine",
    "",
    `\`BASE_URL\` of \`${copy}\` is \`${info.origin}\`, a local origin. On a local origin, \`mailFor\` of \`${info.mailFile}\` writes each mail to the first terminal, not to a mailbox. So you can sign in with no mail provider.`,
    `On any other \`BASE_URL\`, it throws, and a sign-in request answers 500, until you replace the body of its \`send\` with a call to your mail provider. A sign-in link is a credential: keep the output of that terminal out of shared logs.`,
    ...(info.whoami === "/me"
      ? []
      : [
          `On this server, a sign-in is the sign-in of a person at its auth app. An MCP client sends the person there before the consent page. \`GET ${info.whoami}\` answers the signed-in person.`,
        ]),
    "",
    `1. Run \`${info.signIn}\`. It answers 200 with \`{"sent":true}\`.`,
    `2. In the first terminal, find the line that starts with \`${LOCAL_MAIL_LINE}\`. Copy the token of its link: the text after \`token=\`.`,
    `3. Run \`curl -i -X POST ${info.origin}/auth/magic-link/verify -H 'content-type: application/json' -d '{"token":"<token>"}'\`. It answers 200 with a \`set-cookie\` line.`,
    `4. Run \`curl -i ${info.origin}${info.whoami} -H 'cookie: ${SESSION_COOKIE}=<value>'\`, with the \`ts_\` value of that line. It answers 200 with \`${SIGN_IN_EMAIL}\`.`,
    "",
    // Ruling T12: the second local sign of each kind of stack, and where the line goes.
    ...(info.secrets === ".dev.vars.example"
      ? [
          "The transport writes the link only when `BASE_URL` is local and the request comes to a local host. A deployed Worker gets the host that Cloudflare routed, so it writes no link, also with a local `BASE_URL`.",
          "",
          // wrangler 4.148.0: with a route, dev mode takes the host of the route as the
          // origin (--local-upstream, "defaults to dev.host or route"), run 2026-12-13.
          "With a route in `wrangler.jsonc`, `wrangler dev` gives the Worker the host of the route, and the sign-in request answers 500. Then run `pnpm dev --local-upstream localhost:8787`.",
          "",
          // wrangler writes each logger line to <global config folder>/logs and keeps it 30 days.
          `\`wrangler dev\` also writes the line to a log file in the \`logs\` folder of its config folder, such as \`~/Library/Preferences/.wrangler/logs/\` on macOS. On an error it names the file: "Logs were written to …". A link works once and for ${LINK_MINUTES} minutes: do not share that file in that time.`,
        ]
      : [
          "The transport writes the link only when `BASE_URL` is local and the server listens on a loopback address (`HOST`, `127.0.0.1` by default). At the start, the server then prints `main: LOCAL DEV MAIL is on`.",
          "",
          `A proxy on the same machine can still reach such a server. Never run it with a local \`BASE_URL\` where others can reach it, also not through a proxy. A link works once and for ${LINK_MINUTES} minutes.`,
        ]),
    "",
  ];
  const readme = [
    "# my-app",
    "",
    `An app with authtempo sign-in on ${info.label}. \`authtempo init --stack ${stack}\` wrote it.`,
    "",
    "## Next",
    "",
    ...steps.map((s, i) => `${i + 1}. Run \`${s}\`.`),
    "",
    `Then, in a second terminal, run \`${info.check}\`. It answers 200.`,
    "",
    ...(published ? [] : [UNPUBLISHED_NOTE, ""]),
    info.secrets === ".env.example"
      ? "If another process holds port 3000, add `PORT=<port>` to `.env`, set `BASE_URL` to that port, and use it in the check and the sign-in."
      : "If another process holds port 8787, run `pnpm dev --port <port>`, set `BASE_URL` of `.dev.vars` to that port, and use it in the check and the sign-in.",
    "",
    ...postgres,
    `The secret step writes a new value into the empty \`AUTH_SECRET\` line of \`${copy}\`, and prints no value. It writes only when git proves that the file is safe: a git work tree holds it, and git ignores it and does not track it. So \`git init\` comes first. Inside a git repository of your own, \`init\` prints no \`git init\`: skip it.`,
    "",
    `\`${info.secrets}\` gives \`AUTH_SECRET\` no value${info.secrets === ".env.example" ? ", and names only the local Postgres" : ""}. Do not commit a copy with values: \`.gitignore\` lists \`${copy}*\`.`,
    "",
    `\`pnpm-workspace.yaml\` lets pnpm run the install scripts of ${builds}. pnpm 11 and later refuse an install script that the file does not allow. Other package managers do not read it.`,
    "If the app is inside your own pnpm workspace, move `allowBuilds` into the `pnpm-workspace.yaml` of its root, and delete this one.",
    "",
    ...signIn,
    "## Links",
    "",
    `- The tutorial: https://authtempo.com/docs/start/${info.page}/`,
    "- Deploy: https://authtempo.com/docs/operations/deploy/",
    "- The CLI: https://authtempo.com/docs/reference/cli/",
    "",
  ].join("\n");
  // Each copy of a secrets file and the temp file of `secret --write-env` (`.env.authtempo-tmp`),
  // but not the examples, which the app commits.
  const gitignore = [
    "node_modules",
    ".wrangler/",
    ".dev.vars*",
    "!.dev.vars.example",
    ".env*",
    "!.env.example",
    "dist",
    "",
  ].join("\n");
  const secretLine = `# AUTH_SECRET: at least 32 characters and 100 bits or more. Fill it with: pnpm exec ${STACK_INFO[stack].next.find((s) => s.startsWith("authtempo secret ")) ?? ""}`;
  const secrets =
    info.secrets === ".dev.vars.example"
      ? [
          "# The secrets of wrangler dev. Copy this file to .dev.vars, which git ignores.",
          secretLine,
          "# On Cloudflare, store it with: pnpm exec wrangler secret put AUTH_SECRET",
          "AUTH_SECRET=",
          "# BASE_URL: the origin of wrangler dev. wrangler dev reads this file over the vars of",
          `# wrangler.jsonc, and wrangler deploy does not read it. A local origin makes mailFor of`,
          `# ${info.mailFile} write each mail to the terminal (README.md, Sign in on this machine).`,
          `BASE_URL=${info.origin}`,
          "",
        ]
      : [
          "# The settings of the server. Copy this file to .env, which git ignores.",
          secretLine,
          "AUTH_SECRET=",
          "# DATABASE_URL: the connection string of your Postgres database. This value is the",
          "# local Postgres of the docker run step in README.md. Change it for a deploy.",
          `DATABASE_URL=${LOCAL_POSTGRES_URL}`,
          "# BASE_URL: the origin where the server answers. A local origin makes mailFor of",
          `# ${info.mailFile} write each mail to the terminal (README.md, Sign in on this machine).`,
          `BASE_URL=${info.origin}`,
          "",
        ];
  const workspace = [
    "# pnpm 11 and later run the install script of a dependency only when this",
    "# list allows it. With no entry, pnpm install stops with ERR_PNPM_IGNORED_BUILDS.",
    "allowBuilds:",
    ...info.builds.map((name) => {
      const reason = BUILD_REASONS[name];
      if (reason === undefined) throw new Error(`BUILD_REASONS gives no reason for ${name}`);
      return `  ${name}: true # ${reason}`;
    }),
    "",
  ];
  return [
    { path: "README.md", text: readme },
    { path: ".gitignore", text: gitignore },
    { path: info.secrets, text: secrets.join("\n") },
    { path: "pnpm-workspace.yaml", text: workspace.join("\n") },
  ];
}

export interface TemplateFile {
  path: string;
  text: string;
}

/**
 * dist/templates.json of this package: the build renders it
 * (scripts/copy-templates.mjs). The path goes through `..`, so src and dist
 * both reach the built file, as version.ts reads package.json.
 */
export const TEMPLATES_FILE = fileURLToPath(new URL("../dist/templates.json", import.meta.url));

/**
 * The rendered templates of each stack, one reader for `init` and `info`
 * (plan 11c2). `init` reads through its io; `info` reads the file system.
 */
export function readTemplates(read: (path: string) => string): Record<Stack, TemplateFile[]> {
  return JSON.parse(read(TEMPLATES_FILE)) as Record<Stack, TemplateFile[]>;
}

const byPath = (a: TemplateFile, b: TemplateFile) =>
  a.path < b.path ? -1 : a.path > b.path ? 1 : 0;

/**
 * The files of one stack: the example's files with the rewrites, the base
 * config, and the extra files. The version alone decides the branch, as for
 * UNPUBLISHED.
 */
export function renderStack(stack: Stack, repo: string, version: string): TemplateFile[] {
  const published = !isUnpublished(version);
  const dir = join(repo, "examples", STACK_INFO[stack].example);
  const files = exampleFiles(dir).map((path) => ({
    path,
    text: rewrite(stack, path, readFileSync(join(dir, path), "utf8"), version, published),
  }));
  const added = [
    { path: "tsconfig.base.json", text: readFileSync(join(repo, "tsconfig.base.json"), "utf8") },
    ...extraFiles(stack, published),
  ];
  for (const a of added)
    if (files.some((f) => f.path === a.path))
      throw new Error(`examples/${STACK_INFO[stack].example} holds ${a.path}, which init adds`);
  return [...files, ...added].sort(byPath);
}

export function renderAll(repo: string, version: string): Record<Stack, TemplateFile[]> {
  return Object.fromEntries(STACKS.map((s) => [s, renderStack(s, repo, version)])) as Record<
    Stack,
    TemplateFile[]
  >;
}
