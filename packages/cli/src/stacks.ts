/**
 * The stacks of `authtempo init` and the facts of each one: the entry
 * `@authtempo/cli/stacks`. This file imports nothing and reads no file, so
 * the help reads the list in workerd, and a bundler can inline the entry. The
 * site builds its home page from it (plan 11b Task 5, ruling 20 of its lane).
 * templates.ts and ./program re-export both tables. test/stacks.test.ts holds
 * the no-import rule.
 */
export const STACKS = ["workers-d1", "workers-postgres", "node", "bun", "mcp-server"] as const;
export type Stack = (typeof STACKS)[number];

/**
 * The local Postgres of a Postgres stack: the address that the scaffold names
 * (localConnectionString of examples/worker-postgres/wrangler.jsonc, the
 * DATABASE_URL of the .env.example of node and bun) and the one command that
 * starts it in Docker (ruling Q4 of the tutorials plan). test/init.test.ts
 * holds the values of the command to the address, and the address to each file.
 */
export const LOCAL_POSTGRES_URL = "postgres://tempo:tempo@localhost:5439/tempo_auth";
export const LOCAL_POSTGRES_RUN =
  "docker run -d --name my-app-postgres -e POSTGRES_USER=tempo -e POSTGRES_PASSWORD=tempo -e POSTGRES_DB=tempo_auth -p 5439:5432 postgres:17-alpine";

export interface StackInfo {
  /** The example app under examples/ that the stack copies. */
  example: string;
  /** The name of the stack in the scaffold's README. */
  label: string;
  /** The tutorial page under /docs/start/. */
  page: string;
  /** The file that lists the secrets: wrangler dev reads .dev.vars, the Node and Bun servers .env. */
  secrets: ".dev.vars.example" | ".env.example";
  /**
   * The steps after `cd` and before `pnpm install`: the start of the local
   * Postgres. `authtempo migrate` has no connect retry, so the database starts
   * first and is up when a later step connects.
   */
  before: readonly string[];
  /** The steps after `pnpm install`. Each one runs as printed (ruling Q3 of the tutorials plan). */
  next: readonly string[];
  /** The request after the start, in a second terminal. GET /auth/health answers 200 in each app. */
  check: string;
  /**
   * The packages whose install script pnpm may run: allowBuilds of the
   * scaffold's pnpm-workspace.yaml. pnpm 11 and later stop the install with
   * ERR_PNPM_IGNORED_BUILDS for a script that the list does not allow.
   */
  builds: readonly string[];
}

/** The secret step: it writes AUTH_SECRET into the copy of the secrets file, and prints no value. */
const secretStep = (file: string) => `authtempo secret --env-file ${file}`;

/** wrangler dev answers on port 8787 by default (wrangler 4.148.0, read 2026-12-12). */
const WRANGLER_CHECK = "curl -i http://localhost:8787/auth/health";
/** The server of node and bun answers on BASE_URL of .env.example. */
const SERVER_CHECK = "curl -i http://127.0.0.1:3000/auth/health";

/** The steps of a Worker on D1: workers-d1 and mcp-server. */
const D1_NEXT = [
  "cp .dev.vars.example .dev.vars",
  secretStep(".dev.vars"),
  "authtempo migrate --target d1",
  "pnpm dev",
];
/** wrangler bundles with esbuild, and wrangler dev runs workerd: each links its binary at install. */
const WRANGLER_BUILDS = ["esbuild", "workerd"];

export const STACK_INFO: Readonly<Record<Stack, StackInfo>> = {
  "workers-d1": {
    example: "worker-d1",
    label: "Cloudflare Workers on D1",
    page: "workers-d1",
    secrets: ".dev.vars.example",
    before: [],
    next: D1_NEXT,
    check: WRANGLER_CHECK,
    builds: WRANGLER_BUILDS,
  },
  "workers-postgres": {
    example: "worker-postgres",
    label: "Cloudflare Workers on Postgres through Hyperdrive",
    page: "workers-hyperdrive",
    secrets: ".dev.vars.example",
    before: [LOCAL_POSTGRES_RUN],
    next: [
      "cp .dev.vars.example .dev.vars",
      secretStep(".dev.vars"),
      // The migration reads DATABASE_URL. wrangler dev reads localConnectionString
      // of wrangler.jsonc, which names the same address.
      `export DATABASE_URL='${LOCAL_POSTGRES_URL}'`,
      "authtempo migrate --target postgres",
      "pnpm dev",
    ],
    check: WRANGLER_CHECK,
    builds: WRANGLER_BUILDS,
  },
  // The Node and Bun servers apply the migrations at their start (src/main.ts
  // of the example). DATABASE_URL of .env.example names the local Postgres.
  node: {
    example: "node",
    label: "Node",
    page: "node",
    secrets: ".env.example",
    before: [LOCAL_POSTGRES_RUN],
    next: ["cp .env.example .env", secretStep(".env"), "node --env-file=.env src/main.ts"],
    check: SERVER_CHECK,
    // The example holds bun as a dev dependency for its test: its install script links the binary.
    builds: ["bun"],
  },
  // The bun of the scaffold runs through pnpm exec, so no global Bun is needed.
  // --env-file names the file that Bun reads (Bun 1.4.3 reads .env by itself too).
  bun: {
    example: "node",
    label: "Bun",
    page: "bun",
    secrets: ".env.example",
    before: [LOCAL_POSTGRES_RUN],
    next: ["cp .env.example .env", secretStep(".env"), "pnpm exec bun --env-file=.env src/main.ts"],
    check: SERVER_CHECK,
    builds: ["bun"],
  },
  // An app's own MCP server, guarded by requireMcpAuth (plan 11e). It is a
  // Worker on D1, so its steps are those of workers-d1.
  "mcp-server": {
    example: "mcp-server",
    label: "an MCP server on Cloudflare Workers with D1",
    page: "mcp-server",
    secrets: ".dev.vars.example",
    before: [],
    next: D1_NEXT,
    check: WRANGLER_CHECK,
    builds: WRANGLER_BUILDS,
  },
};
