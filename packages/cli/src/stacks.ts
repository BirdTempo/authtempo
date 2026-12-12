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
 * The host is 127.0.0.1, the one address that the bind of the command opens
 * (review 2 of Task 5, R2-M10): a name such as localhost could resolve to ::1.
 */
export const LOCAL_POSTGRES_URL = "postgres://tempo:tempo@127.0.0.1:5439/tempo_auth";
/**
 * The port binds to 127.0.0.1 only: the password is a known test value, so
 * no other host may reach the database. The image has a full version tag, so
 * the command starts the same Postgres each day: 17.12 is the newest 17
 * release on Docker Hub (`docker manifest inspect postgres:17.12-alpine`
 * answers, 17.13 does not; read 2026-12-12).
 */
export const LOCAL_POSTGRES_RUN =
  "docker run -d --name my-app-postgres -e POSTGRES_USER=tempo -e POSTGRES_PASSWORD=tempo -e POSTGRES_DB=tempo_auth -p 127.0.0.1:5439:5432 postgres:17.12-alpine";
/**
 * Waits until that Postgres accepts a TCP connection, at most 30 s. The
 * entrypoint of the image first runs a server with no TCP listener to make
 * the database, so a TCP answer means the final server. Neither the
 * migration nor the start of node retries a refused connection. By hand on
 * 2026-12-12 the step ended 2.1 s after the start of a new container.
 */
export const LOCAL_POSTGRES_WAIT =
  "docker exec my-app-postgres timeout 30 sh -c 'until pg_isready -h 127.0.0.1 -U tempo -q; do sleep 1; done'";

/**
 * The first step of each stack. The secret step writes only into a file that
 * git ignores in a git work tree, and the folder of init is none yet. The
 * .gitignore of the scaffold lists each copy of the secrets file.
 */
const GIT_INIT = "git init";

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
   * The steps after `cd` and before `pnpm install`: `git init`, and the start
   * of the local Postgres, so the database starts during the install.
   */
  before: readonly string[];
  /** The steps after `pnpm install`. Each one runs as printed (ruling Q3 of the tutorials plan). */
  next: readonly string[];
  /**
   * The origin of the local run: BASE_URL of the secrets file. The check and
   * the sign-in name it. A local origin makes mailFor of the scaffold write each
   * mail to the console (ruling T11 of the tutorials plan).
   */
  origin: string;
  /** The request after the start, in a second terminal. GET /auth/health answers 200 in each app. */
  check: string;
  /** The request of the first local sign-in: a magic link for SIGN_IN_EMAIL. */
  signIn: string;
  /**
   * The path that answers the signed-in person: GET /me of the app, or GET
   * /auth/session of the auth app, for the MCP server, which has no /me.
   */
  whoami: string;
  /** The file of mailFor, the mail transport of the scaffold. */
  mailFile: string;
  /**
   * The packages whose install script pnpm may run: allowBuilds of the
   * scaffold's pnpm-workspace.yaml. pnpm 11 and later stop the install with
   * ERR_PNPM_IGNORED_BUILDS for a script that the list does not allow.
   */
  builds: readonly string[];
}

/** The secret step: it writes AUTH_SECRET into the copy of the secrets file, and prints no value. */
const secretStep = (file: string) => `authtempo secret --write-env ${file}`;

/** wrangler dev answers on port 8787 by default (wrangler 4.148.0, read 2026-12-12). */
const WRANGLER_ORIGIN = "http://localhost:8787";
/** The server of node and bun answers on BASE_URL of .env.example. */
const SERVER_ORIGIN = "http://127.0.0.1:3000";

/** The address of the first local sign-in: example.com is a domain for examples (RFC 2606). */
export const SIGN_IN_EMAIL = "you@example.com";
/**
 * The start of the console line of the local mail transport (mailFor in the
 * src of each example app). test/init.test.ts holds each scaffold to it, and
 * the release smoke reads the link of the sign-in from that line.
 */
export const LOCAL_MAIL_LINE = "my-app: local development mail, not for a deploy:";

/**
 * The session cookie of core: DEFAULT_COOKIE_NAME of @authtempo/core/credentials.
 * This file imports nothing, so it holds the name. test/init.test.ts holds it to
 * core, and the release smoke to the cookie that the sign-in sets.
 */
export const SESSION_COOKIE = "__Host-tempo_session";

/** The facts of a local run on `origin`: the check and the sign-in request. */
const localRun = (origin: string) => ({
  origin,
  check: `curl -i ${origin}/auth/health`,
  signIn: `curl -i -X POST ${origin}/auth/magic-link/request -H 'content-type: application/json' -d '{"email":"${SIGN_IN_EMAIL}"}'`,
});
const WRANGLER_RUN = localRun(WRANGLER_ORIGIN);
const SERVER_RUN = localRun(SERVER_ORIGIN);

/** The steps of a Worker on D1: workers-d1 and mcp-server. */
const D1_NEXT = [
  "cp .dev.vars.example .dev.vars",
  secretStep(".dev.vars"),
  "authtempo migrate --target d1",
  "pnpm dev",
];
/** wrangler bundles with esbuild, and wrangler dev runs workerd: each links its binary at install. */
const WRANGLER_BUILDS = ["esbuild", "workerd"];
/** The steps before the install of a stack with no Postgres, and of a stack with one. */
const D1_BEFORE = [GIT_INIT];
const POSTGRES_BEFORE = [GIT_INIT, LOCAL_POSTGRES_RUN];

export const STACK_INFO: Readonly<Record<Stack, StackInfo>> = {
  "workers-d1": {
    example: "worker-d1",
    label: "Cloudflare Workers on D1",
    page: "workers-d1",
    secrets: ".dev.vars.example",
    before: D1_BEFORE,
    next: D1_NEXT,
    ...WRANGLER_RUN,
    whoami: "/me",
    mailFile: "src/index.ts",
    builds: WRANGLER_BUILDS,
  },
  "workers-postgres": {
    example: "worker-postgres",
    label: "Cloudflare Workers on Postgres through Hyperdrive",
    page: "workers-hyperdrive",
    secrets: ".dev.vars.example",
    before: POSTGRES_BEFORE,
    next: [
      LOCAL_POSTGRES_WAIT,
      "cp .dev.vars.example .dev.vars",
      secretStep(".dev.vars"),
      // The migration reads DATABASE_URL. wrangler dev reads localConnectionString
      // of wrangler.jsonc, which names the same address.
      `export DATABASE_URL='${LOCAL_POSTGRES_URL}'`,
      "authtempo migrate --target postgres",
      "pnpm dev",
    ],
    ...WRANGLER_RUN,
    whoami: "/me",
    mailFile: "src/index.ts",
    builds: WRANGLER_BUILDS,
  },
  // The Node and Bun servers apply the migrations at their start (src/main.ts
  // of the example). DATABASE_URL of .env.example names the local Postgres.
  node: {
    example: "node",
    label: "Node",
    page: "node",
    secrets: ".env.example",
    before: POSTGRES_BEFORE,
    next: [
      LOCAL_POSTGRES_WAIT,
      "cp .env.example .env",
      secretStep(".env"),
      "node --env-file=.env src/main.ts",
    ],
    ...SERVER_RUN,
    whoami: "/me",
    mailFile: "src/app.ts",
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
    before: POSTGRES_BEFORE,
    next: [
      LOCAL_POSTGRES_WAIT,
      "cp .env.example .env",
      secretStep(".env"),
      "pnpm exec bun --env-file=.env src/main.ts",
    ],
    ...SERVER_RUN,
    whoami: "/me",
    mailFile: "src/app.ts",
    builds: ["bun"],
  },
  // An app's own MCP server, guarded by requireMcpAuth (plan 11e). It is a
  // Worker on D1, so its steps are those of workers-d1.
  "mcp-server": {
    example: "mcp-server",
    label: "an MCP server on Cloudflare Workers with D1",
    page: "mcp-server",
    secrets: ".dev.vars.example",
    before: D1_BEFORE,
    next: D1_NEXT,
    ...WRANGLER_RUN,
    // The server has no /me. A sign-in is the person's sign-in at its auth app,
    // where an MCP client sends the person before the consent page.
    whoami: "/auth/session",
    mailFile: "src/index.ts",
    builds: WRANGLER_BUILDS,
  },
};
