// The shared names of the tutorials that start from `authtempo init`, and the
// lists of check-npm-only. This file imports no Node module, so a page script,
// a test, and the smoke can read it. A reader has only the npm packages: no
// docs page may need a clone, a workspace, or a file of the repo (plan
// 2026-12-12-tutorials-from-init, Task 0).

/** The first command of each tutorial. The prompt for a coding agent holds the same text. */
export const INIT_COMMAND = "npx -y @authtempo/cli init my-app --stack ";

/** The command of one stack, such as `npx -y @authtempo/cli init my-app --stack node`. */
export function initCommand(stack: string): string {
  return `${INIT_COMMAND}${stack}`;
}

/** The command that makes the secret. The reader copies the value into AUTH_SECRET, then deletes the file. */
export const SECRET_COMMAND = "pnpm exec authtempo secret --version 1 --out secret.txt";

/**
 * The database that the scaffold of a Postgres stack names: the database of
 * the compose file of the repo, so no file of the scaffold changes.
 */
export const LOCAL_POSTGRES_URL = "postgres://tempo:tempo@localhost:5439/tempo_auth";

/** One command that starts a Postgres with the values of LOCAL_POSTGRES_URL. */
export const LOCAL_POSTGRES_RUN =
  "docker run -d --name my-app-postgres -e POSTGRES_USER=tempo -e POSTGRES_PASSWORD=tempo -e POSTGRES_DB=tempo_auth -p 5439:5432 postgres:17-alpine";

/** The variable that the tests of a Postgres scaffold read for their database. */
export const TEST_URL_NAME = "TEMPO_AUTH_PG_URL";

export type NpmOnlyRuleId = "workspace" | "filter" | "turbo" | "examples" | "clone" | "repo";

/**
 * Each text that a reader without a clone cannot use. No pattern regards the
 * case. `says` ends the failure line, so the person who reads it knows why.
 */
export const NPM_ONLY_RULES: readonly { id: NpmOnlyRuleId; pattern: RegExp; says: string }[] = [
  { id: "workspace", pattern: /workspace:/i, says: "a reader installs a version from npm" },
  { id: "filter", pattern: /pnpm (?:--filter|-F)\b/i, says: "a reader has no workspace" },
  { id: "turbo", pattern: /\bturbo run\b/i, says: "a reader has no turbo task" },
  { id: "examples", pattern: /examples\//i, says: "a reader has no folder examples" },
  { id: "clone", pattern: /\bclon(?:e|es|ed)\b/i, says: "a reader has no clone" },
  {
    id: "repo",
    pattern: /\b(?:this repo|the authtempo repo|of the repo|in the repo|pnpm workspace of)\b/i,
    says: "a reader has no checkout of the repo",
  },
];

/**
 * A text that the rules allow, with the reason. A `text` of null allows each
 * hit of the rule on the page. The page `*` is each page. check-npm-only fails
 * an entry that no longer matches, so the list cannot hide a new hit.
 */
export const NPM_ONLY_ALLOW: readonly {
  page: string;
  rule: NpmOnlyRuleId;
  text: string | null;
  reason: string;
}[] = [
  {
    page: "*",
    rule: "workspace",
    text: "Never use a `workspace:*` version",
    reason: "the rule line of each prompt block tells an agent not to use it",
  },
  {
    page: "docs/resources.md",
    rule: "examples",
    text: null,
    reason: "links to the example folders of the public repository; check-resources holds them",
  },
  {
    page: "docs/operations/performance.md",
    rule: "examples",
    text: null,
    reason: "the record of how the numbers were measured",
  },
  {
    page: "docs/operations/performance.md",
    rule: "filter",
    text: null,
    reason: "the record of how the numbers were measured",
  },
  ...(["filter", "turbo", "examples", "clone", "repo"] as const).map((rule) => ({
    page: "docs/reference/cli/index.md",
    rule,
    text: null,
    reason:
      'the section "Run it from this repo" is for a contributor, and a CLI test runs its form',
  })),
  ...(["filter", "turbo", "repo"] as const).map((rule) => ({
    page: "docs/reference/cli/mcp.md",
    rule,
    text: null,
    reason: "work on the server in the repo",
  })),
  {
    page: "docs/reference/cli/init.md",
    rule: "examples",
    text: null,
    reason: "it names the example that each stack copies",
  },
  {
    page: "docs/reference/cli/upgrade.md",
    rule: "workspace",
    text: "such as `workspace:*`",
    reason: "a value that the command refuses",
  },
  {
    page: "docs/reference/verify.md",
    rule: "clone",
    text: "or a clone of it",
    reason: "a copy of a `Request`",
  },
];

/**
 * A page that has a hit with no allow entry, and the task that fixes it. A
 * hit on a pending page does not fail. A pending page with no hit fails, so
 * the list only shrinks. Tasks 1 and 2 own their start pages. Task 3 owns
 * `start/index.md` and each page outside `start/`.
 */
export const NPM_ONLY_PENDING: readonly { page: string; task: 1 | 2 | 3 }[] = [
  // Task 1: the D1 tutorials.
  { page: "docs/start/workers-d1.mdx", task: 1 },
  { page: "docs/start/mcp-server.mdx", task: 1 },
  // Task 2: the Postgres tutorials.
  { page: "docs/start/workers-hyperdrive.mdx", task: 2 },
  { page: "docs/start/node.mdx", task: 2 },
  { page: "docs/start/bun.mdx", task: 2 },
  // Task 3: the start index, and each page outside start/.
  { page: "docs/start/index.md", task: 3 },
  { page: "docs/guides/next.mdx", task: 3 },
  { page: "docs/guides/elysia.mdx", task: 3 },
  { page: "docs/guides/nestjs.mdx", task: 3 },
  { page: "docs/guides/react-session.mdx", task: 3 },
  { page: "docs/guides/verify-caller.mdx", task: 3 },
  { page: "docs/guides/limiter.mdx", task: 3 },
  { page: "docs/guides/mcp-server.mdx", task: 3 },
  { page: "docs/guides/agents.mdx", task: 3 },
  { page: "docs/migrate/better-auth.mdx", task: 3 },
  { page: "docs/operations/backups.md", task: 3 },
  { page: "docs/operations/deploy.md", task: 3 },
  { page: "docs/operations/secrets.md", task: 3 },
  { page: "docs/operations/first-operator.mdx", task: 3 },
  { page: "docs/operations/observability.mdx", task: 3 },
  { page: "docs/reference/schema.md", task: 3 },
  { page: "docs/reference/cli/generate.md", task: 3 },
  { page: "docs/reference/cli/init.md", task: 3 },
  { page: "docs/reference/runtimes.md", task: 3 },
];
