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
 * The database that the scaffold of a Postgres stack names. The same text as
 * LOCAL_POSTGRES_URL of @authtempo/cli/stacks (Task 5): 127.0.0.1, the one
 * address that the bind of the docker run step opens.
 */
export const LOCAL_POSTGRES_URL = "postgres://tempo:tempo@127.0.0.1:5439/tempo_auth";

/**
 * One command that starts a Postgres with the values of LOCAL_POSTGRES_URL:
 * the text of LOCAL_POSTGRES_RUN of @authtempo/cli/stacks, bound to
 * 127.0.0.1 only, with a full version tag (Task 5).
 */
export const LOCAL_POSTGRES_RUN =
  "docker run -d --name my-app-postgres -e POSTGRES_USER=tempo -e POSTGRES_PASSWORD=tempo -e POSTGRES_DB=tempo_auth -p 127.0.0.1:5439:5432 postgres:17.12-alpine";

/** The variable that the tests of a Postgres scaffold read for their database. */
export const TEST_URL_NAME = "TEMPO_AUTH_PG_URL";

export type NpmOnlyRuleId = "workspace" | "filter" | "turbo" | "examples" | "clone" | "repo";

/**
 * Each text that a reader without a clone cannot use. No pattern regards the
 * case. `says` ends the failure line, so the person who reads it knows why.
 */
export const NPM_ONLY_RULES: readonly { id: NpmOnlyRuleId; pattern: RegExp; says: string }[] = [
  { id: "workspace", pattern: /workspace:/i, says: "a reader installs a version from npm" },
  // Any white space may part the words. `pnpm run --filter` and `pnpm exec --filter` count too.
  {
    id: "filter",
    pattern: /\bpnpm\s+(?:(?:run|exec)\s+)?(?:--filter|-F)\b/i,
    says: "a reader has no workspace",
  },
  // `turbo run`, and a turbo command that a package manager starts (`npx turbo test`).
  {
    id: "turbo",
    pattern: /\bturbo\s+run\b|\b(?:npx|bunx|pnpm(?:\s+exec)?)\s+turbo\b/i,
    says: "a reader has no turbo task",
  },
  { id: "examples", pattern: /examples\//i, says: "a reader has no folder examples" },
  // The DOM term "structured clone" is no clone of the repo. `structuredClone` has no word edge.
  {
    id: "clone",
    pattern: /(?<!structured\s+)\bclon(?:e|es|ed)\b/i,
    says: "a reader has no clone",
  },
  // Phrases read from the docs on 2026-12-12: "git repository" and "the repo root" of a
  // reader's own project are honest, so no pattern holds the bare word "repository".
  {
    id: "repo",
    pattern:
      /\b(?:(?:this|the\s+authtempo)\s+repo(?:sitory)?|(?:of|in)\s+the\s+repo(?:sitory)?|check(?:ing)?\s+out\s+the\s+(?:authtempo\s+)?repo(?:sitory)?|pnpm\s+workspace\s+of)\b/i,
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
  // Each entry below names the exact text of a line, so a new stale line on the same page
  // fails. The text of an entry holds a hit of its rule (check-npm-only holds it).
  {
    page: "docs/resources.md",
    rule: "examples",
    text: "https://github.com/BirdTempo/authtempo/tree/main/examples/",
    reason: "links to the example folders of the public repository; check-resources holds them",
  },
  {
    page: "docs/operations/performance.md",
    rule: "examples",
    text: "`examples/worker-d1/src/measure.ts`",
    reason: "the record of how the numbers were measured",
  },
  {
    page: "docs/operations/performance.md",
    rule: "filter",
    text: "`pnpm --filter @authtempo/site run measure:performance`",
    reason: "the record of how the numbers were measured",
  },
  {
    page: "docs/operations/performance.md",
    rule: "filter",
    text: "`AUTHTEMPO_OBSERVE_TIMING=1 pnpm --filter @authtempo/core exec vitest",
    reason: "the record of how the numbers were measured",
  },
  // The section "Run it from this repo" is for a contributor, and a CLI test runs its form.
  // Line 24 once held a false sentence ("does not depend on `@authtempo/cli`"). Task 3 fixed
  // it. No entry covers a line that says so, and a test holds the page to these entries.
  {
    page: "docs/reference/cli/index.md",
    rule: "repo",
    text: "## Run it from this repo",
    reason: "the heading of the section for a contributor",
  },
  {
    page: "docs/reference/cli/index.md",
    rule: "repo",
    text: "The root of the repo has no `authtempo` binary.",
    reason: "the section for a contributor says where the binary is built",
  },
  {
    page: "docs/reference/cli/index.md",
    rule: "turbo",
    text: "pnpm turbo run build --filter=@authtempo/cli",
    reason: "the build command of the section for a contributor",
  },
  {
    page: "docs/reference/cli/index.md",
    rule: "clone",
    text: "Write the path of your clone in place of `/path/to/authtempo`.",
    reason: "the contributor works in a clone, and a CLI test runs the form of the section",
  },
  {
    page: "docs/reference/cli/index.md",
    rule: "filter",
    text: "`pnpm --filter authtempo-example-worker exec authtempo` runs in",
    reason: "the contributor is told why this form fails",
  },
  {
    page: "docs/reference/cli/index.md",
    rule: "examples",
    text: "runs in `examples/worker`, not in your folder",
    reason: "the contributor is told why this form fails",
  },
  // Work on the server in the repo.
  {
    page: "docs/reference/cli/mcp.md",
    rule: "filter",
    text: "`pnpm --filter @authtempo/mcp build`",
    reason: "the build of the server for a contributor",
  },
  {
    page: "docs/reference/cli/mcp.md",
    rule: "turbo",
    text: "`pnpm turbo run index --filter=@authtempo/mcp`",
    reason: "the index of the server for a contributor",
  },
  {
    page: "docs/reference/cli/mcp.md",
    rule: "repo",
    text: "To work on the server in this repo",
    reason: "work on the server in the repo",
  },
  {
    page: "docs/reference/cli/mcp.md",
    rule: "repo",
    text: "It is for the tests of this repo.",
    reason: "AUTHTEMPO_MCP_BIN is for the tests of the repo",
  },
  // The table "The example that it copies" names the example folder of each stack.
  ...["worker-d1", "worker-postgres", "node", "mcp-server"].map((example) => ({
    page: "docs/reference/cli/init.md",
    rule: "examples" as const,
    text: `\`examples/${example}\``,
    reason: "it names the example that each stack copies",
  })),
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
];
