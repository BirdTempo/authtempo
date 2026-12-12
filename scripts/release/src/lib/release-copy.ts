// The commands of a release copy (plan 12j, ruling 21). The job check of
// release.yml and the dry run both run them, so one list holds both.
// check-workflows reads it for each run line. The dry run spawns it.

/** The file at the root of each release copy. prepare refuses a folder without it. */
export const RELEASE_COPY_MARKER = ".release-copy";

/**
 * The install of the copy from the store of the first install. It runs no
 * install script: the build of the released packages is tsc and two node
 * scripts of the repository, and no dependency script needs to run a second
 * time in the copy (ruling 32 and ruling 64 of plan 12j, Minor 3).
 */
export const COPY_INSTALL = [
  "pnpm",
  "install",
  "--frozen-lockfile",
  "--offline",
  "--ignore-scripts",
] as const;

/** The release fields from their one source each. */
export const COPY_PREPARE = ["node", "scripts/release/src/prepare.ts"] as const;

/**
 * The build with the cache off, of the released packages and what they need,
 * and the index task of @authtempo/mcp. The index task copies the agent index
 * of the site build into dist/agent of the package, with the skill pack, so
 * the tarball holds them. Without it, the local MCP server from npm stops at
 * its start: the tarballs of 0.1.0 to 0.9.0 held no index (task 8 of the
 * agent docs plan, 2026-12-12). The index task runs after the build of the
 * package (packages/mcp/turbo.json), so the clean-dist of that build cannot
 * remove it. It also builds the site. The site build fails on a changelog
 * version with no row of RELEASE_DATES, so the dry run writes the rows of its
 * next minor (src/lib/release-dates.ts), as step 4 of the runbook does.
 *
 * --cache=local:w reads no cache, and it writes only the local cache of the
 * copy. With --force, turbo 2.11.7 also writes to the remote cache of turbo.json,
 * with the token of turbo login (review of the Task 6 fix, M1).
 * turbo 2.11.7 refuses --cache with --force, and --force is
 * --cache=local:w,remote:w (read 2026-10-21).
 */
export const COPY_BUILD = ["pnpm", "turbo", "run", "build", "index", "--cache=local:w"] as const;

/** The build command for the released names: one filter for each. */
export const buildCommand = (names: readonly string[]): readonly string[] => [
  ...COPY_BUILD,
  ...names.map((name) => `--filter=${name}`),
];

/**
 * The tasks of COPY_BUILD: the words after `run` up to the first flag. Each
 * one is a script of a package that writes the tarball, so check-changesets
 * reads each of them (fix round 1 of task 8, I2).
 */
export const RELEASE_TASKS: readonly string[] = (() => {
  const words = COPY_BUILD.slice(COPY_BUILD.indexOf("run") + 1);
  const flag = words.findIndex((w) => w.startsWith("--"));
  return flag < 0 ? words : words.slice(0, flag);
})();

/**
 * The jq path of the released names: fixed[0] of the Changesets config, which
 * releasedNames of src/lib/released.ts also reads. test/release-copy.test.ts
 * runs both on the real config.
 */
const RELEASED_JQ = ".fixed[0][]";

/** The released names as the shell of a workflow reads them, one word for each. */
export const RELEASED_NAMES_SHELL = `$(jq -r '${RELEASED_JQ}' .changeset/config.json)`;

/** One filter for each released name, as the shell of a workflow reads them. */
export const RELEASED_FILTERS_SHELL = `$(jq -r '"--filter=" + ${RELEASED_JQ}' .changeset/config.json)`;

/**
 * The pack of one released package, from the root of the copy, into `out`.
 * It runs no prepack or postpack script, and check-pack refuses one.
 */
export const packCommand = (name: string, out: string): readonly string[] => [
  "pnpm",
  "--filter",
  name,
  "pack",
  "--ignore-scripts",
  "--pack-destination",
  out,
];

/** The pack check. The tarball paths follow. */
export const COPY_CHECK_PACK = ["node", "scripts/release/src/check-pack.ts"] as const;

/**
 * The dry run of the tarballs that npm receives (ruling 67 of plan 12j,
 * Major 1): the smoke and both publish dry runs, with no versioning. The
 * folder of the tarballs follows.
 */
export const COPY_DRY_RUN = ["node", "scripts/release/src/dry-run.ts", "--tarballs"] as const;

/** One command as a run line of a workflow. */
export const shellLine = (command: readonly string[]): string => command.join(" ");

/**
 * The prefix that gives a command the Postgres of the test servers of the
 * checkout, as TEMPO_AUTH_PG_URL (Task 6 of the tutorials plan). The smoke of
 * each dry run starts the three Postgres stacks on it, and fails with no such
 * key. The script finds its worktree with git, and a release copy has no
 * .git, so the call runs in the checkout (read 2026-12-12:
 * scripts/test-servers.mjs, contextOf).
 */
export const WITH_POSTGRES = [
  "node",
  "scripts/test-servers.mjs",
  "run",
  "--only",
  "postgres",
  "--",
] as const;

/** The release copy of the job check, as the shell of a run line names it. */
export const COPY_SHELL = "$RUNNER_TEMP/release-copy";

/**
 * The run line of the step "Dry run the tarballs" of the job check: the dry
 * run of the release copy on its tarballs, started in the checkout with the
 * Postgres of the run. The dry run takes its root from the path of its own
 * file, so it reads the copy.
 */
export const TAG_DRY_RUN_LINE = `${shellLine(WITH_POSTGRES)} node "${COPY_SHELL}/${COPY_DRY_RUN[1]}" ${COPY_DRY_RUN[2]} "${COPY_SHELL}/out"`;
