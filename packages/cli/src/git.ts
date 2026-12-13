import type { Io, RunResult } from "./io.js";

/**
 * The keys of the env that point git at another repository, another index,
 * or a config of one call (fix round 2 of Task 5, R2-M4, and ruling T7). A
 * git hook sets GIT_DIR and GIT_INDEX_FILE, and a dotfiles shell sets
 * GIT_DIR and GIT_WORK_TREE. With them, the proof of `secret --write-env`
 * reads another repository than the folder of the file, and `init` reads
 * another work tree. A key that ends in * is a prefix.
 *
 * The trust limit: the user's own git config files are trusted, and the
 * caller's overrides of one call are not. So GIT_CONFIG_GLOBAL and
 * GIT_CONFIG_SYSTEM stay: they name the config files that the user's own
 * `git add` reads, with its core.excludesFile. The inline keys go:
 * GIT_CONFIG_COUNT with each GIT_CONFIG_KEY_<n> and GIT_CONFIG_VALUE_<n>,
 * GIT_CONFIG_PARAMETERS, and GIT_CONFIG_NOSYSTEM.
 */
export const GIT_UNSET_ENV: readonly string[] = [
  "GIT_DIR",
  "GIT_WORK_TREE",
  "GIT_INDEX_FILE",
  "GIT_OBJECT_DIRECTORY",
  "GIT_ALTERNATE_OBJECT_DIRECTORIES",
  "GIT_COMMON_DIR",
  "GIT_NAMESPACE",
  "GIT_CEILING_DIRECTORIES",
  "GIT_CONFIG_COUNT",
  "GIT_CONFIG_KEY_*",
  "GIT_CONFIG_VALUE_*",
  "GIT_CONFIG_PARAMETERS",
  "GIT_CONFIG_NOSYSTEM",
];

/**
 * The options of each git call.
 * - No fsmonitor command (R2-M5). A repository config, or the user's global
 *   config, can name a command in core.fsmonitor, and ls-files and
 *   check-ignore run it (read 2026-12-13 with git 2.54.0: 6 runs in one
 *   proof).
 * - No optional lock (fix round 4 of Task 5, R4-M2): `git status` then
 *   writes no refreshed index, so it takes no index.lock. It answers while
 *   another git command holds the lock, and in a repository with no write
 *   bit (measured 2026-12-13 with git 2.54.0).
 * Hooks run for no subcommand that `init` and `secret` call (rev-parse,
 * ls-files, check-ignore, status), so core.hooksPath needs no key.
 */
const GIT_SAFE: readonly string[] = ["--no-optional-locks", "-c", "core.fsmonitor=false"];

/**
 * One git call with the C locale, no git key of the caller's env, no
 * optional lock, and no fsmonitor command. A missing git rejects with the
 * code ENOENT.
 *
 * GIT_DISCOVERY_ACROSS_FILESYSTEM=1 (R4-M1): git stops its own search for a
 * repository at a mount point, but `git add -A` of a repository above the
 * mount point takes the files on the mounted disk. With the key, the search
 * goes on, so the walk of `secret --write-env` reaches that repository.
 */
export function runGit(
  io: Pick<Io, "run">,
  cwd: string,
  args: readonly string[],
): Promise<RunResult> {
  return io.run("git", [...GIT_SAFE, ...args], {
    cwd,
    env: { LC_ALL: "C", GIT_DISCOVERY_ACROSS_FILESYSTEM: "1" },
    unsetEnv: GIT_UNSET_ENV,
  });
}

/** True for the answer of git in a folder that no work tree holds: exit 128 and "not a git repository". */
export const noRepository = (r: RunResult) =>
  r.status === 128 && r.stderr.includes("not a git repository");

/** The first line of the stderr of a git run, or its exit code. */
export const firstLine = (r: { status: number; stderr: string }) =>
  r.stderr.split("\n").find((l) => l.trim() !== "") ?? `exit ${r.status}`;
