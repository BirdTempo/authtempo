import type { Io, RunResult } from "./io.js";

/**
 * The keys of the env that point git at another repository, another index,
 * or another config (fix round 2 of Task 5, R2-M4). A git hook sets
 * GIT_DIR and GIT_INDEX_FILE, and a dotfiles shell sets GIT_DIR and
 * GIT_WORK_TREE. With them, the proof of `secret --write-env` reads another
 * repository than the folder of the file, and `init` reads another work
 * tree. A key that ends in * is a prefix: each GIT_CONFIG* key, so also
 * GIT_CONFIG_GLOBAL, GIT_CONFIG_COUNT, and GIT_CONFIG_PARAMETERS.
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
  "GIT_CONFIG*",
];

/**
 * The config of each git call: no fsmonitor command (R2-M5). A repository
 * config can name a command in core.fsmonitor, and ls-files and check-ignore
 * run it (read 2026-12-13 with git 2.54.0: 6 runs in one proof). Hooks run
 * for no subcommand that `init` and `secret` call (rev-parse, ls-files,
 * check-ignore), so core.hooksPath needs no key.
 */
const GIT_SAFE: readonly string[] = ["-c", "core.fsmonitor=false"];

/**
 * One git call with the C locale, no git key of the caller's env, and no
 * fsmonitor command. A missing git rejects with the code ENOENT.
 */
export function runGit(
  io: Pick<Io, "run">,
  cwd: string,
  args: readonly string[],
): Promise<RunResult> {
  return io.run("git", [...GIT_SAFE, ...args], {
    cwd,
    env: { LC_ALL: "C" },
    unsetEnv: GIT_UNSET_ENV,
  });
}

/** True for the answer of git in a folder that no work tree holds: exit 128 and "not a git repository". */
export const noRepository = (r: RunResult) =>
  r.status === 128 && r.stderr.includes("not a git repository");

/** The first line of the stderr of a git run, or its exit code. */
export const firstLine = (r: { status: number; stderr: string }) =>
  r.stderr.split("\n").find((l) => l.trim() !== "") ?? `exit ${r.status}`;
