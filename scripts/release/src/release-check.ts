import { spawn } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { availableParallelism, loadavg, uptime } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { OSV_BATCH_URL } from "./check-osv.ts";
import { commitOf } from "./lib/git.ts";
import { WITH_POSTGRES } from "./lib/release-copy.ts";
import { releasedNames } from "./lib/released.ts";
import type { Report } from "./lib/report.ts";
import { type ProofTest, UNPUBLISHED_CODE } from "./lib/unpublished.ts";
import { readWorkspace } from "./lib/workspace.ts";

// The release check of spec 33 item 12 (plan 12j Task 14). A release that
// cannot prove its evidence does not ship. It runs four steps in order and
// stops at the first step that fails: the evidence run, the conformance
// counts, the release checks, and the dry run. Each step reads the summary
// lines that its commands print, never an exit code alone.

/** The output of one child process. */
export interface RunResult {
  status: number;
  stdout: string;
  stderr: string;
}

/**
 * The seam of each child process. `echo` copies the output to the output of
 * this process as it comes, so a person sees the evidence run. The test replaces it.
 */
export type Exec = (
  cmd: string,
  args: readonly string[],
  cwd: string,
  echo: boolean,
  /** Variables to add to the env of this process for the child. */
  env?: Readonly<Record<string, string>>,
) => Promise<RunResult>;

/** The oldest and the newest modification time (mtime) of the files under a folder, or null when it has none. */
export type Stat = (dir: string) => { files: number; oldest: number; newest: number } | null;

/** The steps of spec 33 item 12, in order. */
export const STEPS = ["evidence run", "conformance counts", "release checks", "dry run"] as const;
export type Step = (typeof STEPS)[number];

/**
 * The evidence run of spec 33 item 12.1, with the cache off. It runs through
 * the test servers of the checkout, as `pnpm test` does: without their
 * variables, each test that needs a server stops. --continue lets each task
 * report, so the log names each failure and not only the first one.
 * --log-prefix=task keeps the "<package>:<task>: " prefix of each line, which
 * taskBlocks reads. Turbo 2.11.7 drops the prefix when GITHUB_ACTIONS=true,
 * and GitHub Actions always sets it (review of plan 12j Task 14, Major 2,
 * measured 2026-10-30). Without the flag, every run in CI fails closed.
 */
export const EVIDENCE_RUN = [
  "node",
  "scripts/test-servers.mjs",
  "run",
  "--",
  "pnpm",
  "turbo",
  "run",
  "test",
  "typecheck",
  "typecheck:configs",
  "--force",
  "--continue",
  "--log-prefix=task",
] as const;

/**
 * The count of workers that vitest 5.0.3 starts in one run (not watch) with no
 * `maxWorkers` of its own: `Math.max(numCpus - 1, 1)`, in `resolveMaxWorkers` of
 * node_modules/vitest/dist/chunks/index.DpLw24bj.js, line 11853 (read 2026-12-13).
 */
export const vitestDefaultWorkers = (cpus: number): number => Math.max(cpus - 1, 1);

/** The CPUs of the GitHub runner of ci.yml and release.yml: ubuntu-24.04 of a public repository. */
export const RUNNER_CPUS = 4;

/**
 * The cap on the vitest workers of each task of the evidence run (ruling R1 of
 * the 0.11.0 release, 2026-12-13). Turbo runs 10 tasks at once by default
 * (turbo 2.11.7, docs/reference/run.mdx), and each vitest task starts
 * `cpus - 1` workers. On the Apple M5 Max of the owner (18 CPUs) that is up to
 * 170 workers. Under that load the median core test of `release:check` took
 * 3.5 times as long as in a run of core alone. The ask loop rows of
 * agent-a3-adversarial.test.ts (about 300 ms alone) hit the limit of 5000 ms in
 * both runs of 0.11.0 (5005, 5015, and 5000 ms). Under a load generator they
 * reached 4575 ms at a load of 242, and foreign-jwk.test.ts timed out at 5004
 * ms. The work of each ask is constant, so the fault was the load, not a test.
 * The cap is the count of vitest on the runner (3 on 4 CPUs), and at most
 * 2 workers for each 10 CPUs above that: 3 on 18 CPUs, so 10 tasks start at most
 * 30 workers. It is never above the count of vitest on the host, so the cap
 * never adds workers. See .superpowers/sdd/2026-12-13-release-0.11.0/ask-loop-report.md.
 */
export const evidenceWorkers = (cpus: number): number =>
  Math.min(
    Math.max(vitestDefaultWorkers(RUNNER_CPUS), Math.floor((2 * cpus) / 10)),
    vitestDefaultWorkers(cpus),
  );

/**
 * The env of the evidence run: `VITEST_MAX_WORKERS` only when the cap is below
 * the count of vitest on the host. vitest 5.0.3 reads it in `resolveConfig`
 * (node_modules/vitest/dist/chunks/index.DpLw24bj.js, line 14592) and it
 * replaces the `maxWorkers` of a config. So on the runner the env stays as it
 * was, and adapter-mysql keeps its own `maxWorkers` of 4 there. turbo.json
 * lists the variable in `globalPassThroughEnv`; turbo's strict env mode drops
 * each variable that it does not list.
 */
export function evidenceEnv(cpus: number): Record<string, string> | undefined {
  const workers = evidenceWorkers(cpus);
  return workers < vitestDefaultWorkers(cpus) ? { VITEST_MAX_WORKERS: String(workers) } : undefined;
}

/**
 * The release checks of scripts/release that run alone, in the order of spec
 * 33 item 12.3. `base` takes the ref of --base. check-pack, check-tag,
 * prepare, and publish need tarballs, a tag, or a release copy, so the dry run
 * and release.yml run them.
 */
export const CHECKS: readonly { name: string; base?: true }[] = [
  { name: "check-packages" },
  { name: "check-changesets", base: true },
  { name: "check-records", base: true },
  { name: "check-deprecations" },
  { name: "check-dependencies" },
  { name: "check-workflows" },
  { name: "check-support" },
  { name: "check-guides" },
  { name: "check-osv" },
];

/**
 * Each check of src/ that release-check does not run, with its reason. A test
 * holds CHECKS and this list to the check-*.ts files of src/, so a new check
 * runs here or names its reason (review Minor 4 of plan 12j Task 14).
 */
export const CHECK_EXEMPT: Readonly<Record<string, string>> = {
  "check-pack":
    "it reads tarballs: the dry run of step 4 runs it on the copy, and release.yml on the release copy",
  "check-tag": "it reads the pushed tag: the job check of release.yml runs it first",
};

/** The check of the site that the site run prints (spec 33 item 12.3). */
export const SITE_CHECK = "check-security-policy";

/** The vitest reporter of the conformance counts (plan 12g, ruling 7). */
const REPORTER = "conformance-count-reporter";

/** The proof tests of UNPUBLISHED_CODE, each once (review Low 1 of plan 12j Task 14). */
export function proofTests(code = UNPUBLISHED_CODE): ProofTest[] {
  const seen = new Map<string, ProofTest>();
  for (const c of code) seen.set(`${c.proof.file}\n${c.proof.title}`, c.proof);
  return [...seen.values()];
}

/**
 * The command of one proof test: vitest in the folder of its package, with
 * only the test of its title, through the test servers of the checkout.
 * The title is a regex for vitest, so each special character is escaped.
 */
export function proofRun(proof: ProofTest): string[] {
  const [top = "", pkg = "", ...rest] = proof.file.split("/");
  const pattern = proof.title.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return [
    "node",
    "scripts/test-servers.mjs",
    "run",
    "--",
    "pnpm",
    "--dir",
    `${top}/${pkg}`,
    "exec",
    "vitest",
    "run",
    rest.join("/"),
    "-t",
    pattern,
  ];
}

/** Removes the colour codes of a terminal, which Turbo and vitest can write into a log. */
export function stripColours(text: string): string {
  // biome-ignore lint/suspicious/noControlCharactersInRegex: the escape character starts each code.
  return text.replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, "");
}

/** One line of a task: `<package>:<task>: <text>`. A task name can hold a colon. */
const TASK_LINE = /^(\/\/|@[\w.-]+\/[\w.-]+|[\w.-]+):([\w:-]+): ?(.*)$/;

/**
 * The tasks of the `::group::<package>:<task>` lines of a log that have no
 * prefixed line. Under GITHUB_ACTIONS=true, Turbo 2.11.7 writes such a group
 * line before the output of each task, and it drops the prefix unless it runs
 * with --log-prefix=task. A task always prints a prefixed line, such as its
 * cache line, so a group with none is a log of the wrong form.
 */
export function unprefixedGroups(text: string): string[] {
  const blocks = taskBlocks(text);
  return [...stripColours(text).matchAll(/^::group::(\S+)\s*$/gm)]
    .map((m) => m[1] ?? "")
    .filter((key) => !blocks.has(key));
}

/** Each line of each task block, by `<package>:<task>`. */
export function taskBlocks(text: string): Map<string, string[]> {
  const blocks = new Map<string, string[]>();
  for (const raw of stripColours(text).split(/\r?\n/)) {
    const m = TASK_LINE.exec(raw);
    if (m === null) continue;
    const key = `${m[1]}:${m[2]}`;
    const lines = blocks.get(key) ?? [];
    lines.push(m[3] ?? "");
    blocks.set(key, lines);
  }
  return blocks;
}

/** The counts of one vitest summary line, such as `Tests  1 failed | 385 passed (386)`. */
function vitestCounts(text: string): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const part of text.replace(/\(\d+\)\s*$/, "").split("|")) {
    const m = /^\s*(\d+)\s+(.+?)\s*$/.exec(part);
    if (m?.[1] !== undefined && m[2] !== undefined) counts[m[2]] = Number(m[1]);
  }
  return counts;
}

/** A summary line of a check or a proof: `<name>: PASS|FAIL ...`. */
const CHECK_LINE = /^([\w@/.-]+): (PASS|FAIL)\b(.*)$/;

/**
 * Reads the log of the evidence run. The Turbo summary must read 0 cached
 * and each task successful. Each package with a test script has its
 * `<package>:test` block, and the block has a summary line with no failure: a
 * vitest summary, or a `<name>: PASS` line. Each failure count comes from a
 * summary line, never from a count of failure lines. `withTest` comes from the
 * workspace, never from a fixed list.
 */
export function readTurboRun(
  text: string,
  withTest: readonly string[],
  more: { withTypecheck?: readonly string[]; configs?: boolean } = {},
): Report {
  const failures: string[] = [];
  const notes: string[] = [];
  const clean = stripColours(text);
  const blocks = taskBlocks(clean);

  const bare = unprefixedGroups(clean);
  if (bare.length > 0)
    failures.push(
      `the log has ${bare.length} ::group:: tasks with no "<package>:<task>: " prefix, such as ${bare[0]}; Turbo drops the prefix under GITHUB_ACTIONS=true unless it runs with --log-prefix=task`,
    );

  // The Turbo summary, read only from a line that starts with its form
  // (review Minor 2). Each line of a task starts with its prefix, so a line
  // of the same form inside a task block never counts. The first match of
  // the whole log could be such a line, and it would hide the real summary.
  const lines = clean.split(/\r?\n/);
  const summaryOf = (form: RegExp, label: string) => {
    const found = lines.flatMap((l) => {
      const m = form.exec(l);
      return m === null ? [] : [m];
    });
    if (found.length > 1)
      failures.push(`the log has ${found.length} Turbo summary lines of ${label}, not 1`);
    return found[0] ?? null;
  };
  const tasks = summaryOf(/^\s*Tasks:\s+(\d+) successful, (\d+) total/, "Tasks:");
  const cached = summaryOf(/^\s*Cached:\s+(\d+) cached, (\d+) total/, "Cached:");
  const successful = Number(tasks?.[1] ?? 0);
  const total = Number(tasks?.[2] ?? 0);
  const cachedCount = Number(cached?.[1] ?? 0);
  if (tasks === null)
    failures.push("the log has no Turbo summary line (Tasks: <n> successful, <n> total)");
  else if (successful !== total)
    failures.push(`Turbo ran ${successful} of ${total} tasks successfully`);
  if (cached === null)
    failures.push("the log has no Turbo cache line (Cached: <n> cached, <n> total)");
  else if (cachedCount > 0)
    failures.push(`the run has ${cachedCount} cached tasks; a cached task is not evidence`);
  for (const m of clean.matchAll(/^\s*Failed:\s+(.+?)\s*$/gm))
    failures.push(`Turbo failed: ${m[1]}`);
  for (const m of clean.matchAll(/^(\S+#[\w:-]+): +ERROR\b\s*(.*?)\s*$/gm))
    failures.push(`${m[1]}: ERROR ${m[2]}`);

  let reported = 0;
  let files = 0;
  let tests = 0;
  let skipped = 0;
  for (const name of withTest) {
    const block = blocks.get(`${name}:test`);
    if (block === undefined) {
      failures.push(`${name} has a test script and no ${name}:test block; it did not report`);
      continue;
    }
    const summaries: string[] = [];
    let checks = 0;
    let bad = false;
    for (const line of block) {
      const vitest = /^\s*(Test Files|Tests|Errors)\s{2,}(.+)$/.exec(line);
      if (vitest?.[1] !== undefined && vitest[2] !== undefined) {
        const kind = vitest[1];
        const counts = vitestCounts(vitest[2]);
        const failed =
          (counts.failed ?? 0) +
          (kind === "Errors" ? (counts.error ?? 0) + (counts.errors ?? 0) : 0);
        summaries.push(`${kind} ${vitest[2].trim()}`);
        if (kind === "Test Files") files += counts.passed ?? 0;
        if (kind === "Tests") {
          tests += counts.passed ?? 0;
          skipped += (counts.skipped ?? 0) + (counts.todo ?? 0);
        }
        if (failed > 0) {
          failures.push(`${name}:test: ${kind} ${vitest[2].trim()}`);
          bad = true;
        } else if (kind === "Tests" && (counts.passed ?? 0) === 0) {
          // A vitest run that passed no test gives no evidence, also when each test skipped (review Minor 1).
          failures.push(`${name}:test: read 0 passed tests: Tests ${vitest[2].trim()}`);
          bad = true;
        }
        continue;
      }
      const check = CHECK_LINE.exec(line.trim());
      if (check?.[1] === undefined) continue;
      checks++;
      const count = /\bfailures=(\d+)\b/.exec(check[3] ?? "");
      if (check[2] === "FAIL" || Number(count?.[1] ?? 0) > 0) {
        failures.push(`${name}:test: ${line.trim()}`);
        bad = true;
      }
    }
    if (summaries.length === 0 && checks === 0) {
      failures.push(`${name}:test printed no summary line`);
      continue;
    }
    if (!bad) reported++;
    // One note for each package: its vitest summaries and the count of its check lines.
    if (checks > 0) summaries.push(`${checks} check lines`);
    notes.push(`${name}: ${summaries.join("; ")}`);
  }

  for (const name of more.withTypecheck ?? [])
    if (!blocks.has(`${name}:typecheck`))
      failures.push(
        `${name} has a typecheck script and no ${name}:typecheck block; it did not report`,
      );
  if (more.configs === true) {
    const line = (blocks.get("//:typecheck:configs") ?? [])
      .map((l) => /typecheck:configs checked (\d+) vitest config files \(minimum (\d+)\)/.exec(l))
      .find((m) => m !== null);
    if (line?.[1] === undefined) failures.push("//:typecheck:configs printed no count line");
    else
      notes.push(`typecheck:configs checked ${line[1]} vitest config files (minimum ${line[2]})`);
  }
  if (skipped > 0) notes.push(`${skipped} tests skipped or todo, by the vitest summary lines`);

  return {
    name: "evidence run",
    counts: {
      tasks: successful,
      total,
      cached: cachedCount,
      packages: reported,
      withTest: withTest.length,
      files,
      tests,
    },
    failures,
    notes,
  };
}

/**
 * Reads the conformance counts of the evidence run (spec 33 item 12.2). Each
 * run of the reporter prints `conformance: <suite> tests=<n> passed=<n>`. A
 * suite with a test that did not pass fails, and so does a line of the
 * reporter that names a missing run. Each package in `reporters` runs the
 * reporter, and it reports at least one suite, or it fails.
 */
export function readConformance(text: string, reporters: readonly string[]): Report {
  const failures: string[] = [];
  const notes: string[] = [];
  let suites = 0;
  let packages = 0;
  const blocks = taskBlocks(text);
  for (const [key, lines] of blocks) {
    if (!key.endsWith(":test")) continue;
    const name = key.slice(0, -":test".length);
    let found = 0;
    for (const line of lines) {
      const m = /^conformance: (.+) tests=(\d+) passed=(\d+)\s*$/.exec(line.trim());
      if (m !== null) {
        found++;
        const [count, passed] = [Number(m[2]), Number(m[3])];
        if (count === 0 || passed < count)
          failures.push(`${name}: the suite ${m[1]} passed ${passed} of ${count} tests`);
        continue;
      }
      if (
        /^conformance: .*(is missing|has no passed test|passed \d+ of \d+ tests|a filtered run)/.test(
          line.trim(),
        )
      )
        failures.push(`${name}: ${line.trim()}`);
    }
    suites += found;
    if (found > 0) {
      packages++;
      notes.push(`${name}: ${found} conformance suites`);
    }
  }
  for (const name of reporters) {
    const lines = blocks.get(`${name}:test`) ?? [];
    if (!lines.some((l) => /^conformance: .+ tests=\d+ passed=\d+\s*$/.test(l.trim())))
      failures.push(`${name} runs the conformance reporter and reported no suite`);
  }
  if (suites === 0) failures.push("read 0 conformance suites");
  return {
    name: "conformance counts",
    counts: { suites, packages, reporters: reporters.length },
    failures,
    notes,
  };
}

/**
 * The build is newer than the change (spec 33 item 12.1): for each released
 * package, the oldest file of dist is newer than the newest file of src. A
 * build empties dist first, so each dist file comes from the last build.
 */
export function buildFailures(
  packages: readonly { name: string; dir: string }[],
  stat: Stat,
): string[] {
  const failures: string[] = [];
  for (const p of packages) {
    const dist = stat(join(p.dir, "dist"));
    const src = stat(join(p.dir, "src"));
    if (dist === null) failures.push(`${p.name}: no file in dist; the build did not run`);
    else if (src !== null && dist.oldest < src.newest)
      failures.push(
        `${p.name}: dist (oldest ${new Date(dist.oldest).toISOString()}) is older than src (newest ${new Date(src.newest).toISOString()}); the build is older than the change`,
      );
  }
  return failures;
}

/** The modification times (mtime) of the files under `dir`, without node_modules. */
export const fileStat: Stat = (dir) => {
  if (!existsSync(dir)) return null;
  let files = 0;
  let oldest = Number.POSITIVE_INFINITY;
  let newest = 0;
  const walk = (d: string) => {
    for (const entry of readdirSync(d, { withFileTypes: true })) {
      const path = join(d, entry.name);
      if (entry.isDirectory()) {
        if (entry.name !== "node_modules") walk(path);
      } else if (entry.isFile()) {
        const t = statSync(path).mtimeMs;
        files++;
        oldest = Math.min(oldest, t);
        newest = Math.max(newest, t);
      }
    }
  };
  walk(dir);
  return files === 0 ? null : { files, oldest, newest };
};

/** The summary line of a check in `stdout`, and the failure lines after it. */
function checkReport(name: string, stdout: string): { summary: string; failures: string[] } | null {
  const lines = stripColours(stdout).split(/\r?\n/);
  const at = lines.findIndex(
    (l) => l.startsWith(`${name}: PASS `) || l.startsWith(`${name}: FAIL `),
  );
  if (at < 0) return null;
  const failures = lines
    .slice(at + 1)
    .filter((l) => l.startsWith("  ") && !l.trim().startsWith("note:"))
    .map((l) => l.trim());
  return { summary: lines[at] ?? "", failures };
}

export interface ReleaseCheckOptions {
  /** The checkout. */
  root: string;
  exec?: Exec;
  stat?: Stat;
  /** The load averages of 1, 5, and 15 minutes. */
  load?: () => number[];
  /** The time since the machine started, in seconds. */
  uptime?: () => number;
  /** The CPU count of the host. The default is os.availableParallelism. */
  cpus?: () => number;
  /** False with --no-osv: check-osv prints as not run. */
  osv?: boolean;
  /** False with --no-dry-run: the dry run prints as not run. */
  dryRun?: boolean;
  /**
   * False with --no-scaffolds: the dry run skips the install, the typecheck,
   * and the start of each scaffold, and both summary lines say
   * scaffold-part=skipped. Only the tag step of release.yml gives it, and
   * check-workflows holds it there: the step "Dry run the tarballs" of the
   * same job runs the whole part (ruling T2 of fix round 1 of Task 6).
   */
  scaffolds?: boolean;
  /** The ref of check-changesets and check-records: --base, or defaultBase on the command line, or main. */
  base?: string;
  /** The env that the OSV rule reads. The default is process.env. */
  env?: NodeJS.ProcessEnv;
  log?: (line: string) => void;
}

export interface ReleaseCheckReport extends Report {
  /** The first step that failed, or null. */
  stopped: Step | null;
  /** not-run with --no-dry-run, or after an earlier step failed. */
  dryRun: "PASS" | "FAIL" | "not-run";
  /** False with --no-scaffolds. */
  scaffolds: boolean;
  /** The 1-minute load average at the start. */
  load: number;
  /** The cap on the vitest workers of each task of the evidence run (evidenceWorkers). */
  workers: number;
}

/**
 * The summary line: `release-check: PASS tasks=<n> of <n> cached=0 packages=<p> of <p> checks=<c> of <c> dry-run=PASS load=<l> workers=<w> failures=0`.
 * With --no-scaffolds, `scaffold-part=skipped` follows the dry-run field. The
 * load and the workers are the conditions of the evidence.
 */
export function releaseCheckLine(r: ReleaseCheckReport): string {
  const c = r.counts;
  const verdict = r.failures.length === 0 ? "PASS" : "FAIL";
  const skip = r.scaffolds ? "" : " scaffold-part=skipped";
  return `release-check: ${verdict} tasks=${c.tasks ?? 0} of ${c.total ?? 0} cached=${c.cached ?? 0} packages=${c.packages ?? 0} of ${c.withTest ?? 0} checks=${c.checks ?? 0} of ${c.checksTotal ?? 0} dry-run=${r.dryRun}${skip} load=${r.load.toFixed(2)} workers=${r.workers} failures=${r.failures.length}`;
}

const formatLoad = (l: number[]) => l.map((v) => v.toFixed(2)).join(" ");

/** Each child process through node:child_process, with the env of this process. */
export const spawnExec: Exec = (cmd, args, cwd, echo, env) =>
  new Promise((resolve) => {
    const child = spawn(cmd, [...args], {
      cwd,
      stdio: ["ignore", "pipe", "pipe"],
      ...(env === undefined ? {} : { env: { ...process.env, ...env } }),
    });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (d: string) => {
      stdout += d;
      if (echo) process.stdout.write(d);
    });
    child.stderr.on("data", (d: string) => {
      stderr += d;
      if (echo) process.stderr.write(d);
    });
    child.on("error", (error) =>
      resolve({ status: 127, stdout, stderr: `${stderr}${String(error)}` }),
    );
    child.on("close", (code) => resolve({ status: code ?? 1, stdout, stderr }));
  });

/** The packages of the workspace that run the conformance reporter in a vitest config of their folder. */
export function reporterPackages(root: string): string[] {
  return readWorkspace(root)
    .filter((p) =>
      readdirSync(join(root, p.dir))
        .filter((f) => /^vitest(\.[\w-]+)?\.config\.[cm]?[jt]s$/.test(f))
        .some((f) => readFileSync(join(root, p.dir, f), "utf8").includes(REPORTER)),
    )
    .map((p) => p.name)
    .sort();
}

/**
 * The release check of spec 33 item 12. It runs the steps in order and stops
 * at the first step that fails. A step after it, and a check that --no-osv or
 * --no-dry-run skips, prints as not run, never as passed.
 */
export async function releaseCheck(options: ReleaseCheckOptions): Promise<ReleaseCheckReport> {
  const root = options.root;
  const exec = options.exec ?? spawnExec;
  const stat = options.stat ?? fileStat;
  const log = options.log ?? (() => {});
  const env = options.env ?? process.env;
  const start = (options.load ?? loadavg)();
  const cpus = (options.cpus ?? availableParallelism)();
  const failures: string[] = [];
  const notes: string[] = [];
  const counts: Record<string, number> = {
    tasks: 0,
    total: 0,
    cached: 0,
    packages: 0,
    withTest: 0,
    checks: 0,
    checksTotal: CHECKS.length + 1 + proofTests().length,
  };
  const report: ReleaseCheckReport = {
    name: "release-check",
    counts,
    failures,
    notes,
    stopped: null,
    dryRun: "not-run",
    scaffolds: options.scaffolds !== false,
    load: start[0] ?? 0,
    workers: evidenceWorkers(cpus),
  };
  const seconds = (options.uptime ?? uptime)();
  notes.push(
    `uptime ${Math.floor(seconds / 86_400)} days ${Math.floor((seconds % 86_400) / 3600)} hours, load ${formatLoad(start)} at the start`,
  );
  const finish = () => {
    notes.push(`load ${formatLoad((options.load ?? loadavg)())} at the end`);
    return report;
  };
  const stop = (step: Step) => {
    report.stopped = step;
    for (const later of STEPS.slice(STEPS.indexOf(step) + 1))
      notes.push(`not run: ${later}, after the failed ${step}`);
    return finish();
  };

  const workspace = readWorkspace(root);
  // The packages of each script come from the workspace, never from a fixed list.
  const withScript = (key: string) =>
    workspace
      .filter(
        (p) =>
          typeof (p.manifest.scripts as Record<string, unknown> | undefined)?.[key] === "string",
      )
      .map((p) => p.name)
      .sort();
  const withTest = withScript("test");
  const withTypecheck = withScript("typecheck");
  const released = new Set(releasedNames(root));

  // 1. The evidence run.
  const evidenceVars = evidenceEnv(cpus);
  const prefix = Object.entries(evidenceVars ?? {}).map(([k, v]) => `${k}=${v} `);
  log(`release-check: ${prefix.join("")}${EVIDENCE_RUN.join(" ")}`);
  notes.push(
    `cpus ${cpus}; vitest workers of each task ${report.workers}${evidenceVars === undefined ? " (the vitest count of the host, no VITEST_MAX_WORKERS)" : " (VITEST_MAX_WORKERS)"}`,
  );
  const [cmd = "", ...args] = EVIDENCE_RUN;
  const evidence = await exec(cmd, args, root, true, evidenceVars);
  const evidenceLog = `${evidence.stdout}\n${evidence.stderr}`;
  const run = readTurboRun(evidenceLog, withTest, {
    withTypecheck,
    configs: true,
  });
  for (const key of ["tasks", "total", "cached", "packages", "withTest"])
    counts[key] = run.counts[key] ?? 0;
  notes.push(...run.notes);
  failures.push(...run.failures);
  if (evidence.status !== 0 && run.failures.length === 0)
    failures.push(`the evidence run exited ${evidence.status}, and its log names no failure`);
  failures.push(
    ...buildFailures(
      workspace
        .filter((p) => released.has(p.name))
        .map((p) => ({ name: p.name, dir: join(root, p.dir) })),
      stat,
    ),
  );
  if (failures.length > 0) return stop("evidence run");

  // 2. The conformance counts, from the same log.
  const conformance = readConformance(evidenceLog, reporterPackages(root));
  notes.push(
    `conformance: suites=${conformance.counts.suites} packages=${conformance.counts.packages} reporters=${conformance.counts.reporters}`,
  );
  failures.push(...conformance.failures);
  if (failures.length > 0) return stop("conformance counts");

  // 3. The release checks, each alone, and the site check from the site run.
  const base = options.base ?? "main";
  notes.push(`base ${base}`);
  const osvUrl = env.OSV_URL;
  for (const check of CHECKS) {
    if (check.name === "check-osv") {
      if (options.osv === false) {
        notes.push("not run: check-osv (--no-osv)");
        continue;
      }
      // A server that answers an empty result for each package would make check-osv pass on nothing.
      if (osvUrl !== undefined && osvUrl !== OSV_BATCH_URL) {
        failures.push(`check-osv: OSV_URL is ${osvUrl}; release-check reads only ${OSV_BATCH_URL}`);
        continue;
      }
    }
    log(`release-check: ${check.name}`);
    const path = `scripts/release/src/${check.name}.ts`;
    const r = await exec("node", check.base === true ? [path, base] : [path], root, false);
    const read = checkReport(check.name, r.stdout);
    if (read === null) {
      failures.push(`${check.name} exited ${r.status} and printed no summary line`);
      continue;
    }
    notes.push(read.summary);
    if (
      r.status !== 0 ||
      !read.summary.startsWith(`${check.name}: PASS `) ||
      !/ failures=0$/.test(read.summary)
    ) {
      failures.push(`${check.name} exited ${r.status}: ${read.summary}`);
      for (const line of read.failures) failures.push(`${check.name}: ${line}`);
      continue;
    }
    counts.checks = (counts.checks ?? 0) + 1;
  }
  // Each proof test of UNPUBLISHED_CODE runs by its title and passes one
  // test. A proof that is gone, renamed, or skipped reads no passed test.
  for (const proof of proofTests()) {
    const [cmd = "", ...args] = proofRun(proof);
    log(`release-check: proof ${proof.file}: ${proof.title}`);
    const r = await exec(cmd, args, root, false);
    const lines = stripColours(`${r.stdout}\n${r.stderr}`)
      .split(/\r?\n/)
      .flatMap((l) => {
        const m = /^\s*Tests\s{2,}(.+)$/.exec(l);
        return m?.[1] === undefined ? [] : [m[1].trim()];
      });
    const at = `the proof "${proof.title}" of ${proof.file}`;
    const [line] = lines;
    if (lines.length !== 1 || line === undefined) {
      failures.push(
        `${at} exited ${r.status} and printed ${lines.length} vitest Tests lines, not 1`,
      );
      continue;
    }
    const counts = vitestCounts(line);
    if (r.status !== 0 || (counts.failed ?? 0) > 0 || counts.passed !== 1) {
      failures.push(`${at} exited ${r.status}: Tests ${line}; it must pass 1 test`);
      continue;
    }
    notes.push(`proof ${proof.file}: Tests ${line}`);
    report.counts.checks = (report.counts.checks ?? 0) + 1;
  }
  const site = [...taskBlocks(evidenceLog)]
    .filter(([key]) => key.endsWith(":test"))
    .flatMap(([, lines]) =>
      lines.filter((l) => l.trim().startsWith(`${SITE_CHECK}: `)).map((l) => l.trim()),
    );
  if (site.length !== 1)
    failures.push(`the site run printed ${site.length} ${SITE_CHECK} lines, not 1`);
  else if (!site[0]?.startsWith(`${SITE_CHECK}: PASS `) || !/ failures=0$/.test(site[0]))
    failures.push(`the site run: ${site[0]}`);
  else {
    notes.push(site[0]);
    counts.checks = (counts.checks ?? 0) + 1;
  }
  if (failures.length > 0) return stop("release checks");

  // 4. The dry run, with its SHA-256 line of each tarball.
  if (options.dryRun === false) {
    notes.push("not run: dry run (--no-dry-run)");
    return finish();
  }
  log("release-check: dry run");
  // The smoke of the dry run starts the Postgres stacks on the Postgres of the run.
  const [pgCmd = "", ...pgArgs] = WITH_POSTGRES;
  const skip = options.scaffolds === false;
  const dry = await exec(
    pgCmd,
    [...pgArgs, "node", "scripts/release/src/dry-run.ts", ...(skip ? ["--no-scaffolds"] : [])],
    root,
    false,
  );
  const lines = stripColours(dry.stdout).split(/\r?\n/);
  const summary = lines.find((l) => l.startsWith("release-dry-run: "));
  const shas = lines.filter((l) => /^\S+@\S+ [0-9a-f]{64} files=\d+$/.test(l));
  const m =
    summary === undefined
      ? null
      : /^release-dry-run: PASS packages=(\d+) of (\d+) .* failures=0$/.exec(summary);
  if (summary === undefined)
    failures.push(`the dry run exited ${dry.status} and printed no summary line`);
  else if (dry.status !== 0 || m === null || m[1] !== m[2]) {
    failures.push(`the dry run exited ${dry.status}: ${summary}`);
    for (const l of lines.slice(lines.indexOf(summary) + 1))
      if (l.startsWith("  ") && !l.trim().startsWith("note:"))
        failures.push(`dry run: ${l.trim()}`);
  } else {
    // Each released name has one SHA-256 line, and no other name has one (review Low 2).
    const named = shas.map((l) => /^(\S+)@[^@\s]+ /.exec(l)?.[1] ?? "");
    for (const name of [...released].sort()) {
      const n = named.filter((x) => x === name).length;
      if (n !== 1) failures.push(`the dry run printed ${n} SHA-256 lines for ${name}, not 1`);
    }
    for (const name of [...new Set(named)].sort())
      if (!released.has(name))
        failures.push(`the dry run printed a SHA-256 line for ${name}, which is not released`);
    if (Number(m[2]) !== released.size)
      failures.push(`the dry run counts ${m[2]} packages for ${released.size} released packages`);
    // The line of the dry run names a skip of the scaffold part. It agrees with the flag.
    const said = / scaffold-part=skipped /.test(summary);
    if (skip && !said)
      failures.push(
        "the dry run line does not say scaffold-part=skipped, and release-check gave --no-scaffolds",
      );
    if (!skip && said)
      failures.push(
        "the dry run line says scaffold-part=skipped, and release-check gave no --no-scaffolds",
      );
  }
  notes.push(...shas, ...(summary === undefined ? [] : [summary]));
  notes.push(
    ...lines
      .filter((l) => l.trim().startsWith("note: rewrite-unpublished:"))
      .map((l) => `dry run ${l.trim()}`),
  );
  report.dryRun = failures.length === 0 ? "PASS" : "FAIL";
  if (failures.length > 0) return stop("dry run");
  return finish();
}

/**
 * The ref of --base when the command line gives none: `origin/main` when the
 * checkout has it, else `main`. A local `main` that nobody pulled lags the
 * remote. On 2026-12-13 such a `main` was at an old release, and
 * check-changesets read the changes of old releases (changed=174). A fetch
 * moves `origin/main`, and a fork or a copy with no remote keeps `main`.
 */
export const defaultBase = (hasRef: (ref: string) => boolean): string =>
  hasRef("refs/remotes/origin/main") ? "origin/main" : "main";

/** The options of the command line: --no-osv, --no-dry-run, --no-scaffolds, and --base <ref>. */
export function parseArgs(argv: readonly string[]): {
  osv: boolean;
  dryRun: boolean;
  scaffolds: boolean;
  base: string | undefined;
} {
  const out: { osv: boolean; dryRun: boolean; scaffolds: boolean; base: string | undefined } = {
    osv: true,
    dryRun: true,
    scaffolds: true,
    base: undefined,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--no-osv") out.osv = false;
    else if (a === "--no-dry-run") out.dryRun = false;
    else if (a === "--no-scaffolds") out.scaffolds = false;
    else if (a === "--base" && argv[i + 1] !== undefined && !argv[i + 1]?.startsWith("--"))
      out.base = argv[++i] ?? out.base;
    else
      throw new Error(
        `release-check: unknown argument ${a}; give --no-osv, --no-dry-run, --no-scaffolds, or --base <ref>`,
      );
  }
  return out;
}

if (import.meta.main) {
  let args: ReturnType<typeof parseArgs>;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (error) {
    console.error((error as Error).message);
    process.exit(2);
  }
  const root = fileURLToPath(new URL("../../../", import.meta.url));
  const report = await releaseCheck({
    root,
    ...args,
    base: args.base ?? defaultBase((ref) => commitOf(root, ref) !== null),
    log: (line) => console.error(line),
  });
  console.log(releaseCheckLine(report));
  for (const failure of report.failures) console.log(`  ${failure}`);
  for (const note of report.notes) console.log(`  note: ${note}`);
  process.exit(report.failures.length > 0 ? 1 : 0);
}
