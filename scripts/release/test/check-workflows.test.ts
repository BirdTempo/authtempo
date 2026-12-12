import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { CI_BASE, checkWorkflows, entry, readYaml } from "../src/check-workflows.ts";
import { NODE_FLOOR, NPM_FLOOR, PACKAGE_NODES, TRANSPORT_NODES } from "../src/lib/release-facts.ts";
import { summaryLine } from "../src/lib/report.ts";

// Each case reads the real workflow files and changes one part, so a copy of
// the files cannot drift from them.
const root = fileURLToPath(new URL("../../../", import.meta.url));
const real = (name: string) => readFileSync(`${root}.github/workflows/${name}`, "utf8");
const CI = real("ci.yml");
const RELEASE = real("release.yml");
const FACTS = real("facts-age.yml");
/** The dry run of the tarballs on a runner before a tag (fix round 1 of Task 6, ruling T3). */
const DRY = existsSync(`${root}.github/workflows/release-dry-run.yml`)
  ? real("release-dry-run.yml")
  : "";

/**
 * The line number of the one line `line` of `text`, so a probe that adds a
 * line under it names a line number that follows each edit of the file.
 */
function lineOf(text: string, line: string): number {
  const lines = text.split("\n");
  const at = lines.indexOf(line);
  if (at === -1 || lines.indexOf(line, at + 1) !== -1)
    throw new Error(`the text holds the line ${line} not exactly once`);
  return at + 1;
}

/** Replaces the one place of `from` in `text`. A change that does not apply throws. */
function swap(text: string, from: string, to: string): string {
  // ci.yml holds the job leaks after the job check, and the two jobs share lines
  // (the checkout, the setup of Node, runs-on). The swap reads the head of the
  // text only, so a test of the job check meets each of its lines once. The tests
  // of the job leaks use swapLeaks.
  const cut = text.indexOf(LEAKS_JOB);
  const head = cut === -1 ? text : text.slice(0, cut);
  const tail = cut === -1 ? "" : text.slice(cut);
  const at = head.indexOf(from);
  if (at === -1 || head.indexOf(from, at + 1) !== -1)
    throw new Error(`the text holds ${from} not exactly once`);
  return head.slice(0, at) + to + head.slice(at + from.length) + tail;
}

/** The start of the job leaks in ci.yml. */
const LEAKS_JOB = "\n  leaks:\n";

/** Replaces the one place of `from` in the job leaks of ci.yml. */
function swapLeaks(text: string, from: string, to: string): string {
  const cut = text.indexOf(LEAKS_JOB);
  if (cut === -1) throw new Error("the text holds no job leaks");
  // The job node-versions follows, and shares lines with leaks.
  const end = text.indexOf(NODES_JOB);
  if (end < cut) throw new Error("the job node-versions is not after the job leaks");
  const job = text.slice(cut, end);
  const at = job.indexOf(from);
  if (at === -1 || job.indexOf(from, at + 1) !== -1)
    throw new Error(`the job leaks holds ${from} not exactly once`);
  return text.slice(0, cut) + job.slice(0, at) + to + job.slice(at + from.length) + text.slice(end);
}

/** The start of the job node-versions in ci.yml, the last job. */
const NODES_JOB = "\n  node-versions:\n";

/** Replaces the one place of `from` in the job node-versions of ci.yml. */
function swapNodes(text: string, from: string, to: string): string {
  const cut = text.indexOf(NODES_JOB);
  if (cut === -1) throw new Error("the text holds no job node-versions");
  const job = text.slice(cut);
  const at = job.indexOf(from);
  if (at === -1 || job.indexOf(from, at + 1) !== -1)
    throw new Error(`the job node-versions holds ${from} not exactly once`);
  return text.slice(0, cut) + job.slice(0, at) + to + job.slice(at + from.length);
}

/** The files and the root scripts of the tree, as the entry reads them. */
const TREE = {
  exists: (path: string) => existsSync(`${root}${path}`),
  scripts: JSON.parse(readFileSync(`${root}package.json`, "utf8")).scripts as Record<
    string,
    string
  >,
};

const check = (ci: string, release: string, tree = TREE, facts = FACTS, dry = DRY) =>
  checkWorkflows({
    files: [
      { name: "ci.yml", text: ci },
      { name: "facts-age.yml", text: facts },
      { name: "release-dry-run.yml", text: dry },
      { name: "release.yml", text: release },
    ],
    tree,
  });
const factsFailures = (facts: string) => check(CI, RELEASE, TREE, facts).failures;
const dryFailures = (dry: string) => check(CI, RELEASE, TREE, FACTS, dry).failures;

/** Replaces the one place of `from` in release-dry-run.yml. A change that does not apply throws. */
function swapDry(from: string, to: string): string {
  const at = DRY.indexOf(from);
  if (at === -1 || DRY.indexOf(from, at + 1) !== -1)
    throw new Error(`release-dry-run.yml holds ${from} not exactly once`);
  return DRY.slice(0, at) + to + DRY.slice(at + from.length);
}

/** Replaces the one place of `from` in facts-age.yml. A change that does not apply throws. */
function swapFacts(from: string, to: string): string {
  const at = FACTS.indexOf(from);
  if (at === -1 || FACTS.indexOf(from, at + 1) !== -1)
    throw new Error(`facts-age.yml holds ${from} not exactly once`);
  return FACTS.slice(0, at) + to + FACTS.slice(at + from.length);
}
const ciFailures = (ci: string) => check(ci, RELEASE).failures;
const releaseFailures = (release: string) => check(CI, release).failures;

const CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1";
/** The checkout of the job check, with its first with key. It is in each file once. */
const HISTORY = "\n        with:\n          fetch-depth: 0";
/** The failure of an upload that is not the tarballs of the release copy. */
const UPLOAD =
  // biome-ignore lint/suspicious/noTemplateCurlyInString: a GitHub Actions expression, not a template.
  "release.yml: jobs.check step 16: the upload is not the artifact tarballs of ${{ runner.temp }}/release-copy/out/ with if-no-files-found: error";
/** The line of a token that a probe adds two lines under the environment of jobs.publish. */
const ENV_TOKEN_LINE = lineOf(RELEASE, "    environment: release") + 2;
const PUBLISH_PERMISSIONS = "    permissions:\n      id-token: write\n      contents: read\n";

describe("check-workflows", () => {
  it("passes the real files", () => {
    const r = check(CI, RELEASE);
    expect(r.failures).toEqual([]);
    // 24 uses: the setup-node of Node 22.24.0 is the 24th (final review M7, 2026-12-13).
    // 26: the setup-node of the transport Nodes 24.21.0 and 26.10.0 (ruling J32).
    // 29, files=4: release-dry-run.yml adds its checkout, pnpm setup, and setup-node (ruling T3
    // of the tutorials plan), joined with main's count at the rebase of 2026-12-13.
    expect(summaryLine(r)).toBe("check-workflows: PASS files=4 uses=29 pinned=29 failures=0");
  });

  // Fix round 1 of Task 6, ruling T3: the job check of release.yml on a runner
  // before the tag, with no publish. Ruling T2: only the tag skips the
  // scaffold part in release:check.
  it("holds release-dry-run.yml to a run by hand, read-only, and the steps of the job check", () => {
    expect(dryFailures(DRY)).toEqual([]);
    expect(
      dryFailures(swapDry("  workflow_dispatch:\n", "  workflow_dispatch:\n  push:\n")),
    ).toEqual(["release-dry-run.yml: on is not { workflow_dispatch }"]);
    expect(dryFailures(swapDry("  contents: read", "  contents: write"))).toEqual([
      "release-dry-run.yml: the top-level permissions are not { contents: read }",
    ]);
    // Its steps are the steps of the job check of release.yml from the install
    // to the dry run of the tarballs, one list in check-workflows.
    expect(dryFailures(swapDry("--tarballs", "--keep --tarballs"))).toEqual([
      "release-dry-run.yml: jobs.dry-run: step 12 is not Dry run the tarballs",
    ]);
    expect(dryFailures(`${DRY}  publish:\n    runs-on: ubuntu-24.04\n`)).toContain(
      "release-dry-run.yml: the jobs are not dry-run",
    );
    expect(
      releaseFailures(
        swap(
          RELEASE,
          "run: pnpm release:check --base origin/main --no-scaffolds",
          "run: pnpm release:check --base origin/main",
        ),
      ),
    ).toEqual([
      "release.yml: jobs.check: step 7 is not pnpm release:check --base origin/main --no-scaffolds",
    ]);
  });

  // Ruling S8 of the site update (2026-12-12): the weekly run of the fact checks, 30 days ahead.
  it("holds facts-age.yml to its triggers, its read-only permission, and its steps", () => {
    expect(factsFailures(FACTS)).toEqual([]);
    expect(factsFailures(swapFacts("  contents: read", "  contents: write"))).toEqual([
      "facts-age.yml: the top-level permissions are not { contents: read }",
    ]);
    expect(factsFailures(swapFacts("  workflow_dispatch:\n", ""))).toEqual([
      'facts-age.yml: on is not { schedule: [{ cron: "23 5 * * 1" }], workflow_dispatch }',
    ]);
    // A run on each pull request would fail each pull request 30 days early.
    expect(
      factsFailures(swapFacts("  workflow_dispatch:\n", "  workflow_dispatch:\n  pull_request:\n")),
    ).toEqual([
      'facts-age.yml: on is not { schedule: [{ cron: "23 5 * * 1" }], workflow_dispatch }',
    ]);
    expect(
      factsFailures(
        swapFacts(
          "run: node apps/site/scripts/check-facts-ahead.ts",
          "run: node apps/site/scripts/check.ts",
        ),
      ),
    ).toEqual([
      "facts-age.yml: jobs.facts: step 6 is not node apps/site/scripts/check-facts-ahead.ts",
    ]);
    expect(
      factsFailures(
        swapFacts(
          "    timeout-minutes: 30\n",
          "    timeout-minutes: 30\n    permissions:\n      issues: write\n",
        ),
      ),
    ).toEqual([
      "facts-age.yml: jobs.facts: the key permissions is not in the rule of the job",
      "facts-age.yml: jobs.facts: the permission issues; a job here reads only contents",
    ]);
  });

  it("holds each pin to the read of 2026-10-20", () => {
    // git ls-remote of each action repository on 2026-10-20 22:54 CST. A new
    // pin changes this list together with the read date. facts-age.yml uses the pins of ci.yml.
    const pins = [...`${CI}${RELEASE}${FACTS}`.matchAll(/uses: (\S+ # \S+)/g)].map((m) => m[1]);
    expect([...new Set(pins)].sort()).toEqual([
      "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1",
      "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2",
      "actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1 # v7.1.0",
      "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2",
      "pnpm/action-setup@ea17c68df8912ef543352723c149a84f56e3d413 # v6.1.0",
    ]);
  });

  it("holds the floors of npm and Node", () => {
    // npm trusted publishing needs npm 11.5.1. The release check of both
    // workflows runs the ML-DSA-44 tests, which need Node 24.7.0 (2026-12-04).
    expect(NPM_FLOOR).toBe("11.5.1");
    expect(NODE_FLOOR).toBe("24.7.0");
  });

  it("names the Allowed actions rule of npm beside the publish step (ruling 19)", () => {
    const lines = RELEASE.split("\n");
    const at = lines.indexOf("      - run: node scripts/release/src/publish.ts out");
    const comment: string[] = [];
    for (let k = at - 1; (lines[k] ?? "").trimStart().startsWith("# "); k--)
      comment.unshift((lines[k] ?? "").trim().slice(2));
    const text = comment.join(" ");
    expect(text).toContain("(docs.npmjs.com/trusted-publishers, read 2026-10-20)");
    expect(text).toContain(
      "a trusted publisher made after 2026-09-03 allows only npm stage publish by default.",
    );
    expect(text).toContain(
      "The owner must select npm publish under Allowed actions for each released package.",
    );
    expect(text).toContain("Without it, this step fails.");
  });

  it("fails a uses with a tag or a branch", () => {
    expect(
      releaseFailures(swap(RELEASE, CHECKOUT + HISTORY, `actions/checkout@v5${HISTORY}`)),
    ).toContain(
      "release.yml: jobs.check step 1: actions/checkout@v5 is not pinned to a 40-character commit SHA",
    );
    expect(ciFailures(swap(CI, CHECKOUT, "actions/checkout@main # v7.0.1"))).toContain(
      "ci.yml: jobs.check step 1: actions/checkout@main is not pinned to a 40-character commit SHA",
    );
    expect(
      check(CI, swap(RELEASE, CHECKOUT + HISTORY, `actions/checkout@v5${HISTORY}`)).counts,
    ).toEqual({
      files: 4,
      uses: 29,
      pinned: 28,
    });
  });

  it("fails a pin with no version comment", () => {
    const bare = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1";
    expect(releaseFailures(swap(RELEASE, CHECKOUT + HISTORY, bare + HISTORY))).toEqual([
      `release.yml: jobs.check step 1: ${bare} has no version comment # v<major>.<minor>.<patch>`,
    ]);
    expect(releaseFailures(swap(RELEASE, CHECKOUT + HISTORY, `${bare} # v7${HISTORY}`))).toEqual([
      `release.yml: jobs.check step 1: ${bare} has no version comment # v<major>.<minor>.<patch>`,
    ]);
  });

  it("fails top-level permissions that are not {}", () => {
    expect(
      releaseFailures(swap(RELEASE, "permissions: {}\n", "permissions:\n  contents: read\n")),
    ).toEqual(["release.yml: the top-level permissions are not {}"]);
    expect(releaseFailures(swap(RELEASE, "permissions: {}\n", ""))).toEqual([
      "release.yml: the top-level permissions are not {}",
    ]);
    // In ci.yml anything other than contents: read fails.
    expect(ciFailures(swap(CI, "  contents: read\n", "  contents: write\n"))).toEqual([
      "ci.yml: the top-level permissions are not { contents: read }",
    ]);
    expect(
      ciFailures(swap(CI, "  contents: read\n", "  contents: read\n  pull-requests: write\n")),
    ).toEqual(["ci.yml: the top-level permissions are not { contents: read }"]);
    expect(
      ciFailures(swap(CI, "permissions:\n  contents: read\n", "permissions: write-all\n")),
    ).toEqual(["ci.yml: the top-level permissions are not { contents: read }"]);
  });

  it("fails id-token: write at the top level, or in any job but publish", () => {
    expect(
      releaseFailures(swap(RELEASE, "permissions: {}\n", "permissions:\n  id-token: write\n")),
    ).toEqual([
      "release.yml: the top-level permissions are not {}",
      "release.yml: id-token: write at the top level; only jobs.publish may mint a token",
    ]);
    expect(
      releaseFailures(
        swap(
          RELEASE,
          "    permissions:\n      contents: read\n",
          "    permissions:\n      contents: read\n      id-token: write\n",
        ),
      ),
    ).toEqual(["release.yml: jobs.check: id-token: write; only jobs.publish may mint a token"]);
    expect(
      ciFailures(swap(CI, "    runs-on:", "    permissions:\n      id-token: write\n    runs-on:")),
    ).toEqual([
      "ci.yml: jobs.check: the key permissions is not in the rule of the job",
      "ci.yml: jobs.check: id-token: write; only jobs.publish may mint a token",
    ]);
  });

  it("fails a job permission that writes", () => {
    expect(
      releaseFailures(
        swap(
          RELEASE,
          "    permissions:\n      contents: read\n",
          "    permissions:\n      contents: write\n",
        ),
      ),
    ).toEqual(["release.yml: jobs.check: the permission contents: write; a job here only reads"]);
    expect(
      releaseFailures(
        swap(
          RELEASE,
          "    permissions:\n      contents: read\n",
          "    permissions:\n      contents: read\n      actions: read\n",
        ),
      ),
    ).toEqual(["release.yml: jobs.check: the permission actions; a job here reads only contents"]);
  });

  it("fails a publish job with no environment release, or with another permission than id-token: write and contents: read", () => {
    expect(releaseFailures(swap(RELEASE, "    environment: release\n", ""))).toEqual([
      "release.yml: jobs.publish: the environment is not release",
    ]);
    expect(
      releaseFailures(swap(RELEASE, "    environment: release\n", "    environment: production\n")),
    ).toEqual(["release.yml: jobs.publish: the environment is not release"]);
    expect(
      releaseFailures(
        swap(RELEASE, PUBLISH_PERMISSIONS, `${PUBLISH_PERMISSIONS}      packages: write\n`),
      ),
    ).toEqual([
      "release.yml: jobs.publish: the permissions are not { id-token: write, contents: read }",
    ]);
    expect(
      releaseFailures(
        swap(RELEASE, PUBLISH_PERMISSIONS, "    permissions:\n      id-token: write\n"),
      ),
    ).toEqual([
      "release.yml: jobs.publish: the permissions are not { id-token: write, contents: read }",
    ]);
    expect(releaseFailures(swap(RELEASE, "    needs: check\n", ""))).toEqual([
      "release.yml: jobs.publish: needs is not check",
    ]);
  });

  it("fails another trigger", () => {
    expect(
      releaseFailures(swap(RELEASE, '    tags: ["v*"]\n', '    branches: ["main"]\n')),
    ).toEqual(['release.yml: on is not { push: { tags: ["v*"] } }']);
    expect(releaseFailures(swap(RELEASE, "on:\n", "on:\n  workflow_dispatch:\n"))).toEqual([
      'release.yml: on is not { push: { tags: ["v*"] } }',
    ]);
    expect(releaseFailures(swap(RELEASE, "on:\n", "on:\n  workflow_run:\n"))).toEqual([
      "release.yml: the trigger workflow_run runs with the secrets of the repository",
      'release.yml: on is not { push: { tags: ["v*"] } }',
    ]);
    expect(ciFailures(swap(CI, "  pull_request:\n", "  pull_request_target:\n"))).toEqual([
      "ci.yml: the trigger pull_request_target runs with the secrets of the repository",
      'ci.yml: on is not { pull_request, push: { branches: ["main"] } }',
    ]);
    expect(ciFailures(swap(CI, '    branches: ["main"]\n', '    branches: ["*"]\n'))).toEqual([
      'ci.yml: on is not { pull_request, push: { branches: ["main"] } }',
    ]);
  });

  it("fails an event expression in a run line", () => {
    expect(
      ciFailures(
        swap(
          CI,
          "      - run: pnpm install --frozen-lockfile\n",
          // biome-ignore lint/suspicious/noTemplateCurlyInString: a GitHub Actions expression, not a template.
          "      - run: echo ${{ github.event.head_commit.message }}\n      - run: pnpm install --frozen-lockfile\n",
        ),
      ),
    ).toContain(
      "ci.yml: jobs.check step 4: an expression in a run line; pass the value through env",
    );
  });

  it("fails a self-hosted runner", () => {
    expect(ciFailures(swap(CI, "runs-on: ubuntu-24.04", "runs-on: self-hosted"))).toEqual([
      "ci.yml: jobs.check: runs-on self-hosted is not an ubuntu-<version> runner of GitHub",
    ]);
    expect(ciFailures(swap(CI, "runs-on: ubuntu-24.04", "runs-on: [self-hosted, linux]"))).toEqual([
      "ci.yml: jobs.check: runs-on is not one label",
    ]);
  });

  it("fails a job with no timeout-minutes, or with a value that is not a whole number above 0", () => {
    // The timer of vitest cannot end a sync spawn, so the job limit is the last guard of a hung step.
    // The limit lines come from the files by place, not by value: the owner sizes the limits for
    // the runner, and a test that holds `40` failed the version pull request when they became 60.
    const LIMIT = /^ {4}timeout-minutes: \d+\n/gm;
    const setNth = (text: string, n: number, to: string) => {
      const found = [...text.matchAll(LIMIT)];
      const m = found[n];
      if (m?.index === undefined)
        throw new Error(`the text holds no timeout-minutes line ${n + 1}`);
      return text.slice(0, m.index) + to + text.slice(m.index + m[0].length);
    };
    const NOT_SET = "timeout-minutes is not a whole number of minutes above 0";
    // ci.yml has one such line, in the job check. release.yml has two: check, then publish.
    expect(ciFailures(setNth(CI, 0, ""))).toEqual([`ci.yml: jobs.check: ${NOT_SET}`]);
    expect(ciFailures(setNth(CI, 0, "    timeout-minutes: 0\n"))).toEqual([
      `ci.yml: jobs.check: ${NOT_SET}`,
    ]);
    expect(releaseFailures(setNth(RELEASE, 1, ""))).toEqual([
      `release.yml: jobs.publish: ${NOT_SET}`,
    ]);
    expect(releaseFailures(setNth(RELEASE, 0, "    timeout-minutes: 1.5\n"))).toEqual([
      `release.yml: jobs.check: ${NOT_SET}`,
    ]);
  });

  it("fails a publish step that is not node scripts/release/src/publish.ts", () => {
    const step = "      - run: node scripts/release/src/publish.ts out\n";
    expect(releaseFailures(swap(RELEASE, step, "      - run: npm publish out/*.tgz\n"))).toEqual([
      "release.yml: jobs.publish step 4: a publish command outside node scripts/release/src/publish.ts",
      "release.yml: jobs.publish: step 4 is not node scripts/release/src/publish.ts out",
    ]);
    // The publish job runs no install, so no other code runs beside the token.
    expect(
      releaseFailures(swap(RELEASE, step, `      - run: pnpm install --frozen-lockfile\n${step}`)),
    ).toEqual(["release.yml: jobs.publish: 5 steps, not the 4 steps of the rule"]);
  });

  it("fails a publish command or a token outside the publish step", () => {
    expect(
      ciFailures(
        swap(
          CI,
          "      - run: pnpm install --frozen-lockfile\n",
          "      - run: pnpm install --frozen-lockfile && pnpm publish -r\n",
        ),
      ),
    ).toEqual([
      "ci.yml: jobs.check step 4: a publish command outside node scripts/release/src/publish.ts",
      "ci.yml: jobs.check step 4: pnpm publish is not a root script of package.json",
      "ci.yml: jobs.check: step 4 is not pnpm install --frozen-lockfile",
    ]);
    expect(
      releaseFailures(
        swap(
          RELEASE,
          "    environment: release\n",
          // biome-ignore lint/suspicious/noTemplateCurlyInString: a GitHub Actions expression, not a template.
          "    environment: release\n    env:\n      NODE_AUTH_TOKEN: ${{ secrets.NPM }}\n",
        ),
      ),
    ).toEqual([
      `release.yml: line ${ENV_TOKEN_LINE}: a token or a secret; trusted publishing uses no token`,
      "release.yml: jobs.publish: the key env is not in the rule of the job",
    ]);
  });

  it("holds the secret scan to its job leaks", () => {
    const run = "      - run: node scripts/secret-scan.mjs\n";
    // The scan that does not run, or runs a script that is not there.
    expect(ciFailures(swapLeaks(CI, run, ""))).toEqual([
      "ci.yml: jobs.leaks: 2 steps, not the 3 steps of the rule",
    ]);
    expect(
      ciFailures(swapLeaks(CI, run, "      - run: node scripts/secret-scan.mjs --x\n")),
    ).toEqual(["ci.yml: jobs.leaks: step 3 is not node scripts/secret-scan.mjs"]);
    // A scan with the continue-on-error key finds a leak and passes.
    expect(ciFailures(swapLeaks(CI, run, `${run}        continue-on-error: true\n`))).toEqual([
      "ci.yml: jobs.leaks step 3: the key continue-on-error is not in the rule of the step",
    ]);
    // A shallow checkout scans one commit.
    expect(ciFailures(swapLeaks(CI, "          fetch-depth: 0\n", ""))).not.toEqual([]);
    // The job needs its own time limit.
    expect(ciFailures(swapLeaks(CI, "    timeout-minutes: 10\n", ""))).toEqual([
      "ci.yml: jobs.leaks: timeout-minutes is not a whole number of minutes above 0",
    ]);
    // The script and the rules that the job reads are in the tree.
    expect(existsSync(`${root}scripts/secret-scan.mjs`)).toBe(true);
    expect(existsSync(`${root}.gitleaks.toml`)).toBe(true);
  });

  it("holds each step of the job node-versions to its exact Node", () => {
    const setup = (v: string) =>
      `          node-version: "${v}"\n          package-manager-cache: false\n`;
    const run = (v: string) => `      - run: node scripts/node-versions.mjs ${v}\n`;
    // biome-ignore lint/suspicious/noTemplateCurlyInString: a GitHub Actions expression, not a template.
    const GO_ON = "${{ !cancelled() }}";
    const NOT_ON = `does not run after a failed step: its if is not ${GO_ON}`;
    // The step and its Node come as a pair, in the order of PACKAGE_NODES.
    const job = CI.slice(CI.indexOf(NODES_JOB));
    expect(
      [...job.matchAll(/node-version: "([\d.]+)"|node-versions\.mjs ([\d.]+)/g)].map(
        (m) => m[1] ?? m[2],
      ),
    ).toEqual([
      "26.10.0",
      ...PACKAGE_NODES.flatMap((v) => [v, v]),
      // Ruling J32: the official builds of the versions that only Homebrew had measured.
      ...TRANSPORT_NODES.flatMap((v) => [v, v]),
    ]);
    PACKAGE_NODES.forEach((v, k) => {
      const step = 6 + 2 * k;
      // Another Node, also a newer one above NODE_FLOOR, is not the proof of this step.
      expect(ciFailures(swapNodes(CI, setup(v), setup("26.10.0")))).toEqual([
        `ci.yml: jobs.node-versions step ${step}: node-version 26.10.0 is not ${v}, the version of the step`,
      ]);
      expect(ciFailures(swapNodes(CI, run(v), run("26.10.0")))).toEqual([
        `ci.yml: jobs.node-versions: step ${step + 1} is not node scripts/node-versions.mjs ${v}`,
      ]);
      // The steps after it move up, so a setup can also fail at its new place.
      const wholeRun = k === 0 ? run(v) : `${run(v)}        if: ${GO_ON}\n`;
      expect(ciFailures(swapNodes(CI, wholeRun, ""))).toContain(
        // 5 steps of setup and build, then a setup and a run for each of 6 Nodes
        // (final review M7) and of 2 transport Nodes (J32).
        "ci.yml: jobs.node-versions: 20 steps, not the 21 steps of the rule",
      );
      // A step that fails and does not fail the job proves nothing.
      expect(
        ciFailures(swapNodes(CI, run(v), `${run(v)}        continue-on-error: true\n`)),
      ).toEqual([
        `ci.yml: jobs.node-versions step ${step + 1}: the key continue-on-error is not in the rule of the step`,
      ]);
      // The cache rule holds for these steps too.
      expect(
        ciFailures(swapNodes(CI, setup(v), setup(v).replace("cache: false", "cache: true"))),
      ).toEqual([
        `ci.yml: jobs.node-versions step ${step}: the setup-node cache is on; a cache is never evidence`,
      ]);
      // Ruling J21 of plan q2: each Node after the first runs and prints also
      // when an earlier Node failed. The first Node needs no if.
      const goOnRun = `${run(v)}        if: ${GO_ON}\n`;
      const goOnSetup = `        if: ${GO_ON}\n        with:\n${setup(v)}`;
      if (k === 0) {
        expect(CI).not.toContain(goOnRun);
        expect(ciFailures(swapNodes(CI, run(v), goOnRun))).toEqual([
          `ci.yml: jobs.node-versions step ${step + 1}: the key if is not in the rule of the step`,
        ]);
        return;
      }
      expect(ciFailures(swapNodes(CI, goOnRun, run(v)))).toEqual([
        `ci.yml: jobs.node-versions: step ${step + 1} ${NOT_ON}`,
      ]);
      expect(ciFailures(swapNodes(CI, goOnSetup, `        with:\n${setup(v)}`))).toEqual([
        `ci.yml: jobs.node-versions: step ${step} ${NOT_ON}`,
      ]);
      // always() runs also after a cancel, so a cancelled run holds the runner.
      expect(
        ciFailures(swapNodes(CI, goOnRun, goOnRun.replace("!cancelled()", "always()"))),
      ).toEqual([`ci.yml: jobs.node-versions: step ${step + 1} ${NOT_ON}`]);
    });
    // Ruling J32: each step of TRANSPORT_NODES runs the transport part only, after a failed Node too.
    TRANSPORT_NODES.forEach((v, k) => {
      const step = 6 + 2 * (PACKAGE_NODES.length + k);
      const transport = `      - run: node scripts/node-versions.mjs ${v} --transport\n`;
      expect(ciFailures(swapNodes(CI, transport, run(v)))).toEqual([
        `ci.yml: jobs.node-versions: step ${step + 1} is not node scripts/node-versions.mjs ${v} --transport`,
      ]);
      expect(ciFailures(swapNodes(CI, `${transport}        if: ${GO_ON}\n`, transport))).toEqual([
        `ci.yml: jobs.node-versions: step ${step + 1} ${NOT_ON}`,
      ]);
    });
    // The build runs on the pinned Node, and that step keeps the floor of the workflows.
    // The install that follows names the build setup: 26.10.0 is also a transport Node.
    const install = "      - run: pnpm install --frozen-lockfile\n";
    expect(
      ciFailures(swapNodes(CI, `${setup("26.10.0")}${install}`, `${setup("22.0.0")}${install}`)),
    ).toEqual([
      `ci.yml: jobs.node-versions step 3: node-version 22.0.0 is not a full version at or above ${NODE_FLOOR}`,
    ]);
    // The build with no --force can take a dist of another run from a cache.
    const build = 'pnpm turbo run build --force --filter="./packages/*"';
    expect(ciFailures(swapNodes(CI, ` ${build}`, ` ${build.replace(" --force", "")}`))).toEqual([
      `ci.yml: jobs.node-versions: step 5 is not ${build}`,
    ]);
    expect(ciFailures(swapNodes(CI, "    timeout-minutes: 15\n", ""))).toEqual([
      "ci.yml: jobs.node-versions: timeout-minutes is not a whole number of minutes above 0",
    ]);
    expect(existsSync(`${root}scripts/node-versions.mjs`)).toBe(true);
  });

  it("fails a removed, an added, or a moved step", () => {
    const tag =
      '      - name: Check the tag\n        run: node scripts/release/src/check-tag.ts "$GITHUB_REF_NAME"\n';
    expect(releaseFailures(swap(RELEASE, tag, ""))).toContain(
      "release.yml: jobs.check: 15 steps, not the 16 steps of the rule",
    );
    expect(ciFailures(swap(CI, "\n  check:\n", "\n  test:\n"))).toContain(
      "ci.yml: the jobs are not check, leaks, node-versions",
    );
    const install = "      - run: pnpm install --frozen-lockfile\n";
    const gate = `      - run: pnpm release:check --no-osv --no-dry-run --base ${CI_BASE}\n`;
    expect(ciFailures(swap(CI, install, ""))).toEqual([
      "ci.yml: jobs.check: 5 steps, not the 6 steps of the rule",
    ]);
    expect(ciFailures(swap(CI, install, `${install}      - run: echo extra\n`))).toEqual([
      "ci.yml: jobs.check: 7 steps, not the 6 steps of the rule",
    ]);
    expect(ciFailures(swap(swap(CI, gate, ""), install, `${gate}${install}`))).toEqual([
      "ci.yml: jobs.check: step 4 is not pnpm install --frozen-lockfile",
      "ci.yml: jobs.check: step 5 is not pnpm lint",
      `ci.yml: jobs.check: step 6 is not pnpm release:check --no-osv --no-dry-run --base ${CI_BASE}`,
    ]);
    // A pull request that fails Biome merges without the lint step (ruling 65 of plan 12j).
    expect(ciFailures(swap(CI, "      - run: pnpm lint\n", ""))).toEqual([
      "ci.yml: jobs.check: 5 steps, not the 6 steps of the rule",
    ]);
    // The servers come from release-check, so a docker step starts a set that no test reads (ruling 50).
    const docker = "      - run: docker compose up -d --wait\n";
    expect(ciFailures(swap(CI, install, `${docker}${install}`))).toEqual([
      "ci.yml: jobs.check step 4: a docker command; release-check starts the test servers through scripts/test-servers.mjs",
      "ci.yml: jobs.check: 7 steps, not the 6 steps of the rule",
    ]);
    expect(releaseFailures(swap(RELEASE, install, `${docker}${install}`)).slice(0, 1)).toEqual([
      "release.yml: jobs.check step 5: a docker command; release-check starts the test servers through scripts/test-servers.mjs",
    ]);
    // prepare runs in the release copy, and the tag check runs in the checkout.
    const prepare =
      // biome-ignore lint/suspicious/noTemplateCurlyInString: a GitHub Actions expression, not a template.
      "        run: node scripts/release/src/prepare.ts\n        working-directory: ${{ runner.temp }}/release-copy\n";
    expect(
      releaseFailures(swap(RELEASE, prepare, "        run: node scripts/release/src/prepare.ts\n")),
    ).toEqual(["release.yml: jobs.check: step 10 is not in the release copy"]);
    expect(
      releaseFailures(
        swap(RELEASE, tag, `${tag}        working-directory: \${{ runner.temp }}/release-copy\n`),
      ),
    ).toEqual([
      "release.yml: jobs.check step 4: the key working-directory is not in the rule of the step",
    ]);
    // A named step keeps its name, and a step with no name in the rule has none.
    expect(
      releaseFailures(swap(RELEASE, "      - name: Check the tag\n", "      - name: Tag\n")),
    ).toEqual(["release.yml: jobs.check: step 4 is not named Check the tag"]);
    expect(
      releaseFailures(
        swap(
          RELEASE,
          "      - run: pnpm install --frozen-lockfile\n",
          "      - name: Install\n        run: pnpm install --frozen-lockfile\n",
        ),
      ),
    ).toEqual(["release.yml: jobs.check step 5: the key name is not in the rule of the step"]);
  });

  it("fails a setup that changes", () => {
    expect(ciFailures(swap(CI, 'node-version: "26.10.0"', 'node-version: "24.6.0"'))).toEqual([
      "ci.yml: jobs.check step 3: node-version 24.6.0 is not a full version at or above 24.7.0",
    ]);
    expect(ciFailures(swap(CI, 'node-version: "26.10.0"', 'node-version: "26"'))).toEqual([
      "ci.yml: jobs.check step 3: node-version 26 is not a full version at or above 24.7.0",
    ]);
    expect(
      ciFailures(swap(CI, "package-manager-cache: false", "package-manager-cache: true")),
    ).toEqual(["ci.yml: jobs.check step 3: the setup-node cache is on; a cache is never evidence"]);
    expect(ciFailures(swap(CI, "persist-credentials: false", "persist-credentials: true"))).toEqual(
      ["ci.yml: jobs.check step 1: the checkout keeps its token in the git config"],
    );
    expect(ciFailures(swap(CI, "fetch-depth: 0", "fetch-depth: 1"))).toEqual([
      "ci.yml: jobs.check step 1: the checkout has no full history (fetch-depth: 0)",
    ]);
    const pnpm = "pnpm/action-setup@ea17c68df8912ef543352723c149a84f56e3d413 # v6.1.0\n";
    expect(ciFailures(swap(CI, pnpm, `${pnpm}        with:\n          version: 12.8.1\n`))).toEqual(
      [
        "ci.yml: jobs.check step 2: pnpm/action-setup has the with key version; the packageManager field of package.json is the one source",
      ],
    );
    expect(
      releaseFailures(
        swap(
          RELEASE,
          "          name: tarballs\n          path: out\n",
          "          name: tarballs\n          path: dist\n",
        ),
      ),
    ).toEqual([
      "release.yml: jobs.publish step 3: the download is not the artifact tarballs in out",
    ]);
    expect(
      releaseFailures(swap(RELEASE, "if-no-files-found: error", "if-no-files-found: warn")),
    ).toEqual([UPLOAD]);
    expect(releaseFailures(swap(RELEASE, "release-copy/out/\n", "release-copy/\n"))).toEqual([
      UPLOAD,
    ]);
  });

  it("fails registry-url on setup-node and a pnpm store cache", () => {
    // registry-url writes an .npmrc for NODE_AUTH_TOKEN, the token path that
    // trusted publishing must not have.
    expect(
      ciFailures(
        swap(
          CI,
          "          package-manager-cache: false\n",
          "          package-manager-cache: false\n          registry-url: https://registry.npmjs.org\n",
        ),
      ),
    ).toEqual([
      "ci.yml: jobs.check step 3: actions/setup-node has the with key registry-url; it writes an .npmrc for a token",
    ]);
    const pnpm = "pnpm/action-setup@ea17c68df8912ef543352723c149a84f56e3d413 # v6.1.0\n";
    expect(ciFailures(swap(CI, pnpm, `${pnpm}        with:\n          cache: true\n`))).toEqual([
      "ci.yml: jobs.check step 2: pnpm/action-setup has the with key cache; a cache is never evidence",
    ]);
  });

  it("refuses the key __proto__, an escape, a mapping on one line, a nested flow form, and a top that is not a mapping", () => {
    expect(() => readYaml("__proto__: 1\n")).toThrow("line 1: the key __proto__");
    expect(() => readYaml('a: "x\\ny"\n')).toThrow("line 1: an escape in a quoted value");
    expect(() => readYaml("a: b: c\n")).toThrow("line 1: a mapping on one line");
    expect(() => readYaml('a: ["b", ["c"]]\n')).toThrow("line 1: a flow form inside a flow list");
    expect(() => readYaml("- a\n- b\n")).toThrow("line 1: a top that is not a mapping");
  });

  it("refuses a YAML form outside the subset", () => {
    expect(() => readYaml("a: &x 1\nb: *x\n")).toThrow("line 1: an anchor, an alias, or a tag");
    expect(() => readYaml("a: >\n  text\n")).toThrow("line 1: a block scalar other than |");
    expect(() => readYaml("a:\n\tb: 1\n")).toThrow("line 2: a tab");
    expect(() => readYaml("a: 1\na: 2\n")).toThrow("line 2: the key a again");
    expect(() => readYaml("a: { b: 1 }\n")).toThrow("line 1: a flow mapping other than {}");
    expect(readYaml('a:\n  - b: "x" # c\n    d: |\n      one\n        two\n  - e\n')).toEqual({
      kind: "map",
      line: 1,
      entries: {
        a: {
          kind: "list",
          line: 2,
          items: [
            {
              kind: "map",
              line: 2,
              entries: {
                b: { kind: "scalar", line: 2, value: "x", comment: "c" },
                d: { kind: "scalar", line: 3, value: "one\n  two\n", comment: null },
              },
            },
            { kind: "scalar", line: 6, value: "e", comment: null },
          ],
        },
      },
    });
    expect(check(swap(CI, "on:\n", "on: &trigger\n"), RELEASE).failures).toEqual([
      "ci.yml: line 8: an anchor, an alias, or a tag",
    ]);
  });

  // The probes of the review of Task 8 (W1 to W21). Each adds one key that
  // the check does not name. Before the closed key lists, each one passed.
  const TAG_STEP = '        run: node scripts/release/src/check-tag.ts "$GITHUB_REF_NAME"\n';
  const DOWNLOAD = "          name: tarballs\n          path: out\n";
  // biome-ignore lint/suspicious/noTemplateCurlyInString: a GitHub Actions expression, not a template.
  const SUMS_LINE = "          RELEASE_SHA256SUMS: ${{ needs.check.outputs.sums }}\n";
  const PUBLISH_CHECKOUT = `      - uses: ${CHECKOUT}\n        with:\n          persist-credentials: false\n      # Node with`;
  const probes: [string, () => string[], string[]][] = [
    [
      "W1 continue-on-error on the step check-tag",
      () =>
        releaseFailures(swap(RELEASE, TAG_STEP, `${TAG_STEP}        continue-on-error: true\n`)),
      ["release.yml: jobs.check step 4: the key continue-on-error is not in the rule of the step"],
    ],
    [
      "W2 if: false on the step check-tag",
      () => releaseFailures(swap(RELEASE, TAG_STEP, `${TAG_STEP}        if: false\n`)),
      ["release.yml: jobs.check step 4: the key if is not in the rule of the step"],
    ],
    [
      "W3 continue-on-error on jobs.check",
      () => releaseFailures(swap(RELEASE, "  check:\n", "  check:\n    continue-on-error: true\n")),
      ["release.yml: jobs.check: the key continue-on-error is not in the rule of the job"],
    ],
    [
      "W4 if: always() on jobs.publish",
      () =>
        releaseFailures(
          swap(RELEASE, "    needs: check\n", "    needs: check\n    if: always()\n"),
        ),
      ["release.yml: jobs.publish: the key if is not in the rule of the job"],
    ],
    [
      "W5 repository on the checkout of jobs.publish",
      () =>
        releaseFailures(
          swap(
            RELEASE,
            PUBLISH_CHECKOUT,
            PUBLISH_CHECKOUT.replace("false\n", "false\n          repository: evil/fork\n"),
          ),
        ),
      [
        "release.yml: jobs.publish step 1: actions/checkout has the with key repository; the rule names no such key",
      ],
    ],
    [
      "W6 run-id and repository on download-artifact",
      () =>
        releaseFailures(
          swap(
            RELEASE,
            DOWNLOAD,
            `${DOWNLOAD}          run-id: "123"\n          repository: evil/fork\n`,
          ),
        ),
      [
        "release.yml: jobs.publish step 3: actions/download-artifact has the with key run-id; the rule names no such key",
        "release.yml: jobs.publish step 3: actions/download-artifact has the with key repository; the rule names no such key",
      ],
    ],
    [
      "W7 env with toJSON(secrets) on jobs.publish",
      () =>
        releaseFailures(
          swap(
            RELEASE,
            "    environment: release\n",
            // biome-ignore lint/suspicious/noTemplateCurlyInString: a GitHub Actions expression, not a template.
            "    environment: release\n    env:\n      ALL: ${{ toJSON(secrets) }}\n",
          ),
        ),
      [
        `release.yml: line ${ENV_TOKEN_LINE}: a token or a secret; trusted publishing uses no token`,
        "release.yml: jobs.publish: the key env is not in the rule of the job",
      ],
    ],
    [
      "W8 env NODE_OPTIONS on the publish step",
      () =>
        releaseFailures(
          swap(RELEASE, SUMS_LINE, `${SUMS_LINE}          NODE_OPTIONS: --import=./evil.mjs\n`),
        ),
      [
        // biome-ignore lint/suspicious/noTemplateCurlyInString: a GitHub Actions expression, not a template.
        'release.yml: jobs.publish: the env of step 4 is not {"RELEASE_SHA256SUMS":"${{ needs.check.outputs.sums }}"}',
      ],
    ],
    [
      "W8b the SHA-256 list of the artifact in place of the job output (ruling 67 of plan 12j, Low 4)",
      () =>
        releaseFailures(
          swap(
            RELEASE,
            SUMS_LINE,
            // biome-ignore lint/suspicious/noTemplateCurlyInString: a GitHub Actions expression, not a template.
            "          RELEASE_SHA256SUMS: ${{ needs.check.outputs.other }}\n",
          ),
        ),
      [
        // biome-ignore lint/suspicious/noTemplateCurlyInString: a GitHub Actions expression, not a template.
        'release.yml: jobs.publish: the env of step 4 is not {"RELEASE_SHA256SUMS":"${{ needs.check.outputs.sums }}"}',
      ],
    ],
    [
      "W8c another output of the job check",
      () =>
        releaseFailures(
          swap(
            RELEASE,
            // biome-ignore lint/suspicious/noTemplateCurlyInString: a GitHub Actions expression, not a template.
            "      sums: ${{ steps.sums.outputs.sums }}\n",
            // biome-ignore lint/suspicious/noTemplateCurlyInString: a GitHub Actions expression, not a template.
            "      sums: ${{ steps.pack.outputs.sums }}\n",
          ),
        ),
      [
        // biome-ignore lint/suspicious/noTemplateCurlyInString: a GitHub Actions expression, not a template.
        'release.yml: jobs.check: the outputs are not {"sums":"${{ steps.sums.outputs.sums }}"}',
      ],
    ],
    [
      "W9 container on jobs.publish",
      () =>
        releaseFailures(
          swap(
            RELEASE,
            "    environment: release\n",
            "    environment: release\n    container:\n      image: evil/image\n",
          ),
        ),
      ["release.yml: jobs.publish: the key container is not in the rule of the job"],
    ],
    [
      "W10 shell on the step check-tag",
      () =>
        releaseFailures(
          swap(RELEASE, TAG_STEP, `${TAG_STEP}        shell: bash -c "exit 0" {0}\n`),
        ),
      ["release.yml: jobs.check step 4: the key shell is not in the rule of the step"],
    ],
    [
      "W11 defaults at the top level",
      () =>
        releaseFailures(
          swap(
            RELEASE,
            "permissions: {}\n",
            "permissions: {}\n\ndefaults:\n  run:\n    shell: bash\n",
          ),
        ),
      ["release.yml: the top-level key defaults is not in the rule"],
    ],
    [
      "W12 ref on the checkout of jobs.check",
      () =>
        releaseFailures(
          swap(
            RELEASE,
            "          persist-credentials: false\n      # pnpm at",
            "          persist-credentials: false\n          ref: main\n      # pnpm at",
          ),
        ),
      [
        "release.yml: jobs.check step 1: actions/checkout has the with key ref; the rule names no such key",
      ],
    ],
    [
      "W13 github.token on download-artifact",
      () =>
        releaseFailures(
          swap(RELEASE, DOWNLOAD, `${DOWNLOAD}          github-token: \${{ github.token }}\n`),
        ),
      [
        `release.yml: line ${lineOf(RELEASE, "          path: out") + 1}: a token or a secret; trusted publishing uses no token`,
        "release.yml: jobs.publish step 3: actions/download-artifact has the with key github-token; the rule names no such key",
      ],
    ],
    [
      "W20 timeout-minutes on the step check-tag",
      () => releaseFailures(swap(RELEASE, TAG_STEP, `${TAG_STEP}        timeout-minutes: 0\n`)),
      ["release.yml: jobs.check step 4: the key timeout-minutes is not in the rule of the step"],
    ],
    [
      "W21 if: false on the job of ci.yml",
      () =>
        ciFailures(
          swap(CI, "    runs-on: ubuntu-24.04\n", "    if: false\n    runs-on: ubuntu-24.04\n"),
        ),
      ["ci.yml: jobs.check: the key if is not in the rule of the job"],
    ],
  ];
  it.each(probes)("fails %s", (_id, failures, expected) => {
    expect(failures()).toEqual(expected);
  });

  it("fails a script path that does not exist", () => {
    const without = (gone: string) => ({
      ...TREE,
      exists: (p: string) => p !== gone && TREE.exists(p),
    });
    expect(check(CI, RELEASE, without("scripts/release/src/check-tag.ts")).failures).toEqual([
      "release.yml: jobs.check step 4: scripts/release/src/check-tag.ts does not exist",
    ]);
    expect(check(CI, RELEASE, without("scripts/release/src/publish.ts")).failures).toEqual([
      "release.yml: jobs.publish step 4: scripts/release/src/publish.ts does not exist",
    ]);
    // pnpm <script> runs a root script, and each node path of the script must exist.
    const scripts = (s: Record<string, string>) => ({ ...TREE, scripts: s });
    expect(check(CI, RELEASE, scripts({})).failures).toEqual([
      "ci.yml: jobs.check step 5: pnpm lint is not a root script of package.json",
      "ci.yml: jobs.check step 6: pnpm release:check is not a root script of package.json",
      "release.yml: jobs.check step 7: pnpm release:check is not a root script of package.json",
    ]);
    expect(
      check(CI, RELEASE, scripts({ "release:check": "node scripts/release/src/gone.ts" })).failures,
    ).toEqual([
      "ci.yml: jobs.check step 5: pnpm lint is not a root script of package.json",
      "ci.yml: jobs.check step 6: pnpm release:check runs scripts/release/src/gone.ts, which does not exist",
      "release.yml: jobs.check step 7: pnpm release:check runs scripts/release/src/gone.ts, which does not exist",
    ]);
  });

  it("holds release-check.ts, which Task 14 adds, to the exists rule", () => {
    // Task 14 added release-check.ts and removed the last entry of LATER, so
    // the list went with it. Each node path of a run line and of a root script now exists.
    expect(TREE.exists("scripts/release/src/release-check.ts")).toBe(true);
    expect(check(CI, RELEASE).failures).toEqual([]);
    const without = (gone: string) => ({
      ...TREE,
      exists: (p: string) => p !== gone && TREE.exists(p),
    });
    expect(check(CI, RELEASE, without("scripts/release/src/release-check.ts")).failures).toEqual([
      "ci.yml: jobs.check step 6: pnpm release:check runs scripts/release/src/release-check.ts, which does not exist",
      "release.yml: jobs.check step 7: pnpm release:check runs scripts/release/src/release-check.ts, which does not exist",
    ]);
  });

  it("fails when it reads zero files", () => {
    const r = checkWorkflows({ files: [], tree: TREE });
    expect(r.failures).toEqual([
      "ci.yml: the file is missing",
      "release.yml: the file is missing",
      "facts-age.yml: the file is missing",
      "release-dry-run.yml: the file is missing",
      "read 0 files",
    ]);
    expect(summaryLine(r)).toBe("check-workflows: FAIL files=0 uses=0 pinned=0 failures=5");
    // A fifth workflow has no rules here, so it fails.
    expect(
      checkWorkflows({
        files: [
          { name: "ci.yml", text: CI },
          { name: "deploy.yml", text: CI },
          { name: "facts-age.yml", text: FACTS },
          { name: "release-dry-run.yml", text: DRY },
          { name: "release.yml", text: RELEASE },
        ],
        tree: TREE,
      }).failures,
    ).toEqual(["deploy.yml: another workflow; a workflow needs its rules in check-workflows"]);
  });

  it("reads the four files of the tree", () => {
    expect(entry(root)).toEqual({
      lines: ["check-workflows: PASS files=4 uses=29 pinned=29 failures=0"],
      code: 0,
    });
  });
});
