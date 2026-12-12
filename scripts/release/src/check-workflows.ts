import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  COPY_BUILD,
  COPY_CHECK_PACK,
  COPY_INSTALL,
  COPY_PREPARE,
  packCommand,
  RELEASE_COPY_MARKER,
  RELEASED_FILTERS_SHELL,
  RELEASED_NAMES_SHELL,
  shellLine,
  TAG_DRY_RUN_LINE,
} from "./lib/release-copy.ts";
import {
  CI_FILE,
  DRY_RUN_FILE,
  ENVIRONMENT,
  FACTS_FILE,
  NODE_FLOOR,
  PACKAGE_NODES,
  TAG_PREFIX,
  TRANSPORT_NODES,
  WORKFLOW_FILE,
} from "./lib/release-facts.ts";
import { type Report, reportLines, requireCounts } from "./lib/report.ts";

/** One value of the YAML subset of the two workflows, with the line where it starts. */
export type YamlNode =
  | { kind: "map"; line: number; entries: Record<string, YamlNode> }
  | { kind: "list"; line: number; items: YamlNode[] }
  | { kind: "scalar"; line: number; value: string | null; comment: string | null };

/** A form outside the YAML subset. The check refuses the file. */
export class YamlForm extends Error {}

const KEY = /^([A-Za-z0-9_-]+):(?: (.*))?$/;
const isItem = (text: string) => text === "-" || text.startsWith("- ");
const indentOf = (line: string) => line.length - line.trimStart().length;
const isBlank = (line: string) => line.trim() === "" || line.trimStart().startsWith("#");

/**
 * Reads the YAML subset that the two workflows use. The subset has block
 * mappings with plain keys, block lists, and "|" blocks. It has plain and
 * quoted scalars with a comment, and the flow forms {} and ["a", "b"]. Every
 * other form throws, so a form that this reader does not know never passes
 * unread.
 */
export function readYaml(text: string): YamlNode {
  const lines = text.split("\n");
  if (lines[lines.length - 1] === "") lines.pop();
  lines.forEach((line, i) => {
    if (line.includes("\t")) throw new YamlForm(`line ${i + 1}: a tab`);
    if (/^(---|\.\.\.)\s*$/.test(line)) throw new YamlForm(`line ${i + 1}: a document marker`);
  });
  let i = 0;
  const skip = () => {
    while (i < lines.length && isBlank(lines[i] ?? "")) i++;
  };
  const current = () => lines[i] ?? "";

  function scalar(rest: string, line: number): YamlNode {
    if (/^[&*!]/.test(rest)) throw new YamlForm(`line ${line}: an anchor, an alias, or a tag`);
    const tail = (after: string): string | null => {
      const t = after.trim();
      if (t === "") return null;
      if (!t.startsWith("#")) throw new YamlForm(`line ${line}: text after a closed value`);
      return t.slice(1).trim();
    };
    const quote = rest.charAt(0);
    if (quote === '"' || quote === "'") {
      const end = rest.indexOf(quote, 1);
      if (end === -1) throw new YamlForm(`line ${line}: a quoted value with no end`);
      const value = rest.slice(1, end);
      if (value.includes("\\")) throw new YamlForm(`line ${line}: an escape in a quoted value`);
      return { kind: "scalar", line, value, comment: tail(rest.slice(end + 1)) };
    }
    if (rest.startsWith("{")) {
      if (!/^\{\}(\s|$)/.test(rest))
        throw new YamlForm(`line ${line}: a flow mapping other than {}`);
      tail(rest.slice(2));
      return { kind: "map", line, entries: {} };
    }
    if (rest.startsWith("[")) {
      const end = rest.indexOf("]");
      if (end === -1) throw new YamlForm(`line ${line}: a flow list with no end`);
      const inner = rest.slice(1, end).trim();
      if (/[[\]{}]/.test(inner)) throw new YamlForm(`line ${line}: a flow form inside a flow list`);
      tail(rest.slice(end + 1));
      const items = inner === "" ? [] : inner.split(",").map((part) => scalar(part.trim(), line));
      return { kind: "list", line, items };
    }
    if (/^[>|]/.test(rest)) throw new YamlForm(`line ${line}: a block scalar other than |`);
    const at = rest.indexOf(" #");
    const value = (at === -1 ? rest : rest.slice(0, at)).trim();
    if (value.includes(": ")) throw new YamlForm(`line ${line}: a mapping on one line`);
    return { kind: "scalar", line, value, comment: at === -1 ? null : rest.slice(at + 2).trim() };
  }

  /** The value after `key:` with nothing on its line: a deeper block, or null. */
  function deeper(indent: number, line: number): YamlNode {
    skip();
    if (i < lines.length && indentOf(current()) > indent) return block(indentOf(current()));
    return { kind: "scalar", line, value: null, comment: null };
  }

  /** A "|" block: each deeper line, without its common indent, with one line end. */
  function literal(indent: number): string {
    const body: string[] = [];
    while (i < lines.length && (current().trim() === "" || indentOf(current()) > indent)) {
      body.push(current());
      i++;
    }
    while (body.length > 0 && (body[body.length - 1] ?? "").trim() === "") body.pop();
    const cut = Math.min(...body.filter((l) => l.trim() !== "").map(indentOf));
    return body.map((l) => l.slice(cut)).join("\n") + (body.length > 0 ? "\n" : "");
  }

  function map(indent: number): YamlNode {
    const node: YamlNode = { kind: "map", line: i + 1, entries: {} };
    for (skip(); i < lines.length; skip()) {
      const at = indentOf(current());
      if (at < indent) break;
      const line = i + 1;
      if (at > indent) throw new YamlForm(`line ${line}: an indent that no key opens`);
      const text = current().slice(at);
      if (isItem(text)) throw new YamlForm(`line ${line}: a list item beside a key`);
      const m = KEY.exec(text);
      if (m === null) throw new YamlForm(`line ${line}: a line that is not key: value`);
      const key = m[1] ?? "";
      if (key === "__proto__") throw new YamlForm(`line ${line}: the key __proto__`);
      if (Object.hasOwn(node.entries, key))
        throw new YamlForm(`line ${line}: the key ${key} again`);
      const rest = (m[2] ?? "").trim();
      i++;
      if (rest === "") node.entries[key] = deeper(indent, line);
      else if (rest === "|")
        node.entries[key] = { kind: "scalar", line, value: literal(indent), comment: null };
      else node.entries[key] = scalar(rest, line);
    }
    return node;
  }

  function list(indent: number): YamlNode {
    const node: YamlNode = { kind: "list", line: i + 1, items: [] };
    for (skip(); i < lines.length; skip()) {
      const at = indentOf(current());
      if (at < indent) break;
      const line = i + 1;
      if (at > indent) throw new YamlForm(`line ${line}: an indent that no item opens`);
      const text = current().slice(at);
      if (!isItem(text)) throw new YamlForm(`line ${line}: a key beside a list item`);
      const rest = text.slice(2).trim();
      if (rest === "") {
        i++;
        node.items.push(deeper(indent, line));
      } else if (KEY.test(rest)) {
        // The first key of a mapping item sits on the line of its "-".
        lines[i] = `${" ".repeat(indent + 2)}${rest}`;
        node.items.push(map(indent + 2));
      } else {
        i++;
        node.items.push(scalar(rest, line));
      }
    }
    return node;
  }

  function block(indent: number): YamlNode {
    skip();
    return isItem(current().slice(indent)) ? list(indent) : map(indent);
  }

  skip();
  if (i >= lines.length) throw new YamlForm("line 1: an empty file");
  if (indentOf(current()) !== 0) throw new YamlForm(`line ${i + 1}: an indent at the top`);
  // block(0) reads to the end of the file, because no line has an indent below 0.
  const root = block(0);
  if (root.kind !== "map") throw new YamlForm("line 1: a top that is not a mapping");
  return root;
}

/** A JavaScript form of a YAML value: null, a string, a list, or a mapping. */
type Shape = null | string | Shape[] | { [key: string]: Shape };

/** True when `node` is exactly `shape`: the same keys, the same items, the same values. */
function same(node: YamlNode | undefined, shape: Shape): boolean {
  if (node === undefined) return false;
  if (shape === null || typeof shape === "string")
    return node.kind === "scalar" && node.value === shape;
  if (Array.isArray(shape))
    return (
      node.kind === "list" &&
      node.items.length === shape.length &&
      shape.every((s, k) => same(node.items[k], s))
    );
  if (node.kind !== "map") return false;
  const keys = Object.keys(shape);
  return (
    Object.keys(node.entries).length === keys.length &&
    keys.every((k) => same(node.entries[k], shape[k] ?? null))
  );
}

const entriesOf = (node: YamlNode | undefined): Record<string, YamlNode> =>
  node?.kind === "map" ? node.entries : {};
const scalarOf = (node: YamlNode | undefined): string | null | undefined =>
  node?.kind === "scalar" ? node.value : undefined;

/**
 * The --base of ci.yml: the base branch of a pull request through the env of
 * GitHub, or main on a push to main. GitHub sets GITHUB_BASE_REF only on a
 * pull_request event (docs.github.com, variables, read 2026-10-30).
 */
// biome-ignore lint/suspicious/noTemplateCurlyInString: a shell expansion of the run line, not a template.
export const CI_BASE = '"origin/${GITHUB_BASE_REF:-main}"';

/** The release copy of release.yml, where prepare, the build, and the pack run. */
// biome-ignore lint/suspicious/noTemplateCurlyInString: a GitHub Actions expression, not a template.
const COPY = "${{ runner.temp }}/release-copy";

interface Step {
  /** The action, owner/repo, of a uses step. */
  uses?: string;
  /** The text of a run step, without its last line end. */
  run?: string;
  /** The name of the step. A step with no name here has no name key. */
  name?: string;
  /** A run step in the release copy. */
  copy?: true;
  /** A checkout with the full history (fetch-depth: 0). */
  history?: true;
  /**
   * The exact Node of a setup-node step that tests an old Node. Without it, the
   * step keeps the floor rule: any full version at or above NODE_FLOOR.
   */
  node?: string;
  /** The id of a step whose output a job output reads. */
  id?: string;
  /** The env of the step, each value exact. */
  env?: Record<string, string>;
  /** The step has `if: ${{ !cancelled() }}`: it runs also after a failed step. */
  goOn?: true;
}

/**
 * The if of a step that runs after a failed step (ruling J21 of plan q2,
 * 2026-12-12). A failed step still fails the job. `!cancelled()` and not
 * `always()`: always() runs also after a cancel of the run (the status check
 * functions of GitHub expressions; from the docs of GitHub as known, not read
 * again on 2026-12-12).
 */
// biome-ignore lint/suspicious/noTemplateCurlyInString: a GitHub Actions expression, not a template.
const GO_ON = "${{ !cancelled() }}";

const checkout = (history: boolean): Step =>
  history ? { uses: "actions/checkout", history: true } : { uses: "actions/checkout" };
const PNPM: Step = { uses: "pnpm/action-setup" };
const NODE: Step = { uses: "actions/setup-node" };

/** The keys of each job, and its steps in order. */
interface Job {
  keys: string[];
  steps: Step[];
  /** The outputs of the job, each value exact. */
  outputs?: Record<string, string>;
}

/**
 * The SHA-256 list of the job check, from check-pack, as a job output
 * (ruling 67 of plan 12j, Low 4). The job publish reads it through env, so a
 * replaced artifact cannot bring its own list.
 */
// biome-ignore lint/suspicious/noTemplateCurlyInString: a GitHub Actions expression, not a template.
const SUMS_OUTPUT = "${{ steps.sums.outputs.sums }}";
// biome-ignore lint/suspicious/noTemplateCurlyInString: a GitHub Actions expression, not a template.
const SUMS_ENV = "${{ needs.check.outputs.sums }}";

/**
 * The env of each release:check step. Turbo runs 10 tasks at once by default.
 * On the 4 cores of a GitHub runner, 9 test tasks failed on timers on 2026-11-13
 * (27 minutes 15 seconds, no defect in the code). One value for both files, so
 * the two steps cannot drift.
 */
const CHECK_ENV = { TURBO_CONCURRENCY: "2" };

/**
 * The schedule of facts-age.yml: each Monday at 05:23 UTC. A week holds the
 * warning well inside its 30 days of notice.
 */
export const FACTS_CRON = "23 5 * * 1";

/**
 * The install of the job check of release.yml and of release-dry-run.yml,
 * and the warm step: the metadata cache for the offline smoke installs of the
 * dry run. A frozen install leaves it empty on a new runner (read on
 * 2026-11-16). On 2026-12-12, a store with only the versions of the lockfile
 * and this cache installed the five scaffolds of the smoke offline, so the
 * step needs no install of the scaffolds (fix round 1 of Task 6, ruling T3).
 */
const INSTALL_STEPS: Step[] = [
  { run: "pnpm install --frozen-lockfile" },
  {
    name: "Warm the metadata cache",
    run: [
      'mkdir "$RUNNER_TEMP/warm"',
      'git archive HEAD | tar -x -C "$RUNNER_TEMP/warm"',
      'rm "$RUNNER_TEMP/warm/pnpm-lock.yaml"',
      'cd "$RUNNER_TEMP/warm"',
      "pnpm install --lockfile-only --ignore-scripts",
    ].join("\n"),
  },
];

/**
 * The release copy, its build and pack, check-pack, and the dry run of the
 * tarballs: the same steps in release.yml and release-dry-run.yml.
 */
const COPY_STEPS: Step[] = [
  {
    name: "Make the release copy",
    run: [
      'mkdir "$RUNNER_TEMP/release-copy"',
      'git archive HEAD | tar -x -C "$RUNNER_TEMP/release-copy"',
      `touch "$RUNNER_TEMP/release-copy/${RELEASE_COPY_MARKER}"`,
    ].join("\n"),
  },
  // The commands of the release copy come from src/lib/release-copy.ts,
  // which the dry run also runs (ruling 21 of plan 12j).
  { run: shellLine(COPY_INSTALL), copy: true },
  { name: "Prepare the manifests", run: shellLine(COPY_PREPARE), copy: true },
  { run: `${shellLine(COPY_BUILD)} ${RELEASED_FILTERS_SHELL}`, copy: true },
  {
    name: "Pack each released package",
    run: [
      "mkdir out",
      `for name in ${RELEASED_NAMES_SHELL}; do`,
      `  ${shellLine(packCommand('"$name"', '"$PWD/out"'))}`,
      "done",
    ].join("\n"),
    copy: true,
  },
  { run: `${shellLine(COPY_CHECK_PACK)} --sums out/SHA256SUMS out/*.tgz`, copy: true },
  // The smoke and both publish dry runs read these tarballs (ruling 67 of plan 12j, Major 1).
  // The step runs in the checkout, so the test servers find their worktree, and the smoke
  // gets the Postgres of the run (Task 6 of the tutorials plan).
  { name: "Dry run the tarballs", run: TAG_DRY_RUN_LINE },
];

/**
 * The jobs of each file. A key that this table does not name fails. A step
 * that is gone, new, or moved fails too. So a change of a workflow changes
 * this table in the same commit. The comment above each step in the workflow
 * says what breaks without it.
 */
const JOBS: Record<string, Record<string, Job>> = {
  [CI_FILE]: {
    check: {
      keys: ["runs-on", "timeout-minutes", "steps"],
      steps: [
        checkout(true),
        PNPM,
        NODE,
        { run: "pnpm install --frozen-lockfile" },
        // Biome on each pull request (ruling 65 of plan 12j).
        { run: "pnpm lint" },
        // The base branch of a pull request, or main on a push (ruling 67 of plan 12j, Minor 3).
        {
          run: `pnpm release:check --no-osv --no-dry-run --base ${CI_BASE}`,
          env: CHECK_ENV,
        },
      ],
    },
    // The secret scan of the whole history. No pnpm and no install: the script
    // needs only Node and the git history.
    leaks: {
      keys: ["runs-on", "timeout-minutes", "steps"],
      steps: [checkout(true), NODE, { run: "node scripts/secret-scan.mjs" }],
    },
    // The built packages on each Node that their engines promise. One job and
    // no matrix: a matrix needs an expression in node-version, and gives a job
    // name for each version, so the owner must require each one. Each Node
    // after the first has GO_ON: a failed Node must not hide the line of a
    // later Node (ruling J21 of plan q2).
    "node-versions": {
      keys: ["runs-on", "timeout-minutes", "steps"],
      steps: [
        checkout(false),
        PNPM,
        NODE,
        { run: "pnpm install --frozen-lockfile" },
        { run: 'pnpm turbo run build --force --filter="./packages/*"' },
        ...PACKAGE_NODES.flatMap((node, k): Step[] => {
          const goOn: Pick<Step, "goOn"> = k === 0 ? {} : { goOn: true };
          return [
            { ...NODE, node, ...goOn },
            { run: `node scripts/node-versions.mjs ${node}`, ...goOn },
          ];
        }),
        // Ruling J32: the official build of each version that only Homebrew had
        // measured, for the transport part only, also after a failed Node.
        ...TRANSPORT_NODES.flatMap((node): Step[] => [
          { ...NODE, node, goOn: true },
          { run: `node scripts/node-versions.mjs ${node} --transport`, goOn: true },
        ]),
      ],
    },
  },
  // The fact checks of the compare pages, 30 days ahead (ruling S8 of the site
  // update, 2026-12-12). A full build of the site, then the four checks. No
  // full history: the checks read the files that git tracks, not the log.
  [FACTS_FILE]: {
    facts: {
      keys: ["runs-on", "timeout-minutes", "steps"],
      steps: [
        checkout(false),
        PNPM,
        NODE,
        { run: "pnpm install --frozen-lockfile" },
        { run: "pnpm turbo run build --force --filter=@authtempo/site" },
        { run: "node apps/site/scripts/check-facts-ahead.ts" },
      ],
    },
  },
  [WORKFLOW_FILE]: {
    check: {
      keys: ["runs-on", "timeout-minutes", "permissions", "outputs", "steps"],
      outputs: { sums: SUMS_OUTPUT },
      steps: [
        checkout(true),
        PNPM,
        NODE,
        { name: "Check the tag", run: 'node scripts/release/src/check-tag.ts "$GITHUB_REF_NAME"' },
        ...INSTALL_STEPS,
        // A tag checkout has no local main (ruling 16 of plan 12j). The step
        // "Dry run the tarballs" runs the scaffold part of the smoke one time
        // on the tarballs that npm receives, so this dry run skips it (ruling
        // T2 of fix round 1 of Task 6). Only this step gives --no-scaffolds.
        { run: "pnpm release:check --base origin/main --no-scaffolds", env: CHECK_ENV },
        ...COPY_STEPS,
        {
          name: "Export the SHA-256 list",
          id: "sums",
          run: [
            "{",
            '  echo "sums<<SHA256SUMS_END"',
            "  cat out/SHA256SUMS",
            '  echo "SHA256SUMS_END"',
            '} >> "$GITHUB_OUTPUT"',
          ].join("\n"),
          copy: true,
        },
        { uses: "actions/upload-artifact" },
      ],
    },
    publish: {
      keys: ["needs", "runs-on", "timeout-minutes", "environment", "permissions", "steps"],
      steps: [
        checkout(false),
        NODE,
        { uses: "actions/download-artifact" },
        {
          run: "node scripts/release/src/publish.ts out",
          env: { RELEASE_SHA256SUMS: SUMS_ENV },
        },
      ],
    },
  },
  // The job check of release.yml with no tag, no release:check, and no
  // publish: the same install, warm step, build, pack, and dry run of the
  // tarballs, from the two lists above, so the two files cannot drift (ruling
  // T3 of fix round 1 of Task 6). A person runs it on the version branch.
  [DRY_RUN_FILE]: {
    "dry-run": {
      keys: ["runs-on", "timeout-minutes", "steps"],
      steps: [checkout(false), PNPM, NODE, ...INSTALL_STEPS, ...COPY_STEPS],
    },
  },
};

/** The top-level keys of each file. Any other key, such as defaults or env, fails. */
const TOP_KEYS = ["name", "on", "permissions", "jobs"];

/**
 * The with keys of each action. Any other key fails, because a key such as
 * repository, ref, or run-id makes the step read another source.
 */
const WITH_KEYS: Record<string, (step: Step | undefined) => string[]> = {
  "actions/checkout": (step) =>
    step?.history === true ? ["fetch-depth", "persist-credentials"] : ["persist-credentials"],
  "actions/setup-node": () => ["node-version", "package-manager-cache"],
  "pnpm/action-setup": () => [],
  "actions/upload-artifact": () => ["name", "path", "if-no-files-found"],
  "actions/download-artifact": () => ["name", "path"],
};

/** The reason of a with key that the rule refuses, where the key has a known effect. */
const WITH_REASONS: Record<string, string> = {
  "registry-url": "it writes an .npmrc for a token",
  cache: "a cache is never evidence",
  version: "the packageManager field of package.json is the one source",
};

/** The files of the checkout and the root scripts of package.json. The test replaces both. */
export interface Tree {
  exists(path: string): boolean;
  scripts: Record<string, string>;
}

/** The pnpm commands of the workflows that are not root scripts. */
const PNPM_COMMANDS = ["install", "turbo"];

const nodePaths = (text: string) =>
  [...text.matchAll(/\bnode\s+([\w./-]+)/g)].map((m) => m[1] ?? "");

/**
 * The failures of one run line whose script file does not exist. A missing
 * file fails on the release day, so it fails here first.
 */
function pathFailures(run: string, tree: Tree): string[] {
  const out: string[] = [];
  for (const path of nodePaths(run)) if (!tree.exists(path)) out.push(`${path} does not exist`);
  for (const m of run.matchAll(/\bpnpm\s+([^\s-]\S*)/g)) {
    const name = m[1] ?? "";
    if (PNPM_COMMANDS.includes(name)) continue;
    const script = tree.scripts[name];
    if (script === undefined) out.push(`pnpm ${name} is not a root script of package.json`);
    else
      for (const path of nodePaths(script))
        if (!tree.exists(path)) out.push(`pnpm ${name} runs ${path}, which does not exist`);
  }
  return out;
}

/** The jobs of each file, and the one job that may mint an OIDC token. */
const PUBLISH_JOB = "publish";

const PIN = /^([\w.-]+\/[\w.-]+)@([0-9a-f]{40})$/;
const VERSION = /^\d+\.\d+\.\d+$/;
const PUBLISH_COMMAND = /\b(?:npm|pnpm|yarn|changeset)\s+publish\b/;

/**
 * A run line that starts containers. release-check starts the test servers
 * of the checkout through scripts/test-servers.mjs, so a docker step starts
 * a set that no test reads: a step that silently does nothing (ruling 50 of
 * plan 12j).
 */
const DOCKER_COMMAND = /\bdocker\b/;
const TOKEN = /\bsecrets\b|\bgithub\.token\b|\bGITHUB_TOKEN\b|NODE_AUTH_TOKEN|NPM_TOKEN|_authToken/;

/** -1, 0, or 1 for two versions of the form x.y.z. */
function compare(a: string, b: string): number {
  const pa = a.split(".").map(Number);
  const pb = b.split(".").map(Number);
  for (let k = 0; k < 3; k++) {
    const d = (pa[k] ?? 0) - (pb[k] ?? 0);
    if (d !== 0) return Math.sign(d);
  }
  return 0;
}

/** The rules of the `with` keys of one uses step. */
function checkWith(action: string, step: Step | undefined, w: Record<string, YamlNode>): string[] {
  const out: string[] = [];
  const allowed = WITH_KEYS[action]?.(step) ?? [];
  for (const key of Object.keys(w))
    if (!allowed.includes(key))
      out.push(
        `${action} has the with key ${key}; ${WITH_REASONS[key] ?? "the rule names no such key"}`,
      );
  if (action === "actions/checkout") {
    if (scalarOf(w["persist-credentials"]) !== "false")
      out.push("the checkout keeps its token in the git config");
    if (step?.history === true && scalarOf(w["fetch-depth"]) !== "0")
      out.push("the checkout has no full history (fetch-depth: 0)");
  } else if (action === "actions/setup-node") {
    const v = scalarOf(w["node-version"]) ?? "";
    if (step?.node !== undefined) {
      // An old Node is the subject of this step, so the version is exact.
      if (v !== step.node)
        out.push(`node-version ${v} is not ${step.node}, the version of the step`);
    } else if (!VERSION.test(v) || compare(v, NODE_FLOOR) < 0)
      out.push(`node-version ${v} is not a full version at or above ${NODE_FLOOR}`);
    if (scalarOf(w["package-manager-cache"]) !== "false")
      out.push("the setup-node cache is on; a cache is never evidence");
  } else if (action === "actions/upload-artifact") {
    if (
      scalarOf(w.name) !== "tarballs" ||
      scalarOf(w.path) !== `${COPY}/out/` ||
      scalarOf(w["if-no-files-found"]) !== "error"
    )
      out.push(
        `the upload is not the artifact tarballs of ${COPY}/out/ with if-no-files-found: error`,
      );
  } else if (action === "actions/download-artifact") {
    if (scalarOf(w.name) !== "tarballs" || scalarOf(w.path) !== "out")
      out.push("the download is not the artifact tarballs in out");
  }
  return out;
}

function checkJob(
  file: string,
  name: string,
  job: YamlNode,
  tree: Tree,
  counts: { uses: number; pinned: number },
  fail: (message: string) => void,
): void {
  const at = `jobs.${name}`;
  const e = entriesOf(job);
  const rule = JOBS[file]?.[name] ?? { keys: [], steps: [] };
  for (const key of Object.keys(e))
    if (!rule.keys.includes(key)) fail(`${at}: the key ${key} is not in the rule of the job`);
  const runsOn = e["runs-on"];
  if (runsOn?.kind !== "scalar") fail(`${at}: runs-on is not one label`);
  else if (!/^ubuntu-\d+\.\d+$/.test(runsOn.value ?? ""))
    fail(`${at}: runs-on ${runsOn.value} is not an ubuntu-<version> runner of GitHub`);
  // The timer of vitest cannot end a sync spawn, so the job limit is the last
  // guard of a hung step. The default of GitHub is 360 minutes (read 2026-11-03).
  if (!/^[1-9]\d*$/.test(scalarOf(e["timeout-minutes"]) ?? ""))
    fail(`${at}: timeout-minutes is not a whole number of minutes above 0`);

  if (rule.outputs !== undefined && !same(e.outputs, rule.outputs))
    fail(`${at}: the outputs are not ${JSON.stringify(rule.outputs)}`);

  const publishJob = file === WORKFLOW_FILE && name === PUBLISH_JOB;
  if (publishJob) {
    if (!same(e.permissions, { "id-token": "write", contents: "read" }))
      fail(`${at}: the permissions are not { id-token: write, contents: read }`);
    if (!same(e.environment, ENVIRONMENT)) fail(`${at}: the environment is not ${ENVIRONMENT}`);
    if (!same(e.needs, "check")) fail(`${at}: needs is not check`);
  } else if (e.permissions !== undefined) {
    if (e.permissions.kind !== "map") fail(`${at}: the permissions are not a mapping`);
    for (const [key, value] of Object.entries(entriesOf(e.permissions))) {
      if (key === "id-token")
        fail(`${at}: id-token: write; only jobs.${PUBLISH_JOB} may mint a token`);
      else if (key !== "contents")
        fail(`${at}: the permission ${key}; a job here reads only contents`);
      else if (scalarOf(value) !== "read")
        fail(`${at}: the permission ${key}: ${scalarOf(value)}; a job here only reads`);
    }
  }

  const steps = e.steps?.kind === "list" ? e.steps.items : [];
  steps.forEach((node, k) => {
    const s = entriesOf(node);
    const where = `${at} step ${k + 1}`;
    const uses = scalarOf(s.uses);
    if (typeof uses === "string") {
      counts.uses++;
      const pin = PIN.exec(uses);
      if (pin === null) fail(`${where}: ${uses} is not pinned to a 40-character commit SHA`);
      else {
        counts.pinned++;
        const comment = s.uses?.kind === "scalar" ? s.uses.comment : null;
        if (!/^v\d+\.\d+\.\d+$/.test(comment ?? ""))
          fail(`${where}: ${uses} has no version comment # v<major>.<minor>.<patch>`);
      }
      const action = uses.split("@")[0] ?? "";
      for (const message of checkWith(action, rule.steps[k], entriesOf(s.with)))
        fail(`${where}: ${message}`);
    }
    const run = scalarOf(s.run);
    if (typeof run === "string") {
      if (run.includes("${{"))
        fail(`${where}: an expression in a run line; pass the value through env`);
      if (PUBLISH_COMMAND.test(run))
        fail(`${where}: a publish command outside node scripts/release/src/publish.ts`);
      if (DOCKER_COMMAND.test(run))
        fail(
          `${where}: a docker command; release-check starts the test servers through scripts/test-servers.mjs`,
        );
      for (const message of pathFailures(run, tree)) fail(`${where}: ${message}`);
    }
  });

  if (steps.length !== rule.steps.length) {
    fail(`${at}: ${steps.length} steps, not the ${rule.steps.length} steps of the rule`);
    return;
  }
  steps.forEach((node, k) => {
    const want = rule.steps[k];
    if (want === undefined) return;
    const s = entriesOf(node);
    const label = want.uses ?? want.name ?? want.run ?? "";
    const uses = scalarOf(s.uses);
    const run = scalarOf(s.run);
    const ok =
      want.uses !== undefined
        ? typeof uses === "string" && uses.split("@")[0] === want.uses && run === undefined
        : typeof run === "string" && run.replace(/\n$/, "") === want.run && uses === undefined;
    if (!ok) {
      fail(`${at}: step ${k + 1} is not ${label}`);
      return;
    }
    // A key such as if, continue-on-error, env, or shell changes what the step does.
    const keys = want.uses !== undefined ? ["uses", "with"] : ["run"];
    if (want.name !== undefined) keys.push("name");
    if (want.copy === true) keys.push("working-directory");
    if (want.id !== undefined) keys.push("id");
    if (want.env !== undefined) keys.push("env");
    if (want.goOn === true) keys.push("if");
    for (const key of Object.keys(s))
      if (!keys.includes(key))
        fail(`${at} step ${k + 1}: the key ${key} is not in the rule of the step`);
    if (want.name !== undefined && scalarOf(s.name) !== want.name)
      fail(`${at}: step ${k + 1} is not named ${want.name}`);
    if (want.copy === true && scalarOf(s["working-directory"]) !== COPY)
      fail(`${at}: step ${k + 1} is not in the release copy`);
    if (want.id !== undefined && scalarOf(s.id) !== want.id)
      fail(`${at}: the id of step ${k + 1} is not ${want.id}`);
    if (want.env !== undefined && !same(s.env, want.env))
      fail(`${at}: the env of step ${k + 1} is not ${JSON.stringify(want.env)}`);
    if (want.goOn === true && scalarOf(s.if) !== GO_ON)
      fail(`${at}: step ${k + 1} does not run after a failed step: its if is not ${GO_ON}`);
  });
}

function checkFile(
  file: string,
  text: string,
  tree: Tree,
  counts: { uses: number; pinned: number },
  fail: (message: string) => void,
): void {
  text.split("\n").forEach((line, k) => {
    if (!line.trimStart().startsWith("#") && TOKEN.test(line))
      fail(`line ${k + 1}: a token or a secret; trusted publishing uses no token`);
  });
  let root: YamlNode;
  try {
    root = readYaml(text);
  } catch (error) {
    if (!(error instanceof YamlForm)) throw error;
    fail(error.message);
    return;
  }
  const top = entriesOf(root);
  for (const key of Object.keys(top))
    if (!TOP_KEYS.includes(key)) fail(`the top-level key ${key} is not in the rule`);

  const on = top.on;
  for (const trigger of ["pull_request_target", "workflow_run"])
    if (entriesOf(on)[trigger] !== undefined)
      fail(`the trigger ${trigger} runs with the secrets of the repository`);
  if (file === CI_FILE) {
    if (!same(on, { pull_request: null, push: { branches: ["main"] } }))
      fail('on is not { pull_request, push: { branches: ["main"] } }');
  } else if (file === FACTS_FILE) {
    // A run on a pull request would fail the pull request 30 days early.
    if (!same(on, { schedule: [{ cron: FACTS_CRON }], workflow_dispatch: null }))
      fail(`on is not { schedule: [{ cron: "${FACTS_CRON}" }], workflow_dispatch }`);
  } else if (file === DRY_RUN_FILE) {
    // A person starts it on the version branch. A run on each push or a
    // schedule would spend a runner hour with no release to prove.
    if (!same(on, { workflow_dispatch: null })) fail("on is not { workflow_dispatch }");
  } else if (!same(on, { push: { tags: [`${TAG_PREFIX}*`] } }))
    fail(`on is not { push: { tags: ["${TAG_PREFIX}*"] } }`);

  const permissions = top.permissions;
  if (file === CI_FILE || file === FACTS_FILE || file === DRY_RUN_FILE) {
    if (!same(permissions, { contents: "read" }))
      fail("the top-level permissions are not { contents: read }");
  } else if (!same(permissions, {})) fail("the top-level permissions are not {}");
  if (entriesOf(permissions)["id-token"] !== undefined)
    fail(`id-token: write at the top level; only jobs.${PUBLISH_JOB} may mint a token`);

  const jobs = entriesOf(top.jobs);
  const want = Object.keys(JOBS[file] ?? {});
  if (Object.keys(jobs).join(",") !== want.join(",")) fail(`the jobs are not ${want.join(", ")}`);
  for (const [name, job] of Object.entries(jobs)) checkJob(file, name, job, tree, counts, fail);
}

/**
 * The rules of spec 33 item 5 over the four workflows: ci.yml, release.yml,
 * facts-age.yml (ruling S8 of the site update), and release-dry-run.yml (fix
 * round 1 of Task 6 of the tutorials plan). Each action is pinned to
 * a commit SHA with its version. The triggers and the permissions are the
 * least, and only the job publish has id-token: write and the environment.
 * Each runner is GitHub-hosted, and each job has a time limit. No run line
 * holds an expression, and no line names a token. Each level holds only the
 * keys of its rule, each step is in its order, and each script file exists.
 */
export function checkWorkflows(input: {
  files: { name: string; text: string }[];
  tree: Tree;
}): Report {
  const failures: string[] = [];
  const counts = { files: 0, uses: 0, pinned: 0 };
  const names = input.files.map((f) => f.name);
  const known = [CI_FILE, WORKFLOW_FILE, FACTS_FILE, DRY_RUN_FILE];
  for (const file of known)
    if (!names.includes(file)) failures.push(`${file}: the file is missing`);
  for (const { name, text } of input.files) {
    counts.files++;
    const fail = (message: string) => failures.push(`${name}: ${message}`);
    if (!known.includes(name)) {
      fail(`another workflow; a workflow needs its rules in check-workflows`);
      continue;
    }
    checkFile(name, text, input.tree, counts, fail);
  }
  return requireCounts({ name: "check-workflows", counts, failures, notes: [] }, ["files"]);
}

/** Each file of .github/workflows/ under `root`, the files of `root`, and its root scripts. */
export function readInput(root: string): {
  files: { name: string; text: string }[];
  tree: Tree;
} {
  const dir = join(root, ".github/workflows");
  const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as {
    scripts?: Record<string, string>;
  };
  const tree: Tree = {
    exists: (path) => existsSync(join(root, path)),
    scripts: manifest.scripts ?? {},
  };
  if (!existsSync(dir)) return { files: [], tree };
  return {
    files: readdirSync(dir)
      .sort()
      .map((name) => ({ name, text: readFileSync(join(dir, name), "utf8") })),
    tree,
  };
}

/** Runs the check on the checkout at `root`, and returns the lines to print and the exit code. */
export function entry(root: string): { lines: string[]; code: number } {
  const report = checkWorkflows(readInput(root));
  return { lines: reportLines(report), code: report.failures.length > 0 ? 1 : 0 };
}

if (import.meta.main) {
  const { lines, code } = entry(fileURLToPath(new URL("../../../", import.meta.url)));
  for (const line of lines) console.log(line);
  process.exit(code);
}
