import { existsSync, readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { checkResources, DEMO_PATH } from "../../../apps/site/scripts/check-resources.ts";
import { RESOURCES_EMPTY } from "../../../apps/site/src/data/unpublished.ts";
import { MAX_AGE_DAYS } from "../src/check-guides.ts";
import { checkTag } from "../src/check-tag.ts";
import { CI_BASE } from "../src/check-workflows.ts";
import { TAG_DRY_RUN_LINE } from "../src/lib/release-copy.ts";
import {
  CI_FILE,
  DRY_RUN_FILE,
  ENVIRONMENT,
  FIRST_RELEASE,
  NODE_FLOOR,
  NPM_FLOOR,
  PACKAGE_NODES,
  SCOPE,
  TAG_PREFIX,
  TRANSPORT_NODES,
  WORKFLOW_FILE,
} from "../src/lib/release-facts.ts";
import { groupVersion, releasedNames } from "../src/lib/released.ts";
import { readWorkspace } from "../src/lib/workspace.ts";
import { COPY_FORMAT, COPY_LINT, copyCheck, PLAN_FILE, planFailures } from "../src/rehearse.ts";
import { FALLBACK_FILE, type FallbackEntry, fallbackFaults } from "../src/verify-published.ts";

// docs/release/RUNBOOK.md, the steps of the owner (plan 12j Task 13, spec 33
// item 4.3). A runbook runs on a person, so this test holds each value that
// it names to the value that the code consumes, and the order of its steps.
const ROOT = new URL("../../../", import.meta.url);
const ROOT_PATH = decodeURIComponent(ROOT.pathname);
const TEXT = readFileSync(new URL("docs/release/RUNBOOK.md", ROOT), "utf8");
const REPOSITORY = JSON.parse(readFileSync(new URL("release/repository.json", ROOT), "utf8")) as {
  url: string;
  owner: string;
  name: string;
};
const ROOT_PACKAGE = JSON.parse(readFileSync(new URL("package.json", ROOT), "utf8")) as {
  scripts: Record<string, string>;
  devDependencies: Record<string, string>;
};
const SCRIPTS = ROOT_PACKAGE.scripts;

/** The capital names of the runbook that name a file, not an export: the hash list of the job check. */
const FILE_NAMES = new Set([
  "SHA256SUMS",
  // The two Worker values of the site analytics. They are names of the env of
  // a Worker, not exports. The test "the steps of the site analytics" holds
  // each of them to worker/sink.ts and to wrangler.jsonc.
  "GA_API_SECRET",
  "GA_MEASUREMENT_ID",
  // The secret and the var of the demo Worker. The test "the steps of the
  // hosted demo" holds each of them to apps/demo/wrangler.jsonc.
  "DEMO_HASH_KEY",
  "DEMO_ORIGIN",
]);

/** The folders whose .ts files may export a capital name of the runbook. */
const EXPORT_DIRS = ["apps/site/src/data", "apps/site/scripts", "scripts/release/src"];
/** The files outside those folders that export a name of the runbook. */
const EXPORT_FILES = ["packages/core/src/schema.ts", "apps/demo/src/facts.ts"];

/** The text of one `## ` section, without its heading, up to the next `## `. */
function section(text: string, heading: string): string {
  const start = text.indexOf(`\n## ${heading}\n`);
  if (start === -1) throw new Error(`the runbook has no section "${heading}"`);
  const end = text.indexOf("\n## ", start + 1);
  return text.slice(start + heading.length + 5, end === -1 ? undefined : end);
}

/** The numbered steps of a section, each with its indented lines, up to its first `### `. */
function steps(text: string): string[] {
  const body = text.split(/^### /m)[0] ?? "";
  const out: string[] = [];
  for (const line of body.split("\n")) {
    if (/^\d+\. /.test(line)) out.push(line);
    else if (out.length > 0 && /^\s+\S/.test(line)) out[out.length - 1] += `\n${line}`;
  }
  return out;
}

/** The step of a section that starts with `<n>. `. */
function stepOf(text: string, heading: string, n: number): string {
  const step = steps(section(text, heading)).find((s) => s.startsWith(`${n}. `));
  if (step === undefined) throw new Error(`"${heading}" has no step ${n}`);
  return step;
}

/** The sentences of a step: the text split after each ". " or a line break. */
const sentencesOf = (step: string) =>
  step
    .replace(/^\d+\.\s+/, "")
    .split(/(?<=\.)\s+|\n\s*-\s*/)
    .map((s) => s.trim());

/** The faults of the once-only steps: a step with no consequence sentence. */
function consequenceFaults(text: string): string[] {
  return steps(section(text, "Once, before the first release"))
    .filter((s) => !sentencesOf(s).some((t) => t.startsWith("Without it,") || t.startsWith("If ")))
    .map((s) => `the step "${s.split("\n")[0]}" states no consequence (Without it, or If)`);
}

/** The index of the first step of all once and release steps that holds `needle`. */
function stepIndex(text: string, needle: string): number {
  const all = [
    "Once, before the first release",
    "At each release",
    "Once, after the first publish",
  ].flatMap((h) => steps(section(text, h)));
  return all.findIndex((s) => s.includes(needle));
}

/**
 * The order faults of the steps that the code needs in order. Ruling 21 of
 * plan 12j: the merge comes before the tag, because check-tag refuses a tag
 * that main lacks. A trusted publisher expires 2 days after its configuration
 * with no publish, so it comes after the merge and before the tag.
 */
function orderFaults(text: string): string[] {
  const faults: string[] = [];
  const environment = stepIndex(text, `Create the environment \`${ENVIRONMENT}\``);
  const merge = stepIndex(text, "Then merge it.");
  const publisher = stepIndex(text, "add a trusted publisher to each released package");
  const tag = stepIndex(text, `with \`${TAG_PREFIX}<version>\`, and push the tag`);
  const approve = stepIndex(text, "approve the job `publish`");
  const verify = stepIndex(text, "node scripts/release/src/verify-published.ts");
  const disallow = stepIndex(text, "Require two-factor authentication and disallow tokens");
  const dates = stepIndex(text, "to `RELEASE_DATES` in");
  const support = stepIndex(text, "add its support row");
  const rehearse = stepIndex(text, "`pnpm release:rehearse`");
  const branch = stepIndex(text, "`git switch -c version/<version>`");
  for (const [name, i] of Object.entries({
    rehearse,
    branch,
    environment,
    dates,
    support,
    merge,
    publisher,
    tag,
    approve,
    verify,
    disallow,
  }))
    if (i === -1) faults.push(`the runbook has no ${name} step`);
  // The rehearsal runs on main, before the version branch (ruling 65 of plan 12j, C1 b).
  if (branch <= rehearse) faults.push("the version branch step comes before the rehearsal step");
  if (publisher <= environment)
    faults.push("the trusted publisher step comes before the environment step");
  // The support row reads the day of RELEASE_DATES, and the pull request needs it (ruling 52 of plan 12j).
  if (support <= dates) faults.push("the support row step comes before the RELEASE_DATES step");
  if (merge <= support) faults.push("the merge step comes before the support row step");
  if (tag <= merge) faults.push("the tag step comes before the merge step");
  if (publisher <= merge) faults.push("the trusted publisher step comes before the merge step");
  if (tag <= publisher) faults.push("the tag step comes before the trusted publisher step");
  if (approve <= tag) faults.push("the approval step comes before the tag step");
  if (verify <= approve) faults.push("the verify step comes before the approval step");
  if (disallow <= approve)
    faults.push("the step that disallows tokens comes before the first publish");
  return faults;
}

/** The text with the steps `a` and `b` of "At each release" swapped, numbers and all. */
function swapSteps(text: string, heading: string, a: number, b: number): string {
  const first = stepOf(text, heading, a);
  const second = stepOf(text, heading, b);
  return text.replace(first, "@@A@@").replace(second, first).replace("@@A@@", second);
}

/** The code spans of a text. */
const spans = (text: string) => [...text.matchAll(/`([^`\n]+)`/g)].map((m) => m[1] ?? "");

/** Each `.ts` file under a folder of the repository, recursively. */
function tsFiles(dir: string): string[] {
  return readdirSync(new URL(`${dir}/`, ROOT), { recursive: true, encoding: "utf8" })
    .filter((f) => f.endsWith(".ts") && !f.includes("node_modules"))
    .map((f) => `${dir}/${f}`);
}

/** True when a file of `files` exports `name` as a const, a function, or a type. */
const exports = (files: readonly string[], name: string) =>
  files.some((f) =>
    new RegExp(`^export (?:const|function|interface|type) ${name}\\b`, "m").test(
      readFileSync(new URL(f, ROOT), "utf8"),
    ),
  );

describe("docs/release/RUNBOOK.md", () => {
  it("names the values that the code consumes", () => {
    for (const value of [
      `\`${WORKFLOW_FILE}\``,
      `\`${CI_FILE}\``,
      `environment \`${ENVIRONMENT}\``,
      `\`${TAG_PREFIX}<version>\``,
      `\`${NPM_FLOOR}\``,
      `\`${NODE_FLOOR}\``,
      `\`${FIRST_RELEASE}\``,
      `\`${SCOPE}\``,
      `\`${REPOSITORY.url}\``,
      `Organization or user: \`${REPOSITORY.owner}\`. Repository: \`${REPOSITORY.name}\`. Workflow filename: \`${WORKFLOW_FILE}\`. Environment name: \`${ENVIRONMENT}\`.`,
      "`security@authtempo.com`",
    ])
      expect(TEXT, value).toContain(value);
  });

  it("names the three workflows of a release only, and the branch protection names CI_FILE", () => {
    const named = new Set(spans(TEXT).filter((s) => /^[\w.-]+\.ya?ml$/.test(s)));
    expect([...named].sort()).toEqual([CI_FILE, DRY_RUN_FILE, WORKFLOW_FILE].sort());
    // Ruling T3 of fix round 1 of Task 6: a run on a runner before the merge.
    expect(stepOf(TEXT, "At each release", 7)).toContain(
      `run the workflow \`${DRY_RUN_FILE}\` on the version branch`,
    );
    // R4 of the re-review: no check links the run to the tag, so the pull request records it.
    expect(stepOf(TEXT, "At each release", 7)).toContain(
      "Write the run id of the `release-dry-run` run in the version pull request.",
    );
    expect(stepOf(TEXT, "Once, before the first release", 3)).toContain(
      `Require a pull request and the job \`check\` of \`${CI_FILE}\`.`,
    );
    // An administrator passes the rule by default, so a push to main skips
    // the check of the pull request (ruling 67 of plan 12j, Major 2).
    expect(stepOf(TEXT, "Once, before the first release", 3)).toContain(
      'Select "Do not allow bypassing the above settings", so the rule holds for administrators too.',
    );
    // check-tag accepts a tag on a release branch, so those branches take the
    // same rule (ruling 67 of plan 12j, Minor 3). The pattern of GitHub is a
    // fnmatch pattern, and its * does not match a slash (read 2026-10-30).
    expect(stepOf(TEXT, "Once, before the first release", 3)).toContain(
      'Add the same rule for the branch name pattern "release/*", the branches of a patch of an older minor.',
    );
    expect(stepOf(TEXT, "At each release", 7)).toContain(`the job \`check\` of \`${CI_FILE}\``);
    // The job node-versions runs on each pull request, but only a required job stops a merge.
    const protect = stepOf(TEXT, "Once, before the first release", 3);
    expect(protect).toContain(
      `For \`main\`, also require the job \`node-versions\` of \`${CI_FILE}\`. Without it, a pull request that breaks a promised Node version can merge.`,
    );
    expect(protect).toContain(
      "Do not require `node-versions` for a release branch that has no such job. Its pull request then waits for a job that never runs.",
    );
  });

  it("names the key form of RELEASE_DATES that the feed reads", () => {
    // The key of a row is entryKey of apps/site/scripts/lib/feed.ts.
    const feed = readFileSync(new URL("apps/site/scripts/lib/feed.ts", ROOT), "utf8");
    const body =
      /^export const entryKey = \(pkg: string, version: string\): string => `([^`]+)`;$/m.exec(
        feed,
      )?.[1];
    expect(body, "feed.ts has no entryKey of the form that this test reads").toBeDefined();
    // Each placeholder of the template becomes its name in the runbook.
    const names: Record<string, string> = { pkg: "<name>", version: "<version>" };
    const form = (body ?? "").replace(/\$\{(\w+)\}/g, (_m, v: string) => names[v] ?? `?${v}`);
    expect(form).toBe("<name>@<version>");
    const step = stepOf(TEXT, "At each release", 4);
    expect(step).toContain("`RELEASE_DATES`");
    expect(step).toContain(`The key is \`${form}\`.`);
    // The values row of the key holds the same form (review N1 of plan 12j Task 13b).
    expect(TEXT).toContain(`| The key of a release date | \`${form}\` |`);
    // The example time has the row form of check-feed: YYYY-MM-DDTHH:MM:SSZ.
    expect(step).toContain("in the form `YYYY-MM-DDTHH:MM:SSZ`");
    const example = /such as `([^`]+)`/.exec(step)?.[1] ?? "";
    expect(example).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
    expect(new Date(example).toISOString().replace(".000Z", "Z")).toBe(example);
  });

  it("names the branch form of a patch that check-tag reads", () => {
    const [failure] = checkTag({
      tag: `${TAG_PREFIX}7.8.0`,
      groupVersion: "7.8.0",
      onMain: false,
      onReleaseBranch: false,
    }).failures;
    const branch = /\brelease\/\S+/.exec(failure ?? "")?.[0] ?? "";
    expect(branch).toBe("release/7.8");
    const form = branch.replace("7", "<major>").replace("8", "<minor>");
    for (const s of spans(TEXT).filter((x) => x.startsWith("release/<")))
      expect(s, "a branch form of the runbook").toBe(form);
    expect(stepOf(TEXT, "At each release", 2)).toContain(`Do not name it \`${form}\`.`);
  });

  it("lists every released package, and no other scoped name", () => {
    const listed = [...TEXT.matchAll(/^- `(@authtempo\/[^`]+)`$/gm)].map((m) => m[1]);
    expect(listed).toEqual(releasedNames(ROOT_PATH));
    const named = new Set([...TEXT.matchAll(/`(@authtempo\/[a-z0-9-]+)/g)].map((m) => m[1]));
    for (const name of named) expect(releasedNames(ROOT_PATH), name).toContain(name);
  });

  it("states a consequence beside each once-only step", () => {
    expect(steps(section(TEXT, "Once, before the first release"))).toHaveLength(9);
    expect(consequenceFaults(TEXT)).toEqual([]);
    const without = TEXT.replace(
      "required reviewer. Add a deployment rule that allows the tags `v*` only. Without it,",
      "required reviewer. Add a deployment rule that allows the tags `v*` only. Then,",
    );
    expect(consequenceFaults(without)).toEqual([
      `the step "4. Create the environment \`release\` in the settings of the repository. Add yourself as the required reviewer. Add a deployment rule that allows the tags \`v*\` only. Then, GitHub makes the environment at the first run with no reviewer. The job \`publish\` then starts with no approval." states no consequence (Without it, or If)`,
    ]);
  });

  it("starts the step that makes the repository public with the warning", () => {
    const step = stepOf(TEXT, "Once, before the first release", 2);
    expect(step).toMatch(/^2\. WARNING: Read the whole git history for secrets before/);
    expect(step).toContain("`git log --all -p`");
    expect(step).toContain(
      `Then make the repository \`${REPOSITORY.owner}/${REPOSITORY.name}\` public.`,
    );
  });

  it("orders the steps as the code needs", () => {
    expect(orderFaults(TEXT)).toEqual([]);
    // The trusted publisher moved before the environment.
    const env = stepOf(TEXT, "Once, before the first release", 4);
    const publisher = stepOf(TEXT, "At each release", 8);
    const early = TEXT.replace(env, "@@E@@").replace(publisher, env).replace("@@E@@", publisher);
    expect(orderFaults(early)).toContain(
      "the trusted publisher step comes before the environment step",
    );
    // The tag before the merge (ruling 21).
    expect(orderFaults(swapSteps(TEXT, "At each release", 7, 9))).toContain(
      "the tag step comes before the merge step",
    );
    // The verify step before the approval.
    expect(orderFaults(swapSteps(TEXT, "At each release", 10, 11))).toEqual([
      "the verify step comes before the approval step",
    ]);
  });

  it("runs the check as the job check of release.yml does, and starts no docker set", () => {
    // release-check starts the test servers through scripts/test-servers.mjs (ruling 50 of plan 12j).
    // The base is origin/main: a local main that nobody pulled lags it (changed=174 on 2026-12-13).
    const commands = ["pnpm install --frozen-lockfile", "pnpm release:check --base origin/main"];
    const step = stepOf(TEXT, "At each release", 1);
    const workflow = readFileSync(new URL(`.github/workflows/${WORKFLOW_FILE}`, ROOT), "utf8");
    const runs = [...workflow.matchAll(/^\s+- run: (.+)$/gm)].map((m) => m[1] ?? "");
    const at = (list: readonly string[]) =>
      commands.map((c) => list.findIndex((line) => line.startsWith(c)));
    const inStep = commands.map((c) => step.indexOf(`\`${c}\``));
    const inWorkflow = at(runs);
    for (const order of [inStep, inWorkflow]) {
      expect(order.every((i) => i >= 0)).toBe(true);
      expect([...order].sort((a, b) => a - b)).toEqual(order);
    }
    expect(step).toContain("`scripts/test-servers.mjs`");
    expect(step).not.toContain("docker compose");
    expect(runs.filter((r) => r.includes("docker"))).toEqual([]);
  });

  it("names the up lines of the test servers to read in the first job log on GitHub", () => {
    const step = stepOf(TEXT, "Once, before the first release", 9);
    // The container name of a set: the project of the slot and the service (scripts/test-servers.mjs).
    expect(step).toContain("`Container authtempo-s<slot>-<service>-1 Healthy`");
    const ports = readFileSync(new URL("scripts/test-ports.mjs", ROOT), "utf8");
    const services = [...ports.matchAll(/^\s+name: "([\w-]+)",$/gm)].map((m) => m[1] ?? "");
    expect(services).toHaveLength(6);
    for (const name of services) expect(step, name).toContain(`\`${name}\``);
    expect(step).toContain("a line starts with `test-servers:`");
  });

  it("says that each commit names its author and that the history is final, before the repository goes public", () => {
    const step = stepOf(TEXT, "Once, before the first release", 2);
    expect(step).toContain("Each commit names its author too");
    expect(step).toContain("Decide whether that is acceptable before the change.");
    expect(step.indexOf("Decide whether")).toBeLessThan(step.indexOf("Then make the repository"));
  });

  it("adds the support row at each new minor, as check-support needs (ruling 52)", () => {
    const step = stepOf(TEXT, "At each release", 5);
    for (const part of [
      "`release/support.json`",
      "the status `current`",
      "the UTC day of step 4 in `released`",
      "`schemaFrom`",
      "Set the row of the previous minor to `security`, with `securityUntil` 3 months after that day.",
      "`unsupported`",
      "`SECURITY.md`",
      // Without the row, check-security-policy fails only after step 6 (ruling 65 of plan 12j, m1).
      "Without it, `check-support` fails the pull request.",
      "At the first release, `check-security-policy` also fails after the edits of step 6.",
    ])
      expect(step, part).toContain(part);
    expect(stepOf(TEXT, "At each release", 4)).toContain("`RELEASE_DATES`");
    // The support row after the dates, as the order rule reads it.
    expect(orderFaults(swapSteps(TEXT, "At each release", 4, 5))).toEqual([
      "the support row step comes before the RELEASE_DATES step",
    ]);
  });

  // Follow-up 9 of plan 12j: release-check stops after a failed evidence run.
  // So at a new minor, the owner first meets the test of the real register.
  it("removes the code of each due deprecation at a new minor, before the pull request", () => {
    const step = stepOf(TEXT, "At each release", 5);
    for (const part of [
      "   - At a new minor, also remove the code of each due item of `release/deprecations.json`, with each of its markers.",
      "Keep its entry in the register",
      'Then change the test "reads the real register" in `scripts/release/test/check-deprecations.test.ts` to the new state.',
      "before the pull request of step 7.",
      // Release 0.2.0: the removal needs its changeset before `changeset version` (step 3).
      "Commit each removal with its changeset before step 3, and do not rebase or amend that commit after step 3.",
      "`check-changesets` takes a source change only with a changelog entry of a commit of the branch",
      "Without it, that test fails the evidence run of `pnpm release:check`, and the check stops there.",
    ])
      expect(step, part).toContain(part);
    // The rule that the step names is in the check.
    const changesets = readFileSync(
      new URL("scripts/release/src/check-changesets.ts", ROOT),
      "utf8",
    );
    expect(changesets).toContain("export function versionedBy(");
    // The test that the step names, and the stop that the step states.
    const test = readFileSync(
      new URL("scripts/release/test/check-deprecations.test.ts", ROOT),
      "utf8",
    );
    expect(test.split('it("reads the real register", () => {')).toHaveLength(2);
    const check = readFileSync(new URL("scripts/release/src/release-check.ts", ROOT), "utf8");
    expect(check).toContain('if (failures.length > 0) return stop("evidence run");');
  });

  // Ruling 65 of plan 12j, C1 b: the version pull request of 0.1.0 failed its
  // own check, and only a run of the suite at the version state shows that.
  it("rehearses the version pull request on main, with the planned values", () => {
    const step = stepOf(TEXT, "At each release", 1);
    expect(SCRIPTS["release:rehearse"]).toBe("node scripts/release/src/rehearse.ts");
    expect(step).toContain("Run `pnpm release:rehearse`.");
    // Each key of the plan file, as the step names it.
    expect(step).toContain(`\`${PLAN_FILE}\``);
    const plan = JSON.parse(readFileSync(new URL(PLAN_FILE, ROOT), "utf8")) as object;
    expect(Object.keys(plan)).toEqual(["publish", "support", "resources"]);
    for (const key of Object.keys(plan)) expect(step, key).toContain(`\`${key}\` `);
    // The check of the copy is the release check of the job check of ci.yml.
    const [node = "", script = "", ...flags] = copyCheck("<base>");
    expect(SCRIPTS["release:check"]).toBe(`${node} ${script}`);
    expect(flags.slice(0, 2)).toEqual(["--no-osv", "--no-dry-run"]);
    const run = `pnpm release:check ${flags.slice(0, 2).join(" ")}`;
    expect(step).toContain(`\`${run}\` in the copy`);
    // The lint of ci.yml runs in the copy after the edits, and fails a
    // warning too (ruling 77 of plan 12j).
    expect(step).toContain(
      `Then it runs \`${COPY_LINT.join(" ")}\` in the copy, so a format fault or a warning fails the rehearsal.`,
    );
    expect(step.indexOf(COPY_LINT.join(" "))).toBeLessThan(step.indexOf(run));
    const ci = readFileSync(new URL(`.github/workflows/${CI_FILE}`, ROOT), "utf8");
    expect(ci).toContain(`- run: ${run} --base ${CI_BASE}\n`);
    expect(ci).toContain(`- run: ${COPY_LINT.slice(0, 2).join(" ")}\n`);
    // The format is a step of the first release only, and its result is committed.
    const first = TEXT.slice(TEXT.indexOf("\n### The first release\n"));
    expect(first).toContain(
      `- Then run \`${COPY_FORMAT.join(" ")}\`, and commit its result with the other edits.`,
    );
    expect(first).toContain("A later release has no format step.");
    expect(TEXT.split(`\`${COPY_FORMAT.join(" ")}\``)).toHaveLength(2);
    expect(step).toContain("Without it, the version pull request can fail its own check.");
    // A FAIL can come from main, from the plan values, or from a dirty
    // checkout, and only main is fixed on main (ruling 70 of plan 12j, Low 3).
    expect(step).toContain(
      `If it prints FAIL, stop. Fix what each failure line names: \`main\`, the plan values of \`${PLAN_FILE}\`, or the changes of the checkout. Then run it again.`,
    );
    expect(step).not.toContain("fix `main` first");
    // Each fault of the plan values names the plan file.
    const faults = [...planFailures([]), ...planFailures({ publish: "x", support: [], dates: 1 })];
    expect(faults).toHaveLength(6);
    for (const fault of faults) expect(fault, fault).toContain(PLAN_FILE);
    expect(orderFaults(swapSteps(TEXT, "At each release", 1, 2))).toEqual([
      "the version branch step comes before the rehearsal step",
    ]);
  });

  /** The link forms of the Resources rows that the check-resources bullet names. */
  const resourceForms = () => {
    const bullet =
      section(TEXT, "At each release")
        .split("\n")
        .find((l) => l.startsWith("- `check-resources`:")) ?? "";
    return [...bullet.matchAll(/ row links `([^`]+)`/g)].map((m) => m[1] ?? "");
  };

  // Ruling 65 of plan 12j, L1: the bullet named no link form, and the
  // owner of final review D learned the forms from 50 failure lines.
  it("gives the link form of each Resources row that check-resources reads", () => {
    expect(resourceForms()).toEqual([
      "https://www.npmjs.com/package/<name>",
      `${REPOSITORY.url}/tree/main/examples/<folder>`,
      DEMO_PATH,
    ]);
  });

  // While no release exists, the planned rows of the rehearsal use these
  // forms, and check-resources passes them at the first release. Above
  // 0.0.0 the rows are not read, and the summary counts a skip, not a pass
  // with no assertion (ruling 70 of plan 12j, Low 2).
  it.skipIf(groupVersion(ROOT_PATH) !== "0.0.0")(
    "passes the planned Resources rows of the rehearsal at the first release",
    () => {
      const forms = resourceForms();
      const { resources } = JSON.parse(readFileSync(new URL(PLAN_FILE, ROOT), "utf8")) as {
        resources: string[];
      };
      const links = resources.flatMap((l) => [...l.matchAll(/\]\(([^)\s]+)\)/g)].map((m) => m[1]));
      const pattern = (form: string) =>
        new RegExp(
          `^${form
            .replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
            .replace("<name>", "@authtempo/[a-z0-9-]+")
            .replace("<folder>", "[a-z0-9-]+")}$`,
        );
      for (const link of links)
        expect(
          forms.some((f) => pattern(f).test(link ?? "")),
          link,
        ).toBe(true);
      // The example folders of check-resources: each folder whose package release/unreleased.json names.
      const unreleased = Object.keys(
        JSON.parse(readFileSync(new URL("release/unreleased.json", ROOT), "utf8")) as object,
      );
      const examples = readdirSync(new URL("examples/", ROOT))
        .filter((folder) => {
          const file = new URL(`examples/${folder}/package.json`, ROOT);
          if (!existsSync(file)) return false;
          const { name } = JSON.parse(readFileSync(file, "utf8")) as { name?: string };
          return name !== undefined && unreleased.includes(name);
        })
        .sort();
      const contribute = ["CONTRIBUTING.md", "SECURITY.md"]
        .map((f) => `- [${f}](${REPOSITORY.url}/blob/main/${f})`)
        .join("\n");
      const r = checkResources({
        version: FIRST_RELEASE,
        source: `${resources.join("\n")}\n\n${contribute}\n`,
        released: releasedNames(ROOT_PATH),
        examples,
        repoUrl: REPOSITORY.url,
        empty: RESOURCES_EMPTY,
      });
      expect(r.failures).toEqual([]);
      expect(r.counts).toMatchObject({ examples: examples.length, demo: 1 });
    },
  );

  // Ruling 65 of plan 12j, L3: a fixed folder made mkdir fail at the next
  // release, and step 15 named a dry run line that names the next minor.
  it("audits in a new folder each time, and says which dry run line to copy", () => {
    const part = TEXT.slice(TEXT.indexOf("The commands of steps 9, 11, and 12:"));
    const sh = /```sh\n([\s\S]*?)```/.exec(part)?.[1] ?? "";
    expect(sh).toContain('cd "$(mktemp -d)"\nnpm init -y\n');
    expect(sh).not.toMatch(/\bmkdir\b/);
    const step = stepOf(TEXT, "At each release", 15);
    // The dry run of the tarballs reads the bytes that npm receives, at the
    // version of the tag (ruling 67 of plan 12j, Major 1).
    const name = /the step `([^`]+)` of the job `check`/.exec(step)?.[1] ?? "";
    expect(step).toContain(
      `the \`release-dry-run\` line of the step \`${name}\` of the job \`check\` of \`${WORKFLOW_FILE}\``,
    );
    const workflow = readFileSync(new URL(`.github/workflows/${WORKFLOW_FILE}`, ROOT), "utf8");
    expect(workflow).toContain(`      - name: ${name}\n        run: ${TAG_DRY_RUN_LINE}\n`);
    expect(step).toContain(`\`version=${FIRST_RELEASE}\` at \`${TAG_PREFIX}${FIRST_RELEASE}\``);
    // The dry run of release:check writes one minor changeset, so at a tag it names the next minor.
    expect(step).toContain(
      "Do not copy the `release-dry-run` line of `pnpm release:check` in the same job.",
    );
  });

  it("discards the output of changeset version with a glob that covers each changelog", () => {
    const step = stepOf(TEXT, "At each release", 3);
    const glob = "packages/*/CHANGELOG.md";
    expect(step).toContain(`Run \`git restore .\` and \`git clean -f -- '${glob}'\`.`);
    expect(step.indexOf("git clean")).toBeLessThan(step.indexOf("run this step again"));
    // changeset version writes CHANGELOG.md in the folder of each released package.
    const released = new Set(releasedNames(ROOT_PATH));
    const dirs = readWorkspace(ROOT_PATH)
      .filter((p) => released.has(p.name))
      .map((p) => p.dir);
    expect(dirs).toHaveLength(released.size);
    for (const dir of dirs) expect(dir, dir).toMatch(/^packages\/[^/]+$/);
  });

  it("runs verify-published after the publish, with no list of names", () => {
    const step = stepOf(TEXT, "At each release", 11);
    // The version of the tag, after the end of the job publish (review N2 of plan 12j Task 13b).
    expect(step).toMatch(/^11\. Wait until the job `publish` ends\./);
    expect(step).toContain(
      "`node scripts/release/src/verify-published.ts <version>`, with the version of the tag.",
    );
    expect(TEXT).toContain("\nnode scripts/release/src/verify-published.ts 0.1.0\n");
    // verify-published reads releasedNames, so the step names no package.
    expect(step).not.toMatch(/@authtempo\//);
    expect(existsSync(new URL("release/fallback-published.json", ROOT))).toBe(true);
    expect(section(TEXT, "At each release")).toContain(
      "Use `npm publish <tarball> --access public --provenance=false` for each tarball.",
    );
  });

  // The LATER lists left with plan 12j Task 14, which added the last file and
  // the last name (ruling 52 of plan 12j). So each target exists now.
  it("names root scripts and files that exist", () => {
    const pnpmCommands = new Set(["install", "add"]);
    let targets = 0;
    for (const m of TEXT.matchAll(/`pnpm ([a-z:-]+)/g)) {
      const name = m[1] ?? "";
      // A command of pnpm itself, a flag, or a binary of a root dev dependency
      // (turbo) is no root script. The quote of the README install line of
      // PRE_RELEASE_SENTENCES names pnpm add (ruling 58 of plan 12j, item 5).
      if (pnpmCommands.has(name) || name.startsWith("-") || name in ROOT_PACKAGE.devDependencies)
        continue;
      expect(Object.keys(SCRIPTS), `pnpm ${name}`).toContain(name);
      for (const target of (SCRIPTS[name] ?? "").matchAll(/\bnode (\S+\.(?:ts|mjs|js))\b/g)) {
        const file = target[1] ?? "";
        targets++;
        expect(existsSync(new URL(file, ROOT)), `${file} of pnpm ${name}`).toBe(true);
      }
    }
    expect(targets).toBeGreaterThan(0);
    const paths = [...TEXT.matchAll(/`((?:apps|docs|packages|release|scripts)\/[^`\s<]+)`/g)].map(
      (m) => m[1] ?? "",
    );
    expect(paths.length).toBeGreaterThan(0);
    for (const path of paths) expect(existsSync(new URL(path, ROOT)), path).toBe(true);
  });

  it("names code that exists", () => {
    const files = [...EXPORT_DIRS.flatMap(tsFiles), ...EXPORT_FILES];
    const names = new Set(
      spans(TEXT).filter((s) => /^[A-Z][A-Z0-9_]+$/.test(s) && !FILE_NAMES.has(s)),
    );
    expect(names.size).toBeGreaterThan(10);
    for (const name of names) expect(exports(files, name), name).toBe(true);
  });

  it("quotes the form of an entry of the fallback file (review N4 of plan 12j Task 13b)", () => {
    const part = TEXT.slice(TEXT.indexOf("### The token fallback"));
    const block = /```json\n([\s\S]*?)```/.exec(part.slice(0, part.indexOf("\n## ")))?.[1];
    expect(block, "the token fallback has a json block").toBeDefined();
    const entries = JSON.parse(block ?? "[]") as FallbackEntry[];
    expect(entries).toHaveLength(1);
    expect(Object.keys(entries[0] ?? {})).toEqual(["package", "date", "reason"]);
    // One entry passes one package (ruling 67 of plan 12j, Low 2).
    expect(part).toContain(
      "The key of an entry is `<name>@<version>`, so one entry passes one package only.",
    );
    expect(fallbackFaults(entries)).toEqual([]);
    expect(part).toContain(`\`${FALLBACK_FILE}\``);
    expect(part).toContain("in the form `YYYY-MM-DD`");
  });

  it("names main and the version branch as the places of the published texts (review N5)", () => {
    const line = TEXT.split("\n").find((l) => l.startsWith("Do not run `authtempo init`")) ?? "";
    expect(line).toContain(
      "from the version branch between step 3 and the end of the job `publish`",
    );
    expect(TEXT).toContain(
      "Do not run it from `main` between the merge of step 7 and the end of the job `publish` either.",
    );
    expect(stepOf(TEXT, "At each release", 7)).toContain("Then merge it.");
  });

  it("names each released package with its Node floor", () => {
    const released = new Set(releasedNames(ROOT_PATH));
    const manifests = readWorkspace(ROOT_PATH).filter((p) => released.has(p.name));
    expect(manifests).toHaveLength(released.size);
    const node = (p: (typeof manifests)[number]) => p.manifest.engines?.node ?? "";
    const floor = manifests
      .filter((p) => /^>=22\.13(\.0)?$/.test(node(p)))
      .map((p) => p.name)
      .sort();
    // Each other released package has the floor 22.
    for (const p of manifests)
      if (!floor.includes(p.name)) expect(node(p), p.name).toMatch(/^>=22(\.0){0,2}$/);
    const part = section(TEXT, "What the checks do not prove");
    const line = part.split("\n").find((l) => l.includes("The floor is 22.13 for"));
    const named = [...(line ?? "").matchAll(/`(@authtempo\/[^`]+)`/g)].map((m) => m[1]).sort();
    expect(named).toEqual(floor);
    expect(line).toContain("It is 22 for the other packages.");
    // What the job reads: the dist folders and the lockfile, not the tarballs.
    expect(part).toContain(
      "It tests the `dist` folders of the workspace, not the packed tarballs.",
    );
    // "the lockfile" with no code span: the test above allows only the two workflow files there.
    expect(part).toContain("It tests the dependency versions of the lockfile only.");
    // The job that runs these floors, and each version that it runs.
    expect(part).toContain(`The job \`node-versions\` of \`${CI_FILE}\``);
    for (const v of PACKAGE_NODES) expect(part, v).toContain(v);
    // Ruling J32: the transport-only Nodes of the job are named too.
    expect(part).toContain(`official builds of Node ${TRANSPORT_NODES.join(" and ")}`);
  });

  // Plan 13a Task 15. The owner-run items of the enterprise setup. Each item
  // says what breaks when the owner skips it, and the date check names its
  // limit by the value that the code consumes.
  describe("Owner-run items of the enterprise setup", () => {
    const part = section(TEXT, "Owner-run items of the enterprise setup");
    const items = part.split("\n").filter((l) => /^\d+\. /.test(l));

    it("has one item for each of Okta, Entra ID, and Google Workspace, and one for the date check", () => {
      for (const name of ["Okta", "Entra ID", "Google Workspace"])
        expect(
          items.filter((i) => i.includes(name)),
          name,
        ).toHaveLength(1);
      expect(items.filter((i) => i.includes("check-guides"))).toHaveLength(1);
    });

    it("asks for the proof of each tile launch and of each unconfirmed label", () => {
      for (const name of ["Okta", "Entra ID", "Google Workspace"]) {
        const item = items.find((i) => i.includes(name)) ?? "";
        expect(item, name).toContain("tile");
        expect(item, name).toContain("unconfirmed");
      }
    });

    it("says in each item what breaks when the owner skips it", () => {
      expect(items).toHaveLength(4);
      for (const item of items) expect(item).toContain("If you skip it,");
    });

    it("names the age limit that check-guides enforces", () => {
      const item = items.find((i) => i.includes("check-guides")) ?? "";
      expect(item).toContain(`${MAX_AGE_DAYS} days`);
    });
  });
});

// Plan 2026-12-12-site-analytics Task 6. The dated block at the end of step 16
// is the one ordered list of the owner steps of the site analytics. The gate
// (steps 1 to 6) comes before the deploy. This test holds that order, and holds
// each value that the block names to the file that consumes it.
describe("RUNBOOK.md, the steps of the site analytics", () => {
  const SITE = new URL("apps/site/", ROOT);
  const read = (path: string) => readFileSync(new URL(path, SITE), "utf8");
  const step16 = stepOf(TEXT, "At each release", 16);
  const block = step16.slice(step16.indexOf("Dated 2026-12-13, the steps of the site analytics."));
  const mine = block.split("\n").filter((l) => /^ {3}\d+\. /.test(l));
  /** The first sentence of a numbered line: the name of the step. */
  const title = (line: string) => /^\s*\d+\. ([^.]+\.)/.exec(line)?.[1] ?? "";
  /** The probe command, from the root of the repository (second review M-7). */
  const PROBE = "pnpm --filter @authtempo/site exec node scripts/probe-container.ts";
  /** The value of a string constant of a source file of the site. */
  const constant = (path: string, name: string) =>
    new RegExp(`export const ${name} =\\s*\\n?\\s*"([^"]+)"`).exec(read(path))?.[1] ?? "";

  it("keeps the older dated lines of step 16 and adds the block after them", () => {
    expect(step16.indexOf("Dated 2026-12-12, deploy the MCP Worker")).toBeGreaterThan(-1);
    expect(step16.indexOf("Dated 2026-12-12, deploy the MCP Worker")).toBeLessThan(
      step16.indexOf("Dated 2026-12-13, the steps of the site analytics."),
    );
  });

  it("puts the gate of the probe before the deploy, and the reads after it", () => {
    expect(mine.map(title)).toEqual([
      "Turn user-provided data collection off.",
      "Set the enhanced measurement events.",
      "Keep Google signals off and link no Ads account.",
      "Set the data retention of Google Analytics.",
      "Check the Tag Manager container, and publish it.",
      "Run the probe.",
      "Deploy the site.",
      "Set the Worker secret.",
      "Add the four custom dimensions.",
      "Compare the CSP header with the build.",
      "Compare the setup hash of the live page.",
      "Run the probe again.",
      "Compare `/llms.", // the title stops at the dot of llms.txt
      "Read the live pages in a browser.",
      "Read one counted event in Google Analytics.",
    ]);
    expect(block).toContain(
      "Steps 1 to 6 are a gate before the deploy of step 7. Do not deploy while step 6 fails.",
    );
    expect(block).toContain("The machine control of this gate is the deploy guard");
  });

  it("adds the probe to the pre-release checks of step 1", () => {
    const step = stepOf(TEXT, "At each release", 1);
    expect(step).toContain(PROBE);
    expect(step).toContain(
      'A release must not pack the page "Analytics on this site" into the tarball of `@authtempo/mcp` while the probe fails.',
    );
    expect(step).toContain("Without it, a published package cannot change");
  });

  it("says the consequence of each step", () => {
    for (const line of mine)
      expect(
        sentencesOf(line).some((t) => /^(Without (?:it|them),|If )/.test(t)),
        line,
      ).toBe(true);
  });

  it("names the secret, the var, the probe, and the URLs that the code consumes", () => {
    const secret = "GA_API_SECRET";
    expect(read("worker/sink.ts")).toContain(`${secret}?: string`);
    expect(read("wrangler.jsonc")).not.toMatch(new RegExp(`"${secret}"`));
    expect(block).toContain(`pnpm --filter @authtempo/site exec wrangler secret put ${secret}`);
    expect(block).toContain(
      `Dated 2026-12-12, set \`${secret}\` before or after the deploy; without it, the Worker serves each file and counts nothing.`,
    );
    expect(read("wrangler.jsonc")).toContain('"vars": { "GA_MEASUREMENT_ID": "G-K7J07TSRRQ" }');
    expect(read("src/data/site-analytics.ts")).toContain('MEASUREMENT_ID = "G-K7J07TSRRQ"');
    expect(read("src/data/site-analytics.ts")).toContain('TAG_CONTAINER_ID = "GTM-KW2ZCGC3"');
    expect(block).toContain("`G-K7J07TSRRQ`");
    expect(block).toContain("`GTM-KW2ZCGC3`");
    expect(existsSync(new URL("scripts/probe-container.ts", SITE))).toBe(true);
    expect(block).toContain(PROBE);
    expect(block).toContain("probe-container: PASS");
    expect(read("scripts/lib/container.ts")).toContain("probe-container: PASS");
    expect(read("wrangler.jsonc")).toContain('"pattern": "authtempo.com"');
    for (const url of ["https://authtempo.com/", "https://authtempo.com/llms.txt"])
      expect(block).toContain(url);
  });

  it("names the four keys of the way back, each in wrangler.jsonc", () => {
    const config = read("wrangler.jsonc");
    for (const key of ["main", "assets.binding", "assets.run_worker_first", "vars"]) {
      expect(block, key).toContain(`\`${key}\``);
      expect(config, key).toContain(`"${key.split(".").pop()}"`);
    }
  });

  it("states what the count includes and what it leaves out", () => {
    const worker = read("worker/count.ts");
    expect(worker).toContain('request.method !== "GET"');
    expect(worker).toContain("status !== 200");
    expect(block).toContain(
      "The Worker counts a GET with status 200 of a file of the build manifest.",
    );
    for (const left of [
      "a cached read (304)",
      "a HEAD",
      "a partial read",
      "a path that is not a file",
    ])
      expect(block, left).toContain(left);
  });

  it("lists the account controls and the three events of the owner decision", () => {
    for (const control of [
      "one user with the Publish permission",
      "2-step verification",
      "no custom template",
    ])
      expect(block, control).toContain(control);
    const measurement = read("src/data/site-analytics.ts");
    expect(measurement).toContain('ENHANCED_MEASUREMENT_DECIDED = "2026-12-13"');
    for (const on of ["page views", "outbound clicks", "file downloads"])
      expect(block, on).toContain(on);
    for (const off of ["scroll", "site search", "form interactions", "video engagement"])
      expect(block, off).toContain(off);
    expect(block).toContain("user-provided data collection off");
  });

  it("tells what to do when the probe still fails", () => {
    expect(block).toContain("Do not edit the probe to make it pass.");
    expect(block).toContain("stop and report each line of its output.");
  });

  // Second review M-7: a person runs the steps in order in one shell. No step
  // changes the folder of the next one, so each command starts at the root.
  it("runs each command from the root of the repository", () => {
    const step1 = stepOf(TEXT, "At each release", 1);
    for (const text of [block, step1]) expect(text).not.toMatch(/\bcd\s/);
    expect(block).toContain("Run each command of this block from the root of the repository.");
    expect(block).toContain(
      'pnpm --filter @authtempo/site exec node -e \'Promise.all([import("./scripts/check-script.ts")',
    );
    expect(block).toContain("cmp - apps/site/dist/llms.txt");
  });

  // Second review M-5: one path for the user-provided data setting, from the data file.
  it("names the path of the user-provided data setting that the probe names", () => {
    const place = constant("src/data/site-analytics.ts", "USER_DATA_PLACE");
    expect(place).toMatch(/User-provided data collection$/);
    expect(block).toContain(place);
    expect(read("scripts/lib/container.ts")).toContain(`turn off $${"{"}USER_DATA_PLACE}`);
    // The owner read the path on the screen of Google Analytics on 2026-12-13.
    expect(block).not.toContain("This path is not verified");
    expect(block).toContain("The owner read this path on the screen on 2026-12-13.");
    expect(read("src/data/site-analytics.ts")).toContain("Verified 2026-12-13");
    // The property setting can be off while the container still collects.
    expect(block).toContain("read the Google tag settings of the web stream");
  });

  // Second review M-6: what the gate prints when it refuses, and where to go back to.
  it("says what the deploy guard prints when it refuses the container", () => {
    const hint = constant("scripts/lib/guard.ts", "CONTAINER_HINT");
    expect(hint).toMatch(/^the page Analytics on this site states these settings/);
    expect(read("scripts/lib/guard.ts")).toContain('name: "check-container"');
    // The guard prints each summary line, and the hint last, each with this prefix.
    const open = `$${"{"}`;
    expect(read("scripts/guard-deploy.ts")).toContain(
      `console.log(\`guard-deploy: ${open}summaryLine(r)}\`)`,
    );
    expect(read("scripts/guard-deploy.ts")).toContain(
      `console.error(\`guard-deploy: FAIL ${open}guardHint(`,
    );
    expect(read("scripts/lib/report.ts")).toContain('"FAIL"');
    expect(block).toContain("`guard-deploy: check-container: FAIL`");
    expect(block).toContain(`\`guard-deploy: FAIL ${hint}\``);
    expect(block).toContain("Then go back to step 1.");
    expect(block).toContain(
      "Do not deploy with another config file or with a changed environment to pass it.",
    );
  });

  // Third review M-4: step 7 tells the two refusals of the container apart,
  // each by the start of its last line, as the code prints it.
  it("tells a failed probe from a container that the guard cannot read", () => {
    const guard = read("scripts/lib/guard.ts");
    const probe = "the page Analytics on this site";
    const fetchFault = "the guard cannot read";
    expect(constant("scripts/lib/guard.ts", "CONTAINER_HINT").startsWith(probe)).toBe(true);
    expect(guard).toContain(`export const CONTAINER_FETCH_HINT = \`${fetchFault} the published`);
    const step7 = mine.find((l) => title(l) === "Deploy the site.") ?? "";
    expect(step7).toContain(
      `If it starts with \`guard-deploy: FAIL ${probe}\`, go back to step 1.`,
    );
    expect(step7).toContain(
      `If it starts with \`guard-deploy: FAIL ${fetchFault}\`, deploy again when a GET of the container answers.`,
    );
  });
});

describe("the steps of the hosted demo", () => {
  const TEXT_OF_DEMO = section(TEXT, "The hosted demo");
  const config = readFileSync(new URL("apps/demo/wrangler.jsonc", ROOT), "utf8");

  it("names the Worker, the host, the secret, and the var of the demo config", () => {
    expect(config).toContain('"name": "authtempo-demo"');
    expect(TEXT_OF_DEMO).toContain("`authtempo-demo`");
    expect(config).toContain('"pattern": "demo.authtempo.com", "custom_domain": true');
    expect(TEXT_OF_DEMO).toContain("`https://demo.authtempo.com`");
    expect(config).toContain('"required": ["DEMO_HASH_KEY"]');
    expect(config).toContain('"DEMO_ORIGIN": "https://demo.authtempo.com"');
  });

  it("builds before the deploy, and deploys the demo before the site", () => {
    const list = steps(TEXT_OF_DEMO);
    const at = (text: string) => list.findIndex((step) => step.includes(text));
    expect(at("pnpm turbo run build --filter=@authtempo/demo --force")).toBe(0);
    expect(at("`DEMO_HASH_KEY`")).toBe(1);
    expect(at("exec wrangler deploy`")).toBe(2);
    expect(at("deploy the site too")).toBe(list.length - 1);
  });

  it("makes the secret in a private file, gives it to the deploy, and deletes the file", () => {
    const block = /```sh\n([\s\S]*?)```/.exec(TEXT_OF_DEMO)?.[1]?.trimEnd().split("\n");
    expect(block).toEqual([
      "umask 077",
      'keyfile="$(mktemp)"',
      'printf \'DEMO_HASH_KEY=%s\\n\' "$(openssl rand -hex 32)" > "$keyfile"',
      'pnpm --filter @authtempo/demo exec wrangler deploy --secrets-file "$keyfile"',
      'rm -f "$keyfile"',
    ]);
  });
});
