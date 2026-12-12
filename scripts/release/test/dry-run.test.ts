import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { checkTarballs, readTarball } from "../src/check-pack.ts";
import { readYaml, type YamlNode } from "../src/check-workflows.ts";
import {
  type ChildEnv,
  type ChildFiles,
  childEnv,
  type DryRunReport,
  dryRun,
  dryRunLine,
  NPM_SCOPE_REGISTRY,
  npmPublishArgs,
  PNPM_PUBLISH_ARGS,
  PNPM_SCOPE_REGISTRY,
  parseArgs,
  type Run,
  type RunResult,
  readEnv,
  readToolPaths,
  spawnRun,
  type ToolPaths,
} from "../src/dry-run.ts";
import { VERSION_CONSTANTS } from "../src/lib/pack-rules.ts";
import { buildCommand, TAG_DRY_RUN_LINE } from "../src/lib/release-copy.ts";
import { DATES_FILE } from "../src/lib/release-dates.ts";
import { releasedNames } from "../src/lib/released.ts";
import { reportLines } from "../src/lib/report.ts";
import {
  listedNoteFailure,
  UNPUBLISHED_MARK,
  type UnpublishedFile,
  type UnpublishedLists,
} from "../src/lib/unpublished.ts";
import { readWorkspace } from "../src/lib/workspace.ts";
import { prepare } from "../src/prepare.ts";
import { entry as rewriteEntry } from "../src/rewrite-unpublished.ts";
import { changesetVersion, copyFixture } from "./support/release-copy.ts";

/** What the three path reads print for a person, in the form of pnpm 12.8.1 and npm 11.19.1. */
const PERSON: ToolPaths = {
  store: "/home/person/Library/pnpm/store/v11",
  pnpmCache: "/home/person/Library/Caches/pnpm",
  npmCache: "/home/person/.npm",
};

/** The kinds of the three path reads, which come before each other call. */
const READS = ["pnpm store", "pnpm cache", "npm exec"];

/** The files of childEnv and some tool paths in a new temp folder, for a call of a real tool. */
function childFiles(temp: string): { files: ChildFiles; paths: ToolPaths } {
  mkdirSync(temp, { recursive: true });
  const files = {
    user: join(temp, "npmrc-user"),
    global: join(temp, "npmrc-global"),
    home: join(temp, "home"),
  };
  writeFileSync(files.user, "");
  writeFileSync(files.global, "");
  mkdirSync(files.home);
  const paths = {
    store: join(temp, "store"),
    pnpmCache: join(temp, "pnpm-cache"),
    npmCache: join(temp, "npm-cache"),
  };
  return { files, paths };
}

interface Call {
  kind: string;
  cmd: string;
  args: string[];
  cwd: string;
  env: ChildEnv;
}

const ok = (stdout = ""): RunResult => ({ status: 0, stdout, stderr: "" });
const fromReport = (lines: string[], failed: boolean): RunResult => ({
  status: failed ? 1 : 0,
  stdout: `${lines.join("\n")}\n`,
  stderr: "",
});

/** The step of one child process call, by its command and its first arguments. */
function kindOf(cmd: string, args: readonly string[], cwd: string): string {
  const [a = "", b = ""] = args;
  if (cmd === "git") return `git ${a}`;
  if (cmd === "tar") return "extract";
  if (cmd === "npm" && a === "publish") return "npm publish";
  if (cmd === "node")
    return a.endsWith("smoke.mjs") ? `smoke ${args[2]}` : `node ${a.split("/").pop()}`;
  const smokeApp = /\/smoke-([a-z]+)$/.exec(cwd);
  if (cmd === "pnpm" && a === "install")
    return smokeApp === null ? "install" : `smoke install ${smokeApp[1]}`;
  if (cmd === "pnpm" && a === "turbo") return `turbo ${b} ${args[2] ?? ""}`;
  if (cmd === "pnpm" && args.includes("pack")) return "pnpm pack";
  if (cmd === "pnpm") return `pnpm ${a}`;
  return `${cmd} ${a}`;
}

/**
 * A fake of each child process of the dry run. git archive and tar make a real
 * copy of the checkout, and pnpm pack runs for real on the fixture packages.
 * prepare and check-pack run in this process on the copy. The other calls get
 * the answer of the real command, as Task 6 Step 1 read it.
 */
function fake(
  change: Record<string, (call: Call) => RunResult | undefined> = {},
  lists: UnpublishedLists = { files: [], code: [] },
  /** The release copy whose config the smoke reads. The default is repo/ beside the smoke app. */
  smokeRepo?: string,
) {
  const calls: Call[] = [];
  const changesets: string[] = [];
  /** The package.json of each smoke app at its install, by phase. */
  const smokeManifests: Record<string, Record<string, unknown>> = {};
  const run: Run = (cmd, args, cwd, env) => {
    const call = { kind: kindOf(cmd, args, cwd), cmd, args: [...args], cwd, env: { ...env } };
    calls.push(call);
    if (call.kind.startsWith("smoke install "))
      smokeManifests[call.kind.slice("smoke install ".length)] = JSON.parse(
        readFileSync(join(cwd, "package.json"), "utf8"),
      ) as Record<string, unknown>;
    const changed = change[call.kind]?.(call);
    if (changed !== undefined) return changed;
    switch (call.kind) {
      case "pnpm store":
        return ok(`${PERSON.store}\n`);
      case "pnpm cache":
        return ok(`${PERSON.pnpmCache}\n`);
      case "npm exec":
        return ok(`${PERSON.npmCache}\n`);
      case "git status":
        return ok();
      case "git archive": {
        const out = args[args.indexOf("-o") + 1] ?? "";
        execFileSync("tar", ["-cf", out, "-C", cwd, "."]);
        return ok();
      }
      case "extract":
        execFileSync("tar", args, { cwd });
        return ok();
      case "pnpm changeset": {
        const file = join(cwd, ".changeset/dry-run.md");
        const text = readFileSync(file, "utf8");
        changesets.push(text);
        changesetVersion(cwd, text.split("---\n").pop()?.trim() ?? "");
        return ok("🦋  All files have been updated.\n");
      }
      case "node rewrite-unpublished.ts": {
        // The fixture has no site page and no pre-release text, so the rewrite reads its packed notes only.
        const r = rewriteEntry(cwd, {
          files: lists.files,
          pages: [],
          pageNotes: [],
          sentences: [],
        });
        return fromReport(r.lines, r.code !== 0);
      }
      case "node prepare.ts": {
        const r = prepare(cwd);
        return fromReport(reportLines(r), r.failures.length > 0);
      }
      case "turbo run build":
        // The build writes the version module of each package of
        // VERSION_CONSTANTS from its package.json (scripts/write-version.mjs),
        // so check-pack reads the version of the copy (ruling 65 of plan 12j, M2).
        for (const p of readWorkspace(cwd)) {
          const constant = VERSION_CONSTANTS[p.name];
          if (constant === undefined) continue;
          writeFileSync(
            join(cwd, p.dir, constant.file),
            `export const ${constant.name} = ${JSON.stringify(p.manifest.version)};\n`,
          );
        }
        return ok();
      case "pnpm pack":
        return ok(
          execFileSync("pnpm", args, {
            cwd,
            encoding: "utf8",
            env: { ...process.env, NO_COLOR: "1" },
          }),
        );
      case "node check-pack.ts": {
        // An error that check-pack throws ends the real process with exit 1 and no report.
        try {
          // The note lists of the fixture: the lists of the repository name files it lacks.
          const r = checkTarballs(cwd, args.slice(1), lists);
          return fromReport(reportLines(r), r.failures.length > 0);
        } catch (error) {
          return { status: 1, stdout: "", stderr: `${String(error)}\n` };
        }
      }
      case "npm publish": {
        const t = readTarball(args[1] ?? "");
        return {
          status: 0,
          stdout: `+ ${t.manifest.name}@${t.manifest.version}\n`,
          stderr:
            "npm notice Publishing to http://127.0.0.1:9 with tag latest and public access (dry-run)\n",
        };
      }
      case "pnpm publish":
        return ok(pnpmPublishLines(cwd).join("\n"));
      case "smoke apps":
      case "smoke kits": {
        // The real smoke.mjs reads the released list from the config of the copy.
        const config = join(smokeRepo ?? join(cwd, "../repo"), ".changeset/config.json");
        const phase = args[2];
        // The apps phase takes --no-scaffolds as a fourth argument, and only that one.
        const extra = args.slice(3);
        if (
          (extra.length > 0 && (phase !== "apps" || extra.join(" ") !== "--no-scaffolds")) ||
          args[0] !== "smoke.mjs" ||
          args[1] !== config ||
          !existsSync(config) ||
          !cwd.endsWith(`/smoke-${phase}`)
        )
          return fromReport(
            [
              `smoke: FAIL phase=${phase} packages=2 released=0 entries=0 kits=0 exempt=0 cli=0 failures=1`,
              "  give the path of .changeset/config.json, whose fixed[0] is the released list",
            ],
            true,
          );
        return ok(
          phase === "apps"
            ? "smoke: PASS phase=apps packages=2 released=2 entries=2 kits=1 exempt=0 cli=3 failures=0\n"
            : "smoke: PASS phase=kits packages=2 released=2 entries=1 kits=1 exempt=0 cli=0 failures=0\n",
        );
      }
      default:
        return ok();
    }
  };
  return { run, calls, changesets, smokeManifests };
}

/**
 * What pnpm publish -r --dry-run prints in the copy at `repo`: one package for
 * each workspace package with no private, as pnpm 12.8.1 does.
 */
function pnpmPublishLines(repo: string, skip = ""): string[] {
  return readWorkspace(repo)
    .map((p) => p.manifest)
    .filter((m) => m.private !== true && m.name !== skip)
    .sort((a, b) => a.name.localeCompare(b.name))
    .flatMap((m) => [
      `📦 ${m.name}@${m.version} → http://127.0.0.1:9/`,
      `[WARN] Skip publishing ${m.name}@${m.version} (dry run)`,
    ]);
}

const made: string[] = [];
afterEach(() => {
  for (const dir of made.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/** A checkout (a copy of the fixture tree) and a parent for the temp folder of the dry run. */
function setup(edit: (dir: string) => void = () => {}) {
  const root = copyFixture(edit);
  const tmp = mkdtempSync(join(tmpdir(), "authtempo-dry-run-test-"));
  made.push(root, tmp);
  return { root, tmp };
}

/** Each file of `dir` with its bytes, so a test can prove that the dry run changed nothing. */
function snapshot(dir: string): Record<string, string> {
  const out: Record<string, string> = {};
  const walk = (d: string) => {
    for (const name of readdirSync(d)) {
      const path = join(d, name);
      if (statSync(path).isDirectory()) walk(path);
      else out[relative(dir, path)] = readFileSync(path, "base64");
    }
  };
  walk(dir);
  return out;
}

async function passingRun(env?: NodeJS.ProcessEnv) {
  const { root, tmp } = setup();
  const before = snapshot(root);
  const f = fake();
  const report = await dryRun({ root, run: f.run, tmp, ...(env === undefined ? {} : { env }) });
  return { root, tmp, before, report, ...f };
}

const failuresOf = (r: DryRunReport) => r.failures;

const repoRoot = new URL("../../../", import.meta.url);

/**
 * Each command line of the steps of the job check of release.yml that run in
 * the release copy, in order.
 */
function releaseCopyLines(): string[] {
  const text = readFileSync(new URL(".github/workflows/release.yml", repoRoot), "utf8");
  const map = (n: YamlNode | undefined) => (n?.kind === "map" ? n.entries : {});
  const steps = map(map(map(readYaml(text)).jobs).check).steps;
  if (steps?.kind !== "list") throw new Error("release.yml: jobs.check.steps is not a list");
  return steps.items.flatMap((step) => {
    const e = map(step);
    const dir = e["working-directory"];
    const run = e.run;
    if (dir?.kind !== "scalar" || !dir.value?.endsWith("/release-copy")) return [];
    if (run?.kind !== "scalar" || run.value === null) return [];
    return run.value
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => /^(pnpm|node) /.test(l));
  });
}

/** The run line of the step "Dry run the tarballs" of the job check of release.yml. */
function tagDryRun(): string {
  const text = readFileSync(new URL(".github/workflows/release.yml", repoRoot), "utf8");
  const map = (n: YamlNode | undefined) => (n?.kind === "map" ? n.entries : {});
  const steps = map(map(map(readYaml(text)).jobs).check).steps;
  if (steps?.kind !== "list") throw new Error("release.yml: jobs.check.steps is not a list");
  const step = steps.items.map(map).find((e) => {
    const name = e.name;
    return name?.kind === "scalar" && name.value === "Dry run the tarballs";
  });
  const run = step?.run;
  return run?.kind === "scalar" ? (run.value ?? "") : "";
}

describe("dry run", () => {
  it("stops on a dirty checkout with exit 2", async () => {
    const { root, tmp } = setup();
    const f = fake({ "git status": () => ok(" M package.json\n") });
    const report = await dryRun({ root, run: f.run, tmp });
    expect(report.exit).toBe(2);
    expect(failuresOf(report)).toEqual([
      "the checkout has changes that git archive HEAD does not hold: M package.json",
    ]);
    expect(dryRunLine(report)).toBe(
      "release-dry-run: FAIL packages=0 of 0 version=none tarballs=0 files=0 smoke=0 failures=1",
    );
    expect(f.calls.map((c) => c.kind)).toEqual([...READS, "git status"]);
    expect(readdirSync(tmp)).toEqual([]);
  });

  it("runs the steps in order", async () => {
    const { report, calls, changesets } = await passingRun();
    expect(calls.map((c) => c.kind)).toEqual([
      ...READS,
      "git status",
      "git archive",
      "extract",
      "install",
      "pnpm changeset",
      "node rewrite-unpublished.ts",
      "node prepare.ts",
      "turbo run build",
      "pnpm pack",
      "pnpm pack",
      "node check-pack.ts",
      "npm publish",
      "npm publish",
      "pnpm publish",
      "smoke install apps",
      "smoke apps",
      "smoke install kits",
      "smoke kits",
    ]);
    expect(changesets).toEqual([
      '---\n"@authtempo/client": minor\n"@authtempo/core": minor\n---\n\nDry run of the next release.\n',
    ]);
    // smoke.mjs reads the released list from the config path (review of Task 6, L1).
    // The phase is the third argument, and each phase has its own app (ruling 45).
    const smokes = calls.filter((c) => c.kind.startsWith("smoke ") && c.cmd === "node");
    expect(smokes.map((c) => [c.cwd, c.args])).toEqual(
      ["apps", "kits"].map((phase) => [
        `${report.dir}/smoke-${phase}`,
        ["smoke.mjs", `${report.dir}/repo/.changeset/config.json`, phase],
      ]),
    );
    expect(failuresOf(report)).toEqual([]);
    expect(report.exit).toBe(0);
    expect(dryRunLine(report)).toBe(
      "release-dry-run: PASS packages=2 of 2 version=0.1.0 tarballs=2 files=11 smoke=2 failures=0",
    );
    const lines = report.lines.filter((l) => l.startsWith("@authtempo/"));
    expect(lines).toHaveLength(2);
    expect(lines[0]).toMatch(/^@authtempo\/client@0\.1\.0 [0-9a-f]{64} files=5$/);
    expect(lines[1]).toMatch(/^@authtempo\/core@0\.1\.0 [0-9a-f]{64} files=6$/);
  });

  it("installs no kit tool in the apps phase", async () => {
    // The apps phase is an app that runs no kit, so a main entry that imports
    // vitest fails there. The kits phase adds the tools (ruling 45 of plan 12j).
    const { report, smokeManifests } = await passingRun();
    expect(report.exit).toBe(0);
    expect(Object.keys(smokeManifests)).toEqual(["apps", "kits"]);
    expect(smokeManifests.apps?.devDependencies).toBeUndefined();
    expect(smokeManifests.kits?.devDependencies).toEqual({ vitest: "5.0.3" });
    for (const phase of ["apps", "kits"])
      expect(Object.keys(smokeManifests[phase]?.dependencies ?? {})).toEqual([
        "@authtempo/client",
        "@authtempo/core",
      ]);
    expect(report.lines.filter((l) => l.startsWith("smoke: "))).toEqual([
      "smoke: PASS phase=apps packages=2 released=2 entries=2 kits=1 exempt=0 cli=3 failures=0",
      "smoke: PASS phase=kits packages=2 released=2 entries=1 kits=1 exempt=0 cli=0 failures=0",
    ]);
  });

  it("stops before the kits phase when the apps phase fails", async () => {
    const { root, tmp } = setup();
    const f = fake({
      "smoke apps": () =>
        fromReport(
          [
            "smoke: FAIL phase=apps packages=2 released=2 entries=2 kits=1 exempt=0 cli=3 failures=1",
            "  @authtempo/core does not load: Error [ERR_MODULE_NOT_FOUND]: Cannot find package 'vitest'",
          ],
          true,
        ),
    });
    const report = await dryRun({ root, run: f.run, tmp });
    expect(failuresOf(report)).toEqual([
      "node smoke.mjs exited 1: smoke: FAIL phase=apps packages=2 released=2 entries=2 kits=1 exempt=0 cli=3 failures=1",
      "smoke: @authtempo/core does not load: Error [ERR_MODULE_NOT_FOUND]: Cannot find package 'vitest'",
    ]);
    expect(dryRunLine(report)).toBe(
      "release-dry-run: FAIL packages=0 of 2 version=0.1.0 tarballs=2 files=11 smoke=0 failures=2",
    );
    expect(f.calls.map((c) => c.kind)).not.toContain("smoke install kits");
  });

  it("runs the release copy steps of release.yml", async () => {
    // ruling 21 of plan 12j: the dry run and the job check run one list of
    // commands in the copy. The pack and check-pack lines differ only by the
    // name and the paths that the shell fills in.
    const { report, calls } = await passingRun();
    expect(report.exit).toBe(0);
    const dir = report.dir ?? "";
    const out = `${dir}/out`;
    const kinds = [
      "install",
      "node prepare.ts",
      "turbo run build",
      "pnpm pack",
      "node check-pack.ts",
    ];
    // One pack line stands for the loop of release.yml, so the first pack call is enough.
    const firstPack = calls.find((c) => c.kind === "pnpm pack");
    const lines = calls
      .filter((c) => kinds.includes(c.kind) && (c.kind !== "pnpm pack" || c === firstPack))
      .map((c) => {
        if (c.kind === "pnpm pack")
          return `pnpm ${c.args.map((a, i) => (i === 1 ? '"$name"' : a === out ? '"$PWD/out"' : a)).join(" ")}`;
        if (c.kind === "node check-pack.ts") return `node ${c.args[0]} out/*.tgz`;
        if (c.kind === "turbo run build") {
          // One filter for each released package, which the shell reads from fixed[0].
          const filters = c.args.filter((a) => a.startsWith("--filter="));
          expect(filters).toEqual(["--filter=@authtempo/client", "--filter=@authtempo/core"]);
          const rest = c.args.filter((a) => !a.startsWith("--filter="));
          return `pnpm ${rest.join(" ")} $(jq -r '"--filter=" + .fixed[0][]' .changeset/config.json)`;
        }
        return `${c.cmd} ${c.args.join(" ")}`;
      });
    // The job check also writes the SHA-256 list of check-pack (ruling 67 of plan 12j, Low 4).
    expect(lines).toEqual(releaseCopyLines().map((l) => l.replace(" --sums out/SHA256SUMS", "")));
    expect(releaseCopyLines()).toEqual([
      "pnpm install --frozen-lockfile --offline --ignore-scripts",
      "node scripts/release/src/prepare.ts",
      `pnpm turbo run build index --cache=local:w $(jq -r '"--filter=" + .fixed[0][]' .changeset/config.json)`,
      'pnpm --filter "$name" pack --ignore-scripts --pack-destination "$PWD/out"',
      "node scripts/release/src/check-pack.ts --sums out/SHA256SUMS out/*.tgz",
    ]);
    // The job check then runs this dry run itself on its tarballs (ruling 67 of plan 12j,
    // Major 1), from the checkout, with the Postgres of the run (Task 6 of the tutorials plan).
    expect(tagDryRun()).toBe(
      'node scripts/test-servers.mjs run --only postgres -- node "$RUNNER_TEMP/release-copy/scripts/release/src/dry-run.ts" --tarballs "$RUNNER_TEMP/release-copy/out"',
    );
    expect(tagDryRun()).toBe(TAG_DRY_RUN_LINE);
  });

  it("fails when the pnpm publish list differs from the tarballs", async () => {
    const { root, tmp } = setup();
    const f = fake({
      "pnpm publish": (c) => ok(pnpmPublishLines(c.cwd, "@authtempo/core").join("\n")),
    });
    const report = await dryRun({ root, run: f.run, tmp });
    expect(failuresOf(report)).toEqual([
      "pnpm publish -r --dry-run does not list @authtempo/core@0.1.0",
    ]);
    expect(report.exit).toBe(1);
    expect(dryRunLine(report)).toBe(
      "release-dry-run: FAIL packages=1 of 2 version=0.1.0 tarballs=2 files=11 smoke=0 failures=1",
    );
    expect(f.calls.map((c) => c.kind)).not.toContain("smoke apps");
  });

  it("fails when the pnpm publish list names a package with no tarball", async () => {
    // check-packages holds private only on a released package, so an
    // unreleased package with no private reaches pnpm publish -r.
    const { root, tmp } = setup((d) => {
      const file = join(d, "packages/sdk-conformance/package.json");
      const m = JSON.parse(readFileSync(file, "utf8")) as Record<string, unknown>;
      delete m.private;
      writeFileSync(file, `${JSON.stringify(m, null, 2)}\n`);
    });
    const f = fake();
    const report = await dryRun({ root, run: f.run, tmp });
    expect(failuresOf(report)).toEqual([
      "pnpm publish -r --dry-run lists @authtempo/sdk-conformance@0.0.0, which has no tarball",
    ]);
    expect(report.exit).toBe(1);
    expect(dryRunLine(report)).toBe(
      "release-dry-run: FAIL packages=2 of 2 version=0.1.0 tarballs=2 files=11 smoke=0 failures=1",
    );
    expect(f.calls.map((c) => c.kind)).not.toContain("smoke apps");
  });

  it("fails when it reads zero packages", async () => {
    const { root, tmp } = setup((d) => {
      const file = join(d, ".changeset/config.json");
      const config = JSON.parse(readFileSync(file, "utf8")) as { fixed: string[][] };
      config.fixed = [[]];
      writeFileSync(file, `${JSON.stringify(config, null, 2)}\n`);
    });
    const f = fake();
    const report = await dryRun({ root, run: f.run, tmp });
    expect(failuresOf(report)).toEqual(["read 0 packages"]);
    expect(report.exit).toBe(1);
    expect(dryRunLine(report)).toBe(
      "release-dry-run: FAIL packages=0 of 0 version=none tarballs=0 files=0 smoke=0 failures=1",
    );
    expect(f.calls.map((c) => c.kind)).not.toContain("pnpm changeset");
  });

  it("fails when a count is not n of n", async () => {
    const { root, tmp } = setup();
    const f = fake({
      "npm publish": (c) =>
        c.args[1]?.includes("authtempo-core-")
          ? { status: 1, stdout: "", stderr: "npm error code E403\n" }
          : undefined,
    });
    const report = await dryRun({ root, run: f.run, tmp });
    expect(failuresOf(report)).toEqual([
      "@authtempo/core@0.1.0: npm publish --dry-run exited 1: npm error code E403",
    ]);
    expect(dryRunLine(report)).toBe(
      "release-dry-run: FAIL packages=1 of 2 version=0.1.0 tarballs=2 files=11 smoke=0 failures=1",
    );
  });

  it("counts the packages that pass check-pack", async () => {
    // A failure that names core holds back core only.
    const { root, tmp } = setup((d) => {
      const file = join(d, "packages/core/package.json");
      const m = JSON.parse(readFileSync(file, "utf8")) as { files: string[] };
      m.files = m.files.filter((f) => f !== "CHANGELOG.md");
      writeFileSync(file, `${JSON.stringify(m, null, 2)}\n`);
    });
    const f = fake();
    const report = await dryRun({ root, run: f.run, tmp });
    expect(failuresOf(report)).toEqual([
      "check-pack exited 1: check-pack: FAIL tarballs=2 files=10 marked=0 listed=0 failures=2",
      "check-pack: @authtempo/core@0.1.0: the tarball has no CHANGELOG.md",
      "check-pack: @authtempo/core@0.1.0: the needed file CHANGELOG.md of release/pack-needs.json is not in the tarball",
    ]);
    expect(dryRunLine(report)).toBe(
      "release-dry-run: FAIL packages=1 of 2 version=0.1.0 tarballs=2 files=10 smoke=0 failures=3",
    );
    expect(f.calls.map((c) => c.kind)).not.toContain("npm publish");

    // A failure that names no package holds back each package, so the line
    // never reads 2 of 2 on a check that did not pass.
    const broken = setup((d) => rmSync(join(d, "release/pack-needs.json")));
    const g = fake();
    const r2 = await dryRun({ root: broken.root, run: g.run, tmp: broken.tmp });
    expect(failuresOf(r2)).toHaveLength(1);
    expect(failuresOf(r2)[0]).toMatch(
      /^check-pack exited 1: Error: ENOENT: no such file or directory, open '.*\/release\/pack-needs\.json'$/,
    );
    expect(dryRunLine(r2)).toBe(
      "release-dry-run: FAIL packages=0 of 2 version=0.1.0 tarballs=2 files=11 smoke=0 failures=1",
    );
  });

  it("fails when npm publish exits 0 and prints no + line", async () => {
    // An exit code alone is a claim: the + line names what npm would publish.
    const { root, tmp } = setup();
    const f = fake({
      "npm publish": (c) =>
        c.args[1]?.includes("authtempo-core-")
          ? {
              status: 0,
              stdout: "",
              stderr:
                "npm notice Publishing to http://127.0.0.1:9 with tag latest and public access (dry-run)\n",
            }
          : undefined,
    });
    const report = await dryRun({ root, run: f.run, tmp });
    expect(failuresOf(report)).toEqual([
      "@authtempo/core@0.1.0: npm publish --dry-run does not print + @authtempo/core@0.1.0",
    ]);
    expect(dryRunLine(report)).toBe(
      "release-dry-run: FAIL packages=1 of 2 version=0.1.0 tarballs=2 files=11 smoke=0 failures=1",
    );
    expect(f.calls.map((c) => c.kind)).not.toContain("pnpm publish");
  });

  it("prints each failure line of a failed step", async () => {
    // Before Task 3b of plan 12j, 22 released packages have no engines, and the
    // person needs each name, not the last line only.
    const { root, tmp } = setup((d) => {
      for (const p of ["client", "core"]) {
        const file = join(d, `packages/${p}/package.json`);
        const m = JSON.parse(readFileSync(file, "utf8")) as Record<string, unknown>;
        delete m.engines;
        writeFileSync(file, `${JSON.stringify(m, null, 2)}\n`);
      }
    });
    const f = fake();
    const report = await dryRun({ root, run: f.run, tmp });
    expect(failuresOf(report)).toEqual([
      "prepare exited 1: prepare: FAIL packages=2 failures=2",
      "prepare: @authtempo/client: the manifest has no engines",
      "prepare: @authtempo/core: the manifest has no engines",
    ]);
    expect(dryRunLine(report)).toBe(
      "release-dry-run: FAIL packages=0 of 2 version=0.1.0 tarballs=0 files=0 smoke=0 failures=3",
    );
  });

  it("never calls publish without --dry-run, push, or tag", async () => {
    const { report, calls } = await passingRun();
    expect(report.exit).toBe(0);
    const publishes = calls.filter((c) => c.args.includes("publish"));
    expect(publishes.map((c) => c.kind)).toEqual(["npm publish", "npm publish", "pnpm publish"]);
    for (const c of publishes) expect(c.args).toContain("--dry-run");
    const git = calls.filter((c) => c.cmd === "git").map((c) => c.args[0]);
    expect(git).toEqual(["status", "archive"]);
    for (const c of calls)
      for (const word of ["push", "tag", "commit", "deprecate", "unpublish"])
        expect([c.kind, c.args.includes(word)]).toEqual([c.kind, false]);
    expect(calls.filter((c) => c.kind === "pnpm changeset").map((c) => c.args)).toEqual([
      ["changeset", "version"],
    ]);
  });

  it("never reaches a network host", async () => {
    const { report, calls } = await passingRun();
    expect(report.exit).toBe(0);
    // Each publish call names the dead address, where nothing listens. pnpm 12.8.1
    // does not read npm_config_registry (Task 6 Step 1, 2026-10-20), so the flag is the guard.
    const publishes = calls.filter((c) => c.args.includes("publish"));
    expect(publishes).toHaveLength(3);
    for (const c of publishes)
      expect([c.kind, c.args[c.args.indexOf("--registry") + 1]]).toEqual([
        c.kind,
        "http://127.0.0.1:9",
      ]);
    // A scoped name goes to the scope registry of an npmrc, not to --registry.
    expect(publishes.map((c) => c.args.filter((a) => a.includes(":registry=")))).toEqual([
      ["--@authtempo:registry=http://127.0.0.1:9"],
      ["--@authtempo:registry=http://127.0.0.1:9"],
      ["--config.@authtempo:registry=http://127.0.0.1:9"],
    ]);
    // npm reads the package document of the registry, and each retry on the dead address waits.
    expect(publishes.map((c) => c.args.filter((a) => a.includes("fetch-retries")))).toEqual([
      ["--fetch-retries=0"],
      ["--fetch-retries=0"],
      ["--config.fetch-retries=0"],
    ]);
    // Each install reads the store only.
    const installs = calls.filter(
      (c) => c.kind === "install" || c.kind.startsWith("smoke install"),
    );
    expect(installs).toHaveLength(3);
    for (const c of installs)
      expect([c.kind, c.args.includes("--offline")]).toEqual([c.kind, true]);
    // No other call names a host.
    for (const c of calls)
      for (const a of c.args)
        if (/[a-z+]+:\/\//.test(a))
          expect([c.kind, a.replace(/^.*?([a-z+]+:\/\/)/, "$1")]).toEqual([
            c.kind,
            "http://127.0.0.1:9",
          ]);
  });

  it("runs no script at pack or publish", async () => {
    const { report, calls } = await passingRun();
    expect(report.exit).toBe(0);
    const scripted = calls.filter(
      (c) => c.kind === "install" || c.kind === "pnpm pack" || c.kind === "pnpm publish",
    );
    // The install of the copy runs no install script either (ruling 64 of plan 12j, Minor 3).
    expect(scripted.map((c) => [c.kind, c.args.includes("--ignore-scripts")])).toEqual([
      ["install", true],
      ["pnpm pack", true],
      ["pnpm pack", true],
      ["pnpm publish", true],
    ]);

    // A prepack script of core does not run at the real pack, and check-pack refuses it.
    const { root, tmp } = setup((d) => {
      const file = join(d, "packages/core/package.json");
      const m = JSON.parse(readFileSync(file, "utf8")) as Record<string, unknown>;
      m.scripts = { prepack: "node -e \"require('fs').writeFileSync('ran.txt', '')\"" };
      writeFileSync(file, `${JSON.stringify(m, null, 2)}\n`);
    });
    let ran = true;
    const f = fake({
      "node check-pack.ts": (c) => {
        ran = existsSync(join(c.cwd, "packages/core/ran.txt"));
        return undefined;
      },
    });
    const scriptRun = await dryRun({ root, run: f.run, tmp });
    expect(ran).toBe(false);
    expect(failuresOf(scriptRun)).toEqual([
      "check-pack exited 1: check-pack: FAIL tarballs=2 files=11 marked=0 listed=0 failures=1",
      "check-pack: @authtempo/core@0.1.0: scripts.prepack runs at pack or publish",
    ]);
    expect(dryRunLine(scriptRun)).toBe(
      "release-dry-run: FAIL packages=1 of 2 version=0.1.0 tarballs=2 files=11 smoke=0 failures=2",
    );
  });

  it("runs no script at the real pnpm publish", () => {
    const repo = copyFixture((d) => {
      changesetVersion(d, "Add the first release.");
      writeFileSync(join(d, ".release-copy"), "");
    });
    made.push(repo);
    expect(prepare(repo).failures).toEqual([]);
    const scripts = ["prepublishOnly", "prepack", "prepare", "publish", "postpack", "postpublish"];
    const file = join(repo, "packages/core/package.json");
    const m = JSON.parse(readFileSync(file, "utf8")) as Record<string, unknown>;
    m.scripts = Object.fromEntries(
      scripts.map((s) => [s, `node -e "require('fs').writeFileSync('ran-${s}.txt', '')"`]),
    );
    writeFileSync(file, `${JSON.stringify(m, null, 2)}\n`);
    const temp = mkdtempSync(join(tmpdir(), "authtempo-scripts-test-"));
    made.push(temp);
    const { files, paths } = childFiles(temp);
    const r = spawnRun("pnpm", PNPM_PUBLISH_ARGS, repo, childEnv(process.env, files, paths));
    expect([r.status, r.stdout.includes("📦 @authtempo/core@0.1.0 → http://127.0.0.1:9/")]).toEqual(
      [0, true],
    );
    expect(readdirSync(join(repo, "packages/core")).filter((f) => f.startsWith("ran-"))).toEqual(
      [],
    );
  });

  it("gives each child the keys of the allowlist only", async () => {
    // The env of a person on the day before a release: a token, a scope
    // registry, and a user npmrc (review of Task 6, M1).
    const parent = {
      PATH: "/bin",
      HOME: "/home/person",
      TMPDIR: "/tmp/person",
      LANG: "en_US.UTF-8",
      NPM_TOKEN: "FAKE-TEST-TOKEN",
      NODE_AUTH_TOKEN: "FAKE-TEST-TOKEN",
      NODE_OPTIONS: "--require /home/person/hook.cjs",
      NPM_CONFIG_USERCONFIG: "/home/person/.npmrc",
      npm_config_registry: "http://127.0.0.1:1/",
      "npm_config_@authtempo:registry": "http://127.0.0.1:1/",
      TURBO_TOKEN: "FAKE-TEST-TOKEN",
      TURBO_TEAM: "person",
      TURBO_API: "http://127.0.0.1:1",
    };
    const { report, calls } = await passingRun(parent);
    expect(report.exit).toBe(0);
    const dir = report.dir ?? "";
    // 20 calls, and the rewrite of a source at 0.0.0 (ruling 50 of plan 12j).
    expect(calls).toHaveLength(21);
    const fixed = {
      PATH: "/bin",
      TMPDIR: "/tmp/person",
      LANG: "en_US.UTF-8",
      CI: "1",
      NO_COLOR: "1",
      WRANGLER_SEND_METRICS: "false",
      WRANGLER_HIDE_BANNER: "true",
      TURBO_TELEMETRY_DISABLED: "1",
      NPM_CONFIG_USERCONFIG: `${dir}/npmrc-user`,
      NPM_CONFIG_GLOBALCONFIG: `${dir}/npmrc-global`,
    };
    // Only the three path reads get the HOME of the person.
    for (const c of calls.slice(0, 3))
      expect([c.kind, c.env]).toEqual([c.kind, { ...fixed, HOME: "/home/person" }]);
    for (const c of calls.slice(3))
      expect([c.kind, c.env]).toEqual([
        c.kind,
        {
          ...fixed,
          HOME: `${dir}/home`,
          pnpm_config_store_dir: "/home/person/Library/pnpm/store/v11",
          pnpm_config_cache_dir: "/home/person/Library/Caches/pnpm",
          npm_config_cache: "/home/person/.npm",
        },
      ]);
    // A key that the parent lacks stays out of the child.
    const bare = await passingRun({ PATH: "/bin", NPM_TOKEN: "FAKE-TEST-TOKEN" });
    const keys = [
      "CI",
      "NO_COLOR",
      "NPM_CONFIG_GLOBALCONFIG",
      "NPM_CONFIG_USERCONFIG",
      "PATH",
      "TURBO_TELEMETRY_DISABLED",
      "WRANGLER_HIDE_BANNER",
      "WRANGLER_SEND_METRICS",
    ];
    for (const c of bare.calls.slice(0, 3))
      expect([c.kind, Object.keys(c.env).sort()]).toEqual([c.kind, keys]);
    for (const c of bare.calls.slice(3))
      expect([c.kind, Object.keys(c.env).sort()]).toEqual([
        c.kind,
        [
          ...keys,
          "HOME",
          "npm_config_cache",
          "pnpm_config_cache_dir",
          "pnpm_config_store_dir",
        ].sort(),
      ]);
  });

  it("gives the Postgres of the run to the apps smoke only", async () => {
    // Task 6 of the tutorials plan: the smoke starts the Postgres stacks on
    // the Postgres of the run. No other child gets the key.
    const parent = {
      PATH: "/bin",
      NPM_TOKEN: "FAKE-TEST-TOKEN",
      // An address where nothing listens: a port of the test servers is for scripts/test-ports.mjs only.
      TEMPO_AUTH_PG_URL: "postgres://tempo:tempo@127.0.0.1:1/tempo_auth",
    };
    const { report, calls } = await passingRun(parent);
    expect(report.exit).toBe(0);
    const held = calls.map((c) => [
      c.kind,
      c.env.TEMPO_AUTH_PG_URL ?? "none",
      c.env.NPM_TOKEN ?? "none",
    ]);
    expect(held.filter(([kind]) => kind === "smoke apps")).toEqual([
      ["smoke apps", parent.TEMPO_AUTH_PG_URL, "none"],
    ]);
    expect(held.filter(([kind]) => kind !== "smoke apps")).toEqual(
      calls.filter((c) => c.kind !== "smoke apps").map((c) => [c.kind, "none", "none"]),
    );
  });

  it("logs the time lines of the smoke on stderr", async () => {
    const { root, tmp } = setup();
    const f = fake({
      "smoke apps": () => ({
        status: 0,
        stdout:
          "smoke: PASS phase=apps packages=2 released=2 entries=2 kits=1 exempt=0 cli=3 failures=0\n",
        stderr: "smoke: node install 1.2 s, typecheck 0.9 s, start 2.1 s\nnoise\n",
      }),
    });
    const logged: string[] = [];
    const report = await dryRun({ root, run: f.run, tmp, log: (l) => logged.push(l) });
    expect(report.exit).toBe(0);
    expect(logged.filter((l) => l.includes("smoke: "))).toEqual([
      "dry-run: smoke: node install 1.2 s, typecheck 0.9 s, start 2.1 s",
    ]);
  });

  it("writes the two npmrc files empty before the first call", async () => {
    const { root, tmp } = setup();
    const seen: string[] = [];
    const f = fake();
    // childEnv is the env that the dry run gives a child, not the process env.
    const run: Run = (cmd, args, cwd, childEnv) => {
      for (const key of ["NPM_CONFIG_USERCONFIG", "NPM_CONFIG_GLOBALCONFIG"])
        seen.push(`${key}=${JSON.stringify(readFileSync(childEnv[key] ?? "", "utf8"))}`);
      return f.run(cmd, args, cwd, childEnv);
    };
    const report = await dryRun({ root, run, tmp });
    expect(report.exit).toBe(0);
    expect(new Set(seen)).toEqual(
      new Set(['NPM_CONFIG_USERCONFIG=""', 'NPM_CONFIG_GLOBALCONFIG=""']),
    );
  });

  it("gives each child an empty HOME in the temp folder", async () => {
    // The HOME of the person holds the pnpm config.yaml and the turbo and
    // Vercel tokens (review of the Task 6 fix, M1).
    const { root, tmp } = setup();
    const f = fake();
    const homes: string[] = [];
    const run: Run = (cmd, args, cwd, env) => {
      const home = env.HOME ?? "";
      homes.push(
        `${kindOf(cmd, args, cwd)} ${existsSync(home) ? readdirSync(home).length : "none"}`,
      );
      return f.run(cmd, args, cwd, env);
    };
    const report = await dryRun({ root, run, tmp, env: { PATH: "/bin", HOME: root } });
    expect(report.exit).toBe(0);
    const dir = report.dir ?? "";
    const kinds = f.calls.map((c) => c.kind);
    expect(f.calls.map((c) => c.env.HOME)).toEqual(
      kinds.map((k) => (READS.includes(k) ? root : `${dir}/home`)),
    );
    // Each path read runs in the empty folder, so no project config of the checkout applies.
    expect(f.calls.slice(0, 3).map((c) => c.cwd)).toEqual([
      `${dir}/home`,
      `${dir}/home`,
      `${dir}/home`,
    ]);
    expect(homes.slice(3).filter((h) => !h.endsWith(" 0"))).toEqual([]);
  });

  it("reads each tool path from the real tools under a HOME with a UUID in its path", () => {
    // npm 11.19.1 refuses npm config get cache for such a path (read 2026-10-21).
    // The scratch folder of a test run, or the HOME of a person, can hold one.
    const temp = mkdtempSync(join(tmpdir(), "authtempo-paths-test-"));
    made.push(temp);
    const home = join(temp, "1d7dbbd2-d6ae-4374-aa2c-2cb5aa1a5566", "person");
    mkdirSync(home, { recursive: true });
    const { files } = childFiles(join(temp, "child"));
    const read = readToolPaths(
      spawnRun,
      readEnv({ PATH: process.env.PATH, HOME: home }, files),
      files.home,
    );
    expect(read.failures).toEqual([]);
    expect(read.paths.npmCache).toBe(join(home, ".npm"));
    // The pnpm folders differ by platform, and each one is under the HOME.
    for (const path of [read.paths.store, read.paths.pnpmCache])
      expect([path, path.startsWith(`${home}/`)]).toEqual([path, true]);
  });

  it("keeps PNPM_HOME in the env of the path reads and of the children", () => {
    // pnpm/action-setup puts the store under PNPM_HOME. Without the key, pnpm store path
    // names an empty store, and each offline install fails (job check, 2026-11-16).
    const temp = mkdtempSync(join(tmpdir(), "authtempo-pnpm-home-test-"));
    made.push(temp);
    const { files } = childFiles(join(temp, "child"));
    const parent = {
      PATH: "/bin",
      HOME: "/h",
      PNPM_HOME: "/runner/setup-pnpm",
      NPM_TOKEN: "secret",
    };
    expect(readEnv(parent, files).PNPM_HOME).toBe("/runner/setup-pnpm");
    const env = childEnv(parent, files, { store: "/s", pnpmCache: "/c", npmCache: "/n" });
    expect(env.PNPM_HOME).toBe("/runner/setup-pnpm");
    expect(env.NPM_TOKEN).toBeUndefined();
  });

  it("names the package of a pnpm error on the lines after the code", async () => {
    const { root, tmp } = setup();
    const f = fake({
      install: () => ({
        status: 1,
        stdout: "",
        stderr:
          "Error: ERR_PNPM_NO_OFFLINE_TARBALL\n× installing dependencies\n╰─▶ Failed to fetch tarball for left-pad@1.3.0\n",
      }),
    });
    const report = await dryRun({ root, run: f.run, tmp });
    expect(failuresOf(report)).toEqual([
      "pnpm install exited 1: Error: ERR_PNPM_NO_OFFLINE_TARBALL | × installing dependencies | ╰─▶ Failed to fetch tarball for left-pad@1.3.0",
    ]);
  });

  it("fails when a tool path read fails", async () => {
    const { root, tmp } = setup();
    const f = fake({
      "pnpm store": () => ({ status: 1, stdout: "", stderr: "ERR_PNPM_SOMETHING\n" }),
      "npm exec": () => ok("undefined\n"),
    });
    const report = await dryRun({ root, run: f.run, tmp });
    expect(report.exit).toBe(1);
    expect(failuresOf(report)).toEqual([
      "pnpm store path exited 1: ERR_PNPM_SOMETHING",
      "npm exec --offline -c node -p process.env.npm_config_cache printed no one absolute path: undefined",
    ]);
    expect(f.calls.map((c) => c.kind)).toEqual(READS);
    expect(readdirSync(tmp)).toEqual([]);
  });

  it("fails when a publish line names another registry than the dead one", async () => {
    const { root, tmp } = setup();
    const f = fake({
      "npm publish": (c) =>
        c.args[1]?.includes("authtempo-core-")
          ? {
              status: 0,
              stdout: "+ @authtempo/core@0.1.0\n",
              stderr:
                "npm notice Publishing to https://registry.npmjs.org/ with tag latest and public access (dry-run)\n",
            }
          : undefined,
    });
    const report = await dryRun({ root, run: f.run, tmp });
    expect(failuresOf(report)).toEqual([
      "@authtempo/core@0.1.0: npm publish --dry-run names the registry https://registry.npmjs.org/, not http://127.0.0.1:9",
    ]);
    expect(dryRunLine(report)).toBe(
      "release-dry-run: FAIL packages=1 of 2 version=0.1.0 tarballs=2 files=11 smoke=0 failures=1",
    );

    // An npm answer that names no registry is not proof of the dead one.
    const silent = setup();
    const quiet = fake({
      "npm publish": (c) =>
        c.args[1]?.includes("authtempo-client-") ? ok("+ @authtempo/client@0.1.0\n") : undefined,
    });
    const r2 = await dryRun({ root: silent.root, run: quiet.run, tmp: silent.tmp });
    expect(failuresOf(r2)).toEqual([
      "@authtempo/client@0.1.0: npm publish --dry-run names no registry",
    ]);

    const other = setup();
    const g = fake({
      "pnpm publish": (c) =>
        ok(
          pnpmPublishLines(c.cwd)
            .map((l) => l.replace("http://127.0.0.1:9/", "https://registry.npmjs.org/"))
            .join("\n"),
        ),
    });
    const r3 = await dryRun({ root: other.root, run: g.run, tmp: other.tmp });
    expect(failuresOf(r3)).toEqual([
      "pnpm publish -r --dry-run names the registry https://registry.npmjs.org/ for @authtempo/client@0.1.0, not http://127.0.0.1:9",
      "pnpm publish -r --dry-run names the registry https://registry.npmjs.org/ for @authtempo/core@0.1.0, not http://127.0.0.1:9",
    ]);
    expect(dryRunLine(r3)).toBe(
      "release-dry-run: FAIL packages=0 of 2 version=0.1.0 tarballs=2 files=11 smoke=0 failures=2",
    );
    expect(g.calls.map((c) => c.kind)).not.toContain("smoke apps");
  });

  it("writes only under the temp folder", async () => {
    const { root, tmp, before, report, calls } = await passingRun();
    expect(report.exit).toBe(0);
    const dir = report.dir ?? "";
    expect(dir.startsWith(`${tmp}/authtempo-release-`)).toBe(true);
    const inside = (p: string) => p === dir || p.startsWith(`${dir}/`);
    const archive = calls.findIndex((c) => c.kind === "git archive");
    for (const c of calls.slice(archive + 1))
      expect([c.kind, inside(c.cwd)]).toEqual([c.kind, true]);
    for (const c of calls.slice(archive))
      for (const flag of ["-o", "-C", "--pack-destination"])
        if (c.args.includes(flag))
          expect([c.kind, inside(c.args[c.args.indexOf(flag) + 1] ?? "")]).toEqual([c.kind, true]);
    // The checkout is unchanged, and the temp folder is gone without --keep.
    expect(snapshot(root)).toEqual(before);
    expect(existsSync(dir)).toBe(false);
  });
});

/**
 * A loopback listener on a free port in its own process, because each publish
 * call blocks this process. It writes one line for each request to `log`.
 */
async function listen(log: string): Promise<{ url: string; stop: () => void }> {
  const code = `
    const { createServer } = require("node:http");
    const { appendFileSync } = require("node:fs");
    const server = createServer((req, res) => {
      appendFileSync(${JSON.stringify(log)}, req.method + " " + req.url + " " + (req.headers.authorization ?? "none") + "\\n");
      res.statusCode = 404;
      res.setHeader("content-type", "application/json");
      res.end("{}");
    });
    server.listen(0, "127.0.0.1", () => console.log(server.address().port));
  `;
  writeFileSync(log, "");
  const child = spawn(process.execPath, ["-e", code], { stdio: ["ignore", "pipe", "inherit"] });
  const port = await new Promise<string>((ok, fail) => {
    child.stdout.once("data", (d: Buffer) => ok(d.toString().trim()));
    child.once("exit", (status) => fail(new Error(`the listener exited ${status}`)));
  });
  return { url: `http://127.0.0.1:${port}/`, stop: () => child.kill() };
}

describe("dry run against a scope registry", () => {
  it("sends no request to the scope registry of the env or of an npmrc", async () => {
    // Each released name is @authtempo/*. npm and pnpm send a scoped name to
    // the scope registry of an npmrc, not to --registry (review of Task 6, M1).
    const temp = mkdtempSync(join(tmpdir(), "authtempo-scope-test-"));
    made.push(temp);
    const log = join(temp, "requests.log");
    const listener = await listen(log);
    try {
      const host = listener.url.slice("http:".length, -1);
      const npmrc = `@authtempo:registry=${listener.url}\n${host}/:_authToken=FAKE-TEST-TOKEN\n`;
      const home = join(temp, "home");
      mkdirSync(home);
      writeFileSync(join(home, ".npmrc"), npmrc);
      writeFileSync(join(temp, "user.npmrc"), npmrc);
      const parent: NodeJS.ProcessEnv = {
        ...process.env,
        HOME: home,
        NPM_CONFIG_USERCONFIG: join(temp, "user.npmrc"),
        "npm_config_@authtempo:registry": listener.url,
        NPM_TOKEN: "FAKE-TEST-TOKEN",
        NODE_AUTH_TOKEN: "FAKE-TEST-TOKEN",
      };

      // A release copy after prepare, and its tarballs.
      const repo = copyFixture((d) => {
        changesetVersion(d, "Add the first release.");
        writeFileSync(join(d, ".release-copy"), "");
      });
      made.push(repo);
      expect(prepare(repo).failures).toEqual([]);
      const out = join(temp, "out");
      mkdirSync(out);
      execFileSync("pnpm", ["--filter", "@authtempo/core", "pack", "--pack-destination", out], {
        cwd: repo,
        env: { ...process.env, NO_COLOR: "1" },
        stdio: "pipe",
      });
      const [tarball = ""] = readdirSync(out);
      const { files, paths } = childFiles(join(temp, "child"));

      // Each guard holds alone: the env without the scope arguments, and the
      // scope arguments with the env of the parent.
      const cases: [label: string, env: ChildEnv, scope: boolean][] = [
        ["both", childEnv(parent, files, paths), true],
        ["env alone", childEnv(parent, files, paths), false],
        ["arguments alone", parent as ChildEnv, true],
      ];
      const drop = (args: readonly string[], scope: boolean) =>
        args.filter((a) => scope || (a !== NPM_SCOPE_REGISTRY && a !== PNPM_SCOPE_REGISTRY));
      for (const [label, env, scope] of cases) {
        const npm = spawnRun("npm", drop(npmPublishArgs(join(out, tarball)), scope), out, env);
        const pnpm = spawnRun("pnpm", drop(PNPM_PUBLISH_ARGS, scope), repo, env);
        const lines = (r: RunResult) => `${r.stdout}\n${r.stderr}`.split("\n").map((l) => l.trim());
        // npm names the --registry value with a slash and the scope value without one.
        const said = [
          ...lines(npm)
            .filter((l) => l.includes("Publishing to"))
            .map((l) => l.replace("127.0.0.1:9/ ", "127.0.0.1:9 ")),
          ...lines(pnpm)
            .filter((l) => l.includes(" → "))
            .sort(),
        ];
        expect([label, npm.status, pnpm.status, said, readFileSync(log, "utf8")]).toEqual([
          label,
          0,
          0,
          [
            "npm notice Publishing to http://127.0.0.1:9 with tag latest and public access (dry-run)",
            "📦 @authtempo/client@0.1.0 → http://127.0.0.1:9/",
            "📦 @authtempo/core@0.1.0 → http://127.0.0.1:9/",
          ],
          "",
        ]);
      }
    } finally {
      listener.stop();
    }
  });
});

describe("dry run against a remote cache", () => {
  it("sends no request to the remote cache of a committed turbo.json", async () => {
    // turbo 2.11.7 reads the token of turbo login and of the Vercel CLI from
    // HOME. With remoteCache in turbo.json, it sends the token and each build
    // output to that host (review of the Task 6 fix, M1).
    const temp = mkdtempSync(join(tmpdir(), "authtempo-cache-test-"));
    made.push(temp);
    const log = join(temp, "requests.log");
    const listener = await listen(log);
    try {
      const home = join(temp, "person");
      for (const file of [
        "Library/Application Support/turborepo/config.json",
        "Library/Application Support/com.vercel.cli/auth.json",
      ]) {
        mkdirSync(join(home, file, ".."), { recursive: true });
        writeFileSync(join(home, file), '{"token":"FAKE-TEST-TOKEN"}\n');
      }
      const root = JSON.parse(readFileSync(new URL("package.json", repoRoot), "utf8")) as {
        packageManager: string;
      };
      const repo = copyFixture((d) => {
        const remoteCache = { apiUrl: listener.url.slice(0, -1), teamId: "team_test" };
        // The build command also names the index task, so the config holds it.
        const turbo = { tasks: { build: { outputs: [] }, index: { outputs: [] } }, remoteCache };
        writeFileSync(join(d, "turbo.json"), `${JSON.stringify(turbo, null, 2)}\n`);
        // turbo reads the workspace of the packageManager of the root manifest.
        for (const [file, key, value] of [
          ["package.json", "packageManager", root.packageManager],
          ["packages/core/package.json", "scripts", { build: "node -e 0" }],
          ["packages/client/package.json", "scripts", { build: "node -e 0" }],
        ] as const) {
          const m = JSON.parse(readFileSync(join(d, file), "utf8")) as Record<string, unknown>;
          m[key] = value;
          writeFileSync(join(d, file), `${JSON.stringify(m, null, 2)}\n`);
        }
      });
      made.push(repo);
      const { files, paths } = childFiles(join(temp, "child"));
      const env = childEnv({ ...process.env, HOME: home }, files, paths);
      const turbo = fileURLToPath(new URL("node_modules/.bin/turbo", repoRoot));
      const [pnpm, sub, ...args] = buildCommand(["@authtempo/client", "@authtempo/core"]);
      expect([pnpm, sub]).toEqual(["pnpm", "turbo"]);
      // Each guard holds alone: the empty HOME with the --force of the old
      // command, and the cache flag with the HOME of the person.
      const forced = args.map((a) => (a.startsWith("--cache=") ? "--force" : a));
      const cases: [label: string, env: ChildEnv, args: readonly string[]][] = [
        ["both", env, args],
        ["empty HOME alone", env, forced],
        ["cache flag alone", { ...env, HOME: home }, args],
      ];
      for (const [label, e, a] of cases) {
        const r = spawnRun(turbo, a, repo, e);
        expect([
          label,
          r.status,
          /Tasks:\s+2 successful, 2 total/.test(r.stdout),
          readFileSync(log, "utf8"),
        ]).toEqual([label, 0, true, ""]);
      }
    } finally {
      listener.stop();
    }
  });
});

/** A release copy of the fixture after changeset version and prepare, after `edit`. */
function preparedCopy(edit: (dir: string) => void = () => {}): string {
  const repo = copyFixture((d) => {
    changesetVersion(d, "Add the first release.");
    writeFileSync(join(d, ".release-copy"), "");
    edit(d);
  });
  made.push(repo);
  expect(prepare(repo).failures).toEqual([]);
  return repo;
}

describe("dry run behind a proxy", () => {
  it("sends no request to a proxy of the copy or of HOME", async () => {
    // pnpm 12.8.1 reads a proxy from three files that the env allowlist does
    // not hold (review of the Task 6 fix, m1).
    const temp = mkdtempSync(join(tmpdir(), "authtempo-proxy-test-"));
    made.push(temp);
    const log = join(temp, "requests.log");
    const listener = await listen(log);
    try {
      const proxy = (a: string, b: string) => `${a}${listener.url}\n${b}${listener.url}\n`;
      // The config.yaml of pnpm under HOME: the macOS folder and the XDG folder of Linux.
      const home = join(temp, "person");
      for (const dir of ["Library/Preferences/pnpm", ".config/pnpm"]) {
        mkdirSync(join(home, dir), { recursive: true });
        writeFileSync(join(home, dir, "config.yaml"), proxy("httpProxy: ", "httpsProxy: "));
      }
      const plain = preparedCopy();
      const { files, paths } = childFiles(join(temp, "child"));
      // The parent has the HOME of the person, as the dry run of the person does.
      const env = childEnv({ ...process.env, HOME: home }, files, paths);
      const noproxy = (args: readonly string[]) => args.filter((a) => !a.includes("noproxy"));
      const cases: [label: string, repo: string, env: ChildEnv, args: readonly string[]][] = [
        [
          "the root .npmrc of the copy",
          preparedCopy((d) => writeFileSync(join(d, ".npmrc"), proxy("proxy=", "https-proxy="))),
          env,
          PNPM_PUBLISH_ARGS,
        ],
        [
          "pnpm-workspace.yaml",
          preparedCopy((d) => {
            const file = join(d, "pnpm-workspace.yaml");
            writeFileSync(file, readFileSync(file, "utf8") + proxy("httpProxy: ", "httpsProxy: "));
          }),
          env,
          PNPM_PUBLISH_ARGS,
        ],
        ["config.yaml under HOME", plain, { ...env, HOME: home }, PNPM_PUBLISH_ARGS],
        // The empty HOME holds no config.yaml, also with no noproxy.
        ["config.yaml under the empty HOME", plain, env, noproxy(PNPM_PUBLISH_ARGS)],
      ];
      // One expect for all cases, so a failure names each source that reached the proxy.
      const seen = cases.map(([label, repo, e, args]) => {
        const r = spawnRun("pnpm", args, repo, e);
        const said = r.stdout
          .split("\n")
          .map((l) => l.trim())
          .filter((l) => l.includes(" → "))
          .sort();
        const requests = readFileSync(log, "utf8");
        writeFileSync(log, "");
        return [label, r.status, said, requests];
      });
      expect(seen).toEqual(
        cases.map(([label]) => [
          label,
          0,
          [
            "📦 @authtempo/client@0.1.0 → http://127.0.0.1:9/",
            "📦 @authtempo/core@0.1.0 → http://127.0.0.1:9/",
          ],
          "",
        ]),
      );
    } finally {
      listener.stop();
    }
  });
});

describe("the notes of a source at 0.0.0 in the dry run (rulings 47 and 50 of plan 12j)", () => {
  const CLIENT = "packages/client/README.md";
  const NOTE = `The packages are ${UNPUBLISHED_MARK}.`;
  const CLIENT_NOTE: UnpublishedFile = {
    path: CLIENT,
    notes: [{ form: UNPUBLISHED_MARK, note: NOTE, published: "Run `pnpm add @authtempo/client`." }],
  };
  /** A checkout whose client README holds the note, as each listed file does on main. */
  const noted = () => setup((d) => appendFileSync(join(d, CLIENT), `\n${NOTE}\n`));
  const kinds = (calls: readonly { kind: string }[]) => calls.map((c) => c.kind);

  it("rewrites each listed note in the copy before the pack, and check-pack passes", async () => {
    const { root, tmp } = noted();
    const f = fake({}, { files: [CLIENT_NOTE], code: [] });
    const report = await dryRun({ root, run: f.run, tmp });
    expect(failuresOf(report)).toEqual([]);
    expect(report.exit).toBe(0);
    expect(report.notes).toEqual([
      "rewrite-unpublished: PASS files=1 notes=1 pages=0 lines=0 texts=0 hand=0 failures=0",
    ]);
    // The rewrite runs after changeset version and before prepare, so each tarball holds its result.
    const k = kinds(f.calls);
    expect(k.indexOf("node rewrite-unpublished.ts")).toBe(k.indexOf("pnpm changeset") + 1);
    expect(f.calls.find((c) => c.kind === "node rewrite-unpublished.ts")?.args).toEqual([
      "scripts/release/src/rewrite-unpublished.ts",
    ]);
    expect(dryRunLine(report)).toBe(
      "release-dry-run: PASS packages=2 of 2 version=0.1.0 tarballs=2 files=11 smoke=2 failures=0",
    );
    // The dry run writes only its copy: the checkout keeps the note.
    expect(readFileSync(join(root, CLIENT), "utf8")).toContain(NOTE);
  });

  it("fails a note form that the rewrite misses, at check-pack (the P-note break)", async () => {
    // The lists lack the note of the client README, as a list that misses a form does.
    const { root, tmp } = noted();
    const f = fake();
    const report = await dryRun({ root, run: f.run, tmp });
    expect(failuresOf(report)).toEqual([
      "check-pack exited 1: check-pack: FAIL tarballs=2 files=11 marked=1 listed=0 failures=1",
      `check-pack: ${CLIENT} holds the note "${UNPUBLISHED_MARK}" at 0.1.0, and UNPUBLISHED_FILES lacks it; no packed file holds it above 0.0.0`,
    ]);
    expect(report.exit).toBe(1);
    expect(kinds(f.calls)).not.toContain("npm publish");
  });

  it("stops before the pack when a listed note is not in its file", async () => {
    const { root, tmp } = setup();
    const f = fake({}, { files: [CLIENT_NOTE], code: [] });
    const report = await dryRun({ root, run: f.run, tmp });
    expect(failuresOf(report)).toEqual([
      "rewrite-unpublished exited 1: rewrite-unpublished: FAIL files=1 notes=0 pages=0 lines=0 texts=0 hand=0 failures=1",
      `rewrite-unpublished: ${CLIENT} holds a note of UNPUBLISHED_FILES 0 times, not once: ${NOTE}`,
    ]);
    expect(kinds(f.calls)).not.toContain("node prepare.ts");
    // A rewrite that prints no PASS line stops the run too.
    const silent = fake({ "node rewrite-unpublished.ts": () => ok() });
    const r2 = await dryRun({ root, run: silent.run, tmp });
    expect(failuresOf(r2)).toEqual(["rewrite-unpublished printed no PASS line: no output"]);
  });

  it("runs no rewrite for a source above 0.0.0, so check-pack decides alone", async () => {
    // A checkout at 0.1.0: the note had to go on the version branch.
    const { root, tmp } = setup((d) => {
      appendFileSync(join(d, CLIENT), `\n${NOTE}\n`);
      for (const dir of ["packages/client", "packages/core"]) {
        const file = join(d, dir, "package.json");
        writeFileSync(
          file,
          readFileSync(file, "utf8").replace('"version": "0.0.0"', '"version": "0.1.0"'),
        );
      }
    });
    const f = fake({}, { files: [CLIENT_NOTE], code: [] });
    const report = await dryRun({ root, run: f.run, tmp });
    expect(report.version).toBe("0.1.0");
    expect(kinds(f.calls)).not.toContain("node rewrite-unpublished.ts");
    expect(failuresOf(report)).toEqual([
      "check-pack exited 1: check-pack: FAIL tarballs=2 files=11 marked=1 listed=1 failures=1",
      `check-pack: ${listedNoteFailure(CLIENT, [UNPUBLISHED_MARK], "0.1.0")}`,
    ]);
    expect(report.notes).toEqual([]);
  });
});

/**
 * The tarballs of a prepared release copy at 0.1.0, as the job check of
 * release.yml packs them into out/: the version module of the build, then a
 * real pnpm pack of each released package.
 */
function packedCopy(): { repo: string; out: string } {
  const repo = preparedCopy();
  for (const p of readWorkspace(repo)) {
    const constant = VERSION_CONSTANTS[p.name];
    if (constant === undefined) continue;
    writeFileSync(
      join(repo, p.dir, constant.file),
      `export const ${constant.name} = ${JSON.stringify(p.manifest.version)};\n`,
    );
  }
  const out = join(repo, "out");
  mkdirSync(out);
  for (const name of releasedNames(repo))
    execFileSync(
      "pnpm",
      ["--filter", name, "pack", "--ignore-scripts", "--pack-destination", out],
      { cwd: repo, env: { ...process.env, NO_COLOR: "1" }, stdio: "ignore" },
    );
  return { repo, out };
}

describe("the dry run of a tag and of the tarballs of the job check (ruling 67 of plan 12j, Major 1)", () => {
  const kinds = (calls: readonly { kind: string }[]) => calls.map((c) => c.kind);

  it("packs the version of HEAD with --at, with no changeset and no rewrite", async () => {
    // A tag of the merged version branch: the group is at 0.1.0, as the tag says.
    const { root, tmp } = setup((d) => changesetVersion(d, "Add the first release."));
    const f = fake();
    const report = await dryRun({ root, run: f.run, tmp, at: "0.1.0" });
    expect(failuresOf(report)).toEqual([]);
    expect(kinds(f.calls)).toEqual([
      ...READS,
      "git status",
      "git archive",
      "extract",
      "install",
      "node prepare.ts",
      "turbo run build",
      "pnpm pack",
      "pnpm pack",
      "node check-pack.ts",
      "npm publish",
      "npm publish",
      "pnpm publish",
      "smoke install apps",
      "smoke apps",
      "smoke install kits",
      "smoke kits",
    ]);
    expect(f.changesets).toEqual([]);
    expect(dryRunLine(report)).toBe(
      "release-dry-run: PASS packages=2 of 2 version=0.1.0 tarballs=2 files=11 smoke=2 failures=0",
    );
  });

  // Task 8 of the agent docs plan: the build of the copy runs the index task of
  // @authtempo/mcp, which builds the site. The site build fails on a changelog
  // version with no row of RELEASE_DATES. A version commit has the rows (step 4
  // of "At each release" in docs/release/RUNBOOK.md), so the copy at the next
  // minor gets them too. A tag already holds its rows, so --at writes none.
  it("writes the release dates of the next minor before the build of the index", async () => {
    let dates = "";
    let args: string[] = [];
    const { root, tmp } = setup();
    const f = fake({
      "turbo run build": (call) => {
        dates = readFileSync(join(call.cwd, DATES_FILE), "utf8");
        args = call.args;
        return undefined;
      },
    });
    const report = await dryRun({ root, run: f.run, tmp });
    expect(failuresOf(report)).toEqual([]);
    expect(args.slice(0, 5)).toEqual(["turbo", "run", "build", "index", "--cache=local:w"]);
    const row =
      /^ {2}"(@authtempo\/[a-z-]+@\d+\.\d+\.\d+)": "\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",$/gm;
    const rows = [...dates.matchAll(row)];
    expect(rows.map((r) => r[1])).toEqual(["@authtempo/client@0.1.0", "@authtempo/core@0.1.0"]);
    // The checkout keeps its file: the rows are in the copy only.
    expect(readFileSync(join(root, DATES_FILE), "utf8")).toContain("= {};");

    const tag = setup((d) => changesetVersion(d, "Add the first release."));
    let tagDates = "";
    const g = fake({
      "turbo run build": (call) => {
        tagDates = readFileSync(join(call.cwd, DATES_FILE), "utf8");
        return undefined;
      },
    });
    const atTag = await dryRun({ root: tag.root, run: g.run, tmp: tag.tmp, at: "0.1.0" });
    expect(failuresOf(atTag)).toEqual([]);
    expect(tagDates).toBe(readFileSync(join(tag.root, DATES_FILE), "utf8"));
  });

  it("fails --at with another version before the install", async () => {
    const { root, tmp } = setup((d) => changesetVersion(d, "Add the first release."));
    const f = fake();
    const report = await dryRun({ root, run: f.run, tmp, at: "0.2.0" });
    expect(failuresOf(report)).toEqual([
      "the released packages hold 0.1.0, not 0.2.0, the version of --at",
    ]);
    expect(report.exit).toBe(1);
    expect(kinds(f.calls)).not.toContain("install");
  });

  it("runs check-pack, both publish dry runs, and the smoke on the tarballs of a folder", async () => {
    const { repo, out } = packedCopy();
    const tmp = mkdtempSync(join(tmpdir(), "authtempo-dry-run-test-"));
    made.push(tmp);
    const f = fake({}, { files: [], code: [] }, repo);
    const report = await dryRun({ root: repo, run: f.run, tmp, tarballs: out });
    expect(failuresOf(report)).toEqual([]);
    expect(report.exit).toBe(0);
    // No copy, no versioning, no build, and no pack: the folder holds the bytes that npm receives.
    expect(kinds(f.calls)).toEqual([
      ...READS,
      "node check-pack.ts",
      "npm publish",
      "npm publish",
      "pnpm publish",
      "smoke install apps",
      "smoke apps",
      "smoke install kits",
      "smoke kits",
    ]);
    const files = readdirSync(out).sort();
    expect(f.calls.find((c) => c.kind === "node check-pack.ts")?.args.slice(1)).toEqual(
      files.map((t) => join(out, t)),
    );
    expect(f.calls.filter((c) => c.kind === "npm publish").map((c) => [c.cwd, c.args[1]])).toEqual(
      files.map((t) => [out, join(out, t)]),
    );
    expect(f.calls.find((c) => c.kind === "pnpm publish")?.cwd).toBe(repo);
    // Each SHA-256 line is the hash of a file of the folder.
    const sums = files.map((t) =>
      createHash("sha256")
        .update(readFileSync(join(out, t)))
        .digest("hex"),
    );
    expect(
      report.lines.filter((l) => l.startsWith("@authtempo/")).map((l) => l.split(" ")[1]),
    ).toEqual(sums);
    // Each smoke app installs these tarballs.
    for (const phase of ["apps", "kits"])
      expect(Object.values(f.smokeManifests[phase]?.dependencies ?? {})).toEqual(
        files.map((t) => `file:${join(out, t)}`),
      );
    expect(dryRunLine(report)).toBe(
      "release-dry-run: PASS packages=2 of 2 version=0.1.0 tarballs=2 files=11 smoke=2 failures=0",
    );
  });

  it("fails a folder with no tarball, and a checkout in place of a release copy", async () => {
    const { repo } = packedCopy();
    const tmp = mkdtempSync(join(tmpdir(), "authtempo-dry-run-test-"));
    made.push(tmp);
    const empty = join(repo, "empty");
    mkdirSync(empty);
    const f = fake({}, { files: [], code: [] }, repo);
    const none = await dryRun({ root: repo, run: f.run, tmp, tarballs: empty });
    expect(failuresOf(none)).toEqual([`the folder ${empty} holds no .tgz file`]);
    expect(none.exit).toBe(1);
    // pnpm publish -r reads the manifests of prepare, so the checkout is refused.
    const { root } = setup();
    const g = fake();
    const refused = await dryRun({ root, run: g.run, tmp, tarballs: join(root, "out") });
    expect(failuresOf(refused)).toEqual([
      `--tarballs: prepare runs only in a release copy: ${root} has .git or no .release-copy file`,
    ]);
    expect(kinds(g.calls)).toEqual(READS);
  });

  it("skips the scaffold part of the smoke with --no-scaffolds, and names the skip", async () => {
    // Ruling T2 of fix round 1 of Task 6: at the tag, the dry run inside
    // release:check skips it, and the step "Dry run the tarballs" runs it.
    const { root, tmp } = setup();
    const f = fake();
    const report = await dryRun({ root, run: f.run, tmp, scaffolds: false });
    expect(report.exit).toBe(0);
    const smokes = f.calls.filter((c) => c.kind.startsWith("smoke ") && c.cmd === "node");
    expect(smokes.map((c) => c.args.slice(2))).toEqual([["apps", "--no-scaffolds"], ["kits"]]);
    expect(dryRunLine(report)).toBe(
      "release-dry-run: PASS packages=2 of 2 version=0.1.0 tarballs=2 files=11 smoke=2 scaffold-part=skipped failures=0",
    );
    expect(parseArgs(["--no-scaffolds", "--keep"])).toEqual({ keep: true, scaffolds: false });
  });

  it("reads --keep, --at, and --tarballs, and refuses another argument", () => {
    expect(parseArgs([])).toEqual({ keep: false });
    expect(parseArgs(["--keep", "--at", "0.1.0"])).toEqual({ keep: true, at: "0.1.0" });
    expect(parseArgs(["--tarballs", "out"])).toEqual({ keep: false, tarballs: "out" });
    expect(parseArgs(["--at", "v0.1.0"])).toBe("--at v0.1.0 is not <major>.<minor>.<patch>");
    expect(parseArgs(["--at"])).toBe("--at needs a value");
    expect(parseArgs(["--tarballs", "--keep"])).toBe("--tarballs needs a value");
    expect(parseArgs(["--at", "0.1.0", "--tarballs", "out"])).toBe(
      "give --at or --tarballs, not both",
    );
    expect(parseArgs(["--base", "main"])).toBe(
      "unknown argument --base; give --keep, --no-scaffolds, --at <version>, or --tarballs <folder>",
    );
  });

  it("lists the SHA-256 of the bytes that tar read, with no second read of the path", () => {
    const source = readFileSync(
      fileURLToPath(new URL("../src/dry-run.ts", import.meta.url)),
      "utf8",
    );
    // A second read can give other bytes than the bytes of the manifest and the file list.
    expect(source).not.toContain('createHash("sha256").update(readFileSync(');
    expect(source).toContain("read.sha256");
  });
});
