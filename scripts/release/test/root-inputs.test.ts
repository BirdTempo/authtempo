import { existsSync, readFileSync } from "node:fs";
import { dirname, join, posix, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { buildOf, checkChangesets } from "../src/check-changesets.ts";
import { REGISTER_FILE } from "../src/lib/deprecations.ts";
import { RELEASE_TASKS } from "../src/lib/release-copy.ts";
import { readChangesetConfig, releasedNames } from "../src/lib/released.ts";
import { summaryLine } from "../src/lib/report.ts";
import { ROOT_INPUTS, rootInputOf } from "../src/lib/root-inputs.ts";
import { readWorkspace } from "../src/lib/workspace.ts";

// ROOT_INPUTS of src/lib/root-inputs.ts (ruling 67 of plan 12j, Minor 1).
// check-changesets saw only the files inside a released folder, so a change
// of tsconfig.base.json or of the register needed no changeset. This test
// holds the list to each reader that the release has, so a new reader fails
// until its file has a row.
const ROOT = fileURLToPath(new URL("../../../", import.meta.url));
const RELEASED = releasedNames(ROOT);
const PACKAGES = readWorkspace(ROOT).filter((p) => RELEASED.includes(p.name));
const read = (path: string) => readFileSync(join(ROOT, path), "utf8");

/**
 * The code of the site, from apps/site/, that writes the packed docs index of
 * @authtempo/mcp. Each one has a row in ROOT_INPUTS.
 */
const INDEX_WRITERS = [
  "scripts/build-agent.ts",
  "scripts/check-frontmatter.ts",
  "scripts/lib/agent.ts",
  "scripts/lib/commit.ts",
  "scripts/lib/entries.ts",
  "scripts/lib/load.ts",
  "scripts/lib/markdown.ts",
];

/**
 * The one rule of each file of the site that the index reads as data: site
 * text and site structure ship at the next release with no changeset, as the
 * docs text does (docs/release/RUNBOOK.md, step 3).
 */
const SITE_RULE =
  "site text and site structure ship at the next release with no changeset, as the docs text does (runbook step 3)";

/**
 * Each file of the site that the index writer imports, or that decides the
 * index from outside its imports, with no row: the reason of each one.
 */
const INDEX_OUTSIDE: Record<string, string> = {
  // The sidebar order and the groups of the index come from dist/docs/index.html.
  "astro.config.mjs": `it gives the sidebar of the built home page: ${SITE_RULE}`,
  "scripts/check-count-manifest.ts":
    "lib/count-manifest.ts imports its two file names; it checks the count manifest of the site Worker, not the index",
  "scripts/check-fonts.ts": "load.ts imports a type of it only, and the index has no font",
  // build-agent.ts writes the count manifest after the index. On 2026-12-13 the
  // build-agent.ts of the base and of the analytics branch wrote the same
  // index.json bytes on one build, so these four decide no field of the index.
  "scripts/lib/count-manifest.ts":
    "it writes dist/count-manifest.json and dist/.assetsignore for the site Worker after the index is written, not the index",
  "scripts/check-terms.ts": `its forbidden words are header.terms: ${SITE_RULE}`,
  "scripts/lib/agent-files.ts": "it writes the .md twins and the llms files, not the index",
  "scripts/lib/css.ts": "check-fonts.ts reads CSS with it, and the index has no CSS",
  "scripts/lib/files.ts": `it lists the files of a folder, such as the docs pages: ${SITE_RULE}`,
  "scripts/lib/paths.ts": `it names the folders of the site, such as DOCS, which the index reads: ${SITE_RULE}`,
  "scripts/lib/prompt-files.ts": "it writes the prompt files of the site build, not the docs index",
  "scripts/lib/prompts.ts": "it builds the prompt texts of the prompt files, not the docs index",
  "scripts/lib/report.ts": "it is the report form of the site checks",
  "scripts/lib/site-twins.ts": "it writes the twins of the root pages, which the index leaves out",
  "src/data/changelogs.ts": `it renders the changelog pages of the index: ${SITE_RULE}`,
  "src/data/prompts.ts": "it holds the prompt rows of the prompt files, not the docs index",
  "src/data/releases.ts": `it holds the release dates and the feed path: ${SITE_RULE}`,
  "src/data/repo.ts": `it names the root and the repository URL: ${SITE_RULE}`,
  "src/data/site-analytics.ts":
    "worker/count.ts imports the event name and the client classes of the count from it; the index holds none of them",
  "src/data/site.ts": `it names the site constants: ${SITE_RULE}`,
  "src/data/twins.ts": "it gives the links of the .md twins, not the index",
  "src/data/unpublished.ts": `it holds the empty text of a changelog: ${SITE_RULE}`,
  "worker/count.ts":
    "check-count-manifest.ts imports its path rule; it counts reads in the site Worker, and the index has no count",
};

/** The fault of a file that changes the tarball of `name`, with no row that names it. */
function fault(path: string, name: string, reader: string): string | null {
  const row = rootInputOf(path);
  if (row === undefined) return `${path} (read by ${reader}) has no row in ROOT_INPUTS`;
  if (row.names !== "all" && !row.names.includes(name))
    return `${path} (read by ${reader}) has a row that does not name ${name}`;
  return null;
}

describe("ROOT_INPUTS", () => {
  it("names only released packages and paths that exist", () => {
    for (const row of ROOT_INPUTS) {
      expect(existsSync(join(ROOT, row.path)), row.path).toBe(true);
      if (row.names !== "all") for (const n of row.names) expect(RELEASED, row.path).toContain(n);
      expect(row.reason.trim(), row.path).not.toBe("");
    }
  });

  it("holds each file outside its package that a released build script runs", () => {
    expect(PACKAGES.length).toBe(RELEASED.length);
    const faults: string[] = [];
    let found = 0;
    for (const p of PACKAGES) {
      // Each task of the release build: build, and index for @authtempo/mcp (fix round 1 of task 8, I2).
      const build = buildOf(p.manifest) ?? "";
      for (const m of build.matchAll(/\bnode\s+(\S+\.m?js)\b/g)) {
        const path = relative(ROOT, join(ROOT, p.dir, m[1] ?? ""));
        if (path.startsWith(`${p.dir}/`)) continue;
        found++;
        const f = fault(path, p.name, `the build of ${p.name}`);
        if (f !== null) faults.push(f);
      }
      // The tsconfig.json of the build and each config that it extends, outside the package.
      let config = join(p.dir, "tsconfig.json");
      while (existsSync(join(ROOT, config))) {
        const ext = /"extends":\s*"([^"]+)"/.exec(read(config))?.[1];
        if (ext === undefined) break;
        config = relative(ROOT, join(ROOT, dirname(config), ext));
        if (config.startsWith(`${p.dir}/`)) continue;
        found++;
        const f = fault(config, p.name, `the tsconfig.json of ${p.name}`);
        if (f !== null) faults.push(f);
      }
    }
    // The clean-dist script and tsconfig.base.json of each package, and two version builds.
    expect(found).toBeGreaterThanOrEqual(2 * RELEASED.length + 2);
    expect(faults).toEqual([]);
  });

  it("holds each file of the repository that prepare reads", () => {
    const sources = [
      read("scripts/release/src/prepare.ts"),
      read("scripts/release/src/lib/released.ts"),
    ].join("\n");
    const paths = [
      ...[...sources.matchAll(/join\(root, "([^"]+)"\)/g)].map((m) => m[1] ?? ""),
      REGISTER_FILE,
    ].filter((p) => p !== ".git");
    expect(paths).toEqual(
      expect.arrayContaining([
        "package.json",
        "release/repository.json",
        "LICENSE",
        ".changeset/config.json",
      ]),
    );
    const faults = paths.flatMap((p) => {
      const row = rootInputOf(p);
      return row === undefined ? [`${p} (read by prepare) has no row in ROOT_INPUTS`] : [];
    });
    expect(faults).toEqual([]);
  });

  // Ruling 77 of plan 12j: the row counted each key, so a new unreleased
  // package in ignore needed a changeset of every released package.
  it("counts only the fixed group of .changeset/config.json", () => {
    const path = ".changeset/config.json";
    const text = read(path);
    const config = JSON.parse(text) as { fixed: string[][]; ignore: string[] };
    const check = (head: object) =>
      checkChangesets({
        changed: [{ path, base: text, head: `${JSON.stringify(head, null, 2)}\n` }],
        changesets: [],
        released: RELEASED,
        dirs: {},
        files: {},
        commits: 1,
        version: "0.1.0",
      });
    // A new unreleased package: no tarball changes, and no changeset is needed.
    const ignore = check({ ...config, ignore: [...config.ignore, "authtempo-example-new"] });
    expect(summaryLine(ignore)).toBe(
      "check-changesets: PASS changed=0 covered=0 exempt=1 empty=0 failures=0",
    );
    // A released package leaves the group: each released name needs a changeset.
    const fewer = check({ ...config, fixed: [(config.fixed[0] ?? []).slice(1)] });
    expect(fewer.failures).toEqual(
      RELEASED.map((n) => `${n} changes and no changeset names it: ${path} (fixed)`),
    );
    // The release reads only fixed[0] of the file as the released list.
    expect(RELEASED).toEqual(readChangesetConfig(ROOT).fixed[0]);
    expect(rootInputOf(path)?.keys).toEqual(["fixed"]);
  });

  // Fix round 1 of task 8, I2: the release build also runs the index task of
  // @authtempo/mcp, which writes dist/agent/index.json and skills.json into
  // the tarball. A change of the code that writes them merged with no changeset.
  it("needs a changeset of @authtempo/mcp for each writer of the packed docs index", () => {
    const workspace = readWorkspace(ROOT);
    const mcp = workspace.find((p) => p.name === "@authtempo/mcp");
    const scripts = (mcp?.manifest.scripts ?? {}) as Record<string, string>;
    // The release build runs each task of COPY_BUILD, so the check reads each of them.
    expect(RELEASE_TASKS).toEqual(["build", "index"]);
    expect(buildOf(mcp?.manifest ?? {})).toBe(`${scripts.build} && ${scripts.index}`);
    const check = (path: string) =>
      checkChangesets({
        changed: [{ path }],
        changesets: [],
        released: RELEASED,
        dirs: Object.fromEntries(workspace.map((p) => [p.name, p.dir])),
        files: Object.fromEntries(workspace.map((p) => [p.name, p.manifest.files])),
        builds: Object.fromEntries(workspace.map((p) => [p.name, buildOf(p.manifest)])),
        commits: 1,
        version: "0.1.0",
      }).failures;
    for (const path of [
      "packages/mcp/scripts/copy-index.mjs",
      ...INDEX_WRITERS.map((w) => `apps/site/${w}`),
    ])
      expect(check(path), path).toEqual([
        `@authtempo/mcp changes and no changeset names it: ${path}`,
      ]);
    // The docs text ships in the index too, and still needs no changeset (docs/release/RUNBOOK.md, step 3).
    expect(check("apps/site/src/content/docs/docs/guides/magic-link.mdx")).toEqual([]);
    // A script of a package with a plain build still needs none.
    expect(check("packages/adapter-d1/scripts/check-seam-dts.mjs")).toEqual([]);
  });

  // The final review of the plan, A-M1: the walk read one level, so a deeper
  // import had no row and no reason. It now walks each relative import inside
  // apps/site/ to a fixed point, from build-agent.ts.
  it("holds each import of the index writer of the site to a row or a named reason", () => {
    const seen = new Set<string>();
    const queue = ["scripts/build-agent.ts"];
    for (let file = queue.shift(); file !== undefined; file = queue.shift()) {
      if (seen.has(file)) continue;
      seen.add(file);
      for (const m of read(`apps/site/${file}`).matchAll(/(?:from|import)\s+"(\.{1,2}\/[^"]+)"/g)) {
        const path = posix.join(posix.dirname(file), m[1] ?? "");
        if (!path.startsWith("..")) queue.push(path);
      }
    }
    // The walk reaches the scripts and the data of the site.
    expect(seen.size).toBeGreaterThanOrEqual(20);
    // astro.config.mjs decides the sidebar from outside the imports.
    seen.add("astro.config.mjs");
    const faults: string[] = [];
    for (const file of [...seen].sort()) {
      if (file in INDEX_OUTSIDE) continue;
      const f = fault(`apps/site/${file}`, "@authtempo/mcp", "the index of the site");
      if (f !== null) faults.push(f);
    }
    expect(faults).toEqual([]);
    expect([...seen].sort()).toEqual([...INDEX_WRITERS, ...Object.keys(INDEX_OUTSIDE)].sort());
    for (const reason of Object.values(INDEX_OUTSIDE)) expect(reason.trim()).not.toBe("");
  });

  it("holds each example that the CLI build renders, and each migration source", () => {
    const examples = [
      ...read("packages/cli/src/stacks.ts").matchAll(/^\s+example: "([^"]+)",$/gm),
    ].map((m) => m[1] ?? "");
    expect(examples.length).toBeGreaterThan(0);
    const faults = examples.flatMap((e) => {
      const f = fault(`examples/${e}/src/x.ts`, "@authtempo/cli", "the init templates of the CLI");
      return f === null ? [] : [f];
    });
    const sources = JSON.parse(read("release/migration-sources.json")) as Record<
      string,
      { from: string }
    >;
    for (const [adapter, { from }] of Object.entries(sources)) {
      const f = fault(
        `${from}/0001_schema_v1.sql`,
        `@authtempo/${adapter}`,
        `the build of ${adapter}`,
      );
      if (f !== null) faults.push(f);
    }
    expect(faults).toEqual([]);
  });
});
