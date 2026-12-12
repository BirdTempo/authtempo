import { existsSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { FRAMEWORK_PAGES } from "../frameworks.mjs";
import { checkFences, importSpecifiers } from "../scripts/check-fences.ts";
import { checkFrontmatter, pageUrl } from "../scripts/check-frontmatter.ts";
import { checkSentences } from "../scripts/check-sentences.ts";
import { checkTerms } from "../scripts/check-terms.ts";
import { docsPages, readRepoFile } from "../scripts/lib/load.ts";
import type { Page } from "../scripts/lib/markdown.ts";
import { SITE } from "../scripts/lib/paths.ts";
import { EXISTING_APP_GUIDE } from "../src/data/prompts.ts";

// Plan "agent docs and quickstarts" Task 4. The getting-started prompt sends a
// coding agent to this guide, so each step must name the real command or
// function, and the page must not need a clone of the repo.

const pages = docsPages();
const found = pages.find((p) => pageUrl(p.path) === EXISTING_APP_GUIDE);
if (!found) throw new Error(`no page at ${EXISTING_APP_GUIDE}`);
const page: Page = found;
const lines = page.source.split("\n");

/** The lines of the `## <heading>` part, up to the next `## ` heading. */
function part(heading: string): string[] {
  const at = lines.indexOf(`## ${heading}`);
  if (at < 0) return [];
  const end = lines.findIndex((l, i) => i > at && l.startsWith("## "));
  return lines.slice(at + 1, end < 0 ? lines.length : end);
}

/** The lines of numbered step n, up to the line of step n + 1 or the next `## ` heading. */
function step(n: number): string[] {
  const at = lines.findIndex((l) => l.startsWith(`${n}. `));
  if (at < 0) return [];
  const end = lines.findIndex(
    (l, i) => i > at && (l.startsWith(`${n + 1}. `) || l.startsWith("## ")),
  );
  return lines.slice(at, end < 0 ? lines.length : end);
}

/** The index of the first line of a list that holds the text, or -1. */
const lineOf = (list: readonly string[], text: string) => list.findIndex((l) => l.includes(text));

/** The sample files that the page includes with `?raw`, as absolute paths. */
const SAMPLE = `${SITE}samples/guides/existing-app.ts`;
const SAMPLE_TESTS = `${SITE}samples/guides/existing-app-tests.ts`;
const read = (abs: string) => (existsSync(abs) ? readFileSync(abs, "utf8") : "");

/**
 * The modules that the shown test may import: npm packages that the page
 * installs, a Node module, and the shown sample. A reader with only the npm
 * packages has no file of this repo, such as `../support/`.
 */
const READER_IMPORTS = new Set([
  "node:crypto",
  "@authtempo/adapter-postgres",
  "@authtempo/core",
  "postgres",
  "vitest",
  "./existing-app.ts",
]);

/** What step n must name: the command or the name of row En of the plan table. */
const STEP_MARKS = [
  "`@authtempo/cli`",
  "`createAuth`",
  "`auth.handle`",
  "`authtempo secret --version 1 --out",
  "`authtempo migrate --target",
  "`mail.send`",
  "`auth.session`",
  "test",
  "`authtempo check",
  "list",
];

describe("the guide for an existing app", () => {
  it("holds the parts of the guide in order", () => {
    const h2 = lines.filter((l) => l.startsWith("## "));
    expect(h2).toEqual([
      "## Before you start",
      "## Steps",
      "## The adapter of each database",
      "## The framework pages",
      "## If it fails",
      "## Next",
    ]);
  });

  it("holds the ten steps, and step n names the command or the name of row En", () => {
    const steps = part("Steps")
      .map((l) => /^(\d+)\. (.*)$/.exec(l))
      .filter((m) => m !== null);
    expect(steps.map((m) => Number(m[1]))).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    steps.forEach((m, i) => {
      expect(m[2], `step ${i + 1}`).toContain(STEP_MARKS[i]);
    });
  });

  it("runs the dry run of the migration before the migration", () => {
    const step = part("Steps").find((l) => l.startsWith("5. ")) ?? "";
    expect(step).toContain("`authtempo migrate --target <target> --dry-run`");
  });

  it("lists the adapter of each of the four databases", () => {
    const rows = part("The adapter of each database").filter((l) => l.startsWith("|"));
    const body = rows.slice(2).map((r) => r.split("|").map((c) => c.trim()));
    expect(body.map((c) => c[1])).toEqual(["D1", "Postgres", "SQLite", "MySQL"]);
    const adapters = ["d1", "postgres", "sqlite", "mysql"];
    body.forEach((c, i) => {
      expect(c[2], c[1]).toContain(`\`@authtempo/adapter-${adapters[i]}\``);
      expect(c[4], c[1]).toContain(`\`--target ${adapters[i]}`);
    });
  });

  it("links each page of FRAMEWORK_PAGES, in order, and copies none", () => {
    const links = part("The framework pages")
      .map((l) => /^- \[([^\]]+)\]\(([^)]+)\)$/.exec(l))
      .filter((m) => m !== null)
      .map((m) => ({ label: m[1], href: m[2] }));
    expect(links).toEqual(FRAMEWORK_PAGES.map(({ label, slug }) => ({ label, href: `/${slug}/` })));
    expect(links).toHaveLength(16);
  });

  it("sends an app with another auth product to the migration pages", () => {
    expect(part("Before you start").join("\n")).toContain(
      "[Choose a migration path](/docs/migrate/)",
    );
  });

  it("includes the sample and the tests that the repo runs", () => {
    expect(page.source).toContain('from "../../../../../samples/guides/existing-app.ts?raw";');
    expect(page.source).toContain(
      'from "../../../../../samples/guides/existing-app-tests.ts?raw";',
    );
    // The repo runs the shown text: its runner calls authModuleTests of that file.
    expect(read(`${SITE}samples/guides/existing-app.test.ts`)).toContain(
      'import { authModuleTests } from "./existing-app-tests.ts";',
    );
  });

  // Review of Task 4, Important 1: a reader with only the npm packages can run the shown test.
  it("shows a test that needs only the npm packages, and installs its runner", () => {
    const specifiers = importSpecifiers(read(SAMPLE_TESTS));
    expect(specifiers.length).toBeGreaterThan(0);
    for (const s of specifiers) expect(READER_IMPORTS.has(s), s).toBe(true);
    expect(step(1).join("\n")).toContain("`vitest`");
  });

  // Review of Task 4, Important 2: the real migration changes the database that the variable names.
  it("warns before the real migration, and names the local and the remote database", () => {
    const block = step(5);
    const caution = lineOf(block, ":::caution");
    const real = block.findIndex(
      (l) => l.includes("authtempo migrate --target") && !l.includes("--dry-run"),
    );
    expect(caution).toBeGreaterThan(-1);
    expect(real).toBeGreaterThan(caution);
    const warning = block.slice(caution, real).join("\n");
    expect(warning).toContain("`DATABASE_URL`");
    expect(warning).toContain("this machine");
    expect(block.join("\n")).toContain("`--remote`");
  });

  // Review of Task 4, Important 3: the env file is ignored and holds no secret before the write.
  it("checks the env file before it writes the secret, and shows how the value reaches createAuth", () => {
    const block = step(4);
    /** The lines of the nth sh fence of the step, from 0. */
    const fenceAt = (n: number) => {
      let open = -1;
      for (let k = 0; k <= n; k++) open = block.indexOf("```sh", open + 1);
      return open < 0 ? [] : block.slice(open + 1, block.indexOf("```", open + 1));
    };
    // Final review B-I1: the checks and the write are two blocks, so a paste of the checks
    // cannot run the write after a failed check. Fix round 1 of Task 5 (ruling Q3): the rule of
    // apps/site/prompts/get-started.txt. Only a line with a value stops the step.
    const checks = fenceAt(0);
    const write = fenceAt(1);
    const tracked = "git ls-files --error-unmatch .env";
    const count =
      "grep -cE '^[[:space:]]*(export[[:space:]]+)?AUTH_SECRET[[:space:]]*=[[:space:]]*[^[:space:]]' .env";
    const removal = `t=$(mktemp); grep -vE '^[[:space:]]*(export[[:space:]]+)?AUTH_SECRET[[:space:]]*=[[:space:]]*$' .env > "$t" || true; cat "$t" > .env; rm "$t"`;
    expect(checks).toEqual([tracked, "git check-ignore .env", count]);
    const order = [removal, "authtempo secret --version 1 --out", ">> .env", "rm /tmp/"].map((t) =>
      lineOf(write, t),
    );
    expect(
      order.every((i) => i > -1),
      order.join(","),
    ).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    const between = block.slice(
      block.indexOf("```", block.indexOf("```sh") + 1),
      block.lastIndexOf("```sh"),
    );
    expect(between.join("\n")).toContain(
      "Run the next block only when the first command printed an error, the second printed `.env`, and the third printed 0.",
    );
    const text = block.join("\n");
    expect(text).toContain("If it prints `.env`, git tracks the file: stop.");
    expect(text).toContain("run `git check-ignore .env` again");
    expect(text).toMatch(/`AUTH_SECRET` line with a value.*stop/);
    expect(text).toContain("removes an empty `AUTH_SECRET` line");
    // The same commands as the getting-started prompt, so the two texts give one rule.
    const prompt = readFileSync(`${SITE}prompts/get-started.txt`, "utf8");
    for (const command of [tracked, count, removal]) {
      expect([...checks, ...write], command).toContain(command);
      expect(prompt, command).toContain(`\`${command}\``);
    }
    expect(step(2).join("\n")).toContain("`node --env-file=.env`");
    const sample = read(SAMPLE);
    expect(sample).toContain("secret: AUTH_SECRET");
    expect(sample).toContain("postgres(DATABASE_URL)");
  });

  it("names no clone, no file of the repo, and no workspace version", () => {
    for (const [name, text] of [
      ["page", page.source],
      ["sample", read(SAMPLE)],
      ["shown test", read(SAMPLE_TESTS)],
    ] as const) {
      expect(text, name).not.toMatch(/clone/i);
      expect(text, name).not.toContain("examples/");
      expect(text, name).not.toContain("scripts/");
      expect(text, name).not.toContain("support/");
      expect(text, name).not.toContain("workspace:*");
      expect(text, name).not.toContain("github.com");
    }
  });

  it("passes the frontmatter, fence, term, and sentence checks", () => {
    expect(checkFrontmatter([page], readRepoFile).failures).toEqual([]);
    const glossary = pages.filter((p) => p.path === "docs/reference/glossary.md");
    expect(checkTerms([page, ...glossary]).failures).toEqual([]);
    expect(checkSentences([page]).failures).toEqual([]);
    const readFile = (abs: string) => readFileSync(abs, "utf8");
    expect(checkFences([page], [SAMPLE, SAMPLE_TESTS], existsSync, readFile).failures).toEqual([]);
  });

  it("names each source with a quoted heading", () => {
    const sources = /\nsources:\n((?: {2}- .*\n)+)/.exec(page.source)?.[1] ?? "";
    const list = sources.split("\n").filter((l) => l !== "");
    expect(list.length).toBeGreaterThan(0);
    for (const s of list) expect(s, s).toMatch(/^ {2}- \S+ ".+"$/);
  });
});
