import { existsSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { FRAMEWORK_PAGES } from "../frameworks.mjs";
import { checkFences } from "../scripts/check-fences.ts";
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

/** The sample files that the page includes with `?raw`, as absolute paths. */
const SAMPLE = `${SITE}samples/guides/existing-app.ts`;
const SAMPLE_TEST = `${SITE}samples/guides/existing-app.test.ts`;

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

  it("includes the sample and its test", () => {
    expect(page.source).toContain('from "../../../../../samples/guides/existing-app.ts?raw";');
    expect(page.source).toContain('from "../../../../../samples/guides/existing-app.test.ts?raw";');
  });

  it("names no clone, no folder of the repo, and no workspace version", () => {
    for (const [name, text] of [
      ["page", page.source],
      ["sample", existsSync(SAMPLE) ? readFileSync(SAMPLE, "utf8") : ""],
      ["sample test", existsSync(SAMPLE_TEST) ? readFileSync(SAMPLE_TEST, "utf8") : ""],
    ] as const) {
      expect(text, name).not.toMatch(/clone/i);
      expect(text, name).not.toContain("examples/");
      expect(text, name).not.toContain("workspace:*");
      expect(text, name).not.toContain("github.com");
    }
  });

  it("passes the frontmatter, fence, term, and sentence checks", () => {
    expect(checkFrontmatter([page], readRepoFile).failures).toEqual([]);
    const glossary = pages.filter((p) => p.path === "docs/reference/glossary.md");
    expect(checkTerms([page, ...glossary]).failures).toEqual([]);
    expect(checkSentences([page]).failures).toEqual([]);
    const read = (abs: string) => readFileSync(abs, "utf8");
    expect(checkFences([page], [SAMPLE], existsSync, read).failures).toEqual([]);
  });

  it("names each source with a quoted heading", () => {
    const sources = /\nsources:\n((?: {2}- .*\n)+)/.exec(page.source)?.[1] ?? "";
    const list = sources.split("\n").filter((l) => l !== "");
    expect(list.length).toBeGreaterThan(0);
    for (const s of list) expect(s, s).toMatch(/^ {2}- \S+ ".+"$/);
  });
});
