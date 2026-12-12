// The start tutorials of plan 2026-12-12-tutorials-from-init (Task 1: workers-d1 and
// mcp-server). Each page starts from `authtempo init`, does the steps that init prints, and
// fills the secret before the start. The rows run the real checks on the real pages, with a
// pending list that does not hold the stacks of these pages. So the rows do not depend on the
// shared pending lists, which the controller merges.
import { readFileSync } from "node:fs";
import { STACK_INFO, STACKS, type Stack } from "@authtempo/cli/stacks";
import { describe, expect, it } from "vitest";
import { nextSteps } from "../../../packages/cli/dist/templates.js";
import { checkInitPages, type InitPagesInput } from "../scripts/check-init-pages.ts";
import { checkNpmOnly } from "../scripts/check-npm-only.ts";
import { docsPages } from "../scripts/lib/load.ts";
import type { Page } from "../scripts/lib/markdown.ts";
import { tableRows } from "../scripts/lib/md-table.ts";
import { REPO } from "../scripts/lib/paths.ts";
import { initCommand, NPM_ONLY_RULES } from "../src/data/npm-only.ts";

type Templates = InitPagesInput["templates"];

// The templates of the built CLI. The site test builds the CLI first (a dev dependency).
const REAL = JSON.parse(
  readFileSync(`${REPO}packages/cli/dist/templates.json`, "utf8"),
) as Templates;

/** The stacks of Task 1, and the count of files that init writes for each one. */
const D1: readonly [Stack, number][] = [
  ["workers-d1", 18],
  ["mcp-server", 16],
];

const pathOf = (stack: Stack) => `docs/start/${STACK_INFO[stack].page}.mdx`;

function pageOf(stack: Stack): Page {
  const page = docsPages().find((p) => p.path === pathOf(stack));
  if (!page) throw new Error(`no page ${pathOf(stack)}`);
  return page;
}

/** The section `## Steps`, up to the next `## ` heading. */
function stepsOf(source: string): string {
  const lines = source.split("\n");
  const at = lines.findIndex((l) => l.trim() === "## Steps");
  if (at < 0) return "";
  const end = lines.findIndex((l, i) => i > at && /^## /.test(l));
  return lines.slice(at + 1, end < 0 ? lines.length : end).join("\n");
}

/** The first place of `text` in the section Steps as a code span or a whole fence line, or -1. */
function placeOf(section: string, text: string): number {
  const span = section.indexOf(`\`${text}\``);
  const line = section.split("\n").findIndex((l) => l.trim() === text);
  const offset =
    line < 0
      ? -1
      : section
          .split("\n")
          .slice(0, line)
          .reduce((n, l) => n + l.length + 1, 0);
  const found = [span, offset].filter((n) => n >= 0);
  return found.length === 0 ? -1 : Math.min(...found);
}

describe("the D1 tutorials (Task 1)", () => {
  it.each(D1)("case 1: %s passes each rule of check-init-pages", (stack) => {
    const r = checkInitPages({
      pages: docsPages(),
      templates: REAL,
      info: STACK_INFO,
      next: (s) => nextSteps(s, true),
      read: (abs) => readFileSync(abs, "utf8"),
      // Each other stack stays pending here, so only this page decides.
      pending: STACKS.filter((s) => s !== stack),
    });
    expect(r.failures.filter((f) => f.startsWith(`${pathOf(stack)}`))).toEqual([]);
  });

  it("case 1: the first sh fence of workers-d1 is the init command", () => {
    const fence = /```sh\n([^\n]*)\n/.exec(stepsOf(pageOf("workers-d1").source))?.[1];
    expect(fence).toBe(initCommand("workers-d1"));
    expect(fence).toBe("npx -y @authtempo/cli init my-app --stack workers-d1");
  });

  it.each(D1)("case 2: %s needs no clone", (stack) => {
    const r = checkNpmOnly({
      pages: [pageOf(stack)],
      rules: NPM_ONLY_RULES,
      allow: [],
      pending: [],
    });
    expect(r.failures).toEqual([]);
    expect(r.counts.hits).toBe(0);
  });

  it.each(D1)("case 3: %s fills the secret before the start, with the printed step", (stack) => {
    const page = pageOf(stack);
    const section = stepsOf(page.source);
    const steps = nextSteps(stack, true);
    const secret = steps.find((s) => s.startsWith("pnpm exec authtempo secret "));
    expect(secret).toBe("pnpm exec authtempo secret --write-env .dev.vars");
    const at = placeOf(section, secret ?? "");
    expect(at).toBeGreaterThanOrEqual(0);
    expect(at).toBeLessThan(placeOf(section, "pnpm dev"));
    expect(page.source).not.toMatch(/openssl/i);
    // The page never tells the reader to show or paste the value.
    expect(page.source).not.toMatch(/--out\b|secret\.txt|paste/i);
    expect(page.source).toContain("](/docs/reference/cli/secret/#the-env-file)");
  });

  it.each(D1)("case 3: %s names both cases of git init", (stack) => {
    const section = stepsOf(pageOf(stack).source);
    expect(placeOf(section, "git init")).toBeGreaterThanOrEqual(0);
    expect(section).toContain("No git init: the app is inside the git repository at");
  });

  it.each(D1)("%s sends the printed check after the start", (stack) => {
    const section = stepsOf(pageOf(stack).source);
    const check = STACK_INFO[stack].check;
    expect(placeOf(section, check)).toBeGreaterThan(placeOf(section, "pnpm dev"));
  });

  it.each(D1)("case 4: the file table of %s has %i rows, one for each file of init", (stack, n) => {
    const rows = tableRows(pageOf(stack).source, "File") ?? [];
    expect(rows).toHaveLength(n);
    expect(REAL[stack]).toHaveLength(n);
    expect(rows.map((r) => (r[0] ?? "").replaceAll("`", "")).sort()).toEqual(
      REAL[stack].map((f) => f.path).sort(),
    );
  });
});
