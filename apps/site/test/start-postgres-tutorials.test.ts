import { readFileSync } from "node:fs";
import { STACK_INFO, type Stack } from "@authtempo/cli/stacks";
import { describe, expect, it } from "vitest";
import { nextSteps, POSTGRES_WARNINGS } from "../../../packages/cli/dist/templates.js";
import { checkInitPages, INIT_PAGES, INIT_PENDING } from "../scripts/check-init-pages.ts";
import { checkNpmOnly } from "../scripts/check-npm-only.ts";
import { loadCliBuild, realInitPagesInput } from "../scripts/lib/init-input.ts";
import { docsPages } from "../scripts/lib/load.ts";
import { tableRows } from "../scripts/lib/md-table.ts";
import { REPO } from "../scripts/lib/paths.ts";
import {
  initCommand,
  LOCAL_POSTGRES_RUN,
  LOCAL_POSTGRES_URL,
  NPM_ONLY_ALLOW,
  NPM_ONLY_PENDING,
  NPM_ONLY_RULES,
  TEST_URL_NAME,
} from "../src/data/npm-only.ts";

// The Postgres tutorials (plan 2026-12-12-tutorials-from-init, Task 2): each
// one starts from `authtempo init`, and its section Steps holds the steps that
// the built CLI prints, in their order. The steps that a page adds have their
// own section after Steps.

/** The stacks of this task. */
const MINE: readonly Stack[] = ["workers-postgres", "node", "bun"];

/** The start command of each stack: the last step that init prints. */
const START: Readonly<Record<string, string>> = {
  "workers-postgres": "pnpm dev",
  node: "node --env-file=.env src/main.ts",
  bun: "pnpm exec bun --env-file=.env src/main.ts",
};

/** The secret step of each stack: it writes AUTH_SECRET into the copy of the example file. */
const SECRET: Readonly<Record<string, string>> = {
  "workers-postgres": "pnpm exec authtempo secret --write-env .dev.vars",
  node: "pnpm exec authtempo secret --write-env .env",
  bun: "pnpm exec authtempo secret --write-env .env",
};

/** The files that init writes, read from the tarball build of 2026-12-13. */
const FILES: Readonly<Record<string, number>> = { "workers-postgres": 17, node: 12, bun: 12 };

const TEMPLATES = JSON.parse(
  readFileSync(`${REPO}packages/cli/dist/templates.json`, "utf8"),
) as Record<Stack, { path: string }[]>;

const pageOf = (stack: Stack) => {
  const page = docsPages().find((p) => p.path === INIT_PAGES[stack]);
  if (page === undefined) throw new Error(`${INIT_PAGES[stack]} is not a page`);
  return page;
};

/** The text of a section, from its `## ` heading to the next one. */
function section(source: string, heading: string): string {
  const lines = source.split("\n");
  const at = lines.findIndex((l) => l.trim() === heading);
  if (at < 0) return "";
  const end = lines.findIndex((l, i) => i > at && /^## /.test(l));
  return lines.slice(at + 1, end < 0 ? lines.length : end).join("\n");
}

/**
 * Each line of each `sh` fence of a text, trimmed, in order: the commands. A
 * `text` fence shows an output, so its lines are no step.
 */
function fenceLines(text: string): string[] {
  const out: string[] = [];
  let open: string | null = null;
  for (const line of text.split("\n")) {
    const fence = /^\s*```(\S*)/.exec(line);
    if (fence) open = open === null ? (fence[1] ?? "") : null;
    else if (open === "sh" && line.trim() !== "") out.push(line.trim());
  }
  return out;
}

/** The index of the first command of `steps` that holds `text`, or -1. */
const firstLineWith = (lines: readonly string[], text: string) =>
  lines.findIndex((l) => l.includes(text));

describe("the Postgres tutorials", () => {
  it("case 1: start with init, and pass each rule of check-init-pages", async () => {
    const build = await loadCliBuild();
    expect(build).not.toBeNull();
    if (build === null) return;
    // The real pending list, as the site run gives it.
    for (const stack of MINE) expect(INIT_PENDING).not.toContain(stack);
    const r = checkInitPages(realInitPagesInput(docsPages(), INIT_PENDING, build));
    expect(r.failures).toEqual([]);
    for (const stack of MINE)
      expect(fenceLines(section(pageOf(stack).source, "## Steps"))[0]).toBe(initCommand(stack));
    expect(fenceLines(section(pageOf("bun").source, "## Steps"))[0]).toBe(
      "npx -y @authtempo/cli init my-app --stack bun",
    );
  });

  it("case 2: need no clone", () => {
    const pages = MINE.map(pageOf);
    // No allow entry: each entry names a page outside these three, and the three need none.
    const r = checkNpmOnly({ pages, rules: NPM_ONLY_RULES, allow: [], pending: [] });
    expect(r.failures).toEqual([]);
    expect(r.counts.hits).toBe(0);
    // The real lists: no page of the three is pending, and the whole tree passes.
    const pendingPages = NPM_ONLY_PENDING.map((p) => p.page);
    for (const page of pages) expect(pendingPages).not.toContain(page.path);
    expect(
      checkNpmOnly({
        pages: docsPages(),
        rules: NPM_ONLY_RULES,
        allow: NPM_ONLY_ALLOW,
        pending: NPM_ONLY_PENDING,
      }).failures,
    ).toEqual([]);
    for (const page of pages) {
      expect(page.source).not.toMatch(/docker compose/i);
      expect(page.source).not.toMatch(/root of the repo/i);
    }
  });

  it.each(MINE)(
    "case 3: %s starts the local Postgres before the first step that needs it",
    (stack) => {
      const steps = fenceLines(section(pageOf(stack).source, "## Steps"));
      // One source: the command and the address come from the shared names, which equal the CLI.
      const run = steps.indexOf(LOCAL_POSTGRES_RUN);
      expect(run).toBeGreaterThan(0);
      for (const text of ["DATABASE_URL", TEST_URL_NAME, "pnpm install", START[stack] ?? "?"]) {
        const at = firstLineWith(steps, text);
        if (at >= 0) expect(at, text).toBeGreaterThan(run);
      }
      expect(firstLineWith(steps, START[stack] ?? "?")).toBeGreaterThan(run);
    },
  );

  it.each(MINE)(
    "case 3: %s gives the warnings of init and the removal of the container",
    (stack) => {
      const source = pageOf(stack).source;
      const removal = POSTGRES_WARNINGS.at(-1) ?? "";
      for (const line of POSTGRES_WARNINGS.slice(0, -1)) expect(source).toContain(line);
      const command = removal.slice(removal.indexOf("docker rm"));
      expect(command).toBe("docker rm -f -v my-app-postgres");
      expect(source).toContain(`\`${command}\``);
    },
  );

  it("case 3: gives the local address in the shared form", () => {
    const steps = fenceLines(section(pageOf("workers-postgres").source, "## Steps"));
    expect(steps).toContain(`export DATABASE_URL='${LOCAL_POSTGRES_URL}'`);
    for (const stack of MINE)
      expect(pageOf(stack).source).toContain(`${TEST_URL_NAME}='${LOCAL_POSTGRES_URL}' pnpm test`);
  });

  it.each(MINE)("case 4: %s fills AUTH_SECRET before the start", (stack) => {
    const source = pageOf(stack).source;
    const steps = fenceLines(section(source, "## Steps"));
    const secret = steps.indexOf(SECRET[stack] ?? "?");
    expect(secret).toBeGreaterThan(0);
    expect(steps.indexOf(START[stack] ?? "?")).toBeGreaterThan(secret);
    expect(source).toContain("(/docs/reference/cli/secret/)");
    expect(source).not.toMatch(/openssl/);
  });

  it.each(MINE)("holds in Steps of %s only a step that init prints", (stack) => {
    const allowed = new Set([
      initCommand(stack),
      "cd my-app",
      ...nextSteps(stack, true),
      STACK_INFO[stack].check,
    ]);
    const steps = fenceLines(section(pageOf(stack).source, "## Steps"));
    expect(steps.filter((s) => !allowed.has(s))).toEqual([]);
    // Each printed step is there, so the list above cannot pass on an empty section.
    for (const s of allowed) expect(steps).toContain(s);
  });

  it.each(MINE)("case 5: %s lists each file that init writes", (stack) => {
    const rows = tableRows(pageOf(stack).source, "File") ?? [];
    expect(rows).toHaveLength(FILES[stack] ?? 0);
    expect(rows.map((r) => (r[0] ?? "").replaceAll("`", "")).sort()).toEqual(
      TEMPLATES[stack].map((f) => f.path).sort(),
    );
  });
});
