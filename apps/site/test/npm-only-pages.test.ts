import { describe, expect, it } from "vitest";
import { checkNpmOnly } from "../scripts/check-npm-only.ts";
import { docsPages } from "../scripts/lib/load.ts";
import {
  INIT_COMMAND,
  NPM_ONLY_ALLOW,
  NPM_ONLY_PENDING,
  NPM_ONLY_RULES,
} from "../src/data/npm-only.ts";

const pages = docsPages();
const source = (path: string): string => {
  const page = pages.find((p) => p.path === path);
  if (!page) throw new Error(`no page ${path}`);
  return page.source;
};
const run = (allow: typeof NPM_ONLY_ALLOW) =>
  checkNpmOnly({ pages, rules: NPM_ONLY_RULES, allow, pending: NPM_ONLY_PENDING });

describe("the single-line fixes of Task 3", () => {
  it("case 1: leaves no page of Task 3 in the pending list", () => {
    expect(NPM_ONLY_PENDING.filter((p) => p.task === 3)).toEqual([]);
    expect(run(NPM_ONLY_ALLOW).failures).toEqual([]);
  });

  it("case 2: keeps each allow entry live, because its page needs it", () => {
    const groups = new Set(NPM_ONLY_ALLOW.map((a) => a.page));
    expect(groups.size).toBe(8);
    for (const entry of NPM_ONLY_ALLOW) {
      const without = NPM_ONLY_ALLOW.filter((a) => a !== entry);
      const failures = run(without).failures;
      // Without the entry, a hit that it allowed fails. A dead entry would pass.
      expect(failures.length, `${entry.page} ${entry.rule} ${entry.text}`).toBeGreaterThan(0);
    }
  });

  it("case 4: tells no false fact about init and the CLI", () => {
    for (const page of pages) {
      expect(page.source, page.path).not.toContain("does not depend on `@authtempo/cli`");
    }
    expect(source("docs/reference/cli/index.md")).toContain(
      "This section is for work on authtempo itself, in a copy of its source.",
    );
  });

  it("names the init command on the start index, with a stack for each row", () => {
    const index = source("docs/start/index.md");
    expect(index).toContain(`${INIT_COMMAND.trimEnd()} <stack>`);
    expect(index).toContain("| The init command |");
    for (const stack of ["workers-d1", "workers-postgres", "node", "bun", "mcp-server"]) {
      expect(index).toContain(`| \`--stack ${stack}\` |`);
    }
    expect(index).not.toContain("Example app");
  });

  it("runs no bare authtempo command on a page that says the CLI is a dev dependency", () => {
    // A dev dependency is not on the PATH. A page with the banner "run each command as
    // `pnpm exec authtempo …`" sets the form for its bare lines, so only a page with no banner counts.
    const verbs =
      "init|migrate|import|check|keys|secret|generate|upgrade|mcp|create-admin|users|sessions|audit|info";
    const bare = new RegExp(`^\\s*(?:\\d+\\.\\s+.*\\b(?:Run|run) \`|)authtempo (?:${verbs})\\b`);
    const banner = /[Rr]un each (?:`authtempo` |CLI )?command (?:as|through)/;
    // A step that names the command and gives the real form within six lines is honest.
    const form = /pnpm exec authtempo|npx -y @authtempo\/cli/;
    const found: string[] = [];
    for (const page of pages) {
      if (!/dev dependency|pnpm add -D @authtempo\/cli/.test(page.source)) continue;
      if (banner.test(page.source)) continue;
      const lines = page.source.split("\n");
      for (const [i, line] of lines.entries()) {
        if (!bare.test(line)) continue;
        if (form.test(lines.slice(Math.max(0, i - 6), i + 7).join("\n"))) continue;
        found.push(`${page.path}:${i + 1}`);
      }
    }
    expect(found).toEqual([]);
  });

  it("starts no line of an sh fence with a bare authtempo command, outside the CLI reference", () => {
    // Ruling T1: a step runs as written for a reader whose CLI is a dev dependency. The usage blocks
    // of docs/reference/cli/ name a command and are held to --help by check-cli. A pending page
    // belongs to Task 1 or 2.
    const pending = new Set(NPM_ONLY_PENDING.map((p) => p.page));
    const bare = /^\s*authtempo [a-z]/;
    const found: string[] = [];
    for (const page of pages) {
      if (page.path.startsWith("docs/reference/cli/") || pending.has(page.path)) continue;
      let inSh = false;
      for (const [i, line] of page.source.split("\n").entries()) {
        const fence = /^\s*```(\w*)/.exec(line);
        if (fence) inSh = !inSh && /^(sh|bash|shell)$/.test(fence[1] ?? "");
        else if (inSh && bare.test(line)) found.push(`${page.path}:${i + 1}`);
      }
    }
    expect(found).toEqual([]);
  });

  it("gives the npm form of each wrangler and add command", () => {
    for (const path of [
      "docs/operations/backups.md",
      "docs/operations/deploy.md",
      "docs/operations/secrets.md",
      "docs/reference/schema.md",
      "docs/guides/next.mdx",
      "docs/guides/elysia.mdx",
      "docs/guides/nestjs.mdx",
      "docs/guides/react-session.mdx",
      "docs/guides/verify-caller.mdx",
    ]) {
      expect(source(path), path).not.toContain("pnpm --filter");
    }
    expect(source("docs/guides/next.mdx")).toContain("`pnpm add @authtempo/core @authtempo/next`");
  });
});
