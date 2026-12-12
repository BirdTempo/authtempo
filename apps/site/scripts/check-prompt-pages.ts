import { PROMPTS_PAGE, type PromptRow } from "../src/data/prompts.ts";
import type { Page } from "./lib/markdown.ts";
import {
  BLOCK_HEADING,
  promptBlock,
  promptsIndexMarkdown,
  textPath,
  WRITE_COMMAND,
} from "./lib/prompt-blocks.ts";
import { type CheckReport, requireCounts } from "./lib/report.ts";

/** The fix that a failure names: the full command, and the folder to run it in. */
const FIX = `run \`${WRITE_COMMAND}\` in apps/site`;

/** The URL path of a page source: `docs/guides/x.mdx` is `/docs/guides/x/`. */
function urlOf(path: string): string {
  return `/${path.replace(/\.mdx?$/, "")}/`;
}

/** The name in a failure: the path under the docs folder. */
function shortOf(path: string): string {
  return path.replace(/^docs\//, "");
}

/** The lines of each prompt block of a page source, each block up to the next `## ` line outside a fence. */
function blocksOf(source: string): string[][] {
  const lines = source.split("\n");
  const blocks: string[][] = [];
  let fence: string | null = null;
  let current: string[] | null = null;
  for (const line of lines) {
    const mark = /^(`{3,}|~{3,})/.exec(line);
    if (fence !== null) {
      if (mark && line.trim() === fence) fence = null;
    } else if (mark) fence = mark[1] ?? null;
    else if (line.startsWith("## ")) {
      current = null;
      if (line === BLOCK_HEADING) {
        current = [];
        blocks.push(current);
      }
    }
    current?.push(line);
  }
  return blocks.map((b) => {
    while (b.length > 0 && b[b.length - 1] === "") b.pop();
    return b;
  });
}

/**
 * Plan "agent docs and quickstarts" Task 3. Each host page holds the block of
 * its prompt, and the block equals the text of the one builder (the prompt
 * data and its template files). A block on another page fails. The index page
 * has one table row for each prompt. The check reads each page source by
 * itself and does not call `withBlock`, so a fault of the writer shows.
 */
export function checkPromptPages(input: {
  rows: readonly PromptRow[];
  texts: ReadonlyMap<string, string>;
  pages: readonly Page[];
}): CheckReport {
  const r: CheckReport = {
    name: "check-prompt-pages",
    counts: { prompts: input.rows.length, blocks: 0, index_rows: 0 },
    failures: [],
  };
  const byUrl = new Map(input.pages.map((p) => [urlOf(p.path), p]));
  const hosts = new Set(input.rows.map((row) => row.host));
  for (const row of input.rows) {
    const text = input.texts.get(row.id);
    if (text === undefined) {
      r.failures.push(`${row.id}: the builder gives no text`);
      continue;
    }
    const page = byUrl.get(row.host);
    if (page === undefined) {
      r.failures.push(`${row.id}: no page ${row.host} holds the prompt`);
      continue;
    }
    const name = shortOf(page.path);
    const blocks = blocksOf(page.source);
    if (blocks.length === 0) {
      r.failures.push(`${name} lacks the prompt block`);
      continue;
    }
    if (blocks.length > 1) {
      r.failures.push(`${name} holds the prompt block ${blocks.length} times`);
      continue;
    }
    const expected = promptBlock(row, text);
    if ((blocks[0] ?? []).join("\n") !== expected)
      r.failures.push(`${name}: the prompt block differs from its source; ${FIX}`);
    const lines = page.source.split("\n");
    const what = lines.findIndex((l) => l.startsWith("**What it does:**"));
    const head = lines.indexOf(BLOCK_HEADING);
    const before = lines.indexOf("## Before you start");
    if (!(what >= 0 && what < head && head < before))
      r.failures.push(`${name}: the prompt block is not between What it does and Before you start`);
    r.counts.blocks = (r.counts.blocks ?? 0) + 1;
  }
  for (const page of input.pages) {
    if (hosts.has(urlOf(page.path))) continue;
    if (blocksOf(page.source).length > 0)
      r.failures.push(
        `${shortOf(page.path)} holds a prompt block, and no row names the page; ${FIX} to remove it`,
      );
  }
  const index = byUrl.get(PROMPTS_PAGE);
  if (index === undefined) r.failures.push(`${PROMPTS_PAGE} has no page`);
  else {
    const name = shortOf(index.path);
    const lines = index.source.split("\n");
    let missing = 0;
    for (const row of input.rows) {
      const file = `(${textPath(row.id)})`;
      if (lines.some((l) => l.startsWith("|") && l.includes(file)))
        r.counts.index_rows = (r.counts.index_rows ?? 0) + 1;
      else {
        missing++;
        r.failures.push(`${name} lacks the prompt ${row.id}`);
      }
    }
    if (missing === 0 && index.source !== promptsIndexMarkdown(input.rows))
      r.failures.push(`${name} differs from its source; ${FIX}`);
  }
  return requireCounts(r, ["prompts", "blocks", "index_rows"]);
}
