import {
  PROMPT_HEADING,
  PROMPTS_PAGE,
  type PromptRow,
  promptFile,
} from "../../src/data/prompts.ts";

// Plan "agent docs and quickstarts" Task 3. The block `## Ask your agent` on a
// host page, and the page `reference/prompts.md`. write-prompts.ts writes both
// from the one builder (scripts/lib/prompts.ts), and check-prompt-pages.ts
// holds each page to them. No other file writes a prompt on a page.

/** The heading line of a prompt block. */
export const BLOCK_HEADING = `## ${PROMPT_HEADING}`;
/** The part that a new block goes before. */
const BEFORE = "## Before you start";
/** The URL path of the text file of a prompt. */
export const textPath = (id: string): string => `/${promptFile(id)}`;

/** A fence that is longer than each backtick run of the text, so the text cannot close it. */
function fenceFor(text: string): string {
  const longest = Math.max(0, ...[...text.matchAll(/`+/g)].map((m) => m[0].length));
  return "`".repeat(Math.max(3, longest + 1));
}

/**
 * The block of one prompt: the heading, one sentence with the link to the text
 * file and the link to the page that lists each prompt, and the text in a
 * `text` fence. The agent markdown builder throws on an unknown element, so
 * the block holds a plain fence and no component.
 */
export function promptBlock(row: PromptRow, text: string): string {
  const fence = fenceFor(text);
  const file = textPath(row.id);
  return [
    BLOCK_HEADING,
    "",
    `Paste this prompt into your coding agent. The same text is at [\`${file}\`](${file}). [Prompts for a coding agent](${PROMPTS_PAGE}) lists each prompt.`,
    "",
    `${fence}text`,
    text,
    fence,
  ].join("\n");
}

/**
 * The index of the first line from `from` that is outside a fence and that
 * `test` accepts, or -1. A line inside a fence never counts, so a fenced
 * example of a heading is not a heading.
 */
function findOutsideFence(
  lines: readonly string[],
  from: number,
  test: (line: string) => boolean,
): number {
  let fence: string | null = null;
  for (let i = from; i < lines.length; i++) {
    const line = lines[i] ?? "";
    const open = /^(`{3,}|~{3,})/.exec(line);
    if (fence !== null) {
      if (open && line.startsWith(fence) && line.trim() === fence) fence = null;
    } else if (open) fence = open[1] ?? null;
    else if (test(line)) return i;
  }
  return -1;
}

/** The index of the first line after `from` that is an H2 outside a fence, or `lines.length`. */
function nextHeading(lines: readonly string[], from: number): number {
  const at = findOutsideFence(lines, from, (l) => l.startsWith("## "));
  return at < 0 ? lines.length : at;
}

/**
 * The page with its prompt block removed, from the heading to the line before
 * the next `## ` heading. A page with no block comes back as it is. A person
 * runs this through write-prompts.ts for a page that no row names.
 */
export function withoutBlock(source: string): string {
  const lines = source.split("\n");
  const at = findOutsideFence(lines, 0, (l) => l === BLOCK_HEADING);
  if (at < 0) return source;
  lines.splice(at, nextHeading(lines, at + 1) - at);
  return lines.join("\n");
}

/**
 * The page with `block` in place. A block that the page has is replaced, from
 * its heading to the line before the next `## ` heading. A page with no block
 * gets it before `## Before you start`. A second run changes nothing.
 */
export function withBlock(source: string, block: string): string {
  const lines = source.split("\n");
  const blockLines = [...block.split("\n"), ""];
  const at = findOutsideFence(lines, 0, (l) => l === BLOCK_HEADING);
  if (at >= 0) {
    lines.splice(at, nextHeading(lines, at + 1) - at, ...blockLines);
    return lines.join("\n");
  }
  const before = findOutsideFence(lines, 0, (l) => l === BEFORE);
  if (before < 0) throw new Error(`the page has no ${BLOCK_HEADING} and no ${BEFORE}`);
  lines.splice(before, 0, ...blockLines);
  return lines.join("\n");
}

/**
 * The pages that hold a block and that no row names, each with its source
 * after the block goes. `pages` has the path under the docs folder, as
 * `docsPages()` gives it. write-prompts.ts writes the result.
 */
export function staleBlocks(
  pages: readonly { path: string; source: string }[],
  rows: readonly PromptRow[],
): Map<string, string> {
  const hosts = new Set(rows.map((r) => r.host));
  const out = new Map<string, string>();
  for (const p of pages) {
    if (hosts.has(`/${p.path.replace(/\.mdx?$/, "")}/`)) continue;
    const next = withoutBlock(p.source);
    if (next !== p.source) out.set(p.path, next);
  }
  return out;
}

/** The command that writes each block and the index page. The checks name it in a failure. */
export const WRITE_COMMAND = "node scripts/write-prompts.ts";

/** The row of the prompts table: the title, the guide, and the text file. */
function tableRow(row: PromptRow): string {
  const file = textPath(row.id);
  return `| ${row.title} | [\`${row.host.replace(/^\/docs\/|\/$/g, "")}\`](${row.host}) | [\`${file}\`](${file}) |`;
}

/**
 * The whole page `reference/prompts.md`: the template parts and one table row
 * for each prompt, in the order of `rows`.
 */
export function promptsIndexMarkdown(rows: readonly PromptRow[]): string {
  return [
    "---",
    "title: Prompts for a coding agent",
    "description: Each prompt that you can paste into a coding agent, with the guide that holds it and its plain text file.",
    "type: reference",
    "sources:",
    "  - apps/site/src/data/prompts.ts",
    "  - apps/site/scripts/lib/prompts.ts",
    "---",
    "",
    "**For:** a developer who gives a task of authtempo to a coding agent.",
    "",
    "**What it does:** this page lists each prompt for a coding agent, with its guide and its text file.",
    "",
    "## Before you start",
    "",
    "- A coding agent that can read a URL. [Start with your coding agent](/docs/start/agent/) gives the first prompt.",
    "",
    "## The prompts",
    "",
    "Each guide holds its prompt in the part Ask your agent. The text file holds the same text. Paste a prompt into your coding agent, or give the agent the URL of the text file.",
    "",
    "| Prompt | Guide | Text file |",
    "| --- | --- | --- |",
    ...rows.map(tableRow),
    "",
    "## Next",
    "",
    "- [Start with your coding agent](/docs/start/agent/)",
    "- [The agents guide](/docs/guides/agents/)",
    "",
  ].join("\n");
}
