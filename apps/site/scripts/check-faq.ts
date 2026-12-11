import { pageUrl } from "./check-frontmatter.ts";
import { type Page, parseFrontmatter, sentences } from "./lib/markdown.ts";
import { type CheckReport, requireCounts } from "./lib/report.ts";

/** The FAQ page, by its path under src/content/docs/. */
export const FAQ_PAGE = "docs/faq.md";

/**
 * At least this many entries. The six questions that plan 11d2 Task 17 names,
 * and one more entry for each guide, give more; a page under this count has
 * lost entries.
 */
export const MIN_ENTRIES = 8;

/**
 * The H2 parts of the FAQ that hold the `###` entries, in the order of the
 * page. The first part answers the questions of the migration guides. The
 * second part (site update of 2026-12-11, Task 6) answers the questions about
 * agents and post-quantum, and the JSON-LD of Task 5 reads both parts.
 */
export const FAQ_PARTS = ["Questions", "Questions about agents and post-quantum"] as const;

/** The URL of each guide of docs/migrate/. The index is a chooser, not a guide. */
export function migrationGuides(pages: readonly Page[]): string[] {
  return pages
    .map((p) => p.path)
    .filter((p) => p.startsWith("docs/migrate/") && !/\/index\.mdx?$/.test(p))
    .map(pageUrl)
    .sort();
}

interface Entry {
  question: string;
  answer: string;
}

/** The `### <question>` entries of the first part of FAQ_PARTS, each with the text up to the next heading. */
function entries(body: string): Entry[] {
  const out: Entry[] = [];
  let inPart = false;
  let current: Entry | null = null;
  for (const line of body.split("\n")) {
    if (line.startsWith("## ")) {
      inPart = line.trim() === `## ${FAQ_PARTS[0]}`;
      current = null;
      continue;
    }
    if (!inPart) continue;
    if (line.startsWith("### ")) {
      current = { question: line.slice(4).trim(), answer: "" };
      out.push(current);
    } else if (current) current.answer += `${line}\n`;
  }
  return out;
}

/** The link targets of a markdown text. */
function hrefs(text: string): string[] {
  return [...text.matchAll(/\]\(([^)\s]+)\)/g)].map((m) => m[1] ?? "");
}

/** The guides are the one source of each fact, so the last sentence links into them. */
const GUIDE_PREFIX = "/docs/migrate/";

/** The last sentence of an answer, with its lines joined. */
function lastSentence(answer: string): string {
  return sentences(answer.replace(/\s+/g, " ").trim()).at(-1) ?? "";
}

/**
 * The FAQ answers the questions of the migration guides and holds no fact of
 * its own: each answer links the guide section that holds the full fact. So a
 * new guide fails here until the FAQ has an entry that links it.
 */
export function checkFaq(faqSource: string, guides: readonly string[]): CheckReport {
  const body = parseFrontmatter(faqSource)?.body ?? "";
  const list = entries(body);
  const r: CheckReport = {
    name: "check-faq",
    counts: { entries: list.length, guides: guides.length },
    failures: [],
  };
  const linked = new Set<string>();
  for (const e of list) {
    if (!e.question.endsWith("?"))
      r.failures.push(`the question "${e.question}" does not end with ?`);
    const targets = hrefs(e.answer);
    if (targets.length === 0) r.failures.push(`the answer of "${e.question}" has no link`);
    else if (!hrefs(lastSentence(e.answer)).some((t) => t.startsWith(GUIDE_PREFIX)))
      r.failures.push(
        `the last sentence of the answer of "${e.question}" links no migration guide`,
      );
    for (const t of targets) linked.add(t.split("#")[0] ?? "");
  }
  for (const g of guides) if (!linked.has(g)) r.failures.push(`no answer links the guide ${g}`);
  if (list.length < MIN_ENTRIES)
    r.failures.push(`${list.length} entries; the page needs at least ${MIN_ENTRIES}`);
  return requireCounts(r, ["guides"]);
}
