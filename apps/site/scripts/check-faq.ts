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

/**
 * The second part needs at least this many entries. Plan Task 6 names 14
 * questions; a part under 12 has lost entries, and 12 leaves room to merge two.
 */
export const AGENT_PQ_MIN = 12;

/**
 * The docs sections that the last sentence of a second-part answer may link.
 * An answer about agents or post-quantum gets its fact from a guide, a
 * concept, a reference, or an operations page, never from a migration guide.
 */
export const AGENT_PQ_PREFIXES = [
  "/docs/guides/",
  "/docs/concepts/",
  "/docs/reference/",
  "/docs/operations/",
] as const;

/** The URL of each guide of docs/migrate/. The index is a chooser, not a guide. */
export function migrationGuides(pages: readonly Page[]): string[] {
  return pages
    .map((p) => p.path)
    .filter((p) => p.startsWith("docs/migrate/") && !/\/index\.mdx?$/.test(p))
    .map(pageUrl)
    .sort();
}

/** The URL of each docs page, so the second part can refuse a link to no page. */
export function docsUrls(pages: readonly Page[]): string[] {
  return pages.map((p) => pageUrl(p.path));
}

interface Entry {
  question: string;
  answer: string;
}

/** The `### <question>` entries of one H2 part of the FAQ, each with the text up to the next heading. */
function entries(body: string, part: string): Entry[] {
  const out: Entry[] = [];
  let inPart = false;
  let current: Entry | null = null;
  for (const line of body.split("\n")) {
    if (line.startsWith("## ")) {
      inPart = line.trim() === `## ${part}`;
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

/** The page of a link target, with no anchor. */
function pathOf(href: string): string {
  return href.split("#")[0] ?? "";
}

/**
 * The FAQ holds no fact of its own: each answer links the docs section that
 * holds the full fact. The first part answers the questions of the migration
 * guides, so a new guide fails here until the FAQ has an entry that links it.
 * The second part answers the questions about agents and post-quantum, and
 * each of its answers links a docs page that exists.
 */
export function checkFaq(
  faqSource: string,
  guides: readonly string[],
  docs: readonly string[],
): CheckReport {
  const body = parseFrontmatter(faqSource)?.body ?? "";
  const migration = entries(body, FAQ_PARTS[0]);
  const agentPq = entries(body, FAQ_PARTS[1]);
  const r: CheckReport = {
    name: "check-faq",
    counts: {
      entries: migration.length + agentPq.length,
      migration: migration.length,
      agent_pq: agentPq.length,
      guides: guides.length,
    },
    failures: [],
  };
  const linked = new Set<string>();
  for (const e of migration) {
    if (!e.question.endsWith("?"))
      r.failures.push(`the question "${e.question}" does not end with ?`);
    const targets = hrefs(e.answer);
    if (targets.length === 0) r.failures.push(`the answer of "${e.question}" has no link`);
    else if (!hrefs(lastSentence(e.answer)).some((t) => t.startsWith(GUIDE_PREFIX)))
      r.failures.push(
        `the last sentence of the answer of "${e.question}" links no migration guide`,
      );
    for (const t of targets) linked.add(pathOf(t));
  }
  for (const g of guides) if (!linked.has(g)) r.failures.push(`no answer links the guide ${g}`);
  if (migration.length < MIN_ENTRIES)
    r.failures.push(
      `${migration.length} entries under "${FAQ_PARTS[0]}"; the part needs at least ${MIN_ENTRIES}`,
    );
  const pages = new Set(docs);
  for (const e of agentPq) {
    if (!e.question.endsWith("?"))
      r.failures.push(`the question "${e.question}" does not end with ?`);
    if (hrefs(e.answer).length === 0) {
      r.failures.push(`the answer of "${e.question}" has no link`);
      continue;
    }
    const last = hrefs(lastSentence(e.answer))
      .map(pathOf)
      .filter((p) => AGENT_PQ_PREFIXES.some((prefix) => p.startsWith(prefix)));
    const dead = last.find((p) => !pages.has(p));
    if (last.length === 0)
      r.failures.push(
        `the last sentence of the answer of "${e.question}" links no guide, concept, reference, or operations page`,
      );
    else if (dead !== undefined)
      r.failures.push(
        `the last sentence of the answer of "${e.question}" links ${dead}, which is no docs page`,
      );
  }
  if (agentPq.length < AGENT_PQ_MIN)
    r.failures.push(
      `${agentPq.length} entries under "${FAQ_PARTS[1]}"; the part needs at least ${AGENT_PQ_MIN}`,
    );
  return requireCounts(r, ["guides"]);
}
