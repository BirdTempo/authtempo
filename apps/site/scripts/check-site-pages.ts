import { entryParts } from "../src/data/entry.ts";
import { type Page, parseFrontmatter } from "./lib/markdown.ts";
import { type CheckReport, requireCounts } from "./lib/report.ts";

/**
 * The least count of entries in the collection `site` (ruling 9 of the plan
 * 11b lane). The home has no entry (ruling 5). The count was 0 at Task 2.
 * Task 4 adds features.md, Task 5 adds pricing.md and security.md, Task 6
 * adds compare.md, and Task 12 adds demo.md. Each task that adds an entry
 * raises this number in the same commit, so a lost entry fails here. Task 13
 * holds it to the root pages that plan 11b lists. The change of 2026-11-30
 * adds compare-clerk.md, the entry of /compare/clerk/. The site update of
 * 2026-12-11 adds agents.md, post-quantum.md, and the matrix entry, which
 * ruling S7 of 2026-12-12 split into compare-agents.md and
 * compare-post-quantum.md, so the count rose from 9 to 10. The change of
 * 2026-12-18 adds contact.md, the entry of /contact/, so the count is 11.
 */
export const MINIMUM_ENTRIES = 11;

/**
 * The entries whose pages state claims of the code with a stronger voice
 * (brand spec 2, amended 2026-12-11). Each claim links its guide, so each
 * `##` section of these entries links one /docs/ page at least.
 */
export const CLAIM_ENTRIES: readonly string[] = ["agents", "post-quantum"];

/** A markdown link to a page under /docs/. */
const DOCS_LINK = /\]\(\/docs\/[^)\s]*\)/;

/**
 * The root pages that need no entry, by built file, each with its reason.
 * The check prints each one, so a reader sees every exemption.
 */
export const ENTRY_EXEMPT: Readonly<Record<string, string>> = {
  "index.html":
    "the home keeps the page of plan 11b1, built from HOME (ruling 5 of the plan 11b lane); homeProsePage() holds its prose",
};

/** The URL path of a built root page: index.html is /, and features/index.html is /features/. */
function urlOf(file: string): string {
  return `/${file.replace(/(^|\/)index\.html$/, "$1")}`;
}

/** Each tag of a kind, as its attribute text. */
function tagAttrs(html: string, tag: string): string[] {
  return [...html.matchAll(new RegExp(`<${tag}\\b([^>]*)>`, "g"))].map((m) => m[1] ?? "");
}

/** The value of one attribute in an attribute text, or null when it is absent. */
function attr(attrs: string, name: string): string | null {
  const m = new RegExp(`\\s${name}="([^"]*)"`).exec(attrs);
  return m ? (m[1] ?? "") : null;
}

/** The text of an HTML fragment: no tags, the five named entities read, the spaces joined. */
function textOf(html: string): string {
  return html
    .replace(/<[^>]+>/g, "")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * The root pages of plan 11b and the prose of the collection `site`.
 * 1. Each root page has a <title>, a description meta with a content, the
 *    viewport meta, and the class site-header of the root layout.
 * 2. No root page holds data-pagefind-body: the search reads the docs only.
 *    Each root page has at most one h1 (ruling 21 of the plan 11b lane).
 * 3. Each entry names a root page, and that page's h1 is the entry's title.
 *    Each root page has one entry, except a page of ENTRY_EXEMPT.
 * 4. It reads at least one root page, and at least `minimum` entries. The
 *    CHECKS row passes MINIMUM_ENTRIES, so the row names the constant.
 * 5. Each `##` section of an entry of CLAIM_ENTRIES links a /docs/ page.
 */
export function checkSitePages(
  sources: readonly Page[],
  built: ReadonlyMap<string, string>,
  minimum: number,
): CheckReport {
  const r: CheckReport = {
    name: "check-site-pages",
    counts: { pages: built.size, entries: sources.length },
    failures: [],
    exempt: Object.entries(ENTRY_EXEMPT).map(([file, why]) => `${urlOf(file)} (${file}): ${why}`),
  };
  for (const [file, html] of built) {
    if (!/<title>[^<]*\S[^<]*<\/title>/.test(html)) r.failures.push(`${file} has no <title>`);
    const metas = tagAttrs(html, "meta");
    if (!metas.some((m) => attr(m, "name") === "description" && attr(m, "content")?.trim()))
      r.failures.push(`${file} has no description meta with a content`);
    if (!metas.some((m) => attr(m, "name") === "viewport"))
      r.failures.push(`${file} has no viewport meta`);
    if (!/\sclass="(?:[^"]*\s)?site-header(?:\s[^"]*)?"/.test(html))
      r.failures.push(`${file} lacks the class site-header of the root layout`);
    if (html.includes("data-pagefind-body")) r.failures.push(`${file} holds data-pagefind-body`);
    const h1s = html.match(/<h1\b/g)?.length ?? 0;
    if (h1s > 1) r.failures.push(`${file} has ${h1s} h1 elements; a root page has one`);
  }
  const fileOf = new Map([...built.keys()].map((file) => [urlOf(file), file]));
  const named = new Map<string, string>();
  for (const entry of sources) {
    const parsed = parseFrontmatter(entry.source);
    const name = entry.path.replace(/^site\//, "").replace(/\.md$/, "");
    if (CLAIM_ENTRIES.includes(name))
      for (const s of entryParts(parsed?.body ?? "").sections)
        if (!DOCS_LINK.test(s.markdown))
          r.failures.push(`${entry.path}: the section "${s.heading}" links no /docs/ page`);
    const fields = parsed?.fields ?? {};
    const page = fields.page;
    const title = fields.title ?? "";
    if (page === undefined) {
      r.failures.push(`${entry.path} names no page`);
      continue;
    }
    const file = fileOf.get(page);
    if (file === undefined) {
      r.failures.push(`${entry.path} names ${page}, which is not a root page`);
      continue;
    }
    const first = named.get(page);
    if (first !== undefined) {
      r.failures.push(`${entry.path} names ${page}, which ${first} also names`);
      continue;
    }
    named.set(page, entry.path);
    const h1 = /<h1\b[^>]*>([\s\S]*?)<\/h1>/.exec(built.get(file) ?? "");
    if (h1 === null)
      r.failures.push(`${entry.path}: ${page} has no h1; the entry title is "${title}"`);
    else if (textOf(h1[1] ?? "") !== title)
      r.failures.push(
        `${entry.path}: the h1 of ${page} is "${textOf(h1[1] ?? "")}", not the entry title "${title}"`,
      );
  }
  for (const [url, file] of fileOf)
    if (!named.has(url) && !(file in ENTRY_EXEMPT))
      r.failures.push(`${url} (${file}) has no entry in src/content/site/`);
  if (sources.length < minimum)
    r.failures.push(
      `entries=${sources.length} is below MINIMUM_ENTRIES=${minimum}; an entry is lost`,
    );
  return requireCounts(r, ["pages"]);
}
