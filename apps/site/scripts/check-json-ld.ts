import { isDeepStrictEqual } from "node:util";
import { SCHEMA_CONTEXT } from "../src/data/json-ld.ts";
import { PRICE } from "./check-facts.ts";
import { FAQ_PARTS } from "./check-faq.ts";
import { parseFrontmatter } from "./lib/markdown.ts";
import { type CheckReport, requireCounts } from "./lib/report.ts";

/** The keys that each block of a type must hold, with a value that is not blank. */
const REQUIRED: Readonly<Record<string, readonly string[]>> = {
  SoftwareApplication: [
    "name",
    "description",
    "url",
    "applicationCategory",
    "softwareVersion",
    "isAccessibleForFree",
    "publisher",
  ],
  Organization: ["@id", "name", "url", "logo"],
  FAQPage: ["mainEntity"],
};

/**
 * The keys of schema.org that state a price, a rating, or a review. The site
 * states no price (decision 3 of 2026-10-14) and quotes no review or rating
 * (spec 24 item 4), so a block holds none of them at any depth.
 */
export const FORBIDDEN_KEYS: readonly string[] = [
  "offers",
  "price",
  "priceCurrency",
  "priceRange",
  "priceSpecification",
  "lowPrice",
  "highPrice",
  "aggregateRating",
  "review",
  "reviews",
];

/** A currency sign alone, and the words of a price. PRICE of check-facts finds a sign or a word beside a number. */
const SIGN = /[$€£¥]/;
const PRICE_WORD = /\b(?:price[sd]?|pricing)\b/i;

const NO_PRICE = "JSON-LD of the site holds no price, rating, or review";

/**
 * Markdown or HTML that a question name or an answer text must not keep: a
 * backtick, a link, a bold mark, a list marker at the start, and an HTML tag.
 * faqJsonLd writes plain text, so a mark here is a fault of the builder.
 * The tag rule names the inline elements of HTML only: a code span keeps its
 * text, and a placeholder such as `<base url>` in a command is text, not a tag.
 */
const MARKUP: readonly RegExp[] = [
  /`/,
  /\]\(/,
  /\*\*/,
  /^\s*(?:[-*+]|\d+\.)\s/,
  /<\/?(?:a|abbr|b|br|code|del|em|i|img|ins|kbd|mark|p|s|small|span|strong|sub|sup|u)(?:\s[^>]*)?\/?>/i,
];

/** The first markup of a text, or null. */
function markupOf(text: string): string | null {
  for (const re of MARKUP) {
    const m = re.exec(text);
    if (m !== null) return m[0].trimStart();
  }
  return null;
}

/** The text of each JSON-LD script of a page, by its type attribute in any quote and case. */
function ldScripts(html: string): string[] {
  const out: string[] = [];
  for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    const type = /\stype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(m[1] ?? "");
    const value = (type?.[1] ?? type?.[2] ?? type?.[3] ?? "").trim().toLowerCase();
    if (value === "application/ld+json") out.push(m[2] ?? "");
  }
  return out;
}

/** The count of `###` entries under the H2s of FAQ_PARTS, read on its own so a fault of the builder shows. */
function faqEntryCount(source: string): number {
  const body = parseFrontmatter(source)?.body ?? source;
  const parts: readonly string[] = FAQ_PARTS;
  let inPart = false;
  let count = 0;
  for (const line of body.split("\n")) {
    if (line.startsWith("## ")) inPart = parts.includes(line.slice(3).trim());
    else if (inPart && line.startsWith("### ")) count += 1;
  }
  return count;
}

/** Each key and each string value of a JSON value, at any depth. */
function walk(value: unknown, visit: (key: string | null, text: string | null) => void): void {
  if (typeof value === "string") visit(null, value);
  else if (Array.isArray(value)) for (const v of value) walk(v, visit);
  else if (value !== null && typeof value === "object")
    for (const [k, v] of Object.entries(value)) {
      visit(k, null);
      walk(v, visit);
    }
}

/** The first price text of a string: PRICE, else a currency sign, else a price word. */
function priceText(text: string): string | null {
  return PRICE.exec(text)?.[0] ?? SIGN.exec(text)?.[0] ?? PRICE_WORD.exec(text)?.[0] ?? null;
}

const blank = (v: unknown) =>
  v === undefined ||
  v === null ||
  (typeof v === "string" && v.trim() === "") ||
  (Array.isArray(v) && v.length === 0);

/**
 * The JSON-LD of the build (site update Task 5). Each page of `expected`
 * holds one JSON-LD script, and no other page holds one. Each block parses,
 * has the @context of schema.org, a known @type, and its required keys. No
 * block holds a price key, a rating, a review, or a price text. A logo is a
 * file of the site. The blocks of a page equal the blocks that the site data
 * gives at build time. The FAQPage has one question for each entry of FAQ_PARTS.
 */
export function checkJsonLd(input: {
  pages: ReadonlyMap<string, string>;
  expected: ReadonlyMap<string, readonly object[]>;
  faq: string;
  files: ReadonlySet<string>;
}): CheckReport {
  const r: CheckReport = {
    name: "check-json-ld",
    counts: { pages: 0, blocks: 0, questions: 0 },
    failures: [],
  };
  const listed = [...input.expected.keys()];
  const entries = faqEntryCount(input.faq);
  const others: string[] = [];
  for (const page of listed) {
    const scripts = ldScripts(input.pages.get(page) ?? "");
    if (scripts.length === 0) {
      r.failures.push(`${page} has no JSON-LD script`);
      continue;
    }
    if (scripts.length > 1) {
      r.failures.push(`${page} has ${scripts.length} JSON-LD scripts; a page has one`);
      continue;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(scripts[0] ?? "");
    } catch (e) {
      r.failures.push(`${page} has a JSON-LD script that does not parse: ${(e as Error).message}`);
      continue;
    }
    r.counts.pages = (r.counts.pages ?? 0) + 1;
    const blocks: unknown[] = Array.isArray(parsed) ? parsed : [parsed];
    for (const block of blocks) {
      r.counts.blocks = (r.counts.blocks ?? 0) + 1;
      const b = (block !== null && typeof block === "object" ? block : {}) as Record<
        string,
        unknown
      >;
      const type = String(b["@type"]);
      const required = REQUIRED[type];
      if (required === undefined) {
        r.failures.push(
          `${page} has the @type ${type}; a block is ${Object.keys(REQUIRED)
            .join(", ")
            .replace(/, (?=[^,]*$)/, ", or ")}`,
        );
        continue;
      }
      if (b["@context"] !== SCHEMA_CONTEXT)
        r.failures.push(
          `${page} ${type} has the @context ${String(b["@context"])}; it is ${SCHEMA_CONTEXT}`,
        );
      for (const key of required)
        if (blank(b[key])) r.failures.push(`${page} ${type} lacks ${key}`);
      walk(b, (key, text) => {
        if (key !== null && FORBIDDEN_KEYS.includes(key))
          r.failures.push(`${page} ${type} holds the key ${key}; ${NO_PRICE}`);
        const found = text === null ? null : priceText(text);
        if (found !== null)
          r.failures.push(`${page} ${type} holds the price text "${found}"; ${NO_PRICE}`);
      });
      if (type === "Organization" && typeof b.logo === "string") {
        const origin = String(b.url ?? "");
        const file = b.logo.startsWith(`${origin}/`) ? b.logo.slice(origin.length + 1) : null;
        if (origin === "" || file === null || !input.files.has(file))
          r.failures.push(
            `${page} Organization has the logo ${b.logo}, which is not a file of the site`,
          );
      }
      if (type === "FAQPage") {
        const questions = Array.isArray(b.mainEntity)
          ? (b.mainEntity as Record<string, unknown>[])
          : [];
        r.counts.questions = (r.counts.questions ?? 0) + questions.length;
        for (const q of questions) {
          const answer = q.acceptedAnswer as Record<string, unknown> | undefined;
          if (
            q["@type"] !== "Question" ||
            blank(q.name) ||
            answer?.["@type"] !== "Answer" ||
            blank(answer.text)
          )
            r.failures.push(`${page} FAQPage has a question that lacks a name or an answer text`);
          for (const [field, value] of [
            ["name", q.name],
            ["answer", answer?.text],
          ] as const) {
            const mark = typeof value === "string" ? markupOf(value) : null;
            if (mark !== null)
              r.failures.push(
                `${page} FAQPage question "${String(q.name)}" holds the markup "${mark}" in its ${field}; JSON-LD text is plain`,
              );
          }
        }
        if (questions.length !== entries)
          r.failures.push(
            `${page} FAQPage has ${questions.length} questions; faq.md has ${entries} entries under ${FAQ_PARTS.join(", ")}`,
          );
      }
    }
    if (!isDeepStrictEqual(blocks, JSON.parse(JSON.stringify(input.expected.get(page) ?? []))))
      r.failures.push(`${page} JSON-LD differs from the site data at build time`);
  }
  for (const [page, html] of input.pages)
    if (!input.expected.has(page) && ldScripts(html).length > 0) others.push(page);
  for (const page of others) r.failures.push(`${page} holds JSON-LD; only ${listed.join(", ")} do`);
  return requireCounts(r, ["pages", "blocks", "questions"]);
}
