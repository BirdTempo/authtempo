import { PRICE, textOfHtml } from "./check-facts.ts";
import { type CheckReport, requireCounts } from "./lib/report.ts";

/**
 * Each phrase that may name another product outside /compare/, with its
 * reason. Each one names the compatibility package of authtempo, which runs
 * an app of that product. It makes no claim about the product.
 */
export const ALLOWED_PHRASES: readonly string[] = [
  // The feature title of @authtempo/compat-better-auth (features.ts) and its row on /demo/.
  "Better Auth compatibility",
  // The feature line of that package (features.ts).
  "an app written for Better Auth",
  // The reason of that row on /demo/ (DEMO_OFF of @authtempo/demo/facts).
  "an app that moves from Better Auth",
  // The SCIM line of features.ts, on the home and /features/. The two names
  // are directories that call the SCIM server of core. The phrase makes no
  // claim about either product. The matrix of 2026-12-11 added both names.
  "directory such as Entra ID or Okta",
  // The SCIM reason on /demo/ (DEMO_OFF of @authtempo/demo/facts), for the same reason.
  "directory, such as Entra ID or Okta",
];

/**
 * The fact pages, by built file: /compare/, /compare/clerk/, and the two
 * pages of the matrix, /compare/agents/ and /compare/post-quantum/ (site
 * update of 2026-12-11, split by ruling S7 of 2026-12-12). They name other
 * products by design, and check-facts and check-matrix hold their rows. This
 * rule reads each other root page.
 */
export const FACT_PAGES: readonly string[] = [
  "compare/index.html",
  "compare/clerk/index.html",
  "compare/agents/index.html",
  "compare/post-quantum/index.html",
];

/**
 * Rule 6: the words of a superlative or a claim to be first or alone (brand
 * spec 2, amended 2026-12-11). No heading h1 to h3, no title, and no
 * description of a root page holds one. The body may say "only" as a plain
 * limit ("Only the user decides"), so the rule reads those three places only.
 */
export const SUPERLATIVES: readonly string[] = [
  "first",
  "only",
  "unique",
  "unlike",
  "best",
  "fastest",
  "strongest",
  "safest",
  "most",
  "leading",
  "unmatched",
];

/**
 * Rule 7: the phrases that claim that another product lacks a feature, or that
 * authtempo alone has it (owner decision 2 of 2026-12-11). No main text of a
 * root page holds one.
 */
export const ABSENCE: readonly string[] = [
  "the only",
  "no other",
  "nobody else",
  "no one else",
  "unlike other",
  "unlike any",
];

/** A regex of whole words or phrases, with no case, and any run of spaces between two words. */
function wordsRule(words: readonly string[]): RegExp {
  return new RegExp(`\\b(?:${words.map((w) => w.split(" ").join("\\s+")).join("|")})\\b`, "i");
}
const SUPERLATIVE = wordsRule(SUPERLATIVES);
const ABSENT = wordsRule(ABSENCE);
/** An h1, h2, or h3 element: its level and its inner HTML. */
const HEADING = /<h([1-3])\b[^>]*>([\s\S]*?)<\/h\1>/gi;

/** A claim about a customer of authtempo: no page outside the fact pages holds one. */
const CLAIM = /\b(?:customers?|trusted by|used by|testimonials?|case stud(?:y|ies))\b/i;
/** An element that holds a quote or an image, as a logo of another company. */
const QUOTE_OR_IMAGE = /<(blockquote|q|img|picture|figure)\b/i;

/** The main element of a page, or null when the page has none. */
function mainOf(html: string): string | null {
  const open = /<main\b[^>]*>/.exec(html);
  if (open === null) return null;
  const end = html.indexOf("</main>", open.index);
  return end < 0 ? null : html.slice(open.index + open[0].length, end);
}

/** The text of the <title> element, or "" when the page has none. */
function titleOf(html: string): string {
  return /<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(html)?.[1] ?? "";
}

/** The content of the description meta, or "" when the page has none. */
function descriptionOf(html: string): string {
  return /<meta\s+name="description"\s+content="([^"]*)"/i.exec(html)?.[1] ?? "";
}

/**
 * Spec 24 item 4 outside /compare/ (final review m1 of plan 11b): no
 * customer, quote, logo of another company, or price of another company.
 * The rule reads the main element of each page. It fails:
 * 1. a price (the PRICE rule of check-facts);
 * 2. a blockquote, q, img, picture, or figure element;
 * 3. a name of `names` outside ALLOWED_PHRASES;
 * 4. a customer claim;
 * 5. a page with no main element, so the rule never reads nothing;
 * 6. a word of SUPERLATIVES in an h1 to h3 of the main, the title, or the description;
 * 7. a phrase of ABSENCE in the main text. A heading that fails rule 6
 *    leaves the text of rule 7, so one heading gives one failure.
 */
export function checkClaims(input: {
  pages: ReadonlyMap<string, string>;
  names: readonly string[];
  allowed?: readonly string[];
}): CheckReport {
  const r: CheckReport = {
    name: "check-claims",
    counts: { pages: input.pages.size, names: input.names.length },
    failures: [],
  };
  const allowed = input.allowed ?? ALLOWED_PHRASES;
  for (const [path, html] of input.pages) {
    const main = mainOf(html);
    if (main === null) {
      r.failures.push(`${path} has no main element`);
      continue;
    }
    const element = QUOTE_OR_IMAGE.exec(main);
    if (element !== null) r.failures.push(`${path} has a ${element[1]?.toLowerCase()} element`);
    for (const [place, value] of [
      ["the title", titleOf(html)],
      ["the description", descriptionOf(html)],
    ] as const) {
      const word = SUPERLATIVE.exec(textOfHtml(value));
      if (word !== null) r.failures.push(`${path} has a superlative in ${place}: "${word[0]}"`);
    }
    const body = main.replace(HEADING, (heading, level: string, inner: string) => {
      const word = SUPERLATIVE.exec(textOfHtml(inner));
      if (word === null) return heading;
      r.failures.push(`${path} has a superlative in an h${level}: "${word[0]}"`);
      return " ";
    });
    const absent = ABSENT.exec(textOfHtml(body).replace(/\s+/g, " "));
    if (absent !== null) r.failures.push(`${path} makes an absence claim: "${absent[0]}"`);
    const text = textOfHtml(main).replace(/\s+/g, " ");
    const price = PRICE.exec(text);
    if (price !== null) r.failures.push(`${path} names a price: "${price[0].trim()}"`);
    const claim = CLAIM.exec(text);
    if (claim !== null) r.failures.push(`${path} makes a customer claim: "${claim[0]}"`);
    let rest = text;
    for (const phrase of allowed) rest = rest.split(phrase).join(" ");
    for (const name of input.names) {
      const at = new RegExp(
        `(?<![A-Za-z0-9])${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![A-Za-z0-9])`,
      );
      if (at.test(rest)) r.failures.push(`${path} names ${name}`);
    }
  }
  return requireCounts(r, ["pages", "names"]);
}
