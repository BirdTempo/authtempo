import { FAQ_PARTS } from "../../scripts/check-faq.ts";
import { parseFrontmatter } from "../../scripts/lib/markdown.ts";
import { HOME } from "./home.ts";
import { readRepoText, rootLicense } from "./repo.ts";
import { REPO_URL, SITE } from "./site.ts";

/**
 * The JSON-LD of the site (site update Task 5). Each value comes from the
 * site data at build time, so no block holds a copy of a fact. No block has
 * `offers`: schema.org puts a price there, and the site states no price. No
 * block has a rating or a review. check-json-ld holds each built block to
 * these functions.
 */
export const SCHEMA_CONTEXT = "https://schema.org";

/** The id of the Organization block, which the publisher of the software names. */
const ORGANIZATION_ID = `${SITE.origin}/#organization`;

/** The version of core from its package.json. It throws when the file has none, so the build fails closed. */
function coreVersion(): string {
  const text = readRepoText("packages/core/package.json");
  const version = text === null ? undefined : (JSON.parse(text) as { version?: unknown }).version;
  if (typeof version !== "string" || version === "")
    throw new Error("json-ld.ts: packages/core/package.json has no version");
  return version;
}

/** The software of the home page. `license` is absent while the root package.json has none. */
export function softwareJsonLd(): Record<string, unknown> {
  const license = rootLicense();
  return {
    "@context": SCHEMA_CONTEXT,
    "@type": "SoftwareApplication",
    name: HOME.title,
    description: HOME.description,
    url: SITE.origin,
    applicationCategory: "DeveloperApplication",
    softwareVersion: coreVersion(),
    ...(license === null ? {} : { license: `https://spdx.org/licenses/${license}.html` }),
    isAccessibleForFree: true,
    publisher: { "@id": ORGANIZATION_ID },
  };
}

/** The organization of the home page. The logo is the site's own icon; `sameAs` is the repository when it is set. */
export function organizationJsonLd(): Record<string, unknown> {
  return {
    "@context": SCHEMA_CONTEXT,
    "@type": "Organization",
    "@id": ORGANIZATION_ID,
    name: HOME.title,
    url: SITE.origin,
    logo: `${SITE.origin}/favicon-192.png`,
    ...(REPO_URL === null ? {} : { sameAs: [REPO_URL] }),
  };
}

/** A markdown answer as plain text: a link becomes its label, and code and emphasis marks go. */
function answerText(markdown: string): string {
  return markdown
    .replace(/!?\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/`([^`]*)`/g, "$1")
    .replace(/\*\*|__/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * The questions of the FAQ: each `###` entry under each H2 of FAQ_PARTS, with
 * its answer up to the next heading. It reads a source with frontmatter or a
 * body alone, so the route data (the body) and the check (the file) agree.
 */
export function faqEntries(source: string): { question: string; answer: string }[] {
  const body = parseFrontmatter(source)?.body ?? source;
  const parts: readonly string[] = FAQ_PARTS;
  const out: { question: string; answer: string }[] = [];
  let inPart = false;
  let current: { question: string; answer: string } | null = null;
  for (const line of body.split("\n")) {
    if (line.startsWith("## ")) {
      inPart = parts.includes(line.slice(3).trim());
      current = null;
    } else if (line.startsWith("### ")) {
      current = inPart ? { question: line.slice(4).trim(), answer: "" } : null;
      if (current !== null) out.push(current);
    } else if (current !== null) current.answer += `${line}\n`;
  }
  return out.map((e) => ({ question: e.question, answer: answerText(e.answer) }));
}

/** The FAQPage of /docs/faq/, built from the FAQ source at build time. */
export function faqJsonLd(source: string): Record<string, unknown> {
  return {
    "@context": SCHEMA_CONTEXT,
    "@type": "FAQPage",
    mainEntity: faqEntries(source).map((e) => ({
      "@type": "Question",
      name: e.question,
      acceptedAnswer: { "@type": "Answer", text: e.answer },
    })),
  };
}

/**
 * The text of one JSON-LD script: one block alone, or an array of blocks.
 * Each `<` becomes `<`, so no value can close the script element.
 */
export function jsonLdText(blocks: readonly object[]): string {
  return JSON.stringify(blocks.length === 1 ? blocks[0] : blocks).replace(/</g, "\\u003c");
}

/** The built page of each JSON-LD script, by its path under dist, with the blocks that the data gives. */
export function expectedJsonLd(faqSource: string): Map<string, readonly object[]> {
  return new Map<string, readonly object[]>([
    ["index.html", [softwareJsonLd(), organizationJsonLd()]],
    ["docs/faq/index.html", [faqJsonLd(faqSource)]],
  ]);
}
