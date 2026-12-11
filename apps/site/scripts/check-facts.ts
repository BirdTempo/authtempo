import { BETTER_AUTH_DOCS } from "../src/data/better-auth-docs.ts";
import {
  BETTER_AUTH_DOCS_BASE,
  type CompareSide,
  FACT_MAX_DAYS,
  type HostedModel,
} from "../src/data/compare.ts";
import { CLERK_DOCS, CLERK_DOCS_BASE, CLERK_SIDES } from "../src/data/compare-clerk.ts";
import { type CheckReport, requireCounts } from "./lib/report.ts";

const DAY_MS = 86_400_000;
const SIDES: readonly CompareSide[] = ["authtempo", "parity", "better-auth"];
/**
 * A price: a currency sign, code, or word before or after a number. Each
 * tag of the text is a space, so "$<span>25</span>" reads as "$ 25", and
 * a cell never joins the word of the next cell.
 */
export const PRICE = new RegExp(
  [
    String.raw`[$€£¥]\s*\d[\d.,]*`,
    String.raw`\d[\d.,]*\s*[$€£¥]`,
    String.raw`\b(?:USD|EUR|GBP|JPY)\s*\d[\d.,]*`,
    String.raw`\d[\d.,]*\s*(?:USD|EUR|GBP|JPY)\b`,
    String.raw`\d[\d.,]*\s*(?:US\s+)?(?:dollars?|euros?|pounds?|yen)\b`,
  ].join("|"),
  "i",
);
/** The currency entities, so "&#36;25" reads as "$25". */
const ENTITIES: Readonly<Record<string, string>> = {
  "&#36;": "$",
  "&#x24;": "$",
  "&dollar;": "$",
  "&euro;": "€",
  "&#8364;": "€",
  "&pound;": "£",
  "&#163;": "£",
  "&yen;": "¥",
  "&#165;": "¥",
};

/**
 * A public source of a fact (final review m4 of plan 11b). It is a page of
 * the Better Auth docs, its repository or releases on GitHub, or a file of
 * its npm package at a version. A docs page must be a path of
 * BETTER_AUTH_DOCS, the sitemap that the wave read (re-review R6). Any other
 * part of a source must be a tracked file of this repository.
 */
const PUBLIC_SOURCE = new RegExp(
  [
    String.raw`^https://github\.com/better-auth/better-auth(?:/[A-Za-z0-9._/-]+)?$`,
    // The package, its CLI `auth`, or a scoped package such as `@better-auth/core`.
    String.raw`^npm (?:better-auth|auth|@better-auth/[a-z0-9-]+)@\d+\.\d+\.\d+, dist/[A-Za-z0-9._/-]+$`,
  ].join("|"),
);
/** The version of an npm source part, or null for another kind of source. */
const npmVersion = (part: string) => /^npm \S+@(\d+\.\d+\.\d+), /.exec(part)?.[1] ?? null;
const DOCS = new Set<string>(BETTER_AUTH_DOCS);

/** True for a public source part: a docs page of the list, or a GitHub or npm source. */
function isPublic(part: string): boolean {
  if (part.startsWith(BETTER_AUTH_DOCS_BASE))
    return DOCS.has(part.slice(BETTER_AUTH_DOCS_BASE.length));
  return PUBLIC_SOURCE.test(part);
}

/** One row of a fact table: the parts that this check reads. */
export interface FactRow {
  id: string;
  side: string;
  source: string;
  read: string;
}

/**
 * The other product of a fact page. `prefix` starts the id of each row on
 * the page: `cmp` gives `cmp-<id>`. Each side of `sides` needs one row at
 * least. `isPublic` is true for a public source part of that product.
 */
export interface FactProduct {
  prefix: string;
  sides: readonly string[];
  isPublic: (part: string) => boolean;
}

/** /compare/: the rows of Better Auth. It is the default product. */
export const BETTER_AUTH_PRODUCT: FactProduct = { prefix: "cmp", sides: SIDES, isPublic };

const CLERK_PAGES = new Set<string>(CLERK_DOCS);
/**
 * /compare/clerk/: the rows of Clerk. A public source is a docs page of
 * CLERK_DOCS, the list of the pages that the read fetched. So a path that the
 * read did not fetch, or a path with a wrong letter, fails.
 */
export const CLERK_PRODUCT: FactProduct = {
  prefix: "clk",
  sides: CLERK_SIDES,
  isPublic: (part) =>
    part.startsWith(CLERK_DOCS_BASE) && CLERK_PAGES.has(part.slice(CLERK_DOCS_BASE.length)),
};

/** The text of an HTML part: each tag is a space, and each currency entity is its sign. */
export function textOfHtml(html: string): string {
  return html.replace(/<[^>]*>/g, " ").replace(/&#?\w+;/g, (e) => ENTITIES[e.toLowerCase()] ?? e);
}

/**
 * The day number of an ISO date, or null when the text is not a real calendar
 * day. check-matrix of the site update reads it too, so both checks age a
 * read by one rule.
 */
export function dayOf(iso: string): number | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(iso);
  if (m === null) return null;
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const t = Date.UTC(y, mo - 1, d);
  const back = new Date(t);
  // Date.UTC rolls 2026-02-30 over to March, so the round trip finds a false day.
  if (back.getUTCFullYear() !== y || back.getUTCMonth() !== mo - 1 || back.getUTCDate() !== d)
    return null;
  return t / DAY_MS;
}

/** The table row of an id on the built page, from its open tag to its close tag. */
function rowHtml(built: string, id: string): string {
  return built.split(` id="${id}"`)[1]?.split("</tr>")[0] ?? "";
}

/**
 * The dated facts of /compare/ (plan 11b Task 6, owner decision 3). The rules:
 * 1. Each row and each model has a source and a read date of the form
 *    YYYY-MM-DD. A date more than FACT_MAX_DAYS before `today`, or after it,
 *    fails. `today` is a UTC day: check.ts passes the build time.
 * 2. Each id is unique. Each side has one row at least, so the page states
 *    both sides (deviation 14).
 * 3. Each importer names a member of `providers`, and each member has a
 *    model with its importer. Each guide is a page of the build.
 * 4. The built page has one `cmp-<id>` per row and one `host-<provider>` per
 *    model, each with "Read <date>", and no other such id. It has a main
 *    element, and its text names no price.
 * 5. Each part of a source (split at "; ") is public (PUBLIC_SOURCE) or a
 *    file that `tracked` lists (git ls-files).
 * 6. With `betterAuth`, each npm source names that version, and the page
 *    states the version and the day of its read. So a cell that was read in
 *    an older package cannot stay beside the new version on the page.
 * 7. With `product`, the row ids, the sides, and the public sources are those
 *    of that product. With no `models`, the page has no table of models: a
 *    `host-` id on it fails, and the rules of the models do not run.
 * 8. The page states each text of `states`. So the day of a read in the
 *    prose of the page cannot differ from the day in the data.
 */
export function checkFacts(input: {
  rows: readonly FactRow[];
  models?: readonly HostedModel[];
  providers?: readonly string[];
  built: string;
  files: ReadonlySet<string>;
  /** The files that git tracks, or the error of git ls-files (lib/tracked.ts). */
  tracked: { files: ReadonlySet<string> } | { error: string };
  today: Date;
  /** BETTER_AUTH_VERSION and BETTER_AUTH_READ of the data file. */
  betterAuth?: { version: string; read: string };
  /** The other product of the page. The default is BETTER_AUTH_PRODUCT. */
  product?: FactProduct;
  /** Each text that the main element of the page must state. */
  states?: readonly string[];
}): CheckReport {
  const product = input.product ?? BETTER_AUTH_PRODUCT;
  const models = input.models ?? [];
  const r: CheckReport = {
    name: "check-facts",
    counts: { rows: input.rows.length, models: models.length, oldest_days: 0 },
    failures: [],
  };
  const tracked = "files" in input.tracked ? input.tracked.files : new Set<string>();
  // With no list of tracked files, the rule of the sources fails once, with the reason.
  if ("error" in input.tracked)
    r.failures.push(`the sources are not checked: ${input.tracked.error}`);
  const today = Math.floor(input.today.getTime() / DAY_MS);
  const todayIso = new Date(today * DAY_MS).toISOString().slice(0, 10);
  const facts = [
    ...input.rows.map((x) => ({ id: `${product.prefix}-${x.id}`, source: x.source, read: x.read })),
    ...models.map((m) => ({ id: `host-${m.provider}`, source: m.source, read: m.read })),
  ];
  const seen = new Map<string, number>();
  for (const f of facts) seen.set(f.id, (seen.get(f.id) ?? 0) + 1);
  for (const [id, n] of seen) if (n > 1) r.failures.push(`${id} is the id of ${n} rows`);
  for (const f of facts) {
    if (f.source.trim() === "") r.failures.push(`${f.id} names no source`);
    else
      for (const part of f.source.split("; "))
        if (!product.isPublic(part) && !tracked.has(part) && !("error" in input.tracked))
          r.failures.push(`${f.id} names "${part}", which is not public and not a tracked file`);
    if (input.betterAuth !== undefined)
      for (const part of f.source.split("; ")) {
        const version = npmVersion(part);
        if (version !== null && version !== input.betterAuth.version)
          r.failures.push(
            `${f.id} names "${part}", and the Better Auth cells hold for version ${input.betterAuth.version}`,
          );
      }
    const day = dayOf(f.read);
    if (day === null) {
      r.failures.push(`${f.id} has the read date "${f.read}", not a YYYY-MM-DD day`);
      continue;
    }
    const age = today - day;
    if (age > FACT_MAX_DAYS)
      r.failures.push(`${f.id} was read ${age} days ago; the limit is ${FACT_MAX_DAYS}`);
    if (age < 0) r.failures.push(`${f.id} was read on ${f.read}, after the build day ${todayIso}`);
    r.counts.oldest_days = Math.max(r.counts.oldest_days ?? 0, age);
  }
  for (const side of product.sides)
    if (!input.rows.some((x) => x.side === side)) r.failures.push(`no row has the side "${side}"`);
  for (const x of input.rows)
    if (!product.sides.includes(x.side))
      r.failures.push(
        `${product.prefix}-${x.id} has the side "${x.side}", which the page does not show`,
      );

  const providers = new Set(input.providers ?? []);
  const imported = new Set<string>();
  for (const m of models) {
    if (m.importer !== null) {
      const name = /^authtempo import (\S+)$/.exec(m.importer)?.[1] ?? "";
      if (!providers.has(name))
        r.failures.push(
          `host-${m.provider} names "${m.importer}", and ${name} is not a member of PROVIDERS`,
        );
      imported.add(name);
    }
    if (!input.files.has(`${m.guide.replace(/^\//, "")}index.html`))
      r.failures.push(`host-${m.provider} links ${m.guide}, which is not a page of the build`);
  }
  for (const p of input.providers ?? [])
    if (!imported.has(p))
      r.failures.push(`${p} is a member of PROVIDERS, and no hosted row names its importer`);

  const onPage = new Map<string, number>();
  for (const m of input.built.matchAll(new RegExp(` id="((?:${product.prefix}|host)-[^"]*)"`, "g")))
    onPage.set(m[1] ?? "", (onPage.get(m[1] ?? "") ?? 0) + 1);
  for (const f of facts) {
    const n = onPage.get(f.id) ?? 0;
    if (n === 0) r.failures.push(`the page has no ${f.id}`);
    else if (n > 1) r.failures.push(`the page has ${f.id} ${n} times`);
    else if (!rowHtml(input.built, f.id).includes(`Read ${f.read}`))
      r.failures.push(`${f.id}: the page does not say Read ${f.read}`);
  }
  for (const id of onPage.keys())
    if (!seen.has(id)) r.failures.push(`the page has ${id}, and no row names it`);
  // A page with no main element would hide a price from this rule, so it fails.
  const main = input.built.split('<main id="main"')[1]?.split("</main>")[0];
  if (main === undefined) r.failures.push('the page has no <main id="main"> element');
  const price = PRICE.exec(textOfHtml(main ?? ""));
  if (price !== null) r.failures.push(`the page names a price: "${price[0].trim()}"`);
  const text = textOfHtml(main ?? "").replace(/\s+/g, " ");
  if (input.betterAuth !== undefined) {
    const stated = `version ${input.betterAuth.version} on ${input.betterAuth.read}`;
    if (!text.includes(stated))
      r.failures.push(`the page does not state "${stated}", the read of the Better Auth cells`);
  }
  for (const stated of input.states ?? [])
    if (!text.includes(stated)) r.failures.push(`the page does not state "${stated}"`);
  r.counts.tracked = tracked.size;
  // A page with no table of models reads none, so that count is not held.
  const held = input.models === undefined ? ["rows"] : ["rows", "models"];
  return requireCounts(r, "error" in input.tracked ? held : [...held, "tracked"]);
}
