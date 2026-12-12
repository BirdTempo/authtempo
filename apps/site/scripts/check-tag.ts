import { INLINE_SCRIPTS, type InlineScript } from "../src/data/inline-scripts.ts";
import { inlineScripts } from "./check-csp.ts";
import { scriptHash } from "./check-script.ts";
import { type CheckReport, requireCounts } from "./lib/report.ts";

/** The files of dist that an agent reads, and that hold no tag: the twins, the text files, the JSON, and the XML. */
export const TAG_FILE_TYPES = /\.(md|txt|json|xml)$/;

/** Each file of `files` that TAG_FILE_TYPES takes, with its text. */
export function tagFiles(
  files: ReadonlySet<string>,
  read: (file: string) => string,
): Map<string, string> {
  return new Map([...files].filter((f) => TAG_FILE_TYPES.test(f)).map((f) => [f, read(f)]));
}

/** One script element of a page: its start, its attributes, and its text. */
interface Script {
  at: number;
  attrs: string;
  text: string;
}

/**
 * The tag of the Google Tag Manager container on each page (plan
 * 2026-12-12-site-analytics Task 2; brand spec 19, amended 2026-12-12).
 *
 * Each HTML page outside pagefind/ (the root pages, the docs pages, and
 * 404.html) holds the setup script one time and the tag one time, both in the
 * head, the setup first. The setup script has no attribute and the exact text
 * `setup`, so its hash is the hash of the CSP. An inline script that names
 * `dataLayer` or `gtag(` with other bytes is a changed setup, and it fails with
 * its hash. The tag is a script whose `src` is `tagSrc`, with exactly the
 * attributes `async src="<tagSrc>"`. No page holds a `noscript` with an
 * `iframe` (ruling Q4). No JSON-LD script holds the tag. Each inline code
 * script (the set that write-headers hashes) is in `inline`, the list of
 * src/data/inline-scripts.ts, and each entry of the list is on a page.
 *
 * `files` is each .md, .txt, .json, and .xml file of dist (tagFiles): none
 * holds `tagSrc`, the setup text, or `gtag(`. An agent reads them, and no
 * agent runs a tag.
 */
export function checkTag(input: {
  pages: ReadonlyMap<string, string>;
  files: ReadonlyMap<string, string>;
  setup: string;
  tagSrc: string;
  /** The allowed inline scripts. The default is the one list of the site. */
  inline?: readonly InlineScript[];
}): CheckReport {
  const r: CheckReport = {
    name: "check-tag",
    counts: { pages: 0, tagged: 0, agent_files: input.files.size, inline_hashes: 0 },
    failures: [],
  };
  const want = scriptHash(input.setup);
  const tagAttrs = `async src="${input.tagSrc}"`;
  const listed = new Map((input.inline ?? INLINE_SCRIPTS).map((s) => [s.hash, s.name]));
  const seen = new Set<string>();
  /** Each inline script hash that the list does not name: its first page and its page count. */
  const unknown = new Map<string, { page: string; pages: number }>();
  for (const [page, html] of input.pages) {
    if (page.startsWith("pagefind/")) continue;
    r.counts.pages = (r.counts.pages ?? 0) + 1;
    const before = r.failures.length;
    const fail = (line: string) => r.failures.push(`${page} ${line}`);
    const headEnd = html.search(/<\/head\s*>/i);
    const scripts: Script[] = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi)].map(
      (m) => ({ at: m.index ?? 0, attrs: (m[1] ?? "").trim(), text: m[2] ?? "" }),
    );
    const isSrc = (s: Script) => srcOf(s.attrs) !== null;
    const isData = (s: Script) => /type\s*=\s*["']?application\/ld\+json/i.test(s.attrs);
    const tags = scripts.filter((s) => srcOf(s.attrs) === input.tagSrc);
    const setups = scripts.filter((s) => !isSrc(s) && !isData(s) && isSetupText(s.text));
    for (const s of setups) {
      if (s.attrs !== "") fail(`has the setup script with the attributes ${s.attrs}; it has none`);
      else if (s.text !== input.setup)
        fail(
          `has the tag setup ${scriptHash(s.text)}; the setup of src/data/site-analytics.ts is ${want}`,
        );
    }
    const good = setups.filter((s) => s.attrs === "" && s.text === input.setup);
    if (good.length === setups.length && good.length !== 1)
      fail(`holds the setup script ${good.length} times; each page holds it one time`);
    if (tags.length !== 1) fail(`holds the tag ${tags.length} times; each page holds it one time`);
    // Fix round 1, M1: with no `async`, the tag stops the parse; with another
    // attribute, it is not the static form of P1.
    for (const s of tags)
      if (s.attrs !== tagAttrs)
        fail(`has the tag with the attributes ${s.attrs}; the tag has exactly ${tagAttrs}`);
    // Fix round 1, M2: each other inline code script is in INLINE_SCRIPTS. A
    // setup with other bytes fails above with its hash, so it is not here.
    const hashes = new Set<string>();
    for (const text of inlineScripts(html)) {
      const hash = scriptHash(text);
      if (listed.has(hash)) seen.add(hash);
      else if (!isSetupText(text)) hashes.add(hash);
    }
    for (const hash of hashes) {
      const u = unknown.get(hash);
      if (u === undefined) unknown.set(hash, { page, pages: 1 });
      else u.pages += 1;
    }
    const inHead = (s: Script) => headEnd >= 0 && s.at < headEnd;
    if (good.some((s) => !inHead(s))) fail("has the setup script outside the head");
    if (tags.some((s) => !inHead(s))) fail("has the tag outside the head");
    const setupAt = good[0]?.at;
    const tagAt = tags[0]?.at;
    if (setupAt !== undefined && tagAt !== undefined && tagAt < setupAt)
      fail("has the tag before the setup script; the setup comes first");
    for (const s of scripts.filter(isData))
      if (holdsTag(s.text, input)) fail("holds the tag in a JSON-LD script; the data holds none");
    for (const m of html.matchAll(/<noscript\b[^>]*>([\s\S]*?)<\/noscript\s*>/gi))
      if (/<iframe\b/i.test(m[1] ?? "")) fail("holds the noscript iframe; the site has none");
    if (r.failures.length === before) r.counts.tagged = (r.counts.tagged ?? 0) + 1;
  }
  // One line for each unknown script, so a change of a Starlight script gives
  // one line, not one for each of 189 pages.
  for (const [hash, u] of unknown)
    r.failures.push(
      `${u.page} holds the inline script ${hash}, which src/data/inline-scripts.ts does not list (${u.pages} pages)`,
    );
  for (const [hash, name] of listed)
    if (!seen.has(hash))
      r.failures.push(`src/data/inline-scripts.ts lists ${hash} (${name}), which no page holds`);
  r.counts.inline_hashes = seen.size;
  for (const [file, text] of input.files)
    if (holdsTag(text, input)) r.failures.push(`${file} holds the tag; an agent file holds no tag`);
  // A page with no tag fails on its own line, so `tagged` needs no zero rule.
  return requireCounts(r, ["pages", "agent_files"]);
}

/** True when an inline script text is a form of the tag setup: it names `dataLayer` or `gtag(`. */
function isSetupText(text: string): boolean {
  return text.includes("dataLayer") || text.includes("gtag(");
}

/** True when a text holds the tag URL, the setup text, or a `gtag(` call. */
function holdsTag(text: string, input: { setup: string; tagSrc: string }): boolean {
  return text.includes(input.tagSrc) || text.includes(input.setup) || text.includes("gtag(");
}

/** The value of the `src` attribute of the attributes of a start tag, or null. */
function srcOf(attrs: string): string | null {
  const m = /(?:^|\s)src\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attrs);
  return m === null ? null : (m[1] ?? m[2] ?? m[3] ?? "");
}
