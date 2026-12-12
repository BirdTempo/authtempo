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
 * its hash. The tag is a script whose `src` is `tagSrc`; check-script holds its
 * attributes on the root pages. No page holds a `noscript` with an `iframe`
 * (ruling Q4). No JSON-LD script holds the tag.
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
}): CheckReport {
  const r: CheckReport = {
    name: "check-tag",
    counts: { pages: 0, tagged: 0, agent_files: input.files.size },
    failures: [],
  };
  const want = scriptHash(input.setup);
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
    const setups = scripts.filter(
      (s) => !isSrc(s) && !isData(s) && (s.text.includes("dataLayer") || s.text.includes("gtag(")),
    );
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
  for (const [file, text] of input.files)
    if (holdsTag(text, input)) r.failures.push(`${file} holds the tag; an agent file holds no tag`);
  // A page with no tag fails on its own line, so `tagged` needs no zero rule.
  return requireCounts(r, ["pages", "agent_files"]);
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
