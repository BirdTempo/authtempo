import { FACT_MAX_DAYS } from "../src/data/compare.ts";
import {
  MATRIX_PAGE,
  MATRIX_PROVIDERS,
  type MatrixCell,
  type MatrixRow,
  type MatrixSource,
  type NoEvidenceRow,
  type OthersMoreRow,
} from "../src/data/compare-matrix.ts";
import { dayOf, PRICE, textOfHtml } from "./check-facts.ts";
import { type CheckReport, requireCounts } from "./lib/report.ts";

const DAY_MS = 86_400_000;

/** The kinds of a full read. A search snippet is none of them, so a cell never rests on one. */
const KINDS: ReadonlySet<string> = new Set([
  "page",
  "repository",
  "release-notes",
  "probe",
  "search",
]);
/** The kinds that need an https URL. A search and the probe have none. */
const LINKED: ReadonlySet<string> = new Set(["page", "repository", "release-notes"]);
/** The kind of each source in the words of a failure. */
const KIND_WORDS: Readonly<Record<string, string>> = {
  page: "a page",
  repository: "a repository",
  "release-notes": "release notes",
  probe: "a probe",
  search: "a search",
};

/** The element of an id on the built page, from its open tag to the close tag of that element. */
function elementOf(built: string, id: string): string {
  const open = new RegExp(
    `<(\\w+)\\b[^>]*\\sid="${id.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"`,
  ).exec(built);
  if (open === null) return "";
  const end = built.indexOf(`</${open[1]}>`, open.index);
  return end < 0 ? "" : built.slice(open.index, end);
}

/**
 * The matrix of /compare/agents-and-post-quantum/ (site update of 2026-12-11,
 * owner decision 2). Each cell about another provider is a public claim, so
 * the rules are strict:
 * 1. Each row has a cell or null for each of MATRIX_PROVIDERS, and no other key.
 *    A row with more than half of its cells null ("Not checked") fails: drop
 *    it (ruling Q8).
 * 2. Each cell, each row of no evidence, and each row of "where others do
 *    more" names one source key at least, and each key is a source of the
 *    list. A cell "not-applicable" may name none.
 * 3. A state rests on a kind: "no-evidence" on searches only; "no" on the
 *    probe only, a measure and never a claim of a lack; each other state on
 *    one full read at least.
 * 4. Each source is of a kind of a full read; a search snippet fails. A page,
 *    repository, or release notes has an https URL; a search and the probe
 *    have none. The probe names its file, and git must track it.
 * 5. Each read day is a real day, at most FACT_MAX_DAYS before `today`, and
 *    not after it. Each `dated` is a real day or "undated", and not after its read.
 * 6. No cell text and no main text of the page names a price.
 * 7. The built page has each id once: `mx-<row>-<provider>` for each cell
 *    that is not null, `mxa-<row>`, `mxn-<id>`, `mxo-<id>`, and `src-<key>`.
 *    Each element of a fact says "Read <day>", each source says "read <day>",
 *    and each authtempo cell links its guide. No other such id is on the
 *    page. The page shows "Not checked" once for each null cell, and it
 *    states MATRIX_PAGE.probeNote.
 */
export function checkMatrix(input: {
  rows: readonly MatrixRow[];
  none: readonly NoEvidenceRow[];
  more: readonly OthersMoreRow[];
  sources: readonly MatrixSource[];
  built: string;
  /** The files that git tracks, or the error of git ls-files (lib/tracked.ts). */
  tracked: { files: ReadonlySet<string> } | { error: string };
  today: Date;
}): CheckReport {
  const r: CheckReport = {
    name: "check-matrix",
    counts: {
      rows: input.rows.length,
      providers: MATRIX_PROVIDERS.filter(
        (p) => input.rows.length > 0 && input.rows.every((x) => p in x.cells),
      ).length,
      cells: 0,
      not_checked: 0,
      sources: input.sources.length,
      oldest_days: 0,
    },
    failures: [],
  };
  const fail = (text: string) => r.failures.push(text);
  const today = Math.floor(input.today.getTime() / DAY_MS);
  const todayIso = new Date(today * DAY_MS).toISOString().slice(0, 10);
  /** Rule 5 for one read day. */
  const age = (id: string, read: string) => {
    const day = dayOf(read);
    if (day === null) return fail(`${id} has the read day "${read}", not a YYYY-MM-DD day`);
    const days = today - day;
    if (days > FACT_MAX_DAYS)
      fail(`${id} was read ${days} days ago; the limit is ${FACT_MAX_DAYS}`);
    if (days < 0) fail(`${id} was read on ${read}, after the build day ${todayIso}`);
    r.counts.oldest_days = Math.max(r.counts.oldest_days ?? 0, days);
  };

  // Rule 4: the sources.
  const byKey = new Map<string, MatrixSource>();
  for (const s of input.sources) {
    const id = `src-${s.key}`;
    if (byKey.has(s.key)) fail(`${id} is the key of 2 sources`);
    byKey.set(s.key, s);
    if (!KINDS.has(s.kind)) fail(`${id} has the kind ${s.kind}, which is no full read`);
    if (LINKED.has(s.kind) && !(s.url ?? "").startsWith("https://"))
      fail(`${id} is ${KIND_WORDS[s.kind]} with no https URL`);
    if (!LINKED.has(s.kind) && KINDS.has(s.kind) && s.url !== null)
      fail(
        `${id} is ${KIND_WORDS[s.kind]}, and only a page, a repository, or release notes has a URL`,
      );
    if (s.text.trim() === "") fail(`${id} has no text`);
    if (s.kind === "probe" && "files" in input.tracked && !input.tracked.files.has(s.text))
      fail(`${id} names ${s.text}, which git does not track`);
    if (s.dated !== "undated" && dayOf(s.dated) === null)
      fail(`${id} is dated "${s.dated}", not a YYYY-MM-DD day or "undated"`);
    else if (s.dated !== "undated" && s.dated > s.read)
      fail(`${id} is dated ${s.dated}, after its read ${s.read}`);
    age(id, s.read);
    const price = PRICE.exec(s.text);
    if (price !== null) fail(`${id} names a price: "${price[0].trim()}"`);
  }
  if ("error" in input.tracked) fail(`the probe file is not checked: ${input.tracked.error}`);

  /** Rule 2: each key of a fact is a source. Gives the sources that the keys name. */
  const sourcesOf = (id: string, keys: readonly string[]) => {
    const found: MatrixSource[] = [];
    for (const k of keys) {
      const s = byKey.get(k);
      if (s === undefined) fail(`${id} names ${k}, which the sources lack`);
      else found.push(s);
    }
    return found;
  };

  /** Rules 2, 3, 5, and 6 for one cell. */
  const cellRules = (id: string, cell: MatrixCell) => {
    if (cell.keys.length === 0 && cell.state !== "not-applicable") fail(`${id} names no source`);
    const found = sourcesOf(id, cell.keys);
    if (cell.state === "no-evidence") {
      for (const s of found)
        if (s.kind !== "search")
          fail(
            `${id} is no-evidence and names ${s.key}, ${KIND_WORDS[s.kind] ?? s.kind}: it needs a search`,
          );
    } else if (cell.state === "no") {
      for (const s of found)
        if (s.kind !== "probe")
          fail(
            `${id} is no and names ${s.key}, ${KIND_WORDS[s.kind] ?? s.kind}: only a probe can say no`,
          );
    } else if (
      cell.state !== "not-applicable" &&
      found.length > 0 &&
      found.every((s) => s.kind === "search")
    )
      fail(
        `${id} is ${cell.state} and names only searches: it needs a page, a repository, release notes, or a probe`,
      );
    age(id, cell.read);
    if (cell.text.trim() === "") fail(`${id} has no text`);
    const price = PRICE.exec(cell.text);
    if (price !== null) fail(`${id} names a price: "${price[0].trim()}"`);
  };

  // The ids that the page must hold, each with the text that its element must state.
  const expected = new Map<string, string[]>();
  let nulls = 0;
  for (const row of input.rows) {
    expected.set(`mxa-${row.id}`, [`href="${row.authtempo.guide}"`]);
    for (const key of Object.keys(row.cells))
      if (!(MATRIX_PROVIDERS as readonly string[]).includes(key))
        fail(`mx-${row.id} has ${key}, which is not a provider of the matrix`);
    let rowNulls = 0;
    for (const p of MATRIX_PROVIDERS) {
      if (!(p in row.cells)) {
        fail(`mx-${row.id} has no cell for ${p}`);
        continue;
      }
      const cell = row.cells[p];
      const id = `mx-${row.id}-${p}`;
      if (cell === null) {
        rowNulls++;
        continue;
      }
      r.counts.cells = (r.counts.cells ?? 0) + 1;
      cellRules(id, cell);
      expected.set(id, [`Read ${cell.read}`]);
    }
    nulls += rowNulls;
    if (rowNulls * 2 > MATRIX_PROVIDERS.length)
      fail(
        `mx-${row.id} has ${rowNulls} of ${MATRIX_PROVIDERS.length} cells not checked: drop the row`,
      );
  }
  r.counts.not_checked = nulls;
  for (const n of input.none) {
    const id = `mxn-${n.id}`;
    if (n.keys.length === 0) fail(`${id} names no search`);
    for (const s of sourcesOf(id, n.keys))
      if (s.kind !== "search")
        fail(`${id} names ${s.key}, ${KIND_WORDS[s.kind] ?? s.kind}: it needs a search`);
    age(id, n.read);
    expected.set(id, [`Read ${n.read}`, `href="${n.authtempo.guide}"`]);
  }
  for (const m of input.more) {
    const id = `mxo-${m.id}`;
    if (m.keys.length === 0) fail(`${id} names no source`);
    sourcesOf(id, m.keys);
    age(id, m.read);
    for (const text of [m.others, m.authtempo]) {
      const price = PRICE.exec(text);
      if (price !== null) fail(`${id} names a price: "${price[0].trim()}"`);
    }
    expected.set(id, [`Read ${m.read}`]);
  }
  for (const s of input.sources) expected.set(`src-${s.key}`, [`read ${s.read}`]);

  // Rule 7: the built page.
  const onPage = new Map<string, number>();
  for (const m of input.built.matchAll(/ id="((?:mx[ano]?|src)-[^"]*)"/g))
    onPage.set(m[1] ?? "", (onPage.get(m[1] ?? "") ?? 0) + 1);
  for (const [id, texts] of expected) {
    const n = onPage.get(id) ?? 0;
    if (n === 0) fail(`the page has no ${id}`);
    else if (n > 1) fail(`the page has ${id} ${n} times`);
    else {
      const element = elementOf(input.built, id);
      for (const text of texts)
        if (!element.includes(text))
          fail(
            text.startsWith("href=")
              ? `${id} does not link its guide ${text.slice(6, -1)}`
              : `${id}: the page does not say ${text}`,
          );
    }
  }
  for (const id of onPage.keys())
    if (!expected.has(id)) fail(`the page has ${id}, and no fact names it`);
  const main = input.built.split('<main id="main"')[1]?.split("</main>")[0];
  if (main === undefined) fail('the page has no <main id="main"> element');
  const text = textOfHtml(main ?? "").replace(/\s+/g, " ");
  const price = PRICE.exec(text);
  if (price !== null) fail(`the page names a price: "${price[0].trim()}"`);
  const shown = (main ?? "").split(`>${MATRIX_PAGE.notChecked}<`).length - 1;
  if (shown !== nulls)
    fail(`the page shows "${MATRIX_PAGE.notChecked}" ${shown} times, for ${nulls} cells`);
  if (!text.includes(MATRIX_PAGE.probeNote))
    fail(`the page does not state "${MATRIX_PAGE.probeNote}"`);
  return requireCounts(r, ["rows", "providers", "sources"]);
}
