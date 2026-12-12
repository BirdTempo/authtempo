import { FACT_MAX_DAYS } from "../src/data/compare.ts";
import {
  MATRIX_PAGE,
  MATRIX_PROVIDERS,
  type MatrixCell,
  type MatrixGroup,
  type MatrixRow,
  type MatrixSource,
  type NoEvidenceRow,
  namedKeys,
  type OthersMoreRow,
} from "../src/data/compare-matrix.ts";
import { dayOf, PRICE, textOfHtml } from "./check-facts.ts";
import { type CheckReport, requireCounts } from "./lib/report.ts";

const DAY_MS = 86_400_000;

/**
 * The most bytes of one matrix page, with its CSS and scripts, by the sum of
 * check-weight. Ruling Q5 of 2026-12-11: above this, split the page; ruling
 * S7 of 2026-12-12 split the one page into /compare/post-quantum/ and
 * /compare/agents/. A page above it fails with the instruction to split, never
 * to trim a fact: a trim can drop a qualifier such as "The page does not name
 * agents". The root limit of check-weight (65 536) stays above it, so the
 * split comes first.
 */
export const MATRIX_SPLIT_BYTES = 60_000;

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

/** One built matrix page: its group, its URL path, its HTML, and its weight with its CSS and scripts. */
export interface MatrixPageInput {
  group: MatrixGroup;
  path: string;
  built: string;
  bytes: number;
}

/**
 * The matrix of /compare/post-quantum/ and /compare/agents/ (site update of
 * 2026-12-11, owner decision 2; ruling S7 of 2026-12-12). Each cell about
 * another provider is a public claim, so the rules are strict:
 * 1. Each row has a cell or null for each of MATRIX_PROVIDERS, and no other key.
 *    A row with more than half of its cells null ("Not checked") fails: drop
 *    it (ruling Q8).
 * 2. Each cell, each row of no evidence, and each row of "where others do
 *    more" names one source key at least, and each key is a source of the
 *    list. A cell "not-applicable" may name none. Each source is named by a
 *    fact (review M5).
 * 3. A state rests on a kind: "no-evidence" on searches only; "no" on the
 *    probe only, a measure and never a claim of a lack; each other state on
 *    one full read at least.
 * 4. Each source is of a kind of a full read; a search snippet fails. A page,
 *    repository, or release notes has an https URL; a search and the probe
 *    have none. The probe names its file, and git must track it.
 * 5. Each read day is a real day, at most FACT_MAX_DAYS before `today`, and
 *    not after it. Each `dated` is a real day or "undated", and not after its read.
 * 6. No cell text and no main text of a page names a price.
 * 7. Each group with a fact has its page. A page has each id of the facts of
 *    its group once: `mx-<row>-<provider>` for each cell that is not null,
 *    `mxa-<row>`, `mxn-<id>`, `mxo-<id>`, and `src-<key>` for each source
 *    that those facts name. Each element of a fact says "Read <day>", each
 *    source says "read <day>", and each authtempo cell links its guide. No
 *    other such id is on the page. The page shows "Not checked" once for each
 *    null cell of its group, and a page that lists a probe states
 *    MATRIX_PAGE.probeNote.
 * 8. A page weighs at most MATRIX_SPLIT_BYTES with its CSS and scripts.
 */
export function checkMatrix(input: {
  rows: readonly MatrixRow[];
  none: readonly NoEvidenceRow[];
  more: readonly OthersMoreRow[];
  sources: readonly MatrixSource[];
  pages: readonly MatrixPageInput[];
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
      pages: input.pages.length,
      bytes: Math.max(0, ...input.pages.map((p) => p.bytes)),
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
  // Review M5: a source that no fact names is on the page for nothing.
  const named = namedKeys(input.rows, input.none, input.more);
  for (const s of input.sources) if (!named.has(s.key)) fail(`src-${s.key} is named by no fact`);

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

  // The ids that the page of each group must hold, each with the text that its element must state.
  const expected = new Map<MatrixGroup, Map<string, string[]>>();
  const ids = (group: MatrixGroup) => {
    const m = expected.get(group) ?? new Map<string, string[]>();
    expected.set(group, m);
    return m;
  };
  const nulls = new Map<MatrixGroup, number>();
  for (const row of input.rows) {
    const page = ids(row.group);
    page.set(`mxa-${row.id}`, [`href="${row.authtempo.guide}"`]);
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
      page.set(id, [`Read ${cell.read}`]);
    }
    nulls.set(row.group, (nulls.get(row.group) ?? 0) + rowNulls);
    r.counts.not_checked = (r.counts.not_checked ?? 0) + rowNulls;
    if (rowNulls * 2 > MATRIX_PROVIDERS.length)
      fail(
        `mx-${row.id} has ${rowNulls} of ${MATRIX_PROVIDERS.length} cells not checked: drop the row`,
      );
  }
  for (const n of input.none) {
    const id = `mxn-${n.id}`;
    if (n.keys.length === 0) fail(`${id} names no search`);
    for (const s of sourcesOf(id, n.keys))
      if (s.kind !== "search")
        fail(`${id} names ${s.key}, ${KIND_WORDS[s.kind] ?? s.kind}: it needs a search`);
    age(id, n.read);
    ids(n.group).set(id, [`Read ${n.read}`, `href="${n.authtempo.guide}"`]);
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
    ids(m.group).set(id, [`Read ${m.read}`]);
  }
  // Each source on the page of each group whose facts name it.
  const probes = new Set(input.sources.filter((s) => s.kind === "probe").map((s) => s.key));
  const listsProbe = new Map<MatrixGroup, boolean>();
  for (const [group, page] of expected) {
    const of = <T extends { group: MatrixGroup }>(xs: readonly T[]) =>
      xs.filter((x) => x.group === group);
    const keys = namedKeys(of(input.rows), of(input.none), of(input.more));
    for (const s of input.sources)
      if (keys.has(s.key)) page.set(`src-${s.key}`, [`read ${s.read}`]);
    listsProbe.set(
      group,
      [...keys].some((k) => probes.has(k)),
    );
  }

  // Rules 7 and 8: each built page.
  for (const group of expected.keys())
    if (!input.pages.some((p) => p.group === group))
      fail(`the group ${group} has facts and no page`);
  for (const pg of input.pages) {
    const want = expected.get(pg.group) ?? new Map<string, string[]>();
    const onPage = new Map<string, number>();
    for (const m of pg.built.matchAll(/ id="((?:mx[ano]?|src)-[^"]*)"/g))
      onPage.set(m[1] ?? "", (onPage.get(m[1] ?? "") ?? 0) + 1);
    for (const [id, texts] of want) {
      const n = onPage.get(id) ?? 0;
      if (n === 0) fail(`${pg.path} has no ${id}`);
      else if (n > 1) fail(`${pg.path} has ${id} ${n} times`);
      else {
        const element = elementOf(pg.built, id);
        for (const text of texts)
          if (!element.includes(text))
            fail(
              text.startsWith("href=")
                ? `${id} does not link its guide ${text.slice(6, -1)}`
                : `${id}: ${pg.path} does not say ${text}`,
            );
      }
    }
    for (const id of onPage.keys())
      if (!want.has(id)) fail(`${pg.path} has ${id}, and no fact of its group names it`);
    const main = pg.built.split('<main id="main"')[1]?.split("</main>")[0];
    if (main === undefined) fail(`${pg.path} has no <main id="main"> element`);
    const text = textOfHtml(main ?? "").replace(/\s+/g, " ");
    const price = PRICE.exec(text);
    if (price !== null) fail(`${pg.path} names a price: "${price[0].trim()}"`);
    const shown = (main ?? "").split(`>${MATRIX_PAGE.notChecked}<`).length - 1;
    const due = nulls.get(pg.group) ?? 0;
    if (shown !== due)
      fail(`${pg.path} shows "${MATRIX_PAGE.notChecked}" ${shown} times, for ${due} cells`);
    if (listsProbe.get(pg.group) === true && !text.includes(MATRIX_PAGE.probeNote))
      fail(`${pg.path} does not state "${MATRIX_PAGE.probeNote}"`);
    if (pg.bytes > MATRIX_SPLIT_BYTES)
      fail(
        `${pg.path} weighs ${pg.bytes} bytes, above MATRIX_SPLIT_BYTES ${MATRIX_SPLIT_BYTES}: split the page (ruling Q5 of 2026-12-11), and never trim a fact to fit`,
      );
  }
  return requireCounts(r, ["rows", "providers", "sources"]);
}
