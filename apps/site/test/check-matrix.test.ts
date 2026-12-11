import { describe, expect, it } from "vitest";
import { checkMatrix } from "../scripts/check-matrix.ts";
import { distPageOrEmpty } from "../scripts/lib/load.ts";
import { REPO } from "../scripts/lib/paths.ts";
import { trackedFiles } from "../scripts/lib/tracked.ts";
import {
  MATRIX_PAGE,
  MATRIX_PROVIDERS,
  MATRIX_ROWS,
  MATRIX_SOURCES,
  type MatrixCell,
  type MatrixProvider,
  type MatrixRow,
  type MatrixSource,
  NO_EVIDENCE_ROWS,
  type NoEvidenceRow,
  OTHERS_MORE_ROWS,
  type OthersMoreRow,
  PROBE_FILE,
  readProbe,
} from "../src/data/compare-matrix.ts";

/** The build day of each fixture: the day of the reads of the site update. */
const TODAY = new Date("2026-12-11");
const READ = "2026-12-11";

const SOURCES: MatrixSource[] = [
  {
    key: "K1",
    kind: "page",
    url: "https://example.com/pq",
    text: "A post-quantum post",
    dated: "2026-12-06",
    read: READ,
  },
  { key: "S1", kind: "search", url: null, text: '"post-quantum tokens"', dated: READ, read: READ },
  { key: "P1", kind: "probe", url: null, text: PROBE_FILE, dated: READ, read: READ },
];

/** A row of 17 cells: Descope has a page source, and each other provider has the search. */
function row(id = "pq-tokens"): MatrixRow {
  const cells = Object.fromEntries(
    MATRIX_PROVIDERS.map((p): [MatrixProvider, MatrixCell] =>
      p === "descope"
        ? [p, { state: "yes", text: "Opt-in ML-DSA-44.", keys: ["K1"], read: READ }]
        : [p, { state: "no-evidence", text: "No public evidence.", keys: ["S1"], read: READ }],
    ),
  ) as Record<MatrixProvider, MatrixCell | null>;
  return {
    id,
    group: "post-quantum",
    capability: "ML-DSA-signed tokens",
    authtempo: {
      text: "jwtMint.alg takes ML-DSA-44.",
      holds: { key: "jwtMint.alg" },
      guide: "/docs/operations/key-rotation/",
    },
    cells,
  };
}

const NONE: NoEvidenceRow[] = [
  {
    id: "budget",
    capability: "A budget in a grant",
    keys: ["S1"],
    read: READ,
    authtempo: {
      text: "A grant holds a budget.",
      holds: { key: "agents.budget" },
      guide: "/docs/guides/agent-grants/",
    },
  },
];

const MORE: OthersMoreRow[] = [
  {
    id: "ciba",
    topic: "CIBA",
    others: "CIBA at K1.",
    authtempo: "No CIBA.",
    keys: ["K1"],
    read: READ,
  },
];

interface Input {
  rows: MatrixRow[];
  none: NoEvidenceRow[];
  more: OthersMoreRow[];
  sources: MatrixSource[];
}

/** A built page as the matrix page renders it: one id for each fact, with its read day. */
function page({ rows, none, more, sources }: Input): string {
  const cells = rows.flatMap((r) => [
    `<td id="mxa-${r.id}">${r.authtempo.text} <a href="${r.authtempo.guide}">Guide</a></td>`,
    ...MATRIX_PROVIDERS.map((p) => {
      const c = r.cells[p];
      return c === null
        ? `<td class="nc">${MATRIX_PAGE.notChecked}</td>`
        : `<td id="mx-${r.id}-${p}">${c.text} ${c.keys.map((k) => `<a href="#src-${k}">${k}</a>`).join(" ")} Read ${c.read}</td>`;
    }),
  ]);
  const noneRows = none.map(
    (n) =>
      `<tr id="mxn-${n.id}"><th>${n.capability}</th><td>${n.authtempo.text} <a href="${n.authtempo.guide}">Guide</a></td><td>Read ${n.read}</td></tr>`,
  );
  const moreRows = more.map(
    (m) => `<tr id="mxo-${m.id}"><th>${m.topic}</th><td>Read ${m.read}</td></tr>`,
  );
  const list = sources.map(
    (s) => `<li id="src-${s.key}">${s.url ?? s.text}, dated ${s.dated}, read ${s.read}</li>`,
  );
  return `<main id="main"><table><tr>${cells.join("")}</tr></table><table>${noneRows.join("")}${moreRows.join("")}</table><p>${MATRIX_PAGE.probeNote}</p><ul>${list.join("")}</ul></main>`;
}

/** The fixture input with its page, a list of tracked files that holds the probe, and the day. */
function input(change: Partial<Input> = {}, built?: string) {
  const parts: Input = { rows: [row()], none: NONE, more: MORE, sources: SOURCES, ...change };
  return {
    ...parts,
    built: built ?? page(parts),
    tracked: { files: new Set([PROBE_FILE]) },
    today: TODAY,
  };
}

/** The fixture row with one cell changed. */
function withCell(provider: MatrixProvider, cell: MatrixCell | null): MatrixRow {
  const r = row();
  return { ...r, cells: { ...r.cells, [provider]: cell } };
}

describe("check-matrix", () => {
  it("passes the fixture, and counts what it read", () => {
    const r = checkMatrix(input());
    expect(r.failures).toEqual([]);
    expect(r.counts).toEqual({
      rows: 1,
      providers: 17,
      cells: 17,
      not_checked: 0,
      sources: 3,
      oldest_days: 0,
    });
  });

  // Case 1 and case 7 of the plan: the real rows against the built page.
  it("fills each cell of the real rows, and holds the built page", () => {
    const r = checkMatrix({
      rows: MATRIX_ROWS,
      none: NO_EVIDENCE_ROWS,
      more: OTHERS_MORE_ROWS,
      sources: MATRIX_SOURCES,
      built: distPageOrEmpty("/compare/agents-and-post-quantum/"),
      tracked: trackedFiles(REPO),
      today: TODAY,
    });
    expect(r.failures).toEqual([]);
    expect(MATRIX_ROWS.map((x) => x.id)).toEqual([
      "pq-tokens",
      "pq-passkeys",
      "pq-plan",
      "pq-tls",
      "ag-product",
      "ag-narrow",
      "ag-approval",
      "ag-mcp",
      "ag-audit",
    ]);
    for (const x of MATRIX_ROWS)
      expect(Object.keys(x.cells).sort()).toEqual([...MATRIX_PROVIDERS].sort());
    expect(r.counts.rows).toBe(9);
    expect(r.counts.providers).toBe(17);
    const nulls = MATRIX_ROWS.flatMap((x) => Object.values(x.cells)).filter((c) => c === null);
    expect(r.counts.not_checked).toBe(nulls.length);
    expect(r.counts.cells).toBe(9 * 17 - nulls.length);
    expect(NO_EVIDENCE_ROWS.map((x) => x.id)).toEqual([
      "budget",
      "canary",
      "receipts",
      "presence",
      "outbound",
    ]);
    expect(OTHERS_MORE_ROWS.map((x) => x.id)).toEqual([
      "hybrid-host",
      "ciba",
      "mcp-ga",
      "vault",
      "xaa",
    ]);
  });

  it("refuses a key that the sources lack", () => {
    const cell: MatrixCell = { state: "yes", text: "Yes.", keys: ["K99"], read: READ };
    expect(checkMatrix(input({ rows: [withCell("auth0", cell)] })).failures).toEqual([
      "mx-pq-tokens-auth0 names K99, which the sources lack",
    ]);
  });

  it("refuses a source from a search snippet, in the type and in the check", () => {
    const snippet: MatrixSource = {
      key: "K1",
      // @ts-expect-error A search snippet is no kind of MatrixSource: a cell rests on a full read.
      kind: "snippet",
      url: "https://example.com/pq",
      text: "A post-quantum post",
      dated: "2026-12-06",
      read: READ,
    };
    const r = checkMatrix(input({ sources: [snippet, ...SOURCES.slice(1)] }));
    expect(r.failures).toEqual(["src-K1 has the kind snippet, which is no full read"]);
  });

  it("pairs each state with the kind of its keys", () => {
    const none: MatrixCell = {
      state: "no-evidence",
      text: "No public evidence.",
      keys: ["K1"],
      read: READ,
    };
    const yes: MatrixCell = { state: "yes", text: "Yes.", keys: ["S1"], read: READ };
    const r = withCell("auth0", none);
    const rows = [{ ...r, cells: { ...r.cells, okta: yes } }];
    expect(checkMatrix(input({ rows })).failures).toEqual([
      "mx-pq-tokens-auth0 is no-evidence and names K1, a page: it needs a search",
      "mx-pq-tokens-okta is yes and names only searches: it needs a page, a repository, release notes, or a probe",
    ]);
  });

  it("allows the state no only on a probe", () => {
    const probe: MatrixCell = { state: "no", text: "0 of 3 hosts.", keys: ["P1"], read: READ };
    expect(checkMatrix(input({ rows: [withCell("entra", probe)] })).failures).toEqual([]);
    const claim: MatrixCell = { state: "no", text: "No.", keys: ["K1"], read: READ };
    expect(checkMatrix(input({ rows: [withCell("entra", claim)] })).failures).toEqual([
      "mx-pq-tokens-entra is no and names K1, a page: only a probe can say no",
    ]);
  });

  it("refuses a cell with no source or no read day", () => {
    const bare: MatrixCell = { state: "yes", text: "Yes.", keys: [], read: READ };
    const undated: MatrixCell = { state: "yes", text: "Yes.", keys: ["K1"], read: "" };
    const r = withCell("auth0", bare);
    const rows = [{ ...r, cells: { ...r.cells, okta: undated } }];
    expect(checkMatrix(input({ rows })).failures).toEqual([
      "mx-pq-tokens-auth0 names no source",
      'mx-pq-tokens-okta has the read day "", not a YYYY-MM-DD day',
    ]);
  });

  it("ages each read, with the limit of check-facts", () => {
    const old = { ...SOURCES[0], dated: "2026-06-01", read: "2026-06-13" } as MatrixSource;
    const r = checkMatrix(input({ sources: [old, ...SOURCES.slice(1)] }));
    expect(r.failures).toEqual(["src-K1 was read 181 days ago; the limit is 180"]);
    expect(r.counts.oldest_days).toBe(181);
    const edge = { ...SOURCES[0], dated: "2026-06-01", read: "2026-06-14" } as MatrixSource;
    expect(checkMatrix(input({ sources: [edge, ...SOURCES.slice(1)] })).failures).toEqual([]);
  });

  it("needs a probe file that git tracks", () => {
    const r = checkMatrix({ ...input(), tracked: { files: new Set<string>() } });
    expect(r.failures).toEqual([`src-P1 names ${PROBE_FILE}, which git does not track`]);
    const e = checkMatrix({ ...input(), tracked: { error: "git ls-files failed: no git" } });
    expect(e.failures).toEqual(["the probe file is not checked: git ls-files failed: no git"]);
  });

  it("refuses a price in a cell", () => {
    const cell: MatrixCell = {
      state: "yes",
      text: "Agents from $25 a month.",
      keys: ["K1"],
      read: READ,
    };
    const r = checkMatrix(input({ rows: [withCell("auth0", cell)] }));
    expect(r.failures).toEqual([
      'mx-pq-tokens-auth0 names a price: "$25"',
      'the page names a price: "$25"',
    ]);
  });

  // Ruling Q8: a cell that no full read confirmed is "Not checked". A row with more than half of them is dropped.
  it("counts each cell not checked, and fails a row with more than half of them", () => {
    let eight = row();
    for (const p of MATRIX_PROVIDERS.slice(0, 8))
      eight = { ...eight, cells: { ...eight.cells, [p]: null } };
    const r8 = checkMatrix(input({ rows: [eight] }));
    expect(r8.failures).toEqual([]);
    expect(r8.counts.not_checked).toBe(8);
    expect(r8.counts.cells).toBe(9);
    const nine = {
      ...eight,
      cells: { ...eight.cells, [MATRIX_PROVIDERS[8] as MatrixProvider]: null },
    };
    expect(checkMatrix(input({ rows: [nine] })).failures).toEqual([
      "mx-pq-tokens has 9 of 17 cells not checked: drop the row",
    ]);
    // The page shows "Not checked" in place of each null cell, never a blank or a claim.
    const built = page({ rows: [eight], none: NONE, more: MORE, sources: SOURCES });
    const blank = built.replace(`>${MATRIX_PAGE.notChecked}<`, "><");
    expect(checkMatrix(input({ rows: [eight] }, blank)).failures).toEqual([
      'the page shows "Not checked" 7 times, for 8 cells',
    ]);
  });

  it("holds each fact of the page, and no other id", () => {
    const good = page({ rows: [row()], none: NONE, more: MORE, sources: SOURCES });
    const lost = good.replace(' id="mx-pq-tokens-okta"', "");
    expect(checkMatrix(input({}, lost)).failures).toEqual(["the page has no mx-pq-tokens-okta"]);
    const stale = good.replace("Read 2026-12-11</td>", "Read 2026-12-10</td>");
    expect(checkMatrix(input({}, stale)).failures).toEqual([
      "mx-pq-tokens-auth0: the page does not say Read 2026-12-11",
    ]);
    const extra = good.replace("</table>", '<tr><td id="mx-pq-tokens-acme">x</td></tr></table>');
    expect(checkMatrix(input({}, extra)).failures).toEqual([
      "the page has mx-pq-tokens-acme, and no fact names it",
    ]);
    const twice = good.replace("</ul>", '<li id="src-S1">again</li></ul>');
    expect(checkMatrix(input({}, twice)).failures).toEqual(["the page has src-S1 2 times"]);
    const noGuide = good.replace('href="/docs/operations/key-rotation/"', 'href="/docs/"');
    expect(checkMatrix(input({}, noGuide)).failures).toEqual([
      "mxa-pq-tokens does not link its guide /docs/operations/key-rotation/",
    ]);
    const noNote = good.replace(MATRIX_PAGE.probeNote, "");
    expect(checkMatrix(input({}, noNote)).failures).toEqual([
      `the page does not state "${MATRIX_PAGE.probeNote}"`,
    ]);
    const noMain = good.replace('<main id="main">', "<div>").replace("</main>", "</div>");
    expect(checkMatrix(input({}, noMain)).failures).toContain(
      'the page has no <main id="main"> element',
    );
  });

  it("fails a list with no row, so it never reads nothing", () => {
    expect(checkMatrix(input({ rows: [] })).failures).toEqual(["read 0 rows", "read 0 providers"]);
  });
});

// Ruling Q2: the probe states the time, the method, and one network, never a place.
describe("tls-probe.json", () => {
  it("names no city, no IP, and no place", () => {
    const probe = readProbe();
    const keys: string[] = [];
    const values: string[] = [];
    const walk = (v: unknown): void => {
      if (Array.isArray(v)) for (const x of v) walk(x);
      else if (v !== null && typeof v === "object")
        for (const [k, x] of Object.entries(v)) {
          keys.push(k);
          walk(x);
        }
      else values.push(String(v));
    };
    walk(probe);
    expect(keys.filter((k) => /city|ip|place|region|country|location|geo/i.test(k))).toEqual([]);
    expect(
      values.filter((v) =>
        /\b\d{1,3}(?:\.\d{1,3}){3}\b|(?:[0-9a-f]{1,4}:){3,}[0-9a-f]{1,4}|[0-9a-f]::/i.test(v),
      ),
    ).toEqual([]);
    expect(Object.keys(probe).sort()).toEqual([
      "end",
      "hosts",
      "method",
      "node",
      "openssl",
      "start",
    ]);
    expect(probe.hosts.length).toBeGreaterThan(0);
    for (const h of probe.hosts)
      expect(Object.keys(h).sort()).toEqual(["error", "group", "host", "protocol", "provider"]);
  });

  it("gives the pq-tls cells: yes, mixed, or no by the hosts of each provider", () => {
    const probe = readProbe();
    const tls = MATRIX_ROWS.find((x) => x.id === "pq-tls");
    for (const p of MATRIX_PROVIDERS) {
      const hosts = probe.hosts.filter((h) => h.provider === p && h.error === null);
      const cell = tls?.cells[p];
      if (hosts.length === 0) {
        expect(cell?.state).toBe("not-applicable");
        continue;
      }
      const hybrid = hosts.filter((h) => h.group === "X25519MLKEM768").length;
      const state = hybrid === hosts.length ? "yes" : hybrid === 0 ? "no" : "mixed";
      expect([p, cell?.state]).toEqual([p, state]);
      expect(cell?.text).toContain(`${hybrid} of ${hosts.length} hosts`);
    }
  });
});
