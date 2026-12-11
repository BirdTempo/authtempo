import { describe, expect, it } from "vitest";
import { checkMatrix, MATRIX_SPLIT_BYTES } from "../scripts/check-matrix.ts";
import { pageWeight } from "../scripts/check-weight.ts";
import { aheadOf, LOOKAHEAD_DAYS } from "../scripts/lib/fact-checks.ts";
import { distBytes, distPageOrEmpty } from "../scripts/lib/load.ts";
import { REPO } from "../scripts/lib/paths.ts";
import { trackedFiles } from "../scripts/lib/tracked.ts";
import {
  MATRIX_GROUPS,
  MATRIX_PAGE,
  MATRIX_PAGES,
  MATRIX_PROVIDERS,
  MATRIX_ROWS,
  MATRIX_SOURCES,
  type MatrixCell,
  type MatrixGroup,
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
const PQ = "/compare/post-quantum/";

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
function row(id = "pq-tokens", group: MatrixGroup = "post-quantum"): MatrixRow {
  const cells = Object.fromEntries(
    MATRIX_PROVIDERS.map((p): [MatrixProvider, MatrixCell] =>
      p === "descope"
        ? [p, { state: "yes", text: "Opt-in ML-DSA-44.", keys: ["K1"], read: READ }]
        : [p, { state: "no-evidence", text: "No public evidence.", keys: ["S1"], read: READ }],
    ),
  ) as Record<MatrixProvider, MatrixCell | null>;
  return {
    id,
    group,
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
    id: "outbound",
    group: "post-quantum",
    capability: "A TLS report for each outbound host",
    keys: ["S1"],
    read: READ,
    authtempo: {
      text: "authtempo check --outbound gives one line for each host.",
      holds: { file: "packages/cli/src/outbound.ts" },
      guide: "/docs/reference/cli/check/",
    },
  },
];

const MORE: OthersMoreRow[] = [
  {
    id: "hybrid-host",
    group: "post-quantum",
    topic: "A hosted host that chooses the hybrid group",
    others: "Most hosts chose it in our probe.",
    authtempo: "Your host chooses.",
    keys: ["K1", "P1"],
    read: READ,
  },
];

interface Input {
  rows: MatrixRow[];
  none: NoEvidenceRow[];
  more: OthersMoreRow[];
  sources: MatrixSource[];
}

/**
 * A built page as a matrix page renders it: one id for each fact of its
 * group, with its read day, and the sources that those facts name.
 */
function page({ rows, none, more, sources }: Input, group: MatrixGroup = "post-quantum"): string {
  const of = <T extends { group: MatrixGroup }>(xs: T[]) => xs.filter((x) => x.group === group);
  const cells = of(rows).flatMap((r) => [
    `<td id="mxa-${r.id}">${r.authtempo.text} <a href="${r.authtempo.guide}">Guide</a></td>`,
    ...MATRIX_PROVIDERS.map((p) => {
      const c = r.cells[p];
      return c === null
        ? `<td class="nc">${MATRIX_PAGE.notChecked}</td>`
        : `<td id="mx-${r.id}-${p}">${c.text} ${c.keys.map((k) => `<a href="#src-${k}">${k}</a>`).join(" ")} Read ${c.read}</td>`;
    }),
  ]);
  const noneRows = of(none).map(
    (n) =>
      `<tr id="mxn-${n.id}"><th>${n.capability}</th><td>${n.authtempo.text} <a href="${n.authtempo.guide}">Guide</a></td><td>Read ${n.read}</td></tr>`,
  );
  const moreRows = of(more).map(
    (m) => `<tr id="mxo-${m.id}"><th>${m.topic}</th><td>Read ${m.read}</td></tr>`,
  );
  const named = new Set([
    ...of(rows).flatMap((r) => Object.values(r.cells).flatMap((c) => c?.keys ?? [])),
    ...of(none).flatMap((n) => n.keys),
    ...of(more).flatMap((m) => m.keys),
  ]);
  const list = sources
    .filter((s) => named.has(s.key))
    .map((s) => `<li id="src-${s.key}">${s.url ?? s.text}, dated ${s.dated}, read ${s.read}</li>`);
  const note = named.has("P1") ? `<p>${MATRIX_PAGE.probeNote}</p>` : "";
  return `<main id="main"><table><tr>${cells.join("")}</tr></table><table>${noneRows.join("")}${moreRows.join("")}</table>${note}<ul>${list.join("")}</ul></main>`;
}

/** The fixture input with its one page, a list of tracked files that holds the probe, and the day. */
function input(change: Partial<Input> = {}, built?: string, bytes = 40_000) {
  const parts: Input = { rows: [row()], none: NONE, more: MORE, sources: SOURCES, ...change };
  return {
    ...parts,
    pages: [{ group: "post-quantum" as const, path: PQ, built: built ?? page(parts), bytes }],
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
      pages: 1,
      bytes: 40_000,
    });
  });

  // Case 1 and case 7 of the plan, and ruling S7: the real rows against the two built pages.
  it("fills each cell of the real rows, and holds the two built pages", () => {
    const r = checkMatrix({
      rows: MATRIX_ROWS,
      none: NO_EVIDENCE_ROWS,
      more: OTHERS_MORE_ROWS,
      sources: MATRIX_SOURCES,
      pages: MATRIX_GROUPS.map((group) => {
        const built = distPageOrEmpty(MATRIX_PAGES[group].path);
        return {
          group,
          path: MATRIX_PAGES[group].path,
          built,
          bytes: pageWeight(built, distBytes).bytes,
        };
      }),
      tracked: trackedFiles(REPO),
      today: TODAY,
    });
    expect(r.failures).toEqual([]);
    expect(MATRIX_PAGES).toEqual({
      "post-quantum": { path: "/compare/post-quantum/", entry: "compare-post-quantum" },
      agents: { path: "/compare/agents/", entry: "compare-agents" },
    });
    expect(MATRIX_ROWS.map((x) => [x.id, x.group])).toEqual([
      ["pq-tokens", "post-quantum"],
      ["pq-passkeys", "post-quantum"],
      ["pq-plan", "post-quantum"],
      ["pq-tls", "post-quantum"],
      ["ag-product", "agents"],
      ["ag-narrow", "agents"],
      ["ag-approval", "agents"],
      ["ag-mcp", "agents"],
      ["ag-audit", "agents"],
    ]);
    for (const x of MATRIX_ROWS)
      expect(Object.keys(x.cells).sort()).toEqual([...MATRIX_PROVIDERS].sort());
    expect(r.counts.rows).toBe(9);
    expect(r.counts.providers).toBe(17);
    expect(r.counts.pages).toBe(2);
    const nulls = MATRIX_ROWS.flatMap((x) => Object.values(x.cells)).filter((c) => c === null);
    expect(r.counts.not_checked).toBe(nulls.length);
    expect(r.counts.cells).toBe(9 * 17 - nulls.length);
    expect(NO_EVIDENCE_ROWS.map((x) => [x.id, x.group])).toEqual([
      ["budget", "agents"],
      ["canary", "agents"],
      ["receipts", "agents"],
      ["presence", "agents"],
      ["outbound", "post-quantum"],
    ]);
    expect(OTHERS_MORE_ROWS.map((x) => [x.id, x.group])).toEqual([
      ["hybrid-host", "post-quantum"],
      ["ciba", "agents"],
      ["mcp-ga", "agents"],
      ["vault", "agents"],
      ["xaa", "agents"],
    ]);
  });

  it("refuses a key that the sources lack", () => {
    const cell: MatrixCell = { state: "yes", text: "Yes.", keys: ["K99"], read: READ };
    expect(checkMatrix(input({ rows: [withCell("auth0", cell)] })).failures).toEqual([
      "mx-pq-tokens-auth0 names K99, which the sources lack",
    ]);
  });

  // Review M5: a source on the page that no fact names is a claim with no use.
  it("refuses a source that no fact names", () => {
    const spare: MatrixSource = { ...SOURCES[1], key: "S9" } as MatrixSource;
    const r = checkMatrix(input({ sources: [...SOURCES, spare] }));
    expect(r.failures).toEqual(["src-S9 is named by no fact"]);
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
      `${PQ} names a price: "$25"`,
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
      `${PQ} shows "Not checked" 7 times, for 8 cells`,
    ]);
  });

  it("holds each fact of the page, and no other id", () => {
    const good = page({ rows: [row()], none: NONE, more: MORE, sources: SOURCES });
    const lost = good.replace(' id="mx-pq-tokens-okta"', "");
    expect(checkMatrix(input({}, lost)).failures).toEqual([`${PQ} has no mx-pq-tokens-okta`]);
    const stale = good.replace("Read 2026-12-11</td>", "Read 2026-12-10</td>");
    expect(checkMatrix(input({}, stale)).failures).toEqual([
      `mx-pq-tokens-auth0: ${PQ} does not say Read 2026-12-11`,
    ]);
    const extra = good.replace("</table>", '<tr><td id="mx-pq-tokens-acme">x</td></tr></table>');
    expect(checkMatrix(input({}, extra)).failures).toEqual([
      `${PQ} has mx-pq-tokens-acme, and no fact of its group names it`,
    ]);
    const twice = good.replace("</ul>", '<li id="src-S1">again</li></ul>');
    expect(checkMatrix(input({}, twice)).failures).toEqual([`${PQ} has src-S1 2 times`]);
    const noGuide = good.replace('href="/docs/operations/key-rotation/"', 'href="/docs/"');
    expect(checkMatrix(input({}, noGuide)).failures).toEqual([
      "mxa-pq-tokens does not link its guide /docs/operations/key-rotation/",
    ]);
    const noNote = good.replace(MATRIX_PAGE.probeNote, "");
    expect(checkMatrix(input({}, noNote)).failures).toEqual([
      `${PQ} does not state "${MATRIX_PAGE.probeNote}"`,
    ]);
    const noMain = good.replace('<main id="main">', "<div>").replace("</main>", "</div>");
    expect(checkMatrix(input({}, noMain)).failures).toContain(
      `${PQ} has no <main id="main"> element`,
    );
  });

  // Ruling S7: each fact is on the page of its group, and on no other page.
  it("puts each fact on the page of its group", () => {
    const parts: Input = {
      rows: [row(), row("ag-product", "agents")],
      none: NONE,
      more: MORE,
      sources: SOURCES,
    };
    const pages = (pq: string, ag: string) => [
      { group: "post-quantum" as const, path: PQ, built: pq, bytes: 30_000 },
      { group: "agents" as const, path: "/compare/agents/", built: ag, bytes: 30_000 },
    ];
    const base = { ...parts, tracked: { files: new Set([PROBE_FILE]) }, today: TODAY };
    const pq = page(parts, "post-quantum");
    const ag = page(parts, "agents");
    expect(checkMatrix({ ...base, pages: pages(pq, ag) }).failures).toEqual([]);
    // The agent row on the post-quantum page, and not on its own page.
    expect(checkMatrix({ ...base, pages: pages(pq + ag, pq) }).failures).toContain(
      "/compare/agents/ has no mx-ag-product-auth0",
    );
    expect(checkMatrix({ ...base, pages: pages(pq + ag, pq) }).failures).toContain(
      `${PQ} has mx-ag-product-auth0, and no fact of its group names it`,
    );
    // A group with facts and no page fails.
    expect(checkMatrix({ ...base, pages: pages(pq, ag).slice(0, 1) }).failures).toEqual([
      "the group agents has facts and no page",
    ]);
  });

  // Ruling S7 and review I2: above the limit, the page splits. A fact is never trimmed to fit.
  it("fails a page above MATRIX_SPLIT_BYTES, with the instruction to split", () => {
    expect(MATRIX_SPLIT_BYTES).toBe(60_000);
    expect(checkMatrix(input({}, undefined, 60_000)).failures).toEqual([]);
    const r = checkMatrix(input({}, undefined, 60_001));
    expect(r.failures).toEqual([
      `${PQ} weighs 60001 bytes, above MATRIX_SPLIT_BYTES 60000: split the page (ruling Q5 of 2026-12-11), and never trim a fact to fit`,
    ]);
    expect(r.counts.bytes).toBe(60_001);
  });

  it("fails a list with no row, so it never reads nothing", () => {
    expect(checkMatrix(input({ rows: [] })).failures).toEqual(["read 0 rows", "read 0 providers"]);
  });
});

// Ruling S8: the weekly workflow runs the fact checks 30 days ahead, so it fails before the build does.
describe("the fact checks ahead", () => {
  it("fails a source read 151 days ago, 30 days before the build would", () => {
    expect(LOOKAHEAD_DAYS).toBe(30);
    expect(aheadOf(TODAY).toISOString().slice(0, 10)).toBe("2027-01-10");
    const read151 = { ...SOURCES[0], dated: "2026-07-01", read: "2026-07-13" } as MatrixSource;
    const sources = [read151, ...SOURCES.slice(1)];
    expect(checkMatrix(input({ sources })).failures).toEqual([]);
    expect(checkMatrix({ ...input({ sources }), today: aheadOf(TODAY) }).failures).toEqual([
      "src-K1 was read 181 days ago; the limit is 180",
    ]);
    const read150 = { ...read151, read: "2026-07-14" } as MatrixSource;
    expect(
      checkMatrix({ ...input({ sources: [read150, ...SOURCES.slice(1)] }), today: aheadOf(TODAY) })
        .failures,
    ).toEqual([]);
  });
});

// Final review I2 and M1: the authtempo cells keep the limits that the root pages state.
describe("the authtempo cells that carry a limit", () => {
  const cell = (id: string) => MATRIX_ROWS.find((r) => r.id === id)?.authtempo.text ?? "";
  const outbound = NO_EVIDENCE_ROWS.find((r) => r.id === "outbound")?.authtempo.text ?? "";

  it("limits the outbound report to the hosts that the check can name or that you give", () => {
    expect(outbound).toContain("each outbound host that it can name");
    expect(outbound).toContain("each host that you give with --outbound-host");
  });

  it("names the authenticator limit of the ML-DSA passkeys, as the page and the FAQ do", () => {
    expect(cell("pq-passkeys")).toContain(
      "A user also needs an authenticator that makes an ML-DSA-44 key",
    );
    expect(cell("pq-passkeys")).toContain("most authenticators make classical keys");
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
