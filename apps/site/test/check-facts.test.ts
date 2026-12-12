import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { CLERK_PRODUCT, checkFacts, dayOf, type FactRow } from "../scripts/check-facts.ts";
import { checkSentences } from "../scripts/check-sentences.ts";
import { checkTerms } from "../scripts/check-terms.ts";
import {
  CLERK_PROSE_PATH,
  COMPARE_PROSE_PATH,
  clerkProsePage,
  compareProsePage,
} from "../scripts/lib/compare-prose.ts";
import { docsPages, sitePages } from "../scripts/lib/load.ts";
import { REPO } from "../scripts/lib/paths.ts";
import { prosePages } from "../scripts/lib/prose.ts";
import { trackedFiles } from "../scripts/lib/tracked.ts";
import {
  BETTER_AUTH_READ,
  BETTER_AUTH_VERSION,
  COMPARE_ROWS,
  type CompareRow,
  type HostedModel,
} from "../src/data/compare.ts";
import {
  CLERK_DOCS,
  CLERK_DOCS_BASE,
  CLERK_HEADINGS,
  CLERK_PAGE,
  CLERK_READ,
  CLERK_ROWS,
  CLERK_SIDES,
} from "../src/data/compare-clerk.ts";

/** The build day of every test (plan 11b Task 6). */
const TODAY = new Date("2026-10-14");

/** One row of each side, so the rule "each side has a row" holds. */
function rows(read = "2026-10-14"): CompareRow[] {
  return [
    {
      id: "b5",
      topic: "Magic link",
      authtempo: "The link opens a confirm page.",
      betterAuth: "Has a magic link.",
      side: "authtempo",
      source: "https://better-auth.com/docs/plugins/magic-link",
      read,
    },
    {
      id: "a4",
      topic: "PKCE",
      authtempo: "S256 on every code.",
      betterAuth: "S256 only.",
      side: "parity",
      source: "https://better-auth.com/docs/plugins/oauth-provider; docs/superpowers/plans/x.md",
      read: "2026-10-14",
    },
    {
      id: "a13",
      topic: "Device grant",
      authtempo: "No device grant.",
      betterAuth: "Has the device grant.",
      side: "better-auth",
      source: "npm better-auth@1.7.2, dist/plugins/device-authorization/index.mjs",
      read: "2026-10-14",
    },
  ];
}

function models(): HostedModel[] {
  return [
    {
      provider: "clerk",
      name: "Clerk",
      users: "The provider's database",
      signIn: "The provider's servers",
      importer: "authtempo import clerk",
      guide: "/docs/migrate/clerk/",
      source: "apps/site/src/content/docs/docs/migrate/clerk.mdx",
      read: "2026-10-14",
    },
  ];
}

/** One table row as compare.astro writes it: the id, the cells, and the read cell. */
function tr(id: string, read: string): string {
  return `<tr id="${id}" class="astro-x"><td>Topic</td><td>Cell</td><td>Read ${read}<span>src</span></td></tr>`;
}

/** A /compare/ page with one table row per id; each read date comes from the rows of the fixture. */
function page(
  ids: readonly string[] = ["cmp-b5", "cmp-a4", "cmp-a13", "host-clerk"],
  read: string = rows()[0]?.read ?? "",
): string {
  const day = (id: string) => (id === "cmp-b5" ? read : "2026-10-14");
  return `<main id="main"><table>${ids.map((id) => tr(id, day(id))).join("")}</table></main>`;
}

/** The default page with another read date on the row b5. */
const pageRead = (read: string) => page(undefined, read);

const FILES = new Set(["docs/migrate/clerk/index.html"]);
/** The tracked files of the repository that the fixture sources name. */
const TRACKED = new Set([
  "apps/site/src/content/docs/docs/migrate/clerk.mdx",
  "docs/superpowers/plans/x.md",
]);

function run(
  over: Partial<{
    rows: CompareRow[];
    models: HostedModel[];
    providers: string[];
    built: string;
    files: Set<string>;
    tracked: Set<string>;
  }> = {},
) {
  return checkFacts({
    rows: over.rows ?? rows(),
    models: over.models ?? models(),
    providers: over.providers ?? ["clerk"],
    built: over.built ?? page(),
    files: over.files ?? FILES,
    tracked: { files: over.tracked ?? TRACKED },
    today: TODAY,
  });
}

describe("checkFacts (plan 11b Task 6)", () => {
  // Task 0 of the site update exports dayOf for the matrix check of Task 3.
  it("gives the day number of a real calendar day, and null for a false day", () => {
    expect(dayOf("1970-01-02")).toBe(1);
    expect(dayOf("2026-12-11")).toBe(Date.UTC(2026, 11, 11) / 86_400_000);
    expect(dayOf("2026-02-30")).toBeNull();
    expect(dayOf("2026-12-1")).toBeNull();
  });

  it("passes rows read today", () => {
    const r = run();
    expect(r.failures).toEqual([]);
    expect(r.counts).toEqual({ rows: 3, models: 1, oldest_days: 0, tracked: 2 });
  });

  it("fails a row read 181 days ago", () => {
    const r = run({ rows: rows("2026-04-16"), built: pageRead("2026-04-16") });
    expect(r.failures).toEqual(["cmp-b5 was read 181 days ago; the limit is 180"]);
  });

  it("passes a row read 180 days ago", () => {
    const r = run({ rows: rows("2026-04-17"), built: pageRead("2026-04-17") });
    expect(r.failures).toEqual([]);
    expect(r.counts.oldest_days).toBe(180);
  });

  it("fails a row read tomorrow", () => {
    const r = run({ rows: rows("2026-10-15"), built: pageRead("2026-10-15") });
    expect(r.failures).toEqual(["cmp-b5 was read on 2026-10-15, after the build day 2026-10-14"]);
  });

  it("fails a read that is not a calendar date", () => {
    for (const read of ["2026-02-30", "2026-10-1", "14 October 2026"]) {
      const r = run({ rows: rows(read), built: pageRead(read) });
      expect(r.failures).toEqual([`cmp-b5 has the read date "${read}", not a YYYY-MM-DD day`]);
    }
  });

  it("fails a row whose read cell on the page is not its read date", () => {
    expect(run({ built: pageRead("2026-10-13") }).failures).toEqual([
      "cmp-b5: the page does not say Read 2026-10-14",
    ]);
  });

  it("fails a row with no source", () => {
    const blank = rows().map((x) => (x.id === "a4" ? { ...x, source: " " } : x));
    expect(run({ rows: blank }).failures).toEqual(["cmp-a4 names no source"]);
    const model = models().map((m) => ({ ...m, source: "" }));
    expect(run({ models: model }).failures).toEqual(["host-clerk names no source"]);
  });

  it("fails a source that is not public and not a tracked file (final review m4)", () => {
    const internal = rows().map((x) =>
      x.id === "b5" ? { ...x, source: "review-vs-better-auth.md, row b5" } : x,
    );
    expect(run({ rows: internal }).failures).toEqual([
      'cmp-b5 names "review-vs-better-auth.md, row b5", which is not public and not a tracked file',
    ]);
    // Each part counts: a public first part does not carry an untracked second part.
    expect(
      run({ tracked: new Set(["apps/site/src/content/docs/docs/migrate/clerk.mdx"]) }).failures,
    ).toEqual([
      'cmp-a4 names "docs/superpowers/plans/x.md", which is not public and not a tracked file',
    ]);
    const other = rows().map((x) =>
      x.id === "b5" ? { ...x, source: "https://better-auth.com.evil.example/docs/x" } : x,
    );
    expect(run({ rows: other }).failures).toHaveLength(1);
    // A docs page outside the sitemap list fails, as a typo of a real page (re-review R6).
    const typo = rows().map((x) =>
      x.id === "b5" ? { ...x, source: "https://better-auth.com/docs/plugins/magic-links" } : x,
    );
    expect(run({ rows: typo }).failures).toEqual([
      'cmp-b5 names "https://better-auth.com/docs/plugins/magic-links", which is not public and not a tracked file',
    ]);
    expect(run({ tracked: new Set() }).failures).toContain("read 0 tracked");
  });

  it("fails with the reason of git, and only once, outside a git checkout (re-review R1)", () => {
    // A folder of the OS temp area is no git checkout, as a copy made by git archive.
    const outside = trackedFiles(mkdtempSync(join(tmpdir(), "authtempo-no-git-")));
    expect("error" in outside && outside.error).toMatch(
      /^git ls-files failed: fatal: not a git repository/,
    );
    const r = checkFacts({
      rows: rows(),
      models: models(),
      providers: ["clerk"],
      built: page(),
      files: FILES,
      tracked: outside,
      today: TODAY,
    });
    expect(r.failures).toHaveLength(1);
    expect(r.failures[0]).toMatch(
      /^the sources are not checked: git ls-files failed: fatal: not a git repository/,
    );
    // In this checkout, git lists its files.
    const inside = trackedFiles(REPO);
    expect("files" in inside && inside.files.has("apps/site/scripts/check-facts.ts")).toBe(true);
  });

  it("fails a duplicate id", () => {
    const twice = [...rows(), { ...rows()[0], topic: "Again" } as CompareRow];
    expect(run({ rows: twice }).failures).toEqual(["cmp-b5 is the id of 2 rows"]);
  });

  it("fails an importer that PROVIDERS lacks", () => {
    const other = models().map((m) => ({ ...m, importer: "authtempo import okta" }));
    expect(run({ models: other }).failures).toEqual([
      'host-clerk names "authtempo import okta", and okta is not a member of PROVIDERS',
      "clerk is a member of PROVIDERS, and no hosted row names its importer",
    ]);
  });

  it("fails a member of PROVIDERS with no row", () => {
    expect(run({ providers: ["clerk", "workos"] }).failures).toEqual([
      "workos is a member of PROVIDERS, and no hosted row names its importer",
    ]);
  });

  it("fails a guide that the build lacks", () => {
    expect(run({ files: new Set() }).failures).toEqual([
      "host-clerk links /docs/migrate/clerk/, which is not a page of the build",
    ]);
  });

  it("fails a row that the page lacks", () => {
    const r = run({ built: page(["cmp-a4", "cmp-a13", "host-clerk"]) });
    expect(r.failures).toEqual(["the page has no cmp-b5"]);
  });

  it("fails a row id twice on the page, and an id that no row names", () => {
    const r = run({
      built: page(["cmp-b5", "cmp-b5", "cmp-a4", "cmp-a13", "host-clerk", "cmp-z9"]),
    });
    expect(r.failures).toEqual([
      "the page has cmp-b5 2 times",
      "the page has cmp-z9, and no row names it",
    ]);
  });

  it("fails a side with no row", () => {
    const two = rows().filter((x) => x.side !== "better-auth");
    const r = run({ rows: two, built: page(["cmp-b5", "cmp-a4", "host-clerk"]) });
    expect(r.failures).toEqual(['no row has the side "better-auth"']);
  });

  it.each([
    ["$25 a month", "$25"],
    ["$<span>25</span> a month", "$ 25"],
    ["&#36;25 a month", "$25"],
    ["€0.02 per user", "€0.02"],
    ["£25 a month", "£25"],
    ["¥300 a month", "¥300"],
    ["25,00 € a month", "25,00 €"],
    ["25 USD a month", "25 USD"],
    ["USD 25 a month", "USD 25"],
    ["25 dollars a month", "25 dollars"],
    ["25 US dollars a month", "25 US dollars"],
    ["9 euros a month", "9 euros"],
  ])("fails the price %s on the page", (cell, found) => {
    const built = page().replace("<td>Cell</td>", `<td>${cell}</td>`);
    expect(run({ built }).failures).toEqual([`the page names a price: "${found}"`]);
  });

  // A price at the end of a cell: the next cell must not join its last word.
  it.each([
    ["25 USD", "25 USD"],
    ["25 US dollars", "25 US dollars"],
    ["25 £", "25 £"],
    ["300 ¥", "300 ¥"],
  ])("fails the price %s as the whole cell", (cell, found) => {
    const built = page().replace("<td>Cell</td>", `<td>${cell}</td>`);
    expect(run({ built }).failures).toEqual([`the page names a price: "${found}"`]);
  });

  // A code needs a word boundary before it (Task 6 review, Info 2 and Low 1).
  it.each(["Pasteur 3", "Mjpy 5", "thusd 7"])(
    "passes %s, where a code ends a longer word",
    (cell) => {
      const built = page().replace("<td>Cell</td>", `<td>${cell}</td>`);
      expect(run({ built }).failures).toEqual([]);
    },
  );

  it("fails a page with no main element, where a price would hide", () => {
    const built = page().replace('<main id="main">', "<div>").replace("</main>", "</div>");
    expect(run({ built: built.replace("<td>Cell</td>", "<td>$25</td>") }).failures).toEqual([
      'the page has no <main id="main"> element',
    ]);
  });

  it("reads the build day as a UTC day, at any hour of that day", () => {
    const late = new Date("2026-10-14T23:59:00Z");
    const r = checkFacts({
      rows: rows("2026-04-17"),
      models: models(),
      providers: ["clerk"],
      built: pageRead("2026-04-17"),
      files: FILES,
      tracked: { files: TRACKED },
      today: late,
    });
    expect(r.failures).toEqual([]);
    expect(r.counts.oldest_days).toBe(180);
  });

  it("takes an npm source of the package, of its CLI, and of a scoped package", () => {
    const source = (text: string) =>
      run({ rows: rows().map((r) => (r.id === "a13" ? { ...r, source: text } : r)) }).failures;
    for (const text of [
      "npm better-auth@1.7.27, dist/context/create-context.mjs",
      "npm auth@1.7.27, dist/index.mjs",
      "npm @better-auth/core@1.7.27, dist/async_hooks/index.mjs",
    ])
      expect([text, source(text)]).toEqual([text, []]);
    // Another package, a path outside dist, and a version that is no version each fail.
    for (const text of [
      "npm left-pad@1.7.27, dist/index.mjs",
      "npm @other/core@1.7.27, dist/index.mjs",
      "npm auth@1.7.27, src/index.ts",
      "npm auth@latest, dist/index.mjs",
    ])
      expect([text, source(text)]).toEqual([
        text,
        [`cmp-a13 names "${text}", which is not public and not a tracked file`],
      ]);
  });

  it("holds each npm source and the page text to the version of the Better Auth read", () => {
    const stated = "<p>We read each Better Auth cell again at version 1.7.27 on 2026-11-25.</p>";
    const built = (text: string) => page().replace("<table>", `${text}<table>`);
    const at = (version: string, text = stated) =>
      checkFacts({
        rows: rows().map((r) =>
          r.id === "a13" ? { ...r, source: `npm better-auth@${version}, dist/index.mjs` } : r,
        ),
        models: models(),
        providers: ["clerk"],
        built: built(text),
        files: FILES,
        tracked: { files: TRACKED },
        today: TODAY,
        betterAuth: { version: "1.7.27", read: "2026-11-25" },
      }).failures;
    expect(at("1.7.27")).toEqual([]);
    // A source of the old package beside the new version.
    expect(at("1.7.2")).toEqual([
      'cmp-a13 names "npm better-auth@1.7.2, dist/index.mjs", and the Better Auth cells hold for version 1.7.27',
    ]);
    // A page that states another version, another day, or nothing.
    for (const text of [
      stated.replace("1.7.27", "1.7.2"),
      stated.replace("2026-11-25", "2026-10-14"),
      "",
    ])
      expect(at("1.7.27", text)).toEqual([
        'the page does not state "version 1.7.27 on 2026-11-25", the read of the Better Auth cells',
      ]);
  });

  it("holds the real rows to the version and the day of the data file", () => {
    expect([BETTER_AUTH_VERSION, BETTER_AUTH_READ]).toEqual(["1.7.27", "2026-11-25"]);
    const npm = COMPARE_ROWS.flatMap((r) => r.source.split("; ")).filter((p) =>
      p.startsWith("npm "),
    );
    expect(npm.length).toBeGreaterThan(0);
    for (const part of npm) expect(part).toContain(`@${BETTER_AUTH_VERSION}, dist/`);
    // The four cells that the read of 1.7.27 changed.
    const cell = (id: string) => COMPARE_ROWS.find((r) => r.id === id)?.betterAuth;
    expect(cell("d5")).toContain("13 frameworks");
    expect(cell("g7")).toContain("on by default");
    expect(cell("g10")).toContain("Betas of 1.8");
    expect(cell("g14")).toContain("node:async_hooks");
  });

  it("fails on zero rows", () => {
    const r = run({ rows: [], models: [], providers: [], built: '<main id="main"></main>' });
    expect(r.failures).toEqual([
      'no row has the side "authtempo"',
      'no row has the side "parity"',
      'no row has the side "better-auth"',
      "read 0 rows",
      "read 0 models",
    ]);
  });
});

describe("the prose of /compare/ (plan 11b Task 6)", () => {
  it("joins prosePages(), so check-terms and check-sentences read each cell", () => {
    expect(prosePages().map((p) => p.path)).toContain(COMPARE_PROSE_PATH);
  });

  it("fails a forbidden term and a long sentence in a cell", () => {
    const long = Array.from({ length: 26 }, () => "word").join(" ");
    const bad = rows().map((x) =>
      x.id === "b5" ? { ...x, authtempo: "A login link.", betterAuth: `${long}.` } : x,
    );
    // check-terms also reads the glossary, so each run holds the docs pages too.
    const ofCompare = (failures: string[]) =>
      failures.filter((f) => f.startsWith(COMPARE_PROSE_PATH));
    const p = compareProsePage(bad, models());
    expect(ofCompare(checkTerms([...docsPages(), p]).failures)).toEqual([
      `${COMPARE_PROSE_PATH}:28: "login" is forbidden; write "sign in"`,
    ]);
    expect(ofCompare(checkSentences([p]).failures)).toHaveLength(1);
    const good = compareProsePage(rows(), models());
    expect(checkTerms([...docsPages(), good]).failures).toEqual([]);
    expect(checkSentences([good]).failures).toEqual([]);
  });
});

describe("the sides of /compare/ (rulings 25 and 26 of the plan 11b lane)", () => {
  // The strict rule: parity only when authtempo has each part of the Better Auth cell.
  it("puts each review row on its ruled side", () => {
    const of = (side: string) =>
      COMPARE_ROWS.filter((r) => r.side === side)
        .map((r) => r.id)
        .sort();
    expect(of("authtempo")).toEqual(
      ["a26", "a27", "b5", "d11", "e7", "f16", "f18", "f4", "g14", "g3", "g6"].sort(),
    );
    expect(of("parity")).toEqual(
      [
        "a1",
        "a10",
        "a12",
        "a13",
        "a18",
        "a19",
        "a2",
        "a20",
        "a25",
        "a4",
        "a8",
        "a9",
        "b1",
        "b13",
        "b29",
        "b41",
        "b8",
        "d12",
        "e10",
        "f10",
        "f12",
        "f2",
        "f3",
        "f6",
        // The read of 2026-11-25: plans 12d to 12k and the CLI plans shipped each part of these rows.
        "a28",
        "a29",
        // POST /sessions/revoke-all ends every session of the user in one call.
        "a32",
        "b4",
        "b6",
        "b14",
        "b15",
        "b16",
        "b17",
        "b18",
        "b19",
        "b20",
        "b21",
        "b22",
        "b23",
        "b33",
        "b34",
        "d1",
        "d4",
        "d6",
        "f15",
        "g2",
        "g7",
      ].sort(),
    );
    expect(of("better-auth")).toHaveLength(16);
    // Ruling 27: an authtempo row with a lack by design names the lack and its reason.
    for (const id of ["f4", "f16", "g6"])
      expect({
        id,
        named: /, by design: /.test(COMPARE_ROWS.find((r) => r.id === id)?.authtempo ?? ""),
      }).toEqual({
        id,
        named: true,
      });
    // Plan 12e (ruling 55): a11, b9, and b10 keep the side, as core signs no PS256 and no ES512.
    // The read of 2026-11-25: a32 and b6 left this list. POST /sessions/revoke-all ends every
    // session of the user, and password.verifyBy gives the address check a code (plan 12i Task 20).
    for (const id of ["a11", "a31", "b10", "b28", "b3", "b31", "b9", "d5", "e1", "f11", "g8"])
      expect({ id, side: COMPARE_ROWS.find((r) => r.id === id)?.side }).toEqual({
        id,
        side: "better-auth",
      });
  });

  // Ruling 55 of plan 12e: each row that the plan made false moves with a fresh read, and cites the code of the plan.
  it("cites the OAuth token code on each row that plan 12e moved", () => {
    const plan = "packages/core/src/engine/oauth-token.ts";
    const ids = ["a1", "a10", "a11", "a12", "a13", "a19", "a2", "a20", "a25", "a4", "a8"];
    for (const id of [...ids, "b10", "b13", "b9"])
      expect({ id, cites: COMPARE_ROWS.find((r) => r.id === id)?.source.endsWith(plan) }).toEqual({
        id,
        cites: true,
      });
  });
});

// /compare/clerk/: the same check with the rows, the sides, and the public sources of another product.
describe("checkFacts for /compare/clerk/", () => {
  const LOCKOUT = `${CLERK_DOCS_BASE}guides/protect/user-lockout`;
  const TELEMETRY = `${CLERK_DOCS_BASE}guides/how-clerk-works/security/clerk-telemetry`;
  const STATED = "We read each Clerk cell on 2026-10-14";
  /** One row of each side of the page. */
  const clerkRows = (): FactRow[] => [
    {
      id: "users",
      side: "model",
      source: `${LOCKOUT}; docs/superpowers/plans/x.md`,
      read: "2026-10-14",
    },
    { id: "telemetry", side: "authtempo", source: TELEMETRY, read: "2026-10-14" },
    { id: "phone", side: "parity", source: LOCKOUT, read: "2026-10-14" },
    { id: "lockout", side: "clerk", source: LOCKOUT, read: "2026-10-14" },
  ];
  const IDS = ["clk-users", "clk-telemetry", "clk-phone", "clk-lockout"];
  const clerkPage = (ids: readonly string[] = IDS, stated = STATED) =>
    `<main id="main"><p>${stated}, in the Clerk docs.</p><table>${ids.map((id) => tr(id, "2026-10-14")).join("")}</table></main>`;
  const runClerk = (over: Partial<{ rows: FactRow[]; built: string; states: string[] }> = {}) =>
    checkFacts({
      rows: over.rows ?? clerkRows(),
      built: over.built ?? clerkPage(),
      files: FILES,
      tracked: { files: TRACKED },
      today: TODAY,
      product: CLERK_PRODUCT,
      states: over.states ?? [STATED],
    });

  it("passes a page with no table of models, and holds no count of models", () => {
    const r = runClerk();
    expect(r.failures).toEqual([]);
    expect(r.counts).toEqual({ rows: 4, models: 0, oldest_days: 0, tracked: 2 });
  });

  it("takes a docs page of CLERK_DOCS only, and no source of another product", () => {
    const withSource = (source: string) =>
      runClerk({ rows: clerkRows().map((x) => (x.id === "phone" ? { ...x, source } : x)) })
        .failures;
    for (const source of [
      // A path that the read did not fetch, as a typo of a real page.
      `${CLERK_DOCS_BASE}guides/protect/user-lockouts`,
      // Another host that starts with the name.
      "https://clerk.com.evil.example/docs/guides/protect/user-lockout",
      // The marketing site of Clerk is not the docs.
      "https://clerk.com/pricing",
      // A public source of /compare/ is not a public source of this page.
      "https://better-auth.com/docs/plugins/magic-link",
    ])
      expect([source, withSource(source)]).toEqual([
        source,
        [`clk-phone names "${source}", which is not public and not a tracked file`],
      ]);
    // A Clerk docs page is not a public source of /compare/.
    const cmp = rows().map((x) => (x.id === "b5" ? { ...x, source: LOCKOUT } : x));
    expect(run({ rows: cmp }).failures).toEqual([
      `cmp-b5 names "${LOCKOUT}", which is not public and not a tracked file`,
    ]);
  });

  it("fails a side with no row, and a side that the page does not show", () => {
    const three = clerkRows().filter((x) => x.side !== "model");
    expect(runClerk({ rows: three, built: clerkPage(IDS.slice(1)) }).failures).toEqual([
      'no row has the side "model"',
    ]);
    // A row with a side of /compare/ would be on no table of this page.
    const other = clerkRows().map((x) => (x.id === "phone" ? { ...x, side: "better-auth" } : x));
    expect(runClerk({ rows: other }).failures).toEqual([
      'no row has the side "parity"',
      'clk-phone has the side "better-auth", which the page does not show',
    ]);
  });

  it("reads the ids of its own prefix, and fails a model row on a page with no models", () => {
    expect(runClerk({ built: clerkPage(IDS.slice(1)) }).failures).toEqual([
      "the page has no clk-users",
    ]);
    expect(runClerk({ built: clerkPage([...IDS, "clk-z9", "host-clerk"]) }).failures).toEqual([
      "the page has clk-z9, and no row names it",
      "the page has host-clerk, and no row names it",
    ]);
  });

  it("fails a page that does not state the day of the read", () => {
    for (const stated of ["We read each Clerk cell on 2026-10-13", "We read each cell"])
      expect(runClerk({ built: clerkPage(IDS, stated) }).failures).toEqual([
        `the page does not state "${STATED}"`,
      ]);
  });

  it("fails an old row, a price, and zero rows as /compare/ does", () => {
    const old = clerkRows().map((x) => (x.id === "phone" ? { ...x, read: "2026-04-16" } : x));
    const built = clerkPage().replace(tr("clk-phone", "2026-10-14"), tr("clk-phone", "2026-04-16"));
    expect(runClerk({ rows: old, built }).failures).toEqual([
      "clk-phone was read 181 days ago; the limit is 180",
    ]);
    expect(
      runClerk({ built: clerkPage().replace("<td>Cell</td>", "<td>$25 a month</td>") }).failures,
    ).toEqual(['the page names a price: "$25"']);
    expect(runClerk({ rows: [], built: clerkPage([]) }).failures).toEqual([
      'no row has the side "model"',
      'no row has the side "authtempo"',
      'no row has the side "parity"',
      'no row has the side "clerk"',
      "read 0 rows",
    ]);
  });
});

describe("the rows of /compare/clerk/", () => {
  it("reads each row on the day of the read, and the entry states that day", () => {
    expect(CLERK_READ).toBe("2026-11-30");
    for (const r of CLERK_ROWS)
      expect({ id: r.id, read: r.read }).toEqual({ id: r.id, read: CLERK_READ });
    expect(CLERK_PAGE.stated).toBe(`We read each Clerk cell on ${CLERK_READ}`);
    const entry = sitePages().find((p) => p.path.endsWith("compare-clerk.md"))?.source ?? "";
    expect(entry).toContain(`${CLERK_PAGE.stated},`);
  });

  it("names a docs page of Clerk on each row, and each page of CLERK_DOCS on a row", () => {
    const named = new Set<string>();
    for (const r of CLERK_ROWS) {
      const docs = r.source.split("; ").filter((part) => part.startsWith(CLERK_DOCS_BASE));
      expect({ id: r.id, docs: docs.length > 0 }).toEqual({ id: r.id, docs: true });
      for (const part of docs) named.add(part.slice(CLERK_DOCS_BASE.length));
    }
    // A page that no row names is a page that the next read fetches for nothing.
    expect([...named].sort()).toEqual([...CLERK_DOCS].sort());
    expect(new Set(CLERK_DOCS).size).toBe(CLERK_DOCS.length);
  });

  it("puts each row on its side, with one heading a side", () => {
    const of = (side: string) => CLERK_ROWS.filter((r) => r.side === side).map((r) => r.id);
    expect(CLERK_SIDES).toEqual(["model", "authtempo", "parity", "clerk"]);
    expect(Object.keys(CLERK_HEADINGS)).toEqual([...CLERK_SIDES]);
    expect(of("model")).toEqual([
      "users",
      "sign-in",
      "maintenance",
      "server-calls",
      "export",
      "cookie",
      "magic-link",
      "events",
      "logs",
      "agents",
      "preview",
      // No telemetry is a choice of design, not a feature that Clerk lacks.
      "telemetry",
    ]);
    // The strict rule of /compare/: authtempo has each part of the Clerk cell, and more.
    // On both rows a page of Clerk states the limit.
    expect(of("authtempo")).toEqual(["passkeys", "grants"]);
    expect(of("parity")).toEqual([
      "email-codes",
      "phone",
      "username",
      "one-tap",
      "multi-session",
      "last-method",
      "session-lifetime",
      "fresh",
      "self-service",
      "enumeration",
      "oauth-clients",
      "introspection",
      "metadata",
      "oidc",
      "mcp",
      "api-tokens",
      "workers",
      "disclosure",
      "openapi",
    ]);
    // Each row where Clerk keeps a part, also when authtempo has a part that Clerk lacks.
    expect(of("clerk")).toEqual([
      "ui",
      "delivery",
      "social",
      "web3",
      "second-factor",
      "lockout",
      "breach",
      "sign-up",
      "organizations",
      "sso",
      "scim",
      "admin",
      "billing",
      "sdks",
      // The review of 2026-11-30 moved these four rows here. Clerk keeps a part on each one.
      "provider-tokens",
      "captcha",
      "pkce",
      "import",
    ]);
  });

  // A Clerk cell states what a docs page states. Only the row of the grants says that Clerk lacks a part.
  it("says that Clerk lacks a part on the row of the grants only", () => {
    const lacks = /\b(?:no|not|never|without|lacks?)\b/i;
    const denying = CLERK_ROWS.filter((r) => lacks.test(r.clerk)).map((r) => r.id);
    // cookie: the docs say that __session is not HttpOnly. captcha: the docs say "never challenges a sign-in".
    // api-tokens: "no expiry by default" is a quote of the docs. enumeration: "no answer" is the strict setting.
    // pkce: "no PKCE" is the request that the setting refuses.
    expect(denying).toEqual(["cookie", "grants", "enumeration", "api-tokens", "captcha", "pkce"]);
    expect(CLERK_ROWS.find((r) => r.id === "grants")?.clerk).toContain(
      "The docs say that Clerk does not yet",
    );
  });

  it("joins prosePages(), so check-terms and check-sentences read each cell", () => {
    expect(prosePages().map((p) => p.path)).toContain(CLERK_PROSE_PATH);
    const body = clerkProsePage().source.split("\n---\n")[1] ?? "";
    const paragraphs = body.split("\n\n").map((p) => p.trim());
    for (const r of CLERK_ROWS)
      for (const text of [r.topic, r.authtempo, r.clerk])
        expect({ text, found: paragraphs.includes(text) }).toEqual({ text, found: true });
    const long = Array.from({ length: 26 }, () => "word").join(" ");
    const bad = clerkProsePage([
      {
        ...(CLERK_ROWS[0] as (typeof CLERK_ROWS)[number]),
        authtempo: "A login link.",
        clerk: `${long}.`,
      },
    ]);
    const ofClerk = (failures: string[]) => failures.filter((f) => f.startsWith(CLERK_PROSE_PATH));
    expect(ofClerk(checkTerms([...docsPages(), bad]).failures)).toEqual([
      `${CLERK_PROSE_PATH}:12: "login" is forbidden; write "sign in"`,
    ]);
    expect(ofClerk(checkSentences([bad]).failures)).toHaveLength(1);
  });
});
