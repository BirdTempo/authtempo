import { existsSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { checkSentences } from "../scripts/check-sentences.ts";
import { CLAIM_ENTRIES, checkSitePages, MINIMUM_ENTRIES } from "../scripts/check-site-pages.ts";
import { checkTerms } from "../scripts/check-terms.ts";
import { walk } from "../scripts/lib/files.ts";
import { rootPages, sitePages } from "../scripts/lib/load.ts";
import { DIST, SITE } from "../scripts/lib/paths.ts";
import { prosePages } from "../scripts/lib/prose.ts";

const FIXTURES = `${SITE}test/fixtures/site/pages/`;

/** The entries of a fixture tree, read as the real collection is read. */
const entries = (tree: string) => sitePages(`${FIXTURES}${tree}/site/`);

/**
 * The root pages of a fixture tree, read as the real build is read. The folder
 * is html/, not dist/, because the root .gitignore ignores each dist folder.
 */
function built(tree: string): Map<string, string> {
  const dist = `${FIXTURES}${tree}/html/`;
  return rootPages(
    new Map(
      walk(dist, (p) => p.endsWith(".html")).map((p) => [
        p.slice(dist.length),
        readFileSync(p, "utf8"),
      ]),
    ),
  );
}

/** The valid tree with one built page changed. */
function withPage(file: string, change: (html: string) => string): Map<string, string> {
  const pages = built("valid");
  pages.set(file, change(pages.get(file) ?? ""));
  return pages;
}

/** The valid tree's one entry with one frontmatter line changed. */
function withEntry(from: string, to: string) {
  return entries("valid").map((e) => ({ ...e, source: e.source.replace(from, to) }));
}

const HOME_EXEMPT =
  "/ (index.html): the home keeps the page of plan 11b1, built from HOME (ruling 5 of the plan 11b lane); homeProsePage() holds its prose";

describe("the site loaders", () => {
  it("reads each entry by the path site/<file>", () => {
    expect(entries("valid").map((e) => e.path)).toEqual(["site/features.md"]);
  });

  it("reads no entry when the collection folder does not exist", () => {
    expect(sitePages(`${FIXTURES}unlisted/site/`)).toEqual([]);
  });

  it("reads the root pages and not the docs, the search files, or the 404 page", () => {
    expect([...built("valid").keys()].sort()).toEqual(["features/index.html", "index.html"]);
  });
});

describe("checkSitePages", () => {
  it("passes a root page with its layout and its entry", () => {
    const r = checkSitePages(entries("valid"), built("valid"), 1);
    expect(r.failures).toEqual([]);
    expect(r.counts).toEqual({ pages: 2, entries: 1 });
    expect(r.exempt).toEqual([HOME_EXEMPT]);
  });

  it("fails a root page with no description", () => {
    const r = checkSitePages(
      entries("valid"),
      withPage("features/index.html", (h) => h.replace(/ *<meta name="description"[^>]*>\n/, "")),
      1,
    );
    expect(r.failures).toEqual(["features/index.html has no description meta with a content"]);
  });

  it("fails a root page with an empty description", () => {
    const r = checkSitePages(
      entries("valid"),
      withPage("index.html", (h) =>
        h.replace('content="Authentication that your app owns."', 'content=""'),
      ),
      1,
    );
    expect(r.failures).toEqual(["index.html has no description meta with a content"]);
  });

  it("fails a root page with a description of only spaces", () => {
    const r = checkSitePages(
      entries("valid"),
      withPage("index.html", (h) =>
        h.replace('content="Authentication that your app owns."', 'content="   "'),
      ),
      1,
    );
    expect(r.failures).toEqual(["index.html has no description meta with a content"]);
  });

  it("reads an h1 with an entity and a tag as its text", () => {
    const r = checkSitePages(
      withEntry("title: Features", "title: Free & owned"),
      withPage("features/index.html", (h) =>
        h.replace(
          /<h1[^>]*>Features<\/h1>/,
          '<h1 class="at-enter">Free &amp;\n  <em>owned</em></h1>',
        ),
      ),
      1,
    );
    expect(r.failures).toEqual([]);
  });

  it("fails a root page with no title, no viewport meta, or no layout", () => {
    const r = checkSitePages(
      entries("valid"),
      withPage("index.html", (h) =>
        h
          .replace(/ *<title>[^<]*<\/title>\n/, "")
          .replace(/ *<meta name="viewport"[^>]*>\n/, "")
          .replace('class="site-header astro-fixture"', 'class="header"'),
      ),
      1,
    );
    expect(r.failures).toEqual([
      "index.html has no <title>",
      "index.html has no viewport meta",
      "index.html lacks the class site-header of the root layout",
    ]);
  });

  it("fails a root page with data-pagefind-body", () => {
    const r = checkSitePages(
      entries("valid"),
      withPage("index.html", (h) =>
        h.replace('<main id="main">', '<main id="main" data-pagefind-body>'),
      ),
      1,
    );
    expect(r.failures).toEqual(["index.html holds data-pagefind-body"]);
  });

  it("fails an entry whose page does not exist", () => {
    const r = checkSitePages(withEntry("page: /features/", "page: /home/"), built("valid"), 1);
    expect(r.failures).toEqual([
      "site/features.md names /home/, which is not a root page",
      "/features/ (features/index.html) has no entry in src/content/site/",
    ]);
  });

  it("fails an entry with no page", () => {
    const r = checkSitePages(withEntry("page: /features/\n", ""), built("valid"), 1);
    expect(r.failures).toEqual([
      "site/features.md names no page",
      "/features/ (features/index.html) has no entry in src/content/site/",
    ]);
  });

  it("fails an entry whose title is not the page's h1", () => {
    const r = checkSitePages(
      withEntry("title: Features", "title: All features"),
      built("valid"),
      1,
    );
    expect(r.failures).toEqual([
      'site/features.md: the h1 of /features/ is "Features", not the entry title "All features"',
    ]);
  });

  it("fails a root page with a second h1", () => {
    const r = checkSitePages(
      entries("valid"),
      withPage("features/index.html", (h) =>
        h.replace("</main>", "<h1>Security policy</h1></main>"),
      ),
      1,
    );
    expect(r.failures).toEqual(["features/index.html has 2 h1 elements; a root page has one"]);
  });

  it("fails a page with no h1 for its entry", () => {
    const r = checkSitePages(
      entries("valid"),
      withPage("features/index.html", (h) => h.replace(/<h1[^>]*>Features<\/h1>/, "")),
      1,
    );
    expect(r.failures).toEqual([
      'site/features.md: /features/ has no h1; the entry title is "Features"',
    ]);
  });

  it("fails two entries that name one page", () => {
    const [entry] = entries("valid");
    if (entry === undefined) throw new Error("the valid tree has no entry");
    const r = checkSitePages([entry, { ...entry, path: "site/copy.md" }], built("valid"), 1);
    expect(r.failures).toEqual([
      "site/copy.md names /features/, which site/features.md also names",
    ]);
  });

  it("fails a root page with no entry, and exempts the home", () => {
    const r = checkSitePages([], built("unlisted"), 0);
    expect(r.failures).toEqual([
      "/pricing/ (pricing/index.html) has no entry in src/content/site/",
    ]);
    expect(r.counts).toEqual({ pages: 2, entries: 0 });
    expect(r.exempt).toEqual([HOME_EXEMPT]);
  });

  it("passes 0 entries when the minimum is 0", () => {
    const r = checkSitePages(
      [],
      new Map([...built("valid")].filter(([p]) => p === "index.html")),
      0,
    );
    expect(r.failures).toEqual([]);
    expect(r.counts).toEqual({ pages: 1, entries: 0 });
  });

  it("fails fewer entries than the minimum", () => {
    const r = checkSitePages(entries("valid"), built("valid"), 2);
    expect(r.failures).toEqual(["entries=1 is below MINIMUM_ENTRIES=2; an entry is lost"]);
  });

  it("fails on zero root pages", () => {
    const r = checkSitePages([], new Map(), 0);
    expect(r.failures).toEqual(["read 0 pages"]);
  });

  // Case 8 of Task 0, and ruling S7 of 2026-12-12: the matrix is two entries.
  // contact.md of 2026-12-18 makes the tree hold eleven, and a lost one fails.
  it("holds the entry count of the real tree at eleven", () => {
    expect(MINIMUM_ENTRIES).toBe(11);
    const all = sitePages();
    expect(all.length).toBe(11);
    expect(checkSitePages(all, rootPages(), MINIMUM_ENTRIES).failures).toEqual([]);
    const lost = all.filter((e) => e.path !== "site/pricing.md");
    expect(checkSitePages(lost, rootPages(), MINIMUM_ENTRIES).failures).toEqual([
      "/pricing/ (pricing/index.html) has no entry in src/content/site/",
      "entries=10 is below MINIMUM_ENTRIES=11; an entry is lost",
    ]);
  });

  // Case 7 of Task 0: each section of a claim entry links a guide.
  describe("the sections of a claim entry", () => {
    const agentsPage = (sections: string) => ({
      path: "site/agents.md",
      source: `---\ntitle: Agents\ndescription: A line.\npage: /agents/\n---\n\nThe lede of the page.\n\n${sections}`,
    });
    const builtWithAgents = () => {
      const pages = built("valid");
      const features = pages.get("features/index.html") ?? "";
      pages.set("agents/index.html", features.replace(/(<h1[^>]*>)Features(<\/h1>)/, "$1Agents$2"));
      return pages;
    };

    it("names the two claim entries", () => {
      expect(CLAIM_ENTRIES).toEqual(["agents", "post-quantum"]);
    });

    it("fails a section with no /docs/ link, and names the section", () => {
      const r = checkSitePages(
        [...entries("valid"), agentsPage("## Core checks each tool call.\n\nNo link here.\n")],
        builtWithAgents(),
        1,
      );
      expect(r.failures).toEqual([
        'site/agents.md: the section "Core checks each tool call." links no /docs/ page',
      ]);
    });

    it("passes a section with a /docs/ link, and a lede with no link", () => {
      const r = checkSitePages(
        [
          ...entries("valid"),
          agentsPage(
            "## Core checks each tool call.\n\nRead [the use check](/docs/guides/agent-grants/#the-use-check).\n",
          ),
        ],
        builtWithAgents(),
        1,
      );
      expect(r.failures).toEqual([]);
    });

    it("does not read a link to a root page or another site as a guide link", () => {
      const r = checkSitePages(
        [
          ...entries("valid"),
          agentsPage(
            "## A.\n\nSee [features](/features/) and [x](https://example.com/docs/).\n\n## B.\n\nSee [g](/docs/guides/agent-grants/).\n",
          ),
        ],
        builtWithAgents(),
        1,
      );
      expect(r.failures).toEqual(['site/agents.md: the section "A." links no /docs/ page']);
    });

    it("does not hold an entry outside CLAIM_ENTRIES to the rule", () => {
      const linkless = entries("valid").map((e) => ({
        ...e,
        source: `${e.source}\n## No link\n\nText.\n`,
      }));
      expect(linkless[0]?.source).toContain("## No link");
      expect(checkSitePages(linkless, built("valid"), 1).failures).toEqual([]);
    });
  });

  it("reads the site collection in the term check", () => {
    const r = checkTerms(prosePages(`${FIXTURES}terms/site/`));
    expect(r.failures).toEqual(['site/terms.md:7: "Log in" is forbidden; write "sign in"']);
  });

  it("reads the site collection in the sentence check", () => {
    const r = checkSentences(prosePages(`${FIXTURES}terms/site/`));
    expect(r.failures).toEqual([
      'site/terms.md:9: 27 words in a sentence (at most 25): "This sentence is a fixture that holds more …"',
    ]);
  });
});

// Cases 1 and 2 of Task 0 of the site update. `pnpm test` runs `astro build`
// before vitest, so dist is newer than the change.
describe("the shells and the links of the agents and post-quantum pages", () => {
  const SHELLS: readonly [string, string][] = [
    ["agents/index.html", "An agent gets a budget, not a key."],
    ["post-quantum/index.html", "Know which connections are post-quantum."],
    ["compare/agents/index.html", "Agent capabilities, compared"],
    ["compare/post-quantum/index.html", "Post-quantum capabilities, compared"],
  ];
  const read = (file: string) =>
    existsSync(`${DIST}${file}`) ? readFileSync(`${DIST}${file}`, "utf8") : "";
  const links = (html: string, href: string) => html.includes(`href="${href}"`);

  it("serves each shell, and its h1 is the entry title", () => {
    for (const [file, title] of SHELLS) {
      const h1 = /<h1\b[^>]*>([\s\S]*?)<\/h1>/.exec(read(file))?.[1]?.trim() ?? null;
      expect({ file, h1 }).toEqual({ file, h1: title });
    }
  });

  it("links both pages from the home, /features/, and the footer of each root page", () => {
    for (const file of ["index.html", "features/index.html"]) {
      const main = /<main\b[\s\S]*?<\/main>/.exec(read(file))?.[0] ?? "";
      expect({ file, agents: links(main, "/agents/"), pq: links(main, "/post-quantum/") }).toEqual({
        file,
        agents: true,
        pq: true,
      });
    }
    const roots = rootPages();
    expect(roots.size).toBeGreaterThanOrEqual(10);
    for (const [file, html] of roots) {
      const footer = /<footer\b[\s\S]*?<\/footer>/.exec(html)?.[0] ?? "";
      expect({
        file,
        agents: links(footer, "/agents/"),
        pq: links(footer, "/post-quantum/"),
      }).toEqual({ file, agents: true, pq: true });
    }
  });
});
