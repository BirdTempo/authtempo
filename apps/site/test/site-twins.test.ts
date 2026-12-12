import { existsSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { pageUrl } from "../scripts/check-frontmatter.ts";
import {
  AGENTS_GUIDE,
  PROMPTS_SECTION,
  SITE_ORDER,
  SITE_SECTION,
  twinFile,
} from "../scripts/lib/agent-files.ts";
import { cellText } from "../scripts/lib/html.ts";
import { docsPages, rootPages } from "../scripts/lib/load.ts";
import { DIST } from "../scripts/lib/paths.ts";
import { rootPathOf, siteTwin } from "../scripts/lib/site-twins.ts";

/** A built page with one description and one main, as the layouts of the site write it. */
function page(main: string, description = "The fixture page."): string {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="description" content="${description}"><title>T</title></head><body><header><a href="/">authtempo</a></header><main id="main">${main}</main><footer><a href="/pricing/">Pricing</a></footer></body></html>`;
}

describe("siteTwin", () => {
  it("starts with the h1 and the description, then the main as markdown", () => {
    const t = siteTwin(
      page(
        `<div class="hero"><h1 class="x">Auth that keeps its own time.</h1><div class="lede"><p>Give an agent a <a href="/docs/guides/agent-grants/#the-delegation-request">grant</a>.</p></div></div><section><h2 id="s">Start</h2><p>One <strong>Worker</strong> and <em>your</em> database.</p></section>`,
        "One Worker &amp; your database.",
      ),
      "/agents/",
    );
    expect(t).toEqual({
      path: "/agents/",
      title: "Auth that keeps its own time.",
      description: "One Worker & your database.",
      markdown: [
        "# Auth that keeps its own time.",
        "",
        "One Worker & your database.",
        "",
        "Give an agent a [grant](https://authtempo.com/docs/guides/agent-grants/#the-delegation-request).",
        "",
        "## Start",
        "",
        "One **Worker** and *your* database.",
        "",
      ].join("\n"),
    });
  });

  it("makes each site path absolute, and keeps another link as it is", () => {
    const t = siteTwin(
      page(
        `<h1>T</h1><p><a href="#start">Here</a>, <a href="/features/">features</a>, <a href="https://example.com/x">out</a>, <a href="mailto:security@authtempo.com">mail</a>.</p>`,
      ),
      "/security/",
    );
    expect(t.markdown).toContain(
      "[Here](https://authtempo.com/security/#start), [features](https://authtempo.com/features/), [out](https://example.com/x), [mail](mailto:security@authtempo.com).",
    );
  });

  // Fix round 1, Minor 2: a relative link resolves against the URL of the page.
  it("resolves a relative link against the page URL", () => {
    const t = siteTwin(
      page(
        `<h1>T</h1><p><a href="clerk/">Clerk</a>, <a href="../pricing/">pricing</a>, <a href="?q=1">query</a>.</p>`,
      ),
      "/compare/",
    );
    expect(t.markdown).toContain(
      "[Clerk](https://authtempo.com/compare/clerk/), [pricing](https://authtempo.com/pricing/), [query](https://authtempo.com/compare/?q=1).",
    );
  });

  // Fix round 1, Minor 1: the matrix page of lane t3 puts a source key and a read date in a <small>.
  it("keeps the text of a small element inside a table cell", () => {
    const t = siteTwin(
      page(
        '<h1>T</h1><table><thead><tr><th>Provider</th><th>Tokens</th></tr></thead><tbody><tr id="mx-pq-tokens-auth0"><th>Auth0</th><td>No public evidence <small><a href="#src-S1">S1</a> Read 2026-12-11</small></td></tr></tbody></table>',
      ),
      "/compare/post-quantum/",
    );
    expect(t.markdown).toContain(
      "| Auth0 | No public evidence [S1](https://authtempo.com/compare/post-quantum/#src-S1) Read 2026-12-11 |",
    );
    // A small element outside a paragraph is a line of text too, not a block.
    expect(
      siteTwin(page("<h1>T</h1><section><small>Read 2026-12-11</small></section>"), "/x/").markdown,
    ).toBe("# T\n\nThe fixture page.\n\nRead 2026-12-11\n");
  });

  // Fix round 1, Minor 3: the home description is the h1 and the lede, so a description line repeats the page.
  it("writes no description line when the h1 and the first paragraph already hold it", () => {
    const main =
      '<div class="hero"><h1>Auth that keeps its own time.</h1><p class="lede">One Worker.</p></div><p>More.</p>';
    expect(siteTwin(page(main, "Auth that keeps its own time. One Worker."), "/").markdown).toBe(
      "# Auth that keeps its own time.\n\nOne Worker.\n\nMore.\n",
    );
    expect(siteTwin(page(main, "One Worker."), "/").markdown).toBe(
      "# Auth that keeps its own time.\n\nOne Worker.\n\nMore.\n",
    );
    // A description with its own text stays, even when it shares words with the lede.
    expect(siteTwin(page(main, "One Worker, your database."), "/").markdown).toBe(
      "# Auth that keeps its own time.\n\nOne Worker, your database.\n\nOne Worker.\n\nMore.\n",
    );
  });

  it("drops svg, button, script, style, and each element with aria-hidden", () => {
    const t = siteTwin(
      page(
        `<section><div class="rail" aria-hidden="true"><span></span><p>Hidden rail.</p></div><span class="mark"><svg viewBox="0 0 24 24"><rect x="3" y="14" /><use href="/icons.svg#x"></use></svg></span><h1>T</h1><button type="button">Copy</button><script>if (a < b) document.body.append("x");</script><style>p { color: red; }</style><p>Kept.</p></section>`,
      ),
      "/",
    );
    expect(t.markdown).toBe("# T\n\nThe fixture page.\n\nKept.\n");
  });

  it("keeps lists, tables, description lists, code, and pre", () => {
    const t = siteTwin(
      page(
        [
          "<h1>T</h1>",
          "<h3>Three</h3><h4>Four</h4>",
          '<ul class="claims"><li>Owned, not rented.</li><li class="row"><a href="/docs/start/node/">Node</a><code><span class="word">authtempo</span> <span class="word">init</span></code></li></ul>',
          "<ol><li>First.</li><li>Second.</li></ol>",
          '<table><thead><tr><th>Feature</th><th>authtempo</th><th>Read</th></tr></thead><tbody><tr id="cmp-b5"><th scope="row">Magic link</th><td>A confirm page | no side effect.</td><td class="read">Read 2026-10-14<span class="source">https://example.com/a</span></td></tr></tbody></table>',
          '<dl><div class="cell"><dt>routes</dt><dd class="mono">231</dd></div><div><dt>vendors in the path</dt><dd>0</dd></div></dl>',
          '<pre class="code"><code>import { createAuth } from &quot;@authtempo/core&quot;;\n\n  createAuth({});\n</code></pre>',
        ].join(""),
      ),
      "/",
    );
    expect(t.markdown).toBe(
      [
        "# T",
        "",
        "The fixture page.",
        "",
        "### Three",
        "",
        "#### Four",
        "",
        "- Owned, not rented.",
        "- [Node](https://authtempo.com/docs/start/node/) `authtempo init`",
        "",
        "1. First.",
        "2. Second.",
        "",
        "| Feature | authtempo | Read |",
        "| --- | --- | --- |",
        "| Magic link | A confirm page \\| no side effect. | Read 2026-10-14 https://example.com/a |",
        "",
        "- **routes**: 231",
        "- **vendors in the path**: 0",
        "",
        "```",
        'import { createAuth } from "@authtempo/core";',
        "",
        "  createAuth({});",
        "```",
        "",
      ].join("\n"),
    );
  });

  // Case 3 of Task 4: an element with no rule fails the build, and never vanishes from the twin.
  it("throws on an element with no rule, with the page and the element", () => {
    expect(() => siteTwin(page("<h1>T</h1><canvas></canvas>"), "/agents/")).toThrow(
      "/agents/: the twin has no rule for the element <canvas>",
    );
    expect(() => siteTwin(page("<h1>T</h1><p>A <div>block</div> in a line.</p>"), "/x/")).toThrow(
      "/x/: the twin has no rule for the element <div> inside <p>",
    );
  });

  it("throws on a page without one main, one h1, or a description", () => {
    expect(() => siteTwin("<html><body><p>No main.</p></body></html>", "/x/")).toThrow(
      "/x/: the page has 0 main elements",
    );
    expect(() => siteTwin(page("<p>No title.</p>"), "/x/")).toThrow("/x/: the main has 0 h1");
    expect(() =>
      siteTwin("<html><head></head><body><main><h1>T</h1></main></body></html>", "/x/"),
    ).toThrow("/x/: the page has no description meta");
  });

  it("gives the URL path of a root file", () => {
    expect(rootPathOf("index.html")).toBe("/");
    expect(rootPathOf("compare/clerk/index.html")).toBe("/compare/clerk/");
    expect(rootPathOf("other.html")).toBe("/other.html");
  });
});

// The rows below read the build: `pnpm test` runs astro build and build-agent before Vitest.
const built = rootPages();

describe("the twins of the build", () => {
  // Case 1 of Task 4.
  it("writes one twin for each root page, in SITE_ORDER, equal to siteTwin of its page", () => {
    const paths = [...built.keys()].map(rootPathOf);
    expect([...paths].sort()).toEqual([...SITE_ORDER].sort());
    // Ruling S7 of 2026-12-12: the matrix is two pages, so the site has eleven root pages.
    expect(SITE_ORDER).toHaveLength(11);
    expect(twinFile("/")).toBe("index.md");
    for (const [file, html] of built) {
      const path = rootPathOf(file);
      const twin = readFileSync(`${DIST}${twinFile(path)}`, "utf8");
      const h1 = /<h1\b[^>]*>([\s\S]*?)<\/h1>/.exec(html)?.[1] ?? "";
      expect(twin.startsWith(`# ${cellText(h1)}\n\n`), path).toBe(true);
      // A twin cannot differ from its page: it is the markdown of the built main.
      expect(twin, path).toBe(siteTwin(html, path).markdown);
    }
  });

  // Case 2 of Task 4.
  it("keeps the text of each fact row of /compare/ and its read date", () => {
    const html = readFileSync(`${DIST}compare/index.html`, "utf8");
    const twin = readFileSync(`${DIST}compare/index.md`, "utf8");
    // The twin writes a link as [text](url) and a code span in backticks. Without them and
    // without any space, the text of a cell must stand in its row line as it stands on the page.
    const bare = (s: string) =>
      s
        .replace(/\[([^\]]*)\]\([^)]*\)/g, "$1")
        .replace(/[`\s]/g, "")
        .replace(/\\\|/g, "|");
    const rows = [...html.matchAll(/<tr id="(cmp-[^"]+)"[^>]*>([\s\S]*?)<\/tr>/g)];
    expect(rows.length).toBeGreaterThan(20);
    const lines = twin.split("\n");
    for (const [, id, row] of rows) {
      const cells = [...(row ?? "").matchAll(/<t[hd]\b[^>]*>([\s\S]*?)<\/t[hd]>/g)].map(
        (m) => m[1] ?? "",
      );
      const head = cellText(cells[0] ?? "");
      const line = lines.find((l) => l.startsWith(`| ${head} |`));
      expect(line, id).toBeDefined();
      for (const cell of cells) expect(bare(line ?? ""), id).toContain(bare(cellText(cell)));
      const read = /Read \d{4}-\d{2}-\d{2}/.exec(row ?? "")?.[0];
      expect(read, id).toBeDefined();
      expect(line, id).toContain(`${read} `);
    }
  });

  // Cases 5 and 6 of Task 4, on the files of the build.
  it("lists the site under Site, right after Tools, and keeps the full file in that order", () => {
    const llms = readFileSync(`${DIST}llms.txt`, "utf8");
    const h2s = llms.split("\n").filter((l) => l.startsWith("## "));
    // Task 2 of the agent quickstarts (ruling Q7): the prompt files stand between Tools and Site.
    expect(h2s.slice(0, 4)).toEqual([
      "## Tools",
      `## ${PROMPTS_SECTION}`,
      `## ${SITE_SECTION}`,
      "## Overview",
    ]);
    expect(h2s.at(-1)).toBe("## Optional");
    const site = llms.slice(llms.indexOf("## Site\n"), llms.indexOf("\n## Overview"));
    const urls = [...site.matchAll(/\]\((\S+)\): /g)].map((m) => m[1]);
    expect(urls).toEqual(SITE_ORDER.map((p) => `https://authtempo.com/${twinFile(p)}`));
    const full = readFileSync(`${DIST}llms-full.txt`, "utf8");
    const sources = [...full.matchAll(/^Source: (\S+)$/gm)].map((m) => m[1]);
    expect(sources.slice(0, 12)).toEqual(
      [AGENTS_GUIDE, ...SITE_ORDER].map((p) => `https://authtempo.com/${twinFile(p)}`),
    );
  });

  // Case 8 of Task 4: the MCP index of @authtempo/mcp holds the docs pages only.
  it("keeps the MCP index to the docs pages", () => {
    const index = JSON.parse(readFileSync(`${DIST}agent/index.json`, "utf8")) as {
      header: { pages: number };
      pages: { path: string }[];
    };
    const docs = docsPages();
    expect(index.header.pages).toBe(docs.length);
    expect(index.pages.map((p) => p.path).sort()).toEqual(docs.map((p) => pageUrl(p.path)).sort());
    expect(index.pages.filter((p) => !p.path.startsWith("/docs/"))).toEqual([]);
    // The twin of a docs page and the twin of a root page never share a file.
    const docTwins = new Set(index.pages.map((p) => twinFile(p.path)));
    expect(SITE_ORDER.filter((p) => docTwins.has(twinFile(p)))).toEqual([]);
    expect(SITE_ORDER.every((p) => existsSync(`${DIST}${twinFile(p)}`))).toBe(true);
  });
});
