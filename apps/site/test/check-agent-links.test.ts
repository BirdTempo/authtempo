import { existsSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { checkAgentLinks } from "../scripts/check-agent-links.ts";
import { DIST } from "../scripts/lib/paths.ts";
import { rootPathOf, siteTwin } from "../scripts/lib/site-twins.ts";
import { twinHref } from "../src/data/twins.ts";

const HEAD = (href: string) => `<link rel="alternate" type="text/markdown" href="${href}">`;
const FOOT = (href: string) =>
  `<footer><nav><a href="/llms.txt">llms.txt</a><a href="${href}">Markdown</a></nav></footer>`;
const VIEW = (href: string) => `<a href="${href}" data-pagefind-ignore>View as Markdown</a>`;

/** A built root page of a fixture: a head link and a footer. */
function root(path: string, head = HEAD(twinHref(path)), foot = FOOT(twinHref(path))): string {
  return `<html><head>${head}</head><body><main><h1>T</h1></main>${foot}</body></html>`;
}
/** A built docs page of a fixture: a head link and one visible link. */
function docs(path: string, head = HEAD(twinHref(path)), view = VIEW(twinHref(path))): string {
  return `<html><head>${head}</head><body><main>${view}<h1>T</h1></main></body></html>`;
}

const FILES = new Set(["index.md", "agents/index.md", "docs/start/index.md"]);
const PAGES = () =>
  new Map([
    ["index.html", root("/")],
    ["agents/index.html", root("/agents/")],
    ["docs/start/index.html", docs("/docs/start/")],
    ["404.html", "<html><head></head><body><main>Not found</main></body></html>"],
  ]);

describe("twinHref", () => {
  it("gives the path with index.md", () => {
    expect(twinHref("/")).toBe("/index.md");
    expect(twinHref("/docs/start/")).toBe("/docs/start/index.md");
  });
});

describe("checkAgentLinks", () => {
  it("passes on pages that link their twins", () => {
    const r = checkAgentLinks({ pages: PAGES(), files: FILES });
    expect(r.failures).toEqual([]);
    expect(r.name).toBe("check-agent-links");
    expect(r.counts).toEqual({ pages: 3, alternates: 3, visible: 3, llms_links: 2 });
  });

  // Case 4: a root page with a twin file and no head link.
  it("refuses a page with no link", () => {
    const pages = PAGES();
    pages.set("agents/index.html", root("/agents/", "", FOOT("/agents/index.md")));
    const r = checkAgentLinks({ pages, files: FILES });
    expect(r.failures).toEqual(["/agents/ has no link to its Markdown copy"]);
  });

  // Case 5: a head link to a file that the build lacks.
  it("refuses a link with no file", () => {
    const pages = PAGES();
    pages.set("x/index.html", root("/x/", HEAD("/x/index.md")));
    const r = checkAgentLinks({ pages, files: FILES });
    expect(r.failures).toEqual(["/x/ links /x/index.md, which the build lacks"]);
  });

  it("refuses a link to the twin of another page", () => {
    const pages = PAGES();
    pages.set("agents/index.html", root("/agents/", HEAD("/index.md")));
    const r = checkAgentLinks({ pages, files: FILES });
    expect(r.failures).toEqual([
      "/agents/ links /index.md, but its Markdown copy is /agents/index.md",
    ]);
  });

  it("refuses a docs page with no visible link", () => {
    const pages = PAGES();
    pages.set("docs/start/index.html", docs("/docs/start/", HEAD("/docs/start/index.md"), ""));
    const r = checkAgentLinks({ pages, files: FILES });
    expect(r.failures).toEqual(["/docs/start/ has no visible link to its Markdown copy"]);
  });

  it("refuses a root page whose footer lacks the Markdown link or llms.txt", () => {
    const pages = PAGES();
    pages.set("index.html", root("/", HEAD("/index.md"), "<footer></footer>"));
    const r = checkAgentLinks({ pages, files: FILES });
    expect(r.failures).toEqual([
      "/ has no footer link to its Markdown copy",
      "/ has no footer link to /llms.txt",
    ]);
  });

  it("gives the page with no twin file no duty, and no search page a duty", () => {
    const pages = PAGES();
    pages.set("pagefind/index.html", "<html></html>");
    const r = checkAgentLinks({ pages, files: FILES });
    expect(r.failures).toEqual([]);
    expect(r.counts.pages).toBe(3);
  });

  it("fails at zero pages", () => {
    const r = checkAgentLinks({ pages: new Map(), files: FILES });
    expect(r.failures).toContain("read 0 pages");
  });
});

// Cases 1, 2, 3, and 6 read the build. `pnpm test` builds first (package.json).
describe("the built site", () => {
  const read = (file: string) => readFileSync(`${DIST}${file}`, "utf8");
  const built = existsSync(`${DIST}index.html`);

  it("has a build to read", () => {
    expect(built).toBe(true);
  });

  // Case 1: each docs page has one head link and one visible link with the href of its twin.
  it("links each docs twin", () => {
    const home = read("docs/start/index.html");
    const href = "/docs/start/index.md";
    expect(home.match(/<link [^>]*type="text\/markdown"[^>]*>/g)).toHaveLength(1);
    expect(home).toMatch(new RegExp(`<link [^>]*href="${href}"`));
    expect(existsSync(`${DIST}${href.slice(1)}`)).toBe(true);
    expect(home).toMatch(new RegExp(`<a [^>]*href="${href}"[^>]*>\\s*View as Markdown\\s*</a>`));
  });

  // Case 2: a root page has the head link and the footer links, and still one script.
  it("links each root twin", () => {
    const page = read("agents/index.html");
    expect(page).toMatch(/<link [^>]*type="text\/markdown"[^>]*href="\/agents\/index\.md"/);
    const footer = page.slice(page.indexOf("<footer"));
    expect(footer).toMatch(/<a [^>]*href="\/agents\/index\.md"[^>]*>Markdown<\/a>/);
    expect(footer).toMatch(/<a [^>]*href="\/llms\.txt"[^>]*>llms\.txt<\/a>/);
    // The link has a clear accessible name out of context.
    expect(footer).toMatch(/<a [^>]*aria-label="View this page as Markdown"[^>]*>Markdown<\/a>/);
    // check-script holds the count of scripts, and the site run reads it.
  });

  // Case 3: the 404 page has no link.
  it("gives the 404 page no link", () => {
    expect(read("404.html")).not.toContain("text/markdown");
  });

  // Case 6: the footer is outside <main>, so the twin of a root page stays the same.
  it("keeps the twin of a root page", () => {
    const page = read("agents/index.html");
    const bare = page.replace(/<footer[\s\S]*<\/footer>/, "");
    expect(bare).not.toBe(page);
    expect(siteTwin(page, rootPathOf("agents/index.html")).markdown).toBe(
      siteTwin(bare, rootPathOf("agents/index.html")).markdown,
    );
    expect(read("agents/index.md")).toBe(siteTwin(bare, "/agents/").markdown);
  });

  it("passes the check on the build", async () => {
    const { distFiles, distPages } = await import("../scripts/lib/load.ts");
    const r = checkAgentLinks({ pages: distPages(), files: distFiles() });
    expect(r.failures).toEqual([]);
    expect(r.counts.alternates).toBe(r.counts.pages);
  });
});
