import { SITE } from "../src/data/site.ts";
import { twinHref } from "../src/data/twins.ts";
import { type CheckReport, requireCounts } from "./lib/report.ts";
import { rootPathOf } from "./lib/site-twins.ts";

/** The value of an attribute in the source of one tag, or null. */
function attr(tag: string, name: string): string | null {
  const m = new RegExp(`\\s${name}="([^"]*)"`).exec(tag);
  return m ? (m[1] ?? "") : null;
}

/** The anchors of a page: each href with its visible text. */
function anchors(html: string): { href: string; text: string }[] {
  return [...html.matchAll(/<a\b([^>]*)>([\s\S]*?)<\/a>/g)].map((m) => ({
    href: attr(` ${m[1] ?? ""}`, "href") ?? "",
    text: (m[2] ?? "").replace(/<[^>]*>/g, "").trim(),
  }));
}

/**
 * Each page that has a Markdown copy (a twin) links it. The build writes the
 * twin of each docs page and of each root page. `pages` are the built HTML
 * files by their path in dist, and `files` are the files of dist. A page has a
 * duty when its twin is a file. The 404 page and the search pages have no
 * twin, so they have no duty, and a link of theirs to a file that is absent
 * fails like any other.
 *
 * Each page with a twin has one head link `rel="alternate" type="text/markdown"`
 * with the href of the twin. A docs page has one visible link "View as
 * Markdown". A root page has the footer links "Markdown" and `/llms.txt`.
 * Task 1 of the agent quickstarts. The site has no Worker script, so no code
 * reads an Accept header: the link in the page is the one way to find the copy.
 */
export function checkAgentLinks(input: {
  pages: ReadonlyMap<string, string>;
  files: ReadonlySet<string>;
}): CheckReport {
  const r: CheckReport = {
    name: "check-agent-links",
    counts: { pages: 0, alternates: 0, visible: 0, llms_links: 0 },
    failures: [],
  };
  const count = (key: string) => {
    r.counts[key] = (r.counts[key] ?? 0) + 1;
  };
  for (const [file, html] of input.pages) {
    if (file.startsWith("pagefind/")) continue;
    const path = rootPathOf(file);
    const twin = twinHref(path);
    const hasTwin = input.files.has(twin.slice(1));
    const heads = [...html.matchAll(/<link\b[^>]*>/g)]
      .map((m) => m[0])
      .filter((tag) => attr(tag, "rel") === "alternate" && attr(tag, "type") === "text/markdown");
    for (const tag of heads) {
      const href = attr(tag, "href") ?? "";
      if (!input.files.has(href.slice(1)))
        r.failures.push(`${path} links ${href}, which the build lacks`);
      else if (href !== twin)
        r.failures.push(`${path} links ${href}, but its Markdown copy is ${twin}`);
    }
    if (!hasTwin) continue;
    count("pages");
    if (heads.length === 0) {
      r.failures.push(`${path} has no link to its Markdown copy`);
      continue;
    }
    if (heads.length > 1) r.failures.push(`${path} has ${heads.length} links to its Markdown copy`);
    count("alternates");
    const links = anchors(html);
    if (path.startsWith("/docs/")) {
      if (links.some((a) => a.href === twin && a.text === SITE.viewMarkdown)) count("visible");
      else r.failures.push(`${path} has no visible link to its Markdown copy`);
      continue;
    }
    if (links.some((a) => a.href === twin && a.text === SITE.markdown)) count("visible");
    else r.failures.push(`${path} has no footer link to its Markdown copy`);
    if (links.some((a) => a.href === "/llms.txt")) count("llms_links");
    else r.failures.push(`${path} has no footer link to /llms.txt`);
  }
  return requireCounts(r, ["pages", "alternates", "visible", "llms_links"]);
}
