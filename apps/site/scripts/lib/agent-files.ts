// The agent files that the site build writes from the agent index (plan 11e):
// the .md twin of each page, llms.txt, and llms-full.txt. The twins of the
// root pages come from their built pages (lib/site-twins.ts, Task 4 of the
// site update). The build script calls buildAgentFiles, and the tests and
// the checks import this file.
import { mkdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { REMOTE_MCP_URL } from "@authtempo/cli";
import type { AgentIndex, AgentPage } from "@authtempo/mcp/index-format";
import { twinHref } from "../../src/data/twins.ts";
import { SITE_ORIGIN } from "./agent.ts";
import { promptItems } from "./prompt-files.ts";
import type { SiteTwin } from "./site-twins.ts";

/**
 * The sidebar groups that go under "## Optional" of llms.txt, in this order.
 * The llmstxt.org format marks with "Optional" the pages that an agent can
 * skip. The concept pages and the version pages explain, and no task needs them.
 */
export const OPTIONAL_GROUPS: readonly string[] = ["Concepts", "Versions"];

/**
 * The H2 of the pages at the top level of the sidebar (Home and FAQ). The
 * sidebar gives them no group label, and llms.txt needs an H2 for each list.
 */
export const TOP_LEVEL_SECTION = "Overview";

/**
 * The root pages under "## Site" of llms.txt, in this order: the product
 * pages, the dated comparisons, then pricing, security, and the demo (Task 4
 * of the site update), and last the contact page (2026-12-18). A new root page throws in the build until it has a
 * place here. check-llms fails a root page that this list lacks, and a path
 * of this list that the build lacks.
 */
export const SITE_ORDER: readonly string[] = [
  "/",
  "/features/",
  "/agents/",
  "/post-quantum/",
  "/compare/",
  "/compare/clerk/",
  "/compare/agents/",
  "/compare/post-quantum/",
  "/pricing/",
  "/security/",
  "/demo/",
  "/contact/",
];

/**
 * The H2 of the root pages, right after "## Tools". The product pages are the
 * summary of the product, and the llmstxt.org form allows any H2 list. The
 * marketing pages stay out of the MCP index: its format holds docs pages with
 * a Diataxis type, and docs.search must answer from the docs.
 */
export const SITE_SECTION = "Site";

/**
 * The H2 of the prompt files, between "## Tools" and "## Site" (Task 2 of the
 * agent quickstarts, ruling Q7): an agent reads the top of the file first.
 * The MCP server rebuilds llms.txt from the index, which holds no prompt.
 */
export const PROMPTS_SECTION = "Prompts";

/**
 * The twins in SITE_ORDER. It throws on a twin whose path SITE_ORDER lacks,
 * so a new root page fails the build and never drops out of llms.txt in silence.
 */
export function inSiteOrder(site: readonly SiteTwin[]): SiteTwin[] {
  const lacking = site.filter((t) => !SITE_ORDER.includes(t.path)).map((t) => t.path);
  if (lacking.length > 0)
    throw new Error(`llms.txt: SITE_ORDER lacks the root page ${lacking.join(", ")}`);
  return [...site].sort((a, b) => SITE_ORDER.indexOf(a.path) - SITE_ORDER.indexOf(b.path));
}

/** The page that "## Tools" lists after the MCP server line. Task 17 of plan 11e writes it. */
export const AGENTS_GUIDE = "/docs/guides/agents/";

const H1 = "# authtempo";
const SUMMARY =
  "> An auth engine for TypeScript on Workers, Node, and Bun. The docs are under https://authtempo.com/docs/.";
const INTRO =
  "These docs are the source of every fact about authtempo. This file lists every page, and /llms-full.txt holds the text of every page. An agent can also read the docs through the MCP server: run `npx -y @authtempo/cli mcp --claude-code` or another target in your project.";

/** The file of dist that holds the .md twin of a page, such as docs/start/index.md. */
export function twinFile(path: string): string {
  return twinHref(path).slice(1);
}

/** The URL of the .md twin of a page. */
export function twinUrl(path: string): string {
  return `${SITE_ORIGIN}/${twinFile(path)}`;
}

/**
 * The sections of llms.txt in their order: the H2 and the pages of each.
 * The groups keep the sidebar order, and the optional groups come last.
 * It throws when an optional group has no page, so a renamed group fails
 * the build and does not move its pages in silence.
 */
export function llmsSections(
  index: AgentIndex,
  optional: readonly string[] = OPTIONAL_GROUPS,
): { heading: string; pages: AgentPage[] }[] {
  const groups = new Map<string, AgentPage[]>();
  for (const page of index.pages) {
    if (page.path === AGENTS_GUIDE) continue;
    const list = groups.get(page.group) ?? [];
    list.push(page);
    groups.set(page.group, list);
  }
  for (const g of optional)
    if (!groups.has(g)) throw new Error(`llms.txt: the optional group ${g} has no page`);
  const sections: { heading: string; pages: AgentPage[] }[] = [];
  for (const [group, pages] of groups)
    if (!optional.includes(group))
      sections.push({ heading: group === "" ? TOP_LEVEL_SECTION : group, pages });
  sections.push({ heading: "Optional", pages: optional.flatMap((g) => groups.get(g) ?? []) });
  return sections;
}

function item(name: string, url: string, notes: string): string {
  return `- [${name}](${url}): ${notes}`;
}

/**
 * The text of llms.txt, in the order of llmstxt.org: the H1, the summary, the
 * intro, and the H2 lists. The root pages are under Site, after Tools.
 */
export function llmsText(
  index: AgentIndex,
  site: readonly SiteTwin[],
  optional: readonly string[] = OPTIONAL_GROUPS,
): string {
  const out = [H1, "", SUMMARY, "", INTRO, "", "## Tools", ""];
  out.push(
    item(
      "MCP server",
      REMOTE_MCP_URL,
      "the remote docs server, with the docs tools only and no sign-in.",
    ),
  );
  // The guide is listed here, and not again under its group, so each page has one line.
  const guide = index.pages.find((p) => p.path === AGENTS_GUIDE);
  if (guide) out.push(item(guide.title, twinUrl(guide.path), guide.description));
  // The OpenAPI document of plan 11g is a file of the build, not a page, so it has no twin.
  out.push(
    item(
      "OpenAPI document",
      `${SITE_ORIGIN}/docs/reference/openapi.json`,
      "the OpenAPI 3.1 document of every route, for an API client or a code generator.",
    ),
  );
  // One file for each H2 list below, with its size, so an agent picks the file that it can fetch.
  for (const g of groupFiles(index, site, optional))
    out.push(
      item(`${g.heading} in one file`, `${SITE_ORIGIN}/${g.file}`, `${g.pages} pages, ${g.kb} KB.`),
    );
  // The prompts for a coding agent, right after Tools (Task 2 of the agent quickstarts, ruling Q7).
  const prompts = promptItems();
  if (prompts.length > 0) out.push("", `## ${PROMPTS_SECTION}`, "", ...prompts);
  if (site.length > 0) {
    out.push("", `## ${SITE_SECTION}`, "");
    for (const t of inSiteOrder(site)) out.push(item(t.title, twinUrl(t.path), t.description));
  }
  for (const s of llmsSections(index, optional)) {
    out.push("", `## ${s.heading}`, "");
    for (const p of s.pages) out.push(item(p.title, twinUrl(p.path), p.description));
  }
  return `${out.join("\n")}\n`;
}

/**
 * The text of llms-full.txt: the H1 and the summary of llms.txt, then the
 * markdown of each page in the order of llms.txt: the agents guide, the twins
 * of the root pages, and the docs pages. Each page starts with its one title
 * line and its Source line.
 */
export function llmsFullText(
  index: AgentIndex,
  site: readonly SiteTwin[],
  optional: readonly string[] = OPTIONAL_GROUPS,
): string {
  const guide = index.pages.filter((p) => p.path === AGENTS_GUIDE);
  const pages: readonly { path: string; title: string; markdown: string }[] = [
    ...guide,
    ...inSiteOrder(site),
    ...llmsSections(index, optional).flatMap((s) => s.pages),
  ];
  return pagesText(pages);
}

type TextPage = { path: string; title: string; markdown: string };

/** The H1 and the summary of llms.txt, then the markdown of each page. A group file has the same form. */
function pagesText(pages: readonly TextPage[]): string {
  const out = [H1, "", SUMMARY];
  for (const p of pages) {
    const title = `# ${p.title}\n`;
    // The agent markdown starts with the title line, so the page keeps one title line.
    if (!p.markdown.startsWith(title))
      throw new Error(`${p.path}: the agent markdown does not start with ${title.trim()}`);
    const rest = p.markdown.slice(title.length).replace(/^\n+/, "");
    out.push("", title.trim(), "", `Source: ${twinUrl(p.path)}`, "", rest.trimEnd());
  }
  return `${out.join("\n")}\n`;
}

/** The name of the group file of an H2 list: `llms-<slug>.txt`, with each run of other characters as one `-`. */
export function groupFile(heading: string): string {
  return `llms-${heading
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")}.txt`;
}

/** One group file: the H2 of its list, its name, its page count, its text, and its size in KB (rounded up). */
export interface GroupFile {
  heading: string;
  file: string;
  pages: number;
  text: string;
  kb: number;
}

/**
 * The group files, in the order of llms.txt: Site, then the sidebar groups,
 * then Optional. Tools has none: it lists files, not pages. The agents guide
 * is under Tools, so its text goes in the file of its own sidebar group, at
 * its place in the sidebar order. Each page is in one file.
 */
export function groupFiles(
  index: AgentIndex,
  site: readonly SiteTwin[],
  optional: readonly string[] = OPTIONAL_GROUPS,
): GroupFile[] {
  const lists: { heading: string; pages: TextPage[] }[] = [];
  if (site.length > 0) lists.push({ heading: SITE_SECTION, pages: inSiteOrder(site) });
  const sections = llmsSections(index, optional);
  const guide = index.pages.find((p) => p.path === AGENTS_GUIDE);
  if (guide) {
    const heading = optional.includes(guide.group)
      ? "Optional"
      : guide.group === ""
        ? TOP_LEVEL_SECTION
        : guide.group;
    const section = sections.find((s) => s.heading === heading);
    if (!section) throw new Error(`llms.txt: the agents guide is alone in the group ${heading}`);
    const rank = (p: AgentPage) => index.pages.indexOf(p);
    const at = section.pages.findIndex((p) => rank(p) > rank(guide));
    section.pages.splice(at < 0 ? section.pages.length : at, 0, guide);
  }
  lists.push(...sections);
  return lists.map((l) => {
    const text = pagesText(l.pages);
    return {
      heading: l.heading,
      file: groupFile(l.heading),
      pages: l.pages.length,
      text,
      kb: Math.ceil(Buffer.byteLength(text, "utf8") / 1024),
    };
  });
}

/**
 * Writes the .md twin of each docs page and of each root page, llms.txt, and
 * llms-full.txt into `dist` (a folder path with a trailing slash). It returns
 * the number of twins of both kinds.
 */
export function buildAgentFiles(
  index: AgentIndex,
  dist: string,
  site: readonly SiteTwin[],
  optional: readonly string[] = OPTIONAL_GROUPS,
): { twins: number } {
  const llms = llmsText(index, site, optional);
  const full = llmsFullText(index, site, optional);
  let twins = 0;
  for (const p of [...index.pages, ...site]) {
    const file = `${dist}${twinFile(p.path)}`;
    mkdirSync(resolve(file, ".."), { recursive: true });
    writeFileSync(file, p.markdown);
    twins += 1;
  }
  writeFileSync(`${dist}llms.txt`, llms);
  writeFileSync(`${dist}llms-full.txt`, full);
  for (const g of groupFiles(index, site, optional)) writeFileSync(`${dist}${g.file}`, g.text);
  return { twins };
}
