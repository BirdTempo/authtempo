import { REMOTE_MCP_URL } from "@authtempo/cli";
import { pageUrl } from "./check-frontmatter.ts";
import { SITE_ORIGIN } from "./lib/agent.ts";
import {
  AGENTS_GUIDE,
  groupFile,
  OPTIONAL_GROUPS,
  PROMPTS_SECTION,
  SITE_ORDER,
  SITE_SECTION,
  TOP_LEVEL_SECTION,
} from "./lib/agent-files.ts";
import type { Page } from "./lib/markdown.ts";
import { promptItems } from "./lib/prompt-files.ts";
import { type CheckReport, requireCounts } from "./lib/report.ts";

const ITEM = /^- \[([^\]]+)\]\((\S+)\): (\S.*)$/;
/** The URL of a prompt file, such as https://authtempo.com/prompts/passkeys.txt, and its id. */
const PROMPT_LINK = new RegExp(
  `^${SITE_ORIGIN.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&")}/prompts/([a-z0-9-]+)\\.txt$`,
);
// The twin of a docs page is under docs/; the twin of a root page is anywhere else, `/` is index.md.
const TWIN = new RegExp(
  `^${SITE_ORIGIN.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&")}/((?:[a-z0-9-]+/)*)index\\.md$`,
);

/** A root page of the site, not a page of the docs tree. */
function isRoot(path: string): boolean {
  return !path.startsWith("/docs/");
}

/** The URL path of the page of a twin URL, or null when the URL is no twin. */
function pathOfTwin(url: string): string | null {
  const m = TWIN.exec(url);
  return m ? `/${m[1]}` : null;
}

/**
 * The H2 that llms.txt must give a page. The agents guide is under Tools, and
 * a page of an optional group under Optional. A top-level page is under
 * Overview, and each other page under its sidebar group. Null when the
 * sidebar gives the page no group.
 */
function headingOf(path: string, groups: Readonly<Record<string, string>>): string | null {
  if (path === AGENTS_GUIDE) return "Tools";
  const group = groups[path];
  if (group === undefined) return null;
  if (OPTIONAL_GROUPS.includes(group)) return "Optional";
  return group === "" ? TOP_LEVEL_SECTION : group;
}

/**
 * llms.txt keeps the llmstxt.org form, and lists every page of the content
 * tree once by its .md twin, which the build wrote. Each page is under its
 * H2, and the H2s keep the sidebar order. llms-full.txt holds the same pages
 * in the same order. `files` are the paths of dist. `order` and `groups` are
 * the sidebar order and the sidebar group of each URL path. `rootPaths` are
 * the URL paths of the root pages of the build: each is listed once under
 * Site by its twin, in SITE_ORDER (Task 4 of the site update). `prompts` are
 * the lines of the prompt files that the builder gives (`promptItems()`): each
 * stands once under Prompts, byte for byte, in their order.
 */
export function checkLlms(
  files: ReadonlySet<string>,
  llmsText: string,
  fullText: string,
  pages: readonly Page[],
  order: readonly string[],
  groups: Readonly<Record<string, string>>,
  rootPaths: readonly string[],
  groupTexts?: ReadonlyMap<string, string>,
  prompts: readonly string[] = promptItems(),
): CheckReport {
  const r: CheckReport = {
    name: "check-llms",
    counts: { pages: pages.length, site: rootPaths.length, links: 0, twins: 0, groups: 0 },
    failures: [],
    exempt: [],
  };
  const lines = llmsText.split("\n");
  if (lines[0] !== "# authtempo") r.failures.push("llms.txt does not start with # authtempo");
  for (const line of lines.slice(1))
    if (/^# /.test(line)) r.failures.push(`llms.txt holds a second H1: ${line}`);

  const listed: string[] = [];
  const promptLines: { id: string; line: string; section: string }[] = [];
  const sections = new Map<string, string[]>();
  let section = "";
  let mcp: string | null = null;
  // The group files under Tools (Task 1 of the agent quickstarts): file name -> the notes of its line.
  const groupLines = new Map<string, string>();
  for (const line of lines) {
    if (line.startsWith("## ")) section = line.slice(3);
    if (!line.startsWith("- ")) continue;
    const m = ITEM.exec(line);
    if (!m) {
      r.failures.push(`llms.txt: an item must have the form - [name](url): notes: ${line}`);
      continue;
    }
    const url = m[2] ?? "";
    r.counts.links = (r.counts.links ?? 0) + 1;
    if (url === REMOTE_MCP_URL) {
      mcp = section;
      r.exempt?.push(`${url}: the remote MCP server is a planned address, not a file of the build`);
      continue;
    }
    // A prompt file (Task 2 of the agent quickstarts) is under ## Prompts only.
    const prompt = PROMPT_LINK.exec(url)?.[1];
    if (prompt !== undefined) {
      promptLines.push({ id: prompt, line, section });
      if (!files.has(url.slice(SITE_ORIGIN.length + 1)))
        r.failures.push(`a link names no file: ${url}`);
      if (section !== PROMPTS_SECTION)
        r.failures.push(`${url} is under ## ${section}, not ## ${PROMPTS_SECTION}`);
      continue;
    }
    const path = pathOfTwin(url);
    if (path === null) {
      // A file of the build that is not a page, such as the OpenAPI document (plan 11g), is a tool.
      const file = url.startsWith(`${SITE_ORIGIN}/`) ? url.slice(SITE_ORIGIN.length + 1) : null;
      if (file === null || !files.has(file)) r.failures.push(`a link names no file: ${url}`);
      else if (section !== "Tools") r.failures.push(`${url} is under ## ${section}, not ## Tools`);
      else if (/^llms-[a-z0-9-]+\.txt$/.test(file)) groupLines.set(file, m[3] ?? "");
      continue;
    }
    // The item lists its page even when the twin is missing, so one fault gives one failure.
    listed.push(path);
    const want = isRoot(path) ? SITE_SECTION : headingOf(path, groups);
    if (want === null) r.failures.push(`${path} has no group in the sidebar`);
    else if (want !== section) r.failures.push(`${path} is under ## ${section}, not ## ${want}`);
    if (files.has(url.slice(SITE_ORIGIN.length + 1))) r.counts.twins = (r.counts.twins ?? 0) + 1;
    else r.failures.push(`a link names no file: ${url}`);
    sections.set(section, [...(sections.get(section) ?? []), path]);
  }
  if (mcp === null) r.failures.push("llms.txt has no MCP server item");
  else if (mcp !== "Tools") r.failures.push(`the MCP server item is under ## ${mcp}, not ## Tools`);

  // The H2s: Tools, Prompts, Site, then each group in the sidebar order, then Optional.
  const h2s = lines.filter((l) => l.startsWith("## ")).map((l) => l.slice(3));
  const expected = ["Tools"];
  if (prompts.length > 0) expected.push(PROMPTS_SECTION);
  if (rootPaths.length > 0) expected.push(SITE_SECTION);
  for (const path of order) {
    const h = headingOf(path, groups);
    if (h !== null && h !== "Tools" && h !== "Optional" && !expected.includes(h)) expected.push(h);
  }
  if (order.some((path) => headingOf(path, groups) === "Optional")) expected.push("Optional");
  if (h2s.join() !== expected.join())
    r.failures.push(
      `llms.txt: the H2 order is ${h2s.join(", ")}; the sidebar gives ${expected.join(", ")}`,
    );

  checkGroupFiles(r, groupLines, groupTexts, rootPaths.length > 0, order, groups, files, sections);

  // Both directions: each page of the tree once, and no twin of a page the tree lacks.
  const once = (path: string) => {
    const n = listed.filter((x) => x === path).length;
    if (n === 0) r.failures.push(`${path} is not listed`);
    else if (n > 1) r.failures.push(`${path} is listed ${n} times`);
  };
  const tree = pages.map((p) => pageUrl(p.path));
  for (const path of tree) once(path);
  for (const path of new Set(listed.filter((p) => !isRoot(p))))
    if (!tree.includes(path)) r.failures.push(`${path} is listed, but the content tree lacks it`);

  // The same for the root pages of the build, and SITE_ORDER holds each one and no other.
  for (const path of new Set(listed.filter(isRoot)))
    if (!rootPaths.includes(path))
      r.failures.push(`${path} is listed, but the build has no such root page`);
  for (const path of rootPaths) {
    if (!SITE_ORDER.includes(path))
      r.failures.push(`${path} is a root page, but SITE_ORDER lacks it`);
    once(path);
  }
  for (const path of SITE_ORDER)
    if (!rootPaths.includes(path))
      r.failures.push(`SITE_ORDER names ${path}, which the build lacks`);

  // Inside each section, the pages keep the sidebar order, and the root pages keep SITE_ORDER.
  for (const [name, paths] of sections) {
    const site = name === SITE_SECTION;
    const want = (site ? SITE_ORDER : order).filter((p) => paths.includes(p));
    if (want.join() !== paths.join())
      r.failures.push(
        `llms.txt: the section ${name} does not keep ${site ? "SITE_ORDER" : "the sidebar order"}`,
      );
  }

  // The prompt lines against the lines of the builder, both ways: each once, byte for byte
  // (the title, the URL, and the notes), in the order of PROMPTS. Review M6 of Task 2.
  r.counts.prompts = promptLines.length;
  const ids: string[] = [];
  for (const want of prompts) {
    const id = PROMPT_LINK.exec(ITEM.exec(want)?.[2] ?? "")?.[1] ?? want;
    ids.push(id);
    const lines = promptLines.filter((l) => l.id === id);
    if (lines.length === 0) r.failures.push(`prompts/${id}.txt is not listed`);
    else if (lines.length > 1) r.failures.push(`prompts/${id}.txt is listed ${lines.length} times`);
    for (const l of lines.slice(0, 1))
      if (l.line !== want)
        r.failures.push(`prompts/${id}.txt: the line is not the line of the builder: ${l.line}`);
  }
  for (const id of new Set(promptLines.map((l) => l.id)))
    if (!ids.includes(id)) r.failures.push(`prompts/${id}.txt is listed, but PROMPTS lacks it`);
  const inSection = [
    ...new Set(promptLines.filter((l) => l.section === PROMPTS_SECTION).map((l) => l.id)),
  ].filter((id) => ids.includes(id));
  if (ids.filter((id) => inSection.includes(id)).join() !== inSection.join())
    r.failures.push(`llms.txt: the section ${PROMPTS_SECTION} does not keep the order of PROMPTS`);

  const full = fullText.split("\n");
  if (full.slice(0, 3).join("\n") !== lines.slice(0, 3).join("\n"))
    r.failures.push("llms-full.txt does not start with the H1 and the summary of llms.txt");
  const sources = [...fullText.matchAll(/^# .*\n\nSource: (\S+)$/gm)].map(
    (m) => pathOfTwin(m[1] ?? "") ?? m[1] ?? "",
  );
  // The first difference only: a full list of about one hundred pages hides it.
  const at = listed.findIndex((path, i) => sources[i] !== path);
  const first = at < 0 ? listed.length : at;
  if (first < Math.max(listed.length, sources.length))
    r.failures.push(
      `llms-full.txt holds the pages in another order than llms.txt: page ${first + 1} is ${listed[first] ?? "(none)"} in llms.txt and ${sources[first] ?? "(none)"} in llms-full.txt`,
    );
  return requireCounts(r, ["pages", "site", "links", "twins", "groups"]);
}

/**
 * Each H2 list but Tools has one group file, and llms.txt lists it under Tools
 * with the page count and the KB of the file (rounded up). `texts` holds the
 * group files of the build by name. A missing `texts` skips the size compare;
 * check.ts always gives it.
 */
function checkGroupFiles(
  r: CheckReport,
  lines: ReadonlyMap<string, string>,
  texts: ReadonlyMap<string, string> | undefined,
  hasSite: boolean,
  order: readonly string[],
  groups: Readonly<Record<string, string>>,
  files: ReadonlySet<string>,
  listedBy: ReadonlyMap<string, readonly string[]>,
): void {
  const headings: string[] = hasSite ? [SITE_SECTION] : [];
  for (const path of order) {
    const h = headingOf(path, groups);
    if (h !== null && h !== "Tools" && h !== "Optional" && !headings.includes(h)) headings.push(h);
  }
  if (order.some((path) => headingOf(path, groups) === "Optional")) headings.push("Optional");
  // An extra group file fails both ways: a line that no H2 list gives, and a file with no line.
  const expected = headings.map(groupFile);
  for (const file of lines.keys())
    if (!expected.includes(file))
      r.failures.push(`llms.txt lists ${file}, which no H2 list of the sidebar gives`);
  for (const file of files)
    if (/^llms-[a-z0-9-]+\.txt$/.test(file) && file !== "llms-full.txt" && !lines.has(file))
      if (!expected.includes(file)) r.failures.push(`${file} has no line in llms.txt`);
  for (const heading of headings) {
    const file = groupFile(heading);
    const notes = lines.get(file);
    if (notes === undefined) {
      r.failures.push(`llms.txt does not list ${file}`);
      continue;
    }
    r.counts.groups = (r.counts.groups ?? 0) + 1;
    const text = texts?.get(file);
    if (text === undefined) continue;
    // The Source list of the file is the list of its H2 in llms.txt, in order. The agents guide
    // is under Tools and sits in the file of its sidebar group, so it is left out of the compare.
    const got = [...text.matchAll(/^# .*\n\nSource: (\S+)$/gm)]
      .map((m) => pathOfTwin(m[1] ?? "") ?? m[1] ?? "")
      .filter((p) => p !== AGENTS_GUIDE);
    if (got.join() !== (listedBy.get(heading) ?? []).join())
      r.failures.push(`llms.txt: the pages of ${file} are not the pages of ## ${heading}`);
    const pagesIn = [...text.matchAll(/^# .*\n\nSource: \S+$/gm)].length;
    const kb = Math.ceil(Buffer.byteLength(text, "utf8") / 1024);
    if (notes !== `${pagesIn} pages, ${kb} KB.`)
      r.failures.push(
        `llms.txt: the line of ${file} says ${notes.replace(/\.$/, "")}; the file has ${pagesIn} pages, ${kb} KB`,
      );
  }
}
