import { FACT_MAX_DAYS } from "../src/data/compare.ts";
import type { Crawler } from "../src/data/crawlers.ts";
import { dayOf } from "./check-facts.ts";
import { type CheckReport, requireCounts } from "./lib/report.ts";

const DAY_MS = 86_400_000;

/** One group of robots.txt (RFC 9309): its user-agent lines and its rules. */
interface Group {
  agents: string[];
  rules: { field: "allow" | "disallow"; value: string }[];
}

/** The groups and the Sitemap lines of a robots.txt text, and each line that is not a known field. */
function parseRobots(text: string): { groups: Group[]; sitemaps: string[]; bad: string[] } {
  const groups: Group[] = [];
  const sitemaps: string[] = [];
  const bad: string[] = [];
  let group: Group | null = null;
  let afterAgent = false;
  text.split("\n").forEach((raw, i) => {
    const line = (raw.split("#")[0] ?? "").trim();
    if (line === "") return;
    const m = /^([A-Za-z-]+)\s*:\s*(.*)$/.exec(line);
    const field = m?.[1]?.toLowerCase();
    const value = (m?.[2] ?? "").trim();
    if (field === "user-agent") {
      if (group === null || !afterAgent) {
        group = { agents: [], rules: [] };
        groups.push(group);
      }
      group.agents.push(value);
      afterAgent = true;
    } else if (field === "allow" || field === "disallow") {
      if (group === null)
        bad.push(`robots.txt line ${i + 1} has a rule before any User-agent line`);
      else group.rules.push({ field, value });
      afterAgent = false;
    } else if (field === "sitemap") sitemaps.push(value);
    else bad.push(`robots.txt line ${i + 1} is not a User-agent, Allow, Disallow, or Sitemap line`);
  });
  return { groups, sitemaps, bad };
}

/** Each `<loc>` of each element `tag` of a sitemap file. */
function locs(xml: string, tag: "sitemap" | "url"): string[] {
  return [...xml.matchAll(new RegExp(`<${tag}>\\s*<loc>([^<]*)</loc>`, "g"))].map((m) =>
    (m[1] ?? "").trim(),
  );
}

/** The URL of a built page: `index.html` is `/`, and `a/index.html` is `/a/`. */
function pageUrl(origin: string, path: string): string {
  return `${origin}/${path.replace(/(^|\/)index\.html$/, "$1")}`;
}

/**
 * robots.txt of the build against AI_CRAWLERS (site update Task 5). The group
 * of `*` allows each page. Each listed crawler has its own group with
 * `Allow: /`, and no group disallows a path. Each named group is a crawler of
 * the list, and each crawler has a https source, read at most FACT_MAX_DAYS
 * ago. The Sitemap line names a file of the build, and the sitemaps that it
 * lists name each page of the build (not 404.html), and no other URL.
 */
export function checkRobots(input: {
  robots: string | null;
  crawlers: readonly Crawler[];
  origin: string;
  files: ReadonlySet<string>;
  read: (file: string) => string | null;
  pages: readonly string[];
  today: Date;
}): CheckReport {
  const r: CheckReport = {
    name: "check-robots",
    counts: { crawlers: input.crawlers.length, groups: 0, sitemaps: 0, urls: 0 },
    failures: [],
  };
  const today = Math.floor(input.today.getTime() / DAY_MS);
  for (const c of input.crawlers) {
    if (!c.source.startsWith("https://"))
      r.failures.push(`${c.agent} has the source ${c.source}; a source is a https URL`);
    const day = dayOf(c.read);
    if (day === null) r.failures.push(`${c.agent} has the read day ${c.read}, which is not a day`);
    else if (day > today)
      r.failures.push(`${c.agent} has the read day ${c.read}, which is after today`);
    else if (today - day > FACT_MAX_DAYS)
      r.failures.push(`${c.agent} was read ${today - day} days ago; the limit is ${FACT_MAX_DAYS}`);
  }
  if (input.robots === null) {
    r.failures.push("dist/robots.txt is missing");
    return requireCounts(r, ["crawlers", "groups", "sitemaps", "urls"]);
  }
  const { groups, sitemaps, bad } = parseRobots(input.robots);
  r.failures.push(...bad);
  r.counts.groups = groups.length;
  const allowsAll = (g: Group) => g.rules.some((x) => x.field === "allow" && x.value === "/");
  const of = (agent: string) =>
    groups.filter((g) => g.agents.some((a) => a.toLowerCase() === agent.toLowerCase()));

  for (const g of groups)
    for (const x of g.rules)
      if (x.field === "disallow" && x.value !== "")
        r.failures.push(
          `the group of ${g.agents.join(", ")} has Disallow: ${x.value}; the site blocks no path`,
        );
  if (!of("*").some(allowsAll)) r.failures.push("robots.txt has no group for * with Allow: /");
  for (const c of input.crawlers) {
    const own = of(c.agent);
    if (own.length === 0) r.failures.push(`${c.agent} has no group`);
    else if (!own.some(allowsAll)) r.failures.push(`${c.agent} has a group with no Allow: /`);
  }
  const listed = new Set(input.crawlers.map((c) => c.agent.toLowerCase()));
  for (const g of groups)
    for (const a of g.agents)
      if (a !== "*" && !listed.has(a.toLowerCase()))
        r.failures.push(`${a} has a group but no source in AI_CRAWLERS`);

  // The Sitemap line, the files that it lists, and the URLs that they list.
  if (sitemaps.length === 0) r.failures.push("robots.txt has no Sitemap line");
  const urls = new Set<string>();
  const readSitemap = (url: string, from: string): string | null => {
    const file = url.startsWith(`${input.origin}/`) ? url.slice(input.origin.length + 1) : null;
    if (file === null || !input.files.has(file)) {
      r.failures.push(`${from} names ${url}, which is not a file of the build`);
      return null;
    }
    r.counts.sitemaps = (r.counts.sitemaps ?? 0) + 1;
    return input.read(file) ?? "";
  };
  for (const url of sitemaps) {
    const xml = readSitemap(url, "the Sitemap line");
    if (xml === null) continue;
    for (const u of locs(xml, "url")) urls.add(u);
    for (const child of locs(xml, "sitemap")) {
      const inner = readSitemap(child, url);
      if (inner !== null) for (const u of locs(inner, "url")) urls.add(u);
    }
  }
  r.counts.urls = urls.size;
  const built = new Set(
    input.pages
      .filter((p) => p.endsWith(".html") && p !== "404.html" && !p.startsWith("pagefind/"))
      .map((p) => pageUrl(input.origin, p)),
  );
  for (const u of urls)
    if (!built.has(u)) r.failures.push(`${u} is in a sitemap but names no page of the build`);
  if (urls.size > 0)
    for (const u of built) if (!urls.has(u)) r.failures.push(`${u} is in no sitemap`);
  return requireCounts(r, ["crawlers", "groups", "sitemaps", "urls"]);
}
