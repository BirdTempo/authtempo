import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { checkRobots } from "../scripts/check-robots.ts";
import { factChecks } from "../scripts/lib/fact-checks.ts";
import { distFiles, distPages } from "../scripts/lib/load.ts";
import { DIST } from "../scripts/lib/paths.ts";
import { prosePages } from "../scripts/lib/prose.ts";
import { AI_CRAWLERS, type Crawler, ROBOTS_POLICY, robotsText } from "../src/data/crawlers.ts";
import { SITE } from "../src/data/site.ts";

const ORIGIN = "https://authtempo.com";
const TODAY = new Date("2026-12-11T12:00:00Z");
const CRAWLERS: readonly Crawler[] = [
  {
    agent: "GPTBot",
    operator: "OpenAI",
    source: "https://developers.openai.com/api/docs/bots",
    read: "2026-12-11",
  },
  {
    agent: "CCBot",
    operator: "Common Crawl",
    source: "https://commoncrawl.org/ccbot",
    read: "2026-12-11",
  },
];
const SITEMAPS = new Map([
  [
    "sitemap-index.xml",
    `<?xml version="1.0" encoding="UTF-8"?><sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><sitemap><loc>${ORIGIN}/sitemap-0.xml</loc></sitemap></sitemapindex>`,
  ],
  [
    "sitemap-0.xml",
    `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${ORIGIN}/</loc></url><url><loc>${ORIGIN}/docs/faq/</loc></url></urlset>`,
  ],
]);
const ROBOTS = robotsText(CRAWLERS, ORIGIN);
// The final URL of each read of 2026-12-11. The plan URLs of Perplexity and
// Google redirect here, and the Anthropic article URL gains its slug.
const ANTHROPIC =
  "https://support.claude.com/en/articles/8896518-does-anthropic-crawl-data-from-the-web-and-how-can-site-owners-block-the-crawler";
const PERPLEXITY = "https://docs.perplexity.ai/docs/resources/perplexity-crawlers";
const GOOGLE =
  "https://developers.google.com/crawling/docs/crawlers-fetchers/google-common-crawlers";
const DUCKDUCKGO = "https://duckduckgo.com/duckduckgo-help-pages/results/duckassistbot";

function input(robots: string | null, over: Partial<Parameters<typeof checkRobots>[0]> = {}) {
  return {
    robots,
    crawlers: CRAWLERS,
    origin: ORIGIN,
    files: new Set([...SITEMAPS.keys(), "index.html", "docs/faq/index.html"]),
    read: (file: string) => SITEMAPS.get(file) ?? null,
    pages: ["index.html", "docs/faq/index.html", "404.html", "pagefind/x.html"],
    today: TODAY,
    ...over,
  };
}

/** The text with each line that equals `line` removed. */
const without = (text: string, line: string) =>
  text
    .split("\n")
    .filter((l) => l !== line)
    .join("\n");

describe("robotsText", () => {
  it("allows each crawler, names each listed crawler with its source, and names the sitemap", () => {
    expect(ROBOTS).toBe(
      [
        ...ROBOTS_POLICY.map((line) => `# ${line}`),
        "User-agent: *",
        "Allow: /",
        "",
        "# GPTBot of OpenAI: https://developers.openai.com/api/docs/bots, read 2026-12-11",
        "User-agent: GPTBot",
        "Allow: /",
        "",
        "# CCBot of Common Crawl: https://commoncrawl.org/ccbot, read 2026-12-11",
        "User-agent: CCBot",
        "Allow: /",
        "",
        `Sitemap: ${ORIGIN}/sitemap-index.xml`,
        "",
      ].join("\n"),
    );
  });
});

describe("AI_CRAWLERS", () => {
  it("names the 16 crawlers that the plan lists, the training crawlers too (ruling Q3)", () => {
    expect(AI_CRAWLERS.map((c) => c.agent)).toEqual([
      "GPTBot",
      "OAI-SearchBot",
      "ChatGPT-User",
      "ClaudeBot",
      "Claude-User",
      "Claude-SearchBot",
      "PerplexityBot",
      "Perplexity-User",
      "Google-Extended",
      "Applebot",
      "Applebot-Extended",
      "CCBot",
      "MistralAI-User",
      "MistralAI-Index",
      "MistralAI-Training",
      "DuckAssistBot",
    ]);
    for (const training of [
      "GPTBot",
      "ClaudeBot",
      "CCBot",
      "Google-Extended",
      "Applebot-Extended",
      "MistralAI-Training",
    ])
      expect(AI_CRAWLERS.map((c) => c.agent)).toContain(training);
  });

  it("gives each crawler the page that names it, read on 2026-12-11", () => {
    expect(
      Object.fromEntries(AI_CRAWLERS.map((c) => [c.agent, `${c.operator} ${c.source} ${c.read}`])),
    ).toEqual({
      GPTBot: "OpenAI https://developers.openai.com/api/docs/bots 2026-12-11",
      "OAI-SearchBot": "OpenAI https://developers.openai.com/api/docs/bots 2026-12-11",
      "ChatGPT-User": "OpenAI https://developers.openai.com/api/docs/bots 2026-12-11",
      ClaudeBot: `Anthropic ${ANTHROPIC} 2026-12-11`,
      "Claude-User": `Anthropic ${ANTHROPIC} 2026-12-11`,
      "Claude-SearchBot": `Anthropic ${ANTHROPIC} 2026-12-11`,
      PerplexityBot: `Perplexity ${PERPLEXITY} 2026-12-11`,
      "Perplexity-User": `Perplexity ${PERPLEXITY} 2026-12-11`,
      "Google-Extended": `Google ${GOOGLE} 2026-12-11`,
      Applebot: "Apple https://support.apple.com/en-us/119829 2026-12-11",
      "Applebot-Extended": "Apple https://support.apple.com/en-us/119829 2026-12-11",
      CCBot: "Common Crawl https://commoncrawl.org/ccbot 2026-12-11",
      "MistralAI-User": "Mistral AI https://docs.mistral.ai/robots 2026-12-11",
      "MistralAI-Index": "Mistral AI https://docs.mistral.ai/robots 2026-12-11",
      "MistralAI-Training": "Mistral AI https://docs.mistral.ai/robots 2026-12-11",
      DuckAssistBot: `DuckDuckGo ${DUCKDUCKGO} 2026-12-11`,
    });
  });
});

describe("checkRobots", () => {
  it("passes a file that allows each crawler and names a sitemap of each page", () => {
    const r = checkRobots(input(ROBOTS));
    expect(r.failures).toEqual([]);
    expect(r.counts).toEqual({ crawlers: 2, groups: 3, sitemaps: 2, urls: 2 });
  });

  it("names a listed crawler with no group", () => {
    const r = checkRobots(input(without(ROBOTS, "User-agent: CCBot")));
    expect(r.failures).toEqual(["CCBot has no group"]);
  });

  it("names a group of a listed crawler with no Allow: /", () => {
    const text = ROBOTS.replace("User-agent: CCBot\nAllow: /", "User-agent: CCBot\nAllow: /docs/");
    expect(checkRobots(input(text)).failures).toEqual(["CCBot has a group with no Allow: /"]);
  });

  it("refuses Disallow: / under User-agent: *", () => {
    const text = ROBOTS.replace("User-agent: *\nAllow: /", "User-agent: *\nAllow: /\nDisallow: /");
    expect(checkRobots(input(text)).failures).toEqual([
      "the group of * has Disallow: /; the site blocks no path",
    ]);
  });

  it("refuses a file with no group for *", () => {
    const text = ROBOTS.replace("User-agent: *\nAllow: /\n", "");
    expect(checkRobots(input(text)).failures).toEqual([
      "robots.txt has no group for * with Allow: /",
    ]);
  });

  it("refuses a group of a crawler that the list lacks, so each named crawler has a source", () => {
    const text = ROBOTS.replace("Sitemap:", "User-agent: Bingbot\nAllow: /\n\nSitemap:");
    expect(checkRobots(input(text)).failures).toEqual([
      "Bingbot has a group but no source in AI_CRAWLERS",
    ]);
  });

  it("refuses a crawler with no https source", () => {
    const crawlers = [
      { ...CRAWLERS[0], source: "developers.openai.com/api/docs/bots" },
      CRAWLERS[1],
    ] as Crawler[];
    expect(checkRobots(input(robotsText(crawlers, ORIGIN), { crawlers })).failures).toEqual([
      "GPTBot has the source developers.openai.com/api/docs/bots; a source is a https URL",
    ]);
  });

  it("ages each name: a read 181 days ago fails", () => {
    const crawlers = [{ ...CRAWLERS[0], read: "2026-06-13" }, CRAWLERS[1]] as Crawler[];
    expect(checkRobots(input(robotsText(crawlers, ORIGIN), { crawlers })).failures).toEqual([
      "GPTBot was read 181 days ago; the limit is 180",
    ]);
    const fresh = [{ ...CRAWLERS[0], read: "2026-06-14" }, CRAWLERS[1]] as Crawler[];
    expect(checkRobots(input(robotsText(fresh, ORIGIN), { crawlers: fresh })).failures).toEqual([]);
  });

  it("refuses a read day that is not a day or is after today", () => {
    const crawlers = [
      { ...CRAWLERS[0], read: "2026-12-12" },
      { ...CRAWLERS[1], read: "2026-02-30" },
    ] as Crawler[];
    expect(checkRobots(input(robotsText(crawlers, ORIGIN), { crawlers })).failures).toEqual([
      "GPTBot has the read day 2026-12-12, which is after today",
      "CCBot has the read day 2026-02-30, which is not a day",
    ]);
  });

  it("needs a Sitemap line", () => {
    const r = checkRobots(input(without(ROBOTS, `Sitemap: ${ORIGIN}/sitemap-index.xml`)));
    expect(r.failures).toEqual([
      "robots.txt has no Sitemap line",
      "read 0 sitemaps",
      "read 0 urls",
    ]);
  });

  it("refuses a Sitemap line that names no file of the build", () => {
    const text = ROBOTS.replace("sitemap-index.xml", "sitemap.xml");
    expect(checkRobots(input(text)).failures).toEqual([
      `the Sitemap line names ${ORIGIN}/sitemap.xml, which is not a file of the build`,
      "read 0 sitemaps",
      "read 0 urls",
    ]);
  });

  it("names a page that no sitemap lists, and a URL that names no page", () => {
    const r = checkRobots(
      input(ROBOTS, {
        pages: ["index.html", "agents/index.html"],
        files: new Set([...SITEMAPS.keys()]),
      }),
    );
    expect(r.failures).toEqual([
      `${ORIGIN}/docs/faq/ is in a sitemap but names no page of the build`,
      `${ORIGIN}/agents/ is in no sitemap`,
    ]);
  });

  it("fails when the build has no robots.txt", () => {
    expect(checkRobots(input(null)).failures).toEqual([
      "dist/robots.txt is missing",
      "read 0 groups",
      "read 0 sitemaps",
      "read 0 urls",
    ]);
  });

  it("fails on an empty crawler list", () => {
    expect(checkRobots(input(robotsText([], ORIGIN), { crawlers: [] })).failures).toEqual([
      "read 0 crawlers",
    ]);
  });
});

describe("the robots.txt of the build", () => {
  const robots = readFileSync(`${DIST}robots.txt`, "utf8");

  it("is the text of the data, with the sitemap of the build", () => {
    expect(robots).toBe(robotsText());
    expect(robots).toContain(`Sitemap: ${SITE.origin}/sitemap-index.xml`);
  });

  it("passes the check on the build, with each page in a sitemap", () => {
    const r = checkRobots({
      robots,
      crawlers: AI_CRAWLERS,
      origin: SITE.origin,
      files: distFiles(),
      read: (file) => readFileSync(`${DIST}${file}`, "utf8"),
      pages: [...distPages().keys()],
      today: new Date(),
    });
    expect(r.failures).toEqual([]);
    expect(r.counts.crawlers).toBe(AI_CRAWLERS.length);
    expect(r.counts.groups).toBe(AI_CRAWLERS.length + 1);
  });
});

describe("the weekly run of facts-age.yml (final review M4)", () => {
  // The read days of the crawlers age with the build day, like the facts of the matrix.
  // The weekly run must warn 30 days ahead, so check-robots is one of factChecks.
  it("runs check-robots, and fails a crawler read 181 days before the day it gets", () => {
    const robots = factChecks(() => TODAY).find((c) => c.name === "check-robots");
    expect(robots).toBeDefined();
    const old = new Date("2026-12-11T12:00:00Z");
    old.setUTCDate(old.getUTCDate() + 181);
    const later = factChecks(() => old)
      .find((c) => c.name === "check-robots")
      ?.run();
    expect(later?.failures.length).toBe(AI_CRAWLERS.length);
    expect(robots?.run().failures).toEqual([]);
  });
});

describe("the prose of robots.txt", () => {
  it("is a page of prosePages, so check-terms and check-sentences read it", () => {
    const page = prosePages().find((p) => p.source.includes(ROBOTS_POLICY[0] ?? "-"));
    expect(page?.path).toBe("site/robots.txt (src/data/crawlers.ts)");
  });
});
