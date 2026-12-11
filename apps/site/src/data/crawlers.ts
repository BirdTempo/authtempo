import { SITE } from "./site.ts";

/** One AI crawler that robots.txt names, with the page of its operator that states the name. */
export interface Crawler {
  /** The user-agent name of robots.txt, as the source page states it. */
  agent: string;
  operator: string;
  /** The full https URL of the page that states the name, after each redirect. */
  source: string;
  /** The day of the full read of the source, YYYY-MM-DD. check-robots fails it after 180 days. */
  read: string;
}

// The final URL of each source of 2026-12-11. The plan URLs of Perplexity
// (docs.perplexity.ai/guides/bots) and Google (developers.google.com/search/
// docs/crawling-indexing/google-common-crawlers) redirect to these pages.
const OPENAI = "https://developers.openai.com/api/docs/bots";
const ANTHROPIC =
  "https://support.claude.com/en/articles/8896518-does-anthropic-crawl-data-from-the-web-and-how-can-site-owners-block-the-crawler";
const PERPLEXITY = "https://docs.perplexity.ai/docs/resources/perplexity-crawlers";
const GOOGLE =
  "https://developers.google.com/crawling/docs/crawlers-fetchers/google-common-crawlers";
const APPLE = "https://support.apple.com/en-us/119829";
const COMMON_CRAWL = "https://commoncrawl.org/ccbot";
const MISTRAL = "https://docs.mistral.ai/robots";
const DUCKDUCKGO = "https://duckduckgo.com/duckduckgo-help-pages/results/duckassistbot";
const READ = "2026-12-11";

/**
 * The AI crawlers that robots.txt names, each with its own `Allow: /` group
 * (site update Task 5). The owner allows the answer crawlers and the training
 * crawlers too (ruling Q3 of 2026-12-11): the owner wants the site read, and
 * the code is open source. Each name is on its source page, read in full on
 * READ. Bing is not here: its crawler pages did not render their text on
 * 2026-12-11, so no read confirms a name. robots.txt is a statement, not a
 * control: a fetch by a user, such as ChatGPT-User, may not obey it, and no
 * promise of the site depends on it.
 */
export const AI_CRAWLERS: readonly Crawler[] = [
  { agent: "GPTBot", operator: "OpenAI", source: OPENAI, read: READ },
  { agent: "OAI-SearchBot", operator: "OpenAI", source: OPENAI, read: READ },
  { agent: "ChatGPT-User", operator: "OpenAI", source: OPENAI, read: READ },
  { agent: "ClaudeBot", operator: "Anthropic", source: ANTHROPIC, read: READ },
  { agent: "Claude-User", operator: "Anthropic", source: ANTHROPIC, read: READ },
  { agent: "Claude-SearchBot", operator: "Anthropic", source: ANTHROPIC, read: READ },
  { agent: "PerplexityBot", operator: "Perplexity", source: PERPLEXITY, read: READ },
  { agent: "Perplexity-User", operator: "Perplexity", source: PERPLEXITY, read: READ },
  { agent: "Google-Extended", operator: "Google", source: GOOGLE, read: READ },
  { agent: "Applebot", operator: "Apple", source: APPLE, read: READ },
  { agent: "Applebot-Extended", operator: "Apple", source: APPLE, read: READ },
  { agent: "CCBot", operator: "Common Crawl", source: COMMON_CRAWL, read: READ },
  { agent: "MistralAI-User", operator: "Mistral AI", source: MISTRAL, read: READ },
  { agent: "MistralAI-Index", operator: "Mistral AI", source: MISTRAL, read: READ },
  { agent: "MistralAI-Training", operator: "Mistral AI", source: MISTRAL, read: READ },
  { agent: "DuckAssistBot", operator: "DuckDuckGo", source: DUCKDUCKGO, read: READ },
];

/**
 * The comment lines at the top of robots.txt: the policy and its day. Each
 * line is Simplified Technical English, so check-terms and check-sentences
 * read them through scripts/lib/robots-prose.ts.
 */
export const ROBOTS_POLICY: readonly string[] = [
  "This site lets each crawler read each page.",
  "Each AI crawler below has its own group, and each group allows each page.",
  "The owner set this policy on 2026-12-11.",
];

/**
 * The sitemap that the bundled sitemap of Starlight writes to dist. It lists
 * each other sitemap file. check-robots reads it, so a change of the name or
 * of the list fails the build.
 */
export const SITEMAP_FILE = "sitemap-index.xml";

/** The text of robots.txt: the policy, `*`, one group for each crawler with its source, and the sitemap. */
export function robotsText(
  crawlers: readonly Crawler[] = AI_CRAWLERS,
  origin: string = SITE.origin,
): string {
  const lines = [...ROBOTS_POLICY.map((line) => `# ${line}`), "User-agent: *", "Allow: /", ""];
  for (const c of crawlers)
    lines.push(
      `# ${c.agent} of ${c.operator}: ${c.source}, read ${c.read}`,
      `User-agent: ${c.agent}`,
      "Allow: /",
      "",
    );
  lines.push(`Sitemap: ${origin}/${SITEMAP_FILE}`, "");
  return lines.join("\n");
}
