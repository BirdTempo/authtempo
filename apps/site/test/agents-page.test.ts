import { existsSync, readFileSync } from "node:fs";
import { ROUTES } from "@authtempo/core/routes";
import { describe, expect, it } from "vitest";
import { checkClaims } from "../scripts/check-claims.ts";
import { checkSentences } from "../scripts/check-sentences.ts";
import { checkTerms } from "../scripts/check-terms.ts";
import { hrefsOf, idsOf } from "../scripts/lib/html.ts";
import { DIST, SITE_CONTENT } from "../scripts/lib/paths.ts";
import { promptText } from "../scripts/lib/prompts.ts";
import { prosePages } from "../scripts/lib/prose.ts";
import { otherNames } from "../src/data/compare.ts";
import { routeCount, routeLabel } from "../src/data/features.ts";
import { PROMPTS, PROMPTS_PAGE, START_PAGE } from "../src/data/prompts.ts";

// Task 1 of the site update of 2026-12-11: the page /agents/. `pnpm test`
// runs `astro build` before vitest, so dist is newer than the change.

const PAGE = "agents/index.html";
const ENTRY = `${SITE_CONTENT}agents.md`;
const GRANTS = "/docs/guides/agent-grants/";
/** The section of Task 6, before the section of the docs: one sentence and the whole prompt. */
const SETUP = "Your coding agent sets up the sign-in.";

/** The text of the getting-started prompt, from the one builder. */
const startPrompt = () =>
  promptText(PROMPTS.find((p) => p.id === "get-started") ?? PROMPTS[0] ?? failNoPrompt());
function failNoPrompt(): never {
  throw new Error("PROMPTS has no row");
}

/** The five named entities and the numeric ones that the HTML writer makes, read back. */
function decode(text: string): string {
  return text
    .replace(/&#x([0-9a-f]+);/gi, (_m, h: string) => String.fromCodePoint(Number.parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_m, d: string) => String.fromCodePoint(Number(d)))
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, "&");
}

/** Each section of the page, in order: its title, its claim row, and the guide links it must hold. */
const SECTIONS: readonly { title: string; claim: string; links: readonly string[] }[] = [
  {
    title: "A narrower grant, never a wider one.",
    claim: "A2",
    links: [`${GRANTS}#how-a-grant-narrows`],
  },
  { title: "Core checks each tool call.", claim: "A3", links: [`${GRANTS}#the-use-check`] },
  {
    title: "Untrusted text holds the writes for the person.",
    claim: "A4",
    links: [`${GRANTS}#content-from-an-untrusted-source`],
  },
  {
    title: "The person approves the exact action.",
    claim: "A5",
    links: [`${GRANTS}#what-an-approval-binds-to`],
  },
  {
    title: "Ask for proof that a person is present.",
    claim: "A6",
    links: [`${GRANTS}#the-proof-of-presence`],
  },
  { title: "A signed record of the decisions.", claim: "A7", links: [`${GRANTS}#the-signed-head`] },
  {
    title: "Set traps for a hijacked agent.",
    claim: "A8",
    links: [`${GRANTS}#canaries-and-decoy-tools`],
  },
  {
    title: "Guard your MCP server.",
    claim: "A9",
    links: ["/docs/guides/mcp-server/#agent-tokens"],
  },
  { title: SETUP, claim: "T6", links: [START_PAGE, PROMPTS_PAGE] },
  {
    title: "Your coding agent reads the docs.",
    claim: "A10",
    links: [
      "/llms.txt",
      "/llms-full.txt",
      "/docs/guides/agent-grants/index.md",
      "/docs/guides/agents/",
      "/docs/guides/agents/#an-agent-with-no-mcp",
    ],
  },
  {
    title: "What the design does not do.",
    claim: "A11",
    links: [
      `${GRANTS}#three-limits-of-the-design`,
      `${GRANTS}#three-facts-of-the-design`,
      `${GRANTS}#the-proof-of-presence-and-the-passkeys`,
      `${GRANTS}#which-resource-has-which-check`,
      `${GRANTS}#receipts`,
    ],
  },
];

const read = (file: string) =>
  existsSync(`${DIST}${file}`) ? readFileSync(`${DIST}${file}`, "utf8") : "";

/** The text of an HTML fragment: no tags, the five named entities read, the spaces joined. */
function textOf(html: string): string {
  return html
    .replace(/<[^>]+>/g, "")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ")
    .trim();
}

const main = () => /<main\b[\s\S]*?<\/main>/.exec(read(PAGE))?.[0] ?? "";

/** Each h2 of the main element: its title, and the HTML up to the next h2. */
function sections(): { title: string; html: string }[] {
  return main()
    .split(/<h2\b[^>]*>/)
    .slice(1)
    .map((part) => {
      const [title = "", ...rest] = part.split("</h2>");
      return { title: textOf(title), html: rest.join("</h2>") };
    });
}

/** The text of the section with this title, or "" when the page lacks it. */
function sectionText(title: string): string {
  return textOf(sections().find((s) => s.title === title)?.html ?? "");
}

describe("the page /agents/", () => {
  // Case 1: eleven sections, in the order of the claims A2 to A11 with the section of Task 6, each with its guide link.
  it("has the eleven sections in the order of the claims", () => {
    expect(sections().map((s) => s.title)).toEqual(SECTIONS.map((s) => s.title));
  });

  it("links the guide anchor of its claim row in each section, and each anchor exists", () => {
    const got = sections();
    for (const want of SECTIONS) {
      const hrefs = hrefsOf(got.find((s) => s.title === want.title)?.html ?? "");
      for (const link of want.links) {
        const [path = "", fragment = ""] = link.split("#");
        // A page link ends with "/"; a file link, such as /llms.txt, names its file.
        const target = read(path.endsWith("/") ? `${path.slice(1)}index.html` : path.slice(1));
        expect({
          claim: want.claim,
          link,
          linked: hrefs.includes(link),
          target: target !== "",
          anchor: fragment === "" || idsOf(target).has(fragment),
        }).toEqual({ claim: want.claim, link, linked: true, target: true, anchor: true });
      }
    }
  });

  // Case 2: the default of the proof of presence is no proof.
  it('states the default of the proof of presence: no proof, as presence "none"', () => {
    const text = sectionText("Ask for proof that a person is present.");
    expect(text).toMatch(
      /By default an allow needs no proof: agents\.approval\.presence is "none"\./,
    );
  });

  // Case 3: the four limits of A11, and the three that the controller added.
  it("states each limit of the design", () => {
    const text = sectionText("What the design does not do.");
    const limits: readonly [string, RegExp][] = [
      [
        "presence none",
        /default agents\.approval\.presence "none"[^.]*no proof that a person is present/,
      ],
      ["per_minute", /per_minute counts for each isolate until you set a shared limiter/],
      ["JWT alone", /checks the JWT alone takes a token of an ended grant until its exp/],
      ["receipt", /A receipt states what core decided, not what the tool did/],
      [
        "fresh",
        /Mode "fresh" proves a recent sign-in, not a person[^.]*session that was left open/,
      ],
      [
        "passkey prompt",
        /passkey prompt of the browser shows the site and the account, not the approval/,
      ],
      ["use check", /count only the calls that reach the use check/],
    ];
    for (const [name, rule] of limits)
      expect({ name, stated: rule.test(text) }).toEqual({ name, stated: true });
  });

  // Case 4: the route count comes from ROUTES at build time.
  it("states the route count of agents from ROUTES", () => {
    const count = ROUTES.filter((r) => r.feature === "agents").length;
    expect(count).toBeGreaterThan(0);
    expect(routeCount("agents")).toBe(count);
    expect(textOf(main())).toContain(`Core serves agent grants on ${routeLabel(count)}`);
    expect(main()).not.toContain("{routes}");
    const entry = readFileSync(ENTRY, "utf8");
    expect(entry.split("{routes}").length - 1).toBe(1);
    expect(entry).not.toMatch(/\d+ routes?\b/);
  });

  // Case 5, on this page alone: the claim rules, the terms, and the sentences.
  it("passes the claim rules, the terms, and the sentences", () => {
    const html = read(PAGE);
    expect(html).not.toBe("");
    const claims = checkClaims({ pages: new Map([[PAGE, html]]), names: otherNames() });
    expect(claims.failures).toEqual([]);
    const pages = prosePages();
    const own = (failures: readonly string[]) =>
      failures.filter((f) => f.startsWith("site/agents.md"));
    expect(own(checkTerms(pages).failures)).toEqual([]);
    expect(own(checkSentences(pages).failures)).toEqual([]);
  });

  // Ruling Q4 of 2026-12-11 kept the remote URL off this page, because the
  // server was not live. Changed 2026-12-12: the server is live at this URL
  // since that day (the MCP route change), so the page names it.
  it("names the remote MCP URL in the section of the docs, and no --remote flag", () => {
    expect(sectionText("Your coding agent reads the docs.")).toContain(
      "https://mcp.authtempo.com/mcp",
    );
    expect(readFileSync(ENTRY, "utf8")).not.toContain("--remote");
  });

  // Ruling S3 of 2026-12-11 removed `authtempo mcp` from this page, on the
  // premise that @authtempo/mcp was private. Changed 2026-12-12: @authtempo/cli
  // and @authtempo/mcp are on npm at 0.9.0, so the command is back. The page
  // still offers no clone of the repo, which no reader can use.
  it("names authtempo mcp and the guide, and no clone of the repo (ruling S3, changed)", () => {
    const text = textOf(main());
    const docs = sectionText("Your coding agent reads the docs.");
    expect(docs).toContain("npx -y @authtempo/cli mcp");
    expect(docs).toContain("authtempo mcp");
    expect(docs).toMatch(/Give a coding agent the URL of llms\.txt\./);
    expect(
      hrefsOf(sections().find((s) => s.title === "Your coding agent reads the docs.")?.html ?? ""),
    ).toContain("/docs/guides/agents/");
    expect(text).not.toMatch(/\bclone\b/i);
  });

  // Task 6, case 3: the section shows the whole prompt, as the one builder writes it.
  it("shows the whole getting-started prompt in one pre, equal to the builder text", () => {
    const html = sections().find((s) => s.title === SETUP)?.html ?? "";
    const pres = [...html.matchAll(/<pre\b[\s\S]*?<\/pre>/g)].map((m) => m[0]);
    expect(pres).toHaveLength(1);
    // textOf joins the spaces, so the exact text is read with the tags removed only.
    expect(decode((pres[0] ?? "").replace(/<[^>]+>/g, "")).trim()).toBe(startPrompt());
  });

  it("holds the same prompt in a fence of the Markdown copy", () => {
    const twin = read("agents/index.md");
    expect(twin).not.toBe("");
    // The twin builder writes a pre as a fence with no language name (site-twins.ts).
    expect(twin).toContain(`\`\`\`\n${startPrompt()}\n\`\`\``);
  });

  // Task 6, case 6: the flags of the five editors stand in the prompt only.
  it("names no editor in the prose of the page, outside each pre", () => {
    const prose = textOf(main().replace(/<pre\b[\s\S]*?<\/pre>/g, ""));
    expect(prose).not.toMatch(/Claude Code|Cursor|Codex|OpenCode|VS Code/);
  });

  it("holds the token {prompt} one time in the entry, and none on the page", () => {
    expect(readFileSync(ENTRY, "utf8").split("{prompt}").length - 1).toBe(1);
    expect(main()).not.toContain("{prompt}");
  });

  // Fix round 1, I1, M1, and M2: the receipts, as the guide and agent-use.ts state them.
  it("states which denies get no receipt, and what the signed head proves", () => {
    const text = sectionText("A signed record of the decisions.");
    expect(text).not.toMatch(/each deny/);
    expect(text).toMatch(
      /A deny gets one too, but not a deny rate_limited or invalid_token, and not one past the deny cap of the grant\./,
    );
    expect(text).toMatch(/Each page that holds receipts has a head/);
    expect(text).toMatch(/The head proves the rows of one page, not that the page is the last one/);
  });

  // Final review M2, M3, M8: a receipt has no signature, the head does; no link to the guide
  // whose steps need the private repo; each label names a heading of the guide.
  it("says that the head is signed, not each receipt, and keeps its labels true", () => {
    const description = /^description: (.*)$/m.exec(readFileSync(ENTRY, "utf8"))?.[1] ?? "";
    expect(description).toContain("keep receipts under a signed head");
    expect(description).not.toContain("signed receipts");
    expect(description.length).toBeLessThan(160);
    expect(readFileSync(ENTRY, "utf8")).not.toContain("[The limits of each mode]");
    const faq = readFileSync(`${SITE_CONTENT}../docs/docs/faq.md`, "utf8");
    // Changed 2026-12-12: the guide no longer needs the private repo, because
    // its steps use the npm packages, so the FAQ links the whole guide.
    expect(faq).toContain("](/docs/guides/agents/)");
    expect(faq).toContain("](/docs/guides/agents/#an-agent-with-no-mcp)");
  });

  // Fix round 1, M3 and M4: the conditions of a trip and of a wait.
  it("states where a canary value trips, and that a tainted write waits by default", () => {
    expect(sectionText("Set traps for a hijacked agent.")).toMatch(
      /a canary value at a reader of core, trips the grant/,
    );
    expect(sectionText("Untrusted text holds the writes for the person.")).toMatch(
      /By default, a write on a tainted grant then waits for the approval of the person/,
    );
  });
});
