import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { textOfHtml } from "../scripts/check-facts.ts";
import { checkFrontmatter } from "../scripts/check-frontmatter.ts";
import { checkSentences } from "../scripts/check-sentences.ts";
import { checkTerms } from "../scripts/check-terms.ts";
import { distPages, docsPages, rootPages } from "../scripts/lib/load.ts";
import { DIST, DOCS, REPO } from "../scripts/lib/paths.ts";
import { COMPARE_ROWS } from "../src/data/compare.ts";
import { FOOTER_LINKS } from "../src/data/site.ts";
import {
  ANALYTICS_PAGE,
  ANALYTICS_STORAGE,
  CLIENT_CLASSES,
  COUNT_EVENT,
  CSP_HOSTS,
  DENIED_REGIONS,
  MEASUREMENT_ID,
  TAG_CONTAINER_ID,
  tagSetupText,
} from "../src/data/site-analytics.ts";

// Task 5 of plan 2026-12-12-site-analytics: the page "Analytics on this site"
// and the two corrected sentences. `pnpm test` runs `astro build` and
// `build-agent` before vitest, so dist is newer than the change.

const PAGE_PATH = "docs/site-analytics.md";
const BUILT = "docs/site-analytics/index.html";
const TWIN = `${DIST}docs/site-analytics/index.md`;
const source = () => readFileSync(`${DOCS}${PAGE_PATH}`, "utf8");
/** The text of the built page, tags removed, white space joined. */
const builtText = () => {
  const html = distPages().get(BUILT);
  if (html === undefined) throw new Error(`dist has no ${BUILT}`);
  return textOfHtml(html).replace(/\s+/g, " ");
};
/** The row Telemetry of /compare/ that the page links. Its anchor is `cmp-<id>`. */
const telemetryRow = () =>
  COMPARE_ROWS.find((r) => r.topic === "Telemetry" && r.side === "authtempo");

describe("the page Analytics on this site", () => {
  // Case 1.
  it("states the ids, the hosts, the consent choice, the opt-out, and the count of client classes", () => {
    const text = builtText();
    expect(text).toContain(TAG_CONTAINER_ID);
    expect(text).toContain(MEASUREMENT_ID);
    // The cookie of the stream: `_ga_` and the stream id without `G-`.
    expect(text).toContain(`_ga_${MEASUREMENT_ID.slice(2)}`);
    const hosts = new Set([...CSP_HOSTS.script, ...CSP_HOSTS.img, ...CSP_HOSTS.connect]);
    expect(hosts.size).toBe(3);
    for (const host of hosts) expect(text).toContain(host);
    expect(text).toContain("no consent banner");
    expect(text).toContain("Global Privacy Control");
    expect(text).toContain("IP address");
    expect(text).toContain(`${CLIENT_CLASSES.length} names`);
  });

  // Case 2.
  it("follows the data: the count of regions, the places, and the mode", () => {
    const text = builtText();
    expect(text).toContain(`${DENIED_REGIONS.length} places`);
    for (const place of ["European Economic Area", "United Kingdom", "Switzerland"])
      expect(text).toContain(place);
    // The page describes regions, so the mode must be by-region. A new mode needs a new page.
    expect(ANALYTICS_STORAGE).toBe("by-region");
    // Ruling Q5: the site does not honour Global Privacy Control, and the page says it in one sentence.
    expect(text).toContain("The site does not honour the Global Privacy Control signal.");
    expect(text).toContain("Google Analytics opt-out browser add-on");
    expect(text).toContain("content blocker");
    // The help page of Google "Google Analytics opt-out browser add-on", read 2026-12-12:
    // support.google.com/analytics/answer/181881 (the download page is tools.google.com/dlpage/gaoptout).
    expect(source()).toContain("](https://support.google.com/analytics/answer/181881)");
  });

  // Fix round 1, I1 to I4: what Google sees, what "denied" means, what the count holds.
  it("says what Google sees, what denied means, and what the count holds", () => {
    const text = source().replace(/\s+/g, " ");
    // I1: the browser connects to Google, in each region.
    expect(text).toContain("connects to the servers of Google");
    expect(text).toContain(
      "In each region, Google sees the IP address and the user-agent of the browser, and the address of the page. This holds also where analytics storage is denied.",
    );
    // I2: denied means no cookie, and pings still go.
    expect(text).toContain(
      "The tag sets no analytics cookie. The tag still sends cookieless pings to Google.",
    );
    // I3: the exact list of the count.
    expect(text).toContain(
      "holds the path, the kind of file, the client class, and the status. It holds no IP address, no full user-agent, no query, and no id of a person.",
    );
    expect(text).not.toContain("no person data");
    // I4: what an event carries, and no promise of a retention value.
    for (const item of [
      "the referrer",
      "the page title",
      "the language",
      "the screen size",
      "the browser",
      "the device",
    ])
      expect(text).toContain(item);
    expect(text).toContain("The owner sets in Google Analytics how long Google keeps the data.");
    expect(text).not.toMatch(/\b\d+ months?\b/);
    // M1: cookies with no banner outside the places.
    expect(text).toContain("at once, with no banner and no question");
    // M2: the signal sentence is in the consent part too.
    expect(text.split("The site does not honour the Global Privacy Control signal.")).toHaveLength(
      3,
    );
    // M5: the theme choice, as theme-toggle.js keeps it.
    expect(text).toContain("The site keeps your theme choice in the local storage of the browser.");
  });

  // M6: the place list, one by one, and the ad types.
  it("names each place of DENIED_REGIONS and each denied ad type", () => {
    const text = source();
    const EU27 = [
      "AT",
      "BE",
      "BG",
      "HR",
      "CY",
      "CZ",
      "DK",
      "EE",
      "FI",
      "FR",
      "DE",
      "GR",
      "HU",
      "IE",
      "IT",
      "LV",
      "LT",
      "LU",
      "MT",
      "NL",
      "PL",
      "PT",
      "RO",
      "SK",
      "SI",
      "ES",
      "SE",
    ];
    // The places that the page names one by one. The 27 states are named as a group.
    const NAMED: Record<string, string> = {
      GF: "French Guiana",
      GP: "Guadeloupe",
      MQ: "Martinique",
      YT: "Mayotte",
      RE: "Réunion",
      MF: "Saint Martin",
      AX: "Åland",
      IS: "Iceland",
      LI: "Liechtenstein",
      NO: "Norway",
      SJ: "Svalbard and Jan Mayen",
      GB: "United Kingdom",
      CH: "Switzerland",
      GI: "Gibraltar",
      JE: "Jersey",
      GG: "Guernsey",
      IM: "Isle of Man",
    };
    expect([...DENIED_REGIONS].sort()).toEqual([...EU27, ...Object.keys(NAMED)].sort());
    for (const name of Object.values(NAMED)) expect(text).toContain(name);
    expect(text).toContain("The 27 states of the European Union.");
    // The ad types: the page names the three that the setup text denies.
    const setup = tagSetupText();
    for (const type of ["ad_storage", "ad_user_data", "ad_personalization"]) {
      expect(setup).toContain(`'${type}': 'denied'`);
      expect(text).toContain(`\`${type}\``);
    }
  });

  // Case 3.
  it("keeps the product fact apart and links the compare row", () => {
    const sentence = "The library sends no telemetry.";
    expect(source().split(sentence)).toHaveLength(2);
    expect(builtText()).toContain(sentence);
    const row = telemetryRow();
    if (row === undefined) throw new Error("COMPARE_ROWS has no Telemetry row of authtempo");
    expect(source()).toContain(`](/compare/#cmp-${row.id})`);
    // The link must land: the built /compare/ holds the anchor.
    expect(distPages().get("compare/index.html")).toContain(`id="cmp-${row.id}"`);
    expect(source()).toContain("](/docs/reference/mcp/#the-rules)");
    // The count "vendors in the path" of the home is about core, not about the site.
    expect(source()).toContain("vendors in the path");
  });

  // Case 4.
  it("has one link in the footer of each root page", () => {
    expect(FOOTER_LINKS).toContainEqual({ label: "Analytics", href: ANALYTICS_PAGE });
    const labels = FOOTER_LINKS.map((l) => l.label);
    expect(labels.indexOf("Analytics")).toBe(labels.indexOf("Security") + 1);
    const pages = rootPages();
    expect(pages.size).toBeGreaterThan(5);
    for (const [path, html] of pages) {
      const footer = /<footer\b[\s\S]*?<\/footer>/.exec(html)?.[0] ?? "";
      expect(footer.split(`href="${ANALYTICS_PAGE}"`).length - 1, path).toBe(1);
    }
  });

  // Case 5, for this page. The site run holds the whole tree.
  it("keeps the docs rules", () => {
    const pages = docsPages().filter((p) => p.path === PAGE_PATH);
    expect(pages).toHaveLength(1);
    const exists = (repoPath: string) => {
      try {
        return readFileSync(`${REPO}${repoPath}`, "utf8");
      } catch {
        return null;
      }
    };
    expect(checkFrontmatter(pages, exists).failures).toEqual([]);
    expect(
      checkTerms([...pages, ...docsPages().filter((p) => p.path.endsWith("glossary.md"))]).failures,
    ).toEqual([]);
    expect(checkSentences(pages).failures).toEqual([]);
  });

  // Case 6.
  it("corrects the two sentences", () => {
    const openapi = readFileSync(`${DOCS}docs/reference/openapi.md`, "utf8");
    expect(openapi).not.toContain("no request from the docs");
    expect(openapi).toContain(
      "The site has no console and no schema browser, and no docs page sends a request to a deployment.",
    );
    // The README wraps its lines, so join each run of white space.
    const readme = readFileSync(`${REPO}README.md`, "utf8").replace(/\s+/g, " ");
    expect(readme).not.toContain("The site sets no cookie");
    expect(readme).toContain("The demo loads nothing from another origin and sets no tracker.");
    expect(readme).toContain(
      "The site loads one Google Tag Manager container for Google Analytics 4, and its CSP lets scripts load only from the site and from one Google host.",
    );
    expect(readme).toContain(
      "The page Analytics on this site states what it measures and who controls the tag.",
    );
    // The README claims no more for the CSP than it does.
    expect(readme).not.toContain("refuses each other script");
  });

  // Fix round 2: the page claims no more for the CSP than it does.
  it("states who controls the tag and what the CSP does not stop", () => {
    const text = source().replace(/\s+/g, " ");
    const at = text.indexOf("## Who controls the tag");
    expect(at).toBeGreaterThan(0);
    const part = text.slice(at, text.indexOf("## Next"));
    expect(part).toContain("refuses inline scripts and `eval`");
    expect(part).toContain(
      "lets scripts load only from the site and from `https://www.googletagmanager.com`",
    );
    expect(part).toContain(
      "The CSP does not stop a change of the container. A person with access to the Tag Manager account can make such a change. A container change needs no commit in this repository.",
    );
    // The three things that the policy does not stop.
    expect(part).toContain(
      "load another container or tag file from `https://www.googletagmanager.com`",
    );
    expect(part).toContain("A sandboxed custom template can run inside the container script.");
    expect(part).toContain("send page data to another Google Analytics property");
    // The controls are in the Google account.
    expect(part).toContain(
      "one user with the Publish permission, 2-step verification, and no custom template",
    );
    // No claim of more: no "refuses each other script", no "no script can run", no control from check-external.
    expect(text).not.toMatch(/refuses each other script|no script can run|check-external/);
  });

  // Fix round 3 (1): what the count counts.
  it("states that only a GET with status 200 of a real file is counted", () => {
    const text = source().replace(/\s+/g, " ");
    expect(text).toContain("only when it is a GET request with status 200 for a real agent file");
    expect(text).toContain(
      'It does not count a cached read, where the server answers "not modified".',
    );
    expect(text).toContain("It does not count a HEAD request or a path that is not a file.");
  });

  // Fix round 3 (2): each value that leaves, as worker/sinks/measurement.ts builds it.
  it("lists each value of the count, with the client id and the client class", () => {
    const text = source().replace(/\s+/g, " ");
    expect(text).toContain(
      `the event name \`${COUNT_EVENT}\`, the path, the kind of file, the client class, and the status. It also sends a \`client_id\`.`,
    );
    expect(text).toContain(
      "The `client_id` is one fixed value for each client class. It is not an id of a person.",
    );
    expect(text).toContain("No user-agent text leaves the Worker.");
    // The class is a name of the fixed list, `browser`, or `other`.
    expect(text).toContain(`The client class is one of ${CLIENT_CLASSES.length} names.`);
    expect(CLIENT_CLASSES.slice(-2)).toEqual(["browser", "other"]);
  });

  // Fix round 3 (3): the events that stay on. The owner's three events of the browser tag.
  // After Task 2 fix round 2 lands, the controller replaces ON with the export of
  // src/data/site-analytics.ts (task-2-report.md, "Fix round 2"), so one source holds the list.
  it("names the three events that stay on, and says that the settings are in the Google account", () => {
    const ON = ["page_view", "click", "file_download"];
    const OFF = ["scroll", "site search", "form", "video"];
    const text = source().replace(/\s+/g, " ");
    const part = text.slice(
      text.indexOf("## What the site measures in a browser"),
      text.indexOf("## Consent and cookies"),
    );
    for (const name of ON) expect(part).toContain(`\`${name}\``);
    expect(part).toContain("The tag sends three events of Google Analytics 4: page view");
    expect(part).toContain(
      "The other events of enhanced measurement are off: scroll, site search, form, and video.",
    );
    for (const name of OFF) expect(part).toContain(name);
    expect(part).toContain("User-provided data collection is also off.");
    expect(part).toContain(
      "These are settings in the Google account, and this repository cannot enforce them.",
    );
    expect(part).toContain(
      "The script `probe-container` reads the published container and fails when another event is on.",
    );
    // A check fails on the full tag URL and on the setup call in a page text.
    expect(text).not.toContain("gtm.js");
    expect(text).not.toContain("gtag(");
  });

  // Case 7.
  it("has a clean twin", () => {
    const twin = readFileSync(TWIN, "utf8");
    expect(twin).toContain(TAG_CONTAINER_ID);
    expect(twin).toContain(MEASUREMENT_ID);
    expect(twin).not.toContain("<script");
  });
});
