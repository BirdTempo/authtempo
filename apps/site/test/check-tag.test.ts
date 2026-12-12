import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { checkCsp } from "../scripts/check-csp.ts";
import { scriptHash } from "../scripts/check-script.ts";
import { checkTag, tagFiles } from "../scripts/check-tag.ts";
import { checkWeight, pageWeight, WEIGHT_MAX } from "../scripts/check-weight.ts";
import { walk } from "../scripts/lib/files.ts";
import { distBytes, distFiles, distPages, rootPages } from "../scripts/lib/load.ts";
import { DIST, REPO } from "../scripts/lib/paths.ts";
import { siteTwin } from "../scripts/lib/site-twins.ts";
import { TAG_CONTAINER_ID, TAG_SRC, tagSetupText } from "../src/data/site-analytics.ts";
import { TAG_HEAD } from "../src/data/tag-head.ts";

// Plan 2026-12-12-site-analytics Task 2: the tag of the Google Tag Manager
// container on each page, from the one source.
const SETUP = tagSetupText();
const SETUP_TAG = `<script>${SETUP}</script>`;
const TAG = `<script async src="${TAG_SRC}"></script>`;
const page = (head: string, body = "<main><h1>T</h1></main>") =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>T</title>${head}</head><body>${body}</body></html>`;
const GOOD = page(`${SETUP_TAG}${TAG}`);
const CLEAN_FILES = new Map([["index.md", "# T\n"]]);
const run = (pages: Map<string, string>, files: Map<string, string> = CLEAN_FILES) =>
  checkTag({ pages, files, setup: SETUP, tagSrc: TAG_SRC });

describe("checkTag", () => {
  it("passes a page with the setup, then the tag, in the head", () => {
    const r = run(new Map([["index.html", GOOD]]));
    expect(r.failures).toEqual([]);
    expect(r.counts).toEqual({ pages: 1, tagged: 1, agent_files: 1 });
  });

  it("fails the tag before the setup", () => {
    const r = run(new Map([["index.html", page(`${TAG}${SETUP_TAG}`)]]));
    expect(r.failures).toEqual([
      "index.html has the tag before the setup script; the setup comes first",
    ]);
    expect(r.counts.tagged).toBe(0);
  });

  it("fails a page with no tag and a page with the tag two times", () => {
    const r = run(
      new Map([
        ["a.html", page(SETUP_TAG)],
        ["b.html", page(`${SETUP_TAG}${TAG}${TAG}`)],
        ["c.html", page(`${SETUP_TAG}${SETUP_TAG}${TAG}`)],
      ]),
    );
    expect(r.failures).toEqual([
      "a.html holds the tag 0 times; each page holds it one time",
      "b.html holds the tag 2 times; each page holds it one time",
      "c.html holds the setup script 2 times; each page holds it one time",
    ]);
  });

  it("fails the setup or the tag in the body", () => {
    const r = run(
      new Map([
        ["a.html", page(SETUP_TAG, `<main><h1>T</h1></main>${TAG}`)],
        ["b.html", page("", `${SETUP_TAG}${TAG}`)],
      ]),
    );
    expect(r.failures).toEqual([
      "a.html has the tag outside the head",
      "b.html has the setup script outside the head",
      "b.html has the tag outside the head",
    ]);
  });

  it("fails a setup script with an attribute, which runs late", () => {
    const r = run(new Map([["index.html", page(`<script type="module">${SETUP}</script>${TAG}`)]]));
    expect(r.failures).toEqual([
      'index.html has the setup script with the attributes type="module"; it has none',
    ]);
  });

  // Row 3.
  it("refuses a changed setup, with the page and the hash", () => {
    const changed = `${SETUP}\nwindow.x = 1;`;
    const r = run(new Map([["index.html", page(`<script>${changed}</script>${TAG}`)]]));
    expect(r.failures).toEqual([
      `index.html has the tag setup ${scriptHash(changed)}; the setup of src/data/site-analytics.ts is ${scriptHash(SETUP)}`,
    ]);
  });

  // Row 6.
  it("refuses the noscript iframe", () => {
    const iframe = `<noscript><iframe src="https://www.googletagmanager.com/ns.html?id=${TAG_CONTAINER_ID}" height="0" width="0"></iframe></noscript>`;
    const r = run(new Map([["index.html", page(`${SETUP_TAG}${TAG}`, `${iframe}<main></main>`)]]));
    expect(r.failures).toEqual(["index.html holds the noscript iframe; the site has none"]);
  });

  // Row 8.
  it("refuses a tag in a twin and in each other agent file", () => {
    const files = new Map([
      ["index.md", `# T\n\n${TAG_SRC}\n`],
      ["llms.txt", "gtag('js', new Date());"],
      ["agent/index.json", JSON.stringify({ body: SETUP })],
      ["sitemap-0.xml", "<urlset></urlset>"],
    ]);
    const r = run(new Map([["index.html", GOOD]]), files);
    expect(r.failures).toEqual([
      "index.md holds the tag; an agent file holds no tag",
      "llms.txt holds the tag; an agent file holds no tag",
      "agent/index.json holds the tag; an agent file holds no tag",
    ]);
    expect(r.counts.agent_files).toBe(4);
  });

  it("refuses the tag in a JSON-LD data script", () => {
    const data = `<script type="application/ld+json">{"url":"${TAG_SRC}"}</script>`;
    const r = run(new Map([["index.html", page(`${SETUP_TAG}${TAG}${data}`)]]));
    expect(r.failures).toEqual([
      "index.html holds the tag in a JSON-LD script; the data holds none",
    ]);
  });

  it("reads no page of pagefind/, and fails on zero pages", () => {
    const r = run(new Map([["pagefind/x.html", "<p></p>"]]), new Map());
    expect(r.failures).toEqual(["read 0 pages", "read 0 agent_files"]);
  });
});

describe("the one source of the tag", () => {
  it("is the setup text, then the tag, from the data file", () => {
    expect(TAG_HEAD).toEqual([
      { tag: "script", attrs: {}, content: SETUP },
      { tag: "script", attrs: { async: true, src: TAG_SRC }, content: "" },
    ]);
  });

  // The CSP hash of the setup of Task 0, fix round 2 (673 bytes). A new text
  // is a new hash; this pin makes the change a visible step of a review.
  it("has the hash of Task 0", () => {
    expect(Buffer.byteLength(SETUP, "utf8")).toBe(673);
    expect(scriptHash(SETUP)).toBe("sha256-XaqY2SrxfSzqDTqfRIp2j2jivHwQHXElBhTKXhunQpQ=");
  });
});

/** The text of each script element of a page with exactly these attributes, in page order. */
function scriptsWith(html: string, attrs: string): string[] {
  return [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)]
    .filter((m) => (m[1] ?? "").trim() === attrs)
    .map((m) => m[2] ?? "");
}

// The build: `pnpm test` builds, runs write-headers, then runs vitest.
describe("the build", () => {
  const pages = distPages();
  const files = tagFiles(distFiles(), (f) => readFileSync(`${DIST}${f}`, "utf8"));

  // Row 1.
  it("tags each page, the 404 page, the home, and a docs page", () => {
    const r = checkTag({ pages, files, setup: SETUP, tagSrc: TAG_SRC });
    expect(r.failures).toEqual([]);
    expect(r.counts.tagged).toBe(r.counts.pages);
    for (const file of ["404.html", "index.html", "docs/start/index.html"]) {
      const html = pages.get(file) ?? "";
      const head = html.slice(0, html.indexOf("</head>"));
      expect(head.split(SETUP_TAG), file).toHaveLength(2);
      expect(html.split(TAG_SRC), file).toHaveLength(2);
      expect(head.indexOf(SETUP_TAG), file).toBeLessThan(head.indexOf(TAG));
    }
  });

  // Row 2. The bytes of the page equal the bytes of the data file: Astro adds
  // no whitespace and changes no character, so the hash of the CSP holds.
  it("holds the setup of each page to the data file, byte for byte, and lists its hash", () => {
    const want = Buffer.from(SETUP, "utf8");
    let read = 0;
    for (const [file, html] of pages) {
      if (file.startsWith("pagefind/")) continue;
      const setups = scriptsWith(html, "").filter((t) => t.includes("dataLayer"));
      expect(setups, file).toHaveLength(1);
      expect(Buffer.compare(Buffer.from(setups[0] ?? "", "utf8"), want), file).toBe(0);
      read += 1;
    }
    expect(read).toBeGreaterThan(190);
    const headers = readFileSync(`${DIST}_headers`, "utf8");
    expect(headers).toContain("'sha256-XaqY2SrxfSzqDTqfRIp2j2jivHwQHXElBhTKXhunQpQ='");
    const csp = checkCsp(pages, headers, distFiles());
    expect(csp.failures).toEqual([]);
    // 10 at the base 041008642, plus the setup script.
    expect(csp.counts.hashes).toBe(11);
  });

  // Row 7.
  it("keeps the agent files clean", () => {
    const r = checkTag({ pages, files, setup: SETUP, tagSrc: TAG_SRC });
    expect(r.counts.agent_files).toBeGreaterThan(200);
    expect(r.failures.filter((f) => f.includes("agent file"))).toEqual([]);
    for (const file of ["index.md", "llms-full.txt", "agent/index.json"]) {
      expect(files.has(file), file).toBe(true);
      expect(files.get(file), file).not.toContain("gtm.js");
    }
  });

  // Row 9.
  it("keeps the page weight", () => {
    const r = checkWeight(rootPages(pages), distBytes);
    expect(r.failures).toEqual([]);
    expect(pageWeight(pages.get("index.html") ?? "", distBytes).bytes).toBeLessThan(WEIGHT_MAX);
  });

  it("drops the tag from the twin of a root page", () => {
    const html = pages.get("index.html") ?? "";
    const twin = siteTwin(html, "/").markdown;
    expect(twin).not.toContain("gtag(");
    expect(twin).not.toContain(TAG_SRC);
    // The twin drops each script element, also one in the main.
    const inMain = html.replace(/<main([^>]*)>/, `<main$1>${SETUP_TAG}${TAG}`);
    expect(inMain).not.toBe(html);
    const twinInMain = siteTwin(inMain, "/").markdown;
    expect(twinInMain).not.toContain("gtag(");
    expect(twinInMain).not.toContain("dataLayer");
    expect(twinInMain).toBe(twin);
  });
});

describe("the demo app", () => {
  // The demo is another Worker. Its pages come from src/pages/layout.ts, and
  // public/ holds its _headers and assets.
  it("holds no tag", () => {
    const sources = ["src/", "public/"].flatMap((d) => walk(`${REPO}apps/demo/${d}`, () => true));
    expect(sources.length).toBeGreaterThan(20);
    const tagged = sources.filter((p) => {
      const text = readFileSync(p, "utf8");
      return [TAG_CONTAINER_ID, "googletagmanager", "gtag("].some((s) => text.includes(s));
    });
    expect(tagged).toEqual([]);
  });
});
