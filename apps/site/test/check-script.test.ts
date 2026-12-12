import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { checkScript, scriptHash } from "../scripts/check-script.ts";
import { SITE } from "../scripts/lib/paths.ts";
import { TAG_SRC, tagSetupText } from "../src/data/site-analytics.ts";

const toggle = readFileSync(`${SITE}src/scripts/theme-toggle.js`, "utf8");
const setup = tagSetupText();
const TAG = `<script async src="${TAG_SRC}"></script>`;
// Brand spec 12 and 19 (amended 2026-12-12): the toggle, the tag setup, then the tag.
const home = `<html><head><script>${toggle}</script><script>${setup}</script>${TAG}</head><body></body></html>`;
const pages = (html: string) => new Map([["index.html", html]]);
const check = (rootPages: Map<string, string>, t = toggle, s = setup) =>
  checkScript({ toggle: t, setup: s, tagSrc: TAG_SRC, rootPages });

/**
 * One line that each forbidden pattern must catch, with the pattern as the
 * failure line prints it. The list is typed here, not read from the check.
 */
const FORBIDDEN_SAMPLES: readonly [sample: string, pattern: string][] = [
  ['fetch("/x");', "/\\bfetch\\s*\\(/"],
  ["new XMLHttpRequest();", "/XMLHttpRequest/"],
  ['navigator.sendBeacon("/x", d);', "/sendBeacon/"],
  ["new WebSocket(u);", "/WebSocket/"],
  ['import("/x.js");', "/\\bimport\\b/"],
  ['const u = "https:" + h;', "/https?:/"],
  ['eval("x");', "/\\beval\\s*\\(/"],
  ['new Function("x");', "/new\\s+Function/"],
  ['document.write("x");', "/document\\.write/"],
  ['el.innerHTML = "x";', "/innerHTML/"],
  ['const u = "//h/x.js";', "/\\/\\//"],
  ["new Image().src = u;", "/\\bImage\\b/"],
  ["new EventSource(u);", "/EventSource/"],
  ['document.createElement("script");', "/createElement/"],
  ['el.insertAdjacentHTML("beforeend", x);', "/insertAdjacentHTML/"],
  ["location.href = u;", "/\\blocation\\b/"],
  ["open(u);", "/\\bopen\\s*\\(/"],
  ['setTimeout("x()", 1);', "/set(?:Timeout|Interval)\\s*\\(\\s*[\"'`]/"],
  ["setInterval('x()', 1);", "/set(?:Timeout|Interval)\\s*\\(\\s*[\"'`]/"],
];

describe("scriptHash", () => {
  it("prints the CSP source form of the SHA-256 of a text", () => {
    expect(scriptHash("")).toBe("sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=");
    expect(scriptHash("window.x = 1;")).toBe("sha256-U1BU0BfAhaBREBgsEDDctSYokOF3U7hQUIj6mrtukfw=");
  });
});

describe("checkScript", () => {
  it("passes a root page with the toggle, the tag setup, and the tag", () => {
    const r = check(pages(home));
    expect(r.failures).toEqual([]);
    expect(r.counts).toEqual({ pages: 1, scripts: 3, data_scripts: 0, lines: 29, setup_lines: 5 });
    expect(r.exempt).toEqual([
      `src/scripts/theme-toggle.js ${scriptHash(toggle)}: the theme toggle of brand spec 12`,
      `src/data/site-analytics.ts ${scriptHash(setup)}: the tag setup of brand spec 19, amended 2026-12-12`,
      `${TAG_SRC}: the tag of brand spec 19, amended 2026-12-12`,
    ]);
  });

  it("fails a fourth inline script", () => {
    const r = check(pages(home.replace("</body>", "<script>window.x = 1;</script></body>")));
    expect(r.failures).toEqual([
      "index.html has 4 script elements; a root page has three",
      `index.html has an inline script ${scriptHash("window.x = 1;")}, which is not the theme toggle or the tag setup`,
    ]);
  });

  // Row 3.
  it("refuses a changed setup, with the page and the hash", () => {
    const changed = `${setup}\nwindow.x = 1;`;
    const r = check(
      pages(home.replace(`<script>${setup}</script>`, `<script>${changed}</script>`)),
    );
    expect(r.failures).toEqual([
      `index.html has an inline script ${scriptHash(changed)}, which is not the theme toggle or the tag setup`,
    ]);
  });

  // Row 4.
  it("refuses a second tag", () => {
    const r = check(pages(home.replace(TAG, `${TAG}${TAG}`)));
    expect(r.failures).toEqual(["index.html has 4 script elements; a root page has three"]);
  });

  // Row 5.
  it.each([
    [`<script defer src="${TAG_SRC}"></script>`, `defer src="${TAG_SRC}"`],
    [
      `<script async src="${TAG_SRC}" nonce="r4nd0m"></script>`,
      `async src="${TAG_SRC}" nonce="r4nd0m"`,
    ],
    [`<script src="${TAG_SRC}" async></script>`, `src="${TAG_SRC}" async`],
  ])("refuses the tag as %s", (tag, attrs) => {
    const r = check(pages(home.replace(TAG, tag)));
    expect(r.failures).toEqual([
      `index.html has the tag with the attributes ${attrs}; the tag has exactly async src="${TAG_SRC}"`,
    ]);
  });

  it("fails a page with the toggle two times and no setup", () => {
    const r = check(pages(home.replace(`<script>${setup}</script>`, `<script>${toggle}</script>`)));
    expect(r.failures).toEqual([
      "index.html holds the toggle 2 times, the tag setup 0 times, and the tag 1 time; a root page holds each one time",
    ]);
  });

  it("fails a script file", () => {
    const r = check(pages(home.replace(TAG, '<script src="https://cdn.example/x.js"></script>')));
    expect(r.failures).toEqual([
      `index.html loads the script file https://cdn.example/x.js; a root page loads only ${TAG_SRC}`,
    ]);
  });

  it("fails a script file with a single-quoted src", () => {
    const r = check(pages(home.replace(TAG, "<script src='/x.js'></script>")));
    expect(r.failures).toEqual([
      `index.html loads the script file /x.js; a root page loads only ${TAG_SRC}`,
    ]);
  });

  it("fails an attribute on the toggle tag", () => {
    const r = check(pages(home.replace("<script>", '<script type="module">')));
    expect(r.failures).toEqual([
      'index.html has a script with the attributes type="module"; an inline script has none',
    ]);
  });

  it("fails a toggle of 30 lines", () => {
    const longer = `${toggle}const extra = 1;\n`;
    expect(check(pages(home), longer).failures).toContain(
      "theme-toggle.js has 30 lines; the limit is 29",
    );
  });

  it.each(FORBIDDEN_SAMPLES)("fails a toggle with %s", (sample, pattern) => {
    const r = check(pages(home), `${toggle}${sample}\n`);
    expect(r.failures).toContain(
      `theme-toggle.js matches ${pattern}; the toggle sends nothing and loads nothing`,
    );
  });

  it.each(FORBIDDEN_SAMPLES)("fails a tag setup with %s", (sample, pattern) => {
    const r = check(pages(home), toggle, `${setup}\n${sample}`);
    expect(r.failures).toContain(
      `the tag setup matches ${pattern}; the setup sends nothing and loads nothing`,
    );
  });

  it("fails a tag setup of 41 lines", () => {
    const longer = `${setup}${"\nwindow.x = 1;".repeat(36)}`;
    expect(check(pages(home), toggle, longer).failures).toContain(
      "the tag setup has 41 lines; the limit is 40",
    );
  });

  describe("a JSON-LD data script (site update Task 5)", () => {
    const blocks =
      '[{"@context":"https://schema.org","@type":"SoftwareApplication"},{"@context":"https://schema.org","@type":"Organization"}]';
    const data = `<script type="application/ld+json">${blocks}</script>`;
    const withData = (extra = "") => pages(home.replace("</head>", `${data}${extra}</head>`));

    it("passes the three scripts and one JSON-LD script of two blocks", () => {
      const r = check(withData());
      expect(r.failures).toEqual([]);
      expect(r.counts).toEqual({
        pages: 1,
        scripts: 3,
        data_scripts: 1,
        lines: 29,
        setup_lines: 5,
      });
    });

    it("fails a fourth code script beside the data script", () => {
      const r = check(withData("<script>window.x = 1;</script>"));
      expect(r.failures).toEqual([
        "index.html has 4 script elements; a root page has three",
        `index.html has an inline script ${scriptHash("window.x = 1;")}, which is not the theme toggle or the tag setup`,
      ]);
    });

    it("fails a second JSON-LD script", () => {
      const r = check(withData(data));
      expect(r.failures).toEqual(["index.html has 2 JSON-LD scripts; a root page has at most one"]);
    });

    it.each([
      ['<script type="application/ld+json" defer>{}</script>', 'type="application/ld+json" defer'],
      ['<script type="application/json">{}</script>', 'type="application/json"'],
      ["<script type='application/ld+json'>{}</script>", "type='application/ld+json'"],
    ])("counts %s as code, not data", (tag, attrs) => {
      const r = check(pages(home.replace("</head>", `${tag}</head>`)));
      expect(r.failures).toEqual([
        "index.html has 4 script elements; a root page has three",
        `index.html has a script with the attributes ${attrs}; an inline script has none`,
      ]);
    });

    it("counts a JSON-LD script with a src as a script file", () => {
      const tag = '<script type="application/ld+json" src="/x.json"></script>';
      const r = check(pages(home.replace("</head>", `${tag}</head>`)));
      expect(r.failures).toEqual([
        "index.html has 4 script elements; a root page has three",
        `index.html loads the script file /x.json; a root page loads only ${TAG_SRC}`,
      ]);
    });
  });

  it("fails on zero root pages", () => {
    expect(check(new Map()).failures).toEqual(["read 0 pages", "read 0 scripts"]);
  });
});
