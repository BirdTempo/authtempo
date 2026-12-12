import { describe, expect, it } from "vitest";
import { checkDescriptions, DESCRIPTION_MAX } from "../scripts/check-descriptions.ts";
import { distPages } from "../scripts/lib/load.ts";

/** A built page with the given description metas. */
function page(...descriptions: string[]): string {
  const metas = descriptions.map((d) => `<meta name="description" content="${d}">`).join("");
  return `<!DOCTYPE html><html><head><meta charset="utf-8">${metas}<meta property="og:description" content="Other."></head><body><main><h1>T</h1></main></body></html>`;
}

const NOT_FOUND =
  "404.html: Starlight gives the not-found page no description meta, and no search result shows it";

describe("checkDescriptions", () => {
  // Case 7 of Task 4: brand spec 13 asks for a description under 160 characters.
  it("passes 159 characters and fails 160", () => {
    expect(DESCRIPTION_MAX).toBe(159);
    const ok = checkDescriptions(new Map([["index.html", page("a".repeat(159))]]));
    expect(ok.failures).toEqual([]);
    expect(ok.counts).toEqual({ pages: 1, longest: 159 });
    const long = checkDescriptions(
      new Map([
        ["index.html", page("a".repeat(159))],
        ["docs/start/index.html", page("b".repeat(160))],
      ]),
    );
    expect(long.failures).toEqual([
      "docs/start/index.html: the description has 160 characters; the limit is 159 (brand spec 13: under 160)",
    ]);
  });

  it("counts characters after the entities, not bytes", () => {
    // 156 letters, one &amp; (one character), and one é (two bytes): 158 characters.
    const r = checkDescriptions(
      new Map([["pricing/index.html", page(`${"a".repeat(156)}&amp;é`)]]),
    );
    expect(r.failures).toEqual([]);
    expect(r.counts.longest).toBe(158);
  });

  it("fails a page with no description, an empty one, or two", () => {
    const r = checkDescriptions(
      new Map([
        ["agents/index.html", page()],
        ["features/index.html", page("")],
        ["docs/faq/index.html", page("One.", "Two.")],
      ]),
    );
    expect(r.failures).toEqual([
      "agents/index.html has no description meta",
      "features/index.html: the description is empty",
      "docs/faq/index.html has 2 description metas",
    ]);
  });

  it("exempts the not-found page when it has no description, with the reason", () => {
    const r = checkDescriptions(
      new Map([
        ["404.html", page()],
        ["index.html", page("Home.")],
      ]),
    );
    expect(r.failures).toEqual([]);
    expect(r.exempt).toEqual([NOT_FOUND]);
    // A description on the not-found page is held to the same limit.
    const long = checkDescriptions(new Map([["404.html", page("c".repeat(160))]]));
    expect(long.failures).toHaveLength(1);
    expect(long.exempt).toEqual([]);
  });

  it("fails at zero pages", () => {
    expect(checkDescriptions(new Map()).failures).toEqual(["read 0 pages"]);
  });

  it("passes on each root and docs page of the build", () => {
    const pages = distPages();
    const r = checkDescriptions(pages);
    expect(r.failures).toEqual([]);
    expect(r.counts.pages).toBe(pages.size);
    expect(r.counts.longest).toBeLessThan(160);
  });
});
