import { existsSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { checkPromptPages } from "../scripts/check-prompt-pages.ts";
import { docsPages } from "../scripts/lib/load.ts";
import type { Page } from "../scripts/lib/markdown.ts";
import { DIST } from "../scripts/lib/paths.ts";
import { promptBlock, withBlock } from "../scripts/lib/prompt-blocks.ts";
import { promptTexts } from "../scripts/lib/prompts.ts";
import { PROMPT_HEADING, PROMPTS } from "../src/data/prompts.ts";

// Plan "agent docs and quickstarts" Task 3. The check reads the real tree, so
// each case below holds the output of `node scripts/write-prompts.ts`.

const texts = promptTexts();
const pages = docsPages();

function run(list: readonly Page[]) {
  return checkPromptPages({ rows: PROMPTS, texts, pages: list });
}

/** The pages with one page source changed by `edit`. */
function edited(path: string, edit: (source: string) => string): Page[] {
  let found = false;
  const out = pages.map((p) => {
    if (p.path !== path) return p;
    found = true;
    return { ...p, source: edit(p.source) };
  });
  if (!found) throw new Error(`no page ${path}`);
  return out;
}

describe("check-prompt-pages", () => {
  it("case 1: puts each block between What it does and Before you start", () => {
    const r = run(pages);
    expect(r.failures).toEqual([]);
    // The second wave adds 26 prompts, each with one block on its own guide: 29 -> 55.
    expect(r.counts).toEqual({ prompts: 55, blocks: 55, index_rows: 55 });
    for (const row of PROMPTS) {
      const page = pages.find((p) => `/${p.path.replace(/\.mdx?$/, "")}/` === row.host);
      const lines = (page?.source ?? "").split("\n");
      const what = lines.findIndex((l) => l.startsWith("**What it does:**"));
      const head = lines.indexOf(`## ${PROMPT_HEADING}`);
      const before = lines.indexOf("## Before you start");
      expect(what, row.id).toBeGreaterThan(-1);
      expect(head, row.id).toBeGreaterThan(what);
      expect(before, row.id).toBeGreaterThan(head);
      expect(
        lines.filter((l) => l === `## ${PROMPT_HEADING}`),
        row.id,
      ).toHaveLength(1);
    }
  });

  it("case 2: refuses a hand edit of one word in the fence", () => {
    const list = edited("docs/guides/passkeys.mdx", (s) =>
      s.replace("Read the guide", "Skim the guide"),
    );
    expect(run(list).failures).toEqual([
      "guides/passkeys.mdx: the prompt block differs from its source; run `node scripts/write-prompts.ts` in apps/site",
    ]);
  });

  it("case 3: refuses a block with no row", () => {
    const row = PROMPTS.find((r) => r.id === "passkeys");
    if (row === undefined) throw new Error("the row passkeys is missing");
    const list = edited("docs/guides/hooks.mdx", (s) => withBlock(s, promptBlock(row, "x")));
    expect(run(list).failures).toEqual([
      "guides/hooks.mdx holds a prompt block, and no row names the page; run `node scripts/write-prompts.ts` in apps/site to remove it",
    ]);
  });

  it("case 4: refuses a lost index row", () => {
    const list = edited("docs/reference/prompts.md", (s) =>
      s
        .split("\n")
        .filter((l) => !l.includes("(/prompts/scim.txt)"))
        .join("\n"),
    );
    expect(run(list).failures).toEqual(["reference/prompts.md lacks the prompt scim"]);
  });

  it("refuses a page with no block, a missing host page, and a changed index", () => {
    const noBlock = edited("docs/guides/scim.mdx", (s) =>
      s.replace(/## Ask your agent[\s\S]*?(?=## Before you start)/, ""),
    );
    expect(run(noBlock).failures).toEqual(["guides/scim.mdx lacks the prompt block"]);
    const gone = pages.filter((p) => p.path !== "docs/guides/scim.mdx");
    expect(run(gone).failures).toEqual(["scim: no page /docs/guides/scim/ holds the prompt"]);
    const index = edited("docs/reference/prompts.md", (s) => `${s}\nA stray line.\n`);
    expect(run(index).failures).toEqual([
      "reference/prompts.md differs from its source; run `node scripts/write-prompts.ts` in apps/site",
    ]);
  });

  it("refuses a second block on one page", () => {
    const list = edited("docs/guides/scim.mdx", (s) => `${s}\n## Ask your agent\n\nMore.\n`);
    expect(run(list).failures).toEqual(["guides/scim.mdx holds the prompt block 2 times"]);
  });

  it("case 5: is stable, so a second run of the generator changes nothing", () => {
    for (const row of PROMPTS) {
      const page = pages.find((p) => `/${p.path.replace(/\.mdx?$/, "")}/` === row.host);
      const text = texts.get(row.id) ?? "";
      const block = promptBlock(row, text);
      expect(withBlock(page?.source ?? "", block), row.id).toBe(page?.source);
    }
  });

  it("case 6: keeps the twin and the copy button", () => {
    const html = `${DIST}docs/guides/passkeys/index.html`;
    const twin = `${DIST}docs/guides/passkeys/index.md`;
    expect(existsSync(html), "the build must run before this test").toBe(true);
    const text = texts.get("passkeys") ?? "";
    expect(readFileSync(twin, "utf8")).toContain(text);
    const page = readFileSync(html, "utf8");
    // Expressive Code writes one frame for each fence, and a copy button in it.
    const frames = page.match(/<div class="expressive-code">/g)?.length ?? 0;
    const copies = [...page.matchAll(/data-code="([^"]*)"/g)].map((m) => m[1] ?? "");
    expect(frames).toBeGreaterThan(0);
    expect(copies).toHaveLength(frames);
    // The button of the prompt frame copies the whole text: Expressive Code
    // writes a line feed as U+007F and escapes each other character.
    const decoded = copies.map((c) =>
      c
        .replace(/\u007f/g, "\n")
        .replace(/&#x([0-9a-f]+);/gi, (_m, h: string) =>
          String.fromCodePoint(Number.parseInt(h, 16)),
        )
        .replace(/&amp;/g, "&"),
    );
    expect(decoded).toContain(text);
    // A long step wraps: the text fence has the wrap setting of the site config.
    expect(page).toContain('<pre data-language="text" class="wrap"');
  });
});
