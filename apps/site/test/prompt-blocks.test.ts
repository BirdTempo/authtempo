import { describe, expect, it } from "vitest";
import {
  promptBlock,
  promptsIndexMarkdown,
  staleBlocks,
  WRITE_COMMAND,
  withBlock,
  withoutBlock,
} from "../scripts/lib/prompt-blocks.ts";
import { promptTexts } from "../scripts/lib/prompts.ts";
import { PROMPT_HEADING, PROMPTS } from "../src/data/prompts.ts";

// Plan "agent docs and quickstarts" Task 3. The block of a prompt on its host
// page, the replacement of a block, and the index page.

const ROW = PROMPTS.find((r) => r.id === "passkeys");
if (ROW === undefined) throw new Error("the row passkeys is missing");

const PAGE = [
  "---",
  "title: T",
  "---",
  "",
  "**For:** a person.",
  "",
  "**What it does:** a thing.",
  "",
  "## Before you start",
  "",
  "- An item.",
  "",
  "## Next",
  "",
  "- [A](/docs/a/)",
  "",
].join("\n");

describe("promptBlock", () => {
  it("gives the heading, the sentence with both links, and the text in a text fence", () => {
    const block = promptBlock(ROW, "line one\nline two");
    const lines = block.split("\n");
    expect(lines[0]).toBe(`## ${PROMPT_HEADING}`);
    expect(block).toContain(
      "Paste this prompt into your coding agent. The same text is at [`/prompts/passkeys.txt`](/prompts/passkeys.txt). [Prompts for a coding agent](/docs/reference/prompts/) lists each prompt.",
    );
    expect(lines.slice(-4)).toEqual(["```text", "line one", "line two", "```"]);
  });

  it("makes the fence longer than each backtick run of the text", () => {
    const block = promptBlock(ROW, "run ``` and ```` here");
    const lines = block.split("\n");
    expect(lines.at(-3)).toBe("`````text");
    expect(lines.at(-1)).toBe("`````");
  });
});

describe("withBlock", () => {
  const block = promptBlock(ROW, "text one");

  it("puts the block before Before you start when the page has none", () => {
    const out = withBlock(PAGE, block);
    expect(out).toBe(PAGE.replace("## Before you start", `${block}\n\n## Before you start`));
  });

  it("replaces a block up to the next H2 and keeps the rest", () => {
    const once = withBlock(PAGE, block);
    const next = withBlock(once, promptBlock(ROW, "text two"));
    expect(next).toContain("text two");
    expect(next).not.toContain("text one");
    expect(next.split("## Ask your agent").length).toBe(2);
    expect(next.endsWith("## Next\n\n- [A](/docs/a/)\n")).toBe(true);
  });

  it("is stable: a second run changes nothing", () => {
    const once = withBlock(PAGE, block);
    expect(withBlock(once, block)).toBe(once);
  });

  it("does not end the block at an H2 line inside the fence", () => {
    const text = "step\n## not a heading\nstep two";
    const b = promptBlock(ROW, text);
    const once = withBlock(PAGE, b);
    expect(withBlock(once, b)).toBe(once);
    const edited = withBlock(once, promptBlock(ROW, "short"));
    expect(edited).not.toContain("not a heading");
  });

  it("takes the heading outside a fence, not a fenced example of it", () => {
    const fenced = PAGE.replace(
      "## Before you start",
      "```text\n## Ask your agent\nexample\n```\n\n## Before you start",
    );
    const out = withBlock(fenced, block);
    expect(out).toContain("```text\n## Ask your agent\nexample\n```");
    expect(out.indexOf(block)).toBeGreaterThan(out.indexOf("example"));
    expect(withBlock(out, block)).toBe(out);
  });

  it("throws when the page has neither the heading nor Before you start", () => {
    expect(() => withBlock("**For:** x\n", block)).toThrow(/Before you start/);
  });
});

describe("withoutBlock and staleBlocks", () => {
  const block = promptBlock(ROW, "text one");

  it("removes the block and keeps the rest", () => {
    expect(withoutBlock(withBlock(PAGE, block))).toBe(PAGE);
    expect(withoutBlock(PAGE)).toBe(PAGE);
  });

  it("gives the pages that no row names, and only those", () => {
    const host = { path: "docs/guides/passkeys.mdx", source: withBlock(PAGE, block) };
    const stray = { path: "docs/guides/hooks.mdx", source: withBlock(PAGE, block) };
    const clean = { path: "docs/guides/other.mdx", source: PAGE };
    const out = staleBlocks([host, stray, clean], PROMPTS);
    expect([...out.keys()]).toEqual(["docs/guides/hooks.mdx"]);
    expect(out.get("docs/guides/hooks.mdx")).toBe(PAGE);
  });

  it("names the full command of the generator", () => {
    expect(WRITE_COMMAND).toBe("node scripts/write-prompts.ts");
  });
});

describe("promptsIndexMarkdown", () => {
  const page = promptsIndexMarkdown(PROMPTS);

  it("holds one table row for each prompt, with its guide and its text file", () => {
    for (const r of PROMPTS) {
      const row = page
        .split("\n")
        .filter((l) => l.startsWith("|") && l.includes(`(/prompts/${r.id}.txt)`));
      expect(row, r.id).toHaveLength(1);
      expect(row[0]).toContain(r.title);
      expect(row[0]).toContain(`(${r.host})`);
    }
    expect(page.split("\n").filter((l) => l.includes("(/prompts/"))).toHaveLength(PROMPTS.length);
  });

  it("is a whole page with the template parts", () => {
    expect(page.startsWith("---\ntitle: Prompts for a coding agent\n")).toBe(true);
    for (const part of ["**For:**", "**What it does:**", "## Before you start", "## Next"])
      expect(page).toContain(part);
    expect(page.endsWith("\n")).toBe(true);
  });

  it("builds the texts of all rows", () => {
    expect(promptTexts().size).toBe(PROMPTS.length);
  });
});
