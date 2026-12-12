import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { checkTerms } from "../scripts/check-terms.ts";
import { agentMarkdown } from "../scripts/lib/agent.ts";
import { docsPages } from "../scripts/lib/load.ts";
import { buildPromptFiles, promptItems } from "../scripts/lib/prompt-files.ts";
import { promptProsePages } from "../scripts/lib/prompt-prose.ts";
import { promptTexts } from "../scripts/lib/prompts.ts";
import { prosePages } from "../scripts/lib/prose.ts";
import { PROMPTS, promptFile, promptUrl } from "../src/data/prompts.ts";

// Plan "agent docs and quickstarts" Task 2. The build writes each prompt as
// dist/prompts/<id>.txt, llms.txt lists each one, and the prose checks read each one.

const temps: string[] = [];
afterEach(() => {
  for (const t of temps.splice(0)) rmSync(t, { recursive: true, force: true });
});

describe("buildPromptFiles", () => {
  it("writes the text of the builder with one final line feed for each row", () => {
    const dist = `${mkdtempSync(join(tmpdir(), "prompt-files-"))}/`;
    temps.push(dist);
    // 29 prompts of the first wave and 26 of the second.
    expect(buildPromptFiles(dist)).toEqual({ prompts: 55 });
    const texts = promptTexts();
    expect(readdirSync(`${dist}prompts/`).sort()).toEqual(PROMPTS.map((r) => `${r.id}.txt`).sort());
    for (const r of PROMPTS)
      expect(readFileSync(`${dist}${promptFile(r.id)}`, "utf8"), r.id).toBe(`${texts.get(r.id)}\n`);
  });

  it("writes no file and gives 0 for no text", () => {
    const dist = `${mkdtempSync(join(tmpdir(), "prompt-files-"))}/`;
    temps.push(dist);
    expect(buildPromptFiles(dist, new Map())).toEqual({ prompts: 0 });
  });
});

describe("promptItems", () => {
  it("gives one llms.txt line for each row: the title, the URL, and the first line of the text", () => {
    const texts = promptTexts();
    const items = promptItems();
    expect(items).toHaveLength(55);
    expect(items[1]).toBe(
      `- [Add passkeys](${promptUrl("passkeys")}): ${(texts.get("passkeys") ?? "").split("\n")[0]}`,
    );
    expect(items.map((l) => /\]\((\S+)\)/.exec(l)?.[1])).toEqual(
      PROMPTS.map((r) => promptUrl(r.id)),
    );
  });
});

describe("the agent markdown", () => {
  it("makes a /prompts/ link absolute, as it does a /docs/ link", () => {
    const page = {
      path: "docs/x.md",
      source:
        "---\ntitle: X\ndescription: Y.\n---\n\nThe text is at [the file](/prompts/passkeys.txt). See [Z](/docs/z/).\n",
    };
    expect(agentMarkdown(page, () => "")).toContain(
      "[the file](https://authtempo.com/prompts/passkeys.txt). See [Z](https://authtempo.com/docs/z/).",
    );
  });
});

describe("promptProsePages", () => {
  it("gives each prompt as a plain page, and prosePages() holds each one", () => {
    const pages = promptProsePages();
    expect(pages.map((p) => p.path)).toEqual(PROMPTS.map((r) => promptFile(r.id)));
    expect(pages.every((p) => p.plain === true)).toBe(true);
    const all = prosePages().map((p) => p.path);
    for (const r of PROMPTS) expect(all, r.id).toContain(promptFile(r.id));
  });

  it("lets check-terms find a forbidden word in a prompt", () => {
    const texts = new Map(promptTexts());
    texts.set("teams", `${texts.get("teams")}\nThe login page stays.`);
    const glossary = docsPages().filter((p) => p.path === "docs/reference/glossary.md");
    expect(glossary).toHaveLength(1);
    const r = checkTerms([...glossary, ...promptProsePages(texts)]);
    expect(r.failures).toHaveLength(1);
    expect(r.failures[0]).toMatch(/^prompts\/teams\.txt:\d+: "login" is forbidden/);
  });
});
