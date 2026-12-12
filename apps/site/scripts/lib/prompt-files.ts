// Plan "agent docs and quickstarts" Task 2. The build writes each prompt as
// a plain text file, dist/prompts/<id>.txt, so a person can give an agent one
// URL. llms.txt lists each file under "## Prompts". The text comes from the
// one builder (lib/prompts.ts), and check-prompts holds each file to it.
import { mkdirSync, writeFileSync } from "node:fs";
import { PROMPTS, promptFile, promptUrl } from "../../src/data/prompts.ts";
import { promptTexts } from "./prompts.ts";

/**
 * Writes dist/prompts/<id>.txt for each text, with one final line feed. The
 * builder gives a text with no final line feed. `dist` is a folder path with
 * a trailing slash. It gives the number of files.
 */
export function buildPromptFiles(
  dist: string,
  texts: ReadonlyMap<string, string> = promptTexts(),
): { prompts: number } {
  if (texts.size === 0) return { prompts: 0 };
  mkdirSync(`${dist}prompts/`, { recursive: true });
  for (const [id, text] of texts) writeFileSync(`${dist}${promptFile(id)}`, `${text}\n`);
  return { prompts: texts.size };
}

/**
 * The lines of "## Prompts" in llms.txt, in the order of PROMPTS: the title,
 * the URL of the file, and the first line of the text.
 */
export function promptItems(texts: ReadonlyMap<string, string> = promptTexts()): string[] {
  return PROMPTS.map((r) => {
    const first = (texts.get(r.id) ?? "").split("\n")[0] ?? "";
    return `- [${r.title}](${promptUrl(r.id)}): ${first}`;
  });
}
