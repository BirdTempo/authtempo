// Plan "agent docs and quickstarts" Task 2, ruling Q8. Each prompt is
// Simplified Technical English, so check-terms and check-sentences read it.
// An agent that searches the docs for a forbidden word finds nothing, so a
// prompt must use the approved term too.
import { promptFile } from "../../src/data/prompts.ts";
import type { Page } from "./markdown.ts";
import { promptTexts } from "./prompts.ts";

/**
 * Each prompt text as a plain page with the path prompts/<id>.txt. A plain
 * page has no frontmatter, so a failure names the real line of the text.
 */
export function promptProsePages(texts: ReadonlyMap<string, string> = promptTexts()): Page[] {
  return [...texts].map(([id, text]) => ({
    path: promptFile(id),
    source: `${text}\n`,
    plain: true,
  }));
}
