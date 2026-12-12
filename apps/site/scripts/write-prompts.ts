// Writes the prompt block of each host page, and the page reference/prompts.md,
// from the one builder (scripts/lib/prompts.ts): `node scripts/write-prompts.ts`.
// With `--check` it writes nothing and exits 1 on a difference. Run it after a
// change of src/data/prompts.ts or of a file in prompts/. It also removes the
// block of a page that no row names. check-prompt-pages fails while a page
// differs from the builder. The script `pnpm write:prompts` of apps/site runs it.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { PROMPTS, PROMPTS_PAGE } from "../src/data/prompts.ts";
import { docsPages } from "./lib/load.ts";
import { DOCS } from "./lib/paths.ts";
import { promptBlock, promptsIndexMarkdown, staleBlocks, withBlock } from "./lib/prompt-blocks.ts";
import { promptTexts } from "./lib/prompts.ts";

/** The source file of a docs URL path: `/docs/x/` is `x.md` or `x.mdx` under the content folder. */
function sourceFile(url: string): string {
  const base = `${DOCS}${url.replace(/^\/|\/$/g, "")}`;
  const found = [`${base}.md`, `${base}.mdx`].find((f) => existsSync(f));
  if (found === undefined) throw new Error(`no page source for ${url}`);
  return found;
}

const check = process.argv.includes("--check");
const texts = promptTexts();
const changed: string[] = [];

function put(file: string, next: string): void {
  if (readFileSync(file, "utf8") === next) return;
  changed.push(file.slice(DOCS.length));
  if (!check) writeFileSync(file, next);
}

for (const row of PROMPTS) {
  const text = texts.get(row.id);
  if (text === undefined) throw new Error(`the builder gives no text for ${row.id}`);
  const file = sourceFile(row.host);
  put(file, withBlock(readFileSync(file, "utf8"), promptBlock(row, text)));
}
put(sourceFile(PROMPTS_PAGE), promptsIndexMarkdown(PROMPTS));
// A row that left PROMPTS leaves its block on the old host page. Remove it.
for (const [path, next] of staleBlocks(docsPages(), PROMPTS)) put(`${DOCS}${path}`, next);

for (const f of changed) console.log(`write-prompts: ${check ? "differs" : "wrote"} ${f}`);
console.log(
  `write-prompts: ${PROMPTS.length} prompts, ${changed.length} pages ${check ? "differ" : "changed"}`,
);
if (check && changed.length > 0) process.exit(1);
