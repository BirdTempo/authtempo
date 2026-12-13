// The agent files of the site build (plan 11e). `astro build` writes dist;
// this step then writes dist/agent/index.json from the page sources, in the
// sidebar order of the built home page. It validates the index with the
// format's own parser before the write, so the server never loads a file
// that its parser refuses. From the index it writes the .md twin of each
// page, llms.txt, and llms-full.txt. It also writes the .md twin of each root
// page from the main of the built page (Task 4 of the site update), and lists
// it under Site. The root pages stay out of the index: its format is the one
// of the released @authtempo/mcp, with docs pages only. It runs before the checks, which read its output.
// It has no guard on its own path. Through a link, such a guard is false,
// and the build stops with exit 0 (Task 4 review m-2). The tests import lib/agent-files.ts.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { parseAgentIndex } from "@authtempo/mcp/index-format";
import { FORBIDDEN_TERMS } from "./check-terms.ts";
import { bindingsOf, buildAgentIndex, sidebarGroups, sidebarOrder, termsOf } from "./lib/agent.ts";
import { buildAgentFiles } from "./lib/agent-files.ts";
import { commitOf } from "./lib/commit.ts";
import { countedPaths, writeCountManifest } from "./lib/count-manifest.ts";
import { EXPORT_ENTRIES, SDK_PACKAGES } from "./lib/entries.ts";
import { docsPages, rootPages } from "./lib/load.ts";
import { DIST, DOCS, REPO } from "./lib/paths.ts";
import { buildPromptFiles } from "./lib/prompt-files.ts";
import { promptTexts } from "./lib/prompts.ts";
import { rootPathOf, siteTwin } from "./lib/site-twins.ts";

const home = readFileSync(`${DIST}docs/index.html`, "utf8");
const index = buildAgentIndex(docsPages(), sidebarOrder(home), {
  // The release copy has no .git: lib/commit.ts reads the commit that git archive wrote.
  commit: commitOf(REPO),
  readFile: (path) => readFileSync(resolve(DOCS, path), "utf8"),
  terms: termsOf(FORBIDDEN_TERMS),
  bindings: bindingsOf(EXPORT_ENTRIES, SDK_PACKAGES),
  groups: sidebarGroups(home),
});
const text = `${JSON.stringify(index, null, 2)}\n`;
parseAgentIndex(text);

const { pages, sections } = index.header;
if (pages === 0 || sections === 0) {
  console.error(`build-agent: FAIL pages=${pages} sections=${sections}`);
  process.exit(1);
}
// The twin of each root page. siteTwin throws on an element that it has no rule for.
const site = [...rootPages()].map(([file, html]) => siteTwin(html, rootPathOf(file)));
if (site.length === 0) {
  console.error(`build-agent: FAIL pages=${pages} sections=${sections} site=0`);
  process.exit(1);
}
mkdirSync(`${DIST}agent/`, { recursive: true });
writeFileSync(`${DIST}agent/index.json`, text);
const { twins } = buildAgentFiles(index, DIST, site);
// The prompt files that llms.txt lists (Task 2 of the agent quickstarts).
const texts = promptTexts();
const { prompts } = buildPromptFiles(DIST, texts);
if (prompts === 0) {
  console.error(`build-agent: FAIL pages=${pages} sections=${sections} prompts=0`);
  process.exit(1);
}
// The manifest of the counted files: the Worker counts only these paths
// (plan 2026-12-12-site-analytics, ruling G3). check-count-manifest holds it to dist.
const counted = countedPaths({ index, site, promptIds: [...texts.keys()] });
writeCountManifest(DIST, counted);
console.log(
  `build-agent: PASS pages=${pages} sections=${sections} site=${site.length} twins=${twins} prompts=${prompts} counted=${counted.length}`,
);
