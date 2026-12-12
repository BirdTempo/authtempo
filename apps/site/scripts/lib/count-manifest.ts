// The manifest of the counted files (ruling G3 of the review of Task 3, plan
// 2026-12-12-site-analytics). build-agent.ts writes it after the agent files,
// from the same lists that the writers use. The Worker imports it at bundle
// time through the import "#count-manifest" of package.json, and counts only
// the paths that it lists. check-count-manifest.ts holds it to dist.
import { writeFileSync } from "node:fs";
import type { AgentIndex } from "@authtempo/mcp/index-format";
import { promptFile } from "../../src/data/prompts.ts";
import { ASSETS_IGNORE, MANIFEST_FILE } from "../check-count-manifest.ts";
import { groupFiles, twinFile } from "./agent-files.ts";
import type { SiteTwin } from "./site-twins.ts";

/** The files of the build outside the agent index: robots.txt comes from astro build. */
const FIXED = ["/llms.txt", "/llms-full.txt", "/agent/index.json", "/robots.txt"];

/**
 * The URL path of each agent file of the build, sorted: the fixed files, each
 * group file, the twin of each docs page and of each root page, and each prompt.
 */
export function countedPaths(input: {
  index: AgentIndex;
  site: readonly SiteTwin[];
  promptIds: readonly string[];
}): string[] {
  const paths = [
    ...FIXED,
    ...groupFiles(input.index, input.site).map((g) => `/${g.file}`),
    ...[...input.index.pages, ...input.site].map((p) => `/${twinFile(p.path)}`),
    ...input.promptIds.map((id) => `/${promptFile(id)}`),
  ];
  return [...new Set(paths)].sort();
}

/** Writes the manifest and the ignore file into `dist` (a folder path with a trailing slash). */
export function writeCountManifest(dist: string, paths: readonly string[]): void {
  writeFileSync(`${dist}${MANIFEST_FILE}`, `${JSON.stringify(paths, null, 2)}\n`);
  writeFileSync(`${dist}${ASSETS_IGNORE}`, `${MANIFEST_FILE}\n`);
}
