// Ruling 14 of the plan 11b lane: no deploy ships a dist without the written
// headers. wrangler.jsonc names this file as its build command, so wrangler
// runs it before each deploy, each dry run, and each dev start. It runs
// check-csp on dist: a dist from `astro build` alone still holds
// _headers.template and no _headers, and fails here. It also runs check-feed,
// so a dist with no valid dist/feed.xml fails (plan 11b Task 7). Since plan
// 2026-12-12-site-analytics Task 4 the site has a Worker script. So the guard
// also runs check-worker-config on wrangler.jsonc (the script runs for the
// agent paths only, and vars hold no secret) and check-count-manifest on the
// list of the counted files that the bundle reads. In the static form of
// wrangler.jsonc (no Worker script) no bundle reads that list, so the guard
// prints check-count-manifest as PASS static=1 with an exempt line. The fifth
// report, check-container, reads the published tag container and refuses the
// deploy when the settings differ from the page "Analytics on this site"
// (ruling G5; scripts/lib/guard.ts says when it runs). The last line names the
// next step: the build, the template, the config, the container, or the feed data.
// The guard reads apps/site/wrangler.jsonc only: a deploy with `--config` and
// another file is not held by it (final review M10). The runbook deploys with
// the default file.
import { existsSync, readFileSync } from "node:fs";
import { FEED_START, RELEASE_DATES } from "../src/data/releases.ts";
import { REPO_ROOT } from "../src/data/repo.ts";
import { ASSETS_IGNORE, MANIFEST_FILE } from "./check-count-manifest.ts";
import { readChangelogs, readVersions } from "./lib/feed.ts";
import {
  containerGate,
  containerGateDecision,
  containerLoadable,
  distMissing,
  guardHint,
  guardReports,
  readConfig,
  SITE_CHECK_ARG,
} from "./lib/guard.ts";
import { distFiles, distPages } from "./lib/load.ts";
import { DIST, SITE } from "./lib/paths.ts";
import { summaryLine } from "./lib/report.ts";

// The folder first: each read below throws on a missing dist.
const missing = distMissing(existsSync(DIST));
if (missing !== null) {
  console.error(`guard-deploy: FAIL ${missing}`);
  process.exit(1);
}
// wrangler.jsonc as wrangler reads it, with comments and trailing commas. A
// text that does not parse stops here with a FAIL line, not with a stack.
const { config, failure } = readConfig(readFileSync(`${SITE}wrangler.jsonc`, "utf8"));
if (failure !== null) {
  console.error(`guard-deploy: FAIL ${failure}`);
  process.exit(1);
}
const read = (file: string) =>
  existsSync(`${DIST}${file}`) ? readFileSync(`${DIST}${file}`, "utf8") : null;
const headers = read("_headers");
const feed = read("feed.xml");
/** A JSON text, parsed; a text that is not JSON stays text, and the check fails its form. */
const parsed = (text: string | null): unknown => {
  if (text === null) return null;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return text;
  }
};
const pages = distPages();
const offline = guardReports({
  pages,
  headers,
  files: distFiles(),
  feed: {
    feed,
    versions: readVersions(REPO_ROOT),
    changelogs: readChangelogs(REPO_ROOT),
    dates: RELEASE_DATES,
    start: FEED_START,
  },
  config,
  manifest: parsed(read(MANIFEST_FILE)),
  ignore: read(ASSETS_IGNORE),
});
// The fifth report: the container gate (ruling G5). It reads the published
// container unless no container can load on the build, the command is
// `wrangler dev`, or the build command of the site check passed SITE_CHECK_ARG
// (lib/guard.ts says why). A skipped gate prints SKIP and the reason.
const gate = await containerGate(
  containerGateDecision({
    loadable: containerLoadable(pages, headers),
    wranglerCommand: process.env.WRANGLER_COMMAND,
    siteCheck: process.argv.slice(2).includes(SITE_CHECK_ARG),
  }),
  fetch,
);
const reports = [...offline, gate.report];
for (const r of reports) {
  console.log(`guard-deploy: ${summaryLine(r)}`);
  for (const e of r.exempt ?? []) console.log(`guard-deploy: ${r.name}: exempt: ${e}`);
}
for (const line of gate.lines) console.log(`guard-deploy: ${line}`);
const failures = reports.flatMap((r) => r.failures.map((f) => `${r.name}: ${f}`));
for (const f of failures) console.error(`guard-deploy: ${f}`);
if (failures.length > 0) {
  console.error(`guard-deploy: FAIL ${guardHint({ reports, headers, feed })}`);
  process.exit(1);
}
