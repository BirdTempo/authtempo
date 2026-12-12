import { COUNT_PATTERNS, MEASUREMENT_ID } from "../../src/data/site-analytics.ts";
import { checkCountManifest } from "../check-count-manifest.ts";
import { checkCsp } from "../check-csp.ts";
import { checkFeed, type FeedInput } from "../check-feed.ts";
import { checkWorkerConfig, isStaticForm, parseJsonc } from "../check-worker-config.ts";
import type { CheckReport } from "./report.ts";

/** The next step of a dist that the build did not write. */
const BUILD_STEP =
  "run `pnpm --filter @authtempo/site build`; it writes dist/_headers, dist/feed.xml, and dist/count-manifest.json";

/**
 * The checks of the deploy guard (ruling 14 of the plan 11b lane). check-csp
 * holds the written headers. check-feed holds dist/feed.xml (review of Task
 * 7, Low 3). build-feed.ts can fail after write-headers.ts wrote the headers.
 * That dist has no feed, so the footer and head links answer 404.
 * check-worker-config holds wrangler.jsonc: the Worker runs for the count
 * patterns only, and vars hold no secret. check-count-manifest holds the list
 * of the counted files, which the bundle reads, to the dist of the upload
 * (plan 2026-12-12-site-analytics, Task 4 and ruling G3).
 */
export function guardReports(input: {
  pages: ReadonlyMap<string, string>;
  headers: string | null;
  files: ReadonlySet<string>;
  feed: FeedInput;
  /** The parsed wrangler.jsonc. */
  config: unknown;
  /** The parsed dist/count-manifest.json, or null when it is missing. */
  manifest: unknown;
  /** The text of dist/.assetsignore, or null. */
  ignore: string | null;
}): CheckReport[] {
  // In the static form (review I1) no bundle reads the manifest, so the check
  // holds nothing. It says so on an exempt line and does not fail, so a fault
  // of the manifest never stops the way back to static files.
  const manifest: CheckReport = isStaticForm(input.config)
    ? {
        name: "check-count-manifest",
        counts: { static: 1 },
        failures: [],
        exempt: ["the config has no Worker script, so no bundle reads dist/count-manifest.json"],
      }
    : checkCountManifest({ manifest: input.manifest, files: input.files, ignore: input.ignore });
  return [
    checkCsp(input.pages, input.headers, input.files),
    checkFeed(input.feed),
    checkWorkerConfig(input.config, COUNT_PATTERNS, MEASUREMENT_ID),
    manifest,
  ];
}

/**
 * The parsed text of wrangler.jsonc, or a failure line with the next step
 * (review M5). The parser reads comments and trailing commas, as wrangler does.
 */
export function readConfig(
  text: string,
): { config: unknown; failure: null } | { config: null; failure: string } {
  try {
    return { config: parseJsonc(text), failure: null };
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    return {
      config: null,
      failure: `apps/site/wrangler.jsonc is not JSONC (${message}); fix the file, then deploy again`,
    };
  }
}

/**
 * The next step of a failed guard (ruling 16 of the plan 11b lane). A missing
 * written file, a template left in dist, or a manifest of another build asks
 * for the build. A header of a written dist/_headers that fails comes from
 * public/_headers.template, so a new build gives the same fault, and the hint
 * names the template. A fault of wrangler.jsonc needs no build.
 */
export function guardHint(input: {
  reports: readonly CheckReport[];
  headers: string | null;
  feed: string | null;
}): string {
  const failed = (name: string) => input.reports.find((r) => r.name === name)?.failures ?? [];
  const csp = failed("check-csp");
  const unbuilt = csp.some((f) => f.includes("_headers.template") || f.includes("is missing"));
  const manifest = failed("check-count-manifest");
  if (input.headers === null || input.feed === null || unbuilt || manifest.length > 0)
    return BUILD_STEP;
  if (csp.length > 0) return "fix public/_headers.template, then run the build again";
  if (failed("check-worker-config").length > 0)
    return "fix apps/site/wrangler.jsonc as check-worker-config names; no build is needed";
  return "fix RELEASE_DATES or the changelog that check-feed names, then run the build again";
}

/**
 * The failure of a guard with no dist folder, or null when the folder exists.
 * A missing dist stopped the guard with a stack of readdirSync, not a FAIL
 * line (final review D of plan 12j, L2). So the guard reads the folder first.
 */
export function distMissing(exists: boolean): string | null {
  return exists ? null : `apps/site/dist does not exist; ${BUILD_STEP}`;
}
