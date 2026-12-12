import { COUNT_PATTERNS, MEASUREMENT_ID, TAG_SRC } from "../../src/data/site-analytics.ts";
import { checkCountManifest } from "../check-count-manifest.ts";
import { checkCsp } from "../check-csp.ts";
import { checkFeed, type FeedInput } from "../check-feed.ts";
import { checkWorkerConfig, isStaticForm, parseJsonc } from "../check-worker-config.ts";
import { probeContainer } from "./container.ts";
import type { CheckReport } from "./report.ts";

/**
 * The container gate (ruling G5 of the final review of plan
 * 2026-12-12-site-analytics, finding C1). The page "Analytics on this site"
 * states settings of Google Analytics that only the published container
 * shows: the enhanced measurement events and the collection of user-provided
 * data. A sentence is not a control. So the guard reads the container before
 * each deploy and each dry run of a person, and refuses the deploy when the
 * probe fails or cannot read the container.
 *
 * Why the gate is in the guard: wrangler runs the guard as the build command
 * of each `wrangler deploy`, also a dry run, with no flag that skips it
 * (wrangler 4.148.0, runCustomBuild; final review point 4). A step in the
 * runbook, such as `probe-container && wrangler deploy`, is skipped by a
 * person who types `wrangler deploy` alone. The guard is not.
 *
 * When the gate does not run, each case decided by data that a person does
 * not set by accident:
 * - No built page holds the tag: no setting of the container reaches a visitor.
 * - WRANGLER_COMMAND is `dev`: wrangler sets this variable for the build
 *   command and merges it over the environment, so a deploy always gets
 *   `deploy` (wrangler 4.148.0, runCommand, read 2026-12-13). `wrangler dev`
 *   uploads nothing.
 * - GUARD_CONTEXT is SITE_CHECK_CONTEXT: only the dry run of check-deploy.ts
 *   sets it, so the site check, its tests, and CI make no network call. A test
 *   holds that no other file names the variable. A person who sets it by hand
 *   skips the gate on purpose; the same person can deploy with a second config
 *   file with no build command (final review M10). There is no flag for it.
 */
export const GUARD_CONTEXT = "AUTHTEMPO_GUARD_CONTEXT";
/** The value of GUARD_CONTEXT in the dry run of the site check. */
export const SITE_CHECK_CONTEXT = "site-check";

/** The hint of a refusal by the probe. */
export const CONTAINER_HINT =
  "the page Analytics on this site states these settings; change them in Google Analytics, publish the container, then deploy again";
/** The hint of a refusal when the guard cannot read the container. */
export const CONTAINER_FETCH_HINT = `the guard cannot read the published container, so it cannot hold the settings that the page Analytics on this site states; deploy again when a GET of ${TAG_SRC} answers`;

/** True when a built page loads the tag container. */
export function pagesHoldTag(pages: ReadonlyMap<string, string>): boolean {
  for (const html of pages.values()) if (html.includes(`src="${TAG_SRC}"`)) return true;
  return false;
}

/** Whether the container gate runs, and the reason when it does not. */
export type GateDecision = { run: true } | { run: false; reason: string };

/** The decision of the gate. Each other case runs it: the gate fails closed. */
export function containerGateDecision(input: {
  tagged: boolean;
  wranglerCommand: string | undefined;
  context: string | undefined;
}): GateDecision {
  if (!input.tagged)
    return {
      run: false,
      reason: `no page of dist holds the tag ${TAG_SRC}, so no setting of the container reaches a visitor`,
    };
  if (input.wranglerCommand === "dev")
    return { run: false, reason: "wrangler dev uploads nothing" };
  if (input.context === SITE_CHECK_CONTEXT)
    return {
      run: false,
      reason:
        "the dry run of the site check (scripts/check-deploy.ts) stays offline; a deploy and a dry run of a person run this gate",
    };
  return { run: true };
}

/**
 * The fifth report of the guard, `check-container`, and the probe lines to
 * print. `fetcher` is the global fetch in the guard; a test gives a stub.
 */
export async function containerGate(
  decision: GateDecision,
  fetcher: typeof fetch,
): Promise<{ report: CheckReport; lines: string[] }> {
  if (!decision.run)
    return {
      report: {
        name: "check-container",
        counts: { run: 0 },
        failures: [],
        exempt: [decision.reason],
      },
      lines: [],
    };
  const probe = await probeContainer(fetcher);
  // `read` is 1 when the GET gave the container text, so the hint can name a fetch fault.
  const read = probe.out.length > 0 ? 1 : 0;
  return {
    report: { name: "check-container", counts: { run: 1, read }, failures: probe.failures },
    lines: [...probe.out, ...probe.err],
  };
}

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
  const container = input.reports.find((r) => r.name === "check-container");
  if (failed("check-feed").length === 0 && container !== undefined && container.failures.length > 0)
    return container.counts.read === 1 ? CONTAINER_HINT : CONTAINER_FETCH_HINT;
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
