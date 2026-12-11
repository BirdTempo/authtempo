// The checks of the dated facts of the compare pages: check-facts (/compare/),
// check-facts-clerk (/compare/clerk/), and check-matrix (/compare/post-quantum/
// and /compare/agents/), and check-robots (the read day of each AI crawler).
// check.ts runs them with the build day. The weekly
// workflow facts-age.yml runs them through check-facts-ahead.ts with the day
// LOOKAHEAD_DAYS ahead (ruling S8 of 2026-12-12), so the same rules warn first.
import { existsSync, readFileSync } from "node:fs";
import { PROVIDERS } from "@authtempo/cli/program";
import {
  BETTER_AUTH_READ,
  BETTER_AUTH_VERSION,
  COMPARE_ROWS,
  HOSTED_MODELS,
} from "../../src/data/compare.ts";
import { CLERK_PAGE, CLERK_ROWS } from "../../src/data/compare-clerk.ts";
import {
  MATRIX_GROUPS,
  MATRIX_PAGES,
  MATRIX_ROWS,
  MATRIX_SOURCES,
  NO_EVIDENCE_ROWS,
  OTHERS_MORE_ROWS,
} from "../../src/data/compare-matrix.ts";
import { AI_CRAWLERS } from "../../src/data/crawlers.ts";
import { SITE } from "../../src/data/site.ts";
import { CLERK_PRODUCT, checkFacts } from "../check-facts.ts";
import { checkMatrix } from "../check-matrix.ts";
import { checkRobots } from "../check-robots.ts";
import { pageWeight } from "../check-weight.ts";
import { distBytes, distFiles, distPageOrEmpty, distPages } from "./load.ts";
import { DIST, REPO } from "./paths.ts";
import type { CheckReport } from "./report.ts";
import { trackedFiles } from "./tracked.ts";

/**
 * The days that the weekly run looks ahead. A fact read 151 days ago fails it
 * 30 days before it fails the build of a release (ruling S8 of 2026-12-12). The
 * site deploys only from a release tag, so without this run a page stays live
 * past FACT_MAX_DAYS with no warning, and each fact of the matrix, read on
 * one day, ages out on one day.
 */
export const LOOKAHEAD_DAYS = 30;

/** The day LOOKAHEAD_DAYS after `now`. */
export function aheadOf(now: Date, days = LOOKAHEAD_DAYS): Date {
  return new Date(now.getTime() + days * 86_400_000);
}

/** The four fact checks, each with the day that `today` gives when it runs. */
export function factChecks(today: () => Date): { name: string; run: () => CheckReport }[] {
  return [
    {
      name: "check-facts",
      run: () =>
        checkFacts({
          rows: COMPARE_ROWS,
          models: HOSTED_MODELS,
          providers: PROVIDERS,
          built: distPageOrEmpty("/compare/"),
          files: distFiles(),
          // Outside a git checkout this is an error, and check-facts fails with it (re-review R1).
          tracked: trackedFiles(REPO),
          today: today(),
          betterAuth: { version: BETTER_AUTH_VERSION, read: BETTER_AUTH_READ },
        }),
    },
    // /compare/clerk/ by the same rules: its own rows, sides, and public sources, and no table of models.
    {
      name: "check-facts-clerk",
      run: () => ({
        ...checkFacts({
          rows: CLERK_ROWS,
          built: distPageOrEmpty("/compare/clerk/"),
          files: distFiles(),
          tracked: trackedFiles(REPO),
          today: today(),
          product: CLERK_PRODUCT,
          states: [CLERK_PAGE.stated],
        }),
        name: "check-facts-clerk",
      }),
    },
    // The matrix of the site update of 2026-12-11: each cell about another
    // provider has a source of a full read and a read day at most FACT_MAX_DAYS
    // old, no price, its id on the page of its group, and each page weighs at
    // most MATRIX_SPLIT_BYTES.
    {
      name: "check-matrix",
      run: () =>
        checkMatrix({
          rows: MATRIX_ROWS,
          none: NO_EVIDENCE_ROWS,
          more: OTHERS_MORE_ROWS,
          sources: MATRIX_SOURCES,
          pages: MATRIX_GROUPS.map((group) => {
            const { path } = MATRIX_PAGES[group];
            const built = distPageOrEmpty(path);
            return { group, path, built, bytes: pageWeight(built, distBytes).bytes };
          }),
          tracked: trackedFiles(REPO),
          today: today(),
        }),
    },
    // The read day of each AI crawler ages like a fact (FACT_MAX_DAYS). Without
    // it here, a crawler fails the release check with no warning 30 days ahead
    // (final review M4).
    {
      name: "check-robots",
      run: () => {
        const text = (file: string) =>
          existsSync(`${DIST}${file}`) ? readFileSync(`${DIST}${file}`, "utf8") : null;
        return checkRobots({
          robots: text("robots.txt"),
          crawlers: AI_CRAWLERS,
          origin: SITE.origin,
          files: distFiles(),
          read: text,
          pages: [...distPages().keys()],
          today: today(),
        });
      },
    },
  ];
}
