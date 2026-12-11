// Brand spec 13 asks for a description "under 160 characters" on each page. A
// search result or an answer engine shows it, and llms.txt gives it as the
// note of each line, so a longer one is cut where people and agents read it.
// Task 4 of the site update: each root and docs page of the build.
import { type CheckReport, requireCounts } from "./lib/report.ts";
import { descriptionsOf } from "./lib/site-twins.ts";

/** The most characters of a description: "under 160" (brand spec 13). */
export const DESCRIPTION_MAX = 159;

/** Starlight writes the not-found page with no description meta. */
const NOT_FOUND = "404.html";

/**
 * Each page has one description meta of 1 to DESCRIPTION_MAX characters,
 * counted after the entities. `pages` are the HTML files of dist by their
 * path. The not-found page is exempt while it has no description.
 */
export function checkDescriptions(pages: ReadonlyMap<string, string>): CheckReport {
  const r: CheckReport = {
    name: "check-descriptions",
    counts: { pages: 0, longest: 0 },
    failures: [],
    exempt: [],
  };
  for (const [path, html] of pages) {
    r.counts.pages = (r.counts.pages ?? 0) + 1;
    const found = descriptionsOf(html);
    const [description] = found;
    if (description === undefined) {
      if (path === NOT_FOUND)
        r.exempt?.push(
          `${path}: Starlight gives the not-found page no description meta, and no search result shows it`,
        );
      else r.failures.push(`${path} has no description meta`);
      continue;
    }
    if (found.length > 1) {
      r.failures.push(`${path} has ${found.length} description metas`);
      continue;
    }
    const n = [...description].length;
    r.counts.longest = Math.max(r.counts.longest ?? 0, n);
    if (n === 0) r.failures.push(`${path}: the description is empty`);
    else if (n > DESCRIPTION_MAX)
      r.failures.push(
        `${path}: the description has ${n} characters; the limit is ${DESCRIPTION_MAX} (brand spec 13: under 160)`,
      );
  }
  return requireCounts(r, ["pages"]);
}
