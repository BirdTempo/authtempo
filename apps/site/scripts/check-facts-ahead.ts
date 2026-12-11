// The fact checks of the compare pages and the crawler read days, LOOKAHEAD_DAYS ahead (ruling S8 of
// 2026-12-12). The weekly workflow .github/workflows/facts-age.yml runs it after
// a build of the site. A fact that fails here fails the build of a release in
// LOOKAHEAD_DAYS, so the owner gets the mail of the failed run first, and
// reads the fact again before a release is blocked. It reads dist and git, and
// makes no network call.
import { aheadOf, factChecks, LOOKAHEAD_DAYS } from "./lib/fact-checks.ts";
import { summaryLine } from "./lib/report.ts";

const day = aheadOf(new Date());
console.log(
  `facts ahead: the checks run as on ${day.toISOString().slice(0, 10)}, ${LOOKAHEAD_DAYS} days ahead`,
);
const reports = factChecks(() => day).map((c) => c.run());
for (const r of reports) console.log(summaryLine(r));
const failed = reports.filter((r) => r.failures.length > 0);
for (const r of failed) for (const f of r.failures) console.error(`${r.name}: ${f}`);
console.log(`facts ahead: ${reports.length - failed.length} of ${reports.length} passed`);
if (failed.length > 0) process.exit(1);
