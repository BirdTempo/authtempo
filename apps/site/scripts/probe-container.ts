// The container probe of the site analytics (plan 2026-12-12-site-analytics
// Task 2). Run it BY HAND only, from the folder apps/site:
// `node scripts/probe-container.ts`. It makes one GET of the public container
// file TAG_SRC and changes nothing. No build, check, test, or CI job runs it,
// because a check must not call the network, and check.ts does not import it.
//
// It prints `probe-container: PASS functions=<n> destinations=<ids>`, or each
// failure, and exits 0 or 1. A failure is a finding for the owner: someone
// changed the container or a setting of Google Analytics in a console. A WARN
// line names the enhanced measurement events that the property records on its
// own. The result is evidence of one day, not a control. The CSP is the
// control in the browser.
import { MEASUREMENT_ID, TAG_CONTAINER_ID, TAG_SRC } from "../src/data/site-analytics.ts";
import { containerReport } from "./lib/container.ts";

/** The time limit of the one GET. A host that holds the connection open stops the run with a FAIL line. */
const LIMIT_MS = 30_000;

let answer: Response;
try {
  answer = await fetch(TAG_SRC, {
    method: "GET",
    redirect: "error",
    signal: AbortSignal.timeout(LIMIT_MS),
  });
} catch (e) {
  const timeout = e instanceof Error && e.name === "TimeoutError";
  console.error(
    timeout
      ? `probe-container: FAIL no answer in ${LIMIT_MS / 1000} s from ${TAG_SRC}`
      : `probe-container: FAIL the GET of ${TAG_SRC} failed: ${e instanceof Error ? e.message : String(e)}`,
  );
  process.exit(1);
}
if (!answer.ok) {
  console.error(`probe-container: FAIL ${TAG_SRC} answered ${answer.status}`);
  process.exit(1);
}
const text = await answer.text();
const r = containerReport(text, { container: TAG_CONTAINER_ID, destination: MEASUREMENT_ID });
const at = new Date().toISOString();
console.log(`probe-container: read ${TAG_SRC}, ${text.length} characters, at ${at}`);
console.log(`probe-container: functions ${r.functions.join(" ")}`);
if (r.measurement.length > 0)
  console.log(
    `probe-container: WARN the property measures these events on its own (enhanced measurement): ${r.measurement.join(" ")}. Turn off each one that the page "Analytics on this site" does not name: Google Analytics, Admin, Data streams, the web stream, Enhanced measurement`,
  );
if (r.failures.length > 0) {
  for (const f of r.failures) console.error(`probe-container: ${f}`);
  console.error(
    `probe-container: FAIL functions=${r.functions.length} failures=${r.failures.length}`,
  );
  process.exit(1);
}
console.log(
  `probe-container: PASS functions=${r.functions.length} destinations=${r.destinations.join(",")}`,
);
