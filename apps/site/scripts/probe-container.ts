// The container probe of the site analytics (plan 2026-12-12-site-analytics
// Task 2). Run it BY HAND only, from the folder apps/site:
// `node scripts/probe-container.ts`. It makes one GET of the public container
// file TAG_SRC and changes nothing. No build, check, test, or CI job runs it,
// because a check must not call the network, and check.ts does not import it.
//
// It prints the lines of probeLines (scripts/lib/container.ts): on a pass,
// `probe-container: PASS functions=<n> destinations=<ids>` and the allowed
// enhanced measurement events; else each failure. It exits 0 or 1. A failure
// is a finding for the owner: someone changed the container or a setting of
// Google Analytics in a console. The result is evidence of one day, not a
// control. The CSP is the control in the browser.
import {
  ENHANCED_MEASUREMENT,
  MEASUREMENT_ID,
  TAG_CONTAINER_ID,
  TAG_SRC,
} from "../src/data/site-analytics.ts";
import { containerReport, probeLines } from "./lib/container.ts";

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
console.log(
  `probe-container: read ${TAG_SRC}, ${text.length} characters, at ${new Date().toISOString()}`,
);
const r = containerReport(text, {
  container: TAG_CONTAINER_ID,
  destination: MEASUREMENT_ID,
  measurement: ENHANCED_MEASUREMENT,
});
const lines = probeLines(r, ENHANCED_MEASUREMENT);
for (const line of lines.out) console.log(line);
for (const line of lines.err) console.error(line);
process.exit(lines.ok ? 0 : 1);
