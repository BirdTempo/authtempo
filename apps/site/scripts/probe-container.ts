// The container probe of the site analytics (plan 2026-12-12-site-analytics
// Task 2). Run it BY HAND only, from the folder apps/site:
// `node scripts/probe-container.ts`. It makes one GET of the public container
// file TAG_SRC and changes nothing. No build, check, test, or CI job runs it,
// because a check must not call the network, and check.ts does not import it.
//
// It prints `probe-container: PASS functions=<n> destinations=<ids>`, or each
// failure, and exits 0 or 1. A failure is a finding for the owner: someone
// changed the container in the Tag Manager console. The result is evidence of
// one day, not a control. The CSP is the control in the browser.
import { MEASUREMENT_ID, TAG_CONTAINER_ID, TAG_SRC } from "../src/data/site-analytics.ts";
import { containerReport } from "./lib/container.ts";

const answer = await fetch(TAG_SRC, { method: "GET", redirect: "error" });
if (!answer.ok) {
  console.error(`probe-container: FAIL ${TAG_SRC} answered ${answer.status}`);
  process.exit(1);
}
const text = await answer.text();
const r = containerReport(text, { container: TAG_CONTAINER_ID, destination: MEASUREMENT_ID });
const at = new Date().toISOString();
if (r.failures.length > 0) {
  for (const f of r.failures) console.error(`probe-container: ${f}`);
  console.error(
    `probe-container: FAIL bytes=${text.length} functions=${r.functions.length} failures=${r.failures.length} at ${at}`,
  );
  process.exit(1);
}
console.log(
  `probe-container: PASS functions=${r.functions.length} destinations=${r.destinations.join(",")}`,
);
console.log(`probe-container: read ${TAG_SRC}, ${text.length} characters, at ${at}`);
console.log(`probe-container: functions ${r.functions.join(" ")}`);
