// The container probe of the site analytics (plan 2026-12-12-site-analytics
// Task 2). A person runs it from the folder apps/site:
// `node scripts/probe-container.ts`. It makes one GET of the public container
// file TAG_SRC and changes nothing. No check, test, or CI job runs it, because
// a check must not call the network, and check.ts does not import it.
//
// The deploy guard runs the same probe (probeContainer of
// scripts/lib/container.ts) before each deploy and each dry run of a person,
// and refuses the deploy when it fails (ruling G5 of the final review). So
// this file is the way to read the result before a deploy; it is not the gate.
//
// It prints the lines of probeLines: on a pass,
// `probe-container: PASS functions=<n> destinations=<ids>` and the allowed
// enhanced measurement events; else each failure. It exits 0 or 1. A failure
// is a finding for the owner: someone changed the container or a setting of
// Google Analytics in a console.
//
// Not verified, dated 2026-12-13 (final review M7): an `__ccd_em_*` entry may
// stay in the container file after its setting is off. Then this probe fails
// with the setting off. Read the comment of probeContainer before a change.
import { probeContainer } from "./lib/container.ts";

const result = await probeContainer(fetch);
for (const line of result.out) console.log(line);
for (const line of result.err) console.error(line);
process.exit(result.ok ? 0 : 1);
