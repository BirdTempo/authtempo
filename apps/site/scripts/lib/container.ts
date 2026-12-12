/**
 * What a container file of Google Tag Manager holds (plan
 * 2026-12-12-site-analytics Task 2). The file `gtm.js?id=<container>` is
 * public. Its resource lists each tag and each variable as an entry
 * `"function":"__<name>"`, and the Google tag names its destination `G-<id>`.
 *
 * Three kinds of entry fail, because each one runs code that the owner writes
 * in the console, with no commit and no review:
 * - `__html`, a Custom HTML tag. The CSP refuses its inline script (U3), but a
 *   change of the CSP would let it run.
 * - `__jsm`, a Custom JavaScript variable. It needs `'unsafe-eval'` (P4).
 * - `__cvt_<id>`, a custom template. It runs sandboxed inside gtm.js and can
 *   send to the listed hosts.
 * The reader reads text only. It makes no request, so a test can run it.
 */
export function containerReport(
  text: string,
  expect: { container: string; destination: string },
): { functions: string[]; destinations: string[]; failures: string[] } {
  const functions = [
    ...new Set([...text.matchAll(/"function"\s*:\s*"(__[A-Za-z0-9_]+)"/g)].map((m) => m[1] ?? "")),
  ].sort();
  const destinations = [
    ...new Set([...text.matchAll(/\bG-[A-Z0-9]{6,14}\b/g)].map((m) => m[0])),
  ].sort();
  const failures: string[] = [];
  if (!text.includes(expect.container))
    failures.push(`the container text lacks ${expect.container}`);
  if (destinations.length !== 1 || destinations[0] !== expect.destination)
    failures.push(
      `the container names the destinations ${destinations.length === 0 ? "(none)" : destinations.join(", ")}; it names only ${expect.destination}`,
    );
  for (const name of functions) {
    if (name === "__html") failures.push("the container holds a Custom HTML tag (__html)");
    else if (name === "__jsm")
      failures.push("the container holds a Custom JavaScript variable (__jsm)");
    else if (name.startsWith("__cvt_"))
      failures.push(`the container holds a custom template (${name})`);
  }
  return { functions, destinations, failures };
}
