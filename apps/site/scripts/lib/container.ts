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
 *
 * One setting of Google Analytics fails too (fix round 1, review finding M5):
 * the collection of user-provided data, the entry `__ogt_1p_data_v2` with
 * `"vtp_isEnabled":true`. With its automatic detection, the tag reads e-mail
 * addresses, phone numbers, and postal addresses from the page and sends
 * them hashed. The site promises page data only. `userData` is null when the
 * container has no such entry.
 *
 * `measurement` lists the enhanced measurement functions (`__ccd_em_*`). They
 * pass: the property measures these events on its own, and the probe shows
 * them to the owner as a warning.
 * The reader reads text only. It makes no request, so a test can run it.
 */
export function containerReport(
  text: string,
  expect: { container: string; destination: string },
): {
  functions: string[];
  destinations: string[];
  failures: string[];
  userData: UserData | null;
  measurement: string[];
} {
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
  const userData = userDataOf(text);
  if (userData?.enabled === true)
    failures.push(
      `the container collects user-provided data, with ${userData.auto.length === 0 ? "no automatic detection" : `automatic detection of ${userData.auto.join(", ")}`}; turn off Google Analytics, Admin, Data collection, "User-provided data collection"`,
    );
  const measurement = functions.filter((f) => f.startsWith("__ccd_em_"));
  return { functions, destinations, failures, userData, measurement };
}

/** The collection of user-provided data: on or off, and each kind of data that it finds on its own. */
export interface UserData {
  enabled: boolean;
  auto: ("email" | "phone" | "address")[];
}

/** The auto settings of `__ogt_1p_data_v2`, in the order that a failure names them. */
const AUTO_KINDS: readonly ["email" | "phone" | "address", string][] = [
  ["email", "vtp_autoEmailEnabled"],
  ["phone", "vtp_autoPhoneEnabled"],
  ["address", "vtp_autoAddressEnabled"],
];

/**
 * The settings of each `__ogt_1p_data_v2` entry of the container, joined: on
 * when one entry is on. A detection counts only when `vtp_isAutoEnabled` is
 * true in the same entry. Null when the container has no such entry.
 */
function userDataOf(text: string): UserData | null {
  const entries = [...text.matchAll(/"function"\s*:\s*"__ogt_1p_data_v2"/g)].map((m) => {
    const entry = enclosingObject(text, m.index ?? 0);
    return (key: string) => new RegExp(`"${key}"\\s*:\\s*(?:true|!0)`).test(entry);
  });
  if (entries.length === 0) return null;
  const enabled = entries.filter((on) => on("vtp_isEnabled"));
  const auto = AUTO_KINDS.filter(([, key]) =>
    enabled.some((on) => on("vtp_isAutoEnabled") && on(key)),
  ).map(([kind]) => kind);
  return { enabled: enabled.length > 0, auto };
}

/** The text of the `{...}` object that holds the position `at`, read with its strings and its nesting. */
function enclosingObject(text: string, at: number): string {
  const start = text.lastIndexOf("{", at);
  if (start < 0) return "";
  let depth = 0;
  let quoted = false;
  for (let i = start; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === "\\") i += 1;
      else if (c === '"') quoted = false;
    } else if (c === '"') quoted = true;
    else if (c === "{" || c === "[") depth += 1;
    else if (c === "}" || c === "]") {
      depth -= 1;
      if (depth === 0) return text.slice(start, i + 1);
    }
  }
  return text.slice(start);
}
