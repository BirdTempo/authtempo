import { createHash } from "node:crypto";
import { TAG_SETUP_MAX_LINES } from "../src/data/site-analytics.ts";
import { type CheckReport, requireCounts } from "./lib/report.ts";

/** Brand spec 12: the toggle is under 30 lines. */
export const SCRIPT_MAX_LINES = 29;
/**
 * What the toggle and the tag setup never do: no request, no loaded code, no
 * written markup, no navigation, and no code from a string. The hash is the
 * first guard; this list names the forms by which a new text could leave the
 * page. The tag file is the one load, and it is an element, not script text.
 */
export const SCRIPT_FORBIDDEN: readonly RegExp[] = [
  /\bfetch\s*\(/,
  /XMLHttpRequest/,
  /sendBeacon/,
  /WebSocket/,
  /EventSource/,
  /\bImage\b/,
  /\bimport\b/,
  /https?:/,
  /\/\//,
  /\blocation\b/,
  /\bopen\s*\(/,
  /\beval\s*\(/,
  /new\s+Function/,
  /set(?:Timeout|Interval)\s*\(\s*["'`]/,
  /document\.write/,
  /innerHTML/,
  /insertAdjacentHTML/,
  /createElement/,
];

/** The CSP source of a script: `sha256-` and the base64 of the SHA-256 of its text. */
export function scriptHash(text: string): string {
  return `sha256-${createHash("sha256").update(text, "utf8").digest("base64")}`;
}

/**
 * The attributes of the one data script that a root page may hold: JSON-LD
 * (site update Task 5). A browser runs no script of this type. The match is
 * exact, so a second attribute, a `src`, or another quote makes it code.
 */
export const DATA_SCRIPT_ATTRS = 'type="application/ld+json"';

/** The code scripts of a root page: the toggle, the tag setup, and the tag. */
const CODE_SCRIPTS = 3;

/**
 * Brand spec 12 and the owner's decision of 2026-10-15, with brand spec 19 as
 * amended 2026-12-12 (plan 2026-12-12-site-analytics Task 2): each root page
 * holds exactly three code scripts. Two are inline with no attribute: the
 * theme toggle, with the SHA-256 of src/scripts/theme-toggle.js, and the tag
 * setup, with the SHA-256 of tagSetupText() of src/data/site-analytics.ts. The
 * third is the tag, with exactly the attributes `async src="<tagSrc>"`. Any
 * other code script, inline or a file, fails. The setup text keeps the rules
 * of the toggle text: SCRIPT_FORBIDDEN and a line limit, TAG_SETUP_MAX_LINES.
 * Site update Task 5: a root page may also hold at most one data script with
 * exactly the attributes DATA_SCRIPT_ATTRS. A second data script fails.
 * check-json-ld holds which pages have one and what it holds. check-tag holds
 * the order and the place of the setup and the tag on each page.
 * The exemption lines print the hashes for the CSP of plan 11b, and the tag.
 */
export function checkScript(input: {
  toggle: string;
  setup: string;
  tagSrc: string;
  rootPages: ReadonlyMap<string, string>;
}): CheckReport {
  const lines = input.toggle.trimEnd().split("\n").length;
  const setupLines = input.setup.trimEnd().split("\n").length;
  const allowed = scriptHash(input.toggle);
  const setupHash = scriptHash(input.setup);
  const tagAttrs = `async src="${input.tagSrc}"`;
  const r: CheckReport = {
    name: "check-script",
    counts: {
      pages: input.rootPages.size,
      scripts: 0,
      data_scripts: 0,
      lines,
      setup_lines: setupLines,
    },
    failures: [],
    exempt: [
      `src/scripts/theme-toggle.js ${allowed}: the theme toggle of brand spec 12`,
      `src/data/site-analytics.ts ${setupHash}: the tag setup of brand spec 19, amended 2026-12-12`,
      `${input.tagSrc}: the tag of brand spec 19, amended 2026-12-12`,
    ],
  };
  if (lines > SCRIPT_MAX_LINES)
    r.failures.push(`theme-toggle.js has ${lines} lines; the limit is ${SCRIPT_MAX_LINES}`);
  for (const re of SCRIPT_FORBIDDEN)
    if (re.test(input.toggle))
      r.failures.push(`theme-toggle.js matches ${re}; the toggle sends nothing and loads nothing`);
  if (setupLines > TAG_SETUP_MAX_LINES)
    r.failures.push(`the tag setup has ${setupLines} lines; the limit is ${TAG_SETUP_MAX_LINES}`);
  for (const re of SCRIPT_FORBIDDEN)
    if (re.test(input.setup))
      r.failures.push(`the tag setup matches ${re}; the setup sends nothing and loads nothing`);
  for (const [page, html] of input.rootPages) {
    const all = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)];
    const data = all.filter((s) => (s[1] ?? "").trim() === DATA_SCRIPT_ATTRS);
    r.counts.data_scripts = (r.counts.data_scripts ?? 0) + data.length;
    if (data.length > 1)
      r.failures.push(`${page} has ${data.length} JSON-LD scripts; a root page has at most one`);
    const scripts = all.filter((s) => !data.includes(s));
    const before = r.failures.length;
    if (scripts.length !== CODE_SCRIPTS)
      r.failures.push(`${page} has ${scripts.length} script elements; a root page has three`);
    let toggles = 0;
    let setups = 0;
    let tags = 0;
    for (const s of scripts) {
      r.counts.scripts = (r.counts.scripts ?? 0) + 1;
      const attrs = (s[1] ?? "").trim();
      const src = /\ssrc=(?:"([^"]*)"|'([^']*)')/.exec(s[1] ?? "");
      const url = src === null ? null : (src[1] ?? src[2] ?? "");
      if (url === input.tagSrc) {
        if (attrs === tagAttrs) tags += 1;
        else
          r.failures.push(
            `${page} has the tag with the attributes ${attrs}; the tag has exactly ${tagAttrs}`,
          );
      } else if (url !== null)
        r.failures.push(
          `${page} loads the script file ${url}; a root page loads only ${input.tagSrc}`,
        );
      // A module, deferred, or async inline script runs after the parse: the
      // theme would set after the first paint, and the consent defaults could
      // come after gtm.js. An inline script tag has no attribute.
      else if (attrs !== "")
        r.failures.push(
          `${page} has a script with the attributes ${attrs}; an inline script has none`,
        );
      else if (scriptHash(s[2] ?? "") === allowed) toggles += 1;
      else if (scriptHash(s[2] ?? "") === setupHash) setups += 1;
      else
        r.failures.push(
          `${page} has an inline script ${scriptHash(s[2] ?? "")}, which is not the theme toggle or the tag setup`,
        );
    }
    // Three known scripts in the wrong mix, such as two toggles and no setup.
    if (r.failures.length === before && (toggles !== 1 || setups !== 1 || tags !== 1))
      r.failures.push(
        `${page} holds the toggle ${times(toggles)}, the tag setup ${times(setups)}, and the tag ${times(tags)}; a root page holds each one time`,
      );
  }
  return requireCounts(r, ["pages", "scripts"]);
}

function times(n: number): string {
  return n === 1 ? "1 time" : `${n} times`;
}
