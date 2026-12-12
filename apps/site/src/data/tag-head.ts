import { TAG_SRC, tagSetupText } from "./site-analytics.ts";

/** One element of a head, in the form of the `head` list of Starlight 0.42.6. */
export interface TagHeadEntry {
  tag: "script";
  attrs: Record<string, string | boolean>;
  content: string;
}

/**
 * The two head elements of the Google Tag Manager container, in this order,
 * on each page (plan 2026-12-12-site-analytics Task 2; brand spec 19, amended
 * 2026-12-12). This is the one source: Site.astro writes it on each root page,
 * and the `head` list of astro.config.mjs writes it on each docs page.
 *
 * 1. The inline setup script, the text of tagSetupText() with no attribute.
 *    The CSP allows it by its hash, so the page must hold these exact bytes.
 * 2. The tag, `async src=TAG_SRC`: the static form of P1 (developers.google.com/
 *    tag-platform/security/guides/csp, last updated 2026-12-08, read 2026-12-12).
 *
 * The order is load-bearing. The parser runs an inline classic script at once,
 * when it inserts the element. The browser can fetch gtm.js early (a preload
 * scanner reads ahead), but an async script runs only after the parser inserts
 * its element, and that element comes after the setup. So the consent
 * defaults are in dataLayer before gtm.js runs, also when the file comes from
 * the cache. No `noscript` iframe (ruling Q4).
 */
export const TAG_HEAD: readonly TagHeadEntry[] = [
  { tag: "script", attrs: {}, content: tagSetupText() },
  { tag: "script", attrs: { async: true, src: TAG_SRC }, content: "" },
];
