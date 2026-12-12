import { ROBOTS_POLICY } from "../../src/data/crawlers.ts";
import type { Page } from "./markdown.ts";

/** The path that a failure of check-terms or check-sentences names for the policy lines of robots.txt. */
export const ROBOTS_PROSE_PATH = "site/robots.txt (src/data/crawlers.ts)";

/**
 * The policy lines of robots.txt as one plain page, so check-terms and
 * check-sentences hold them (site update Task 5). The crawler lines are data:
 * a name, an operator, a URL, and a day.
 */
export function robotsProsePage(): Page {
  return { path: ROBOTS_PROSE_PATH, source: `${ROBOTS_POLICY.join(" ")}\n`, plain: true };
}
