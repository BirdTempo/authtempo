import type { ResolvedConfig } from "../config.js";
import { AGENT_APPROVAL_PREFIX } from "../schema.js";

/**
 * The approval of one agent action (plan 14c, spec 6.8). A use that needs an
 * approval answers `wait` with the url of the approve page, and the user
 * allows or denies the action there. Task 5 adds the decide engine here.
 */

/** The form of an approval id: `aa_` and an id of `newId`, as `GRANT_ID_RE` (oauth-grants.ts). */
export const APPROVAL_ID_RE = new RegExp(`^${AGENT_APPROVAL_PREFIX}[0-9A-HJKMNP-TV-Z]{26}$`);

/** The approve page of the approval `id`: `${baseURL}${basePath}/oauth/approve?id=<id>`. */
export function approvalUrl(config: ResolvedConfig, id: string): string {
  return `${config.baseURL}${config.basePath}/oauth/approve?id=${id}`;
}

/**
 * The window of the limiter family `agents-approval:grant`, keyed by the grant id (ruling
 * A11 (2)): at most 6 new approvals of one grant in 10 minutes. A start value: Task 12
 * measures it. Past it a use that needs a new approval denies `rate_limited` and writes no row.
 * Without it a hijacked agent could ask in a loop, and each ask is a row, a receipt, and a
 * notice to a person.
 */
export const AGENT_APPROVAL_ASKS = { seconds: 600, max: 6 };

/**
 * The window of the limiter family `agents-approval:user`, keyed by the user id (ruling
 * A11 (3)): at most 10 calls of the notify port for one user in one hour. A start value: Task
 * 12 measures it. Past it the approval exists, and no notice goes; the tree view shows it.
 */
export const AGENT_APPROVAL_NOTICES = { seconds: 3600, max: 10 };
