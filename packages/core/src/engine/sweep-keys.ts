import type { SweepResult } from "./sweep.js";

/**
 * The field kind of each key of a `SweepResult`: `count` for a number, `flag` for a boolean.
 * A mapped type, so a key added to the interface and not listed here, or listed with the wrong
 * kind, fails the compile. The `sweep` event takes one field of this kind for each key (plan
 * 12h Task 6). The file imports types only, so the event table reads it with no import cycle.
 */
export const SWEEP_KEYS: Readonly<{
  [K in keyof SweepResult]: SweepResult[K] extends boolean ? "flag" : "count";
}> = {
  verificationExpired: "count",
  verificationConsumed: "count",
  invitations: "count",
  sessions: "count",
  pendingSessions: "count",
  apiTokens: "count",
  organizationTokens: "count",
  trustedDevices: "count",
  jwks: "count",
  oauthTokens: "count",
  oauthClients: "count",
  totpSetups: "count",
  limits: "count",
  oauthDevices: "count",
  oauthSessionLinks: "count",
  oauthLogouts: "count",
  oauthClientSecrets: "count",
  // The counts of plan 12d.
  ssoDomains: "count",
  ssoPendingDomains: "count",
  scimTokens: "count",
  // The count of plan 13a, ruling R30.
  ssoSetupRows: "count",
  // The count of plan 13b Task 10.
  ssoExpiryNotices: "count",
  organizationRows: "count",
  // The count of plan 12i Task 6.
  anonymousUsers: "count",
  // The count and the flag of plan 14a Task 13 (ruling T13-R2).
  agentGrants: "count",
  agentGrantsLeft: "flag",
};
