import type { SweepResult } from "./sweep.js";

/**
 * Every key of a `SweepResult`. A Record, so a key added to the
 * interface and not listed here fails the compile. The `sweep` event takes
 * one field for each key (plan 12h Task 6). The file imports types only, so
 * the event table reads it with no import cycle.
 */
export const SWEEP_KEYS: Readonly<Record<keyof SweepResult, true>> = {
  verificationExpired: true,
  verificationConsumed: true,
  invitations: true,
  sessions: true,
  pendingSessions: true,
  apiTokens: true,
  organizationTokens: true,
  trustedDevices: true,
  jwks: true,
  oauthTokens: true,
  oauthClients: true,
  totpSetups: true,
  limits: true,
  oauthDevices: true,
  oauthSessionLinks: true,
  oauthLogouts: true,
  oauthClientSecrets: true,
  // The counts of plan 12d.
  ssoDomains: true,
  ssoPendingDomains: true,
  scimTokens: true,
  // The count of plan 13a, ruling R30.
  ssoSetupRows: true,
  // The count of plan 13b Task 10.
  ssoExpiryNotices: true,
  organizationRows: true,
  // The count of plan 12i Task 6.
  anonymousUsers: true,
  // The count and the flag of plan 14a Task 13.
  agentGrants: true,
  agentGrantsLeft: true,
  // The count and the flag of the grants of deleted users (ruling O-R7 of plan 14a).
  goneUserGrants: true,
  goneUserGrantsLeft: true,
  // The counts and the flags of the receipt steps of plan 14b Task 9 (ruling C15).
  agentReceipts: true,
  agentReceiptsLeft: true,
  goneUserReceipts: true,
  goneUserReceiptsLeft: true,
  // The count and the flag of the owed trip signals of plan 14c (ruling A14).
  agentTripSignals: true,
  agentTripSignalsLeft: true,
  // The calls that the sweep sent, and its budget (2026-12-18): an app reads what one run cost.
  calls: true,
  callBudget: true,
};

/** The keys of `SweepResult` that hold a boolean. */
type SweepFlagKey = {
  [K in keyof SweepResult]: SweepResult[K] extends boolean ? K : never;
}[keyof SweepResult];

/**
 * The keys of a `SweepResult` that are flags, not counts (plan 14a Task 13, ruling T13-R4).
 * The event field of such a key has the kind `flag`; each other key is a `count`. A Record of
 * the boolean keys, so a boolean key that is not listed here, or a count that is, fails the
 * compile. The kinds stay apart from `SWEEP_KEYS`: no key name takes a string value, so a scan
 * for a name with "secret" in it finds no literal in a bundle (apps/demo no-secret.test.ts).
 */
export const SWEEP_FLAG_KEYS: Readonly<Record<SweepFlagKey, true>> = {
  agentGrantsLeft: true,
  goneUserGrantsLeft: true,
  agentReceiptsLeft: true,
  goneUserReceiptsLeft: true,
  agentTripSignalsLeft: true,
};
