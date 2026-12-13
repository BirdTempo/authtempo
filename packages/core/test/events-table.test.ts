import { describe, expect, it } from "vitest";
import { EVENTS, type EventSpec, validateEvent } from "../src/observe/events.js";
import { STAMP_FIELDS } from "../src/observe/port.js";
import { FIELD_KINDS } from "../src/redact.js";

/**
 * From the grep of plan 12h Task 1 Step 1. A new line joins EVENTS and this list.
 * The list holds the 61 texts of the start list at 24c7237f. It also holds the
 * 2 texts of the 12k merge, read again at 91c26417. These are the waitUntil line
 * of 12h Task 2 and the role row line of 12k. Plan 12i Task 13 adds the
 * claims line of the social flow. Plan 12i Task 2 adds the username set
 * line, and Task 4 the line of the SMS port. Plan 12i Task 14 adds the
 * token answer refusal line, and Task 10 the line of an ID token used
 * again. The Task 5 fix round adds the line of an SMS
 * after the answer (ruling 23). The second fix round adds the line of a
 * Worker with no waitUntil (ruling 29). Task 7 adds the line of the
 * upgrade clean-up (ruling 36 L2). The Task 3 fix round of plan 12o adds
 * the line of a new proof mail that failed. A call that builds a text for each
 * value gives one text for each value. These are the email code and
 * second-factor counts, and the three sweep steps. A part that a field
 * fills is written `<field>`.
 */
const START_LIST: readonly string[] = [
  "authtempo: the captcha port threw",
  "authtempo: the captcha did not answer",
  "authtempo: the SMS port threw",
  "authtempo: an SMS after the answer was not sent",
  "authtempo: no waitUntil on Workers; the answer waited for the work after it",
  "authtempo: <path> has an estimated <bits> bits of entropy; 120 or more is recommended",
  "authtempo: account delete gave up",
  "authtempo: user patch refused",
  "authtempo: email change gave up",
  "authtempo: hook event copy failed",
  "authtempo: before hook failed",
  "authtempo: after hook failed",
  "authtempo: credential removal gave up",
  "authtempo: a signing key reseal failed",
  "authtempo: a signing key does not open under this secret; it retires",
  "authtempo: jwtMint.claims answered a value that is not an object",
  "authtempo: jwtMint.claims threw",
  "authtempo: notice mail failed",
  "authtempo: claim mail failed",
  "authtempo: client metadata document refused",
  "authtempo: client metadata member dropped",
  "authtempo: client key set refused",
  "authtempo: client metadata document dropped its client auth; refresh tokens and device codes revoked",
  "authtempo: a back-channel logout is dropped after 6 attempts",
  "authtempo: a back-channel logout is dropped: the client refused it",
  "authtempo: a back-channel logout attempt failed",
  "authtempo: the back-channel logout delivery failed",
  "authtempo: the delete of a refresh row in a revoked grant failed",
  "authtempo: operator step failed",
  "authtempo: operator family end failed",
  "authtempo: operator ban write gave up",
  "authtempo: operator guard refused",
  "authtempo: operator read",
  "authtempo: passkey registration rejected",
  "authtempo: passkey credential already registered",
  "authtempo: passkey authentication rejected",
  "authtempo: passkey counter moved",
  "authtempo: profile update gave up",
  "authtempo: username set gave up",
  "authtempo: phone set gave up",
  "authtempo: backup code spend gave up",
  "authtempo: backup code replacement gave up",
  "authtempo: a sealed value did not move to the current secret; it did not open, or a concurrent write changed it first",
  "authtempo: session patch refused",
  "authtempo: social client secret failed",
  "authtempo: social token request failed",
  "authtempo: social token endpoint answered",
  "authtempo: social token answer has no token",
  "authtempo: social id token rejected",
  "authtempo: social nonce mismatch",
  "authtempo: social id token used again",
  "authtempo: social user info failed",
  "authtempo: social user info has a bad subject",
  "authtempo: social id token claims refused",
  "authtempo: social token answer refused",
  "authtempo: the sweep link step stopped",
  "authtempo: the sweep outbox step stopped",
  "authtempo: the sweep pending end step stopped",
  "authtempo: a TOTP secret reseal failed",
  "authtempo: user hold gave up",
  "authtempo: email code count gave up",
  "authtempo: second-factor challenge count gave up",
  "authtempo: unhandled error",
  "authtempo: operator route unauthorized",
  "authtempo: a stored value names secret version <version>, which is not configured",
  "authtempo: oidc discovery request failed",
  "authtempo: oidc discovery answered",
  "authtempo: oidc discovery is not JSON",
  "authtempo: oidc discovery issuer mismatch",
  "authtempo: oidc discovery lacks an endpoint",
  "authtempo: waitUntil threw; the flush has no hook",
  "authtempo: role row invalid <rowId>",
  // Plan 12g (ruling 7): the credential id bound of a passkey registration.
  "authtempo: passkey credential id over 1023 bytes",
  // Plan 12d, read again at the move onto main: the SSO lines and the two sweep steps of 12d.
  "authtempo: the sweep sso recheck step stopped",
  "authtempo: the sweep organization rest step stopped",
  // The anonymous step of the sweep (plan 12i Task 6).
  "authtempo: the sweep anonymous step stopped",
  // The clean-up after an anonymous upgrade (plan 12i Task 7, ruling 36 L2).
  "authtempo: the anonymous upgrade cleanup failed",
  "authtempo: sso guard refused",
  "authtempo: sso failed",
  "authtempo: sso denied",
  "authtempo: sso refused",
  "authtempo: saml certificate expired",
  "authtempo: an sso client secret did not open",
  "authtempo: sso domain unverified",
  "authtempo: sso domain lost",
  // Plan 12f2 Task 4: an operator update of a name or an image that lost its race 5 times.
  "authtempo: operator update gave up",
  // Plan 12f2 Task 2: the mail of an operator create threw; the user stays.
  "authtempo: operator create mail failed",
  // Plan 13b Task 0: the expiry step of the sweep. Task 10 writes it.
  "authtempo: the sweep sso expiry step stopped",
  // Plan 13b Task 9: a status write of a connection that failed; the sign-in stays.
  "authtempo: sso status write failed",
  // Plan 14a Task 13: the step of the old agent grants of the sweep.
  "authtempo: the sweep agent grants step stopped",
  // Plan 14a ruling O-R7: the step of the agent grants of deleted users of the sweep.
  "authtempo: the sweep gone user grants step stopped",
  // Plan 14b Task 9: the steps of the receipts of deleted users and of the old receipts.
  "authtempo: the sweep gone user receipts step stopped",
  "authtempo: the sweep agent receipts step stopped",
  // Plan 16a Task 5: a passkey key algorithm outside `passkey.algorithms`.
  "authtempo: passkey algorithm refused",
  // Plan 14b Task 4 (ruling C27): the receipt of a canary trip after the commit of its action.
  // Task 5 (ruling C33): each receipt that a fault lost, so the text names no trip.
  "authtempo: an agent receipt was not written",
  // Plan 14b Task 6 (ruling C35): the canary lookup of a reader, or its trip, threw. Review N2
  // of Task 4: the text names a trip too, as a fault after the commit of a trip is no lookup.
  "authtempo: a canary lookup or a trip failed",
  // Plan 14c Task 0: a step of the notice of an approval failed (ruling A13; review M1 of Task 3:
  // also the user read, the limiter, the lease, the bound, and the clear), and the sweep step of
  // the owed trip signals (ruling A14).
  "authtempo: a step of an approval notice failed",
  "authtempo: the sweep agent trip signals step stopped",
  // Plan q2 Task 0: the process offers no post-quantum group (contract 2.4).
  "authtempo: this process offers no post-quantum key agreement (<code>)",
  // Plan q2 Task 3 (rulings J26 and J28): the report runs but cannot see each hop.
  "authtempo: the key agreement report is limited (<code>)",
];

/** Field names that can hold a secret, a credential, or free text (spec 31 item 8). */
const FORBIDDEN = [
  "token",
  "secret",
  "password",
  "email",
  "ip",
  "userAgent",
  "url",
  "message",
  "stack",
  "body",
  "next",
  "key",
  "cookie",
  "header",
];

/**
 * The events whose `code` field is a closed list, not a key of the error codes, each with
 * the reason (review M1 of plan q2 Task 0). Each other `code` field has the kind `code`.
 * Both kinds refuse free text.
 */
const CODE_LISTS: Readonly<Record<string, string>> = {
  "outbound.key_agreement":
    "the hop codes of contract 2.3 of plan q2 name a key agreement, not an error of a route",
  "outbound.offer_classical":
    "the offer codes of contract 2.3 of plan q2 name a fact of the TLS library, not an error of a route",
  "outbound.report_limited":
    "the limit codes of ruling J28 of plan q2 name what the report cannot see, not an error of a route",
};

const ENTRIES = Object.entries(EVENTS) as [string, EventSpec][];

describe("the event table (plan 12h Task 3, spec 31 items 6 and 7)", () => {
  it("has one row for each line of the start list", () => {
    const texts = ENTRIES.flatMap(([, spec]) => (spec.line ? [spec.line.text] : []));
    // 63 of plan 12h, 1 of plan 12g, 10 of plan 12d, 3 + 1 + 3 + 1 + 1 + 1 of
    // plan 12i (Task 14: 1, Task 5: 3, Task 6: 1, Task 7: 1, Task 10: 1), and 1 + 1 of
    // plan 12f2 (Task 4: 1, Task 2: 1). Plan 12o Task 3 adds 1. Plan 13b Task 0 adds 1.
    // Plan 13b Task 9 adds 1. Plan 14a Task 13 adds 1. Plan 14a ruling O-R7 adds 1.
    // Plan 16a Task 5 adds 1. Plan 14b Task 4 (ruling C27) adds 1. Plan 14b Task 6 (C35) adds 1.
    // Plan 14b Task 9 adds 2. Plan 14c Task 0 adds 2. Plan q2 Task 0 adds 1: 98 to 99.
    // Plan q2 Task 3 (ruling J28) adds 1: 99 to 100.
    expect(START_LIST).toHaveLength(
      77 + 1 + 3 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 2 + 2 + 1 + 1,
    );
    expect(texts).toHaveLength(
      77 + 1 + 3 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 1 + 2 + 2 + 1 + 1,
    );
    expect(new Set(texts)).toEqual(new Set(START_LIST));
  });

  it("gives each field a kind and each enum a closed list", () => {
    for (const [name, spec] of ENTRIES)
      for (const [field, f] of Object.entries(spec.fields)) {
        expect(Object.hasOwn(FIELD_KINDS, f.kind), `${name}.${field}`).toBe(true);
        if (f.kind === "enum") expect(f.values?.length ?? 0, `${name}.${field}`).toBeGreaterThan(0);
      }
  });

  it("names a stamp field only in the three route rows of plan 12h", () => {
    // The observer writes the stamp first, so a field of a stamp name would be lost (plan 12h).
    // The rows of plan 12d (SSO and SCIM) hold none.
    const stamped = ENTRIES.flatMap(([name, spec]) =>
      Object.keys(spec.fields)
        .filter((f) => (STAMP_FIELDS as readonly string[]).includes(f))
        .map((f) => `${name}.${f}`),
    );
    expect(stamped.sort()).toEqual([
      "error.internal.route",
      "operator.guard_refused.route",
      "operator.route_unauthorized.route",
    ]);
  });

  it("names no field that can hold a secret, a credential, or free text", () => {
    for (const [name, spec] of ENTRIES)
      for (const [field, f] of Object.entries(spec.fields)) {
        expect(FORBIDDEN, `${name}.${field}`).not.toContain(field);
        // A code is a key of the error codes. Only an event of CODE_LISTS has a closed list.
        if (field === "code")
          expect(f.kind, `${name}.${field}`).toBe(
            Object.hasOwn(CODE_LISTS, name) ? "enum" : "code",
          );
      }
  });

  it("names an event with a code field in each row of CODE_LISTS", () => {
    for (const name of Object.keys(CODE_LISTS)) {
      const spec = ENTRIES.find(([n]) => n === name)?.[1];
      expect(spec?.fields.code?.kind, name).toBe("enum");
    }
  });

  it("validateEvent drops a bad field and names it, and keeps the event", () => {
    expect(validateEvent("social.token_status", { provider: "Google", status: 500 })).toEqual({
      fields: { status: 500 },
      rejected: ["provider"],
    });
  });

  it("validateEvent rejects a value outside the list of an enum field", () => {
    expect(validateEvent("hook.copy_failed", { hook: "x.y" })).toEqual({
      fields: {},
      rejected: ["hook"],
    });
  });

  it("validateEvent rejects an unknown field", () => {
    expect(validateEvent("social.token_status", { provider: "google", extra: 1 })).toEqual({
      fields: { provider: "google" },
      rejected: ["extra"],
    });
  });
});
