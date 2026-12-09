import type { MailMessage, ResolvedConfig } from "../config.js";
import { isIpLiteral } from "../limiter/ip-key.js";
import type { ExpiryKind, ExpiryStage } from "../schema.js";

/**
 * The credential-change notices (plan 12a, spec 8.15; ASVS 5.0.0 6.3.7).
 * One mail goes after each change of a way in, to the user's address. For a
 * change of address, it goes to the old address. The notice is a message,
 * not a proof: it holds no link and no code. It is on by default, and
 * `account.notices: false` turns it off.
 */

export type NoticeEvent =
  | "password_changed"
  | "password_reset"
  | "email_changed"
  | "factor_enabled"
  | "factor_disabled"
  | "passkey_added"
  | "passkey_removed"
  | "identity_linked"
  | "identity_unlinked"
  | "account_deleted"
  // plan 12i: the username is a way in (spec 32 item 7).
  | "username_changed"
  // plan 12i: the phone is a way in (spec 32 item 5).
  | "phone_changed"
  // plan 12f: a platform operator opened a session on the account, for support.
  | "impersonation_started"
  // plan 13a: the notices of an organization's SSO setup, to each owner.
  | SetupNoticeEvent
  // plan 13b: a SAML certificate, a SCIM token, or a setup link ends soon. To each owner.
  | "sso_expiring"
  // plan 14b: a canary of an agent grant of the user tripped (spec 6.6).
  | "agent_tripped";

/**
 * The notices of plan 13a. They tell an owner about the organization, not
 * about a way in to the account, so they have their own text.
 */
export type SetupNoticeEvent = "sso_setup_ready" | "sso_activated";

/** What a notice mail builder gets. Core sends the mail to `email`, whatever `to` the builder answers. */
export interface NoticeMailInput {
  event: NoticeEvent;
  /** The user's address. For `email_changed`, the old address. */
  email: string;
  appName: string;
  at: Date;
  ip: string | null;
  userAgent: string | null;
  /** The provider of `identity_linked` and `identity_unlinked`. */
  provider?: string;
  /** The new address of `email_changed`. */
  newEmail?: string;
  /**
   * The setup link of `sso_setup_ready` and `sso_activated`: its id and the note of its maker
   * (the IT contact). Never the link token or its hash. The note is text of a manager: a builder
   * that renders HTML must escape it.
   */
  setup?: { linkId: string; note: string };
  /**
   * The row of `sso_expiring` (plan 13b): its kind, its id, its label, its end, and the stage in
   * days. Never a token, a hash, or a certificate. The label is text of a manager: a builder
   * that renders HTML must escape it.
   */
  expiring?: { kind: ExpiryKind; id: string; label: string; at: Date; days: ExpiryStage };
}

/**
 * The first line of each notice but the impersonation, setup, and expiry notices, which have
 * their own text.
 */
const WHAT: Readonly<
  Record<Exclude<NoticeEvent, "impersonation_started" | SetupNoticeEvent | "sso_expiring">, string>
> = {
  password_changed: "Your password was changed.",
  password_reset: "Your password was reset.",
  email_changed: "The email address of your account was changed.",
  factor_enabled: "A second factor was turned on for your account.",
  factor_disabled: "A second factor was turned off for your account.",
  passkey_added: "A passkey was added to your account.",
  passkey_removed: "A passkey was removed from your account.",
  identity_linked: "A sign-in provider was linked to your account.",
  identity_unlinked: "A sign-in provider was removed from your account.",
  account_deleted: "Your account was deleted.",
  username_changed: "The username of your account was changed.",
  phone_changed: "The phone number of your account was changed.",
  agent_tripped:
    "A canary of an agent grant of your account was used. The app's canary rule acted on that grant.",
};

/** The name of each row of the expiry notice. */
const EXPIRY_NAME: Readonly<Record<ExpiryKind, string>> = {
  saml_certificate: "The SAML certificate of the connection",
  scim_token: "The SCIM token",
  setup_link: "The SSO setup link",
};

/**
 * What an owner does before the end. A SAML certificate past its end still verifies (saml-sp.ts),
 * so the text says when the sign-ins stop.
 */
const EXPIRY_STEP: Readonly<Record<ExpiryKind, string>> = {
  saml_certificate:
    "Sign-ins go on after this date until the IdP signs with a certificate that is not uploaded. Upload the new certificate of the IdP before it changes.",
  scim_token: "Make a new SCIM token and put it in the directory before this date.",
  setup_link: "Make a new setup link if the IT contact still needs one.",
};

/** The default notices. `account.notices.mail` replaces them. */
export function defaultNoticeMail(input: NoticeMailInput): MailMessage {
  const subject = `Security notice for your ${input.appName} account`;
  // The text of plan 12f Task 11. The operator acts for the app, so the
  // user asks the app, not a reset. It holds no IP: the operator's address
  // stays with the operator (plan 12f deviation 13).
  if (input.event === "impersonation_started")
    return {
      to: input.email,
      subject,
      text: [
        `An operator of ${input.appName} opened a session on your account at ${input.at.toISOString()}, for support.`,
        `If you did not ask for support, contact ${input.appName}.`,
      ].join("\n"),
    };
  // The two setup notices (plan 13a). They name the link by its id and note, and hold no token.
  if (input.event === "sso_setup_ready" || input.event === "sso_activated") {
    const lines = [
      input.event === "sso_setup_ready"
        ? "The SSO setup of your organization is ready for an owner."
        : "An owner turned on the SSO setup of your organization.",
    ];
    if (input.setup !== undefined) {
      lines.push(`Setup link: ${input.setup.linkId}.`, `Note: ${input.setup.note}`);
    }
    if (input.event === "sso_setup_ready")
      lines.push("Open the SSO page of your organization to test and turn on the connection.");
    lines.push(`Time: ${input.at.toISOString()}.`);
    return {
      to: input.email,
      subject: `SSO setup notice for ${input.appName}`,
      text: lines.join("\n"),
    };
  }
  // The expiry notice (plan 13b). It names the kind, the label, the id, the end, and the days.
  // It holds no token, no hash, and no certificate.
  if (input.event === "sso_expiring") {
    const lines = ["An SSO credential of your organization ends soon."];
    const e = input.expiring;
    if (e !== undefined) {
      const days = e.days === 1 ? "1 day" : `${e.days} days`;
      lines.push(
        `${EXPIRY_NAME[e.kind]} "${e.label}" (${e.id}) ends in ${days}, at ${e.at.toISOString()}.`,
        EXPIRY_STEP[e.kind],
      );
    }
    lines.push(`Time: ${input.at.toISOString()}.`);
    return { to: input.email, subject: `SSO notice for ${input.appName}`, text: lines.join("\n") };
  }
  const lines = [WHAT[input.event]];
  if (input.newEmail !== undefined) lines.push(`The new address is ${input.newEmail}.`);
  if (input.provider !== undefined) lines.push(`The provider is ${input.provider}.`);
  lines.push(`Time: ${input.at.toISOString()}.`);
  // Only an IP literal: on a host with no `clientIp` of its own, the caller
  // writes the header, and its text must not reach the owner's notice.
  if (input.ip !== null && isIpLiteral(input.ip)) lines.push(`IP address: ${input.ip}.`);
  // A person who lost the mailbox or the account cannot reset through it.
  // So these two notices name the support path (owner decision 2).
  if (input.event === "email_changed" || input.event === "account_deleted")
    lines.push(`If you did not make this change, contact the support of ${input.appName} at once.`);
  else if (input.event === "agent_tripped")
    // A trip is not an act of the user, so the advice of a credential change does not fit.
    lines.push("Open the agent grants of your account to see what the rule did.");
  else lines.push("If this was not you, reset your password and end your other sessions.");
  return { to: input.email, subject, text: lines.join("\n") };
}

/**
 * One notice, after the commit of its change, never inside a transaction.
 * A builder or a mail port that throws writes one line with the event and
 * the filtered error name. The flow then answers its success: the change is
 * committed, and a notice must not undo it. The line holds no address and
 * no error message, because app code sets both. A user with no address
 * (plan 12i) gets no notice, and the call writes no line. The answer is
 * true when the mail port took the mail (plan 13b counts the sent notices).
 */
export async function sendNotice(
  config: ResolvedConfig,
  input: Omit<NoticeMailInput, "appName" | "at" | "email"> & { email: string | null },
): Promise<boolean> {
  const notices = config.account.notices;
  const { email } = input;
  if (!notices || email === null) return false;
  try {
    const message = notices.mail({
      ...input,
      email,
      appName: config.appName,
      at: config.clock.now(),
    });
    // To the user's address, whatever the builder wrote.
    await config.mail.send({ ...message, to: email });
    return true;
  } catch (e) {
    config.observe.emit({ name: "notice.mail_failed", event: input.event, errorName: e });
    return false;
  }
}
