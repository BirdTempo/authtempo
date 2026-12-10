import type { ResolvedConfig } from "../config.js";
import { NO_IP_KEY } from "./ip-key.js";
import { windowFor } from "./limit-window.js";
import type { LimitWindow } from "./port.js";

/**
 * Every limit of core (plan 12h). The limits page lists exactly these, and
 * check-limits holds it. A key is <family>:<subject>. An event carries the
 * family only, because the subject is an address, an IP, or a user id (spec
 * 31 item 10).
 */
export const LIMIT_FAMILIES = Object.freeze([
  "magic-link:ip",
  "magic-link:email",
  "social-start:ip",
  "social-link:user",
  // Ruling 68 Minor 2 of the 12j lane: a callback form post, counted before its read.
  "social-callback:ip",
  "passkey-options:ip",
  "passkey-verify:ip",
  "handoff-start:ip",
  "handoff-redeem:ip",
  "password-sign-up:ip",
  "password-sign-up:email",
  "password:ip",
  "password:email",
  "password:user",
  "password-resend:ip",
  "password-resend:email",
  // Plan 12i Task 20: the sign-up code.
  "password-verify-code:ip",
  "password-verify-code:email",
  "password-verify-code:email-day",
  "password-reset:ip",
  "password-reset:email",
  "password-reset-post:ip",
  "password-change:user",
  "otp:ip",
  "otp:email",
  "otp:email-day",
  "otp-verify:ip",
  "otp-verify:email",
  // Plan 12i: the phone code. all-day is the daily cap of the deployment.
  "phone-otp:ip",
  "phone-otp:phone",
  "phone-otp:phone-day",
  "phone-otp:all-day",
  "phone-verify:ip",
  "phone-verify:phone",
  // Plan 12i Task 5: the codes and notes of /phone/add.
  "phone-add:user",
  "phone-add:phone",
  "totp-code:user",
  "totp-code:user-day",
  "totp-setup:user",
  "totp-verify:ip",
  "second-factor-passkey:ip",
  "second-factor-email:user",
  "totp:email-day",
  "invite:user",
  "invite:email",
  "invitation-accept:ip",
  "slug-check:user",
  "token-create:user",
  "token-use:tk",
  "token-use:to",
  "reauth:user",
  "reauth-mail:user",
  "session-revoke:user",
  "user-update:user",
  "passkey-rename:user",
  "email-change:user",
  "email-change:email",
  "email-change-confirm:ip",
  "unlink:user",
  "user-delete:user",
  "user-delete-confirm:ip",
  "token-live:session",
  "operator:ip",
  "operator-secrets:ip",
  "operator-users:ip",
  "operator-users:secret",
  "operator:user",
  "operator-impersonate:user",
  // A delete cannot be undone: the count bounds what a leaked credential destroys (plan 12f2).
  "operator-delete:actor",
  // Each create can send one mail: a leaked credential must not become a mail cannon (plan 12f2).
  "operator-create:actor",
  // The confirm of an invitation link: each POST spends a hash and a read (plan 12f2 Task 3).
  "user-invite-confirm:ip",
  "oauth-register:ip",
  "oauth-authorize:ip",
  "oauth-token:ip",
  "oauth-token-origin:ip",
  "oauth-device:ip",
  "oauth-device-poll:code",
  "oauth-device-verify:ip",
  "oauth-device-verify:session",
  "oauth-device-verify:code",
  "oauth-introspect:ip",
  "oauth-introspect:client",
  "oauth-end-session:ip",
  "oauth-credentials:client",
  // Plan 14a Task 9: the use route, by IP and by resource server, and the
  // `perMinute` cap of one agent grant, whose window comes from the grant.
  "agents-use:ip",
  "agents-use:client",
  "agents-rate:grant",
  // Plan 14b ruling C20: the deny receipts of one grant, by grant id (Task 5).
  "agents-deny:grant",
  // Plan 14b ruling C48: the tool trips of one grant that changed no grant row, by grant id. On
  // the family of the denies, an agent filled the cap with its own denied writes, and its decoy
  // call then sent no receipt and no hook call.
  "agents-trip:grant",
  // Plan 14b ruling C44: the trip mails of one user, by user id. Without it a client with the
  // refresh token of the user could make a grant, trip it, and send one mail for each loop.
  "agents-trip:user",
  // Plan 14c ruling A11: the new approvals of one grant, by grant id, and the notices of the
  // approvals of one user, by user id.
  "agents-approval:grant",
  "agents-approval:user",
  // Plan 12d: the SSO manager routes, the domain proof, the sign-in, and the SCIM server.
  "sso-manage:user",
  // Ruling 69 of the 12j lane: the large body reads of one person at the SSO connection writes.
  "sso-large-read:user",
  "sso-domain-verify:org",
  "sso-discover:ip",
  "sso-start:ip",
  "sso-acs:ip",
  "scim-auth:ip",
  "scim:token",
  // Plan 13a Task 3: the open of a setup link, by IP (each try) and by link (each live open).
  "setup-open:ip",
  "setup-open:link",
  // Plan 13a Task 12: the loads of the confirm page, by IP, apart from the opens.
  "setup-page:ip",
  // Plan 13a Task 4: the draft writes of one setup link (domain, connection, token).
  "setup-draft:link",
  // Plan 13a Task 9: the loads of the setup page, by IP (each load, a refused cookie too).
  "setup-status:ip",
  // Plan 13a Task 7: the test starts of one connection (a run row each).
  "setup-test:connection",
  // Plan 12i: the username set and the availability check.
  "username:user",
  "username-available:ip",
  // Plan 12i Task 3: the password sign-in by username and by phone.
  "password:username",
  "password:phone",
  // Plan 12i Task 6: the anonymous sign-in, and its own delete. all-day is
  // the daily cap of the deployment.
  "anonymous:ip",
  "anonymous:all-day",
  "anonymous-delete:user",
  // Plan 12i Task 8: the options of a passkey-first sign-up. all-day is
  // the daily cap of the deployment.
  "passkey-sign-up:ip",
  "passkey-sign-up:all-day",
  // Plan 12i Task 11: the multi-session routes.
  "multi-session:ip",
  // Plan 12i Task 10: the ID-token nonce and the ID-token sign-in.
  "id-token-nonce:ip",
  "id-token:ip",
] as const);

export type LimitFamily = (typeof LIMIT_FAMILIES)[number];

/**
 * The one caller of `limiter.allow` in core (spec 31 item 10). It counts the
 * call on `<family>:<subject>`, the stored key of every release before, so a
 * window keeps its count across the upgrade. A refusal emits `limit.hit`
 * with the family and no part of the subject. It answers true when the call
 * is within the limit.
 */
export async function limit(
  config: ResolvedConfig,
  family: LimitFamily,
  subject: string,
  window: LimitWindow,
): Promise<boolean> {
  refuseNoClientIp(config, family, subject);
  const allowed = await config.limiter.allow(
    `${family}:${subject}`,
    windowFor(config.limits, family, window),
  );
  if (!allowed) config.observe.emit({ name: "limit.hit", family });
  return allowed;
}

/**
 * The rule of `limits.noClientIp: "refuse"` in the engine. `handle` answers
 * 403 `client_ip_missing` before any route, so a request never comes here
 * with no IP. An in-process call of `auth.api` with `ip: null` does. A count
 * on the shared key is what the setting forbids, and a refusal as
 * `rate_limited` would hide the cause. So the call throws, and its text
 * tells the app what to pass. Only `ipKey(null)` gives the bare key: each
 * text of a custom `clientIp` gets `text:` first.
 */
function refuseNoClientIp(config: ResolvedConfig, family: LimitFamily, subject: string): void {
  if (config.limits.noClientIp !== "refuse") return;
  if (subject !== NO_IP_KEY || !family.endsWith(":ip")) return;
  throw new Error(
    `authtempo: limits.noClientIp is "refuse", and a call counted ${family} with no client IP. Pass the client IP of the person as ip. For a call with no person, pass a fixed text that names the caller.`,
  );
}

/**
 * Spends the rest of the window of `<family>:<subject>`: it counts until the
 * limiter refuses, at most `window.max + 1` calls. So each `limit` call of
 * that key answers false until the window ends. When the window had ended,
 * the first call opens a new one, and the spend fills it. A spend refuses
 * no caller, so it emits no `limit.hit`. A large read of a user that takes
 * more than 8 s spends its large reads (rulings 75 and 79 of the 12j lane).
 */
export async function spendLimit(
  config: ResolvedConfig,
  family: LimitFamily,
  subject: string,
  window: LimitWindow,
): Promise<void> {
  // The same window as `limit` counts on, or the spend fills another count.
  const w = windowFor(config.limits, family, window);
  for (let i = 0; i <= w.max; i++)
    if (!(await config.limiter.allow(`${family}:${subject}`, w))) return;
}
