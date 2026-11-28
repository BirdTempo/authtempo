import type { ResolvedConfig } from "../config.js";
import { ipKey } from "../limiter/ip-key.js";
import { limit } from "../limiter/limit.js";
import type { LimitWindow } from "../limiter/port.js";
import { hmacSha256Hex, randomToken, sha256Hex } from "../primitives/crypto.js";
import type { DpopBinding } from "../primitives/dpop.js";
import { newId } from "../primitives/ids.js";
import { currentSecret } from "../primitives/keyring.js";
import { namedResource } from "../primitives/resource.js";
import type { OAuthClientRow, OAuthDeviceRow } from "../schema.js";
import { StorageError } from "../storage/port.js";
import { provedAccount } from "./address.js";
import { issuerOf } from "./jwt.js";
import {
  appDelegate,
  authTimeOf,
  consentCovers,
  grantConsent,
  showsDelegateText,
} from "./oauth-authorize.js";
import type { AuthedClient } from "./oauth-client-auth.js";
import { DEVICE_GRANT } from "./oauth-clients.js";
import { DELEGATE_SCOPE, type OAuthResult, oauthFail, oauthOf, oauthOk } from "./oauth-result.js";
import {
  familyRevoked,
  issueDeviceTokens,
  liveUser,
  type TokenAnswer,
  tokenLimited,
} from "./oauth-token.js";
import type { ResolvedSession } from "./sessions.js";

/**
 * The device grant of RFC 8628 (plan 12e, read 2026-10-20). A device without
 * a browser asks for a device code and a user code. The person types the
 * user code on the device page of this server, signed in, and allows or
 * denies. The device polls the token endpoint with the device code. Both
 * codes are credentials: the table holds their hashes, and no code here
 * logs one.
 */

export { DEVICE_GRANT };
export const DEVICE_PREFIX = "od_";
const DEVICE_RE = /^od_[A-Za-z0-9_-]{43}$/;
/** RFC 8628 section 6.1: base 20, no vowel, so a code spells no word. Case does not count. */
export const USER_CODE_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ";
/** RFC 8628 section 5.1: 8 characters of the base-20 set. */
export const USER_CODE_LENGTH = 8;
/** A user code as core shows it and as a URL carries it: two groups of four. */
export const USER_CODE_RE = /^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$/;
/** RFC 8628 section 3.5: a poll that comes too early adds 5 seconds to the interval. */
const SLOW_DOWN_S = 5;
/** A clash of either hash draws both codes again, at most this often. */
const DRAWS = 3;

/*
 * The odds of a guessed user code. 20^8 is about 2^34.5. With n live codes
 * one guess passes with p = n / 20^8, about n × 3.9 × 10⁻¹¹.
 *
 * The limiter port promises no window shape (limiter/port.ts). The three
 * limiters of the repo (memory, D1, Postgres) keep a fixed window, which
 * opens at its first call. A window that opened just before a code started
 * still takes guesses in the first seconds of the code. More windows open in
 * its life: a 10-minute code meets two windows, and a 30-minute code three.
 * So one key gets at most max − 1 + max × ceil(life / 15 minutes) guesses at
 * one code (ruling 48 of plan 12e).
 *
 * - A 10-minute code (the default): 9 guesses per session, p ≈ n × 3.5 × 10⁻¹⁰.
 *   39 guesses per IP, p ≈ n × 1.5 × 10⁻⁹.
 * - A 30-minute code (the maximum): 14 guesses per session, p ≈ n × 5.5 × 10⁻¹⁰.
 *   59 guesses per IP, p ≈ n × 2.3 × 10⁻⁹.
 *
 * A custom limiter whose windows start at fixed clock times gives at most
 * max × (ceil(life / 15 minutes) + 1) guesses. That is 10 per session and 40
 * per IP for a 10-minute code, and 15 and 60 for a 30-minute code. The odds
 * stay below n × 2.4 × 10⁻⁹. A limiter of another shape holds its own bound.
 *
 * An attacker with k addresses multiplies the IP bound by k. A limiter that
 * counts per isolate, as the memory limiter on Workers does, multiplies each
 * bound by the count of isolates. Core keeps the fixed window: a sliding
 * count needs a new call of the limiter port in every adapter, and these
 * bounds stay small.
 *
 * The keyed hash guards a leaked table. 34.5 bits fall to a search of every
 * value in seconds, and the key is the app secret (spec 22 items 3 to 5).
 */

/** The device authorization requests of one IP: the route asks before the client auth, so a failed auth counts. */
export const DEVICE_START_PER_IP = { seconds: 900, max: 30 };
/** The code forms of one session: a guess of a user code costs one. */
export const DEVICE_VERIFY_PER_SESSION = { seconds: 900, max: 5 };
/** The code forms of one IP, over all its sessions. */
export const DEVICE_VERIFY_PER_IP = { seconds: 900, max: 20 };
/**
 * The forms that find one live code, by its keyed hash (ruling 44). A guess
 * finds no code, so this count does not bound a guess. It bounds how many
 * sessions see the consent of one code, as when a phishing link goes to
 * many people.
 */
export const DEVICE_VERIFY_PER_CODE = { seconds: 900, max: 10 };

/**
 * The polls of one device code above one per interval: a retry after a lost
 * answer, or a device clock that runs fast.
 */
const POLL_SLACK = 10;

/**
 * The poll window of one device code (review M1 of plan 12e, RFC 8628
 * section 3.5, read 2026-10-20). A device polls once per `interval` for the
 * whole life of its code. So its key allows `ceil(life / interval)` polls
 * and the slack in one window of the code life. With the defaults that is
 * 130 polls in 600 s. `slow_down` keeps the pace; a poll past the cap
 * answers `slow_down` too, and writes nothing.
 */
function pollWindow(config: ResolvedConfig, row: OAuthDeviceRow): LimitWindow {
  const interval = oauthOf(config).device?.interval ?? row.interval;
  const life = Math.ceil((row.expiresAt.getTime() - row.createdAt.getTime()) / 1000);
  return { seconds: life, max: Math.ceil(life / interval) + POLL_SLACK };
}

/** The row of a device code, or null for a code of another form or an unknown code. */
export async function findDeviceCode(
  config: ResolvedConfig,
  deviceCode: string,
): Promise<OAuthDeviceRow | null> {
  if (!DEVICE_RE.test(deviceCode)) return null;
  return config.storage.findOne("oauthDevice", [
    { field: "deviceCodeHash", op: "eq", value: await sha256Hex(deviceCode) },
  ]);
}

/**
 * True when a poll counts on the key of its code (review n1 of plan 12e).
 * The code is known, and the request names the client of the code. A failed
 * auth of such a poll also counts on `oauth-token:ip` (the token route).
 */
export const pollOnCode = (
  row: OAuthDeviceRow | null,
  clientId: string | null,
): row is OAuthDeviceRow => row !== null && clientId === row.clientId;

/**
 * The count of one poll, before the client auth, so a failed auth counts
 * too. A poll of a known code under its own client counts on the key of the
 * code, never on `oauth-token:ip`. A device that waits for its person would
 * spend that budget in 5 minutes. It would spend the budget of each other
 * client on the IP with it. Each other poll counts on `oauth-token:ip`: an
 * unknown code, so a guess still costs, and a code under another client id.
 * So a known code lifts no per-IP count of a failed auth. Answers the
 * refusal, or null.
 */
export async function pollLimited(
  config: ResolvedConfig,
  row: OAuthDeviceRow | null,
  clientId: string | null,
  ip: string | null,
): Promise<"rate_limited" | "slow_down" | null> {
  if (!pollOnCode(row, clientId)) return (await tokenLimited(config, ip)) ? "rate_limited" : null;
  return (await limit(
    config,
    "oauth-device-poll:code",
    row.deviceCodeHash,
    pollWindow(config, row),
  ))
    ? null
    : "slow_down";
}

/** The answer of RFC 8628 section 3.2. */
export interface DeviceAuthorizationAnswer {
  device_code: string;
  user_code: string;
  verification_uri: string;
  verification_uri_complete: string;
  expires_in: number;
  interval: number;
}

/** One letter of the alphabet per byte under 240: 240 is the largest multiple of 20 under 256, so each letter is uniform. */
function newUserCode(): string {
  let out = "";
  const buf = new Uint8Array(USER_CODE_LENGTH * 2);
  while (out.length < USER_CODE_LENGTH) {
    crypto.getRandomValues(buf);
    for (const b of buf) {
      if (b >= 240) continue;
      out += USER_CODE_ALPHABET[b % 20];
      if (out.length === USER_CODE_LENGTH) break;
    }
  }
  return out;
}

/** `XXXX-XXXX` of 8 letters. */
const shown = (code: string) => `${code.slice(0, 4)}-${code.slice(4)}`;

/**
 * The typed code as `XXXX-XXXX`, or null. The input is upper-cased, and
 * each character outside the alphabet goes, so a space, a dash, or a vowel
 * changes nothing. Then exactly 8 letters must remain.
 */
export function normalizeUserCode(input: string): string | null {
  const letters = [...input.toUpperCase()].filter((c) => USER_CODE_ALPHABET.includes(c)).join("");
  return letters.length === USER_CODE_LENGTH ? shown(letters) : null;
}

/** The keyed hash of a user code in its `XXXX-XXXX` form, under one secret value. */
const userCodeHash = (secret: string, code: string) => hmacSha256Hex(secret, code.replace("-", ""));

/** The device page URL that the answer names (RFC 8628 section 3.2). */
const verificationUri = (config: ResolvedConfig) => `${issuerOf(config)}/oauth/device`;

/**
 * The device authorization request of RFC 8628 section 3.1, for a client
 * that `authenticateClient` checked. The client must hold the device grant.
 * A pairwise client is refused: the grant has no redirect, so nothing ties a
 * sector to the client (ruling 34). `scope` and `resource` are checked as the
 * authorize step checks them. `dpop` is the key of an optional proof: the
 * poll then needs a proof of that key.
 */
export async function startDevice(
  config: ResolvedConfig,
  input: {
    client: AuthedClient;
    scope: string | null;
    resource: string | null;
    dpop: DpopBinding | null;
  },
): Promise<OAuthResult<DeviceAuthorizationAnswer>> {
  const oauth = oauthOf(config);
  const device = oauth.device;
  const { client } = input.client;
  if (!device || !client.grantTypes.includes(DEVICE_GRANT) || client.subjectType === "pairwise")
    return oauthFail("unauthorized_client");
  // oauth.defaultResource takes the place of an absent resource; else the 9g rule (ruling 52 of plan 12e).
  const resource = namedResource(input.resource) ?? oauth.defaultResource;
  if (resource === null || !oauth.resources.includes(resource)) return oauthFail("invalid_target");
  const scopes = [...new Set((input.scope ?? "").split(" ").filter((s) => s.length > 0))];
  if (scopes.length === 0 || scopes.some((s) => !oauth.scopes.has(s)))
    return oauthFail("invalid_scope");
  const now = config.clock.now();
  for (let draw = 1; ; draw++) {
    const deviceCode = randomToken(DEVICE_PREFIX);
    const userCode = shown(newUserCode());
    try {
      await config.storage.create("oauthDevice", {
        id: newId(now),
        deviceCodeHash: await sha256Hex(deviceCode),
        userCodeHash: await userCodeHash(currentSecret(config.keyring), userCode),
        secretVersion: config.keyring.current,
        clientId: client.id,
        scopes,
        resource: resource,
        status: "pending",
        userId: null,
        sessionId: null,
        interval: device.interval,
        lastPolledAt: null,
        dpopJkt: input.dpop?.jkt ?? null,
        expiresAt: new Date(now.getTime() + device.codeTtlMinutes * 60_000),
        createdAt: now,
        updatedAt: now,
      });
    } catch (e) {
      if (e instanceof StorageError && e.code === "unique_violation" && draw < DRAWS) continue;
      throw e;
    }
    const uri = verificationUri(config);
    return oauthOk({
      device_code: deviceCode,
      user_code: userCode,
      verification_uri: uri,
      verification_uri_complete: `${uri}?user_code=${userCode}`,
      expires_in: device.codeTtlMinutes * 60,
      interval: device.interval,
    });
  }
}

/**
 * The live pending row of a user code in its `XXXX-XXXX` form, or null. The
 * code is hashed under each version that the keyring holds, so a code from
 * before a new secret version still matches. The keyring holds distinct
 * values, so the hash under one value finds only a row of that value. A
 * check of `secretVersion` would decide nothing (ruling 48 of plan 12e).
 */
export async function findUserCode(
  config: ResolvedConfig,
  userCode: string,
): Promise<OAuthDeviceRow | null> {
  const now = config.clock.now().getTime();
  for (const version of config.keyring.versions) {
    const secret = config.keyring.valueOf(version);
    if (secret === null) continue;
    const row = await config.storage.findOne("oauthDevice", [
      { field: "userCodeHash", op: "eq", value: await userCodeHash(secret, userCode) },
    ]);
    if (row && row.status === "pending" && row.expiresAt.getTime() > now) return row;
  }
  return null;
}

/**
 * The mark of a device consent page that showed the built-in text of
 * `delegate` (ruling T19-R3): a hidden field of the decision form. The
 * device row has no field for it, so the page posts it back with `decision`.
 * Only this exact value counts; another value or an empty one is no mark.
 */
export const DEVICE_DELEGATE_FIELD = "delegate_text";
export const DEVICE_DELEGATE_VALUE = "1";

/** The answer of the device page to one post. */
export type DeviceStep =
  | { kind: "error"; error: "rate_limited" | "invalid_request" }
  | { kind: "code"; userCode: string; error: "invalid_code" | "unverified" }
  | {
      kind: "consent";
      userCode: string;
      row: OAuthDeviceRow;
      client: OAuthClientRow;
      /** The page shows the built-in text of `delegate`, so its form holds `DEVICE_DELEGATE_FIELD`. */
      delegateText: boolean;
    }
  | { kind: "done"; approved: boolean };

/**
 * One post of the device page (RFC 8628 section 3.3). The route checked the
 * Origin and the session. The counts run first, per IP and per session, so a
 * guess costs one form. A found code also counts on its own key. Without
 * `decision` the step shows the consent. With `allow` or `deny` it decides,
 * by one conditional update on `status`: of two parallel decisions, one wins.
 *
 * `delegateText` is true when the post holds `DEVICE_DELEGATE_FIELD` with
 * `DEVICE_DELEGATE_VALUE`: the page that the person saw showed the built-in
 * text of `delegate`. Only then does the allow write `delegateAt`.
 */
export async function decideDevice(
  config: ResolvedConfig,
  input: {
    userCode: string;
    decision: string | null;
    session: ResolvedSession;
    ip: string | null;
    /** Absent: no mark, so the allow writes no date (fail closed). */
    delegateText?: boolean;
  },
): Promise<DeviceStep> {
  if (!(await limit(config, "oauth-device-verify:ip", ipKey(input.ip), DEVICE_VERIFY_PER_IP)))
    return { kind: "error", error: "rate_limited" };
  if (
    !(await limit(
      config,
      "oauth-device-verify:session",
      input.session.session.id,
      DEVICE_VERIFY_PER_SESSION,
    ))
  )
    return { kind: "error", error: "rate_limited" };
  if (input.decision !== null && input.decision !== "allow" && input.decision !== "deny")
    return { kind: "error", error: "invalid_request" };
  const userCode = normalizeUserCode(input.userCode);
  const row = userCode === null ? null : await findUserCode(config, userCode);
  if (userCode === null || row === null)
    return { kind: "code", userCode: userCode ?? "", error: "invalid_code" };
  if (!(await limit(config, "oauth-device-verify:code", row.userCodeHash, DEVICE_VERIFY_PER_CODE)))
    return { kind: "error", error: "rate_limited" };
  const { user } = input.session;
  // A grant needs a proved session of a proved account (spec 8.7, plan 12p), as at the
  // authorize step. A session made before the proof of its address approves no device.
  if (!provedAccount(input.session)) return { kind: "code", userCode, error: "unverified" };
  const client = await config.storage.findOne("oauthClient", [
    { field: "id", op: "eq", value: row.clientId },
  ]);
  if (!client) return { kind: "code", userCode, error: "invalid_code" };
  const delegateText = showsDelegateText(config, row.scopes);
  const consentStep: DeviceStep = { kind: "consent", userCode, row, client, delegateText };
  if (input.decision === null) return consentStep;
  // Ruling T19-R6: an allow gives no scope that this instance does not serve.
  // A row can hold one from a time with another config, for example
  // `delegate` from a time with `agents` on, shown here with its bare name.
  // The authorize refuses such a request at its check and sends the error to
  // the client. Here the allow decides as a deny: the row is denied, no
  // consent is written, the page says that the device is not connected, and
  // the poll answers `access_denied`. Dropping the scope would give the
  // device less than it asked with no sign. This reads nothing more.
  const served = row.scopes.every((s) => oauthOf(config).scopes.has(s));
  const approved = input.decision === "allow" && served;
  const marked = input.delegateText === true;
  // The mark of the device page lives in the posted form (ruling T19-R3), not
  // in the device row, which has no field for it. The authorize keeps its own
  // mark in the held request. The field has the trust of `decision` in the
  // same form: the person who consents posts it, behind the Origin check and
  // the session of the route. A client cannot set it. A person who adds it by
  // hand marks only their own consent.
  //
  // An allow with no mark for a row that asks for the built-in `delegate`
  // (ruling T19-R4): a page of an instance with `agents` off, or a custom
  // `oauth.devicePage` that drops the field. With no date in the consent, the
  // answer is the consent step again, as this instance shows it, with the
  // built-in text and the field. The row stays pending, so the person can
  // approve the true text. With a date, the allow goes on. Only this path
  // reads the consent here: an allow of no `delegate` or with the mark reads
  // nothing more.
  if (
    approved &&
    delegateText &&
    !marked &&
    !(await consentCovers(config, user.id, client.id, [DELEGATE_SCOPE]))
  )
    return consentStep;
  // The mirror (ruling T19-R5): an allow with the mark of the built-in text,
  // taken while `agents` is off and the config defines an app scope
  // `delegate`. The date of the approve would say "built-in", and the poll
  // here would then refuse the app scope. So the answer is the consent step
  // again, as this instance shows it, with the app text and no field. The row
  // stays pending and nothing is written. This path reads nothing more.
  if (approved && marked && appDelegate(config) && row.scopes.includes(DELEGATE_SCOPE))
    return consentStep;
  // The consent first: a poll that sees `approved` then finds it.
  if (approved) await grantConsent(config, user.id, client.id, row.scopes, marked);
  const now = config.clock.now();
  const n = await config.storage.update(
    "oauthDevice",
    [
      { field: "id", op: "eq", value: row.id },
      { field: "status", op: "eq", value: "pending" },
      { field: "expiresAt", op: "gt", value: now },
    ],
    {
      status: approved ? "approved" : "denied",
      userId: user.id,
      sessionId: input.session.session.id,
      updatedAt: now,
    },
  );
  if (n !== 1) return { kind: "code", userCode, error: "invalid_code" };
  return { kind: "done", approved };
}

/**
 * The device access token request of RFC 8628 section 3.4, for a client
 * that `authenticateClient` checked. Only the client of the row may poll.
 * A row of a DPoP key needs a proof of that key. The answers follow section
 * 3.5. A poll within `interval` of the last answers `slow_down` and adds 5
 * seconds. The approved row is spent by one conditional update on `status`,
 * so of two parallel polls one gets the tokens. A later poll answers
 * `invalid_grant`.
 */
export async function pollDevice(
  config: ResolvedConfig,
  input: { deviceCode: string; client: AuthedClient; dpop: DpopBinding | null },
): Promise<OAuthResult<TokenAnswer>> {
  const { client } = input.client;
  if (!client.grantTypes.includes(DEVICE_GRANT)) return oauthFail("unauthorized_client");
  // A read after the client auth, not the row of the count. The auth of a
  // metadata document can drop the client's device rows (ruling 48).
  const row = await findDeviceCode(config, input.deviceCode);
  if (!row || row.clientId !== client.id) return oauthFail("invalid_grant");
  if (row.dpopJkt !== null && input.dpop?.jkt !== row.dpopJkt)
    return oauthFail("invalid_dpop_proof");
  if (row.status === "spent") return oauthFail("invalid_grant");
  const now = config.clock.now();
  if (row.expiresAt.getTime() <= now.getTime()) return oauthFail("expired_token");
  if (row.status === "denied") return oauthFail("access_denied");
  const last = row.lastPolledAt;
  const early = last !== null && now.getTime() - last.getTime() < row.interval * 1000;
  const polled = await config.storage.update(
    "oauthDevice",
    [
      { field: "id", op: "eq", value: row.id },
      { field: "lastPolledAt", op: "eq", value: last },
    ],
    {
      lastPolledAt: now,
      interval: early ? row.interval + SLOW_DOWN_S : row.interval,
      updatedAt: now,
    },
  );
  // A parallel poll moved `lastPolledAt` first: this one came too early too.
  if (early || polled !== 1) return oauthFail("slow_down");
  if (row.status === "pending" || row.userId === null) return oauthFail("authorization_pending");
  // Ruling T19-R6: a row allowed before, polled on an instance that does not
  // serve one of its scopes, gives no token. The row stays approved and
  // unspent, so a poll on an instance that serves each scope again succeeds.
  if (!row.scopes.every((s) => oauthOf(config).scopes.has(s))) return oauthFail("invalid_scope");
  const spent = await config.storage.update(
    "oauthDevice",
    [
      { field: "id", op: "eq", value: row.id },
      { field: "status", op: "eq", value: "approved" },
    ],
    { status: "spent", updatedAt: now },
  );
  if (spent !== 1) return oauthFail("invalid_grant");
  // The device row's time (ruling 29): an approval that landed beside the ban
  // gives nothing. A row that started before the end of a ban gives nothing
  // either, also with an approval after the unban: the device starts again.
  const user = await liveUser(config, row.userId, row.createdAt);
  if (!user) return oauthFail("invalid_grant");
  // The family of the device starts at its row. A SCIM deprovision that ended the access of
  // the user after it gives nothing (ruling 69 of plan 12d): its small round keeps the row.
  if (await familyRevoked(config, user, { familyId: row.id, createdAt: row.createdAt }))
    return oauthFail("invalid_grant");
  // A grant revoke after the approval deletes the consent, and the row gives nothing.
  if (!(await consentCovers(config, user.id, client.id, row.scopes)))
    return oauthFail("invalid_grant");
  const session =
    row.sessionId === null
      ? null
      : await config.storage.findOne("session", [{ field: "id", op: "eq", value: row.sessionId }]);
  return issueDeviceTokens(config, {
    row,
    user,
    client: input.client,
    authTime: session ? authTimeOf(session) : null,
    dpop: input.dpop,
  });
}
