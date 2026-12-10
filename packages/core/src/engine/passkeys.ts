import { CREDENTIAL_ID_MAX_BYTES } from "../bounds.js";
import { checkCaptcha } from "../captcha.js";
import type { ResolvedConfig } from "../config.js";
import { ipKey } from "../limiter/ip-key.js";
import { limit } from "../limiter/limit.js";
import { fromBase64Url, randomBase64Url, sha256Hex, toBase64Url } from "../primitives/crypto.js";
import { newId } from "../primitives/ids.js";
import type { PasskeyHint } from "../primitives/passkey-hints.js";
import { fail, ok, type Result } from "../result.js";
import {
  AGENT_APPROVAL_PASSKEY_AGE_MINUTES,
  type PasskeyRow,
  type SessionRow,
  type UserRow,
  type VerificationRow,
} from "../schema.js";
import {
  type AuthenticationResponseJSON,
  PasskeyAlgorithmError,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
  type RegisteredPasskey,
  type RegistrationResponseJSON,
} from "../seams/webauthn.js";
import { StorageError, type Where } from "../storage/port.js";
import { passkeyUserName, provedAccount } from "./address.js";
import {
  type AnonymousCaller,
  anonymousData,
  recordedAnonymous,
  upgradeProof,
  upgradeSteps,
} from "./anonymous.js";
import { createSteps } from "./create-steps.js";
import { hookGuard } from "./hooks.js";
import { guardedRemove } from "./identities.js";
import { sendNotice } from "./notices.js";
import {
  type PasskeySignInExtensions,
  registrationExtensions,
  signInExtensions,
  storedFlags,
  withExtensions,
  withoutSecretOutputs,
} from "./passkey-extensions.js";
import { FactorRaceError, factorRow, later } from "./second-factor.js";
import { prepareSession, type ResolvedSession, sessionOpened, writeSession } from "./sessions.js";
import { enforcedAnswer } from "./sso/enforce.js";
import { draftUserRow, mayCreateUser, validShownName } from "./users.js";

const CHALLENGE_TTL_MS = 5 * 60_000;
const SIGN_IN = "sign-in";
/** The identifier of a sign-up challenge row: no user exists yet (plan 12i Task 8). */
const SIGN_UP = "sign-up";
const OPTIONS_LIMIT = { seconds: 15 * 60, max: 30 };
const VERIFY_LIMIT = { seconds: 15 * 60, max: 20 };

/**
 * The renames of one user's passkeys: 30 per 15 minutes on the key
 * `passkey-rename:user:<userId>` (plan 12a Task 19). A settings page renames
 * by hand, so 30 leaves room. The README "Account" table and the limits page
 * state the same key, window, and count.
 */
export const RENAME_PER_USER = { seconds: 900, max: 30 };

/**
 * The options of a passkey-first sign-up: 10 per hour on the key
 * `passkey-sign-up:ip:<ip>` (plan 12i Task 8). Each call writes a challenge
 * row, and its verify writes a user. The limits page states the same key,
 * window, and count.
 */
export const SIGN_UP_PER_IP = { seconds: 3600, max: 10 };
/** The window of the daily cap (ruling 38 M3). The max is `passkey.signUp.dailyCap`. */
const SIGN_UP_CAP_WINDOW_SECONDS = 86_400;
/** The subject of the daily cap: one count for the deployment. */
const SIGN_UP_CAP_SUBJECT = "deployment";

/**
 * The longest name of a passkey-first sign-up, in UTF-16 code units (plan
 * 12i Task 8). The name is the WebAuthn `user.name` and `displayName`. An
 * authenticator may cut a long name, so the list of the device could show
 * two accounts with one name.
 */
const SIGN_UP_NAME_MAX = 80;

/** The longest passkey name, in UTF-16 code units: the bound of the registration since plan 4. */
const PASSKEY_NAME_MAX = 64;

/**
 * The passkey name rule: the character rule of a user name, with at most 64
 * code units (plan 12a Task 19). The device list and the notices show the
 * name, so a bidi override must not make one passkey read as another. The
 * rename refuses a name that breaks it; the registration stores no name.
 */
function validPasskeyName(name: string): boolean {
  return validShownName(name, PASSKEY_NAME_MAX);
}

/**
 * The stored name of a registration (plan 12a Task 19, review M2). The device
 * has made its credential before the server sees the name, so a name never
 * refuses the credential. A name that is blank after the trim, or that breaks
 * the passkey name rule, is stored as no name, as the social fill does. Only
 * the rename refuses such a name.
 */
function registeredName(name: string | undefined): string | null {
  if (name === undefined || name.trim() === "") return null;
  return validPasskeyName(name) ? name : null;
}

/**
 * `second-factor`: a ceremony bound to one `tf_` challenge (plan 12c).
 * `reauth`: a re-authentication of one signed-in user (plan 12a).
 * `sign-up`: the registration of a passkey-first sign-up (plan 12i Task 8).
 * `approval`: the proof of presence of one allow of one agent approval (plan 14d contract
 * section 4). The row binds the user and the approval id.
 */
type Kind = "registration" | "authentication" | "second-factor" | "reauth" | "sign-up" | "approval";

export interface PasskeySummary {
  id: string;
  credentialId: string;
  name: string | null;
  deviceType: string;
  backedUp: boolean;
  /**
   * The extension flags of the registration (plan 12i): advice for the
   * app's own client from unsigned outputs. No check of core reads them.
   */
  discoverable: boolean | null;
  prf: boolean;
  largeBlob: boolean;
  createdAt: Date;
}

function summary(row: PasskeyRow): PasskeySummary {
  return {
    id: row.id,
    credentialId: row.credentialId,
    name: row.name,
    deviceType: row.deviceType,
    backedUp: row.backedUp,
    discoverable: row.discoverable,
    prf: row.prf,
    largeBlob: row.largeBlob,
    createdAt: row.createdAt,
  };
}

/**
 * The user handle of a passkey: the bytes of the user id (plan 4). The
 * registration options carry them, and `GET /passkeys` answers their
 * base64url form for `signalAllAcceptedCredentials` (plan 12i).
 */
function userHandleOf(userId: string): Uint8Array {
  return new TextEncoder().encode(userId);
}

/**
 * The options with the hints of the ceremony (WebAuthn Level 3, plan 12i).
 * The hints of the request replace the config's list. No hint leaves the
 * library's own value, which is no key or an empty list.
 */
function withHints<T extends object>(options: T, hints: readonly PasskeyHint[]): T {
  return hints.length === 0 ? options : { ...options, hints: [...hints] };
}

/** Writes the challenge row and returns the challenge bytes and their base64url form. `extra` joins `data`. */
async function issueChallenge(
  config: ResolvedConfig,
  identifier: string,
  kind: Kind,
  extra: Record<string, unknown> = {},
): Promise<{ bytes: Uint8Array; text: string }> {
  const now = config.clock.now();
  const text = randomBase64Url(32);
  await config.storage.create("verification", {
    id: newId(now),
    purpose: "passkey-challenge",
    identifier,
    valueHash: await sha256Hex(text),
    expiresAt: new Date(now.getTime() + CHALLENGE_TTL_MS),
    consumedAt: null,
    data: { kind, ...extra },
    createdAt: now,
    updatedAt: now,
    secretVersion: config.keyring.current,
  });
  return { bytes: fromBase64Url(text), text };
}

/**
 * The challenge the browser signed, read from the client data. The seam
 * checks it again; this read only selects the row to consume.
 */
function challengeFromResponse(response: unknown): string | null {
  if (typeof response !== "object" || response === null) return null;
  const inner = (response as { response?: unknown }).response;
  if (typeof inner !== "object" || inner === null) return null;
  const clientDataJSON = (inner as { clientDataJSON?: unknown }).clientDataJSON;
  if (typeof clientDataJSON !== "string") return null;
  try {
    const parsed = JSON.parse(new TextDecoder().decode(fromBase64Url(clientDataJSON))) as {
      challenge?: unknown;
    };
    return typeof parsed.challenge === "string" && parsed.challenge.length > 0
      ? parsed.challenge
      : null;
  } catch {
    return null;
  }
}

/**
 * Consumes the row for this challenge, identifier, and kind. The same conditional update as the
 * magic link. With `bind`, the string at `data[bind.key]` must equal `bind.value` (plan 14d
 * ruling D-R3): `challengeId` binds a second factor to one `tf_` challenge, and `approvalId`
 * binds an approval proof to one approval.
 */
async function consumeChallenge(
  config: ResolvedConfig,
  challenge: string,
  identifier: string,
  kind: Kind,
  bind?: { key: "challengeId" | "approvalId"; value: string },
): Promise<Result<VerificationRow>> {
  const now = config.clock.now();
  const row = await config.storage.findOne("verification", [
    { field: "valueHash", op: "eq", value: await sha256Hex(challenge) },
    { field: "purpose", op: "eq", value: "passkey-challenge" },
  ]);
  if (!row) return fail("invalid_token");
  const consumed = await config.storage.update(
    "verification",
    [
      { field: "id", op: "eq", value: row.id },
      { field: "consumedAt", op: "eq", value: null },
      { field: "expiresAt", op: "gt", value: now },
    ],
    { consumedAt: now, updatedAt: now },
  );
  if (consumed !== 1) {
    const expired = row.consumedAt === null && row.expiresAt.getTime() <= now.getTime();
    return fail(expired ? "token_expired" : "invalid_token");
  }
  // The row is spent whatever comes next, so a challenge issued for one
  // user or one ceremony cannot be retried for another. The identifier alone
  // separates the two ceremonies (a user id against "sign-in"); the kind
  // clause is a second guard that no test can isolate.
  const data = row.data as Record<string, unknown> | null;
  if (row.identifier !== identifier || data?.kind !== kind) return fail("invalid_token");
  // A second-factor ceremony is bound to one `tf_` challenge (plan 12c, ASVS
  // 5.0 6.6.2): an assertion for one sign-in does not pass at another. An
  // approval proof is bound to one approval (plan 14d): an assertion for
  // approval A does not allow approval B.
  if (bind !== undefined && data?.[bind.key] !== bind.value) return fail("invalid_token");
  return ok(row);
}

/** The `algorithms` member of a seam call: the list of `passkey.algorithms`, or none. */
function algorithmsOf(config: ResolvedConfig): { algorithms?: readonly number[] } {
  const list = config.passkey?.algorithms;
  return list ? { algorithms: list } : {};
}

/**
 * True when `passkey.algorithms` is set and the COSE key is outside it (plan
 * 16a D1). Core reads the key itself, so the library is not the only guard.
 * A key whose algorithm the seam cannot read is refused too. `createAuth`
 * requires `credentialAlgorithm` with a list, so a missing member also reads
 * as null. A throw of a custom member reads as null too, so the refusal
 * fires its event and answers `passkey_algorithm`, not an internal error.
 */
function algorithmRefused(config: ResolvedConfig, publicKey: Uint8Array): boolean {
  const list = config.passkey?.algorithms;
  if (!list) return false;
  let algorithm: number | null;
  try {
    algorithm = config.webauthn.credentialAlgorithm?.(publicKey) ?? null;
  } catch {
    algorithm = null;
  }
  return algorithm === null || !list.includes(algorithm);
}

/**
 * The passkeys of `rows` that can sign in (plan 16a, ruling F-R1): with
 * `passkey.algorithms` set, only the rows that `algorithmRefused` admits. A
 * refused passkey is no way in, so the last-credential guard, the rule of the
 * passkey method, and `excludeCredentials` do not count it. With no list,
 * all rows, and no key is read.
 */
export function admittedPasskeys(
  config: ResolvedConfig,
  rows: readonly PasskeyRow[],
): PasskeyRow[] {
  if (!config.passkey?.algorithms) return [...rows];
  return rows.filter((p) => !algorithmRefused(config, fromBase64Url(p.publicKey)));
}

/**
 * Rule A (the extension of plan 14d, contract a3d 11.1, ruling P29): the one compare of the
 * age of a passkey. True when `agents.approval.passkeyAgeMinutes` is 0, or when `now` is at
 * least that many minutes after `passkey.createdAt`. A passkey with a `createdAt` after `now`
 * is not old enough, unless the rule is off.
 *
 * Only rule A calls it: the set of the approval options and the proof of an allow. Rule B
 * counts each admitted passkey of any age (ruling P30), so it does not call this function.
 * With `agents.approval` off, the default (1440) applies, so the compare never opens by a
 * missing key. Not exported from `index.ts`.
 */
export function passkeyOldEnough(
  config: ResolvedConfig,
  passkey: Pick<PasskeyRow, "createdAt">,
  now: Date,
): boolean {
  const minutes = passkeyAgeMinutes(config);
  if (minutes === 0) return true;
  return now.getTime() - passkey.createdAt.getTime() >= minutes * 60_000;
}

/**
 * The age of rule A in minutes: `agents.approval.passkeyAgeMinutes`, or the default (1440) with
 * `agents.approval` off. The one source for `passkeyOldEnough` and for the ready time of
 * `approvalPasskeyState`, so the page and the proof agree on the time.
 */
function passkeyAgeMinutes(config: ResolvedConfig): number {
  return config.agents?.approval?.passkeyAgeMinutes ?? AGENT_APPROVAL_PASSKEY_AGE_MINUTES.default;
}

/** The event and the answer of a key algorithm outside the list (plan 16a D1). */
function refuseAlgorithm(
  config: ResolvedConfig,
  ceremony: "registration" | "authentication",
): Result<never> {
  config.observe.emit({ name: "passkey.algorithm_refused", ceremony });
  return fail("passkey_algorithm");
}

/**
 * The seam's registration verify, with the list (plan 16a D1). A seam throw
 * of `PasskeyAlgorithmError` answers `passkey_algorithm`; any other throw
 * answers `passkey_failed`. Then core checks the returned key itself. The
 * caller consumed the challenge row first, so each forged response costs one
 * ceremony.
 */
async function verifiedRegistration(
  config: ResolvedConfig,
  input: { response: unknown; challenge: string; origins: string[]; rpID: string },
): Promise<Result<RegisteredPasskey>> {
  let registered: RegisteredPasskey;
  try {
    registered = await config.webauthn.verifyRegistration({
      response: input.response as RegistrationResponseJSON,
      expectedChallenge: input.challenge,
      expectedOrigin: input.origins,
      expectedRPID: input.rpID,
      ...algorithmsOf(config),
    });
  } catch (e) {
    if (e instanceof PasskeyAlgorithmError) return refuseAlgorithm(config, "registration");
    config.observe.emit({ name: "passkey.registration_rejected", errorClass: e });
    return fail("passkey_failed");
  }
  if (algorithmRefused(config, registered.publicKey))
    return refuseAlgorithm(config, "registration");
  return ok(registered);
}

/** The options of a passkey registration (plan 12p): the caller's session, not a bare user. */
export interface PasskeyRegistrationOptionsInput {
  /** The session that registers, with its user. Its `proved` flag must hold. */
  session: ResolvedSession;
  hints?: PasskeyHint[] | undefined;
}

/** The verify of a passkey registration (plan 12p): the caller's session, not a bare user. */
export interface PasskeyRegistrationInput {
  /** The session that registers, with its user. Its `proved` flag must hold. */
  session: ResolvedSession;
  response: unknown;
  name?: string | undefined;
}

/**
 * The options of a passkey registration. `rule`: only the route `POST /passkey/register/options`
 * gives it, after `requirePasskeyProof`. The challenge row then holds `data.proved` (ruling P34):
 * true when rule B applied and the proof passed, false when rule B did not apply. The in-process
 * call gives no `rule`, so its row holds no `proved`, and the verify route reads that as false.
 */
export async function passkeyRegistrationOptions(
  config: ResolvedConfig,
  input: PasskeyRegistrationOptionsInput,
  rule?: { proved: boolean },
): Promise<Result<PublicKeyCredentialCreationOptionsJSON>> {
  if (!config.passkey) return fail("not_found");
  // The session's flag with the account's (plan 12p).
  if (!provedAccount(input.session)) return fail("email_unverified");
  const { user } = input.session;
  const existing = await config.storage.findMany("passkey", [
    { field: "userId", op: "eq", value: user.id },
  ]);
  const { bytes } = await issueChallenge(
    config,
    user.id,
    "registration",
    rule === undefined ? {} : { proved: rule.proved },
  );
  const options = await config.webauthn.registrationOptions({
    rpID: config.passkey.rpID,
    rpName: config.passkey.rpName,
    userID: userHandleOf(user.id),
    userName: passkeyUserName(config, user),
    userDisplayName: user.name ?? passkeyUserName(config, user),
    challenge: bytes,
    // A refused passkey stays out (ruling F-R2), so its device can make a
    // new key of a listed algorithm in its place.
    excludeCredentials: admittedPasskeys(config, existing).map((p) => ({
      id: p.credentialId,
      transports: p.transports ? p.transports.split(",") : null,
    })),
    ...algorithmsOf(config),
  });
  return ok(
    withHints(
      withExtensions(options, registrationExtensions(config.passkey)),
      input.hints ?? config.passkey.hints.register,
    ),
  );
}

/** The bytes that a base64url text without padding decodes to. */
function base64UrlBytes(text: string): number {
  return Math.floor((text.length * 3) / 4);
}

/**
 * The verify of a passkey registration. `rule`: only the route `POST /passkey/register/verify`
 * gives `{ ruleB: true }`. Then rule B applies again after the spend of the challenge (ruling
 * P34): in mode "passkey", a challenge with no `data.proved` true ends no registration of an
 * account that now has an admitted passkey. That costs one read of the passkeys, and none for a
 * proved challenge or in another mode. The in-process call gives no `rule` (ruling P33).
 */
export async function verifyPasskeyRegistration(
  config: ResolvedConfig,
  input: PasskeyRegistrationInput,
  rule?: { ruleB: true },
): Promise<Result<PasskeySummary>> {
  if (!config.passkey) return fail("not_found");
  // First: no read, store, or log sees a PRF output or a large blob (plan 12i).
  const response = withoutSecretOutputs(input.response);
  // The session's flag with the account's (plan 12p).
  if (!provedAccount(input.session)) return fail("email_unverified");
  const { user } = input.session;
  const challenge = challengeFromResponse(response);
  if (!challenge) return fail("invalid_token");
  const consumed = await consumeChallenge(config, challenge, user.id, "registration");
  if (!consumed.ok) return consumed;
  // Rule B again: an agent that got the options while the account had no passkey cannot end
  // the registration after the person adds the first one. The challenge stays spent.
  if (
    rule?.ruleB === true &&
    ruleBOn(config) &&
    (consumed.value.data as { proved?: unknown } | null)?.proved !== true &&
    (await ruleBPasskeys(config, user.id)).length > 0
  )
    return fail("passkey_proof_required");
  const verified = await verifiedRegistration(config, {
    response,
    challenge,
    origins: config.passkey.origins,
    rpID: config.passkey.rpID,
  });
  if (!verified.ok) return verified;
  const registered = verified.value;
  // WebAuthn Level 3 bounds a credential id to 1023 bytes. The MySQL column
  // holds its base64url form of 1364 characters (ruling 7 of plan 12g).
  // An id over the bound answers like any other failed ceremony.
  if (base64UrlBytes(registered.id) > CREDENTIAL_ID_MAX_BYTES) {
    config.observe.emit({ name: "passkey.credential_id_too_long" });
    return fail("passkey_failed");
  }
  const now = config.clock.now();
  let row: PasskeyRow;
  try {
    row = await config.storage.create("passkey", {
      id: newId(now),
      userId: user.id,
      credentialId: registered.id,
      publicKey: toBase64Url(registered.publicKey),
      counter: registered.counter,
      transports: registered.transports ? registered.transports.join(",") : null,
      deviceType: registered.deviceType,
      backedUp: registered.backedUp,
      name: registeredName(input.name),
      // Advice from unsigned outputs (plan 12i): no check reads them.
      ...storedFlags(config.passkey, response),
      createdAt: now,
      updatedAt: now,
    });
  } catch (e) {
    // The credential id is unique across users. A second registration of
    // the same authenticator answers like any other failed ceremony.
    if (e instanceof StorageError && e.code === "unique_violation" && e.model === "passkey") {
      config.observe.emit({ name: "passkey.already_registered" });
      return fail("passkey_failed");
    }
    throw e;
  }
  // After the write (plan 12a). The create is one statement, with no transaction.
  config.observe.emit({ name: "passkey.register", outcome: "success", userId: user.id });
  await sendNotice(config, {
    event: "passkey_added",
    email: user.email,
    ip: null,
    userAgent: null,
  });
  return ok(summary(row));
}

export interface PasskeySignUpOptions {
  /** The name of the person: the WebAuthn `user.name` and `displayName`, and the user's name. */
  name: string;
  ip: string | null;
  hints?: PasskeyHint[] | undefined;
  /** The captcha token (plan 12b). Undefined in process: no check. Null or "": the request had none. */
  captchaToken?: string | null | undefined;
  /** The live anonymous session of the request (plan 12i Task 7): the row records its user. */
  anonymous?: AnonymousCaller | null | undefined;
}

/**
 * `POST /passkey/sign-up/options` (plan 12i Task 8, spec 32 item 2). The
 * name rule, the sign-up rule, the per-IP limit, the captcha, and the
 * daily cap of the deployment come first, in that order. A failed captcha
 * does not count against the cap. Then the user id is minted, and a
 * challenge row keeps it with the name for 5 minutes. No user row exists
 * until the verify. The options carry no address and no data of another
 * user: the user handle is the new id, and the user name is the name given.
 */
export async function passkeySignUpOptions(
  config: ResolvedConfig,
  input: PasskeySignUpOptions,
): Promise<Result<PublicKeyCredentialCreationOptionsJSON>> {
  const rp = config.passkey;
  if (!rp?.signUp) return fail("not_found");
  // Before the limit, so a refused body counts no try.
  if (input.name.trim() === "" || !validShownName(input.name, SIGN_UP_NAME_MAX))
    return fail("invalid_body");
  // A user with no address passes only "open": an invitation names an address (plan 12b).
  // The verify runs the rule again in its transaction. The config can change in between.
  if (config.signUp !== "open") return fail("sign_up_closed");
  if (!(await limit(config, "passkey-sign-up:ip", ipKey(input.ip), SIGN_UP_PER_IP)))
    return fail("rate_limited");
  const captcha = await checkCaptcha(config, "passkey-sign-up", input.captchaToken, input.ip);
  if (captcha) return captcha;
  // A software authenticator makes a user per verify. The cap bounds the
  // users of a day (ruling 38 M3).
  const cap = { seconds: SIGN_UP_CAP_WINDOW_SECONDS, max: rp.signUp.dailyCap };
  if (!(await limit(config, "passkey-sign-up:all-day", SIGN_UP_CAP_SUBJECT, cap)))
    return fail("rate_limited");
  const userId = newId(config.clock.now());
  const { bytes } = await issueChallenge(config, SIGN_UP, "sign-up", {
    userId,
    name: input.name,
    ...anonymousData(input.anonymous),
  });
  const options = await config.webauthn.registrationOptions({
    rpID: rp.rpID,
    rpName: rp.rpName,
    userID: userHandleOf(userId),
    userName: input.name,
    userDisplayName: input.name,
    challenge: bytes,
    excludeCredentials: [],
    ...algorithmsOf(config),
  });
  return ok(
    withHints(
      withExtensions(options, registrationExtensions(rp)),
      input.hints ?? rp.hints.register,
    ),
  );
}

/** The user id and the name that the options kept in the challenge row, or null. */
function signUpData(data: unknown): { userId: string; name: string } | null {
  const d = data as { userId?: unknown; name?: unknown } | null;
  return typeof d?.userId === "string" && typeof d.name === "string"
    ? { userId: d.userId, name: d.name }
    : null;
}

export interface PasskeySignUpVerify {
  response: unknown;
  ip: string | null;
  userAgent: string | null;
  /**
   * The live anonymous session of the verify (plan 12i Task 7). The
   * registration completes in this request, so the sign-up is bound: the
   * row's anonymous user links, or with none, this one.
   */
  anonymous?: AnonymousCaller | null | undefined;
}

/**
 * `POST /passkey/sign-up/verify` (plan 12i Task 8, spec 32 item 2). The
 * conditional consume of the challenge row, so a challenge makes one user.
 * Then the check of the seam, with user verification required. Then one
 * transaction: the sign-up rule for a null address, `user.beforeCreate`
 * with `via: "passkey"`, the anonymous upgrade, and the session hook, all
 * before the first write. Then the passkey row, the user row, the claim of
 * the upgrade, and the session.
 *
 * The passkey row comes first. A credential id that exists answers
 * `passkey_failed` by its unique key, and the transaction has written
 * nothing. There is no gate (Review Focus 1): a new user has no factor,
 * and a passkey with user verification is two factors. The new user has no
 * address, so it can claim or link no user with an address. The only link
 * is the upgrade of an anonymous user.
 */
export async function verifyPasskeySignUp(
  config: ResolvedConfig,
  input: PasskeySignUpVerify,
): Promise<Result<{ token: string; user: UserRow; session: SessionRow }>> {
  const rp = config.passkey;
  if (!rp?.signUp) return fail("not_found");
  // First: no read, store, or log sees a PRF output or a large blob (plan 12i).
  const response = withoutSecretOutputs(input.response);
  if (!(await limit(config, "passkey-verify:ip", ipKey(input.ip), VERIFY_LIMIT)))
    return fail("rate_limited");
  const challenge = challengeFromResponse(response);
  if (!challenge) return fail("invalid_token");
  const consumed = await consumeChallenge(config, challenge, SIGN_UP, "sign-up");
  if (!consumed.ok) return consumed;
  const data = signUpData(consumed.value.data);
  if (!data) return fail("invalid_token");
  const verified = await verifiedRegistration(config, {
    response,
    challenge,
    origins: rp.origins,
    rpID: rp.rpID,
  });
  if (!verified.ok) return verified;
  const registered = verified.value;
  if (base64UrlBytes(registered.id) > CREDENTIAL_ID_MAX_BYTES) {
    config.observe.emit({ name: "passkey.credential_id_too_long" });
    return fail("passkey_failed");
  }
  const now = config.clock.now();
  const upgrade = upgradeSteps(
    config,
    input.anonymous ?? null,
    recordedAnonymous(consumed.value.data),
    "bound",
  );
  // No sign-up rule in the steps: the transaction runs `mayCreateUser` for the null address.
  const made = createSteps(config, "passkey", { signUpRule: false });
  let opened: Result<{ user: UserRow; token: string; session: SessionRow }>;
  try {
    opened = await hookGuard(async () =>
      ok(
        await config.storage.transaction(async (tx) => {
          made.begin();
          await mayCreateUser(config, tx, null);
          const user = await made.user(
            tx,
            draftUserRow(
              { id: data.userId, email: null, emailVerified: false, name: data.name },
              now,
            ),
          );
          // Every hook runs before the first write: the D1 undo (`BeforeResolveWrite` in users.ts).
          await upgrade.before(tx, user, upgradeProof(user), "passkey");
          const prepared = await prepareSession(
            config,
            { user, ip: input.ip, userAgent: input.userAgent, via: "passkey" },
            tx,
          );
          await tx.create("passkey", {
            id: newId(now),
            userId: user.id,
            credentialId: registered.id,
            publicKey: toBase64Url(registered.publicKey),
            counter: registered.counter,
            transports: registered.transports ? registered.transports.join(",") : null,
            deviceType: registered.deviceType,
            backedUp: registered.backedUp,
            name: null,
            // Advice from unsigned outputs (plan 12i): no check reads them.
            ...storedFlags(rp, response),
            createdAt: now,
            updatedAt: now,
          });
          await tx.create("user", user);
          await upgrade.claim(tx);
          return { user, ...(await writeSession(config, prepared, tx)) };
        }),
      ),
    );
  } catch (e) {
    // The credential id is unique across users: the authenticator holds a passkey of a user.
    if (e instanceof StorageError && e.code === "unique_violation" && e.model === "passkey") {
      config.observe.emit({ name: "passkey.already_registered" });
      return fail("passkey_failed");
    }
    throw e;
  }
  if (!opened.ok) return opened;
  const { user, token, session } = opened.value;
  await made.after(user);
  config.observe.emit({ name: "passkey.register", outcome: "success", userId: user.id });
  await sessionOpened(config, session, user, "passkey");
  await upgrade.after();
  return ok({ token, user, session });
}

export async function passkeyAuthenticationOptions(
  config: ResolvedConfig,
  input: {
    ip: string | null;
    hints?: PasskeyHint[] | undefined;
    extensions?: PasskeySignInExtensions | undefined;
    /** The live anonymous session of the request (plan 12i Task 7): the row records its user. */
    anonymous?: AnonymousCaller | null | undefined;
  },
): Promise<Result<PublicKeyCredentialRequestOptionsJSON>> {
  if (!config.passkey) return fail("not_found");
  // Before the limit, so a refused body counts no try.
  const extensions = signInExtensions(config.passkey, input.extensions);
  if (!extensions.ok) return extensions;
  if (!(await limit(config, "passkey-options:ip", ipKey(input.ip), OPTIONS_LIMIT))) {
    return fail("rate_limited");
  }
  const { bytes } = await issueChallenge(
    config,
    SIGN_IN,
    "authentication",
    anonymousData(input.anonymous),
  );
  const options = await config.webauthn.authenticationOptions({
    rpID: config.passkey.rpID,
    challenge: bytes,
  });
  return ok(
    withHints(
      withExtensions(options, extensions.value),
      input.hints ?? config.passkey.hints.signIn,
    ),
  );
}

/**
 * The assertion check of a sign-in and of the second factor (plan 12c): the
 * credential, the seam, and the counter compare-and-set. With `userId`, the
 * credential must be one of that user's passkeys. A credential with no row
 * answers `passkey_unknown`, so the client can call `signalUnknownCredential`
 * (WebAuthn Level 3, plan 12i, spec 32 item 3). Only the holder of the
 * credential learns it: the id is random, and the person's own
 * authenticator gives it. A credential of another user and a bad signature
 * answer `passkey_failed`. The caller has consumed the challenge row first.
 *
 * `admit` (the extension of plan 14d, ruling E-R4): a test of the caller on the stored row of
 * the passkey that made the assertion. It runs after the owner check and before the algorithm
 * check and the seam. A refusal answers `passkey_failed` with no seam call and no counter
 * write, and it costs no read: the row is the one read above. Only `proveApprovalPasskey`
 * gives it (rule A). Each other ceremony gives none and keeps its calls.
 */
async function checkAssertion(
  config: ResolvedConfig,
  response: unknown,
  challenge: string,
  userId: string | null,
  admit?: (passkey: PasskeyRow) => boolean,
): Promise<Result<PasskeyRow>> {
  const rp = config.passkey;
  if (!rp) return fail("not_found");
  const credentialId = (response as { id?: unknown }).id;
  if (typeof credentialId !== "string") return fail("passkey_failed");
  const passkey = await config.storage.findOne("passkey", [
    { field: "credentialId", op: "eq", value: credentialId },
  ]);
  if (!passkey) return fail("passkey_unknown");
  if (userId !== null && passkey.userId !== userId) return fail("passkey_failed");
  if (admit !== undefined && !admit(passkey)) return fail("passkey_failed");
  // Before the signature check (plan 16a D1): a stored key outside the list
  // never signs in, also a key that registered before the list was set. The
  // counter does not move.
  if (algorithmRefused(config, fromBase64Url(passkey.publicKey)))
    return refuseAlgorithm(config, "authentication");
  let verified: Awaited<ReturnType<typeof config.webauthn.verifyAuthentication>>;
  try {
    verified = await config.webauthn.verifyAuthentication({
      response: response as AuthenticationResponseJSON,
      expectedChallenge: challenge,
      expectedOrigin: rp.origins,
      expectedRPID: rp.rpID,
      credential: {
        id: passkey.credentialId,
        publicKey: fromBase64Url(passkey.publicKey),
        counter: passkey.counter,
        transports: passkey.transports ? passkey.transports.split(",") : null,
      },
    });
  } catch (e) {
    config.observe.emit({ name: "passkey.authentication_rejected", errorClass: e });
    return fail("passkey_failed");
  }
  const now = config.clock.now();
  // Conditional on the counter we read: two different assertions that read the same stored counter cannot both pass. A replay of one assertion is stopped earlier, by the challenge consume.
  const moved = await config.storage.update(
    "passkey",
    [
      { field: "id", op: "eq", value: passkey.id },
      { field: "counter", op: "eq", value: passkey.counter },
    ],
    { counter: verified.newCounter, backedUp: verified.backedUp, updatedAt: now },
  );
  if (moved !== 1) {
    config.observe.emit({ name: "passkey.counter_moved" });
    return fail("passkey_failed");
  }
  return ok(passkey);
}

export async function verifyPasskeyAuthentication(
  config: ResolvedConfig,
  input: {
    response: unknown;
    ip: string | null;
    userAgent: string | null;
    /**
     * The live anonymous session of the verify (plan 12i Task 7). The
     * assertion completes in this request, so the sign-in is bound: the
     * row's anonymous user links, or with none, this one.
     */
    anonymous?: AnonymousCaller | null | undefined;
  },
): Promise<Result<{ token: string; user: UserRow; session: SessionRow }>> {
  if (!config.passkey) return fail("not_found");
  // First: no read, store, or log sees a PRF output or a large blob (plan 12i).
  const response = withoutSecretOutputs(input.response);
  if (!(await limit(config, "passkey-verify:ip", ipKey(input.ip), VERIFY_LIMIT))) {
    return fail("rate_limited");
  }
  const challenge = challengeFromResponse(response);
  if (!challenge) return fail("invalid_token");
  const consumed = await consumeChallenge(config, challenge, SIGN_IN, "authentication");
  if (!consumed.ok) return consumed;
  const checked = await checkAssertion(config, response, challenge, null);
  if (!checked.ok) return checked;
  const user = await config.storage.findOne("user", [
    { field: "id", op: "eq", value: checked.value.userId },
  ]);
  if (!user) return fail("passkey_failed");
  // Only SSO signs in an address of an enforced domain (plan 12d): the assertion names the user.
  const enforced = await enforcedAnswer(config, user.email);
  if (enforced) return enforced;
  const upgrade = upgradeSteps(
    config,
    input.anonymous ?? null,
    recordedAnonymous(consumed.value.data),
    "bound",
  );
  // One transaction, so a session hook's membership check and the write read the same state.
  const opened = await hookGuard(() =>
    config.storage.transaction(
      async (tx): Promise<Result<{ token: string; session: SessionRow }>> => {
        // Before the session hook and its hold of the user row, as at the other pathways.
        await upgrade.before(tx, user, upgradeProof(user), "passkey");
        const prepared = await prepareSession(
          config,
          { user, ip: input.ip, userAgent: input.userAgent, via: "passkey" },
          tx,
        );
        const s = await writeSession(config, prepared, tx);
        // The passkey row after the insert, for a verified user too (plan
        // 12p). `claimEmail` deletes the passkeys before the sessions. One
        // row means that delete has not run, so the claim's session delete
        // still removes this session. Zero rows means the claim took the
        // passkey: delete the own session by id, commit, and answer the
        // failure. A conditional update, not a read, so that it sees the
        // claim's statements on D1.
        const held = await tx.update(
          "passkey",
          [{ field: "id", op: "eq", value: checked.value.id }],
          { updatedAt: config.clock.now() },
        );
        if (held === 0) {
          await tx.delete("session", [{ field: "id", op: "eq", value: s.session.id }]);
          return fail("passkey_failed");
        }
        // The claim after the row check, so no path commits a claim without its session.
        await upgrade.claim(tx);
        return ok(s);
      },
    ),
  );
  if (!opened.ok) return opened;
  const { token, session } = opened.value;
  await sessionOpened(config, session, user, "passkey");
  await upgrade.after();
  return ok({ token, user, session });
}

/**
 * WebAuthn request options for a re-authentication (plan 12a): a challenge
 * row for the user id of kind `reauth`, with the user's passkeys in
 * `allowCredentials`. The per-IP limit of the sign-in options applies.
 */
export async function reauthPasskeyChallenge(
  config: ResolvedConfig,
  input: { user: UserRow; ip: string | null },
): Promise<Result<PublicKeyCredentialRequestOptionsJSON>> {
  if (!config.passkey) return fail("not_found");
  if (!(await limit(config, "passkey-options:ip", ipKey(input.ip), OPTIONS_LIMIT)))
    return fail("rate_limited");
  const keys = await config.storage.findMany("passkey", [
    { field: "userId", op: "eq", value: input.user.id },
  ]);
  const { bytes } = await issueChallenge(config, input.user.id, "reauth");
  return ok(
    await config.webauthn.authenticationOptions({
      rpID: config.passkey.rpID,
      challenge: bytes,
      allowCredentials: keys.map((p) => ({
        id: p.credentialId,
        transports: p.transports ? p.transports.split(",") : null,
      })),
    }),
  );
}

/**
 * The proof of a re-authentication by a passkey (plan 12a): an assertion
 * over the options of `reauthPasskeyChallenge` for this user, by a passkey of
 * this user. The challenge row is spent whatever comes next. The assertion
 * check and the counter rule are 12c's `checkAssertion`, one copy for every
 * ceremony. Core asks for user verification (spec 8.4), so a passkey is two
 * factors.
 *
 * `checkFlags` (the extension of plan 14d, ruling P32): true makes core read the UP and UV bits
 * of the assertion itself (`userPresentAndVerified`, ruling P3), after the spend and before
 * `checkAssertion` (the order of ruling D-R2). A refused flag moves no counter. Rule B
 * (`requirePasskeyProof`) sets it. `POST /reauth` does not, so it trusts the seam for the flags.
 */
export async function provePasskeyOf(
  config: ResolvedConfig,
  input: { userId: string; response: unknown; checkFlags?: boolean },
): Promise<Result<true>> {
  if (!config.passkey) return fail("not_found");
  const response = withoutSecretOutputs(input.response);
  const challenge = challengeFromResponse(response);
  if (!challenge) return fail("invalid_token");
  const consumed = await consumeChallenge(config, challenge, input.userId, "reauth");
  if (!consumed.ok) return consumed;
  if (input.checkFlags === true && !userPresentAndVerified(response)) return fail("passkey_failed");
  const checked = await checkAssertion(config, response, challenge, input.userId);
  return checked.ok ? ok(true) : fail("passkey_failed");
}

/**
 * The admitted passkeys of the user (`admittedPasskeys`, plan 16a ruling F-R1), of any age.
 * `checkAssertion` refuses a passkey of a removed algorithm in each ceremony, so no approval
 * counts it. One storage read.
 */
async function admittedPasskeysOf(config: ResolvedConfig, userId: string): Promise<PasskeyRow[]> {
  const rows = await config.storage.findMany("passkey", [
    { field: "userId", op: "eq", value: userId },
  ]);
  return admittedPasskeys(config, rows);
}

/**
 * The passkeys of the user that can prove an allow of an approval at `now`: the admitted ones
 * (plan 14d, review M4) that are old enough for rule A (`passkeyOldEnough`, contract a3d
 * 11.1). One storage read. The one source of the set for `approvalPasskeyChallenge` and
 * `approvalPasskeyState`. The set is no control by itself (ruling P24): `proveApprovalPasskey`
 * applies rule A again to the passkey that made the assertion.
 */
async function approvalPasskeys(
  config: ResolvedConfig,
  userId: string,
  now: Date,
): Promise<{ admitted: PasskeyRow[]; usable: PasskeyRow[] }> {
  const admitted = await admittedPasskeysOf(config, userId);
  return { admitted, usable: admitted.filter((p) => passkeyOldEnough(config, p, now)) };
}

/**
 * The state of the passkeys of the user for the approve page (plan 14d review M4, ruling P29),
 * from one storage read and with no limiter count:
 *
 * - `hasPasskey`: `approvalPasskeyChallenge` would offer at least one passkey now, so the page
 *   and the options route agree.
 * - `passkeyReadyAt`: with admitted passkeys and none old enough, the time at which the first of
 *   them becomes old enough (the least `createdAt` plus `passkeyAgeMinutes`); else null.
 *
 * `{ hasPasskey: false, passkeyReadyAt: null }` with no read while the passkey feature is off.
 */
export async function approvalPasskeyState(
  config: ResolvedConfig,
  userId: string,
): Promise<{ hasPasskey: boolean; passkeyReadyAt: Date | null }> {
  if (!config.passkey) return { hasPasskey: false, passkeyReadyAt: null };
  const { admitted, usable } = await approvalPasskeys(config, userId, config.clock.now());
  if (usable.length > 0 || admitted.length === 0)
    return { hasPasskey: usable.length > 0, passkeyReadyAt: null };
  const first = Math.min(...admitted.map((p) => p.createdAt.getTime()));
  return {
    hasPasskey: false,
    passkeyReadyAt: new Date(first + passkeyAgeMinutes(config) * 60_000),
  };
}

/**
 * WebAuthn request options for the proof of presence of one allow of the approval
 * `approvalId` (plan 14d contract section 4): a challenge row for the user id of kind
 * `approval`, with `data.approvalId`, and the user's admitted passkeys that are old enough for
 * rule A (`approvalPasskeys`) in `allowCredentials`. The per-IP limit of the sign-in options
 * applies. A user with no such passkey gets `approval_presence_unavailable`, and no row is
 * written. The caller checks that the user can decide the approval (`approvalView`).
 */
export async function approvalPasskeyChallenge(
  config: ResolvedConfig,
  input: { user: UserRow; approvalId: string; ip: string | null },
): Promise<Result<PublicKeyCredentialRequestOptionsJSON>> {
  if (!config.passkey) return fail("not_found");
  if (!(await limit(config, "passkey-options:ip", ipKey(input.ip), OPTIONS_LIMIT)))
    return fail("rate_limited");
  const keys = (await approvalPasskeys(config, input.user.id, config.clock.now())).usable;
  if (keys.length === 0) return fail("approval_presence_unavailable");
  const { bytes } = await issueChallenge(config, input.user.id, "approval", {
    approvalId: input.approvalId,
  });
  return ok(
    await config.webauthn.authenticationOptions({
      rpID: config.passkey.rpID,
      challenge: bytes,
      allowCredentials: keys.map((p) => ({
        id: p.credentialId,
        transports: p.transports ? p.transports.split(",") : null,
      })),
    }),
  );
}

/** The User Present (UP) bit of the flags byte. */
const FLAG_UP = 0x01;
/** The User Verified (UV) bit of the flags byte. */
const FLAG_UV = 0x04;
/** The index of the flags byte: after the 32 bytes of `rpIdHash`. */
const FLAGS_AT = 32;
/** The shortest authenticator data: `rpIdHash` 32, flags 1, `signCount` 4. */
const AUTH_DATA_MIN_BYTES = 37;

/**
 * True when the authenticator data of the assertion `response` has the UP bit and the UV bit
 * set (plan 14d ruling P3). Core reads the bits itself, so a replaced seam that skips its own
 * user verification check does not open the allow. The seam checks the signature over the
 * same bytes.
 *
 * The layout: W3C Web Authentication Level 3 (W3C Recommendation, 25 August 2026), section 6.1
 * "Authenticator Data", read 2026-12-10 13:39 UTC: `rpIdHash` is bytes 0 to 31, the flags are
 * byte 32 (bit 0 is the least significant bit), bit 0 is User Present (UP), bit 2 is User
 * Verified (UV), and the data has 37 bytes or more.
 *
 * A value that is not a string, is not base64url, or has fewer than 37 bytes is false.
 */
function userPresentAndVerified(response: unknown): boolean {
  const inner = (response as { response?: unknown } | null)?.response;
  const data = (inner as { authenticatorData?: unknown } | null | undefined)?.authenticatorData;
  if (typeof data !== "string") return false;
  let bytes: Uint8Array;
  try {
    bytes = fromBase64Url(data);
  } catch {
    return false;
  }
  if (bytes.length < AUTH_DATA_MIN_BYTES) return false;
  const flags = bytes[FLAGS_AT] ?? 0;
  return (flags & FLAG_UP) !== 0 && (flags & FLAG_UV) !== 0;
}

/**
 * The proof of presence of one allow of the approval `approvalId` (plan 14d contract section
 * 4): an assertion over the options of `approvalPasskeyChallenge` for this user and this
 * approval, by a passkey of this user. The order (rulings D-R2 and P16):
 *
 * 1. With `ip` a string, the per-IP limit of the passkey verify (ruling P11). A refused count
 *    spends no challenge. An in-process caller that gives no `ip` is not counted.
 * 2. The spend of the challenge row, bound to the user, the kind `approval`, and
 *    `data.approvalId` (ruling D-R3). The row is spent whatever comes next, so one challenge
 *    proves at most one allow, and a challenge of another ceremony or of another approval
 *    fails.
 * 3. The UP and UV bits (ruling P3). A refused flag moves no counter.
 * 4. `checkAssertion`: the seam (signature, challenge, origin, RP id) and the counter
 *    compare-and-set. Its `admit` test is rule A (contract a3d 11.1, rulings P24 and E-R4):
 *    the passkey that made the assertion must be old enough (`passkeyOldEnough`). The options
 *    list only such passkeys, but an assertion can come from any credential, so the proof
 *    checks the age itself. A younger passkey fails before the seam, and no counter moves.
 */
export async function proveApprovalPasskey(
  config: ResolvedConfig,
  input: { userId: string; approvalId: string; response: unknown; ip?: string | null },
): Promise<Result<true>> {
  if (!config.passkey) return fail("not_found");
  // First: no read, store, or log sees a PRF output or a large blob (plan 12i).
  const response = withoutSecretOutputs(input.response);
  if (
    typeof input.ip === "string" &&
    !(await limit(config, "passkey-verify:ip", ipKey(input.ip), VERIFY_LIMIT))
  )
    return fail("rate_limited");
  const challenge = challengeFromResponse(response);
  if (!challenge) return fail("invalid_token");
  const consumed = await consumeChallenge(config, challenge, input.userId, "approval", {
    key: "approvalId",
    value: input.approvalId,
  });
  if (!consumed.ok) return consumed;
  if (!userPresentAndVerified(response)) return fail("passkey_failed");
  const now = config.clock.now();
  const checked = await checkAssertion(config, response, challenge, input.userId, (p) =>
    passkeyOldEnough(config, p, now),
  );
  return checked.ok ? ok(true) : fail("passkey_failed");
}

/**
 * WebAuthn request options for the second factor of one challenge (plan
 * 12c): the user's passkeys in `allowCredentials`, user verification
 * required, and a challenge row bound to the `tf_` challenge's row id.
 */
export async function secondFactorPasskeyOptions(
  config: ResolvedConfig,
  input: { userId: string; challengeId: string },
): Promise<Result<PublicKeyCredentialRequestOptionsJSON>> {
  if (!config.passkey) return fail("not_found");
  const keys = await config.storage.findMany("passkey", [
    { field: "userId", op: "eq", value: input.userId },
  ]);
  const { bytes } = await issueChallenge(config, input.userId, "second-factor", {
    challengeId: input.challengeId,
  });
  return ok(
    await config.webauthn.authenticationOptions({
      rpID: config.passkey.rpID,
      challenge: bytes,
      allowCredentials: keys.map((p) => ({
        id: p.credentialId,
        transports: p.transports ? p.transports.split(",") : null,
      })),
    }),
  );
}

/**
 * True for an assertion over the options of `secondFactorPasskeyOptions` for
 * this challenge, by a passkey of this user (plan 12c). The passkey row of
 * the ceremony is spent whatever comes next.
 */
export async function checkSecondFactorPasskey(
  config: ResolvedConfig,
  input: { userId: string; challengeId: string; response: unknown },
): Promise<boolean> {
  const response = withoutSecretOutputs(input.response);
  const challenge = challengeFromResponse(response);
  if (!challenge) return false;
  const consumed = await consumeChallenge(config, challenge, input.userId, "second-factor", {
    key: "challengeId",
    value: input.challengeId,
  });
  if (!consumed.ok) return false;
  return (await checkAssertion(config, response, challenge, input.userId)).ok;
}

/**
 * True for a sign-in assertion (the options of `POST /passkey/authenticate/options`)
 * by a passkey of this user (plan 12c): the enable's proof that the person
 * holds a passkey now. The sign-in challenge row is spent.
 */
export async function checkSignInAssertionOf(
  config: ResolvedConfig,
  input: { userId: string; response: unknown },
): Promise<boolean> {
  const response = withoutSecretOutputs(input.response);
  const challenge = challengeFromResponse(response);
  if (!challenge) return false;
  const consumed = await consumeChallenge(config, challenge, SIGN_IN, "authentication");
  if (!consumed.ok) return false;
  return (await checkAssertion(config, response, challenge, input.userId)).ok;
}

/** True when rule B is on: the passkey feature, and `agents.approval.presence` "passkey" (P23). */
function ruleBOn(config: ResolvedConfig): boolean {
  return !!config.passkey && config.agents?.approval?.presence === "passkey";
}

/**
 * The passkeys of the user that count for rule B: each admitted one (`admittedPasskeys`, ruling
 * P31), of any age (ruling P30). Rule B does not call `passkeyOldEnough`. One storage read.
 */
async function ruleBPasskeys(config: ResolvedConfig, userId: string): Promise<PasskeyRow[]> {
  const rows = await config.storage.findMany("passkey", [
    { field: "userId", op: "eq", value: userId },
  ]);
  return admittedPasskeys(config, rows);
}

/**
 * Rule B (the extension of plan 14d, contract a3d 11.2, rulings P29 to P36): while
 * `agents.approval.presence` is "passkey", a session adds or deletes a passkey of an account that
 * has an admitted passkey only with the proof of one of them. `passkey` is the body field of
 * `POST /passkey/register/options` and `POST /passkeys/delete`: an assertion over the options of
 * `POST /reauth/passkey/options`. The routes call it after the session, the fresh rule, and the
 * body (ruling E-R1). The in-process calls do not (ruling P33). The steps:
 *
 * 1. Rule B off: ok, with no read. The field is not read.
 * 2. One read of the passkeys of the user. None that counts (`ruleBPasskeys`): ok. The field is
 *    not read: no limiter count, no spend.
 * 3. No field: `passkey_proof_required`.
 * 4. The per-IP limit of the passkey verify, before the spend (ruling P11).
 * 5. `provePasskeyOf` with `checkFlags`: the spend of a `reauth` challenge of this user, the UP
 *    and UV bits, then the seam and the counter compare-and-set.
 *
 * Each failure of steps 4 and 5 is `passkey_proof_failed` (ruling E-R3). `proved` is true only
 * when the proof passed. The registration options write it on the challenge row (ruling P34).
 * The proof does not mark the session fresh.
 */
export async function requirePasskeyProof(
  config: ResolvedConfig,
  input: { userId: string; passkey: unknown; ip: string | null },
): Promise<Result<{ proved: boolean }>> {
  if (!ruleBOn(config)) return ok({ proved: false });
  if ((await ruleBPasskeys(config, input.userId)).length === 0) return ok({ proved: false });
  if (input.passkey === undefined) return fail("passkey_proof_required");
  if (!(await limit(config, "passkey-verify:ip", ipKey(input.ip), VERIFY_LIMIT)))
    return fail("passkey_proof_failed");
  const proved = await provePasskeyOf(config, {
    userId: input.userId,
    response: input.passkey,
    checkFlags: true,
  });
  return proved.ok ? ok({ proved: true }) : fail("passkey_proof_failed");
}

/**
 * The inputs of the Signal API for the user (WebAuthn Level 3, plan 12i):
 * the RP ID and the base64url user handle for
 * `signalAllAcceptedCredentials`, and the names of the registration
 * options for `signalCurrentUserDetails` (plan 12i Task 15). The names
 * come from the one rule of the options, so the browser shows what a new
 * registration would show.
 */
export function signalInputs(
  config: ResolvedConfig,
  user: UserRow,
): Result<{ rpId: string; userHandle: string; userName: string; userDisplayName: string }> {
  if (!config.passkey) return fail("not_found");
  const userName = passkeyUserName(config, user);
  return ok({
    rpId: config.passkey.rpID,
    userHandle: toBase64Url(userHandleOf(user.id)),
    userName,
    userDisplayName: user.name ?? userName,
  });
}

export async function listPasskeys(
  config: ResolvedConfig,
  input: { user: UserRow },
): Promise<Result<PasskeySummary[]>> {
  if (!config.passkey) return fail("not_found");
  const rows = await config.storage.findMany(
    "passkey",
    [{ field: "userId", op: "eq", value: input.user.id }],
    { sort: { field: "id", dir: "asc" } },
  );
  return ok(rows.map(summary));
}

/**
 * Renames one passkey of the user (plan 12a Task 19). A name is no way in, so
 * the rename needs a session and no fresh session. The order: the feature,
 * the name rule, the limit count, then one conditional update by the id and
 * the user id. A refused name counts no try.
 *
 * The id of another user's passkey and an unknown id answer `not_found` by
 * the same calls: the count and one update that matches no row. So the
 * answer and its time tell nothing of another user's passkeys. The read
 * after the update gives the stored row; a parallel rename can win it.
 */
export async function renamePasskey(
  config: ResolvedConfig,
  input: { user: UserRow; id: string; name: string },
): Promise<Result<{ passkey: PasskeySummary }>> {
  if (!config.passkey) return fail("not_found");
  if (!validPasskeyName(input.name)) return fail("invalid_body");
  if (!(await limit(config, "passkey-rename:user", input.user.id, RENAME_PER_USER)))
    return fail("rate_limited");
  const own: Where<"passkey">[] = [
    { field: "id", op: "eq", value: input.id },
    { field: "userId", op: "eq", value: input.user.id },
  ];
  const now = config.clock.now();
  const renamed = await config.storage.update("passkey", own, {
    name: input.name,
    updatedAt: now,
  });
  if (renamed !== 1) return fail("not_found");
  // A parallel delete between the two statements leaves no row.
  const row = await config.storage.findOne("passkey", own);
  return row ? ok({ passkey: summary(row) }) : fail("not_found");
}

/** Thrown inside the delete's transaction when it took the last passkey of the passkey method. The throw undoes the delete. */
class LastMethodError extends Error {
  constructor() {
    super("authtempo: the last passkey of the passkey method");
    this.name = "LastMethodError";
  }
}

/**
 * Deletes one passkey of the user, under the last-credential guard (plan
 * 12a): a user keeps at least one way in, else `last_credential`. While
 * `passkey` is a second-factor method, the last passkey stays:
 * `second_factor_last_method` (plan 12c). The person turns the method off
 * first, or registers another passkey.
 *
 * The locks, on Postgres READ COMMITTED. The guard first holds the user row
 * (`guardedRemove`), as every removal of a way in does. With a factor row,
 * the delete then writes its `updatedAt` by a compare-and-set, which holds
 * the factor row. A parallel enable or disable that wrote it first answers
 * `conflict`. The delete statement holds the passkey row; it waits for a
 * parallel `enableMethod`, which holds every passkey row of the user. After
 * the delete, the factor row and the passkeys left are read again. These
 * reads see a factor row that a parallel first enable committed, which the
 * first read could not see. With the method on and no passkey left, the
 * throw undoes the delete.
 */
export async function deletePasskey(
  config: ResolvedConfig,
  input: { user: UserRow; id: string },
): Promise<Result<{ ok: true }>> {
  if (!config.passkey) return fail("not_found");
  const now = config.clock.now();
  let removed: Result<UserRow>;
  try {
    removed = await guardedRemove(config, input.user.id, async (tx) => {
      const factor = await factorRow(tx, input.user.id);
      // A second guard. The user lock now orders two deletes, and the reads
      // after the delete see a parallel first enable. The hold still stops a
      // parallel enable or disable that wrote the factor row first. No
      // Postgres test fails without it (review L1, break O7, 2026-10-17).
      if (factor) {
        const held = await tx.update(
          "secondFactor",
          [
            { field: "id", op: "eq", value: factor.id },
            { field: "updatedAt", op: "eq", value: factor.updatedAt },
          ],
          { updatedAt: later(now, factor.updatedAt) },
        );
        if (held === 0) throw new FactorRaceError();
      }
      const deleted = await tx.delete("passkey", [
        { field: "id", op: "eq", value: input.id },
        { field: "userId", op: "eq", value: input.user.id },
      ]);
      // Zero rows: the guard answers not_found and undoes the holds.
      if (deleted !== 1) return deleted;
      const after = await factorRow(tx, input.user.id);
      if (after?.methods.includes("passkey")) {
        const left = await tx.findMany("passkey", [
          { field: "userId", op: "eq", value: input.user.id },
        ]);
        // A passkey outside the list cannot pass the second factor (ruling F-R1).
        if (admittedPasskeys(config, left).length === 0) throw new LastMethodError();
      }
      return deleted;
    });
  } catch (err) {
    if (err instanceof LastMethodError) return fail("second_factor_last_method");
    // A parallel enable or disable wrote the factor row first. The person retries.
    if (err instanceof FactorRaceError) return fail("conflict");
    throw err;
  }
  if (!removed.ok) return removed;
  config.observe.emit({ name: "passkey.delete", outcome: "success", userId: input.user.id });
  // After the commit (plan 12a). A refused delete sends no notice. The
  // address is the one of the row that the guard held.
  await sendNotice(config, {
    event: "passkey_removed",
    email: removed.value.email,
    ip: null,
    userAgent: null,
  });
  return ok({ ok: true });
}
