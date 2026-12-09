import type { ResolvedConfig, ResolvedJwtMint } from "../config.js";
import { limit } from "../limiter/limit.js";
import type { Observer } from "../observe/observer.js";
import { SESSION_JWT_TYPE } from "../primitives/credentials.js";
import { ID_RE, newId } from "../primitives/ids.js";
import {
  type DecodedJws,
  decodeJws,
  generateSigningKey,
  importPrivateKey,
  JWK_PRIVATE_MEMBERS,
  JWKS_RETIRED_MAX,
  JWS_ALGS,
  type JwsAlg,
  openPrivateKeyBytes,
  type PublicJwk,
  RETIRED_KEY_MS,
  sealPrivateKey,
  signJws,
  verifyJws,
} from "../primitives/jwk.js";
import { currentSecret, secretFor } from "../primitives/keyring.js";
import { fail, ok, type Result } from "../result.js";
import type { JwkRow } from "../schema.js";
import { StorageError } from "../storage/port.js";
import { hasAddress } from "./address.js";
import { bannedFor } from "./operator/ban-rule.js";
import { impersonationLoss, revokedFor } from "./operator/guards.js";
import { claimedFor, sessionIsLive } from "./sessions.js";

/**
 * JWT minting (plan 9g, spec 8.12). Core owns the keys: it writes the first
 * one at the first use, seals the private half under the app secret, opens
 * it for one signature at a time, and rotates on demand. A session JWT is a
 * signed statement about a session user for a server that cannot call
 * `auth.session`. It is short-lived and not revocable; the session stays
 * the credential of record.
 */

export const SIGNING_SLOT = "signing";
/** A session id is a ULID of 26 characters; a longer value names no row and costs no read. */
const SID_MAX = 64;
/** One day in milliseconds: `jwtMint.rotateEvery` counts days (plan 11c). */
const DAY_MS = 86_400_000;
/**
 * The options of `signingKey` on the signing path (plan 11c). One frozen
 * object, so a signature allocates nothing for it when the timer is off.
 */
const ROTATE_DUE: { readonly rotateDue: true } = Object.freeze({ rotateDue: true });

/**
 * The claims a session JWT carries from core. `jwtMint.claims` adds names,
 * never these. `act` names the operator of an impersonation session (plan
 * 12f), so no app claim can forge or hide it.
 */
export const RESERVED_CLAIMS: ReadonlySet<string> = new Set([
  "iss",
  "sub",
  "aud",
  "iat",
  "exp",
  "nbf",
  "jti",
  "sid",
  "email",
  "email_verified",
  "name",
  "org",
  "act",
]);

export interface SessionJwtClaims {
  iss: string;
  sub: string;
  aud: string | string[];
  iat: number;
  exp: number;
  sid: string;
  /** Absent for a user with no address (plan 12i), with `email_verified`. */
  email?: string;
  email_verified?: boolean;
  name: string | null;
  org: string | null;
  /** The operator of an impersonation session (RFC 8693 section 4.1, plan 12f). Absent otherwise. */
  act?: { sub: string };
  [claim: string]: unknown;
}

export interface MintedJwt {
  token: string;
  expiresAt: Date;
}

/** `baseURL + basePath`: the `iss` of every token core signs, and the OAuth issuer. */
export function issuerOf(config: ResolvedConfig): string {
  return `${config.baseURL}${config.basePath}`;
}

/** The issuer of the primary entry of `baseURL`: core's issuer outside a request. */
export function primaryIssuer(config: ResolvedConfig): string {
  return `${config.baseURLs[0] ?? config.baseURL}${config.basePath}`;
}

/**
 * The entry of `baseURLs` whose issuer is `iss`, or null (plan 12i Task 18).
 * A JWT verify takes the issuer of any entry: one key signs for all of them.
 */
export function entryOfIssuer(config: ResolvedConfig, iss: unknown): string | null {
  if (typeof iss !== "string") return null;
  return config.baseURLs.find((entry) => `${entry}${config.basePath}` === iss) ?? null;
}

/** The minting config. A route or an API call that reaches here exists only while it is on. */
export function mintConfig(config: ResolvedConfig): ResolvedJwtMint {
  if (!config.jwtMint) throw new Error("authtempo: jwtMint is off");
  return config.jwtMint;
}

function algOf(row: JwkRow): JwsAlg | null {
  const alg = row.publicJwk.alg;
  return JWS_ALGS.find((a) => a === alg) ?? null;
}

const asPublic = (row: JwkRow) => row.publicJwk as unknown as PublicJwk;

/** The cause of a retire, in the `jwt.key_retire` event. */
type RetireCause = "rotate" | "timer" | "alg" | "unopened";

/**
 * Moves a signing key out of the slot. Zero rows: another call retired it
 * first, which is the same end, and that call emits the event.
 */
async function retireKey(config: ResolvedConfig, row: JwkRow, why: RetireCause): Promise<void> {
  const now = config.clock.now();
  const n = await config.storage.update(
    "jwk",
    [
      { field: "id", op: "eq", value: row.id },
      { field: "slot", op: "eq", value: SIGNING_SLOT },
    ],
    { slot: null, retiredAt: now, updatedAt: now },
  );
  if (n > 0) config.observe.emit({ name: "jwt.key_retire", kid: row.id, why });
}

/**
 * True when the timer of `jwtMint.rotateEvery` says that `row` must retire
 * (plan 11c): the key is at least that many days old. False when the config
 * sets no timer.
 */
function rotationDue(config: ResolvedConfig, row: JwkRow): boolean {
  const days = config.jwtMint?.rotateEvery ?? null;
  return days !== null && row.createdAt.getTime() + days * DAY_MS <= config.clock.now().getTime();
}

/** The row that holds the signing slot, or null. */
const slotRow = (config: ResolvedConfig): Promise<JwkRow | null> =>
  config.storage.findOne("jwk", [{ field: "slot", op: "eq", value: SIGNING_SLOT }]);

/**
 * Writes a new signing key of `alg` to the empty slot. Null when another
 * isolate wrote the signing key first: the caller then reads that row.
 */
async function createKey(config: ResolvedConfig, alg: JwsAlg): Promise<JwkRow | null> {
  const now = config.clock.now();
  const kid = newId(now);
  const generated = await generateSigningKey(alg, kid);
  try {
    return await config.storage.create("jwk", {
      id: kid,
      publicJwk: { ...generated.publicJwk },
      privateKey: await sealPrivateKey(currentSecret(config.keyring), kid, generated.pkcs8),
      slot: SIGNING_SLOT,
      retiredAt: null,
      createdAt: now,
      updatedAt: now,
      secretVersion: config.keyring.current,
    });
  } catch (e) {
    if (e instanceof StorageError && e.code === "unique_violation") return null;
    throw e;
  }
}

/**
 * The tries of the two callers of `createKey`. A signature on an empty table
 * can meet reads of a version with another alg, which make a first key too.
 * Each such key costs two tries: one that loses the slot to it, and one that
 * retires it. So five tries sign past two of them. Three tries failed in 4 to
 * 5 of 60 first signatures, with 8 readers and a delay on each key call, and
 * five tries in 0 of 300 (measured 2026-12-04, ML-DSA-44, readers on EdDSA).
 */
const KEY_TRIES = 5;
const noKey = () => new Error("authtempo: no signing key after five tries");

/**
 * The signing key of `alg`, for a signature or a rotation. A read of the key
 * set never calls it, because this function can retire a key. The
 * first call writes one. Two isolates that race write two, and the unique
 * key on `slot` keeps one: the loser reads the winner's row on the next
 * turn. A signing key of another alg retires, and a new one takes the slot.
 * Not in a transaction: the unique error is caught in `createKey` (plan 3
 * rule). With `rotateDue` (the signing path only), a key that the timer of
 * `jwtMint.rotateEvery` names retires first (plan 11c).
 */
async function signingKey(
  config: ResolvedConfig,
  alg: JwsAlg,
  options: { rotateDue?: boolean } = {},
): Promise<JwkRow> {
  for (let attempt = 0; attempt < KEY_TRIES; attempt++) {
    const row = await slotRow(config);
    if (row && algOf(row) === alg) {
      // The lazy timer (plan 11c). The retire is the claim: it matches the
      // row by id and slot, so of two callers that read the same old key one
      // moves it and the other moves none. Both then race to create, the
      // unique key on slot keeps one new key, and the loser reads the
      // winner's key on the next turn.
      if (options.rotateDue !== true || !rotationDue(config, row)) return row;
      await retireKey(config, row, "timer");
      continue;
    }
    if (row) {
      await retireKey(config, row, "alg");
      continue;
    }
    const made = await createKey(config, alg);
    if (made) return made;
  }
  throw noKey();
}

/** At most 100 keys retired less than 24 hours ago, the last retired first. */
function retiredKeys(config: ResolvedConfig): Promise<JwkRow[]> {
  const since = new Date(config.clock.now().getTime() - RETIRED_KEY_MS);
  return config.storage.findMany("jwk", [{ field: "retiredAt", op: "gt", value: since }], {
    sort: [
      { field: "retiredAt", dir: "desc" },
      { field: "id", dir: "desc" },
    ],
    limit: JWKS_RETIRED_MAX,
  });
}

/** False for a key that holds a private member. No core stores one: this guards the public answer. */
const listable = (key: PublicJwk) => !JWK_PRIVATE_MEMBERS.some((m) => m in key);

/**
 * Seals a key again under the current version (plan 12b), at its first
 * signature after a switch or from `api.secrets.rewrap`. One conditional
 * update on the old sealed value: zero rows means another isolate resealed
 * it first. True when this call wrote the row. It never throws, so the
 * signature never waits on a failed write.
 */
async function resealKey(
  config: ResolvedConfig,
  row: JwkRow,
  pkcs8: Uint8Array<ArrayBuffer>,
): Promise<boolean> {
  const { keyring } = config;
  if (row.secretVersion === keyring.current) return false;
  try {
    const n = await config.storage.update(
      "jwk",
      [
        { field: "id", op: "eq", value: row.id },
        { field: "privateKey", op: "eq", value: row.privateKey },
      ],
      {
        privateKey: await sealPrivateKey(currentSecret(keyring), row.id, pkcs8),
        secretVersion: keyring.current,
      },
    );
    return n === 1;
  } catch (e) {
    config.observe.emit({ name: "jwt.key_reseal_failed", kid: row.id, errorName: e });
    return false;
  }
}

/** `api.secrets.rewrap` for one key row, signing or retired (plan 12b): true when it moved to the current version. */
export async function rewrapKeyRow(config: ResolvedConfig, row: JwkRow): Promise<boolean> {
  const secret = secretFor(config.observe, config.keyring, row.secretVersion, row.id);
  const pkcs8 = secret === null ? null : await openPrivateKeyBytes(secret, row.id, row.privateKey);
  return pkcs8 ? resealKey(config, row, pkcs8) : false;
}

/**
 * A compact JWS of `payload` with the signing key. The private key is
 * opened for this signature only. A key that does not open was sealed under
 * another app secret: it retires with one log line, and a new key signs.
 */
export async function signToken(
  config: ResolvedConfig,
  typ: string,
  payload: Record<string, unknown>,
): Promise<string> {
  return (await signWithKid(config, typ, payload)).token;
}

/** `signToken`, with the id of the key that signed. */
async function signWithKid(
  config: ResolvedConfig,
  typ: string,
  payload: Record<string, unknown>,
): Promise<{ token: string; kid: string }> {
  const { alg, row, key } = await signerOf(config);
  return { token: await signJws({ alg, kid: row.id, typ, key, payload }), kid: row.id };
}

/**
 * The key that the next signature uses, and its private key, opened. The one
 * choice of `signWithKid` and `signingChoice`: the timer of `rotateEvery`
 * and a change of alg retire a key first. A key that does not open was sealed
 * under another app secret: it retires with one log line, and a new key
 * takes the slot.
 */
async function signerOf(
  config: ResolvedConfig,
): Promise<{ alg: JwsAlg; row: JwkRow; key: CryptoKey }> {
  const { alg } = mintConfig(config);
  for (let attempt = 0; attempt < 2; attempt++) {
    const row = await signingKey(config, alg, ROTATE_DUE);
    // The version the row names, never a second try (plan 12b).
    const secret = secretFor(config.observe, config.keyring, row.secretVersion, row.id);
    const pkcs8 =
      secret === null ? null : await openPrivateKeyBytes(secret, row.id, row.privateKey);
    const key = pkcs8 ? await importPrivateKey(pkcs8, alg) : null;
    if (key && pkcs8) {
      await resealKey(config, row, pkcs8);
      return { alg, row, key };
    }
    config.observe.emit({ name: "jwt.key_unopened", kid: row.id });
    await retireKey(config, row, "unopened");
  }
  throw new Error("authtempo: no signing key opens under this secret");
}

/**
 * The alg, the kid, and the public key that a signature of now uses, with
 * no signature (plan 14b, review M4 of Task 6). A canary of the shape
 * "access-token" takes its header from here, so it names the key of a real
 * token of the same time.
 */
export async function signingChoice(
  config: ResolvedConfig,
): Promise<{ alg: JwsAlg; kid: string; publicJwk: PublicJwk }> {
  const { alg, row } = await signerOf(config);
  return { alg, kid: row.id, publicJwk: asPublic(row) };
}

// Moved to primitives/jwk.ts (plan 11d); still exported here.
export { JWKS_RETIRED_MAX };

/**
 * The JWKS document: the signing key first, then at most 100 keys retired
 * less than 24 hours ago, the last retired first. By `retiredAt`, not
 * `createdAt`: under two live versions a long-lived key retires last and
 * its tokens are the newest, so it must stay in the set (round 2 re-review).
 *
 * The key set is public, so a read of it must not change which key signs:
 * - It never retires a key. It lists the signing key of any alg, also of one
 *   that this core does not know (a newer core made it). A verifier drops a
 *   key of an alg that it does not know, and it keeps the other keys.
 * - It makes a key only when the set would be empty. A signature that changes
 *   the key retires the old one and then makes the new one. A key that a
 *   read made between the two would make that signature fail.
 * The slot read comes first: a key that left the slot before it is then in
 * the list of retired keys.
 */
export async function publicKeySet(config: ResolvedConfig): Promise<{ keys: PublicJwk[] }> {
  for (let attempt = 0; attempt < KEY_TRIES; attempt++) {
    const current = await slotRow(config);
    const retired = await retiredKeys(config);
    // A rotation between the two reads can list one key twice.
    const rows = current ? [current, ...retired.filter((r) => r.id !== current.id)] : retired;
    if (rows.length > 0) return { keys: rows.map(asPublic).filter(listable) };
    const made = await createKey(config, mintConfig(config).alg);
    if (made) return { keys: [asPublic(made)] };
  }
  throw noKey();
}

/**
 * The decoded token when its signature verifies under a key of this
 * instance that may verify now: the signing key, or a key retired less than
 * 24 hours ago. No claim is checked here; each caller checks its own.
 */
export async function verifyLocal(
  config: ResolvedConfig,
  token: string,
): Promise<DecodedJws | null> {
  const decoded = decodeJws(token);
  // Each key id is an id of `newId` (`signingKey` is the one place that writes
  // a key), so another shape names no row and costs no read.
  if (!decoded || !ID_RE.test(decoded.header.kid)) return null;
  const row = await config.storage.findOne("jwk", [
    { field: "id", op: "eq", value: decoded.header.kid },
  ]);
  if (!row) return null;
  if (
    row.retiredAt !== null &&
    row.retiredAt.getTime() + RETIRED_KEY_MS <= config.clock.now().getTime()
  )
    return null;
  return (await verifyJws(decoded, asPublic(row))) ? decoded : null;
}

/** A new signing key; the old one retires and verifies for 24 hours. */
export async function rotateKey(config: ResolvedConfig): Promise<{ kid: string }> {
  const row = await slotRow(config);
  if (row) await retireKey(config, row, "rotate");
  return { kid: (await signingKey(config, mintConfig(config).alg)).id };
}

/** The app's claims, or null after one log line: a throw, or a value that is not an object. */
async function appClaims(
  observe: Observer,
  mint: ResolvedJwtMint,
  user: Parameters<NonNullable<ResolvedJwtMint["claims"]>>[0],
  session: Parameters<NonNullable<ResolvedJwtMint["claims"]>>[1],
): Promise<Record<string, unknown> | null> {
  if (!mint.claims) return {};
  try {
    const value: unknown = await mint.claims(user, session);
    if (typeof value === "object" && value !== null && !Array.isArray(value))
      return value as Record<string, unknown>;
    observe.emit({ name: "jwt.claims_not_object" });
  } catch (e) {
    observe.emit({ name: "jwt.claims_threw", errorName: e });
  }
  return null;
}

/**
 * A session JWT for a live session of the user. `unauthorized` for an
 * unknown, expired, or foreign session. The caller proved the session; the
 * route reads it through `sessionFromRequest`, so a `tk_` token never mints.
 */
export async function mintSessionJwt(
  config: ResolvedConfig,
  input: { userId: string; sessionId: string },
): Promise<Result<MintedJwt>> {
  const mint = mintConfig(config);
  const now = config.clock.now();
  const session = await config.storage.findOne("session", [
    { field: "id", op: "eq", value: input.sessionId },
    { field: "userId", op: "eq", value: input.userId },
  ]);
  // The absolute cap ends a session whose expiresAt is later (plan 12b).
  // `sessionIsLive` is the rule of resolveSession, so the two cannot drift.
  if (!session || !sessionIsLive(config, session, now)) return fail("unauthorized");
  const user = await config.storage.findOne("user", [
    { field: "id", op: "eq", value: input.userId },
  ]);
  // The ban rule of resolveSession (ruling 28): a race row of a ban mints nothing.
  if (!user || bannedFor(user, session.createdAt)) return fail("unauthorized");
  // A claimed session mints nothing (`claimedFor`, ruling 13 of plan 12q).
  if (claimedFor(user, session)) return fail("unauthorized");
  // A session that a SCIM deactivate left for the sweep mints nothing (ruling 50 of plan 12d).
  if (await revokedFor(config, user, session)) return fail("unauthorized");
  // An impersonation session whose operator lost the right mints nothing (plan 12f Task 11 fix).
  if ((await impersonationLoss(config, session)) !== null) return fail("unauthorized");
  const extra = await appClaims(config.observe, mint, user, session);
  if (extra === null) return fail("hook_failed");
  const own = Object.fromEntries(Object.entries(extra).filter(([k]) => !RESERVED_CLAIMS.has(k)));
  const iat = Math.floor(now.getTime() / 1000);
  // An impersonation session ends at its fixed expiry, so its JWT ends no
  // later (plan 12f deviation 10). Other session JWTs keep the ttl of spec 8.12.
  const exp =
    session.actorId === null
      ? iat + mint.ttlMinutes * 60
      : Math.min(iat + mint.ttlMinutes * 60, Math.floor(session.expiresAt.getTime() / 1000));
  const claims: SessionJwtClaims = {
    ...own,
    iss: issuerOf(config),
    sub: user.id,
    aud: mint.audience.length === 1 ? (mint.audience[0] ?? "") : mint.audience,
    iat,
    exp,
    sid: session.id,
    // The session's flag with the user's (plan 12p): a claimant's session never says verified.
    ...(hasAddress(user)
      ? { email: user.email, email_verified: session.proved && user.emailVerified }
      : {}),
    name: user.name,
    org: session.activeOrganizationId,
    // RFC 8693 section 4.1: the actor who acts for the subject.
    ...(session.actorId === null ? {} : { act: { sub: session.actorId } }),
  };
  const signed = await signWithKid(config, SESSION_JWT_TYPE, claims);
  config.observe.emit({
    name: "jwt.mint",
    kid: signed.kid,
    userId: user.id,
    sessionId: session.id,
    outcome: "success",
  });
  return ok({ token: signed.token, expiresAt: new Date(exp * 1000) });
}

/** The claims of a session JWT of this instance, or null: a bad signature, another typ, issuer, or audience, or a past `exp`. */
export async function verifySessionJwt(
  config: ResolvedConfig,
  token: string,
): Promise<SessionJwtClaims | null> {
  const mint = mintConfig(config);
  const d = await verifyLocal(config, token);
  if (d?.header.typ !== SESSION_JWT_TYPE) return null;
  const p = d.payload;
  const now = Math.floor(config.clock.now().getTime() / 1000);
  const entry = entryOfIssuer(config, p.iss);
  if (entry === null || typeof p.sub !== "string" || typeof p.sid !== "string") return null;
  if (typeof p.exp !== "number" || p.exp <= now) return null;
  const aud: unknown[] = typeof p.aud === "string" ? [p.aud] : Array.isArray(p.aud) ? p.aud : [];
  // A default audience is the entry that minted the token, as the mint wrote it.
  const accepted = config.baseDefaults.audience ? [entry] : mint.audience;
  if (!aud.some((a) => typeof a === "string" && accepted.includes(a))) return null;
  return p as SessionJwtClaims;
}

/**
 * True while the session of `sid` exists, is not expired, and is inside the
 * absolute cap of `session.absoluteDays` (plan 12b). This is plan 9g, final
 * fix wave, review M-1. A resource server that must end access at a
 * sign-out asks this with the `sid` of a verified session JWT. It reads the
 * row by id and renews nothing. It reads the user for the ban (plan 12f).
 * A session from before the end of the user's last ban is not live, as in
 * resolveSession (`bannedFor`, ruling 28). A session that a SCIM
 * deactivate left for the sweep is not live (`revokedFor`, ruling 50 of
 * plan 12d). A claimed session is not live (`claimedFor`, ruling 13 of plan
 * 12q).
 */
export async function sessionLive(
  config: ResolvedConfig,
  input: { sid: string },
): Promise<boolean> {
  if (typeof input.sid !== "string" || input.sid.length < 1 || input.sid.length > SID_MAX)
    return false;
  const row = await config.storage.findOne("session", [
    { field: "id", op: "eq", value: input.sid },
  ]);
  const now = config.clock.now();
  if (row === null || !sessionIsLive(config, row, now)) return false;
  const user = await config.storage.findOne("user", [{ field: "id", op: "eq", value: row.userId }]);
  if (user === null || bannedFor(user, row.createdAt)) return false;
  // A claimed session is not live (`claimedFor`, ruling 13 of plan 12q).
  if (claimedFor(user, row)) return false;
  if (await revokedFor(config, user, row)) return false;
  // The door of the operator of an impersonation session (the plan 12f Task 11 fix).
  return (await impersonationLoss(config, row)) === null;
}

/**
 * The live checks of one session (plan 11d). A resource server checks once
 * per request of the person; 2 per second is a busy person. The key is the
 * session, not the IP, because every check of one resource server comes from
 * its one IP.
 */
export const LIVE_PER_SESSION = { seconds: 60, max: 120 };

/**
 * The check of `POST /token/live` (plan 11d, spec 20). The bearer must be a
 * session JWT that `verifySessionJwt` accepts; any other value answers
 * `unauthorized` and spends no count. Then one count on
 * `token-live:session:<sessionId>`, and the answer of `sessionLive`.
 */
export async function checkSessionLive(
  config: ResolvedConfig,
  bearer: string | null,
): Promise<Result<{ live: boolean }>> {
  if (bearer === null) return fail("unauthorized");
  const claims = await verifySessionJwt(config, bearer);
  if (!claims) return fail("unauthorized");
  if (!(await limit(config, "token-live:session", claims.sid, LIVE_PER_SESSION)))
    return fail("rate_limited");
  return ok({ live: await sessionLive(config, { sid: claims.sid }) });
}
