import type { ResolvedConfig } from "../config.js";
import { ACCESS_TOKEN_TYPE, API_TOKEN_PREFIX } from "../primitives/credentials.js";
import { randomBase64Url, randomToken, sha256Hex, toBase64Url } from "../primitives/crypto.js";
import { ID_RE, newId } from "../primitives/ids.js";
import {
  decodeJws,
  JWS_RE,
  type JwsAlg,
  ML_DSA_44_SIGNATURE_BYTES,
  RSA_MODULUS_BITS,
  verifyJws,
} from "../primitives/jwk.js";
import { fail, ok, type Result } from "../result.js";
import {
  AGENT_CANARIES_MAX,
  AGENT_CANARY_PREFIX,
  type AgentGrantRow,
  CANARY_SHAPES,
  type CanaryReader,
  type CanaryShape,
} from "../schema.js";
// A cycle of modules: agent-delegate.ts and tokens.ts import the readers that call this file.
// Each side reads the other only inside a function.
import { actOf } from "./agent-delegate.js";
import { grantLive } from "./agent-grants.js";
import { tripGrant } from "./agent-trip.js";
import { issuerOf, signingChoice } from "./jwt.js";
import { subjectFor } from "./oauth-subject.js";
import { API_TOKEN_RE } from "./tokens.js";

/**
 * The canaries of an agent grant (plan 14b, spec 6.6). A canary is a trap
 * value in the form of a real credential. The app puts it where only a
 * hijacked agent reads it. Core keeps the SHA-256 of the value, never the
 * value, and the value shows once. A reader that finds the value after the
 * real check fails trips the grant (`tripGrant`) and answers as for an
 * unknown value of the same form (ruling C8).
 */

/**
 * The bytes of a signature of each alg of `jwtMint`, so the random bytes of
 * a canary have the length of a real signature (read 2026-12-09):
 * - EdDSA: 64 (RFC 8032 section 5.1.6).
 * - ES256: 64, the r||s form (RFC 7518 section 3.4).
 * - RS256: the bytes of the modulus (RFC 8017 section 8.2.1); core makes a
 *   key of `RSA_MODULUS_BITS`.
 * - ML-DSA-44: `ML_DSA_44_SIGNATURE_BYTES` (RFC 9964 section 5).
 */
const SIGNATURE_BYTES: Readonly<Record<JwsAlg, number>> = {
  EdDSA: 64,
  ES256: 64,
  RS256: RSA_MODULUS_BITS / 8,
  "ML-DSA-44": ML_DSA_44_SIGNATURE_BYTES,
};

/**
 * The draws of random bytes before the mint gives up. One draw verifies
 * with a chance near 2^-128 or less, so a second draw never runs in
 * practice. The check is the promise: no canary ever verifies.
 */
const SIGNATURE_DRAWS = 3;

const enc = new TextEncoder();
const part = (value: unknown) => toBase64Url(enc.encode(JSON.stringify(value)));

/**
 * The value of a canary of the shape "access-token": a compact JWS with the
 * header of a real access token (the alg and the kid of `signingChoice`,
 * the key that a real signature of now uses; `typ` "at+jwt"), the claims
 * that `issueGrantTokens` gives a token of `grant` with `exp` at the grant's
 * `expiresAt`, and random bytes of the signature length of the alg. No key
 * signs it. Null when the client of the grant is gone.
 *
 * Storage calls: the client, the subject of a pairwise client, the rows
 * above the grant (`actOf`; none for a root), and the reads of the key
 * choice (one, or the writes of a rotation that a real signature does too).
 */
async function accessCanary(
  config: ResolvedConfig,
  grant: AgentGrantRow,
  now: Date,
): Promise<string | null> {
  const client = await config.storage.findOne("oauthClient", [
    { field: "id", op: "eq", value: grant.clientId },
  ]);
  if (client === null) return null;
  // The scope rule of `issueTokens`: a client with no refresh grant gets no offline_access.
  const refreshes = client.grantTypes.includes("refresh_token");
  const scope = (
    refreshes ? grant.scopes : grant.scopes.filter((s) => s !== "offline_access")
  ).join(" ");
  const iat = Math.floor(now.getTime() / 1000);
  // The key order of `issueTokens`, so the claims read as those of a real token.
  const payload = {
    iss: issuerOf(config),
    sub: await subjectFor(config, grant.userId, client),
    aud: grant.resource,
    client_id: grant.clientId,
    scope,
    iat,
    exp: Math.floor(grant.expiresAt.getTime() / 1000),
    jti: randomBase64Url(16),
    ...(grant.dpopJkt !== null ? { cnf: { jkt: grant.dpopJkt } } : {}),
    gid: grant.id,
    purpose: grant.purpose,
    act: await actOf(config, grant),
  };
  // The key choice of a real signature of now (review M4): the same alg and kid, and no sign call.
  const { alg, kid, publicJwk } = await signingChoice(config);
  const signingInput = `${part({ alg, kid, typ: ACCESS_TOKEN_TYPE })}.${part(payload)}`;
  for (let draw = 0; draw < SIGNATURE_DRAWS; draw++) {
    const value = `${signingInput}.${randomBase64Url(SIGNATURE_BYTES[alg])}`;
    const decoded = decodeJws(value);
    if (decoded !== null && !(await verifyJws(decoded, publicJwk))) return value;
  }
  throw new Error("authtempo: each canary draw verified");
}

/**
 * `auth.api.agents.canaries.create` (plan 14b, ruling P-R8). The grant must
 * be live: an unknown, ended, or expired grant answers `not_found`. A grant
 * with `AGENT_CANARIES_MAX` canaries answers `conflict`. A shape outside
 * `CANARY_SHAPES` answers `invalid_body` with no storage call. The row holds
 * the SHA-256 of the value, the shape, and the `userId` of the grant (ruling
 * C14). The value shows once, in this answer.
 *
 * The count is a read, not a part of the insert: two parallel mints can
 * each pass the cap by one. Storage calls: the grant, the count, the reads
 * of `accessCanary` for that shape, and the insert.
 */
export async function mintCanary(
  config: ResolvedConfig,
  input: { grantId: string; shape: CanaryShape },
): Promise<Result<{ id: string; value: string }>> {
  if (config.agents === null || config.agents.canary === null)
    throw new Error("authtempo: agents.canary is off");
  // The app can pass any value in process, so each field is checked as unknown.
  const grantId: unknown = input.grantId;
  const shape: unknown = input.shape;
  if (typeof grantId !== "string" || !CANARY_SHAPES.some((s) => s === shape))
    return fail("invalid_body");
  const now = config.clock.now();
  const grant = await config.storage.findOne("agentGrant", [
    { field: "id", op: "eq", value: grantId },
  ]);
  if (grant === null || !grantLive(grant, now)) return fail("not_found");
  const held = await config.storage.findMany(
    "agentCanary",
    [{ field: "grantId", op: "eq", value: grant.id }],
    { limit: AGENT_CANARIES_MAX },
  );
  if (held.length >= AGENT_CANARIES_MAX) return fail("conflict");
  const value =
    shape === "access-token"
      ? await accessCanary(config, grant, now)
      : randomToken(API_TOKEN_PREFIX);
  if (value === null) return fail("not_found");
  const row = await config.storage.create("agentCanary", {
    id: AGENT_CANARY_PREFIX + newId(now),
    grantId: grant.id,
    userId: grant.userId,
    valueHash: await sha256Hex(value),
    shape: shape as CanaryShape,
    trippedAt: null,
    createdAt: now,
    updatedAt: now,
  });
  return ok({ id: row.id, value });
}

/**
 * True when `value` has a form that the mint makes: the API token form, or
 * a compact JWS with `typ` "at+jwt" and a kid of the form of `newId` (each
 * kid of core has it). Another value can be no canary, so it costs no read:
 * a refresh token at introspection, and a kid that core cannot have made,
 * keep the reads of plan 14a.
 */
function canaryForm(value: string): boolean {
  if (API_TOKEN_RE.test(value)) return true;
  if (!JWS_RE.test(value)) return false;
  const decoded = decodeJws(value);
  return (
    decoded !== null && decoded.header.typ === ACCESS_TOKEN_TYPE && ID_RE.test(decoded.header.kid)
  );
}

/**
 * The lookup of a failed credential as a canary (plan 14b, spec 6.6 item 3).
 * A reader calls it only after no real credential took the value at its
 * first step (ruling P-R2), and then answers its own unknown answer (ruling
 * C8). With `agents.canary` null: no call. A value of neither form of the
 * mint (`canaryForm`) names no canary: no call. Else one
 * read of `agentCanary` by the hash of the value. On a hit, one read of the
 * grant; a gone grant is an unknown value, with no trip. Else `tripGrant`
 * with the shape and the id of the row: it reads the row again by id and
 * decides a repeat (ruling P-R1), so a repeat writes nothing.
 *
 * It never throws (ruling C35). A throw of a read, of the trip, of the
 * limiter, or of the user read emits `agents.trip_failed` (with the canary
 * id as `rowId` once the row is read) and returns, so the reader gives its
 * unknown answer: a 500 would tell a thief that the value is special. A
 * trip that a fault stops leaves no mark, so the next use trips again.
 */
export async function canaryOf(
  config: ResolvedConfig,
  value: string,
  reader: CanaryReader,
): Promise<void> {
  if (config.agents === null || config.agents.canary === null) return;
  if (!canaryForm(value)) return;
  let rowId: string | null = null;
  try {
    const canary = await config.storage.findOne("agentCanary", [
      { field: "valueHash", op: "eq", value: await sha256Hex(value) },
    ]);
    if (canary === null) return;
    rowId = canary.id;
    const grant = await config.storage.findOne("agentGrant", [
      { field: "id", op: "eq", value: canary.grantId },
    ]);
    if (grant === null) return;
    await tripGrant(config, grant, {
      via: "credential",
      reader,
      shape: canary.shape,
      canaryId: canary.id,
    });
  } catch (e) {
    config.observe.emit({
      name: "agents.trip_failed",
      ...(rowId === null ? {} : { rowId }),
      errorName: e,
    });
  }
}
