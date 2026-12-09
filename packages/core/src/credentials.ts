/**
 * The credential facts for an SDK (plan 11d, spec 20). They are the token
 * prefixes, the JWT `typ` values, the cookie names and their rule, and the
 * bearer and cookie rule. They are also the compact JWS check on Web
 * Crypto, the DPoP proof check (plan 12e), and the resource rules. A
 * resource server verifies with this code, so no supplier holds the check.
 * Plan 14b adds canonical JSON (RFC 8785) and the claims of a receipt head,
 * so core and `@authtempo/verify` hash a receipt page with one source.
 */
export {
  canonicalBytes,
  canonicalJson,
  detailsHashOf,
  RECEIPT_HEAD_TYP,
  type ReceiptHeadClaims,
  receiptRowsHash,
} from "./primitives/canonical-json.js";
export {
  ACCESS_TOKEN_TYPE,
  API_TOKEN_PREFIX,
  DEFAULT_COOKIE_NAME,
  movedPrefixFault,
  ORGANIZATION_TOKEN_PREFIX,
  readBearer,
  readDpopToken,
  readSessionToken,
  SESSION_JWT_TYPE,
  SESSION_TOKEN_PREFIX,
  type SessionCookieNames,
  sessionCookieNames,
} from "./primitives/credentials.js";
export {
  checkDpopProof,
  DPOP_TYP,
  DPOP_WINDOW_SECONDS,
  type DpopBinding,
  type DpopCheck,
  type DpopCheckInput,
} from "./primitives/dpop.js";
export { FOREIGN_ALGS, type ForeignAlg } from "./primitives/foreign-jwk.js";
export {
  type AkpPublicJwk,
  type DecodedJws,
  decodeJws,
  isPublicJwk,
  JWK_PRIVATE_MEMBERS,
  JWKS_RETIRED_MAX,
  JWS_ALGS,
  JWS_RE,
  type JwsAlg,
  ML_DSA_44_PKCS8_BYTES,
  ML_DSA_44_PUBLIC_BYTES,
  ML_DSA_44_SIGNATURE_BYTES,
  type PublicJwk,
  runtimeHasJwsAlg,
  SIGNING_KEY_SET_MAX_BYTES,
  TOKEN_MAX,
  verifyJws,
} from "./primitives/jwk.js";
export { isResourceUrl, resourceOf } from "./primitives/resource.js";
