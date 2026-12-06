import { openSealed, seal } from "./aead.js";
import { fromBase64Url, toBase64Url } from "./crypto.js";

/**
 * Signing keys and compact JWS on `crypto.subtle` (plan 9g, spec 8.12). No
 * supplier is in the signing path: jose stays behind `seams/jwt.ts` for the
 * ID tokens of other issuers. EdDSA is Ed25519 (RFC 8037). ES256 is ECDSA
 * P-256 with SHA-256 and the 64-byte r||s signature (RFC 7518 section 3.4),
 * which is the form `crypto.subtle.sign` answers. RS256 is RSASSA-PKCS1-v1_5
 * with SHA-256 and a 2048-bit key (RFC 7518 section 3.3), for an OIDC client
 * that needs it (plan 12e, owner decision 1). ML-DSA-44 is the post-quantum
 * signature of FIPS 204 with the key type AKP (RFC 9964, plan 17a). Its
 * context is the empty string (RFC 9964 section 5, read 2026-12-04).
 */

export type JwsAlg = "EdDSA" | "ES256" | "RS256" | "ML-DSA-44";

/** Every value of `jwtMint.alg`: the one list that the config, the CLI check, and the verifier read. */
export const JWS_ALGS: readonly JwsAlg[] = ["EdDSA", "ES256", "RS256", "ML-DSA-44"];

/** RFC 7518 section 3.3: 2048 bits or larger. Larger costs more CPU per signature on Workers. */
export const RSA_MODULUS_BITS = 2048;

/** RFC 9964 section 5, Table 1 (read 2026-12-04): the bytes of `pub` of an ML-DSA-44 key. */
export const ML_DSA_44_PUBLIC_BYTES = 1312;

/** RFC 9964 section 5, Table 1 (read 2026-12-04): the bytes of an ML-DSA-44 signature. */
export const ML_DSA_44_SIGNATURE_BYTES = 2420;

/**
 * The bytes of the PKCS#8 of an ML-DSA-44 key that holds the seed only. RFC
 * 9964 section 4 (read 2026-12-04) takes the seed only. Node 26.10.0 and
 * workerd 1.20261006.1 both export this form (measured 2026-12-03). A key of
 * another form does not move from one runtime to the other, so core refuses
 * it (plan 17a, decision D3).
 */
export const ML_DSA_44_PKCS8_BYTES = 54;

/**
 * The most bytes that a reader takes of core's own key set (plan 17a, decision D5).
 * A set holds `JWKS_RETIRED_MAX + 1` keys at most. An ML-DSA-44 JWK is about
 * 1.8 KB, so the largest set is about 185 KB. The key set of an OAuth client
 * has its own, smaller limit: `JWKS_MAX_BYTES` of `engine/oauth-refusals.ts`.
 */
export const SIGNING_KEY_SET_MAX_BYTES = 262_144;

/** A retired key verifies this long after its retirement and then goes (the sweep). */
export const RETIRED_KEY_MS = 86_400_000;

/**
 * The retired keys the JWKS lists at most. Two live versions of an app with
 * different secrets or algs retire a key at each mint, so the list can grow
 * by one key per mint for 24 hours; the bound keeps the newest (Task 3 review).
 * Here since plan 11d, so the credentials entry exports it with no engine module:
 * the verifier caps a key set at this bound plus the signing key.
 */
export const JWKS_RETIRED_MAX = 100;

/** Three base64url parts: the shape of a compact JWS, and of nothing core issues otherwise. */
export const JWS_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

export interface OkpPublicJwk {
  kty: "OKP";
  crv: "Ed25519";
  x: string;
  kid: string;
  alg: "EdDSA";
  use: "sig";
}

export interface EcPublicJwk {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
  kid: string;
  alg: "ES256";
  use: "sig";
}

export interface RsaPublicJwk {
  kty: "RSA";
  n: string;
  e: string;
  kid: string;
  alg: "RS256";
  use: "sig";
}

/** RFC 9964 section 3 (read 2026-12-04): an AKP key has `alg` and `pub`. `priv` is never in a public key. */
export interface AkpPublicJwk {
  kty: "AKP";
  alg: "ML-DSA-44";
  pub: string;
  kid: string;
  use: "sig";
}

export type PublicJwk = OkpPublicJwk | EcPublicJwk | RsaPublicJwk | AkpPublicJwk;

/**
 * The public JWK of each algorithm. An algorithm with no member in `PublicJwk`
 * is a bare `alg` here, so the `switch` of `jwkForImport` does not compile for it.
 */
type JwkOfAlg = {
  [A in JwsAlg]: A extends PublicJwk["alg"] ? Extract<PublicJwk, { alg: A }> : { alg: A };
}[JwsAlg];

/** The JWK dictionary of Web Crypto with the `pub` of an AKP key, which the TypeScript types do not name. */
interface SubtleJwk extends JsonWebKey {
  pub?: string;
}

export interface GeneratedKey {
  publicJwk: PublicJwk;
  /** The private key as PKCS#8. Seal it before it leaves the call. */
  pkcs8: Uint8Array<ArrayBuffer>;
}

export interface DecodedJws {
  header: { alg: string; kid: string; typ: string | null };
  payload: Record<string, unknown>;
  /** The first two parts, as signed. */
  signingInput: string;
  signature: Uint8Array<ArrayBuffer>;
}

const SEAL_INFO = "tempo-auth jwk";
/**
 * The most characters of a token that core and `@authtempo/verify` read. The
 * cap bounds the parse of a stranger's bearer. `signJws` makes no ML-DSA-44
 * token above it (plan 17a, decision D7): such a token has about 3300
 * characters before its payload.
 */
export const TOKEN_MAX = 8192;
const PART_RE = /^[A-Za-z0-9_-]+$/;
/**
 * The private members of a JWK (RFC 7518 sections 6.2.2, 6.3.2, and 6.4, and `priv` of RFC 9964
 * section 3, read 2026-12-04). A public key holds none.
 * One list for core, the CLI check, and the verifier.
 */
export const JWK_PRIVATE_MEMBERS: readonly string[] = [
  "d",
  "p",
  "q",
  "dp",
  "dq",
  "qi",
  "oth",
  "k",
  "priv",
];
const enc = new TextEncoder();

/**
 * The end of a `switch` over the algorithms. The parameter is `never`, so an
 * algorithm with no branch is a compile error there. It never becomes RS256.
 */
function noBranch(value: never): never {
  throw new Error(`authtempo: no branch for the algorithm ${JSON.stringify(value)}`);
}

function keyAlgorithm(alg: JwsAlg): Algorithm | EcKeyImportParams | RsaHashedImportParams {
  switch (alg) {
    case "EdDSA":
      return { name: "Ed25519" };
    case "ES256":
      return { name: "ECDSA", namedCurve: "P-256" };
    case "RS256":
      return { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
    case "ML-DSA-44":
      return { name: "ML-DSA-44" };
    default:
      return noBranch(alg);
  }
}

function signAlgorithm(alg: JwsAlg): Algorithm | EcdsaParams {
  switch (alg) {
    case "EdDSA":
      return { name: "Ed25519" };
    case "ES256":
      return { name: "ECDSA", hash: "SHA-256" };
    case "RS256":
      return { name: "RSASSA-PKCS1-v1_5" };
    case "ML-DSA-44":
      return { name: "ML-DSA-44" };
    default:
      return noBranch(alg);
  }
}

/**
 * True when the Web Crypto of this runtime has `alg` (plan 17a, decision D4).
 * Synchronous, so `createAuth` can ask. Each runtime that core supports has
 * the three classical algorithms. Workers have ML-DSA-44 only with the flag
 * `webcrypto_modern_algorithms`. Without the flag, `SubtleCrypto.supports`
 * does not exist there (measured 2026-12-03).
 */
export function runtimeHasJwsAlg(alg: JwsAlg): boolean {
  switch (alg) {
    case "EdDSA":
    case "ES256":
    case "RS256":
      return true;
    case "ML-DSA-44": {
      // The TypeScript types do not name `supports`.
      const subtle = globalThis.SubtleCrypto as unknown as
        | { supports?: (operation: string, algorithm: Algorithm) => boolean }
        | undefined;
      return (
        typeof subtle?.supports === "function" &&
        subtle.supports("generateKey", { name: alg }) === true &&
        subtle.supports("importKey", { name: alg }) === true &&
        subtle.supports("sign", { name: alg }) === true &&
        subtle.supports("verify", { name: alg }) === true
      );
    }
    default:
      return noBranch(alg);
  }
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * The public JWK of an exported key. It copies the public members only, so no private member leaves.
 * workerd answers each member name of the JWK dictionary from `exportKey` (seen 2026-12-03).
 */
function publicJwkOf(jwk: SubtleJwk, alg: JwsAlg, kid: string): PublicJwk {
  switch (alg) {
    case "EdDSA":
      if (typeof jwk.x !== "string") throw new Error("authtempo: the public key has no x");
      return { kty: "OKP", crv: "Ed25519", x: jwk.x, kid, alg, use: "sig" };
    case "ES256":
      if (typeof jwk.x !== "string" || typeof jwk.y !== "string")
        throw new Error("authtempo: the public key has no x or y");
      return { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, kid, alg, use: "sig" };
    case "RS256":
      if (typeof jwk.n !== "string" || typeof jwk.e !== "string")
        throw new Error("authtempo: the public key has no n or e");
      return { kty: "RSA", n: jwk.n, e: jwk.e, kid, alg, use: "sig" };
    case "ML-DSA-44":
      if (typeof jwk.pub !== "string") throw new Error("authtempo: the public key has no pub");
      return { kty: "AKP", alg, pub: jwk.pub, kid, use: "sig" };
    default:
      return noBranch(alg);
  }
}

/** The bit length of a big-endian unsigned integer with no leading zero byte. */
function bitLength(bytes: Uint8Array): number {
  const first = bytes[0] ?? 0;
  return (bytes.length - 1) * 8 + (32 - Math.clz32(first));
}

/**
 * True for the public members of an RSA key, the one rule for the keys of
 * core and of a client. RFC 7518 section 2: `n` and `e` use the fewest
 * octets, so a leading zero byte is refused. Section 3.3: `n` holds 2048
 * bits or more, counted as bits, not bytes. `e` is odd and at least 65537.
 * An `e` of 1 or 3 is weak: with 1, anyone can make a signature.
 */
export function rsaPublicOk(n: unknown, e: unknown): boolean {
  // A length of 1 mod 4 passes the alphabet, but no base64 text has it, and the decode throws.
  const b64 = (v: unknown): v is string =>
    typeof v === "string" && PART_RE.test(v) && v.length % 4 !== 1;
  if (!b64(n) || !b64(e)) return false;
  const modulus = fromBase64Url(n);
  const exponent = fromBase64Url(e);
  if (modulus[0] === 0 || exponent[0] === 0) return false;
  if (bitLength(modulus) < RSA_MODULUS_BITS) return false;
  if (((exponent[exponent.length - 1] ?? 0) & 1) === 0) return false;
  // 65537 is 0x010001: three bytes. A longer e with no leading zero is larger.
  if (exponent.length > 3) return true;
  return exponent.reduce((v, b) => v * 256 + b, 0) >= 65_537;
}

/**
 * True for a public signing key of one of the four algs. It has a string
 * `kid`, `use` `sig`, and the members of its `kty` with its `alg`. It holds no
 * private member. An RSA key passes `rsaPublicOk`. The `pub` of an AKP key
 * has the length of its `alg` and the one base64url text of its bytes.
 * A JWK type is a compile-time type only, so a key from outside core comes through here.
 */
export function isPublicJwk(value: unknown): value is PublicJwk {
  if (!isObject(value)) return false;
  if (typeof value.kid !== "string" || value.use !== "sig") return false;
  if (JWK_PRIVATE_MEMBERS.some((m) => m in value)) return false;
  // A length of 1 mod 4 passes the alphabet, but no base64 text has it, and the decode throws.
  const b64 = (v: unknown): v is string =>
    typeof v === "string" && PART_RE.test(v) && v.length % 4 !== 1;
  if (value.kty === "OKP") return value.crv === "Ed25519" && value.alg === "EdDSA" && b64(value.x);
  if (value.kty === "EC")
    return value.crv === "P-256" && value.alg === "ES256" && b64(value.x) && b64(value.y);
  if (value.kty === "RSA") return value.alg === "RS256" && rsaPublicOk(value.n, value.e);
  if (value.kty === "AKP") {
    if (value.alg !== "ML-DSA-44" || !b64(value.pub)) return false;
    const pub = fromBase64Url(value.pub);
    // The decode ignores the 4 unused bits of the last character, so one key has 16 texts. One passes.
    return pub.length === ML_DSA_44_PUBLIC_BYTES && toBase64Url(pub) === value.pub;
  }
  return false;
}

/** A new key pair. The public half as a JWK with `kid`, `alg`, and `use`; the private half as PKCS#8. */
export async function generateSigningKey(alg: JwsAlg, kid: string): Promise<GeneratedKey> {
  const params: Algorithm | EcKeyGenParams | RsaHashedKeyGenParams =
    alg === "RS256"
      ? {
          name: "RSASSA-PKCS1-v1_5",
          modulusLength: RSA_MODULUS_BITS,
          publicExponent: new Uint8Array([1, 0, 1]),
          hash: "SHA-256",
        }
      : keyAlgorithm(alg);
  const pair = (await crypto.subtle.generateKey(params, true, ["sign", "verify"])) as CryptoKeyPair;
  const jwk = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey;
  const pkcs8 = new Uint8Array(
    (await crypto.subtle.exportKey("pkcs8", pair.privateKey)) as ArrayBuffer,
  );
  if (alg === "ML-DSA-44" && pkcs8.length !== ML_DSA_44_PKCS8_BYTES)
    throw new Error(
      `authtempo: the ML-DSA-44 private key has ${pkcs8.length} bytes of PKCS#8, not ${ML_DSA_44_PKCS8_BYTES}`,
    );
  return { publicJwk: publicJwkOf(jwk, alg, kid), pkcs8 };
}

/** The PKCS#8 bytes sealed under the app secret, bound to the `kid`: a value copied to another row does not open. */
export function sealPrivateKey(secret: string, kid: string, pkcs8: Uint8Array): Promise<string> {
  return seal(secret, SEAL_INFO, pkcs8, kid);
}

/** The PKCS#8 bytes, or null: another secret, another kid, or a changed byte. The engine reseals them (plan 12b). */
export function openPrivateKeyBytes(
  secret: string,
  kid: string,
  sealed: string,
): Promise<Uint8Array<ArrayBuffer> | null> {
  return openSealed(secret, SEAL_INFO, sealed, kid);
}

/**
 * A signing key of `alg` from PKCS#8 bytes, or null when the bytes are another alg.
 * Bytes of another length than `ML_DSA_44_PKCS8_BYTES` are no ML-DSA-44 key (plan 17a, decision D3).
 */
export async function importPrivateKey(
  pkcs8: Uint8Array<ArrayBuffer>,
  alg: JwsAlg,
): Promise<CryptoKey | null> {
  if (alg === "ML-DSA-44" && pkcs8.length !== ML_DSA_44_PKCS8_BYTES) return null;
  try {
    return await crypto.subtle.importKey("pkcs8", pkcs8, keyAlgorithm(alg), false, ["sign"]);
  } catch {
    return null;
  }
}

/** The private key for one signature, or null: another secret, another kid, another alg, or a changed byte. */
export async function openPrivateKey(
  secret: string,
  kid: string,
  sealed: string,
  alg: JwsAlg,
): Promise<CryptoKey | null> {
  const pkcs8 = await openPrivateKeyBytes(secret, kid, sealed);
  return pkcs8 ? importPrivateKey(pkcs8, alg) : null;
}

/**
 * A compact JWS with the header `{ alg, kid, typ }`. The payload goes in as given.
 * It throws for an ML-DSA-44 token above `TOKEN_MAX`: core and `@authtempo/verify`
 * refuse such a token. The other algs have no cap here, as before plan 17a. An
 * app can have a verifier of another supplier that takes a longer token.
 */
export async function signJws(input: {
  alg: JwsAlg;
  kid: string;
  typ: string;
  key: CryptoKey;
  payload: Record<string, unknown>;
}): Promise<string> {
  const head = toBase64Url(
    enc.encode(JSON.stringify({ alg: input.alg, kid: input.kid, typ: input.typ })),
  );
  const body = toBase64Url(enc.encode(JSON.stringify(input.payload)));
  const signingInput = `${head}.${body}`;
  const sig = await crypto.subtle.sign(
    signAlgorithm(input.alg),
    input.key,
    enc.encode(signingInput),
  );
  const token = `${signingInput}.${toBase64Url(new Uint8Array(sig))}`;
  if (input.alg === "ML-DSA-44" && token.length > TOKEN_MAX)
    throw new Error(
      `authtempo: the token has ${token.length} characters, and the cap is ${TOKEN_MAX}`,
    );
  return token;
}

/** The parts of a compact JWS before any header rule: two JSON objects, the signing input, and the signature. */
export interface ParsedJws {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  signingInput: string;
  signature: Uint8Array<ArrayBuffer>;
}

/**
 * The parse of a compact JWS that `decodeJws` and the foreign decode share,
 * or null. The header must hold a string `alg` and no `crit`: core
 * understands no critical header parameter (RFC 7515 section 4.1.11).
 */
export function parseJws(token: string): ParsedJws | null {
  if (token.length > TOKEN_MAX) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [h = "", p = "", s = ""] = parts;
  if (!PART_RE.test(h) || !PART_RE.test(p) || !PART_RE.test(s)) return null;
  try {
    const dec = new TextDecoder("utf-8", { fatal: true });
    const header: unknown = JSON.parse(dec.decode(fromBase64Url(h)));
    const payload: unknown = JSON.parse(dec.decode(fromBase64Url(p)));
    if (!isObject(header) || !isObject(payload)) return null;
    if (typeof header.alg !== "string" || header.crit !== undefined) return null;
    return {
      header,
      payload,
      signingInput: `${h}.${p}`,
      signature: fromBase64Url(s) as Uint8Array<ArrayBuffer>,
    };
  } catch {
    return null;
  }
}

/**
 * The parts of a compact JWS that core signed, or null. The header must
 * hold a string `kid` too: every token of core names its key. Nothing is
 * verified here.
 */
export function decodeJws(token: string): DecodedJws | null {
  const parsed = parseJws(token);
  if (!parsed) return null;
  const { header } = parsed;
  if (typeof header.alg !== "string" || typeof header.kid !== "string") return null;
  return {
    header: {
      alg: header.alg,
      kid: header.kid,
      typ: typeof header.typ === "string" ? header.typ : null,
    },
    payload: parsed.payload,
    signingInput: parsed.signingInput,
    signature: parsed.signature,
  };
}

/** The members that the import needs, and no other: a `key_ops` of the JWK must not steer the import. */
function jwkForImport(jwk: JwkOfAlg): SubtleJwk {
  switch (jwk.alg) {
    case "EdDSA":
      return { kty: jwk.kty, crv: jwk.crv, x: jwk.x };
    case "ES256":
      return { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y };
    case "RS256":
      return { kty: jwk.kty, n: jwk.n, e: jwk.e };
    case "ML-DSA-44":
      // RFC 9964 section 3 (read 2026-12-04): an AKP key always names its `alg`.
      return { kty: jwk.kty, alg: jwk.alg, pub: jwk.pub };
    default:
      return noBranch(jwk);
  }
}

/**
 * True when the header names this key's alg and kid and the signature verifies under it.
 * An ML-DSA-44 signature of a wrong length is refused before any Web Crypto call.
 */
export async function verifyJws(decoded: DecodedJws, jwk: PublicJwk): Promise<boolean> {
  if (decoded.header.alg !== jwk.alg || decoded.header.kid !== jwk.kid) return false;
  if (jwk.alg === "ML-DSA-44" && decoded.signature.length !== ML_DSA_44_SIGNATURE_BYTES)
    return false;
  try {
    const key = await crypto.subtle.importKey(
      "jwk",
      jwkForImport(jwk),
      keyAlgorithm(jwk.alg),
      false,
      ["verify"],
    );
    return await crypto.subtle.verify(
      signAlgorithm(jwk.alg),
      key,
      decoded.signature,
      enc.encode(decoded.signingInput),
    );
  } catch {
    return false;
  }
}

/**
 * The `at_hash` of an ID token (OIDC Core 1.0 section 3.1.3.6, read
 * 2026-10-13): the left half of the hash of the ASCII access token, as
 * base64url. SHA-256 for ES256. SHA-512 for EdDSA, the hash inside Ed25519:
 * the section names RS256 only, so this choice is unverified (plan 9g).
 * RS256: the section names it; SHA-256 is normative. ML-DSA-44 names no hash
 * and signs no ID token (plan 17a, decision D2), so the type refuses it.
 */
export async function tokenHashClaim(
  alg: Exclude<JwsAlg, "ML-DSA-44">,
  token: string,
): Promise<string> {
  const digest = new Uint8Array(
    await crypto.subtle.digest(alg === "EdDSA" ? "SHA-512" : "SHA-256", enc.encode(token)),
  );
  return toBase64Url(digest.slice(0, digest.length / 2));
}
