/**
 * The COSE algorithm ids that `passkey.algorithms` may name (plan 16a). The
 * map holds each id that the installed @simplewebauthn/server can offer by
 * default. Read on 2026-12-03 in 14.0.3:
 * `esm/registration/generateRegistrationOptions.js:22-27`
 * (`getDefaultSupportedAlgorithmIDs`) answers ML-DSA-44, EdDSA, ES256, and
 * RS256 when the runtime supports PQC, else EdDSA, ES256, and RS256.
 * `esm/helpers/cose.js:82-99` (`COSEALG`) gives the ids. A test reads both
 * default answers, so a library change that adds an id fails it.
 */
export const COSE_ALGORITHMS = { EdDSA: -8, ES256: -7, RS256: -257, ML_DSA_44: -48 } as const;

/** The ids of `COSE_ALGORITHMS`, in its order. */
export const KNOWN_COSE_ALGORITHMS: ReadonlySet<number> = new Set(Object.values(COSE_ALGORITHMS));
