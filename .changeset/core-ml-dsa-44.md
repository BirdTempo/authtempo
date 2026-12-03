---
"@authtempo/core": minor
---

`jwtMint.alg` takes `"ML-DSA-44"`, the post-quantum signature of FIPS 204 and RFC 9964. The default stays `EdDSA`. It needs Node 24.7 or newer, or the Workers flag `webcrypto_modern_algorithms`. `createAuth` throws a `ConfigError` for `ML-DSA-44` on another runtime, and for `ML-DSA-44` with `oauth`. Core makes no ML-DSA-44 token above 8192 characters: the mint throws. The other algorithms mint as before.

Update each verifier before you set it. A verifier of 0.4.0 or older drops the new key and refuses each new token.

Breaking: the types `JwsAlg` and `PublicJwk` gain a member, `"ML-DSA-44"` and `AkpPublicJwk`. A `switch` with no default needs a branch for it.

Breaking: `JWK_PRIVATE_MEMBERS` gains `priv`. `isPublicJwk` now refuses a key that holds a `priv` member.

`@authtempo/core/credentials` exports `AkpPublicJwk`, `runtimeHasJwsAlg`, `TOKEN_MAX`, `SIGNING_KEY_SET_MAX_BYTES`, `ML_DSA_44_PUBLIC_BYTES`, `ML_DSA_44_SIGNATURE_BYTES`, and `ML_DSA_44_PKCS8_BYTES`.
