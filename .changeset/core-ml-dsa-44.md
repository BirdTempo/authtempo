---
"@authtempo/core": minor
---

`jwtMint.alg` takes `"ML-DSA-44"`, the post-quantum signature of FIPS 204 and RFC 9964. The default stays `EdDSA`. It needs Node 24.7 or newer, or the Workers flag `webcrypto_modern_algorithms`. `createAuth` throws a `ConfigError` for `ML-DSA-44` on another runtime, and for `ML-DSA-44` with `oauth`. Core makes no ML-DSA-44 token above 8192 characters: the mint throws. The other algorithms mint as before.

Update each verifier before you set it. A verifier of 0.4.0 or older drops the new key and refuses each new token. The key rotation guide gives the steps.

Breaking: the type `JwsAlg` and the list `JWS_ALGS` gain `"ML-DSA-44"`. Add it to each `Record<JwsAlg, ...>` and to each `switch` over the type. Check each place that reads the list.

Breaking: the type `PublicJwk` gains `AkpPublicJwk`, with `kty` `AKP`. Code that takes each key other than OKP and EC as RSA is now wrong. Test for `kty` `RSA` there, and add a branch for `AKP`.

Breaking: `JWK_PRIVATE_MEMBERS` gains `priv`, so `isPublicJwk` refuses a key with a `priv` member. Remove `priv` from each key that you give it.

Breaking: core refuses an OAuth client key and a DPoP proof key with a `priv` member. Remove `priv` from the key set of each client and from the `jwk` of each proof.

`@authtempo/core/credentials` exports `AkpPublicJwk`, `runtimeHasJwsAlg`, `TOKEN_MAX`, `SIGNING_KEY_SET_MAX_BYTES`, `ML_DSA_44_PUBLIC_BYTES`, `ML_DSA_44_SIGNATURE_BYTES`, and `ML_DSA_44_PKCS8_BYTES`.
