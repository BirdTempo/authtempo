---
"@authtempo/verify": minor
---

The verifier checks ML-DSA-44 tokens. It needs ML-DSA-44 in the Web Crypto of the runtime: Node 24.7 or newer, or the Workers flag `webcrypto_modern_algorithms`. Without it, such a token answers null, and tokens of the other algorithms still verify. `INTROSPECT_MAX_BYTES` stays 65,536.

The verifier copies the body of an answer or a request into one buffer as it reads, and it keeps no chunk. A body of many small chunks now uses less memory. The limits and the answers do not change.

Breaking: `KEY_SET_MAX_BYTES` is 262,144. It was 65,536. A verifier now reads up to four times more bytes from the host of the key set. A set of 101 ML-DSA-44 keys has 185,648 bytes. If your code holds the number 65,536 for this limit, use the constant.

Breaking: the verifier drops a key of the key set with a `priv` member, so a token of that key answers null. Remove `priv` from the key set.

Breaking: with `dpop`, the verifier refuses a proof whose `jwk` has a `priv` member. Send only the public members in the `jwk`.
