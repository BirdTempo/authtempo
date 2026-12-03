---
"@authtempo/verify": minor
---

The verifier checks ML-DSA-44 tokens. It needs ML-DSA-44 in the Web Crypto of the runtime: Node 24.7 or newer, or the Workers flag `webcrypto_modern_algorithms`. Without it, such a token answers null, and tokens of the other algorithms still verify. `INTROSPECT_MAX_BYTES` stays 65,536.

Breaking: `KEY_SET_MAX_BYTES` is 262,144. It was 65,536. A verifier now reads up to four times more bytes from the host of the key set. A set of 101 ML-DSA-44 keys has 185,648 bytes.
