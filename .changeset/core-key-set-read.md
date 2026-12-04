---
"@authtempo/core": patch
---

A read of the key set never retires a signing key. This is true for `GET /jwks` and for `api.jwt.jwks()`. After a change of `jwtMint.alg`, the next signature retires the old key and makes the new one. Until then, the key set lists the old key first. A read with no signing key still makes the first key.

When a newer core signs with an algorithm that this core does not know, a read lists the retired keys only.
