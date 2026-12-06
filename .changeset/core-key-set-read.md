---
"@authtempo/core": patch
---

A read of the key set never retires a signing key. This is true for `GET /jwks` and for `api.jwt.jwks()`. After a change of `jwtMint.alg`, the next signature retires the old key and makes the new one. Until then, the key set lists the old key first.

A read makes a key only when the set would be empty: no signing key, and no key retired less than 24 hours ago. So a read in the middle of a change of key no longer makes the signature fail.

The set lists the signing key of a newer core too, also with an algorithm that this core does not know. It never lists a key with a private member.

A signature tries five times to get a signing key, not three. The text of its error now says `after five tries`.
