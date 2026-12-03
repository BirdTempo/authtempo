---
"@authtempo/cli": minor
---

The `jwks` check of `authtempo check` accepts ML-DSA-44 keys. It reads a key set of up to 262,144 bytes. Each other read keeps its limit of 65,536 bytes. The text of `jwks_bad_key` names ML-DSA-44.

Breaking: the `jwks` check now fails with `jwks_private_part` for a key that holds a `priv` member. Remove the private member from the key set, and rotate the key.
