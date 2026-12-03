---
"@authtempo/core": minor
"@authtempo/client": minor
"@authtempo/compat-better-auth": patch
---

Core refuses a passkey whose key algorithm is outside `passkey.algorithms`. The new error code is `passkey_algorithm` (400), and the new event is `passkey.algorithm_refused` with the field `ceremony`. Core gives the list to the seam at the registration options and at the registration verify. After the seam, core reads the algorithm of the new key itself, so a registration and a passkey sign-up outside the list store nothing. Before each signature check, core reads the algorithm of the stored key. So a passkey stored before the list was set cannot sign in, and its counter does not move. A key whose algorithm the seam cannot read is refused too. The re-authentication answers `passkey_failed` for such a passkey, and the second factor answers its own failure. The client has a text for `passkey_algorithm`. The compat package maps it to `PASSKEY_ALGORITHM`; it sets no list, so no compat route answers it. With no list, nothing changes.
