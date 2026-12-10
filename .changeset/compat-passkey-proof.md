---
"@authtempo/compat-better-auth": minor
---

`BETTER_AUTH_CODES` maps the two new passkey proof codes of core: `passkey_proof_required` to `PASSKEY_PROOF_REQUIRED`, and `passkey_proof_failed` to `PASSKEY_PROOF_FAILED`. Each keeps the HTTP status of core, 403. `passkey.addPasskey` and `passkey.deletePasskey` of the compat client call the client of authtempo, so they run the passkey proof by themselves.
