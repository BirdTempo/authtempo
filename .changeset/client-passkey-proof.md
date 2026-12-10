---
"@authtempo/client": minor
---

`passkey.register` and `passkeys.delete` run the passkey proof by themselves. The server needs the proof while it has `agents.approval.presence` `"passkey"` and the account has a passkey. On the answer `passkey_proof_required`, the call gets the options of `POST /reauth/passkey/options`, shows one passkey prompt, and sends the request again with the field `passkey`.

The call retries one time only. A second `passkey_proof_required`, or `passkey_proof_failed`, is the answer. A closed prompt answers `cancelled`, and `passkey.abort()` ends the proof prompt. A PRF output or a large blob of the proof stays in the browser.

A registration with a proof shows two prompts: the proof, then the new passkey. Under `withFresh` with `reauth.passkey`, a person can see three. The verify of a registration can answer `passkey_proof_required` when the registration started before the account had a passkey. The client does not retry it: call `passkey.register` again from the start.

`errorText` has a text for each of the two new codes.
