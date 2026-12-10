---
"@authtempo/core": minor
---

Two passkey rules apply while `agents.approval.presence` is `"passkey"`. Without them, a holder of the session cookie alone could add a passkey of its own, and that passkey would then confirm each allow. In the other modes, neither rule applies.

The new key `agents.approval.passkeyAgeMinutes` sets the age that a passkey needs before it can confirm an allow. It is an integer from 0 to 10080, 1440 by default, and 0 turns the rule off. With another `presence`, `createAuth` throws. The age counts from the time that core stored the passkey. So an imported passkey counts from the import, and an imported user cannot confirm an allow for that time after an import.

Core checks the age at the proof, on the passkey that made the assertion. A younger passkey answers `approval_presence_failed`, the challenge is spent, and no counter moves. `POST /oauth/approve/passkey/options` lists only passkeys that are old enough, and answers 409 `approval_presence_unavailable` when none is. For a person whose passkeys are all too new, the approve page shows no Allow button and no script. It gives the time at which the first passkey can confirm an allow. It also tells a person who did not add a passkey to deny and to contact the support of the app.

While the account has a passkey that `passkey.algorithms` admits, of any age, `POST /passkey/register/options` and `POST /passkeys/delete` need a passkey proof. The proof is one assertion over the options of `POST /reauth/passkey/options`, in the new optional body field `passkey`. Core reads the user-present and user-verified flags of the proof itself. With no proof, the route answers 403 `passkey_proof_required`, counts no limit, and spends no challenge. A failed proof answers 403 `passkey_proof_failed`. The proof counts on `passkey-verify:ip`, and past the limit the route answers `passkey_proof_failed` and spends no challenge.

The fresh rule of the two routes stays. The checks run in this order: the session, the fresh rule, the body, the proof, and then the change. The proof does not make the session fresh, and `POST /reauth` does not change. A user with no admitted passkey adds the first passkey with the fresh rule alone, and the age rule then holds that passkey.

`POST /passkey/register/verify` answers 403 `passkey_proof_required` when the registration started with no proof and the account has an admitted passkey now. Start the registration again with a proof.

In mode `"passkey"`, `POST /passkey/register/options` and `POST /passkeys/delete` read the passkeys of the user one more time. The verify of a registration with no proof does too. A proof adds the limiter count, the spend of its challenge, the read of its passkey, and the counter update. The limits page gives the D1 counts.

`auth.api.passkeyRegistrationOptions`, `auth.api.verifyPasskeyRegistration`, and `auth.api.deletePasskey` apply no fresh rule and no passkey proof. They are the support path for a person who lost each authenticator, or whose account holds a passkey that they did not add. Check the person by your own means first. Then register a new passkey for the person with the two in-process registration calls. The route `POST /passkey/register/verify` refuses that registration with `passkey_proof_required`. Then delete each lost passkey with `auth.api.deletePasskey({ user, id })`, and `auth.api.listPasskeys({ user })` gives the ids. A delete before the new registration can answer `last_credential` for the last way in. It can also answer 409 `second_factor_last_method` while the passkey method of the second factor is on.

Warning: do not call these three functions for a browser request with only a session check. Such an endpoint goes around the passkey proof, and a holder of the cookie can then add a passkey that confirms allows. No in-process call applies the passkey proof. An app that changes passkeys from its own server code sends the person through the two routes. Or it applies a check that is as strong.

Core sends the notice `passkey_added` through the mail port `mail`, while `account.notices` is not `false` and the user has an address. With `presence: "passkey"`, keep the notices on, so that a person learns of a passkey that they did not add.

Three limits stay. An account with no passkey stays open to a holder of the cookie. Inside `session.freshMinutes` it can add the first passkey, and after `passkeyAgeMinutes` that passkey confirms allows. Keep the notices on, show the passkeys of the account to the person, and set a shorter `session.freshMinutes`. Also, a person who lost each authenticator cannot add or delete a passkey alone, so your support uses the steps above. Last, an agent with script in the page of the person can put a challenge of `POST /reauth/passkey/options` behind any passkey prompt. It can use that one touch as the passkey proof and add a passkey of its own, which confirms allows after `passkeyAgeMinutes`. The notice `passkey_added` goes, so do not give an agent a browser with the session of the person.

These changes reach each config, also one with another `presence`:

- The body of `POST /passkeys/delete` reads the field `passkey`. A value that is not of the form of a passkey credential JSON answers 400 `invalid_body`. Before, core dropped the field. Outside the rule, core ignores a field of the right form.
- `POST /passkey/register/options` takes the field `passkey`, and ignores it outside the rule.
- The OpenAPI document lists the optional body field `passkey` of the two routes, and the new codes of the three routes. `ROUTES` of `@authtempo/core/routes` lists the two new codes on the two routes, and `passkey_proof_required` on `POST /passkey/register/verify`.
