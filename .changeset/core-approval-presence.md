---
"@authtempo/core": minor
---

An allow of an agent action can need a proof that the person is present. The new key `agents.approval.presence` takes `"none"`, `"fresh"`, or `"passkey"`. The default `"none"` asks for no proof, as in 0.7.0. A deny needs no proof in each mode.

Breaking: `ErrorCode` has three new members: `approval_presence_required` (403), `approval_presence_failed` (403), and `approval_presence_unavailable` (409). An app table of the type `Record<ErrorCode, string>` adds a text for each.

Breaking: the `status` of an `html` answer of `AnswerKind` (`@authtempo/core/openapi`) can now be 403 too. An exhaustive `switch` over it fails its type check. Add a case for 403.

With `"fresh"`, an allow needs a session whose `freshAt` is less than `agents.approval.presenceMinutes` before now. The key is an integer from 1 to 60, 5 by default. It is not `session.freshMinutes`, and it is refused with another mode. A `freshAt` more than 60 seconds after now is refused. So two servers of one app whose clocks differ by more than 60 seconds can refuse an allow for a time. The approve page of core has no re-authentication of its own. The person signs in again, or uses the re-authentication of the app, and then loads the page again.

With `"passkey"`, an allow needs one passkey assertion with user presence and user verification. Its challenge is for this approval and this user, has one use, and lives 5 minutes. The mode needs `passkey`, else `createAuth` throws. The approve page runs the passkey prompt on the origin of `baseURL`, and core checks the assertion against `passkey.origins`. So `passkey.origins` must hold the origin of each `baseURL` entry. Else `createAuth` throws: `agents.approval.presence "passkey" needs the origin of baseURL in passkey.origins: <origin>`. Core reads the user-present and user-verified flags of the assertion itself, also with a replaced WebAuthn seam. A replaced seam that does not check the signature makes each passkey ceremony unsafe, not only this one.

The new route `POST /oauth/approve/passkey/options` gives the options of the assertion. Core mounts it only in mode `"passkey"`. It takes the `Origin` of `baseURL` or of a `trustedOrigins` entry, and refuses a request with no `Origin`. It counts on `oauth-authorize:ip`, and on `passkey-options:ip`, which it shares with the passkey sign-in and re-authentication options. An unknown id, an id of another user, and an approval that is not open get the same 404. A user with no passkey that `passkey.algorithms` admits gets 409 `approval_presence_unavailable`, and the approve page then shows no Allow button. `ROUTES` and `RouteKey` of `@authtempo/core/routes` hold the new route in each config.

In mode `"passkey"`, the GET of the approve page makes one more storage read, the passkeys of the user. For a user with such a passkey, the page has one script under a nonce, with the policy `script-src 'nonce-…'` and `connect-src 'self'`. Each other page and state of the approve page has no script. With scripts off, no allow leaves the page.

For an allow in mode `"passkey"`, `POST /oauth/approve` reads the new form field `passkey`, the JSON text of the assertion. An empty field is an absent field. A field above 16384 bytes, or text that `JSON.parse` refuses, answers 400 `invalid_request`. A deny does not read, measure, or parse the field `passkey`, in each mode. The form reader still refuses a bad form for each decision, with 400 `invalid_request`. A bad form has a field two times, or a NUL or a lone surrogate in a field. The route gives the client IP of the request as `ip`. An allow with a missing or bad proof answers the page step `prove` with status 403, and the approval stays `pending`.

`auth.api.oauth.decideApproval` enforces the same rule. `DecideApprovalInput` gains the optional fields `proof`, of the new type `ApprovalProof`, and `ip`. A `proof` of another form answers `invalid_body`, also for a deny. With no valid proof, an allow answers `session_not_fresh` in mode `"fresh"`. In mode `"passkey"`, it answers `approval_presence_required` with no proof, and `approval_presence_failed` with a bad proof. With `ip`, a passkey proof counts on `passkey-verify:ip`, and past the limit an allow answers `approval_presence_failed`. Without `ip`, that limiter does not count. In mode `"fresh"`, core compares the `userId` and the `freshAt` of the session object that the caller gives. It does not read the session row again. So pass the session that your own session check gave for the request.

These changes reach each config, also one in mode `"none"`:

- The event `agents.approval` gains the optional field `presence`, the mode, on `approved` and `denied`. In mode `"none"` too, these changes carry `presence: "none"`. A strict reader of the event schema accepts the new field and its values.
- The enum of `operator.guard_refused.route` has one more value, the new route: 231 values.
- In each mode, the OpenAPI document lists the optional form field `passkey` of `POST /oauth/approve` and a `text/html` 403 page of that route. So the served document of a deployment that sets no key changes too. An app that keeps a copy of the served document updates its copy. The served document lists the new route only in mode `"passkey"`.

No record of the proof stands on the approval row or on a receipt. The new exported type `ApprovalPresence` names the three modes. The schema version stays 22.

With `"fresh"`, an agent that drives the browser inside the window after a sign-in or a re-authentication can press Allow. With `"passkey"`, an authenticator in the same profile with no user verification gate can allow, because the user-verified flag is its own claim.
