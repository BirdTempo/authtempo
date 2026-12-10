---
"@authtempo/client": minor
---

`client.oauth.approvalPasskey({ id })` gets the passkey proof of an allow for a decide screen of your own, while the server has `agents.approval.presence` `"passkey"`. It posts to `POST /oauth/approve/passkey/options`, runs the passkey prompt, and answers `{ passkey }`, an `AuthenticationResponseJSON`. It decides nothing. Send the `passkey` object to your server, and pass it as `proof: { passkey }`, with the `ip` of the request, to `auth.api.oauth.decideApproval`.

The call works from the origin of the app only when that origin is a `trustedOrigins` entry and a `passkey.origins` entry. The options route takes the `Origin` of `baseURL` or of a `trustedOrigins` entry, and core checks the assertion against `passkey.origins`. With the origin only in `trustedOrigins`, the prompt runs, and each allow answers `approval_presence_failed`.

The call answers `not_found` for an unknown id, an id of another person, a decided id, and while the mode is not `"passkey"`. It answers `approval_presence_unavailable` when the person has no passkey that `passkey.algorithms` admits, and `cancelled` when the person closes the prompt. The route can also answer `origin_not_trusted`, `unauthorized`, `rate_limited`, `impersonation_session`, and `anonymous_refused`. `ClientOperation` has the new member `oauth.approvalPasskey`.

Breaking: `ClientCode` has three new members: `approval_presence_required`, `approval_presence_failed`, and `approval_presence_unavailable`. An app table of the type `Record<ClientCode, string>` adds a text for each.

`errorText` has a text for each of the three new codes.
