---
"@authtempo/client": minor
---

`client.oauth.approvalPasskey({ id })` gets the passkey proof of an allow for a decide screen of your own, while the server has `agents.approval.presence` `"passkey"`. It posts to `POST /oauth/approve/passkey/options`, runs the passkey prompt, and answers `{ passkey }`, an `AuthenticationResponseJSON`. It decides nothing. Send `passkey` to your server, and pass it as `proof: { passkey }`, with the `ip` of the request, to `auth.api.oauth.decideApproval`. The call works from the origin of the app when that origin is a `trustedOrigins` entry. It answers `not_found` for an unknown id, an id of another person, a decided id, and while the mode is not `"passkey"`. It answers `approval_presence_unavailable` when the person has no passkey, and `cancelled` when the person closes the prompt.

`errorText` has a text for each of the three new codes of core: `approval_presence_required`, `approval_presence_failed`, and `approval_presence_unavailable`. `ClientCode` takes them too.
