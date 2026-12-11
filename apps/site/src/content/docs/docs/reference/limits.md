---
title: Limits
description: Every rate limit of core with its key, window, and maximum, and the counts that core keeps in its rows.
type: reference
sources:
  - packages/core/src/http/body-cap.ts
  - packages/core/README.md "Limits in version 1"
  - packages/core/README.md "Limits"
---

**For:** an operator who sizes the limits of a deployment, or a developer who reads a `rate_limited` answer.

**What it does:** this page lists each limit that core asks the limiter for, and each count that core keeps in a row. A full limit answers 429 `rate_limited`.

## Before you start

- Read [Set up a shared limiter](/docs/guides/limiter/). The default limiter counts per isolate, so these numbers hold only with a shared limiter.

## The rate limits

A key ends in the address, the IP, or the user id. A request with no client IP uses `unknown` in place of the IP, unless `limits.noClientIp` refuses it.

Each row gives the default window. [Change a limit](#change-a-limit) tells how a deployment sets another window.

The first two parts of a key are its family, such as `magic-link:email`. A refusal emits the event `limit.hit` with the family and no part of the key. Each family of `LIMIT_FAMILIES` has one row here, and a site check holds the table to the code.

| Key | Window | Maximum | Flow |
| --- | --- | --- | --- |
| `magic-link:ip:<ip>` | 15 minutes | 20 | Magic link request |
| `magic-link:email:<email>` | 15 minutes | 5 | Magic link request |
| `social-start:ip:<ip>` | 15 minutes | 30 | Social start and link start, for every provider |
| `social-link:user:<userId>` | 15 minutes | 10 | Link start of a provider, after the start key |
| `social-callback:ip:<ip>` | 15 minutes | 30 | Callback form post of a provider, such as Apple's, before the read of its form. A post past it reads no byte. `CALLBACK_POST_LIMIT` |
| `passkey-options:ip:<ip>` | 15 minutes | 30 | Passkey sign-in options, re-authentication options, and the options of the passkey proof of an approval (`POST /oauth/approve/passkey/options`). The passkey proof of a passkey change uses the re-authentication options |
| `passkey-verify:ip:<ip>` | 15 minutes | 20 | Passkey sign-in verify, passkey sign-up verify, and the passkey proof of an allow of an approval. The proof counts only when the caller gives an `ip`. The approve page gives the client IP of its request, when the host gives one, and `api.oauth.decideApproval` takes it. Past the limit the allow answers `approval_presence_failed`, spends no challenge, and the approval stays pending. The passkey proof of a passkey change counts here too, at `POST /passkey/register/options` and `POST /passkeys/delete` in mode `"passkey"`. Past the limit the change answers `passkey_proof_failed` and spends no challenge |
| `passkey-sign-up:ip:<ip>` | 1 hour | 10 | Passkey sign-up options, after the name rule and the sign-up rule, before the captcha |
| `passkey-sign-up:all-day:deployment` | 24 hours | `passkey.signUp.dailyCap`, default 1000 | Passkey sign-up options, after the per-IP limit and the captcha. It needs a shared limiter |
| `handoff-start:ip:<ip>` | 15 minutes | 30 | Handoff start |
| `handoff-redeem:ip:<ip>` | 15 minutes | 20 | Handoff redeem |
| `password-sign-up:ip:<ip>` | 1 hour | 10 | Password sign-up |
| `password-sign-up:email:<email>` | 1 hour | 5 | Password sign-up |
| `password:ip:<ip>` | 15 minutes | 20 | Password sign-in |
| `password:email:<email>` | 15 minutes | 10 | Password sign-in |
| `password:user:<userId>` | 15 minutes | 10 | Password check of a user with no address, in place of the address key |
| `password-resend:ip:<ip>` | 15 minutes | 20 | Verify mail resend |
| `password-resend:email:<email>` | 15 minutes | 3 | Verify mail resend |
| `password-verify-code:ip:<ip>` | 15 minutes | 30 | Sign-up code verify, before the per-address limit |
| `password-verify-code:email:<email>` | 15 minutes | 10 | Sign-up code verify. With `maxAttempts` wrong tries per code (5 by default), it bounds the guesses on one address |
| `password-verify-code:email-day:<email>` | 24 hours | 10 | Sign-up code mails, at the sign-up and each resend, before any read. With `maxAttempts` tries per code, one address gets at most 10 times `maxAttempts` guesses a day |
| `password-reset:ip:<ip>` | 15 minutes | 20 | Reset request |
| `password-reset:email:<email>` | 15 minutes | 5 | Reset request |
| `password-reset-post:ip:<ip>` | 15 minutes | 20 | Reset form post |
| `password-change:user:<userId>` | 15 minutes | 10 | Password change |
| `otp:ip:<ip>` | 15 minutes | 20 | Email code request, both purposes |
| `otp:email:<email>` | 15 minutes | 3 | Email code request, both purposes, and the re-authentication code |
| `otp:email-day:<email>` | 24 hours | 20 | Email code request, both purposes, and the re-authentication code |
| `otp-verify:ip:<ip>` | 15 minutes | 30 | Email code verify, reset, re-authentication code, and change-of-address code |
| `otp-verify:email:<email>` | 15 minutes | 10 | Email code verify, reset, re-authentication code, and change-of-address code |
| `phone-otp:ip:<ip>` | 15 minutes | 10 | Phone code request and phone add, before the read of the number |
| `phone-otp:phone:<phone>` | 15 minutes | 3 | Phone code request, after the form and region checks |
| `phone-otp:phone-day:<phone>` | 24 hours | 10 | Phone code request, after the form and region checks |
| `phone-otp:all-day:deployment` | 24 hours | `phone.dailyCap`, default 1000 | Every SMS of the deployment, each code and each note to a taken number, before the row and the send. It needs a shared limiter. For a phone code request, it counts after the answer |
| `phone-verify:ip:<ip>` | 15 minutes | 30 | Every phone code check |
| `phone-verify:phone:<phone>` | 15 minutes | 10 | Phone sign-in code check |
| `phone-add:user:<userId>` | 15 minutes | 3 | Phone add, after the fresh rule and before the request limits. The note to a taken number counts too |
| `phone-add:phone:<phone>` | 24 hours | 10 | Phone add, over every user, after the form and region checks. The note to a taken number counts too |
| `anonymous:ip:<ip>` | 1 hour | 10 | Anonymous sign-in that makes a user, before the captcha. A live anonymous session answers itself and counts nothing |
| `anonymous:all-day:deployment` | 24 hours | `anonymous.dailyCap`, default 1000 | Anonymous sign-in that makes a user, after the per-IP limit and the captcha. It needs a shared limiter |
| `anonymous-delete:user:<userId>` | 1 hour | 5 | Anonymous delete, after the check that the user is anonymous |
| `totp-code:user:<userId>` | 15 minutes | 10 | Every second factor code check: a TOTP code, a backup code, or an email code |
| `totp-code:user-day:<userId>` | 24 hours | 30 | Every second factor code check |
| `totp-setup:user:<userId>` | 15 minutes | 5 | The proof of the TOTP setup, and the password check of each method enable and of the method disable, on one budget |
| `totp-verify:ip:<ip>` | 15 minutes | 30 | Second factor challenge |
| `second-factor-passkey:ip:<ip>` | 15 minutes | 30 | The passkey options of a second factor challenge |
| `second-factor-email:user:<userId>` | 15 minutes | 5 | Second factor email code send |
| `totp:email-day:<email>` | 24 hours | 20 | Second factor email code send |
| `invite:user:<userId>` | 15 minutes | 20 | Invite, per inviting user |
| `invite:email:<email>` | 1 hour | 5 | Invite, per invited address |
| `invitation-accept:ip:<ip>` | 15 minutes | 20 | Invitation accept |
| `slug-check:user:<userId>` | 1 minute | 60 | Organization slug check, create, and rename to a new slug, on one budget, before the slug read |
| `token-create:user:<userId>` | 1 hour | 20 | API token create, and organization token create: one key for both |
| `token-use:tk:<tokenId>` | The token's `rateLimitSeconds` | The token's `rateLimitMax` | Each call of one API token with a window, after the hash lookup and before the quota spend. The app sets the window in process, or `tokens.defaultRateLimit` fills it. A change of the window starts a new count |
| `token-use:to:<tokenId>` | The token's `rateLimitSeconds` | The token's `rateLimitMax` | Each call of one organization token with a window, by the rule of `token-use:tk:<tokenId>` |
| `reauth:user:<userId>` | 15 minutes | 10 | Re-authentication, right or wrong |
| `reauth-mail:user:<userId>` | 15 minutes | 3 | Re-authentication code mail, before the address keys of every mailed code |
| `session-revoke:user:<userId>` | 15 minutes | 30 | Session revoke, revoke-others, and revoke-all together |
| `user-update:user:<userId>` | 15 minutes | 30 | Profile update |
| `passkey-rename:user:<userId>` | 15 minutes | 30 | Passkey rename, also for an unknown id. A refused name counts no try |
| `email-change:user:<userId>` | 1 hour | 5 | Change of address request |
| `email-change:email:<email>` | 15 minutes | 3 | Change of address request, per new address |
| `email-change-confirm:ip:<ip>` | 15 minutes | 20 | Change of address link confirm |
| `unlink:user:<userId>` | 15 minutes | 10 | Unlink of a provider, also for an unknown id |
| `user-delete:user:<userId>` | 1 hour | 5 | Account delete and the request of its mailed link, also when it answers `sole_owner`. A stale session counts no try |
| `user-delete-confirm:ip:<ip>` | 15 minutes | 20 | Account delete link confirm. A malformed token counts no try |
| `token-live:session:<sessionId>` | 1 minute | 120 | The live check of a session JWT |
| `operator:ip:<ip>` | 1 hour | 5 | Operator key rotation, right or wrong secret |
| `operator-secrets:ip:<ip>` | 1 hour | 120 | Operator secret status, secret rewrap, info, and the outbound host list, one count for the four, right or wrong secret. A rewrap of 100 000 rows at 1000 rows per call needs 100 calls. One `authtempo check --outbound` makes at most 16 calls |
| `operator-users:ip:<ip>` | 1 hour | 600 | Every secret call to the user, session, and audit routes, right or wrong secret. `OPERATOR_USERS_PER_IP` |
| `operator-users:secret:<name>` | 1 hour | 600 | Every call of one operator secret to the user, session, and audit routes, after the secret matches, from any IP. `OPERATOR_USERS_PER_SECRET` |
| `operator:user:<userId>` | 1 hour | 600 | Every call of a platform operator, after the operator user guard passes. A `/sso/register` of the compatibility package counts three times, one per core write |
| `operator-impersonate:user:<userId>` | 1 hour | 20 | Impersonation starts of one platform operator |
| `operator-delete:actor:<kind>:<id>` | 1 hour | 100 | Every call of one actor to the operator delete route, before the body and the scope check. The subject is `secret:<name>` or `user:<userId>`. A delete cannot be undone, so the count bounds what a leaked credential destroys. `OPERATOR_DELETE_PER_ACTOR` |
| `operator-create:actor:<kind>:<id>` | 1 hour | 200 | Every call of one actor to the operator create route, before the body and the scope check. The subject is `secret:<name>` or `user:<userId>`. Each create can mail the person once, so a leaked credential must not become a mail cannon. `OPERATOR_CREATE_PER_ACTOR` |
| `user-invite-confirm:ip:<ip>` | 15 minutes | 20 | The confirm POST of an invitation link, before the token check, so a malformed token counts too. `INVITE_CONFIRM_PER_IP` |
| `oauth-register:ip:<ip>` | 1 hour | 10 | OAuth client registration |
| `oauth-authorize:ip:<ip>` | 15 minutes | 60 | OAuth authorize, and each `GET /oauth/device` and `GET /oauth/approve` with no session. Each `POST /oauth/approve` with the `Origin` of `baseURL` and a session counts too. So does each `POST /oauth/approve/passkey/options` with a trusted `Origin` and a session. The count runs before a request is held for the sign-in |
| `oauth-token:ip:<ip>` | 15 minutes | 60 | OAuth token and revoke. A device poll counts here unless it names a known code and the client of that code. A failed client auth of any poll counts here too |
| `oauth-token-origin:ip:<ip>` | 15 minutes | 60 | The origin check of a foreign origin at the token endpoint and its preflight |
| `oauth-device:ip:<ip>` | 15 minutes | 30 | The device authorization request, before the client auth, so a failed auth counts too |
| `oauth-device-poll:code:<hash>` | The code life | One per `interval`, plus 10: 130 for the defaults | Each poll of one known device code by the client of the code, before the client auth. The client is the Basic id, the assertion `sub`, or the form `client_id`. A poll under another client id counts on `oauth-token:ip`. A poll past the limit answers `slow_down` |
| `oauth-device-verify:ip:<ip>` | 15 minutes | 20 | Each post of the device page from one IP |
| `oauth-device-verify:session:<sessionId>` | 15 minutes | 5 | Each post of the device page from one session: a guessed user code costs one |
| `oauth-device-verify:code:<hash>` | 15 minutes | 10 | Each post of the device page that finds one live user code, by its keyed hash. It bounds how many sessions see the consent of one code |
| `oauth-introspect:ip:<ip>` | 1 minute | 600 | OAuth introspection, before the client auth, so a failed auth counts too |
| `oauth-introspect:client:<clientId>` | 1 minute | 600 | OAuth introspection by one resource server, after its client auth |
| `oauth-end-session:ip:<ip>` | 15 minutes | 60 | OIDC end-session, GET and POST together, before the hint check |
| `agents-use:ip:<ip>` | 1 minute | 600 | The use check of agent grants, `POST /oauth/agents/use`, before the client auth, so a failed auth counts too. On D1 a failed auth sends 3 queries, so a full window from one IP sends 1800 |
| `agents-use:client:<clientId>` | 1 minute | 600 | The use check by one resource server, after its client auth. It is the number of introspection, because the use check takes the place of introspection for an agent token. On D1 a read of a grant with units sends 9 queries, so a full window sends 5400. A recorded write sends 11, and 12 with `per_minute`, so a full window of writes sends 6600 to 7200 (measured 2026-12-09) |
| `agents-rate:grant:<grantId>` | 1 minute | The `per_minute` of the grant budget | Each use of one agent grant with `per_minute`, in process and over HTTP. A use counts once, whatever its `units`. Over the cap the use check answers deny `rate_limited` and spends no unit. The default limiter counts for each isolate, so the cap is exact only with a shared limiter |
| `agents-deny:grant:<grantId>` | 1 minute | 60 | The deny receipts of one agent grant. It counts each deny of the use check that writes a receipt. Inside the cap a deny writes its receipt. Over the cap a deny answers the same reason with no receipt and no number, and `agents.use` still counts it. A fault of the limiter writes no receipt and emits `agents.receipt_failed`, and the deny stands. On D1 a deny with its receipt sends more queries than a deny with none (measured 2026-12-09). It sends 4 more for a root grant, and 5 for a child grant. A deny over the cap sends 1 more. `AGENT_DENY_RECEIPTS` |
| `agents-trip:grant:<grantId>` | 1 minute | 60 | The signals of the decoy calls of one agent grant whose `onTrip` action changed no grant row. That is each `report` trip, a `read-only` trip of a grant with the canary mark, and an `end` or `read-only` trip of an ended grant. A `read-only` trip of a grant that an untrusted read tainted changes the row, so it does not count here. Inside the cap a decoy call writes its receipt and runs `hooks.agents.tripped`, with no mail. Over the cap it emits `agents.canary_tripped` only. The denies count on `agents-deny:grant`, so an agent cannot fill this cap with its own denied writes. A fault of the limiter counts as over the cap and emits `agents.trip_failed`. On D1 the limiter adds 1 query to such a decoy call (measured 2026-12-09). `AGENT_TOOL_TRIPS` |
| `agents-trip:user:<userId>` | 1 hour | 5 | The trip mails of one user. It counts each trip that would send the notice `agent_tripped`: a canary that trips, and a decoy call that changed a grant row. Over the cap the trip sends no mail. The action, the receipt, the event `agents.canary_tripped`, and `hooks.agents.tripped` stay the same. The events show each trip. The tree view shows an `end` trip by the end reason `canary`, and a `read-only` trip by a taint mark. A `report` trip changes no grant, so only the events and the hook show it. A client with the refresh token of the user can make a grant and trip it in a loop. Without the cap, each loop sends one mail. A fault of the limiter sends no mail and emits `agents.trip_failed`. `hooks.agents.tripped` is your code and has no cap. On D1 the limiter adds 1 query to each trip that would mail (measured 2026-12-09). `AGENT_TRIP_NOTICES` |
| `agents-approval:grant:<grantId>` | 10 minutes | 6 | The new approvals of one agent grant. It counts each use that asks for a new approval. Over the cap the use answers deny `rate_limited` and writes no approval. Without the cap a hijacked agent could ask in a loop, and each ask is a row, a receipt, and a notice to a person. At the cap one grant makes 864 approvals in a day. Each new ask deletes the approvals of its grant that ended. So one grant holds at most (ceil(60 × T / W) + 1) × M − 1 approvals at one time. T is `ttlMinutes`, W the window in seconds, and M the cap of this row. That rule holds with a shared limiter of authtempo, which starts a window at its first call. With the default window it gives 11 at `ttlMinutes` 10 (measured on D1 2026-12-10), and 41 at 60. `limits.windows` can change W and M. A shared limiter of your own whose windows start at fixed clock times can hold one more. The default limiter counts for each isolate, so each isolate can add its own window. The live read of a use reads only the live rows. `AGENT_APPROVAL_ASKS` |
| `agents-approval:user:<userId>` | 1 hour | 10 | The notices of the approvals of one user. It counts each call of the notify port of `agents.approval`. Over the cap the approval exists and no notice goes. The tree view shows the pending approval. Kept after the measure of 2026-12-10: no storage count depends on it. `AGENT_APPROVAL_NOTICES` |
| `oauth-credentials:client:<clientId>` | 1 minute | 120 | The `client_credentials` grant of one client, after its client auth. `oauth-token:ip` counts each request first, so a service on one IP gets 60 tokens per 15 minutes. Keep the token until its `expires_in` ends, and ask for a new one only then |
| `sso-discover:ip:<ip>` | 15 minutes | 30 | SSO discovery, JSON or form |
| `sso-start:ip:<ip>` | 15 minutes | 30 | SSO start of an OIDC or a SAML connection, before the connection read |
| `sso-acs:ip:<ip>` | 15 minutes | 60 | SAML form post to the ACS |
| `sso-domain-verify:org:<organizationId>` | 1 hour | 10 | SSO domain verify, before any resolver |
| `sso-manage:user:<userId>` | 15 minutes | 30 | Each SSO domain, SSO connection, and SCIM token route, before the manager guard |
| `sso-large-read:user:<userId>` | 1 hour | 6 | `POST /sso/connections/create` and `POST /sso/connections/update`, at the start of their body read, after `sso-manage:user` and the manager guard. So one account holds the user half of the body budget at most 6 times 32 s in an hour. A write with a declared length whose read cannot start answers 503 `body_busy` before this count and `sso-manage:user`, and counts on neither. A write with no length counts at its start, and can then get that 503 at its first chunk. A read that takes more than 8 s spends the rest of the window. It spends at each end: whole, a 408, a 413 past its cap, a 503 in the middle of the read, and a closed socket. The spend lands in the window in which the read ends. So a read that ends after its window ended fills the next window. The account then starts no large read until the window ends, up to 1 hour from the end of that read. At 1 MiB per second, the largest valid write takes 4.5 s. After a 408, send the write again in the next window, on a faster link. `SSO_LARGE_READ_PER_USER` |
| `scim-auth:ip:<ip>` | 15 minutes | 60 | Each failed SCIM token check: a missing, wrong, expired, or revoked token. A valid token never counts here |
| `scim:token:<tokenId>` | 10 minutes | 1200 | Each call of one SCIM token, after the token check |
| `setup-open:ip:<ip>` | 1 hour | 60 | Each try to open a setup link, a bad token too |
| `setup-page:ip:<ip>` | 1 hour | 60 | Each load of the confirm page `GET /sso/setup`. It has its own key, so a reload of the page spends no open |
| `setup-open:link:<linkId>` | 1 hour | 20 | Each open of a live setup link, after the token check |
| `setup-draft:link:<linkId>` | 1 hour | 60 | Each draft write of a setup session: a domain add or verify, the draft connection, and the pending SCIM token. A refused body counts too |
| `setup-status:ip:<ip>` | 1 hour | 600 | Each load of the setup page `GET /sso/setup/status`, before the cookie check |
| `setup-test:connection:<connectionId>` | 1 hour | 20 | Each test start of one connection, for a setup session and for a manager. A start that the checks refuse does not count |
| `username:user:<userId>` | 1 hour | 5 | Username set, after the fresh rule and the name rules |
| `username-available:ip:<ip>` | 15 minutes | 30 | Username check, before the name rules |
| `password:username:<username>` | 15 minutes | 10 | Password sign-in by username, on the stored form, after the name rules |
| `password:phone:<phone>` | 15 minutes | 10 | Password sign-in by phone, after the E.164 check |
| `multi-session:ip:<ip>` | 15 minutes | 60 | Each multi-session route: the list, the switch, and the sign-out of one session, before the session read |
| `id-token-nonce:ip:<ip>` | 15 minutes | 60 | The nonce of the ID-token route, before the nonce write |
| `id-token:ip:<ip>` | 15 minutes | 30 | The ID-token sign-in, before the nonce spend and the token verify |

For an IPv4 address, `<ip>` is the address. An IPv4-mapped IPv6 address gives its IPv4 form. Any other IPv6 address gives its `/64` prefix, written `2001:db8:1:2::/64`. The users of one `/64` share each per-IP count. A host that gives one `/64` to many tenants makes them share each count. A request with no client IP keys `unknown`. A value that is not an IP keys `text:` and the value, for example the answer of a custom `clientIp`. So no header text gets the key `unknown` or the key of an address, and each text is a client of its own. Core exports `ipKey`, so an app's own limiter can key the same way.

`otp:email-day:<email>` and `totp:email-day:<email>` read one cap of 20 per 24 hours: one number, two keys. The keys are apart because an email code request needs no password. A person who knows the address must not use up the mails of the second factor.

`password:email`, `password:username`, and `password:phone` count apart, one key for each kind of identifier. So from many IPs, one account with an address, a username, and a phone takes up to 30 guesses per 15 minutes. This is a known residual. A count per account would close it, but its 429 would tell that a phone and an address name one account. `password:ip` bounds each IP at 20 guesses.

A phone code request and a phone add send their SMS after the answer. So a refusal of `phone-otp:all-day:deployment` at a request or an add gives no 429. The answer stays `{ sent: true }`, and core writes one `sms.not_sent` line with the reason `capped`. A 429 there would come only on the branch that sends, so its time and status would tell whether a number has an account. Watch the line: it is the only sign that the cap stops codes.

The phone add counts on `phone-add:phone`, not on the two `phone-otp` keys of a number. So an add by another account spends no sign-in count of the person who holds the number.

`phone-otp:all-day:deployment` counts in a fixed window that opens at the first send. The count starts again when the window ends. So up to 2 × `dailyCap` sends can go out in a short span across the end of a window. The stored key holds the maximum, so a new `dailyCap` starts a new count.

The per-number phone keys read the number as given. Two E.164 forms can name one handset, such as `+4407700900123` and `+447700900123`. Each form then gets its own count. Core uses no phone library and does not rewrite a number. Give an SMS port that refuses a form that its supplier rewrites.

The stored key of an owned limiter is the key, the seconds, and the maximum, joined by U+001F.

## Change a limit

`limits.windows` gives a limit family another window. The key is the family, the first two parts of a key of the table.

| Entry of `limits.windows` | The window that it sets |
| --- | --- |
| `"otp:email": { max: 5 }` | 5 code requests for each address in the default 15 minutes |
| `"password:ip": { max: 10, seconds: 300 }` | 10 sign-in tries for each IP in 5 minutes |

- `max` is the count of calls, a whole number from 1 to 100000.
- `seconds` is the length of the window, a whole number from 1 to 86400. Leave it out to keep the default length.
- Core refuses a family that it does not know at the start, so a wrong name never changes nothing in silence.
- The stored key holds the window. So a new window starts a new count, and the old count ends with its own window.
- `GET /operator/info` lists `limits.windows` in the config keys, with no value.

:::caution
Warning: a higher `max` or a shorter window lets a caller try more. The numbers of the table are the reviewed numbers. Raise a limit that guards a guess, such as `otp-verify:email` or `totp-code:user`, only after you size the guess rate that it permits.
:::

Seven families take their window from another setting, and `limits.windows` refuses each one. Change that setting.

| Family | The setting of its window |
| --- | --- |
| `token-use:tk`, `token-use:to` | The `rateLimit` of the token |
| `oauth-device-poll:code` | The poll interval of the device code |
| `phone-otp:all-day` | `phone.dailyCap` |
| `anonymous:all-day` | `anonymous.dailyCap` |
| `passkey-sign-up:all-day` | `passkey.signUp.dailyCap` |
| `agents-rate:grant` | The `per_minute` of the grant budget, set at the delegation. The cap is what the grant gives, so no config replaces it |

## A request with no client IP

`clientIp` gives null when the request has no client IP. The default `clientIp` reads `cf-connecting-ip`, which only Cloudflare sets.

- **`limits.noClientIp: "shared"`**, the default. Each per-IP limit counts the request on the one key `unknown`. So one caller with no IP can spend the count of each other caller with no IP.
- **`limits.noClientIp: "refuse"`**. `handle` answers 403 [`client_ip_missing`](/docs/reference/errors/#client_ip_missing) before any route. No limit counts the request, and no key is shared.

Use `"refuse"` when your proxy always sets the client IP. A request with no IP then did not come through that proxy.

With `"refuse"`, an in-process call of `auth.api` with `ip: null` throws at its first per-IP limit. Pass the client IP of the person. For a call with no person, such as a job, pass a fixed text that names the caller. A text that is not an IP keys `text:` and the text, so it has a count of its own.

A `clientIp` function that throws still answers 500 `internal`. Only a null is a request with no client IP.

## The device code

A user code of the device grant has 8 letters of a set of 20, about 34.5 bits. With n live codes, one guess passes with p = n / 20^8, about n × 3.9 × 10⁻¹¹.

The device page counts each post on three keys of 15 minutes: the session, the IP, and a found code. The three owned limiters open a window at the first call after the last window ended. So a window that opened just before a code started still takes guesses in the code's first minutes. One key then gets at most max − 1 + max × ceil(life / 15 minutes) guesses at one code.

| Code life | Per session | Per IP |
| --- | --- | --- |
| 10 minutes, the default | 9 guesses, p ≈ n × 3.5 × 10⁻¹⁰ | 39 guesses, p ≈ n × 1.5 × 10⁻⁹ |
| 30 minutes, the most | 14 guesses, p ≈ n × 5.5 × 10⁻¹⁰ | 59 guesses, p ≈ n × 2.3 × 10⁻⁹ |

The limiter port does not promise this window shape. A custom limiter with windows on the clock allows 10 guesses per session and 40 per IP for a 10-minute code. An attacker with k addresses multiplies the IP bound by k. A limiter that counts per isolate multiplies each bound by the count of isolates.

## The counts in rows

These counts live in their rows, so they hold under every limiter.

| Count | Maximum | The answer |
| --- | --- | --- |
| Wrong guesses of one email code | `emailOtp.maxAttempts`, 5 by default | `too_many_attempts` |
| Wrong guesses of one phone code | `phone.maxAttempts`, 3 by default | `too_many_attempts` |
| Wrong codes of one second factor challenge | 5 | `too_many_attempts` |
| Email code sends of one second factor challenge | 3 | `rate_limited` |
| API tokens of one user | 50 | `token_limit` |
| Live sessions of one user | `session.maxPerUser`, 100 by default | No refusal. A session create past it ends the oldest session of the user, with the reason `capped`. An impersonation session does not count. On D1 and SQLite, n creates at once can leave n minus 1 sessions past the cap until the next create. So can the creates of a user with an unverified address on Postgres and MySQL. The creates of a verified user there wait on each other and stay at the cap |
| Calls of one API token with a quota | Its `remaining`. A due refill sets it to `refillAmount` | `token_exhausted`. One compare-and-set per try. A lost try tries again while another call spent, 20 tries at most, then `conflict` |
| The `metadata` of one API token | 4096 bytes as JSON, and 14 levels of `[` and `{` in its values, under the nesting limit of a request body | `invalid_body` |
| Memberships of one user | `organizations.limits.perUser` | `organization_limit` |
| Members of one organization | `organizations.limits.membersPerOrganization` | `member_limit` |
| Pending invitations of one organization | `organizations.limits.pendingInvitationsPerOrganization` | `invitation_limit` |
| The `metadata` of one organization | 4096 bytes as JSON, and 14 levels of `[` and `{` in its values, under the nesting limit of a request body | `invalid_body` |
| Teams of one organization | `organizations.limits.teamsPerOrganization` | `team_limit` |
| Members of one team | `organizations.limits.membersPerTeam`. A team member add and an accept count | `team_member_limit` |
| Stored roles of one organization | `organizations.dynamicRoles.maxPerOrganization`, 50 by default | `role_limit` |
| Live tokens of one organization | 50 | `organization_token_limit` |
| SSO connections of one organization | `sso.limits.connectionsPerOrganization`, 10 by default | `connection_limit` |
| SSO domains of one organization | `sso.limits.domainsPerOrganization`, 20 by default | `domain_limit` |
| Live SCIM tokens of one organization | 2 | `token_limit` |
| Members of one SCIM group | 10000 | SCIM 400 `invalidValue` |
| Members of a group that one SCIM request names | 1000, from the D1 Free budget of 50 queries, on every store | SCIM 400 `invalidValue` |
| Members of a group that one SCIM request takes away | 1000 | SCIM 400 `invalidValue` |
| Members whose role one rename or delete of a mapped SCIM group computes | 1000 | SCIM 400 `invalidValue` |
| Results of one SCIM list page | 100 | The page ends there |
| Hosts of one page of `GET /operator/outbound` | 128. An entry has at most 440 bytes of JSON. So a full page with its cursor has at most 56,603 bytes, under the 65,536 bytes of one read of the CLI. `OUTBOUND_HOSTS_MAX` | The page ends there; `nextCursor` names the rest |
| Row reads of one page of `GET /operator/outbound` | 8. A read takes at most 129 rows, so a page reads at most 1032 rows. With the limiter call, a page sends at most 9 storage calls, under the 50 queries of one D1 request on Workers Free. Many rows with one host then fill a page of few entries, not many pages. `OUTBOUND_PAGE_READS_MAX` | The page ends with `nextCursor`, and can hold fewer than 128 hosts |
| Pages of the host list that one `authtempo check --outbound` reads | 16. Each page is one call on `operator-secrets:ip`. So a run leaves more than 100 of the 120 calls of the hour for other operator calls. `OUTBOUND_PAGES_MAX` | The skip `outbound_truncated`, which fails `--strict` |
| Hosts of the route that one `authtempo check --outbound` reads | 1024, at least 8 full pages. At the default time limit of 10 seconds, 1024 handshakes in series end within 171 minutes. `OUTBOUND_HOSTS_TOTAL_MAX` | The skip `outbound_truncated`, which fails `--strict` |
| Delegations that one agent grant makes in its life | 20. The count is in the grant row, so the cap costs no query. At the default depth 3 one root holds at most 421 grants | `invalid_request` |
| Live root agent grants of one user for one client | 100. A root reads the live roots two times. On D1 the root at 99 live roots sends 16 queries. Each read takes only the roots of the user and the client that are not expired. These are the live roots and the roots that ended before their expiry. It reads no child grant and no expired root. On D1 a read takes 101 rows at the cap, and 301 rows with 200 ended roots that are not expired (measured 2026-11-28) | `invalid_request` |
| Tries of one reserve of units at a delegation | 9. A try loses only when another call wrote the parent grant first. So the worst delegation stays inside 50 subrequests. `RESERVE_TRIES` | 429 `rate_limited` |
| Tries of one spend of units at the use check | 18. A try loses only when another call spent first. So the worst use route call stays inside 50 subrequests. `BUDGET_TRIES` | deny `rate_limited` |
| Tries of one write with a receipt at the use check: a recorded use and a deny receipt | 11. A try sends 3 queries on D1: the undo read, the update, and the read or the insert. The worst use route call stays inside 49 subrequests (measured 2026-12-09). So the undo of a failed insert fits in 50. `RECEIPT_TRIES` | deny `rate_limited` for a recorded use. A deny keeps its answer with no receipt, and emits `agents.receipt_failed` |
| Tries of the receipt of one trip | 8, three fewer than a use: a trip sends its action, its second run, the limiter of the trip mails, and the notice too. Each run of the action of a `read-only` trip sends two updates: the clean grants, then the grants that an untrusted read tainted. On D1 the worst trip sends 44 subrequests with `end` and 46 with `read-only` (measured 2026-12-10). These hold the owed write, the limiter, the user read, the notice `fetch`, and the clear. A trip whose tries all lose sends the same. The receipt insert comes at 40, or 42 with `read-only`, so its undo fits: a failed insert sends 45, or 47. With 9 tries, the count of 0.6.0, a `read-only` trip with the owed write and the clear sent 49, and 50 with a failed insert. Then no subrequest stayed for your code. In 0.6.0 the worst trip sent 45. The limits page of 0.6.0 stated 47, 2 too high. `TRIP_RECEIPT_TRIES` | With no try left the trip stands with no receipt, and `agents.receipt_failed` counts it |
| Queries of the tries of one use: the spend, then the deny receipt after it | 34, the 49 of the bound less the 15 fixed queries of the worst recorded use. A spend try costs 2 with no receipt and 3 with one. The deny receipt gets the tries that the rest pays for. On D1 the worst rows send 47 to 49 subrequests, as derived (measured 2026-12-09). `USE_TRY_QUERIES` | No receipt for the deny, and `agents.receipt_failed`. The answer stays |
| Receipts of one page of the receipt read | 100. On D1 a page of 100 receipts with summaries of 200 characters and 5 actors of 80 sends 6 queries. It reads 107 rows and answers about 100 KB (measured 2026-12-09). A client id of a CIMD URL makes each row longer. `AGENT_RECEIPT_PAGE_MAX` | The page ends there; `next` names the rest |
| Canaries of one agent grant | 10. A lookup reads one row by its hash, so the count does not change the cost of a reader. A sweep page of 100 old grants deletes about 1000 canaries by a list of 100 grant ids. With the approval delete, the step sends 5 queries on D1 (measured 2026-12-10). The count is a read before the insert, so two parallel mints can each pass it by one. `AGENT_CANARIES_MAX` | `conflict` |
| Calls of one run of the old agent grants | 5: the read, the approval delete, the refresh row delete, the grant delete, and the canary delete. An idle step sends 1. Each new ask deletes the approvals of its grant that ended. So an old grant holds at most the approvals of the rule in the row of `agents-approval:grant`. With a shared limiter and the default window of that family, that is 11 at `ttlMinutes` 10 and 41 at 60. A page of 100 old grants then deletes at most 1100 or 4100 in one statement (1100 measured on D1 2026-12-10). `AGENT_SWEEP_CALLS` | The step does not start, and `agentGrantsLeft` is true |
| Old receipts that one sweep deletes | 1000. On D1 a page of the widest receipts reads 1000 rows and gives about 3.3 MB, with a client id of 2048 characters. The step sends 2 queries (measured 2026-12-09). `AGENT_RECEIPT_SWEEP_MAX` | `agentReceiptsLeft` is true, and the next sweep goes on |
| Grant rows of deleted users in one run of the sweep | 1000. The step deletes each grant of each deleted user of the page, also grants past the page. With R grant rows, a round takes at most R / 1000 + 1 runs. `GONE_USER_PAGE` | `goneUserGrantsLeft` is true, and the next sweep goes on |
| Calls of one run of the grants of deleted users | 8: the cursor read, the page, the users, the canary delete, the approval delete, the refresh row and grant deletes, and the cursor write. On D1 one user with 100 grants and 1000 canaries sends 7, with no cursor write (measured 2026-12-10). `GONE_USER_CALLS` | The step does not start, and `goneUserGrantsLeft` is true |
| Receipts of deleted users in one page of the sweep | 1000. The 1000 ids make one list. On D1 the page reads 1000 rows and gives about 3.3 MB, with a client id of 2048 characters (measured 2026-12-09). One sweep reads the pages of its floor, the next row, and more pages while they fit. `GONE_RECEIPT_PAGE` | `goneUserReceiptsLeft` is true, and the next sweep goes on |
| Calls of the first page of the receipts of deleted users | 7: the cursor read, the page, the users, the canary delete, the approval delete, the receipt delete, and the cursor write. An idle step sends 2 (measured on D1 2026-12-09). `GONE_RECEIPT_CALLS` | The step does not start, and `goneUserReceiptsLeft` is true |
| Calls of each later page of the receipts of deleted users | 5: the page, the users, the canary delete, the approval delete, and the receipt delete. A page with no deleted user sends 2. While `agents` is on, the step leaves 7 calls for the old grants and the old receipts. With F free calls after those, one sweep reads at least 1 + (F - 7) / 5 pages, rounded down: the floor of the walk. On D1 a sweep of 50 calls with no other work reads 4 pages, or 3 with `anonymous` on. While `agents.canary` is on, the walk reads past its floor only while the 17 calls of the step of the owed trip signals still fit. So a sweep of 50 calls reads its floor and no page more. A larger `callBudget` loses at most those 17 calls of the walk. The bound of a sweep is its call budget, 50. A full page in each agent step sends 50 queries. With the sweep of the D1 limiter before the walk, the walk reads one page less, and the sweep sends 46 (measured 2026-12-10). `GONE_RECEIPT_MORE_CALLS` | The step stops, `goneUserReceiptsLeft` is true, and the next sweep goes on |
| Pending approvals of one agent grant | 3. The count comes from the read of the live approvals of the grant, so it adds no query. Asks in a race can each pass it, by the count of the calls in flight. `AGENT_APPROVALS_PENDING_MAX` | deny `rate_limited`, with no new approval and no receipt |
| Tries of the receipt `wait` of one new approval | 9, or fewer when the queries of the use leave less room. A new ask also deletes the approvals of its grant that ended. On D1 the worst wait sends 49 subrequests with that delete (measured 2026-12-10). With an `approval_id` that names no row, the receipt gets 8 tries, and the wait sends 47. `WAIT_RECEIPT_TRIES` | The answer stays `wait` with no receipt, and `agents.receipt_failed` counts it |
| The wait for one call of the notify port of `agents.approval` | 5000 ms. A port that never ends would hold the answer of the use. So a slow port can get one approval two times: key each send on the approval id. `AGENT_APPROVAL_NOTIFY_MS` | The call counts as a fault, with `agents.approval_notify_failed`. The notice stays owed. The answer of the use does not change |
| The wait before a poll of the agent sends an owed notice again | 30 seconds. A port call that threw or did not end keeps the notice owed. The first poll after this time takes a lease and calls the port again. `AGENT_APPROVAL_RENOTIFY_SECONDS` | The poll answers `wait`, as before |
| The `interval` of a `wait` answer | 5 seconds: the agent waits this long before it calls again. `AGENT_APPROVAL_INTERVAL_SECONDS` | none |
| Pending approvals in one answer of `GET /oauth/grants` | 100 in all, the latest end first. The read takes 101 rows, so the answer knows when more exist. `AGENT_APPROVALS_VIEW_MAX` | `approvalsTruncated` is true on each grant |
| Seconds that `freshAt` can stand after now at an allow | 60. Only with `agents.approval.presence` `"fresh"`. Two servers of one app can have clocks that differ, so a session from one server can show a `freshAt` in the future on another. A `freshAt` further in the future is a clock fault or a bad row. Without the bound, it would open the window for longer than `presenceMinutes`. A smaller skew passes, so the window can last up to 60 seconds longer. A server whose clock is D seconds behind another, with D above 60, refuses an allow with a session that the other made fresh. It does so for the first D − 60 seconds after the sign-in or the re-authentication. `AGENT_APPROVAL_FRESH_SKEW_SECONDS` | `session_not_fresh`, and the approval stays pending |
| Subrequests of the approve step on D1 | 13 at most, for an allow in mode `"passkey"`. The page GET sends 7 in the modes `"none"` and `"fresh"`, and 8 in mode `"passkey"`. An allow sends 8 in `"none"` and `"fresh"`, and 13 in `"passkey"`. A deny in mode `"passkey"` sends 8. The passkey options route sends 11. An allow with a failed passkey proof sends 11, and an allow with a stale session in mode `"fresh"` sends 7. Each is under the 50 subrequests of one Workers Free invocation. Measured on 2026-12-10 on D1 under Miniflare, with each statement and each limiter query counted, and no `fetch`. The constant MEASURED_DECIDE of the D1 test `agent-approval-budget.test.ts` of `@authtempo/adapter-d1` pins each count | none: each path stays under 50 |
| Subrequests of a passkey change on D1 | 36 in the measured config, for the worst delete with a proof. With `sso.saml` on, the session slide reads one more row. That read comes from a reading of the code and is not measured. The numbers are for mode `"passkey"`, where a change of the passkeys needs a passkey proof. The registration options send 5 with no proof and 12 with a proof. A delete sends 5 with no proof and 19 with a proof. The worst delete sends 36: a session slide, 4 lost guard rounds, the passkey factor, and the notice. The verify of a registration sends 9, with the check of a challenge that has no proof. Each measured count is under the 50 subrequests of one Workers Free invocation. Measured on 2026-12-11 on D1 under Miniflare, with each statement and each limiter query counted. The constant MEASURED_PASSKEY_CHANGE of the D1 test `agent-approval-budget.test.ts` of `@authtempo/adapter-d1` pins each count | none: each path stays under 50 |
| The wait before the sweep sends the owed signal of a trip again | 300 seconds. A trip writes its owed signal on the grant row before its action, and clears it after its last signal step. A stop between them leaves the signal owed. The first sweep after this time takes a lease and sends it. `AGENT_TRIP_RESEND_SECONDS` | The signal waits for that sweep |
| Owed trip signals that one sweep reads | 5, oldest due time first. The step runs while `agents` is on and `agents.canary` is not false. `AGENT_TRIP_SIGNALS_MAX` | `agentTripSignalsLeft` is true, and the next sweep goes on |
| Calls of the step of the owed trip signals before it starts | 17: the read and one resend. The step runs after the two steps of deleted users, in the calls that they left. Each resend after the first also leaves the 7 calls of the old grants and the old receipts. `AGENT_TRIP_SIGNAL_CALLS` | The step does not start, and `agentTripSignalsLeft` is true |
| Calls of one resend of an owed trip signal | 16. The worst resend sends 13 calls with `end` and 15 with `read-only`. With `end` the storage sends 11: the lease, the action, the mark, the second run, the actors, 3 for the receipt try, and 3 more. The 3 are the undo of a failed insert, the user read, and the clear. Each run of the action of a `read-only` resend sends two updates, so the storage sends 13. The limiter of the trip mails and the notice `fetch` add 2 (measured on D1 2026-12-10). On D1 a sweep with a full first page in each erase step and the worst `read-only` resend sends 49 subrequests with the owned limiter. The sweep does not count the calls of a hook of the app. `AGENT_TRIP_RESEND_CALLS` | The step stops before the next row, and `agentTripSignalsLeft` is true |
| Tries of the receipt of one resend of an owed trip signal | 1. A try sends 3 queries. With 2 tries a resend of a `read-only` trip sent 18 calls, past the 16 of one resend. With the 8 tries of a trip, one resend does not fit a sweep. `RESEND_RECEIPT_TRIES` | The resend stands with no receipt, and `agents.receipt_failed` counts it |
| The wait for the hook and for each step of the notice in one resend | 10000 ms. The sweep runs its resends one after another. A hook or a mail port that never ends would hold the sweep. `AGENT_TRIP_STEP_MS` | The step counts as a fault, with `hook.after_failed`, `agents.trip_failed`, or `notice.mail_failed`. The resend goes on to the clear |
| One request body of any other route | 65536 bytes, 262144 for `POST /social/apple/callback`, and 8388608 for the two SSO connection writes, by a stream read that stops at the cap. Each cap is the next power of two above the largest valid body of its route contract | 413 `body_too_large` |
| Nesting of one JSON request body | 16 levels of `[` and `{` | 400 `invalid_body` |
| Items of one JSON request body | 4096 of `[`, `{`, and `,` outside its strings | 400 `invalid_body` |
| Pairs of one form request body | 256, one more than its `&` separators. The OAuth token route has the most fields, 21, and the limit is 8 times the next power of two | 400 `invalid_body`, the `invalid_request` of an OAuth form route, or `sso_failed` at the SAML ACS |
| One SCIM request body | 1 MiB | SCIM 413 |
| Nesting and items of one SCIM request body | 16 levels of `[` and `{`, and 65536 items of `[`, `{`, and `,` outside its strings | SCIM 400 `invalidSyntax` |
| The bytes that the body reads of the routes with a cap above 65536 bytes hold at once in one isolate | 16777216, 2 reads of the largest cap, in two halves that do not lend bytes to each other. A read counts the bytes that it holds | 503 `body_busy` with `Retry-After: 1`, SCIM 503 |
| The bytes that the body reads above the floor of signed-in users hold at once, in each isolate | 8388608, the user half of the budget. A read counts here after a session check names its user: the SSO connection writes | 503 `body_busy` with `Retry-After: 1` |
| The bytes that every other body read above the floor holds at once, in each isolate | 8388608, the anonymous half of the budget: the SAML ACS, the Apple callback, and SCIM | 503 `body_busy` with `Retry-After: 1`, SCIM 503 |
| The bytes that the body reads above the floor of one client hold at once | 4194304, a quarter of the budget, for an IP. A user may hold the cap of its read in the user half. A user runs one large read at a time: a second answers 503 before any byte. A client is its IP before a session and its user after one. A request with no client IP is one client, `unknown`, with the share of one IP | 503 `body_busy` with `Retry-After: 1`, SCIM 503 |
| The wait of a body read above the floor for its next bytes | 10 s | 408 `body_timeout`, SCIM 408 |
| The time of one whole body read above the floor | The time of its cap at 131072 bytes per second, or at 262144 for a signed-in user, and at least 10 s. That is 32 s for an SSO connection write, 10 s for the others | 408 `body_timeout`, SCIM 408 |
| One SAML form at the ACS | 1 081 519 bytes | `sso_failed` |
| One decoded SAML Response | 256 KB, depth 64, 5000 elements | `sso_failed` |
| The metadata XML of a provider | 100 KB | `invalid_body` |

The try counts of agent grants come from the 50 subrequests of one Workers Free invocation. A D1 query and a `fetch` each count as one subrequest. The bound counts each query and fetch of core in the worst combination. These are the storage calls, the D1 limiter upserts, and the schema check of a new adapter. A due rotation of the signing key and a lost race on the new key count too. The key that wins can need a reseal, or it can fail to open in the middle of a secret deploy. Then the next new key can lose a second race. A lost race on the pairwise subject of the other client counts too. So does the fetch of a `jwks_uri`. A hook or an event sink of the app that writes to the same D1 binding adds its own queries.

Your own code counts against the same 50 subrequests. Each D1 query and each `fetch` of a hook, of an event sink, and of the mail port counts, when it runs inside the invocation. The worst trip of a canary or a decoy tool sends 44 subrequests with `end` and 46 with `read-only` (measured 2026-12-10). With `end`, its receipt insert is subrequest 40, the notice `fetch` is 43, and the clear of the owed signal is 44. With `read-only`, each of these comes 2 later: 42, 45, and 46.

- With `end`, 6 subrequests of your code during the trip are free. The seventh puts the clear past 50: the owed signal stays, and the sweep sends the signal again after 300 s. The eighth puts the notice past 50, so the notice does not go. The trip action stays.
- With `read-only`, 4 are free. The fifth puts the clear past 50, and the sixth the notice.
- After a failed insert, the undo comes before the notice, so one fewer is free: 5 with `end`, and 3 with `read-only`.
- Up to 9 subrequests before the receipt insert keep the undo of a failed insert inside 50, and up to 7 with `read-only`. One more puts that undo past 50. Then a receipt number can have no row.
- The trip emits `agents.end` or `agents.taint` before its receipt. So an event sink that sends one request for each event spends from those 9, or 7.
- A mail port that sends more than one `fetch` for a mail spends from the 6, or 4, in the same way.

A deeper race on the signing key is outside the bound: a third isolate that writes a key, or three live secret versions. Such a delegation can meet the query limit after the insert of its grant row. It then answers an error with no token. It can leave one grant row and one refresh row whose token was never answered. No token exists for them. They expire no later than their parent grant, and a later end of the tree or of the consent ends them. When the parent ended before the insert, the row stays live below the ended grant. Then `GET /oauth/grants` can show it as a live node below an ended one. The sweep removes them.

The halves of the body budget leave two limits by design. The anonymous half holds the shares of 2 IPs of 4 MiB each. Such a read ends within 10 s, so 2 IPs must send 8 MiB each 10 s to keep the half full. While it is full, the SAML ACS, the Apple callback, and SCIM answer 503 to every client before a session. An IPv6 client keys by its `/64` prefix, so a `/63` prefix gives 2 keys. On a host with no `clientIp`, the callers with no header are one such key. One account that stalls an SSO connection write of 8 MiB fills the user half for at most 32 s. Then the SSO connection writes of other users answer 503. An account runs one large read at a time, and starts at most 6 in an hour. So one account can delay the SSO connection writes of others by up to 32 s, 6 times per hour. A write with a declared length that gets that 503 before its read starts counts on no limit of its user. So an admin who sends such a write again after `Retry-After` loses no write of the hour. A write with no length counts at its start, and can then get the 503 at its first chunk. A write that takes more than 32 s gets 408 `body_timeout`, so an admin must send it at 256 KiB per second or more. A large read of a user that takes more than 8 s spends the rest of the account's window of `sso-large-read:user`. It spends at each end: whole, a 408, a 413 past its cap, a 503 in the middle of the read, and a closed socket. The spend lands in the window in which the read ends. So a read that ends after its window ended fills the next window. The account then starts no large read until the window ends, up to 1 hour from the end of that read. Before the spend of slow reads, 19 accounts at 6 times 32 s, 3648 s, held the user half for the hour. A careful account ends each read within 8 s and spends nothing. If each of its 6 reads ends so, a hold for the hour takes 450 reads, 3600 s / 8 s, from 75 accounts. At 10 password sign-ups per IP per hour, they come from 8 IPs. Each read sends about 8 MiB, so the hour takes about 3600 MiB of upload. But the last read of a window has no start left to spend, so it can run to 32 s. Then one account holds the half for 5 times 8 s and 32 s, 72 s, in a window. So the least for the hour is 50 accounts with 300 reads, from 5 IPs, with about 2400 MiB of upload. An account that manages no organization starts no large read. `POST /sso/connections/create` and `POST /sso/connections/update` refuse each of its writes before any byte. The refusal is the 403 of the manager guard, or an earlier one, such as 401, 503, 429, 400, or 404. `POST /sso/connections/delete` reads its body first, at most 64 KiB, and then runs the manager guard. A read at the floor holds no half of the body budget. So each account of that residual owns an organization and holds a second factor, with a verified address. A verified user creates an organization with one request and enrols TOTP with two, so the counts hold at that cost more per account.

Through the compatibility package, `/sso/register` and `/sso/update-provider` run a pre-check of the manager guard before their read. The pre-check reads at most 100 member rows of the caller, the first that the storage gives. A caller who is no platform operator, with no row of the owner rank among them, gets 403 before the read. An owner whose row is past those rows can still write through `POST /sso/connections/create` and `POST /sso/connections/update`, because their query names the row.

Off Workers, pass `clientIp`, as [Deploy](/docs/operations/deploy/) says. Without it, every request with no `cf-connecting-ip` header is one client, `unknown`, with the share of one IP, 4 MiB. So one caller with no header can hold that share, and then every caller with no header gets 503. The clients with an IP key keep the rest of the anonymous half. A caller can also set the header to any key, and so pick its own share.

## The lives

| Item | Life |
| --- | --- |
| Session | `session.ttlDays`, 30 days by default, with a sliding refresh after `session.slidingRefreshDays`. With `session.absoluteDays`, at most that many days after the sign-in |
| Magic link | `magicLink.ttlMinutes`, 15 minutes by default |
| Email code | `emailOtp.ttlMinutes`, 10 minutes by default |
| Phone code | `phone.ttlMinutes`, 5 minutes by default |
| Reset link | `password.resetTtlMinutes`, 15 minutes by default |
| Social state and binding cookie | 10 minutes |
| Passkey challenge | 5 minutes |
| Handoff code | 2 minutes |
| Second factor challenge | 5 minutes |
| Second factor setup | 15 minutes |
| Invitation | `organizations.invitationTtlDays`, 7 days by default |
| Session JWT | `jwtMint.ttlMinutes`, 15 minutes by default |
| OAuth authorization code | `oauth.codeTtlMinutes`, 5 minutes by default |
| OAuth held request | 10 minutes |
| OAuth refresh token | `oauth.refreshTtlDays`, 30 days by default |
| OAuth device code and user code | `oauth.device.codeTtlMinutes`, 10 minutes by default |
| Approval of one agent action | `agents.approval.ttlMinutes`, 10 minutes by default, 1 to 60. `AGENT_APPROVAL_TTL_MINUTES` |
| Fresh session for an allow of an approval | `agents.approval.presenceMinutes`, 5 minutes by default, 1 to 60. It counts from `freshAt` of the session, only with `agents.approval.presence` `"fresh"`. `AGENT_APPROVAL_PRESENCE_MINUTES` |
| Age of a passkey before it can confirm an allow of an approval | `agents.approval.passkeyAgeMinutes`, 1440 minutes by default, 0 to 10080. 0 turns the rule off. Only with `agents.approval.presence` `"passkey"`. It counts from the time that core stored the passkey, also for an imported passkey. `AGENT_APPROVAL_PASSKEY_AGE_MINUTES` |
| Passkey challenge of an approval | 5 minutes, one use, for one approval and one user |
| Pending SSO domain | 7 days |
| Recheck of a verified SSO domain | 30 days after its last check. Three failures that span 72 hours lose the domain |
| SSO state of an OIDC start, and SAML request | 10 minutes |
| SCIM token | `expiresInDays`, 1 to 730, or no end |
| Agent grant row | `agents.maxLifeHours`, 24 hours by default. The sweep deletes the row 30 days after its expiry, also when the grant ended before. A step of the sweep also deletes the rows of a deleted user. The step reads 1000 grant rows in each run. With R grant rows, the rows of a deleted user go within at most R / 1000 + 1 runs of the step. A sweep with fewer than 8 free calls does not run the step, and that sweep does not count as a run |

## Next

- [Set up a shared limiter](/docs/guides/limiter/)
- [The threat model](/docs/concepts/threat-model/)
- [Error codes](/docs/reference/errors/#rate_limited)
