# @authtempo/client

## 0.11.0

### Patch Changes

- Updated dependencies [ebc2bc0]
- Updated dependencies [317b87e]
  - @authtempo/core@0.11.0

## 0.10.0

### Patch Changes

- @authtempo/core@0.10.0

## 0.9.0

### Patch Changes

- Updated dependencies [7a7455a]
  - @authtempo/core@0.9.0

## 0.8.0

### Minor Changes

- 5a93c79: `client.oauth.approvalPasskey({ id })` gets the passkey proof of an allow for a decide screen of your own, while the server has `agents.approval.presence` `"passkey"`. It posts to `POST /oauth/approve/passkey/options`, runs the passkey prompt, and answers `{ passkey }`, an `AuthenticationResponseJSON`. It decides nothing. Send the `passkey` object to your server, and pass it as `proof: { passkey }`, with the `ip` of the request, to `auth.api.oauth.decideApproval`.
  
  The call works from the origin of the app only when that origin is a `trustedOrigins` entry and a `passkey.origins` entry. The options route takes the `Origin` of `baseURL` or of a `trustedOrigins` entry, and core checks the assertion against `passkey.origins`. With the origin only in `trustedOrigins`, the prompt runs, and each allow answers `approval_presence_failed`.
  
  The call answers `not_found` for an unknown id, an id of another person, a decided id, and while the mode is not `"passkey"`. It answers `approval_presence_unavailable` when the person has no passkey that `passkey.algorithms` admits and that is at least `agents.approval.passkeyAgeMinutes` old. It answers `cancelled` when the person closes the prompt. The route can also answer `origin_not_trusted`, `unauthorized`, `invalid_body` for an id that is not of the approval id form, `rate_limited`, `impersonation_session`, and `anonymous_refused`. `ClientOperation` has the new member `oauth.approvalPasskey`.
  
  Breaking: `ClientCode` has five new members: `approval_presence_required`, `approval_presence_failed`, `approval_presence_unavailable`, `passkey_proof_required`, and `passkey_proof_failed`. An app table of the type `Record<ClientCode, string>` adds a text for each.
  
  `errorText` has a text for each of the five new codes.
- 906c25c: `passkey.register` and `passkeys.delete` run the passkey proof by themselves. The server needs the proof while it has `agents.approval.presence` `"passkey"` and the account has a passkey. On the answer `passkey_proof_required`, the call gets the options of `POST /reauth/passkey/options`, shows one passkey prompt, and sends the request again with the field `passkey`.
  
  The call retries one time only. A second `passkey_proof_required`, or `passkey_proof_failed`, is the answer. A closed prompt answers `cancelled`, and `passkey.abort()` ends the proof prompt. A PRF output or a large blob of the proof stays in the browser.
  
  A registration with a proof shows two prompts: the proof, then the new passkey. Under `withFresh` with `reauth.passkey`, a person can see three. The verify of a registration can answer `passkey_proof_required` when the registration started before the account had a passkey. The client does not retry it: call `passkey.register` again from the start.

### Patch Changes

- Updated dependencies [5a93c79]
- Updated dependencies [906c25c]
  - @authtempo/core@0.8.0

## 0.7.0

### Minor Changes

- cca15ef: Breaking: `AgentGrantNodeJSON` gains the required field `approvals`, and `OAuthGrantJSON` gains the required field `approvalsTruncated`. A test double of a grant of `client.oauth.grants()` needs them.
  
  `approvals` lists the pending approvals of the agent grant that are not past their end, the latest end first. A grant that ended or is past its `expiresAt` has an empty list. Each approval has `id`, `tool`, `summary`, `createdAt`, and `expiresAt`, and each date is ISO text. `approvalsTruncated` is true when the person has more pending approvals than the server shows.
  
  Against a core older than this release, the answer has neither field. `client.oauth.grants()` then fills `approvals` with an empty list on each agent grant node at each depth, and `approvalsTruncated` with false on each grant. The person decides an approval on the approve page of core, at `/oauth/approve?id=<id>` under the base path of the auth server. The client gets no new call for it.
  
  Breaking: the `decision` of `AgentReceiptJSON` gains `"wait"`, the receipt of a new approval. A `switch` over it with no default fails its type check. The `approvalId` of a receipt now holds the approval of the use, or null.

### Patch Changes

- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
  - @authtempo/core@0.7.0

## 0.6.0

### Minor Changes

- 1a52ec0: Breaking: `AgentGrantNodeJSON` gains the required fields `taintedAt`, `taintedBy`, and `receipts`. `taintedAt` is ISO text, as `endedAt` is, and null for a clean grant. A test double of a node of `client.oauth.grants()` needs them.
  
  Breaking: the field `endReason` of `AgentGrantNodeJSON` gains the reason `canary`, for a grant that a canary trip ended. A `switch` over it with no default fails its type check.
  
  `client.oauth.receipts({ grantId, after? })` reads one page of the receipts of one agent grant of the signed-in person, on `GET /oauth/grants/receipts`. It answers `{ receipts, next, head }`. Pass `next` as `after` for the next page; `next` is null on the last page. `head` is the signed head of the page, and null for an empty page. `checkReceiptHead` of a `@authtempo/verify` verifier checks a head against its page. A page with no list, no `next`, or no `head` answers `unexpected`. The new type `AgentReceiptJSON` is one receipt.
  
  `client.oauth.clearTaint({ grantId })` clears the taint of one agent grant on `POST /oauth/grants/clear-taint`, so the grant can write again. A grant below it keeps its own taint. It needs a fresh session: a stale one answers `session_not_fresh`, so wrap it in `withFresh`. The client README lists it under "A fresh session".

### Patch Changes

- Updated dependencies [d232de0]
- Updated dependencies [13ccdba]
- Updated dependencies [70bac44]
- Updated dependencies [6b6a94f]
- Updated dependencies [16cd884]
- Updated dependencies [f4ab267]
  - @authtempo/core@0.6.0

## 0.5.0

### Patch Changes

- Updated dependencies [17997c7]
- Updated dependencies [de544ed]
  - @authtempo/core@0.5.0

## 0.4.2

### Patch Changes

- @authtempo/core@0.4.2

## 0.4.1

### Patch Changes

- Updated dependencies [9f1cbda]
  - @authtempo/core@0.4.1

## 0.4.0

### Minor Changes

- f3cfe30: Breaking: `SdkCode` has the new member `state_mismatch`. An app table of the type `Record<SdkCode, string>` adds a text for it.
  
  `errorText` and `errorDocsURL` take `state_mismatch`, the handoff code for a returned URL with a wrong state. Its docs link goes to the failure codes of the handoff. The text of `email_taken_unverified` names each proof of the address: an email link, an email code, or a password reset.
- 0418a8f: Core refuses a passkey whose key algorithm is outside `passkey.algorithms`. The new error code is `passkey_algorithm` (400), and the new event is `passkey.algorithm_refused` with the field `ceremony`. Core gives the list to the seam at the registration options and at the registration verify. After the seam, core reads the algorithm of the new key itself, so a registration and a passkey sign-up outside the list store nothing. Before each signature check, core reads the algorithm of the stored key. So a passkey stored before the list was set cannot sign in, and its counter does not move. A key whose algorithm the seam cannot read is refused too. The re-authentication answers `passkey_failed` for such a passkey, and the second factor answers its own failure. The client has a text for `passkey_algorithm`. The compat package maps it to `PASSKEY_ALGORITHM`; it sets no list, so no compat route answers it. With no list, nothing changes.
- 4908561: Breaking: the session JSON and the session list have the new key client. A test double of PublicSession or SessionSummary adds it.
  
  `GET /session`, each answer of `{ user, session }`, `POST /handoff/redeem`, and each row of `GET /sessions` answer `client`. It is the `handoff.clients` label of a session that a handoff redeem opened, else null. The label tells which redirect received the code, not which program holds the session. The Better Auth compat answers keep their key lists.

### Patch Changes

- Updated dependencies [7a064d3]
- Updated dependencies [7e5dc99]
- Updated dependencies [4f3e51c]
- Updated dependencies [cbf24d1]
- Updated dependencies [0418a8f]
- Updated dependencies [da3f7ba]
- Updated dependencies [733c70a]
- Updated dependencies [4908561]
- Updated dependencies [6470f5b]
  - @authtempo/core@0.4.0

## 0.3.0

### Minor Changes

- d05637e: `client.oauth.grants()` answers the agent trees of each grant in `agents`, with `agentsTruncated`. The answer holds at most 200 nodes in all, the newest. When the user has more, `agentsTruncated` is true on each grant. Each node is an `AgentGrantNodeJSON`, and each date of a node is an ISO string. `client.oauth.revoke` takes `{ clientId }` or `{ grantId }`, exactly one. `grantId` ends one agent grant of the person and each grant below it.
  
  Breaking: `OAuthGrantJSON` has two new required fields, `agents` and `agentsTruncated`. Code that builds an `OAuthGrantJSON` value, such as a test double, must add them.

### Patch Changes

- Updated dependencies [fd2cb6f]
- Updated dependencies [7198cae]
- Updated dependencies [655f2fc]
- Updated dependencies [a9d839c]
- Updated dependencies [412799f]
- Updated dependencies [0098c6f]
  - @authtempo/core@0.3.0

## 0.2.0

### Minor Changes

- 45bcab6: Add `client.organizations.audit.list` and `client.organizations.audit.export`. The list reads one page of `GET /organizations/audit` and answers `{ rows, next }`. Pass `next` as `after` to read the page after it. A 200 with no list of `rows`, or with no `next`, answers `unexpected` with status 200. The export is an async iterator over every row of the query. It reads one page of 100 rows for each request and holds one page at a time. A caller that stops early sends no more requests. A failed page throws its `ClientFailure` after the rows of the pages before it. A 200 that is not a page throws `unexpected` with status 200, so a missing `next` cannot end an export early with no failure. The new types are `OrganizationAuditView` and `OrganizationAuditQuery`.
  
  `client.sso.connections.list` now answers `SsoConnectionListedJSON[]`: each connection with its `status`, as `GET /sso/connections` answers it. `SsoConnectionListedJSON` is `SsoConnectionJSON` with `status`, so code that types a listed connection as `SsoConnectionJSON` still compiles.
- 41ad872: The client knows the core code `statement_not_grantable`, with its text. A role create or update answers it when the `permissions` of a stored role name `audit`.
- ee41ba3: The new config block `limits` changes two rules of the rate limits. Without it, each limit works as before.
  
  `limits.windows` gives a limit family another window, such as `"otp:email": { max: 5 }`. `max` is from 1 to 100000, and `seconds` is from 1 to 86400. Core refuses an unknown family at the start. It also refuses the six families whose window comes from another setting. A higher `max` lets a caller try more.
  
  `limits.noClientIp: "refuse"` ends the shared count of the requests with no client IP. `handle` answers 403 `client_ip_missing` to such a request before any route. An in-process call of `auth.api` with `ip: null` throws at its first per-IP limit.
  
  The client has a text for the new code `client_ip_missing`. The compat error map names it.
- 04792aa: Add `POST /sessions/revoke-all`, `api.session.revokeAll`, and `client.sessions.revokeAll()`. The call ends every session of the user, the caller's own too, in one transaction. It also ends the second-factor challenges and the handoff codes. The trusted devices, the API tokens, and the OAuth grants stay, as with `POST /sessions/revoke-others`. The call needs a fresh session, and it shares the limit key `session-revoke:user` with the two other revoke routes. The answer is `{ ended }`, the count of ended sessions with the caller's own, and the route clears the session cookie. A session JWT of an ended session lives to its `exp`.
  
  `POST /revoke-sessions` and `auth.api.revokeSessions` of the Better Auth compat layer now use this one call. Before, they ended the other sessions and then the caller's session in two calls. A failure of the second call left the caller signed in.
- d64537a: The TOTP setup takes an email code in place of the password. `POST /totp/setup` takes `{ password }` or `{ emailCode }`, exactly one. The code is the code of `POST /reauth/email`, and a right code is spent. `api.totp.setup` takes `{ session, password }` or `{ session, emailCode, ip }`, and `client.totp.setup` takes `{ password }` or `{ emailCode }`. A wrong code answers `invalid_code`, the spent guesses of a code answer `too_many_attempts`, and both write no row. Each try counts on `totp-setup:user`, 5 per 15 minutes, as before.
  
  `totp` no longer needs `password`. With no `password`, the factor stays off by default, so an upgrade turns nothing on. Set `totp: {}` to turn it on: the gate then covers the magic link, the email code, and social, and the setup takes the email code. A config with `totp` and neither `password` nor `emailOtp` is refused at start with a new message. A session alone still sets up no factor: the thief of a session does not read the owner's mailbox.
  
  A proof that the deployment lacks answers `not_found` and counts no try: `password` with no `password` config, and `emailCode` with `emailOtp: false`. The passkey method and the email method still take the password.
  
  The Better Auth compat layer still refuses `allowPasswordless: true`. Its refusal text changes: core asks for a proof at every change of the factor, and a session alone is no proof.
- 4d41f15: Add the SSO setup link. An owner of an organization mints a link and sends it to the IT admin of a customer. The IT admin opens it and fills in drafts: a domain, a connection, and a SCIM token. A test sign-in must pass for the current draft. The IT admin hands back, and the owner reads the preview and activates. Nothing goes live before the activation. The activation sends the `version` of the preview that the owner read. It answers `conflict` when the draft, a domain, or the pending SCIM token changed after that read. The sweep deletes the setup links, setup sessions, and test runs 30 days after they expired. It deletes the pending SCIM token of each deleted link too. It counts the rows in `ssoSetupRows`.
  
  It is off by default. Turn it on with `sso: { setup: {} }`. It needs `sso` and `organizations`. It throws a `ConfigError` at start when `account.notices` is `false`, because the owners learn of a ready setup by a notice. `ttlHours` sets the life of a link from 1 to 168 hours, and the default is 72. `page` replaces the setup page of core. The hook `hooks.sso.setupReady` runs after each handback.
  
  The new routes are `POST /sso/setup-links/create`, `GET /sso/setup-links/list`, `GET /sso/setup-links/get`, `POST /sso/setup-links/revoke`, `POST /sso/setup-links/activate`, `GET /sso/setup`, `POST /sso/setup/open`, `POST /sso/setup/domains/add`, `POST /sso/setup/domains/verify`, `POST /sso/setup/connection`, `POST /sso/setup/scim-token`, `POST /sso/setup/handback`, and `GET /sso/setup/status`. The new codes are `setup_link_invalid`, `setup_link_limit`, and `setup_not_tested`. The new notices are `sso_setup_ready` and `sso_activated`. `GUIDES` holds one typed guide for each of Okta, Entra ID, Google Workspace, generic SAML, and generic OIDC. The client has `sso.setupLinks` and `sso.setup`.
  
  No guide was checked on a real tenant. Each guide shows the date of its read, and a label that the docs do not confirm shows as unconfirmed.
  
  One risk stays. A person who steals a link before the IT admin uses it can fill a draft that names the provider of the thief. If the owner activates it after a quick read of the preview, the thief can sign in. Every owner gets the notice of a ready setup. Read the preview, and ask the IT admin by a second channel before you activate.

### Patch Changes

- Updated dependencies [c79bf6c]
- Updated dependencies [d182103]
- Updated dependencies [e386ff8]
- Updated dependencies [227d5c6]
- Updated dependencies [ee41ba3]
- Updated dependencies [b456151]
- Updated dependencies [bc4768d]
- Updated dependencies [8b3ccc6]
- Updated dependencies [2c2dcbd]
- Updated dependencies [7aa0599]
- Updated dependencies [1a22e8a]
- Updated dependencies [5a0384d]
- Updated dependencies [1b83f8c]
- Updated dependencies [04792aa]
- Updated dependencies [d64537a]
- Updated dependencies [01e1b69]
- Updated dependencies [35325a9]
- Updated dependencies [4d41f15]
  - @authtempo/core@0.2.0

## 0.1.1

### Patch Changes

- Updated dependencies
  - @authtempo/core@0.1.1

## 0.1.0

### Minor Changes

- b8b54a4: The types of the password calls follow core's sign-up proof. Each `password.signUp` answer holds `signUpProof`. `password.verifyEmail` and `password.verifyCode` answer `passwordKept`. `password.verifyCode`, `password.resendVerification`, and `password.signIn` take `signUpProof`. A native app passes the proof of its sign-up, or the confirm deletes the password. So a native app confirms by `verifyCode`. A native app's `verifyEmail` call carries no proof cookie, and its answer holds no token. So the app keeps no session and no password.
- 108fbf5: Add the error codes `body_too_large` (413) and `body_busy` (503). Core reads at most the cap of each route of a request body, and refuses a longer body before any parse. The cap is 64 KiB, 256 KiB for the Apple callback, and 8 MiB for the two SSO connection writes. A JSON body nested deeper than 16 or with more than 4096 items answers `invalid_body` before the parse. A form body of more than 128 pairs gets the refusal of a bad form before the parse, at the SAML ACS too. A SCIM body nested deeper than 16 or with more than 65536 items answers 400 `invalidSyntax` before the parse. The body reads of the routes with a cap above 64 KiB hold at most 16 MiB at once in one isolate. A read past it answers `body_busy` (503) with `Retry-After`. The compatibility package reads each request body with core's capped reader, at the cap of the core route of the path. Past that cap it answers `PAYLOAD_TOO_LARGE` (413) at its first read. Past the budget of the large reads it answers `SERVICE_UNAVAILABLE` (503). Before its read of an SSO connection write, it runs core's limit of the SSO manager writes of the user. Core counts that write once. Add the error code `body_timeout` (408). A body read above the floor stops when it gets no bytes for 10 s. It also stops when it runs past the time of its cap at 128 KiB per second, at least 10 s. Both answer `body_timeout`. One client holds at most 4 MiB of the budget of the large reads, or the cap of its read when that is more. The compatibility package answers `REQUEST_TIMEOUT` (408). The budget has two halves of 8 MiB that do not lend bytes to each other. The large reads of signed-in users use one half, and every other large read uses the other. One IP holds at most 4 MiB of its half, and a user may hold the cap of its read. A request with no client IP takes no share of its own, and counts in the anonymous half only. A signed-in user runs one large body read at a time, and a second answers `body_busy` (503) before any byte. The large read of a signed-in user must arrive at 256 KiB per second or more, so an SSO connection write gets 32 s. Core allows 6 large reads of one user per hour, on the new limit `sso-large-read:user`, and answers `rate_limited` (429) past it. The compatibility package counts that limit before its own read of an SSO connection write, and core counts the write once. A request with no client IP now takes the 4 MiB share of one IP. One caller with no header cannot fill the anonymous half. `ipKey` gives a text that is not an IP the key `text:` and the text. So no header text takes the key `unknown` of a request with no IP. A SCIM body read that stalls answers 408 in the SCIM error form, not core's JSON form. The Apple callback form post counts on the new limit `social-callback:ip` before its read, and answers `rate_limited` past it. The compatibility package reads each SSO connection write once. It clones a POST body only on the four password paths that read the copy. An SSO connection write whose large read cannot start answers `body_busy` (503) before the limits of its user, and counts on neither. A read cannot start while its user runs one, or while the user half has no room for its declared length. So a client that sends it again after `Retry-After` keeps its writes of the hour. The compatibility package checks the same before its own count. A write with no declared length that starts counts at its start, and can then get `body_busy` at its first chunk. The request event of a SCIM 503 now carries the code `body_busy`. The request events of a SCIM 408 and a SCIM 413 carry `body_timeout` and `body_too_large`. An SSO connection write whose large read takes more than 8 s spends the rest of its user's window of `sso-large-read:user`. It spends at each end of the read: whole, 408, 413 past the cap, a 503 during the read, or a closed socket. The spend lands in the window in which the read ends. Until that window ends, both SSO connection writes of the user answer `rate_limited` (429) before any byte. A write that ends within 8 s spends nothing. The compatibility package spends the same at its own read.
- f9781f3: The two SSO connection writes name their row in the query. `POST /sso/connections/create` takes `organizationId` in its query, and `POST /sso/connections/update` takes `id` in its query. The body holds the other fields, and a body that carries the id answers `invalid_body`. So the manager guard runs before the body read. An account that manages no organization reads no large body: each of its writes to these two routes gets a refusal before any byte. The refusal is the 403 of the manager guard, or an earlier one, such as 401, 503, 429, 400, or 404. `POST /sso/connections/delete` reads its body first, at most 64 KiB, and then runs the manager guard. The client sends the query for you, so `sso.connections.create` and `sso.connections.update` keep their inputs. The compatibility package runs the same guard before its own read of these two paths. Before it reads `/sso/register` or `/sso/update-provider`, it checks that the caller can manage some organization.

### Patch Changes

- 48a2484: Each package names its Node floor in `engines` and lists `CHANGELOG.md` in `files`. The floor is Node 22, or the higher floor that the package already had.
- 48a2484: Core and the client declare vitest as an optional peer dependency. Their conformance kits import vitest, so a kit now loads in the test run of an adapter, a limiter, or an SDK. An app that does not run a kit installs nothing new.
- Updated dependencies [552820d]
- Updated dependencies [8a8c319]
- Updated dependencies [7762d73]
- Updated dependencies [39e5ca1]
- Updated dependencies [0347b96]
- Updated dependencies [b8b54a4]
- Updated dependencies [e239c83]
- Updated dependencies [28f0699]
- Updated dependencies [b6da6a3]
- Updated dependencies [552820d]
- Updated dependencies [abf1b79]
- Updated dependencies [f82781f]
- Updated dependencies [d9fe45b]
- Updated dependencies [30e85d8]
- Updated dependencies [a1c5ad8]
- Updated dependencies [48a2484]
- Updated dependencies [108fbf5]
- Updated dependencies [8953ed5]
- Updated dependencies [f9781f3]
- Updated dependencies [ba9405b]
- Updated dependencies [48a2484]
- Updated dependencies [d3cc382]
  - @authtempo/core@0.1.0
