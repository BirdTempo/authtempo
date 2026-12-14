# @authtempo/compat-better-auth

## 0.11.0

### Patch Changes

- Updated dependencies [ebc2bc0]
- Updated dependencies [317b87e]
  - @authtempo/core@0.11.0
  - @authtempo/adapter-d1@0.11.0
  - @authtempo/adapter-postgres@0.11.0
  - @authtempo/adapter-sqlite@0.11.0
  - @authtempo/client@0.11.0
  - @authtempo/handoff@0.11.0

## 0.10.0

### Patch Changes

- @authtempo/adapter-d1@0.10.0
  - @authtempo/adapter-postgres@0.10.0
  - @authtempo/adapter-sqlite@0.10.0
  - @authtempo/client@0.10.0
  - @authtempo/core@0.10.0
  - @authtempo/handoff@0.10.0

## 0.9.0

### Patch Changes

- Updated dependencies [7a7455a]
  - @authtempo/core@0.9.0
  - @authtempo/adapter-d1@0.9.0
  - @authtempo/adapter-postgres@0.9.0
  - @authtempo/adapter-sqlite@0.9.0
  - @authtempo/client@0.9.0
  - @authtempo/handoff@0.9.0

## 0.8.0

### Minor Changes

- 5a93c79: `BETTER_AUTH_CODES` maps the three new approval codes of core: `approval_presence_required` to `APPROVAL_PRESENCE_REQUIRED`, `approval_presence_failed` to `APPROVAL_PRESENCE_FAILED`, and `approval_presence_unavailable` to `APPROVAL_PRESENCE_UNAVAILABLE`. Each keeps the HTTP status of core.
- 906c25c: `BETTER_AUTH_CODES` maps the two new passkey proof codes of core: `passkey_proof_required` to `PASSKEY_PROOF_REQUIRED`, and `passkey_proof_failed` to `PASSKEY_PROOF_FAILED`. Each keeps the HTTP status of core, 403. `passkey.addPasskey` and `passkey.deletePasskey` of the compat client call the client of authtempo, so they run the passkey proof by themselves.

### Patch Changes

- Updated dependencies [5a93c79]
- Updated dependencies [906c25c]
- Updated dependencies [5a93c79]
- Updated dependencies [906c25c]
  - @authtempo/client@0.8.0
  - @authtempo/core@0.8.0
  - @authtempo/handoff@0.8.0
  - @authtempo/adapter-d1@0.8.0
  - @authtempo/adapter-postgres@0.8.0
  - @authtempo/adapter-sqlite@0.8.0

## 0.7.0

### Minor Changes

- cca15ef: Breaking: compat migration 0019 serves core's schema version 22. It adds `trip_due_at` and `trip_owed` to `ta_agent_grant`, nullable with no default, so each grant of compat 18 owes no trip signal. It adds an index on `trip_due_at`. It adds the table `ta_agent_approval`, with no unique key, and with two indexes on (`grant_id`, `expires_at`) and (`user_id`, `expires_at`). No column of the new table has a default. The migration changes no Better Auth row. The text names `ta_` tables only, so it is the same for every naming and for both D1 variants. The new export is `compatMigration0019Sql`. Apply 0019 first, then deploy core 0.7. Do not run core 0.6.0 on the database after core 0.7 used it, also not in a gradual rollout or an old cron Worker.
  
  The storage refuses a database at compat 18. Core 0.6.0 deletes grant rows and keeps their approval rows, and no later step deletes those rows. A rollout where 0.6.0 and 0.7 run on one database at the same time has the same effect as a return to 0.6.0. After either, when each process runs 0.7, delete each row of `ta_agent_approval` whose `grant_id` names no row of `ta_agent_grant`, one time.
  
  Better Auth has no approval of an agent action. `agentApproval` is core's own table in a compat database, as `agentGrant` is. No foreign key names it, so a user delete on the Better Auth tables does not delete its rows. The account delete keeps them, and the sweep removes them.
  
  The CLI knows schema version 22 and compat version 19. `authtempo migrate --target d1 --tables compat` copies 0019. `authtempo generate` writes the new table, the two new columns, and the three new indexes.

### Patch Changes

- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
  - @authtempo/adapter-d1@0.7.0
  - @authtempo/adapter-postgres@0.7.0
  - @authtempo/adapter-sqlite@0.7.0
  - @authtempo/core@0.7.0
  - @authtempo/client@0.7.0
  - @authtempo/handoff@0.7.0

## 0.6.0

### Minor Changes

- daa9fd9: Breaking: compat migration 0018 serves core's schema version 21. It adds `seq` to `ta_agent_grant`, not null with the default 0, so each grant of compat 17 reads 0: no receipt. It adds `tainted_at` and `tainted_by` to `ta_agent_grant`, nullable with no default, so each grant of compat 17 reads clean. It adds the table `ta_agent_receipt`, with a unique key on `grant_id` and `seq` and two indexes. It adds the table `ta_agent_canary`, with a unique key on `value_hash` and two indexes. No column of the two new tables has a default. The migration changes no Better Auth row. The text names `ta_` tables only, so it is the same for every naming. The new export is `compatMigration0018Sql`.
  
  Apply 0018 before you deploy core at version 21. The storage refuses a database at compat 17.
  
  Better Auth has no receipt and no canary. `agentReceipt` and `agentCanary` are core's own tables in a compat database, as `agentGrant` is. No foreign key names them, so a user delete on the Better Auth tables does not delete their rows. The account delete keeps them, and the sweep removes them.
  
  The CLI knows schema version 21 and compat version 18. `authtempo migrate --target d1 --tables compat` copies 0018, and `authtempo generate` writes the two new tables and the three new columns.

### Patch Changes

- Updated dependencies [3883603]
- Updated dependencies [d232de0]
- Updated dependencies [13ccdba]
- Updated dependencies [70bac44]
- Updated dependencies [1a52ec0]
- Updated dependencies [6b6a94f]
- Updated dependencies [16cd884]
- Updated dependencies [f4ab267]
  - @authtempo/adapter-d1@0.6.0
  - @authtempo/adapter-postgres@0.6.0
  - @authtempo/adapter-sqlite@0.6.0
  - @authtempo/core@0.6.0
  - @authtempo/client@0.6.0
  - @authtempo/handoff@0.6.0

## 0.5.0

### Patch Changes

- Updated dependencies [17997c7]
- Updated dependencies [de544ed]
  - @authtempo/core@0.5.0
  - @authtempo/adapter-d1@0.5.0
  - @authtempo/adapter-postgres@0.5.0
  - @authtempo/adapter-sqlite@0.5.0
  - @authtempo/client@0.5.0
  - @authtempo/handoff@0.5.0

## 0.4.2

### Patch Changes

- 4f7b709: The SQLite limiter works with `node:sqlite` on Node 22.13 to 22.19, 23.4 to 23.11, and 24.0 to 24.6. There each sign-in failed, also over the SQLite storage of `@authtempo/compat-better-auth`. In your own SQL on `driver.db` of `@authtempo/adapter-sqlite/node`, use plain `?` or `?1` to `?N`, and do not mix them.
- Updated dependencies [4f7b709]
  - @authtempo/adapter-sqlite@0.4.2
  - @authtempo/adapter-d1@0.4.2
  - @authtempo/adapter-postgres@0.4.2
  - @authtempo/client@0.4.2
  - @authtempo/core@0.4.2
  - @authtempo/handoff@0.4.2

## 0.4.1

### Patch Changes

- Updated dependencies [9f1cbda]
  - @authtempo/core@0.4.1
  - @authtempo/adapter-d1@0.4.1
  - @authtempo/adapter-postgres@0.4.1
  - @authtempo/adapter-sqlite@0.4.1
  - @authtempo/client@0.4.1
  - @authtempo/handoff@0.4.1

## 0.4.0

### Minor Changes

- 17d7f4e: Breaking: compat migration 0017 serves core's schema version 20. It adds `taClient` to Better Auth's `session` table, nullable with no default and no fill. The mapping reads it as core's field `client`, so a session of compat 16 reads null. The migration changes no row. The text names the session table, so tables with other names take the text of the new export `compatMigration0017Sql`.
  
  Apply 0017 before you deploy core at version 20. The storage refuses a database at compat 16.
  
  The CLI knows schema version 20 and compat version 17. `authtempo migrate --target d1 --tables compat` copies 0017, and `authtempo generate` writes the new column.
- e0d6afe: Breaking: createHandoff sends a state and refuses a returned URL without the same state. Use a core of the same version.
  
  Each `signIn()` makes a new state of 43 base64url characters and sends it on the start URL. The returned URL must hold one `state`, equal to the sent state byte for byte. A returned URL with no state, an empty state, two states, or another state answers the new code `state_mismatch`, and no redeem call happens. `HandoffCode` gets `state_mismatch`.
  
  `createHandoff` takes `client`, the label of the API's `handoff.clients`. The start URL sends it as one `client` parameter. A label that does not match `^[a-z0-9-]{1,32}$`, an empty one included, throws at construction. `startUrl(challenge, state?)` adds `state` only when given.
  
  The compat client answers `state_mismatch` with `INVALID_REDIRECT_URL` and status 403, as it answers `redirect_mismatch`.

### Patch Changes

- cbf24d1: `magicLink: false` now turns the magic link off. A config with no `magicLink` key works as before.
  
  - The three link routes do not mount. A request gets the answer of a route that does not exist: 404 `not_found`.
  - `api.requestMagicLink` and `api.verifyMagicLink` answer `not_found`. They send no mail and write no row.
  - Core's sign-in page, for the handoff and for the sign-in step of the OAuth provider, shows no link form and has no link script.
  - The OpenAPI tag `magicLink` names the config key `magicLink`, with the default on.
  - The link life and the confirm page keep their defaults. The password verify link, the address change, the invitation page, and the handoff start read them.
  - The last-credential guard counts a verified address only while a mail signs in. With `magicLink: false` and `emailOtp: false`, the delete of the last passkey answers 409 `last_credential`.
  
  `@authtempo/compat-better-auth`: no change of behaviour. Two comments now state the rule.
- 0418a8f: Core refuses a passkey whose key algorithm is outside `passkey.algorithms`. The new error code is `passkey_algorithm` (400), and the new event is `passkey.algorithm_refused` with the field `ceremony`. Core gives the list to the seam at the registration options and at the registration verify. After the seam, core reads the algorithm of the new key itself, so a registration and a passkey sign-up outside the list store nothing. Before each signature check, core reads the algorithm of the stored key. So a passkey stored before the list was set cannot sign in, and its counter does not move. A key whose algorithm the seam cannot read is refused too. The re-authentication answers `passkey_failed` for such a passkey, and the second factor answers its own failure. The client has a text for `passkey_algorithm`. The compat package maps it to `PASSKEY_ALGORITHM`; it sets no list, so no compat route answers it. With no list, nothing changes.
- Updated dependencies [5ad9350]
- Updated dependencies [f3cfe30]
- Updated dependencies [7a064d3]
- Updated dependencies [7e5dc99]
- Updated dependencies [4f3e51c]
- Updated dependencies [cbf24d1]
- Updated dependencies [0418a8f]
- Updated dependencies [da3f7ba]
- Updated dependencies [733c70a]
- Updated dependencies [4908561]
- Updated dependencies [6470f5b]
- Updated dependencies [e0d6afe]
  - @authtempo/adapter-d1@0.4.0
  - @authtempo/adapter-postgres@0.4.0
  - @authtempo/adapter-sqlite@0.4.0
  - @authtempo/client@0.4.0
  - @authtempo/core@0.4.0
  - @authtempo/handoff@0.4.0

## 0.3.0

### Minor Changes

- 1504884: Compat migration 0016 serves core's schema version 19. It adds the table `ta_agent_grant`, with a unique key on `path` and seven indexes. It adds `grant_id` to `ta_oauth_token`, nullable with no default, with an index. It adds `delegate_at` to `ta_oauth_consent`, nullable with no default. No column of the new table has a default, and the migration changes no row. The text names `ta_` tables only, so it is the same for every naming. The new export is `compatMigration0016Sql`.
  
  Apply 0016 before you deploy core at version 19.
  
  Better Auth has no agent grant. `agentGrant` is core's own table in a compat database, as `oauthToken` is.
  
  The CLI knows schema version 19 and compat version 16. `authtempo migrate --target d1 --tables compat` copies 0016, and `authtempo generate` writes the new table and column.

### Patch Changes

- Updated dependencies [7f8b440]
- Updated dependencies [fd2cb6f]
- Updated dependencies [d05637e]
- Updated dependencies [7198cae]
- Updated dependencies [655f2fc]
- Updated dependencies [a9d839c]
- Updated dependencies [412799f]
- Updated dependencies [0098c6f]
  - @authtempo/adapter-d1@0.3.0
  - @authtempo/adapter-postgres@0.3.0
  - @authtempo/adapter-sqlite@0.3.0
  - @authtempo/core@0.3.0
  - @authtempo/client@0.3.0
  - @authtempo/handoff@0.3.0

## 0.2.0

### Minor Changes

- d2be91f: Compat migration 0014 serves core's schema version 17. It adds `ta_sso_setup_link`, `ta_sso_test_run`, and `ta_sso_setup_session`. It adds `draft` (default false), `version` (default 1), and `setup_link_id` to `ta_sso_connection`, `setup_link_id` to `ta_sso_domain`, and `pending` (default false) and `setup_link_id` to `ta_scim_token`. It changes no row. The text names `ta_` tables only, so it is the same for every naming. The new export is `compatMigration0014Sql`.
  
  Apply 0014 before you deploy core at version 17.
  
  The CLI knows schema version 17 and compat version 14. `authtempo migrate --target d1 --tables compat` copies 0014, and `authtempo generate` writes the three new models.
- c657924: Compat migration 0015 serves core's schema version 18. It adds `organization_id` to `ta_operator_audit`. It adds `certificate_ends_at`, `expiry_stage`, `expiry_notice_at`, `last_success_at`, `last_failure_at`, and `last_failure_step` to `ta_sso_connection`. It adds `expiry_stage` and `expiry_notice_at` to `ta_scim_token` and `ta_sso_setup_link`. Each new column is nullable with no default, and the migration changes no row. The text names `ta_` tables only, so it is the same for every naming. The new export is `compatMigration0015Sql`.
  
  Apply 0015 before you deploy core at version 18.
  
  The shim refuses a Better Auth `ac` resource named `audit`, as it refuses `apiToken`. Core 18 owns `audit`, the organization audit. Give the app's resource another name. Core ignores the `audit` key of each stored row of `organizationRole.permission`, so an old dynamic role grants no `audit:read`. A role create or update that names `audit` answers `INVALID_RESOURCE`.
  
  The role `owner` now holds core's `audit:read`, as core's owner rank does. So an owner reads `GET /organizations/audit`, and each other role gets `forbidden_rank`. A role statement that names `audit` is refused at start.
  
  The CLI knows schema version 18 and compat version 15. `authtempo migrate --target d1 --tables compat` copies 0015, and `authtempo generate` writes the new columns.
- 1a22e8a: Breaking: core reads the old session cookie `tempo_session` no more, and the router does not move it.
  
  Version 0.1 read `tempo_session` when a request had no `__Host-tempo_session`, and moved the token to the new name. That read is gone. A browser that holds only the old cookie signs in again. The Better Auth shim and the proxy of `@authtempo/next` read the old name no more.
  
  `@authtempo/core/credentials` no longer exports `LEGACY_COOKIE_NAME`. `sessionCookieNames()` answers `{ cookieName }` only, and `readSessionToken` reads no `legacyCookieName`. The resolved config has no `legacyCookieName`.
  
  A sign-out clears the session cookie only. `LEGACY_SESSION_COOKIE` stays: the config refuses that name for each other cookie of core, and the Expo storage key of the shim holds it.
- f6ce98f: The peer range of `postgres` is now `^3.4.9 || ^4.1.1`. An app can bring postgres.js 4.1.1 or later. The tests of both packages run on 3.4.9 and on 4.1.1.
  
  Versions 4.0.0 and 4.1.0 are outside the range. 4.1.0 sends a query through Hyperdrive that never answers. Before 4.1.1, a late statement of `sql.begin` can write after a rollback.
  
  Each function of the adapter now takes a `PostgresClient`, a type of the adapter that names only the calls it makes. The `Sql` types of the two majors do not fit each other, and the client of each major fits this type. The compat storage takes the same type.
  
  The Worker example for Postgres uses 4.1.1 and has a test that runs it in workerd. No test runs the Hyperdrive service yet.
  
  `authtempo init --stack workers-postgres` copies that example. So a new app of that stack gets `postgres` 4.1.1 and the workerd test. The CLI itself still connects with 3.4.9.
  
  Major 4 of postgres.js changes how the driver types a parameter. Read its upgrade guide for your own queries on the same client.

### Patch Changes

- e386ff8: The expiry notice reads the owners of an organization of exactly 100 members in full. Before, the sweep wrote a false `notice.mail_failed` with a `RangeError` for such an organization. A member or invitation act in an impersonation now writes the operator as the actor, with `data.platform: true`. This applies to the core routes and to `auth.api.cancelInvitation` of the Better Auth compat layer. The organization audit shows such an act as `platform`, with no IP and no user agent. Before, a core route showed the IP and the user agent of the operator as an act of the member. The compat cancel named the member as the actor. `auth.api.revokeInvitation` takes a new `session` option: the session of the caller, which picks the audit actor only and changes no other step. `auth.api.inviteMember` takes a new `session` option too: a session of an impersonation gets `impersonation_session` with status 403, as `POST /organizations/invite` answers it. `auth.api.createInvitation` of the compat layer passes the session, so it refuses an impersonation with the code `FORBIDDEN` and writes nothing.
- 227d5c6: The in-process token writes now refuse a session of an impersonation, as their routes do. `auth.api.tokens.create` and `auth.api.tokens.update`, and `auth.api.organizationTokens.create`, `update`, and `revoke`, answer `impersonation_session` with status 403 for such a session. They make no token, change no token, and write no audit row. Before, an operator who acted as a member could make a token that outlived the impersonation. The organization audit then named the member as the actor. `auth.api.organizationTokens.revoke` takes a new `session` option. In the Better Auth compat layer, `createApiKey` and `updateApiKey` pass the session of the headers, for a user key and for an organization key. `deleteApiKey` passes it for an organization key. So these calls refuse an impersonation with the code `FORBIDDEN`. `deleteApiKey` of a user key does not refuse an impersonation, as its core route does not. `updateApiKey` of each key, and `deleteApiKey` of an organization key, now also use the session proof rule of plan 12p, as the routes do. So a session from before the proof of its address gets `email_unverified`. A server call that names `userId` and has no headers works as before.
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
- Updated dependencies [c79bf6c]
- Updated dependencies [996480b]
- Updated dependencies [45bcab6]
- Updated dependencies [41ad872]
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
- Updated dependencies [1a22e8a]
- Updated dependencies [f6ce98f]
- Updated dependencies [01e1b69]
- Updated dependencies [35325a9]
- Updated dependencies [4d41f15]
  - @authtempo/core@0.2.0
  - @authtempo/adapter-d1@0.2.0
  - @authtempo/adapter-postgres@0.2.0
  - @authtempo/adapter-sqlite@0.2.0
  - @authtempo/client@0.2.0
  - @authtempo/handoff@0.2.0

## 0.1.1

### Patch Changes

- Updated dependencies
  - @authtempo/core@0.1.1
  - @authtempo/adapter-d1@0.1.1
  - @authtempo/adapter-postgres@0.1.1
  - @authtempo/adapter-sqlite@0.1.1
  - @authtempo/client@0.1.1
  - @authtempo/handoff@0.1.1

## 0.1.0

### Minor Changes

- 552820d: Breaking: a storage adapter must have two new port calls, `deleteRows` and `keep`. An adapter of your own fails the type check until it adds them.
  
  `deleteRows(model, where)` deletes the rows that match and answers them. A row that another caller removed first is not in the answer. D1, SQLite, and Postgres run one `DELETE … RETURNING`. MySQL reads the ids, reads the rows under their locks by id, and deletes them by id, in one transaction.
  
  `keep()` makes the writes of the open transaction so far final, so a later throw undoes only the later writes. D1, SQLite, and the memory store drop their undo entries so far and answer true. Postgres and MySQL isolate the open transaction, so there it does nothing and answers false. The conformance suite holds both calls on every store, with the option `deleteRowsStatements` for MySQL. The storage of the Better Auth tables answers each row of `deleteRows` in the shape that a read gives.
- 48a2484: Export `BETTER_AUTH_RANGE` and `inRange`. The range names the Better Auth versions that the package answers, `>=1.7.7 <1.8.0`. The advisory GHSA-965c-763c-88jm affects Better Auth `>=1.4.0-beta.18 <1.7.7`, so the range starts at 1.7.7. The package manifest holds the same range in `authtempo.betterAuth`.
- b8b54a4: A confirm of a password sign-up keeps the password only with core's sign-up proof, the HttpOnly cookie `__Host-tempo_signup` that the sign-up sets. A confirm from another browser deletes the password. The person then sets a first password through `/password/change`.
  
  The verify-email path of the email code plugin passes the request's cookie to core, and its answer gains `passwordKept`.
  
  `api.signUpEmail` answers the proof as `signUpProof`, a member that Better Auth does not have. A server call has no cookie jar, so the app sets the cookie from it. The answer for a taken address holds a proof of the same form. `api.signInEmail` and `api.sendVerificationEmail` read the cookie from `headers`, so a new verify link keeps the proof.
  
  Breaking: an app that signs up on the server and does not set the cookie loses the password at the confirm.
  
  Breaking: a compat native app, such as an Expo app, loses the sign-up's password at the confirm. The compat client keeps no proof, because its sign-up answer is Better Auth's `{ token, user }`. It has no code confirm either. The person then sets a first password through `/password/change`.
- 762c5c3: Compat migration 0013 serves core's schema version 16. It adds `taProved` to Better Auth's `session` table, NOT NULL with the default false. Then it sets true on each session whose user has a verified address. A placeholder address of Better Auth counts as no address. A session of a user with no address, or with an unverified address, reads false. A user with no address signs in again for verified powers. A user with an unverified address proves it first. The fill also sets true on a session that Better Auth made before the proof of the address. Better Auth 1.7.2 and 1.7.7, read 2026-11-04, end no session when the email verification link proves an address. So the fill makes no session stronger than before.
  
  Apply 0013 before you deploy core at version 16. A verified user's session that a Worker of core 15 writes after 0013 ends at its next use, so the person signs in again. Tables with other names take the text of the new export `compatMigration0013Sql`.
- d9fe45b: Breaking: core's cap of the sessions of one user now holds under the shim. The cap is 100 live sessions of a user, and a sign-in past the cap ends the oldest session of the user. Sign-ins at once can leave more until the next sign-in, as core's changeset says. Better Auth has no cap. The new setting `authtempo.sessionMaxPerUser` maps to core's `session.maxPerUser` and takes 1 to 1000. Another value is refused at start.
- f513359: Breaking: `/sso/delete-provider`, `/sso/request-domain-verification`, `/sso/verify-domain`, and `/sso/get-provider` answer 401 `UNAUTHORIZED` to a caller with no session. The old answer was 404 `NOT_FOUND` for an unknown provider, and 400 `VALIDATION_ERROR` for a request with no `providerId`. Sign in before you call these paths.
  
  Breaking: a ban of the caller's own user answers 400 `YOU_CANNOT_BAN_YOURSELF`, as Better Auth does. The old status was 409. Read 400 for this code.
  
  These four SSO paths read the session before any byte of the body. A caller with no session token, or a malformed one, gets 401 with no storage read. A well-formed token that names no session costs one session lookup before the 401. A signed-in caller still gets 404 for an unknown provider. Each SSO path of the shim reads the session with no write. So core's own route does the due sliding refresh, and the answer carries the renewed session cookie.
  
  The SQLite storage turns the foreign keys on for every driver, so a user delete deletes the user's child rows, as on D1. Then it reads the key back. While the key reads 0, each call answers `config_mismatch`: SQLite ignores the pragma inside an open transaction of the app.
- 108fbf5: Add the error codes `body_too_large` (413) and `body_busy` (503). Core reads at most the cap of each route of a request body, and refuses a longer body before any parse. The cap is 64 KiB, 256 KiB for the Apple callback, and 8 MiB for the two SSO connection writes. A JSON body nested deeper than 16 or with more than 4096 items answers `invalid_body` before the parse. A form body of more than 128 pairs gets the refusal of a bad form before the parse, at the SAML ACS too. A SCIM body nested deeper than 16 or with more than 65536 items answers 400 `invalidSyntax` before the parse. The body reads of the routes with a cap above 64 KiB hold at most 16 MiB at once in one isolate. A read past it answers `body_busy` (503) with `Retry-After`. The compatibility package reads each request body with core's capped reader, at the cap of the core route of the path. Past that cap it answers `PAYLOAD_TOO_LARGE` (413) at its first read. Past the budget of the large reads it answers `SERVICE_UNAVAILABLE` (503). Before its read of an SSO connection write, it runs core's limit of the SSO manager writes of the user. Core counts that write once. Add the error code `body_timeout` (408). A body read above the floor stops when it gets no bytes for 10 s. It also stops when it runs past the time of its cap at 128 KiB per second, at least 10 s. Both answer `body_timeout`. One client holds at most 4 MiB of the budget of the large reads, or the cap of its read when that is more. The compatibility package answers `REQUEST_TIMEOUT` (408). The budget has two halves of 8 MiB that do not lend bytes to each other. The large reads of signed-in users use one half, and every other large read uses the other. One IP holds at most 4 MiB of its half, and a user may hold the cap of its read. A request with no client IP takes no share of its own, and counts in the anonymous half only. A signed-in user runs one large body read at a time, and a second answers `body_busy` (503) before any byte. The large read of a signed-in user must arrive at 256 KiB per second or more, so an SSO connection write gets 32 s. Core allows 6 large reads of one user per hour, on the new limit `sso-large-read:user`, and answers `rate_limited` (429) past it. The compatibility package counts that limit before its own read of an SSO connection write, and core counts the write once. A request with no client IP now takes the 4 MiB share of one IP. One caller with no header cannot fill the anonymous half. `ipKey` gives a text that is not an IP the key `text:` and the text. So no header text takes the key `unknown` of a request with no IP. A SCIM body read that stalls answers 408 in the SCIM error form, not core's JSON form. The Apple callback form post counts on the new limit `social-callback:ip` before its read, and answers `rate_limited` past it. The compatibility package reads each SSO connection write once. It clones a POST body only on the four password paths that read the copy. An SSO connection write whose large read cannot start answers `body_busy` (503) before the limits of its user, and counts on neither. A read cannot start while its user runs one, or while the user half has no room for its declared length. So a client that sends it again after `Retry-After` keeps its writes of the hour. The compatibility package checks the same before its own count. A write with no declared length that starts counts at its start, and can then get `body_busy` at its first chunk. The request event of a SCIM 503 now carries the code `body_busy`. The request events of a SCIM 408 and a SCIM 413 carry `body_timeout` and `body_too_large`. An SSO connection write whose large read takes more than 8 s spends the rest of its user's window of `sso-large-read:user`. It spends at each end of the read: whole, 408, 413 past the cap, a 503 during the read, or a closed socket. The spend lands in the window in which the read ends. Until that window ends, both SSO connection writes of the user answer `rate_limited` (429) before any byte. A write that ends within 8 s spends nothing. The compatibility package spends the same at its own read.
- f9781f3: The two SSO connection writes name their row in the query. `POST /sso/connections/create` takes `organizationId` in its query, and `POST /sso/connections/update` takes `id` in its query. The body holds the other fields, and a body that carries the id answers `invalid_body`. So the manager guard runs before the body read. An account that manages no organization reads no large body: each of its writes to these two routes gets a refusal before any byte. The refusal is the 403 of the manager guard, or an earlier one, such as 401, 503, 429, 400, or 404. `POST /sso/connections/delete` reads its body first, at most 64 KiB, and then runs the manager guard. The client sends the query for you, so `sso.connections.create` and `sso.connections.update` keep their inputs. The compatibility package runs the same guard before its own read of these two paths. Before it reads `/sso/register` or `/sso/update-provider`, it checks that the caller can manage some organization.

### Patch Changes

- a1c5ad8: The D1 adapter has `undoOnlyWhile` on each transaction. The undo of a delete under it is one `INSERT ... SELECT ... WHERE EXISTS` statement, so the check adds no query. A second condition joins the first in that statement, so it adds no query either. It also has `deleteOnlyWhile`, one `DELETE ... AND EXISTS (...) RETURNING` statement, so that check adds no query either. The SQLite adapter runs the same code, so it has the call too. The D1 and SQLite storages of the Better Auth tables also run that code. Their statements build the same guarded insert and the same guarded delete.
- abf1b79: `/sign-in/social` with an ID token takes its list of providers from core. A provider outside that list answers 501 `NOT_SUPPORTED`, and the message names the providers of core's list.
- d4bc280: `toNodeHandler` gives core the request body as a stream with `duplex: "half"`, so the cap of each route bounds the bytes that the route reads. Before, the handler read every body byte into memory before the shim ran. So an anonymous caller on an SSO path got no 401 until the whole body came, and a body of 16 MiB was held whole.
  
  A request that fails, such as one whose client drops the body, now closes its socket and throws nothing. Before, that rejection ended a `node:http` server.
- 28f0699: `listUserAccounts` and `/list-accounts` skip the pending identity row of an import, whose provider is `pending$<provider>`. `unlinkAccount` answers `ACCOUNT_NOT_FOUND` for such a row. The import writes the row under its hold and makes it live after its last check.
- 3f1c11c: Ship the Postgres text of each compat migration in `migrations/postgres/`, for the default table names. Each file holds the step that `migrate()` runs on Postgres, so a reader can read each shipped step before a migration.
- 30e85d8: Better Auth's `createApiKey` with headers now passes the session of the headers to core. So a session made before the proof of its address makes no key. A server call with `userId` and no headers keeps the rule of the user row. The enable of TOTP passes the session to the TOTP setup of core.
- 0347b96: A claim of an address now takes its first statement, then deletes every row that a sign-in trusts, then marks the address verified. It ends the sessions last. The rows are the identities, the passwords, the passkeys, the passkey challenges, and the handoff codes. So a sign-in that reads the user after the flag finds its row gone and opens no session. A sign-in that read the user before the flag holds an unproved session, and the claim's session delete removes it.
  
  The first statement decides a race of two claims of one user, so a lost claim writes nothing. On Postgres and MySQL it is the hold: an update of the user row while it is unverified, which takes the row lock first. On D1, the SQLite drivers, and the memory store it is the lease: a `claim-lease` verification row of the user. A second claim meets the lease and writes nothing. On D1 a second claim answers 409 `conflict` at once. On the SQLite drivers and the memory store a second claim waits 100 milliseconds before each of its three retries. A retry after the rival ended signs the user in. A retry of a sign-up confirm answers `invalid_token`, or `invalid_code` for a code, because the rival's claim deleted its password row. Else it answers 409 `conflict`. On Postgres and MySQL two proofs at once answer 200 and 200 with one claim. The hold waits, and the loser's retry signs in. A sign-up confirm that loses answers `invalid_token`, or `invalid_code` for a code. The lease lives 60 seconds, and the sweep deletes it then. The next claim takes a stale lease.
  
  The password sign-up, the uniform sign-up, and the social sign-up of a new user read the lease in their claim check, live or stale. Each of them created the user, so each lease of that user comes from a claim that started later. A claim can delete before their password or identity create, so that row never outlives the claim. Core exports that check from its root as `claimNotStarted`.
  
  The storage port gains the flag `isolated`. Postgres and MySQL set it true: the open transaction is isolated, and `keep` answers false in it. D1, the SQLite drivers, and the memory store set it false. The storage of the Better Auth tables takes the value of the adapter under it. The conformance suite holds the flag to `keep`.
  
  On D1 each claim sends one more query, the lease. A claim that takes a stale lease sends three more. The sign-ups above send one more query, the read of the lease.
- 49a63d9: Raise the Node floor in `engines` to 22.13. Each of the three packages needs a package with that floor: mcp needs the CLI, compat-better-auth needs the SQLite adapter, and import needs compat-better-auth.
- 48a2484: Each package names its Node floor in `engines` and lists `CHANGELOG.md` in `files`. The floor is Node 22, or the higher floor that the package already had.
- Updated dependencies [a1c5ad8]
- Updated dependencies [552820d]
- Updated dependencies [8a8c319]
- Updated dependencies [b8b54a4]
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
- Updated dependencies [db69d5f]
- Updated dependencies [f9781f3]
- Updated dependencies [ba9405b]
- Updated dependencies [48a2484]
- Updated dependencies [d3cc382]
  - @authtempo/adapter-d1@0.1.0
  - @authtempo/adapter-sqlite@0.1.0
  - @authtempo/core@0.1.0
  - @authtempo/adapter-postgres@0.1.0
  - @authtempo/client@0.1.0
  - @authtempo/handoff@0.1.0
