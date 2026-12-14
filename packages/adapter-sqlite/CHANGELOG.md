# @authtempo/adapter-sqlite

## 0.11.0

### Patch Changes

- Updated dependencies [ebc2bc0]
- Updated dependencies [317b87e]
  - @authtempo/core@0.11.0
  - @authtempo/adapter-d1@0.11.0

## 0.10.0

### Patch Changes

- @authtempo/adapter-d1@0.10.0
  - @authtempo/core@0.10.0

## 0.9.0

### Patch Changes

- Updated dependencies [7a7455a]
  - @authtempo/core@0.9.0
  - @authtempo/adapter-d1@0.9.0

## 0.8.0

### Patch Changes

- Updated dependencies [5a93c79]
- Updated dependencies [906c25c]
  - @authtempo/core@0.8.0
  - @authtempo/adapter-d1@0.8.0

## 0.7.0

### Minor Changes

- cca15ef: Breaking: schema version 22 adds the approvals of agent actions and the owed signal of a canary trip. `agentGrant` gets `tripDueAt` and `tripOwed`, and the model `agentApproval` is new. A storage adapter of your own stores them, and the conformance suite holds them. Migrate the database first, then deploy core 0.7. Do not run core 0.6.0 on the database after core 0.7 used it, also not in a gradual rollout or an old cron Worker.
  
  Apply `0022_schema_v22` on D1, SQLite, and Postgres, or `0010_schema_v22` on MySQL, before you deploy core at version 22. Each adapter refuses a database at version 21. Core 0.6.0 deletes grant rows and keeps their approval rows, and no later step deletes those rows. A rollout where 0.6.0 and 0.7 run on one database at the same time has the same effect as a return to 0.6.0. After either, when each process runs 0.7, delete each row of `ta_agent_approval` whose `grant_id` names no row of `ta_agent_grant`, one time.
  
  The migration adds `trip_due_at` and `trip_owed` to `ta_agent_grant`, nullable with no default. So a grant of version 21 reads null and null: it owes no trip signal. It adds an index on `trip_due_at` for the sweep. It adds the table `ta_agent_approval`, with no unique key, and with indexes on (`grant_id`, `expires_at`) and (`user_id`, `expires_at`). No column of the new table has a default. The migration changes no row. On MySQL the two column adds are one INSTANT step, and the index is a second step with no table rebuild. On Postgres the file holds a lock on `ta_agent_grant` until the commit, and the index build reads each grant row under that lock. So each grant read and write waits for that read. On D1 and SQLite the index build reads each grant row one time. On D1 the undo of a user create checks the new table, and it stays one statement.

### Patch Changes

- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
  - @authtempo/adapter-d1@0.7.0
  - @authtempo/core@0.7.0

## 0.6.0

### Minor Changes

- 3883603: Breaking: schema version 21 adds the receipts, the canaries, and the taint of the agent grants. `agentGrant` gets `seq`, `taintedAt`, and `taintedBy`, and the models `agentReceipt` and `agentCanary` are new. A storage adapter of your own stores them, and the conformance suite holds them.
  
  Apply `0021_schema_v21` on D1, SQLite, and Postgres, or `0009_schema_v21` on MySQL, before you deploy core at version 21. Each adapter refuses a database at version 20.
  
  The migration adds `seq` to `ta_agent_grant` as `NOT NULL` with the default 0, so a grant of version 20 reads 0. It adds `tainted_at` and `tainted_by`, nullable with no default, so a grant of version 20 reads null: clean. It adds the table `ta_agent_receipt`, with a unique key on (`grant_id`, `seq`) and keys on (`user_id`, `id`) and `created_at`. It adds the table `ta_agent_canary`, with a unique key on `value_hash` and keys on `grant_id` and `user_id`. It changes no row. On MySQL the three column adds are one INSTANT step. On Postgres the `ALTER` holds a lock on `ta_agent_grant` until the commit. On D1 the undo of a user create checks the two new tables, and it stays one statement.

### Patch Changes

- Updated dependencies [3883603]
- Updated dependencies [d232de0]
- Updated dependencies [13ccdba]
- Updated dependencies [70bac44]
- Updated dependencies [6b6a94f]
- Updated dependencies [16cd884]
- Updated dependencies [f4ab267]
  - @authtempo/adapter-d1@0.6.0
  - @authtempo/core@0.6.0

## 0.5.0

### Patch Changes

- Updated dependencies [17997c7]
- Updated dependencies [de544ed]
  - @authtempo/core@0.5.0
  - @authtempo/adapter-d1@0.5.0

## 0.4.2

### Patch Changes

- 4f7b709: The SQLite limiter works with `node:sqlite` on Node 22.13 to 22.19, 23.4 to 23.11, and 24.0 to 24.6. There each sign-in failed, also over the SQLite storage of `@authtempo/compat-better-auth`. In your own SQL on `driver.db` of `@authtempo/adapter-sqlite/node`, use plain `?` or `?1` to `?N`, and do not mix them.
- @authtempo/adapter-d1@0.4.2
  - @authtempo/core@0.4.2

## 0.4.1

### Patch Changes

- Updated dependencies [9f1cbda]
  - @authtempo/core@0.4.1
  - @authtempo/adapter-d1@0.4.1

## 0.4.0

### Minor Changes

- 5ad9350: Breaking: schema version 20 adds the client label of a session. `session` gets `client`. A storage adapter of your own stores this field, and the conformance suite holds it.
  
  Apply `0020_schema_v20` on D1, SQLite, and Postgres, or `0008_schema_v20` on MySQL, before you deploy core at version 20. Each adapter refuses a database at version 19.
  
  The migration adds the nullable column `client` to `ta_session`, with no default, no fill, and no index. On MySQL it is `TEXT`, and the column add is INSTANT. It changes no row. A session of version 19 reads null in `client`.

### Patch Changes

- Updated dependencies [5ad9350]
- Updated dependencies [7a064d3]
- Updated dependencies [7e5dc99]
- Updated dependencies [4f3e51c]
- Updated dependencies [cbf24d1]
- Updated dependencies [0418a8f]
- Updated dependencies [da3f7ba]
- Updated dependencies [733c70a]
- Updated dependencies [4908561]
- Updated dependencies [6470f5b]
  - @authtempo/adapter-d1@0.4.0
  - @authtempo/core@0.4.0

## 0.3.0

### Minor Changes

- 7f8b440: Breaking: schema version 19 adds the agent grants. The new model `agentGrant` holds the agent grants of one consent as a tree, with a unique `path`. `oauthToken` gets `grantId`. A storage adapter of your own stores these fields, and the conformance suite holds them.
  
  Apply `0019_schema_v19` on D1, SQLite, and Postgres, or `0007_schema_v19` on MySQL, before you deploy core at version 19. Each adapter refuses a database at version 18.
  
  The migration adds the table `ta_agent_grant` with its unique key on `path` and seven indexes. It adds the nullable column `grant_id` with no default, and its index. It adds the nullable column `delegate_at` to `ta_oauth_consent`, with no default and no index. No column of the new table has a default. It changes no row. A refresh row of version 18 reads null in `grantId`.

### Patch Changes

- Updated dependencies [7f8b440]
- Updated dependencies [fd2cb6f]
- Updated dependencies [7198cae]
- Updated dependencies [655f2fc]
- Updated dependencies [a9d839c]
- Updated dependencies [412799f]
- Updated dependencies [0098c6f]
  - @authtempo/adapter-d1@0.3.0
  - @authtempo/core@0.3.0

## 0.2.0

### Minor Changes

- c79bf6c: Breaking: schema version 17 adds the enterprise setup. The new models are `ssoSetupLink`, `ssoTestRun`, and `ssoSetupSession`. `ssoConnection` gets `draft`, `version`, and `setupLinkId`. `ssoDomain` gets `setupLinkId`. `scimToken` gets `pending` and `setupLinkId`. A storage adapter of your own stores these models and fields, and the conformance suite holds them.
  
  Apply `0017_schema_v17` on D1, SQLite, and Postgres, or `0005_schema_v17` on MySQL, before you deploy core at version 17. Each adapter refuses a database at version 16.
  
  The migration adds columns and tables and changes no row. `draft` and `pending` have the default false, and `version` has the default 1. So a connection of version 16 reads as no draft at version 1, and a token of version 16 reads as not pending.
- 996480b: Breaking: schema version 18 adds the organization audit and the expiry notices. `operatorAudit` gets `organizationId`. `ssoConnection` gets `certificateEndsAt`, `expiryStage`, `expiryNoticeAt`, `lastSuccessAt`, `lastFailureAt`, and `lastFailureStep`. `scimToken` and `ssoSetupLink` get `expiryStage` and `expiryNoticeAt`. A storage adapter of your own stores these fields, and the conformance suite holds them.
  
  Apply `0018_schema_v18` on D1, SQLite, and Postgres, or `0006_schema_v18` on MySQL, before you deploy core at version 18. Each adapter refuses a database at version 17.
  
  The migration adds nullable columns with no default, and four indexes. It changes no row. A row of version 17 reads null in each new field. An audit row from before version 18 keeps a null `organizationId`, so the organization audit does not show it.
  
  On Postgres, the file runs in one transaction. Reads and writes of the four tables wait until it commits, also the SSO sign-ins. The time grows with the size of `ta_operator_audit`, so run it in a quiet window. On MySQL, each column add is INSTANT, and each index is built in place while writes go on.

### Patch Changes

- Updated dependencies [c79bf6c]
- Updated dependencies [996480b]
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
  - @authtempo/adapter-d1@0.2.0

## 0.1.1

### Patch Changes

- Updated dependencies
  - @authtempo/core@0.1.1
  - @authtempo/adapter-d1@0.1.1

## 0.1.0

### Minor Changes

- 552820d: Breaking: a storage adapter must have two new port calls, `deleteRows` and `keep`. An adapter of your own fails the type check until it adds them.
  
  `deleteRows(model, where)` deletes the rows that match and answers them. A row that another caller removed first is not in the answer. D1, SQLite, and Postgres run one `DELETE … RETURNING`. MySQL reads the ids, reads the rows under their locks by id, and deletes them by id, in one transaction.
  
  `keep()` makes the writes of the open transaction so far final, so a later throw undoes only the later writes. D1, SQLite, and the memory store drop their undo entries so far and answer true. Postgres and MySQL isolate the open transaction, so there it does nothing and answers false. The conformance suite holds both calls on every store, with the option `deleteRowsStatements` for MySQL. The storage of the Better Auth tables answers each row of `deleteRows` in the shape that a read gives.
- 8a8c319: Breaking: schema version 16 adds the boolean `proved` to the session row. A storage adapter of your own stores the field, and the conformance suite holds it.
  
  Apply `0016_schema_v16` on D1, SQLite, and Postgres, or `0004_schema_v16` on MySQL, before you deploy core at version 16. Each adapter refuses a database at version 15.
  
  `proved` is true when the session came after the proof of its address. It is also true when the user has no address and is not anonymous. Core sets it once, at the creation of the session. Only the confirm of a change of address changes it later, to true on the session it keeps. The migration adds the column with the default false. Then it sets true on each session whose user has a verified address. So a verified user keeps the powers of each live session. A session of a user with no address, or with an unverified address, reads false. A user with no address signs in again for verified powers. A user with an unverified address proves it first.
  
  A Worker at version 15 that still runs after the migration writes false into each new session. Such a session of a user with a verified address ends at its next use, so the person signs in again once. So deploy core at version 16 at once.

### Patch Changes

- a1c5ad8: The D1 adapter has `undoOnlyWhile` on each transaction. The undo of a delete under it is one `INSERT ... SELECT ... WHERE EXISTS` statement, so the check adds no query. A second condition joins the first in that statement, so it adds no query either. It also has `deleteOnlyWhile`, one `DELETE ... AND EXISTS (...) RETURNING` statement, so that check adds no query either. The SQLite adapter runs the same code, so it has the call too. The D1 and SQLite storages of the Better Auth tables also run that code. Their statements build the same guarded insert and the same guarded delete.
- 0347b96: A claim of an address now takes its first statement, then deletes every row that a sign-in trusts, then marks the address verified. It ends the sessions last. The rows are the identities, the passwords, the passkeys, the passkey challenges, and the handoff codes. So a sign-in that reads the user after the flag finds its row gone and opens no session. A sign-in that read the user before the flag holds an unproved session, and the claim's session delete removes it.
  
  The first statement decides a race of two claims of one user, so a lost claim writes nothing. On Postgres and MySQL it is the hold: an update of the user row while it is unverified, which takes the row lock first. On D1, the SQLite drivers, and the memory store it is the lease: a `claim-lease` verification row of the user. A second claim meets the lease and writes nothing. On D1 a second claim answers 409 `conflict` at once. On the SQLite drivers and the memory store a second claim waits 100 milliseconds before each of its three retries. A retry after the rival ended signs the user in. A retry of a sign-up confirm answers `invalid_token`, or `invalid_code` for a code, because the rival's claim deleted its password row. Else it answers 409 `conflict`. On Postgres and MySQL two proofs at once answer 200 and 200 with one claim. The hold waits, and the loser's retry signs in. A sign-up confirm that loses answers `invalid_token`, or `invalid_code` for a code. The lease lives 60 seconds, and the sweep deletes it then. The next claim takes a stale lease.
  
  The password sign-up, the uniform sign-up, and the social sign-up of a new user read the lease in their claim check, live or stale. Each of them created the user, so each lease of that user comes from a claim that started later. A claim can delete before their password or identity create, so that row never outlives the claim. Core exports that check from its root as `claimNotStarted`.
  
  The storage port gains the flag `isolated`. Postgres and MySQL set it true: the open transaction is isolated, and `keep` answers false in it. D1, the SQLite drivers, and the memory store set it false. The storage of the Better Auth tables takes the value of the adapter under it. The conformance suite holds the flag to `keep`.
  
  On D1 each claim sends one more query, the lease. A claim that takes a stale lease sends three more. The sign-ups above send one more query, the read of the lease.
- 48a2484: Each package names its Node floor in `engines` and lists `CHANGELOG.md` in `files`. The floor is Node 22, or the higher floor that the package already had.
- db69d5f: The copy script of the SQLite adapter writes its migration module only when the bytes change. So a typecheck after the build no longer makes the source newer than the build.
- Updated dependencies [a1c5ad8]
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
  - @authtempo/adapter-d1@0.1.0
  - @authtempo/core@0.1.0
