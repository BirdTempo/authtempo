# @authtempo/adapter-d1

The storage adapter for Cloudflare D1. No Node dependency and no compatibility flag.

```ts
import { createAuth } from "@authtempo/core";
import { createD1Adapter } from "@authtempo/adapter-d1";

const auth = createAuth({ ...config, storage: createD1Adapter(env.DB) });
```

## Migrations

Point wrangler at this package's migrations and apply them:

```jsonc
// wrangler.jsonc
"d1_databases": [{
  "binding": "DB",
  "database_name": "my-app",
  "database_id": "...",
  "migrations_dir": "node_modules/@authtempo/adapter-d1/migrations"
}]
```

```bash
wrangler d1 migrations apply my-app
```

The adapter reads `ta_meta.schema_version` once. If it is older than the
core's `SCHEMA_VERSION` or missing, every operation throws `StorageError`
with code `schema_mismatch` until the migrations run. Only a missing
`ta_meta` table counts as a missing version. Any other read error passes
through unchanged, and the next operation reads again.

A plain `auth.session(request)` on a live session with no sliding refresh due
sends 2 D1 queries: the session row and the user row. It sends 1 more when the
user row changed at or after the session start. It sends 1 more when the
adapter is built for each request, because the schema version read runs once
for each new adapter. A test pins these counts
(`test/session-read-budget.test.ts`, measured 2026-12-03 at 12:29 CST on 18
CPUs, one-minute load 13.40).

Version 2 (plan 6, 2026-10-09) adds `ta_organization`, `ta_member`, and `ta_invitation`. Apply `0002_schema_v2` before you deploy a core at version 2; the adapter refuses a database at version 1.

Version 3 (plan 6b, 2026-10-10) adds `ta_limit` for the owned limiter (with the index `ix_ta_limit__expires_at` for its sweep) and the index `ix_ta_session__active_organization_id`. Apply `0003_schema_v3` before you deploy a core at version 3; the adapter refuses a database at version 2.

Version 4 (plan 8, 2026-10-10) adds `ta_password`, one row per user, with a unique index on the user. Apply `0004_schema_v4` before you deploy a core at version 4; the adapter refuses a database at version 3.

Version 5 (plan 8b, 2026-10-11) adds `ta_api_token`, one row per API token, with a unique index on the token hash and an index on the user. Apply `0005_schema_v5` before you deploy a core at version 5; the adapter refuses a database at version 4.

Version 6 (plan 9f, 2026-10-13) adds `ta_totp`, one row per user with a second factor (unique on the user), and `ta_trusted_device`, one row per trusted device, with a unique index on the token hash and an index on the user. Apply `0006_schema_v6` before you deploy a core at version 6; the adapter refuses a database at version 5.

Version 7 (plan 9g, 2026-10-13) adds `ta_jwk` (the signing keys, unique on `slot`), `ta_oauth_client`, `ta_oauth_consent` (unique on the client and the user), and `ta_oauth_token` (the refresh token hashes, unique on the hash, with indexes on the user, the family, and the client). Apply `0007_schema_v7` before you deploy a core at version 7; the adapter refuses a database at version 6.

Version 8 (plan 12c, 2026-10-14) adds `ta_second_factor`, one row per user with the second factor on (unique on the user), with the method list and the backup codes. It copies each enabled `ta_totp` row into it with the same id, so every stored backup code stays valid; `ta_totp.backup_codes` is unread from version 8 on. Apply `0008_schema_v8` before you deploy a core at version 8; the adapter refuses a database at version 7.

Warning: a Worker at version 7 still runs between the migration and the deploy. Its second-factor writes do not reach `ta_second_factor`. Deploy core at version 8 at once after `0008_schema_v8`. Then run the three checks below immediately after the deploy. Each check lists the users that need a fix.

```sql
-- 1. Enabled in the window: no factor row. Copy the ta_totp row with the same id, as 0008 does.
SELECT t.user_id FROM ta_totp t
WHERE t.enabled_at IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM ta_second_factor s WHERE s.user_id = t.user_id);
-- 2. Disabled in the window: the factor lists totp with no enabled totp row. Run api.totp.disable({ userId }).
SELECT s.user_id FROM ta_second_factor s
WHERE EXISTS (SELECT 1 FROM json_each(s.methods) WHERE json_each.value = 'totp')
  AND NOT EXISTS (SELECT 1 FROM ta_totp t WHERE t.user_id = s.user_id AND t.enabled_at IS NOT NULL);
-- 3. Codes spent or replaced in the window (run before core 8 spends a code): copy t.backup_codes into s.
SELECT s.user_id FROM ta_second_factor s JOIN ta_totp t ON t.id = s.id
WHERE s.backup_codes_version = 1 AND t.backup_codes <> s.backup_codes;
```

Version 9 (plan 12b, 2026-10-15) adds `secret_version` to `ta_totp`, `ta_second_factor`, `ta_verification`, and `ta_jwk`: the version of the app secret that seals or keys the value of the row, `NOT NULL DEFAULT 1`. Every row of today reads as version 1. Apply `0009_schema_v9` before you deploy a core at version 9; the adapter refuses a database at version 8. A Worker at version 8 that still runs after the migration writes the default 1. That is correct while the app has one secret: add a second secret version only after every Worker runs core at version 9.

Version 10 (plan 12a, 2026-10-15) adds `fresh_at` to `ta_session`: the time a sign-in or a re-authentication last proved the person. It is nullable, with no default and no fill. A session of version 9 holds null, and null is never fresh, so that session re-authenticates once before its first sensitive change. Apply `0010_schema_v10` before you deploy a core at version 10; the adapter refuses a database at version 9.

Version 11 (plan 12e, 2026-10-19) is the OAuth provider's second version. It adds the columns of a confidential client to `ta_oauth_client`, `parent_id` and `dpop_jkt` to `ta_oauth_token`, and the tables `ta_oauth_device`, `ta_oauth_subject`, `ta_oauth_session_client`, and `ta_oauth_logout`. Each new NOT NULL client column has a default, so each client row of version 10 reads as the public client it was. Apply `0011_schema_v11` before you deploy a core at version 11; the adapter refuses a database at version 10.

Version 12 (plan 12f, 2026-10-20) is the operator tools. It adds `banned_at`, `ban_reason`, and `ban_until` to `ta_user`, `actor_id` to `ta_session`, and the table `ta_operator_audit`. Each new column is nullable, with no default and no fill: a row of version 11 holds null, which means no ban and no impersonation. Apply `0012_schema_v12` before you deploy a core at version 12; the adapter refuses a database at version 11.

Version 13 (plan 12k, 2026-10-20) is organizations and tokens, second version. It adds `active_team_id` to `ta_session`, `team_ids` to `ta_invitation`, and nine columns to `ta_api_token`: the scope, the window, the quota, and the retired mark. It adds the tables `ta_organization_role`, `ta_team`, `ta_team_member`, `ta_organization_token`, and `ta_moved_token`, the record of each moved key. Each new column is nullable, with no default and no fill: a row of version 12 reads as before. Apply `0013_schema_v13` before you deploy a core at version 13; the adapter refuses a database at version 12.

Version 14 (plan 12d, 2026-10-21) is enterprise SSO and SCIM. It adds the tables `ta_sso_connection`, `ta_sso_domain`, `ta_scim_token`, `ta_scim_user`, `ta_scim_group`, and `ta_scim_group_member`. It changes no table of version 13: a row of version 13 reads as before. Apply `0014_schema_v14` before you deploy a core at version 14; the adapter refuses a database at version 13.

Version 15 (plan 12i, 2026-10-24) is the account with no address. `ta_user.email` loses NOT NULL, so 0015 rebuilds `ta_user`: SQLite cannot drop NOT NULL, and no table refers to `ta_user`. `ta_user` gets `username`, `display_username`, `phone`, and `is_anonymous` (default 0), with a unique index on each of `username` and `phone`. `ta_passkey` gets `discoverable`, `prf`, and `large_blob`. `ta_oauth_session_client` and `ta_oauth_logout` get a nullable `issuer`: a logout token names the issuer that its client saw. A row of version 14 reads with no username, no phone, and not anonymous. Apply `0015_schema_v15` before you deploy a core at version 15; the adapter refuses a database at version 14.

Version 16 (plan 12p, 2026-11-04) is the session proof. `ta_session` gets `proved`, NOT NULL with the default 0. The fill sets 1 on each session whose user has a verified address, so a verified user keeps each live session. A session of a user with no address, or with an unverified address, reads 0. A user with no address signs in again for verified powers. A user with an unverified address proves it first. Apply `0016_schema_v16` before you deploy a core at version 16; the adapter refuses a database at version 15.

On D1, the fill of `0016_schema_v16` is one statement. It changes one row for each session of a verified user. The Cloudflare D1 limits page, read 2026-11-04, says that a single query that changes hundreds of thousands of rows exceeds the execution limits. It says that a large `UPDATE` must run in batches. When the fill fails at that limit, the migration fails, and the version stays 15. The adapter then refuses the database with `schema_mismatch`.

Run the sweep before the migration, so that the expired sessions are gone. Call `auth.api.sweepExpired()` once, or wait for its next scheduled run. Then count the sessions of verified users with the first command below. An app with more than 100,000 live sessions of verified users applies the migration by hand, in pages. The ceiling keeps the one statement of the shipped fill below hundreds of thousands of rows. The steps by hand are the other four commands, in this order, before you deploy core at version 16:

1. Add the column. When the column exists already, the command fails with `duplicate column name: proved`. Then go to step 2.
2. Fill one page of 10,000 sessions. Run the command again until `changes` in the `meta` of its answer is 0. Each page scans the rows that earlier pages marked, about 50 million row reads for a million sessions.
3. Write version 16 in `ta_meta`.
4. Mark `0016_schema_v16.sql` as applied in `d1_migrations`, the table that `wrangler d1 migrations` keeps. A `migrations_table` in the wrangler config names another table. Then use that name in the last command.

```sh
wrangler d1 execute my-app --remote --command "SELECT COUNT(*) AS sessions FROM ta_session s JOIN ta_user u ON u.id = s.user_id WHERE u.email_verified = 1 AND u.email IS NOT NULL"
wrangler d1 execute my-app --remote --command "ALTER TABLE ta_session ADD COLUMN proved INTEGER NOT NULL DEFAULT 0"
wrangler d1 execute my-app --remote --json --command "UPDATE ta_session SET proved = 1 WHERE proved = 0 AND id IN (SELECT s.id FROM ta_session s JOIN ta_user u ON u.id = s.user_id WHERE u.email_verified = 1 AND u.email IS NOT NULL AND s.proved = 0 LIMIT 10000)"
wrangler d1 execute my-app --remote --command "UPDATE ta_meta SET value = '16' WHERE key = 'schema_version'"
wrangler d1 execute my-app --remote --command "INSERT INTO d1_migrations (name) VALUES ('0016_schema_v16.sql')"
```

After the mark, `wrangler d1 migrations apply` and `authtempo migrate` skip `0016_schema_v16`. The table and its columns `id`, `name`, and `applied_at` come from the migrations code of wrangler 4.148.0, read 2026-11-04. Wrangler writes the file name with `.sql` in `name`.

Version 17 (plan 13a, 2026-11-23) is the enterprise setup. It adds the tables `ta_sso_setup_link`, `ta_sso_test_run`, and `ta_sso_setup_session`. `ta_sso_connection` gets `draft` (NOT NULL, default 0), `version` (NOT NULL, default 1), and `setup_link_id`. `ta_sso_domain` gets `setup_link_id`. `ta_scim_token` gets `pending` (NOT NULL, default 0) and `setup_link_id`. A row of version 16 reads as no draft, at version 1, with no setup link, and not pending. The file adds columns and tables and changes no row. Apply `0017_schema_v17` before you deploy a core at version 17; the adapter refuses a database at version 16.

Version 18 (plan 13b, 2026-11-23) is the organization audit and the expiry notices. `ta_operator_audit` gets `organization_id`, with an index on `organization_id` and `id`. `ta_sso_connection` gets `certificate_ends_at`, `expiry_stage`, `expiry_notice_at`, `last_success_at`, `last_failure_at`, and `last_failure_step`. `ta_scim_token` and `ta_sso_setup_link` get `expiry_stage` and `expiry_notice_at`. Each of these three tables gets an index on `expiry_notice_at`. Each new column is nullable, with no default and no fill: a row of version 17 reads null in each. An audit row from before version 18 keeps a null `organization_id`. Apply `0018_schema_v18` before you deploy a core at version 18; the adapter refuses a database at version 17.

Version 19 (plan 14a, 2026-11-27) is the agent grants. It adds the table `ta_agent_grant`, with a unique index on `path`. Its indexes are on `root_id`, `parent_id`, (`user_id`, `root_client_id`, `depth`, `expires_at`), (`user_id`, `id`), (`client_id`, `user_id`), `root_client_id`, and `expires_at`. No column of the table has a default. `ta_oauth_token` gets `grant_id`, with an index on it. The column is nullable, with no default and no fill: a refresh row of version 18 reads a null `grant_id`. `ta_oauth_consent` gets `delegate_at`, nullable with no default and no index: a consent row of version 18 reads null. The file changes no row. Apply `0019_schema_v19` before you deploy a core at version 19; the adapter refuses a database at version 18.

Version 20 (plan 16a, 2026-12-03) is the client label of a session. `ta_session` gets `client`: the label of `handoff.clients` whose redirect received the handoff code. Only the handoff redeem sets it. The column is nullable, with no default and no fill: a session of version 19 reads null. The file changes no row. Apply `0020_schema_v20` before you deploy a core at version 20; the adapter refuses a database at version 19.

Version 21 (plan 14b, 2026-12-09) is the receipts, the canaries, and the taint of the agent grants. `ta_agent_grant` gets `seq`, `tainted_at`, and `tainted_by`. `seq` is `NOT NULL` with the default 0, so a grant of version 20 reads 0: no receipt. SQLite reads the default for each old row, so the `ALTER` writes no row. The taint columns are nullable with no default: a grant of version 20 reads null, a clean grant. The file adds the table `ta_agent_receipt`, with a unique index on (`grant_id`, `seq`) and indexes on (`user_id`, `id`) and `created_at`. It adds the table `ta_agent_canary`, with a unique index on `value_hash` and indexes on `grant_id` and `user_id`. No column of the new tables has a default. Each row of both tables has a `user_id`, so the undo of a user create checks both tables. The undo stays one statement: 21 bound values for a verified user and 22 for an unverified one, under the 100 of a D1 query. The file changes no row. Apply `0021_schema_v21` before you deploy a core at version 21; the adapter refuses a database at version 20.

Version 22 (plan 14c, 2026-12-10) is the approval of an agent action and the owed signal of a canary trip. `ta_agent_grant` gets `trip_due_at` and `trip_owed`, and an index on `trip_due_at` for the sweep step of the owed signals. Both columns are nullable with no default: a grant of version 21 reads null, so it owes no signal. SQLite reads null for each old row, so the `ALTER` writes no row. The index build reads each grant row one time. The file adds the table `ta_agent_approval`, with indexes on (`grant_id`, `expires_at`) and (`user_id`, `expires_at`) and no unique key: two asks in a race can make two rows of one action. No column of the new table has a default. Each row has a `user_id`, so the undo of a user create checks the table. The undo stays one statement: 22 bound values for a verified user and 23 for an unverified one, under the 100 of a D1 query. The file changes no row. Apply `0022_schema_v22` before you deploy a core at version 22; the adapter refuses a database at version 21.

## Limiter

The memory limiter is per isolate; this one is the limit the product owns.
On Workers every isolate has its own memory limiter, so the real limit is
the configured limit times the isolate count. `createD1Limiter` keeps one count
per key and window in `ta_limit` (schema version 3) for every caller:

```ts
const auth = createAuth({ ...config, limiter: createD1Limiter(env.DB) });
```

Each call runs one statement. It inserts the key at count 1, or on a
conflict resets the window when it has ended, else adds 1, and returns the
count. The call passes when the count is at most `max`. D1 runs one statement at a time, so two concurrent calls cannot both see `max - 1`.
Checked 2026-10-10: the Cloudflare page "D1 limits"
(<https://developers.cloudflare.com/d1/platform/limits/>) says each D1
database "processes queries one at a time". The race and burst tests in
`test/limiter.test.ts` are the local evidence.
The stored key is the key, the seconds, and the max, joined by U+001F
(the unit separator). A key with `|` is an ordinary key. A key with U+001F
throws an `Error`: no caller value can carry it, and it would alias
another window.

Each row carries `expires_at`, the window start plus the window. The
limiter's `sweep(now)` deletes every row whose window ended and answers
the count. `auth.api.sweepExpired()` calls it and reports it as `limits`.
Without a scheduled sweep, `ta_limit` keeps one row for every key and
window that ever reached the limiter.

## Transactions

D1 has no interactive transaction. The adapter keeps an undo log in
memory: one entry for each write in the transaction. If the function
throws, the adapter rolls back the transaction: it runs the undo log in
reverse order. The rollback affects only the writes of this transaction.

A transaction is not isolated from other requests. Another request can
read a row that a later rollback removes. A rollback restores the row
that this transaction saw. The engine's real guards are unique keys and
conditional updates.

In a transaction, `update` runs its prior read and its write in one
atomic D1 batch, and `delete` uses `RETURNING`. So a rollback never
overwrites a write that landed between the read and the write. The
rollback of an update writes back each column only while the column still
holds the value that this transaction wrote. So a write of another request
that lands before the rollback stays.

`deleteRows` runs one `DELETE … RETURNING` and answers the rows that it
removed. A row that another request deleted first is not in the answer.
In a transaction, the undo log inserts those rows again on a rollback.

`keep()` drops the undo entries of the transaction so far. A later throw
then rolls back only the writes after the call. In a nested transaction it
drops only the entries of the nested call. A claim calls it after its last
write, so a failure after the claim keeps the claim. A claim also calls it
right after its mark of the address. So a failure in its session delete
keeps the mark and the deletes of the claimant's rows.

`undoOnlyWhile(model, where)` guards the undo of the later deletes of the
open transaction. The rows of each such delete come back only while a row
of `model` matches `where`. The reinsert is one
`INSERT ... SELECT ... WHERE EXISTS` statement, so the check sends no query
of its own. D1 can apply a write and lose its answer, and an update that
throws has no undo entry. A claim calls it after its lease. So a lost answer
at the claim's mark of the address leaves no credential of the claimant.
The claimant's sessions stay, and each ends at its next use. An optional
third argument names a second model and where, and a row must match it too.
The two checks are one `SELECT 1 WHERE EXISTS (...) AND EXISTS (...)` in
the reinsert. A claim passes its own lease, by its id and its expiry. So a
claim past its lease that throws puts back nothing once a rival took the
lease. A second call at the same level replaces the condition, also for the
deletes since the first call. `keep()` and the end of the level end it.

`deleteOnlyWhile(model, where, whileModel, whileWhere)` deletes the rows
that `where` matches only while a row of `whileModel` matches `whileWhere`.
It is one `DELETE ... AND EXISTS (...) RETURNING` statement, so the check
sends no query of its own. In a transaction its rows go to the undo log, as
for `delete`. A claim uses it for each delete before its mark of the
address. A claim can run past the life of its lease, and a rival claim can
then take the lease and end first. The late deletes then remove nothing,
so the owner keeps the rows that the rival kept.

A nested transaction adds its entries to the same undo log. If the nested
function throws, the rollback affects only the entries of the nested
transaction. The outer transaction can catch the error and continue.

If an undo entry fails, the adapter still runs the other entries. It then
throws `StorageError` with code `rollback_failed`. Its `cause` holds
`{ original, failures }`. The adapter does not throw the original error
in this case, so a failed rollback never looks like a normal unique
conflict.

An isolate that stops during a transaction never rolls back, because the
undo log lives in memory. The writes made before the stop stay. Until
plan 3 lands, sign-in can leave a user row without its email identity,
and no later sign-in creates it. Plan 3 repairs this: it creates the
missing email identity when the user exists.

WARNING: Inside `transaction`, do not delete a row whose child rows a foreign
key deletes with `ON DELETE CASCADE`. SQLite deletes the child rows itself,
so the undo log holds no entry for them, and a rollback restores the parent
row without its children. Delete the child rows first, then the parent, as
core's organization delete does. Core's own tables have no foreign key; the
Better Auth tables of `@authtempo/compat-better-auth` have seven, and app
code that uses `createD1AdapterOn` on them must follow this rule (plan 9b2).

## Tests

`pnpm --filter @authtempo/adapter-d1 test` runs the core conformance
suite on a real D1 through the Workers test pool, with the migration
applied by `applyD1Migrations`.
