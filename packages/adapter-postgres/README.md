# @authtempo/adapter-postgres

The storage adapter for Postgres through postgres.js (`postgres`, a peer dependency). The range is `^3.4.9 || ^4.1.1`. [The driver versions](#the-driver-versions) gives the reason for each bound.

```ts
import { createAuth } from "@authtempo/core";
import { applyPostgresMigrations, createPostgresAdapter } from "@authtempo/adapter-postgres";
import postgres from "postgres";

const sql = postgres(env.DATABASE_URL, { max: 1, prepare: false, fetch_types: false });
await applyPostgresMigrations(sql);     // on deploy, not on every request
const auth = createAuth({ ...config, storage: createPostgresAdapter(sql) });
```

## On Cloudflare Workers

Set `compatibility_flags: ["nodejs_compat"]` and connect through Hyperdrive
with `max: 1`, `prepare: false`, and `fetch_types: false`. Create the
client per request. Call `sql.end({ timeout: 5 })` only after the work that
`handle` passes to `waitUntil` settles. Some routes, such as the phone code
request and the code-mode sign-up, write rows and send after the answer on
this client. An end at once refuses those queries: the answer is 200, but no
SMS, no mail, and no row go out. examples/worker-postgres shows the order:

```ts
const kept: Promise<unknown>[] = [];
const waitUntil = (p: Promise<unknown>) => {
  kept.push(p);
  ctx.waitUntil(p);
};
try {
  return await auth.handle(request, { waitUntil });
} finally {
  ctx.waitUntil(Promise.allSettled(kept).then(() => sql.end({ timeout: 5 })));
}
```

With `max: 1`, a write outside an open transaction waits for that
transaction's connection. The engine itself never does this. Since plan 9d
(amended 2026-10-13 by the plan 9d final fix wave), a before hook runs the
app's code inside the engine's open transaction, so the app's hook decides:
a before hook that queries this client with `max: 1` hangs the request until
the client ends: postgres.js has no default queue timeout, in 3.4.9 and in 4.1.1. If your own code does this, in a hook or elsewhere, use
`max: 2` or more, or a second client.
`test/hook-one-connection.test.ts` pins the hang with a pool of one and
the pass with a pool of two (plan 9h).

examples/worker-postgres runs in workerd on postgres 4.1.1 in
`test/workerd.test.ts`. The local form of the Hyperdrive binding connects
workerd to the test Postgres, with no pooler. The adapter has not yet run
through the Hyperdrive service in this repo, and postgres 3.4.9 has not yet
run in workerd here. Do one real sign-in after the first deploy.

## The driver versions

The peer range is `^3.4.9 || ^4.1.1`. The test script runs the full suite
two times: on 3.4.9, then on 4.1.1. `test/driver.test.ts` proves which
driver a run has.

- **3.4.9 and later of major 3.** The adapter had this range first.
- **4.1.1 and later of major 4.** 4.0.0 and 4.1.0 are outside the range, for
  three faults that the release notes of postgres.js state (read 2026-11-25).
  4.0.0 keeps the rows of each prepared statement in memory. 4.1.0 sends a
  query through Hyperdrive that never answers, after a query with an untyped
  string or boolean. Before 4.1.1 a statement that `sql.begin` sends after its
  own `ROLLBACK` runs outside the transaction, and its write stays.

The `Sql` types of the two majors do not fit each other. So each function
of this package takes a `PostgresClient`, a type of this package that names
only the calls it makes: `unsafe`, `begin`, and `savepoint`. The client of
each major fits it. The typecheck of the repo proves both: the CLI passes a
client of 3.4.9, and examples/worker-postgres passes a client of 4.1.1.

Major 4 changes how the driver types a parameter, and it removes
`sql.array()`. The suite passes on both versions, also in a time zone that
is not UTC. Read the upgrade guide of postgres.js for your own queries on the
same client.

## Migrations

`applyPostgresMigrations(sql)` creates `ta_migrations` and runs every
migration it does not list yet, each in its own transaction. It is safe
to run on every deploy, also from two replicas at once. Each migration
transaction first takes an advisory lock and then reads the applied names
again. A second runner waits for the first and then skips the migrations
that the first applied. `MIGRATIONS` exposes the SQL text for review.

The adapter reads `ta_meta.schema_version` once. If it is older than the
core's `SCHEMA_VERSION` or missing, every operation throws `StorageError`
with code `schema_mismatch` until the migrations run. Only a missing
`ta_meta` table (SQLSTATE 42P01) counts as a missing version. Any other
read error passes through unchanged, and the next operation reads again.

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
WHERE s.methods ? 'totp'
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

Version 15 (plan 12i, 2026-10-24) is the account with no address. `ta_user.email` drops NOT NULL, and `ta_user` gets `username`, `display_username`, `phone`, and `is_anonymous` (default false), with a unique index on each of `username` and `phone`. `ta_passkey` gets `discoverable`, `prf`, and `large_blob`. `ta_oauth_session_client` and `ta_oauth_logout` get a nullable `issuer`: a logout token names the issuer that its client saw. A row of version 14 reads with no username, no phone, and not anonymous. Apply `0015_schema_v15` before you deploy a core at version 15; the adapter refuses a database at version 14.

Version 16 (plan 12p, 2026-11-04) is the session proof. `ta_session` gets `proved`, NOT NULL with the default false. The fill sets true on each session whose user has a verified address, so a verified user keeps each live session. A session of a user with no address, or with an unverified address, reads false. A user with no address signs in again for verified powers. A user with an unverified address proves it first. Apply `0016_schema_v16` before you deploy a core at version 16; the adapter refuses a database at version 15.

Version 17 (plan 13a, 2026-11-23) is the enterprise setup. It adds the tables `ta_sso_setup_link`, `ta_sso_test_run`, and `ta_sso_setup_session`. `ta_sso_connection` gets `draft` (NOT NULL, default false), `version` (NOT NULL, default 1), and `setup_link_id`. `ta_sso_domain` gets `setup_link_id`. `ta_scim_token` gets `pending` (NOT NULL, default false) and `setup_link_id`. A row of version 16 reads as no draft, at version 1, with no setup link, and not pending. The file adds columns and tables and changes no row. Apply `0017_schema_v17` before you deploy a core at version 17; the adapter refuses a database at version 16.

Version 18 (plan 13b, 2026-11-23) is the organization audit and the expiry notices. `ta_operator_audit` gets `organization_id`, with an index on `organization_id` and `id`. `ta_sso_connection` gets `certificate_ends_at`, `expiry_stage`, `expiry_notice_at`, `last_success_at`, `last_failure_at`, and `last_failure_step`. `ta_scim_token` and `ta_sso_setup_link` get `expiry_stage` and `expiry_notice_at`. Each of these three tables gets an index on `expiry_notice_at`. Each new column is nullable, with no default and no fill: a row of version 17 reads null in each. An audit row from before version 18 keeps a null `organization_id`. The runner applies the file in one transaction. Each `ADD COLUMN` takes an ACCESS EXCLUSIVE lock on its table, and the lock stays until the commit. So reads and writes of the four tables wait until the whole file commits. An SSO sign-in waits on `ta_sso_connection`, and an audit write waits on `ta_operator_audit`. The index on `ta_operator_audit` reads each row of that table, so the time of the lock grows with the size of `ta_operator_audit`. Apply the file in a quiet window. Apply `0018_schema_v18` before you deploy a core at version 18; the adapter refuses a database at version 17.

Version 19 (plan 14a, 2026-11-27) is the agent grants. It adds the table `ta_agent_grant`, with a unique index on `path`. Its indexes are on `root_id`, `parent_id`, (`user_id`, `root_client_id`, `depth`, `expires_at`), (`user_id`, `id`), (`client_id`, `user_id`), `root_client_id`, and `expires_at`. No column of the table has a default. `ta_oauth_token` gets `grant_id`, with an index on it. The column is nullable, with no default and no fill: a refresh row of version 18 reads a null `grant_id`. `ta_oauth_consent` gets `delegate_at`, nullable with no default and no index: a consent row of version 18 reads null. The file changes no row. The runner applies the file in one transaction. Each `ADD COLUMN` takes an ACCESS EXCLUSIVE lock on its table, and the lock stays until the commit. So reads and writes of `ta_oauth_token` and `ta_oauth_consent` wait until the file commits. A code exchange, a refresh, a revoke, a grant list, an authorize, and an account delete each wait. The index on `grant_id` reads each row of that table, so the time of the lock grows with the size of `ta_oauth_token`. Apply the file in a quiet window. Apply `0019_schema_v19` before you deploy a core at version 19; the adapter refuses a database at version 18.

Version 20 (plan 16a, 2026-12-03) is the client label of a session. `ta_session` gets `client`: the label of `handoff.clients` whose redirect received the handoff code. Only the handoff redeem sets it. The column is nullable, with no default and no fill: a session of version 19 reads null. The file changes no row and builds no index. The `ADD COLUMN` takes an ACCESS EXCLUSIVE lock on `ta_session` until the commit, so each session read and write waits for the file. Apply `0020_schema_v20` before you deploy a core at version 20; the adapter refuses a database at version 19.

Version 21 (plan 14b, 2026-12-09) is the receipts, the canaries, and the taint of the agent grants. `ta_agent_grant` gets `seq`, `tainted_at`, and `tainted_by`. `seq` is `NOT NULL` with the default 0, so a grant of version 20 reads 0: no receipt. The default is a constant, so Postgres 11 and later keep it in the catalog and write no row for the `ALTER`. The taint columns are nullable with no default: a grant of version 20 reads null, a clean grant. The file adds the table `ta_agent_receipt`, with a unique index on (`grant_id`, `seq`) and indexes on (`user_id`, `id`) and `created_at`. It adds the table `ta_agent_canary`, with a unique index on `value_hash` and indexes on `grant_id` and `user_id`. No column of the new tables has a default. The file changes no row. Each `ADD COLUMN` takes an ACCESS EXCLUSIVE lock on `ta_agent_grant` until the commit, so each grant read and write waits for the file. The new tables are empty, so their indexes take no time. Apply `0021_schema_v21` before you deploy a core at version 21; the adapter refuses a database at version 20.

Version 22 (plan 14c, 2026-12-10) is the approval of an agent action and the owed signal of a canary trip. `ta_agent_grant` gets `trip_due_at` and `trip_owed`, and an index on `trip_due_at` for the sweep step of the owed signals. Both columns are nullable with no default: a grant of version 21 reads null, so it owes no signal. With no default, Postgres writes no row for the `ALTER`. The file adds the table `ta_agent_approval`, with indexes on (`grant_id`, `expires_at`) and (`user_id`, `expires_at`) and no unique key: two asks in a race can make two rows of one action. No column of the new table has a default. The file changes no row. Each `ADD COLUMN` takes an ACCESS EXCLUSIVE lock on `ta_agent_grant` until the commit, so each grant read and write waits for the file. The index build reads each grant row one time under that lock, so its time grows with the grant rows. The new table is empty, so its indexes take no time. Apply `0022_schema_v22` before you deploy a core at version 22; the adapter refuses a database at version 21.

## Limiter

The memory limiter is per isolate; this one is the limit the product owns.
On Workers every isolate has its own memory limiter, so the real limit is
the configured limit times the isolate count. `createPostgresLimiter` keeps one count
per key and window in `ta_limit` (schema version 3) for every caller:

```ts
const auth = createAuth({ ...config, limiter: createPostgresLimiter(sql) });
```

Each call runs one statement. It inserts the key at count 1, or on a
conflict resets the window when it has ended, else adds 1, and returns the
count. The call passes when the count is at most `max`. The upsert locks the row, so two concurrent calls cannot both see `max - 1`.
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

A transaction is `BEGIN` and `COMMIT` on one reserved connection. A
nested transaction is a savepoint. If the nested function throws, only
the savepoint rolls back, and the outer transaction can catch the error
and continue. Concurrent transactions that read and then create the same
unique value leave one row. The loser gets `unique_violation`.

## Tests

`docker compose up -d` at the repo root, then
`pnpm --filter @authtempo/adapter-postgres test`. Each test gets a fresh
schema. The tests fail, never skip, when Postgres is not reachable.
