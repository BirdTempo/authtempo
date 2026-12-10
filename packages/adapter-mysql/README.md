# @authtempo/adapter-mysql

The authtempo storage adapter and limiter on MySQL 8.4 LTS and later, through
a mysql2 pool (3.24.5 or later) that the app opens. MariaDB is not supported.

```ts
import { createMysqlAdapter, createMysqlLimiter } from "@authtempo/adapter-mysql";
import { createPool } from "mysql2/promise";

const pool = createPool({ uri: process.env.DATABASE_URL, timezone: "Z" });
const storage = createMysqlAdapter(pool);
const limiter = createMysqlLimiter(pool);
```

## Checks at start

The first call of the adapter runs four checks, in this order. A pass is
kept. A failure is not kept, so the next call checks again. Each message
names the setting, never a value.

1. The schema version in `ta_meta`. A database with no `ta_meta` (MySQL
   error 1146) answers `schema_mismatch`: run the migrations. Any other error,
   such as a refused connection, passes through as it is.
2. FOUND_ROWS. An update that writes the same value must count the row. Else
   `config_mismatch`: "the pool reports changed rows, not matched rows; keep
   the mysql2 flag FOUND_ROWS". mysql2 sets the flag by default. Do not set
   `flags: ["-FOUND_ROWS"]`.
3. Strict mode. Else `config_mismatch`: "the session has no strict mode; set
   sql_mode to include STRICT_TRANS_TABLES". Without it MySQL cuts a long
   value and stores it.
4. The binary collation `utf8mb4_0900_bin` of each `ta_` table. Else
   `config_mismatch`, with each table and its collation. A case-blind
   collation makes two credential ids that differ only in case one key.

`readyStatements()` answers 4 after a pass.

## Transactions

`transaction(fn)` takes one pool connection, runs `SET TRANSACTION ISOLATION
LEVEL READ COMMITTED` and `START TRANSACTION`, and commits, or rolls back and
throws again. A nested call is a savepoint. This is the Postgres model, not
the D1 undo log. READ COMMITTED is load-bearing: a count after a lock of the
parent row must see the commit of the other caller.

- Do not query the pool from a hook inside a flow when the pool has one
  connection. The transaction holds that connection, so the hook waits
  forever (`test/hook-one-connection.test.ts`).
- `lockInOrder` reads the ids, then locks them by id on the primary key: two
  statements. InnoDB locks rows in the order of the index that it reads.
- A statement outside a transaction that InnoDB ends in a deadlock (1213) is
  sent again. It gets three tries in all: the first send and at most two
  more. A third deadlock passes through. A deadlock in a transaction ends the
  transaction, and the error passes through. InnoDB undoes the whole
  transaction, also from inside a savepoint. So the 1213 error passes out of
  a nested call too. Each later statement of that transaction and its commit
  then throw, and the transaction writes nothing.
- The lock order of the kinds (plan 12k) is held on Postgres only: the check
  records the port calls above the adapter, so a MySQL run gives the same
  verdict. The races `lock-order-races`, `organization-races`,
  `member-removal-team-races`, `team-delete-gap-race`,
  `organization-delete-gap-race`, and `team-role-loss-races` also stay on
  Postgres: each one locks rows by id, where InnoDB and Postgres take the
  same lock. The MySQL tests hold the account races, the one-connection
  flows, the quota race, the token cap, and the team races.

## Migrations

Run `applyMysqlMigrations(pool)` at deploy, or `authtempo migrate --target
mysql`. MySQL starts at the baseline `0001_schema_v13`: no MySQL database
held an older version. `0002_schema_v14` adds the SSO and SCIM tables of
schema version 14. `0003_schema_v15` makes `ta_user.email` nullable and
adds the username, the phone, the anonymous flag, and the passkey flags of
schema version 15. `0004_schema_v16` adds `ta_session.proved` and fills it
from the user of each session. `0005_schema_v17` adds the three setup tables of
schema version 17, `draft`, `version`, and `setup_link_id` to
`ta_sso_connection`, `setup_link_id` to `ta_sso_domain`, and `pending` and
`setup_link_id` to `ta_scim_token`. A row of version 16 reads as no draft, at
version 1, with no setup link, and not pending. `0006_schema_v18` adds
`organization_id` and its key to `ta_operator_audit`, the six expiry and
result columns to `ta_sso_connection`, and `expiry_stage` and
`expiry_notice_at` to `ta_scim_token` and `ta_sso_setup_link`, each with a key
on `expiry_notice_at`. Each new column is nullable with no default, so a row of
version 17 reads null in each. No step changes an audit row. `0007_schema_v19`
adds `grant_id` and its key to `ta_oauth_token`, and the table
`ta_agent_grant` with a unique key on `path` and seven other keys. `grant_id` is
nullable with no default, so a refresh row of version 18 reads null in it. No
column of `ta_agent_grant` has a default. `path` is `VARCHAR(150)` ascii: five
path parts of 30 characters (a grant id and a slash). It adds `delegate_at` to
`ta_oauth_consent`, nullable with no default and no key, so a consent row of
version 18 reads null in it. No step changes a row. `0008_schema_v20` adds
`client` to `ta_session`: the label of `handoff.clients` whose redirect
received the handoff code. It is `TEXT`, nullable with no default, no fill,
and no key, so a session of version 19 reads null in it. The column add is
INSTANT. No step changes a row. `0009_schema_v21` adds `seq`, `tainted_at`,
and `tainted_by` to `ta_agent_grant` in one ALTER with no key, so the step is
INSTANT. `seq` is `INT NOT NULL DEFAULT 0`, so a grant of version 20 reads 0:
no receipt. The taint columns are nullable with no default, so a grant of
version 20 reads null: clean. It adds the tables `ta_agent_receipt`, with a
unique key on (`grant_id`, `seq`) and keys on (`user_id`, `id`) and
`created_at`, and `ta_agent_canary`, with a unique key on `value_hash` and
keys on `grant_id` and `user_id`. Each id and the hash are ascii of 64, so
the widest key is 128 bytes. No column of the new tables has a default. No
step changes a row. `0010_schema_v22` adds `trip_due_at` and `trip_owed` to
`ta_agent_grant` in one ALTER with no key, so the step is INSTANT. Both are
nullable with no default, so a grant of version 21 reads null: it owes no
signal. The key on `trip_due_at` is the next step, INPLACE with no rebuild.
It adds the table `ta_agent_approval`, with keys on (`grant_id`,
`expires_at`) and (`user_id`, `expires_at`) and no unique key: two asks in a
race can make two rows of one action. Each id is ascii of 64, so the widest
key is 72 bytes. No column of the new table has a default. No step changes a
row.

Rule for a column and a key: add them in two statements. A key has no
INSTANT algorithm, so one ALTER with both runs INPLACE, and InnoDB rebuilds
the table for the column. The time of a rebuild grows with the rows, and
`ta_operator_audit` only grows. Alone, the column add is INSTANT, with no
copy of a row. The key is then built in place with no rebuild, and writes
go on during the build. `0006_schema_v18` and `0007_schema_v19` follow this rule. Each test reads
the row versions of InnoDB to prove that no table was rebuilt.

MySQL commits each DDL statement at once. So the
runner records each statement as a step in `ta_migrations`, and after a
failure it resumes at the first step with no record. The last step writes the
version. A step and its record are two statements. After a stop between the
two, the next run finds the object of the step. The runner then runs the step
again on a temporary copy of its table and compares the two. When they are
equal, it records the step and goes on. Otherwise it stops with the step and
the error, and no later step runs. The copy needs the `CREATE TEMPORARY
TABLES` privilege on the database, beside the privileges of the steps.
Without it, the check fails with MySQL error 1044, and the runner stops with
the step and that error. The runner takes the named lock
`authtempo_migrations` on one connection and keeps it until the run ends.
`GET_LOCK` waits up to 60 s for another runner to release the lock. When
the wait ends, the run stops with an error, and no step runs. A MySQL named
lock belongs to the server, so two databases on one server share it.

## Workers through Hyperdrive

mysql2 3.13.0 or later for Hyperdrive (the package needs 3.24.5 or later),
`disableEval: true`, and Node.js compatibility
(`nodejs_compat`). `proof/bundle.mjs` bundles a Worker with wrangler and runs
it in workerd through wrangler dev. That is a proof of the bundle, not a
deploy.

## Length bounds

A string field that a key or an index holds has a width on MySQL only (the
table `MYSQL_STRINGS` of `@authtempo/core/ddl`). Any other string is `TEXT`.
A value that D1 and Postgres store fails here with `invalid_argument`
(MySQL error 1406). `test/bounds.test.ts` holds each row at its bound.

An ascii column holds printable ASCII (U+0020 to U+007E) with no trailing
space. MySQL answers a non-ASCII value there with error 3988, and `ascii_bin`
ignores trailing spaces. So a write of another value answers
`invalid_argument` on MySQL only: D1, Postgres, and SQLite store it. A where
clause with such a value answers as Postgres and D1 do, by byte order
(`src/ascii-guard.ts`). Core's conformance suite holds that answer on every
store (ruling 9 of plan 12g).

## MariaDB

Not supported: it has no `utf8mb4_0900_bin`, and its RETURNING and JSON
differ.
