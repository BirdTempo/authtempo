---
"@authtempo/compat-better-auth": minor
"@authtempo/cli": minor
---

Breaking: compat migration 0019 serves core's schema version 22. It adds `trip_due_at` and `trip_owed` to `ta_agent_grant`, nullable with no default, so each grant of compat 18 owes no trip signal. It adds an index on `trip_due_at`. It adds the table `ta_agent_approval`, with no unique key, and with two indexes on (`grant_id`, `expires_at`) and (`user_id`, `expires_at`). No column of the new table has a default. The migration changes no Better Auth row. The text names `ta_` tables only, so it is the same for every naming and for both D1 variants. The new export is `compatMigration0019Sql`. Apply 0019 first, then deploy core 0.7. Do not run core 0.6.0 on the database after core 0.7 used it, also not in a gradual rollout or an old cron Worker.

The storage refuses a database at compat 18. Core 0.6.0 deletes grant rows and keeps their approval rows, and no later step deletes those rows. A rollout where 0.6.0 and 0.7 run on one database at the same time has the same effect as a return to 0.6.0. After either, when each process runs 0.7, delete each row of `ta_agent_approval` whose `grant_id` names no row of `ta_agent_grant`, one time.

Better Auth has no approval of an agent action. `agentApproval` is core's own table in a compat database, as `agentGrant` is. No foreign key names it, so a user delete on the Better Auth tables does not delete its rows. The account delete keeps them, and the sweep removes them.

The CLI knows schema version 22 and compat version 19. `authtempo migrate --target d1 --tables compat` copies 0019. `authtempo generate` writes the new table, the two new columns, and the three new indexes.
