---
"@authtempo/compat-better-auth": minor
"@authtempo/cli": minor
---

Breaking: compat migration 0019 serves core's schema version 22. It adds `trip_due_at` and `trip_owed` to `ta_agent_grant`, nullable with no default, so each grant of compat 18 owes no trip signal. It adds an index on `trip_due_at`. It adds the table `ta_agent_approval`, with no unique key, and with two indexes on (`grant_id`, `expires_at`) and (`user_id`, `expires_at`). No column of the new table has a default. The migration changes no Better Auth row. The text names `ta_` tables only, so it is the same for every naming and for both D1 variants. The new export is `compatMigration0019Sql`.

Apply 0019 before you deploy core at version 22. The storage refuses a database at compat 18. Do not go back to core 0.6.0 after core 0.7 used the database. Core 0.6.0 deletes grant rows and keeps their approval rows, and no later step deletes those rows.

Better Auth has no approval of an agent action. `agentApproval` is core's own table in a compat database, as `agentGrant` is. No foreign key names it, so a user delete on the Better Auth tables does not delete its rows. The account delete keeps them, and the sweep removes them.

The CLI knows schema version 22 and compat version 19. `authtempo migrate --target d1 --tables compat` copies 0019. `authtempo generate` writes the new table, the two new columns, and the three new indexes.
