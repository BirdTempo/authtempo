---
"@authtempo/adapter-d1": minor
"@authtempo/adapter-postgres": minor
"@authtempo/adapter-mysql": minor
"@authtempo/adapter-sqlite": minor
---

Breaking: schema version 22 adds the approvals of agent actions and the owed signal of a canary trip. `agentGrant` gets `tripDueAt` and `tripOwed`, and the model `agentApproval` is new. A storage adapter of your own stores them, and the conformance suite holds them. Migrate the database first, then deploy core 0.7. Do not run core 0.6.0 on the database after core 0.7 used it, also not in a gradual rollout or an old cron Worker.

Apply `0022_schema_v22` on D1, SQLite, and Postgres, or `0010_schema_v22` on MySQL, before you deploy core at version 22. Each adapter refuses a database at version 21. Core 0.6.0 deletes grant rows and keeps their approval rows, and no later step deletes those rows. A rollout where 0.6.0 and 0.7 run on one database at the same time has the same effect as a return to 0.6.0. After either, when each process runs 0.7, delete each row of `ta_agent_approval` whose `grant_id` names no row of `ta_agent_grant`, one time.

The migration adds `trip_due_at` and `trip_owed` to `ta_agent_grant`, nullable with no default. So a grant of version 21 reads null and null: it owes no trip signal. It adds an index on `trip_due_at` for the sweep. It adds the table `ta_agent_approval`, with no unique key, and with indexes on (`grant_id`, `expires_at`) and (`user_id`, `expires_at`). No column of the new table has a default. The migration changes no row. On MySQL the two column adds are one INSTANT step, and the index is a second step with no table rebuild. On Postgres the file holds a lock on `ta_agent_grant` until the commit, and the index build reads each grant row under that lock. So each grant read and write waits for that read. On D1 and SQLite the index build reads each grant row one time. On D1 the undo of a user create checks the new table, and it stays one statement.
