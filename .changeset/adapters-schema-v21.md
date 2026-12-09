---
"@authtempo/adapter-d1": minor
"@authtempo/adapter-postgres": minor
"@authtempo/adapter-mysql": minor
"@authtempo/adapter-sqlite": minor
---

Breaking: schema version 21 adds the receipts, the canaries, and the taint of the agent grants. `agentGrant` gets `seq`, `taintedAt`, and `taintedBy`, and the models `agentReceipt` and `agentCanary` are new. A storage adapter of your own stores them, and the conformance suite holds them.

Apply `0021_schema_v21` on D1, SQLite, and Postgres, or `0009_schema_v21` on MySQL, before you deploy core at version 21. Each adapter refuses a database at version 20.

The migration adds `seq` to `ta_agent_grant` as `NOT NULL` with the default 0, so a grant of version 20 reads 0. It adds `tainted_at` and `tainted_by`, nullable with no default, so a grant of version 20 reads null: clean. It adds the table `ta_agent_receipt`, with a unique key on (`grant_id`, `seq`) and keys on (`user_id`, `id`) and `created_at`. It adds the table `ta_agent_canary`, with a unique key on `value_hash` and keys on `grant_id` and `user_id`. It changes no row. On MySQL the three column adds are one INSTANT step. On Postgres the `ALTER` holds a lock on `ta_agent_grant` until the commit. On D1 the undo of a user create checks the two new tables, and it stays one statement.
