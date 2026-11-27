---
"@authtempo/adapter-d1": minor
"@authtempo/adapter-postgres": minor
"@authtempo/adapter-mysql": minor
"@authtempo/adapter-sqlite": minor
---

Breaking: schema version 19 adds the agent grants. The new model `agentGrant` holds the agent grants of one consent as a tree, with a unique `path`. `oauthToken` gets `grantId`. A storage adapter of your own stores these fields, and the conformance suite holds them.

Apply `0019_schema_v19` on D1, SQLite, and Postgres, or `0007_schema_v19` on MySQL, before you deploy core at version 19. Each adapter refuses a database at version 18.

The migration adds the table `ta_agent_grant` with its unique key on `path` and seven indexes. It adds the nullable column `grant_id` with no default, and its index. It adds the nullable column `delegate_at` to `ta_oauth_consent`, with no default and no index. No column of the new table has a default. It changes no row. A refresh row of version 18 reads null in `grantId`.
