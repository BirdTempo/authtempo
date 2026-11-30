---
"@authtempo/compat-better-auth": minor
"@authtempo/cli": minor
---

Compat migration 0016 serves core's schema version 19. It adds the table `ta_agent_grant`, with a unique key on `path` and seven indexes. It adds `grant_id` to `ta_oauth_token`, nullable with no default, with an index. It adds `delegate_at` to `ta_oauth_consent`, nullable with no default. No column of the new table has a default, and the migration changes no row. The text names `ta_` tables only, so it is the same for every naming. The new export is `compatMigration0016Sql`.

Apply 0016 before you deploy core at version 19.

Better Auth has no agent grant. `agentGrant` is core's own table in a compat database, as `oauthToken` is.

The CLI knows schema version 19 and compat version 16. `authtempo migrate --target d1 --tables compat` copies 0016, and `authtempo generate` writes the new table and column.
