---
"@authtempo/compat-better-auth": minor
"@authtempo/cli": minor
---

Breaking: compat migration 0018 serves core's schema version 21. It adds `seq` to `ta_agent_grant`, not null with the default 0, so each grant of compat 17 reads 0: no receipt. It adds `tainted_at` and `tainted_by` to `ta_agent_grant`, nullable with no default, so each grant of compat 17 reads clean. It adds the table `ta_agent_receipt`, with a unique key on `grant_id` and `seq` and two indexes. It adds the table `ta_agent_canary`, with a unique key on `value_hash` and two indexes. No column of the two new tables has a default. The migration changes no Better Auth row. The text names `ta_` tables only, so it is the same for every naming. The new export is `compatMigration0018Sql`.

Apply 0018 before you deploy core at version 21. The storage refuses a database at compat 17.

Better Auth has no receipt and no canary. `agentReceipt` and `agentCanary` are core's own tables in a compat database, as `agentGrant` is. No foreign key names them, so a user delete on the Better Auth tables does not delete their rows. The account delete keeps them, and the sweep removes them.

The CLI knows schema version 21 and compat version 18. `authtempo migrate --target d1 --tables compat` copies 0018, and `authtempo generate` writes the two new tables and the three new columns.
