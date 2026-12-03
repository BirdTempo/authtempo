---
"@authtempo/compat-better-auth": minor
"@authtempo/cli": minor
---

Breaking: compat migration 0017 serves core's schema version 20. It adds `taClient` to Better Auth's `session` table, nullable with no default and no fill. The mapping reads it as core's field `client`, so a session of compat 16 reads null. The migration changes no row. The text names the session table, so tables with other names take the text of the new export `compatMigration0017Sql`.

Apply 0017 before you deploy core at version 20. The storage refuses a database at compat 16.

The CLI knows schema version 20 and compat version 17. `authtempo migrate --target d1 --tables compat` copies 0017, and `authtempo generate` writes the new column.
