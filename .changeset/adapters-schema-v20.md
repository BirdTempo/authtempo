---
"@authtempo/adapter-d1": minor
"@authtempo/adapter-postgres": minor
"@authtempo/adapter-mysql": minor
"@authtempo/adapter-sqlite": minor
---

Breaking: schema version 20 adds the client label of a session. `session` gets `client`. A storage adapter of your own stores this field, and the conformance suite holds it.

Apply `0020_schema_v20` on D1, SQLite, and Postgres, or `0008_schema_v20` on MySQL, before you deploy core at version 20. Each adapter refuses a database at version 19.

The migration adds the nullable column `client` to `ta_session`, with no default, no fill, and no index. On MySQL it is `TEXT`, and the column add is INSTANT. It changes no row. A session of version 19 reads null in `client`.
