---
"@authtempo/adapter-sqlite": patch
"@authtempo/compat-better-auth": patch
---

The SQLite limiter works with `node:sqlite` on Node 22.13 to 22.19, 23.4 to 23.11, and 24.0 to 24.6. There each sign-in failed, also over the SQLite storage of `@authtempo/compat-better-auth`. In your own SQL on `driver.db` of `@authtempo/adapter-sqlite/node`, use plain `?` or `?1` to `?N`, and do not mix them.
