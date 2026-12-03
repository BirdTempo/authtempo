---
"@authtempo/core": minor
---

Breaking: move the schema to version 20. The session gets the field `client`, a nullable string with no index. It holds the label of `handoff.clients` whose redirect received the handoff code of the session. It tells which redirect received the code, not which program holds the session. Only the handoff redeem sets it. Every other sign-in writes null, and a row of version 19 reads null after the migration. A storage adapter of your own stores the new field, and the conformance suite holds it.

A `session.beforeCreate` hook cannot set `client`. A hook answer that names it stops the sign-in with `hook_failed` and emits `session.patch_refused` with the field `client`.

`SessionOpen` and `SessionInput` get the optional `client`. `SCHEMA_VERSION` is 20, and each adapter refuses a database at version 19.
