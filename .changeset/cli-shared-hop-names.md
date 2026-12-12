---
"@authtempo/cli": patch
---

The CLI reads `POST_QUANTUM_GROUP`, `POST_QUANTUM_PROTOCOL`, `isLoopbackHost`, and `LOCAL_RULE_TEXT` from `@authtempo/core/operator-secret`, and exports them again under the same names. No value and no rule changes. The checks of the CLI and the key agreement report of core now read one source.
