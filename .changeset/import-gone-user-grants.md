---
"@authtempo/import": patch
---

A new user record first reads the agent grants of its import id, 1 more query. When rows exist, 2 more queries delete the grants and their refresh rows. An account delete leaves the agent grants of the user to the sweep. A second run of the same export makes the same id again. So an old grant never returns with the new user. On D1 a new user record sends 14, 15, or 8 queries, was 13, 14, or 7.
