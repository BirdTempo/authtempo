---
"@authtempo/core": minor
---

The account delete and the operator delete keep the agent grant rows of the user. So each delete on D1 keeps the limits of the last release: the grant delete was 1 query too many. No route accepts such a grant before the sweep, because the user row and the refresh rows are gone.

The sweep gets a step that deletes the agent grants of deleted users, with their refresh rows, while `agents` is on or off. `SweepResult.goneUserGrants` counts the grant rows. `SweepResult.goneUserGrantsLeft` is true while such rows can wait: then run the sweep again. A storage fault of the step writes `sweep.gone_user_grants_stopped`. A cursor walks the grant rows by user id, 100 rows in each sweep. So with R grant rows, the rows of a deleted user go within at most R / 100 + 1 runs of the step. One verification row of the new purpose `agent-user-cursor` holds the cursor. A D1 sweep sends 2 more queries for the step when it has room, and at most 6 more.

`auth.api.agents.use` reads the user row of its caller, 1 more query. So a caller from before an account delete gets the deny `invalid_token`.
