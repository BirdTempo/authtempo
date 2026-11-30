---
"@authtempo/core": minor
---

The account delete and the operator delete keep the agent grant rows of the user. So each delete on D1 keeps the limits of the last release: the grant delete was 1 query too many. No route accepts such a grant before the sweep, because the user row and the refresh rows are gone.

The sweep gets a step that deletes the agent grants of deleted users, with their refresh rows, while `agents` is on or off. `SweepResult.goneUserGrants` counts the grant rows. `SweepResult.goneUserGrantsLeft` is true while a round of the cursor over the grant rows is open. It is also true when the step did not run or a storage error stopped it. It is false at the run that ends a round. Each user who was gone when that round began has no grant row left. To erase each user who is gone now, run the sweep until the flag is false two times. A storage fault of the step writes `sweep.gone_user_grants_stopped`. The step reads 1000 grant rows in each run. With R grant rows, the rows of a deleted user go within at most R / 1000 + 1 runs of the step. A sweep with fewer than 6 free calls does not run the step, and that sweep does not count as a run. A cursor row that a parallel sweep made first ends the run as normal. One verification row of the new purpose `agent-user-cursor` holds the cursor. A D1 sweep sends 2 more queries for the step when it has room, and at most 6 more.

`auth.api.agents.use` reads the user row of its caller, 1 more query. So a caller from before an account delete gets the deny `invalid_token`.
