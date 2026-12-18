---
"@authtempo/core": minor
---

`sweepExpired()` now answers `calls` and `callBudget`, and the `sweep` event has both fields. `calls` is the storage calls and the fetches that the sweep sent: the real count with each shipped adapter. `callBudget` is the limit of the sweep, 50 by default. The budget is a ceiling, not the cost of each run. Most kinds of expired rows go in one delete each, so a backlog of expired sessions or codes does not raise `calls`. A quiet sweep sends about 20 calls.

Breaking: `SweepResult` gains the required keys `calls` and `callBudget`. A test double of `SweepResult` needs them.
