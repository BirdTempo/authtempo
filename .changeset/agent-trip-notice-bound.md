---
"@authtempo/core": minor
---

A canary trip sends at most 5 mails to one user in one hour. The new limiter family `agents-trip:user` (`AGENT_TRIP_NOTICES`) counts the trip mails of one user. Past the cap a trip sends no mail; the action, the receipt, the event, and `hooks.agents.tripped` stay the same.

Each step of a trip after its commit runs alone. A step can be the second run of the action, the receipt, the hook, the user read, or the mail. A fault of one step emits its fault event, and the steps after it still run. A trip no longer rejects after its commit.
