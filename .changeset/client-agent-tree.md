---
"@authtempo/client": minor
---

`client.oauth.grants()` answers the agent trees of each grant in `agents`, with `agentsTruncated`. The answer holds at most 200 nodes in all, the newest. When the user has more, `agentsTruncated` is true on each grant. Each node is an `AgentGrantNodeJSON`, and each date of a node is an ISO string. `client.oauth.revoke` takes `{ clientId }` or `{ grantId }`, exactly one. `grantId` ends one agent grant of the person and each grant below it.

Breaking: `OAuthGrantJSON` has two new required fields, `agents` and `agentsTruncated`. Code that builds an `OAuthGrantJSON` value, such as a test double, must add them.
