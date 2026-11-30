---
"@authtempo/core": minor
---

Add agent grants. A client changes a user grant into a narrower grant for one agent run, with a purpose, a life, and a budget (RFC 8693).

A resource asks core about each tool call of the agent: `auth.api.agents.use` in process, and `POST /oauth/agents/use` for a resource server. The route takes the client auth of introspection: a confidential client with `introspect: true`. The answer is allow, or deny with `invalid_token`, `grant_ended`, `budget_exhausted`, or `rate_limited`. The rules run in the order `live`, `rate`, `budget`, so a deny of the rate spends no unit. Each answer emits `agents.use`. The route counts `agents-use:ip` and `agents-use:client`, 600 in 60 seconds each. The `per_minute` of a grant counts on `agents-rate:grant`, and it is exact only with a shared limiter.

The guide at `/docs/guides/agent-grants/` tells the steps, which resource has which check, and the three limits of the design.
