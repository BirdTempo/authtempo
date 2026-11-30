---
"@authtempo/verify": minor
---

Add the use check of agent grants. The `oauth` caller of the `Verifier` and the `McpCaller` get the field `agent`. It holds the grant id and the purpose of a token of an agent grant, or it is null. The verifier refuses a token whose `gid`, `purpose`, or `act` claim has a form that core never signs. The new option `agentUse` takes the client of `introspect`. With it, `Verifier.agentUse` posts one tool call to `POST /oauth/agents/use` and answers allow, or deny with a reason. A decision or a reason that the package does not know reads as deny `invalid_token`.

`requireMcpAuth` gets the option `tools`: the effect and the units of each tool that an agent token may call. For an agent token, the guard reads the JSON-RPC body one time, up to `AGENT_BODY_MAX_BYTES` (1 MiB). It asks the use check at each `tools/call` and gives the handler a request with the same bytes. A batch, a body that is not one JSON object, and a duplicate key answer 403 `unreadable_request`. A tool that is not in `tools` answers 403 `tool_not_listed`. A deny answers 403 with `{"error":"agent_denied","reason":"<reason>"}` and no `WWW-Authenticate` header. A use check that gives no decision answers 503, and the handler does not run. A token of no grant takes the path of before, with no body read and no use check.

Breaking: a guard with no `tools` option answers 403 to an agent token. Code that builds an `oauth` caller or a `McpCaller` must set `agent`. A core-shaped source whose caller has no `agent` field gets 401.
