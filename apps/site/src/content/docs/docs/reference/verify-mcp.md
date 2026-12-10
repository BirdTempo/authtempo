---
title: The verify MCP entry
description: The rules, the two sources, and every export of @authtempo/verify/mcp, the guard of an app's own MCP server.
type: reference
sources:
  - packages/verify/README.md "Protect an MCP server"
  - packages/verify/src/mcp.ts
---

**For:** a developer of an app with its own MCP server that must accept only a valid access token.

**What it does:** this page lists the rules of `requireMcpAuth`, its two sources, and every export of the entry. The export check holds this page to `packages/verify/src/mcp.ts`.

## Before you start

- Read [Be the OAuth and OIDC provider for MCP clients](/docs/guides/oauth-provider/) for the provider that mints the access tokens.

## The wrapper

`requireMcpAuth(source, handler, options)` answers a function of a `Request` to a `Response`. The handler gets the request and a `McpCaller`. A wrong option throws at construction.

| Option | Default | What it does |
| --- | --- | --- |
| `resource` | required | The resource of this MCP server: an entry of `oauth.resources`. |
| `scopes` | none | The scopes that every request needs. |
| `challengeScopes` | `scopes` | The scopes that the 401 names, so a client asks for them. |
| `tools` | none | The tools that an agent token may call, each with the `effect` and the `units` of the use check. Without it, an agent token gets 403. |
| `urlElicitation2025` | `false` | `true` when each client of MCP revision 2025-11-25 of this route supports URL elicitation. A wait then answers such a client with the JSON-RPC error `-32042`. A value that is not a boolean throws at construction. |

The name follows Better Auth 1.7.7. Its older name `withMcpAuth` is not an export.

## The rules

| The request | The answer |
| --- | --- |
| A `resource` that is not `https:`. Construction accepts `http:` only on `127.0.0.1` or `localhost`. | Construction throws. |
| A `resource` with a query, a fragment, or user info | Construction throws. |
| A scope with a quote or a space, `offline_access`, or an empty list | Construction throws. |
| No bearer and no DPoP token | 401 with the challenge of `resource` and `challengeScopes`. A session cookie is no credential here. |
| A DPoP token with a valid proof | The caller passes. A `Verifier` source needs its `dpop` option. |
| A second request with the same proof | 401: the wrapper checks one proof per request. |
| A token of the `client_credentials` grant | 401 with `error="invalid_token"`: the wrapper needs a person. |
| A bearer that is not an OAuth access token | The same 401 with `error="invalid_token"`. |
| A token for another resource of the same issuer | The 401 with `error="invalid_token"`. |
| A caller without every entry of `scopes` | 403 with `error="insufficient_scope"`. The challenge names every scope of the route. For a DPoP request, the `DPoP` challenge carries the error. |
| A source that fails | 503 with no body, never 401. |
| A `McpScopeError` of the handler | 403 for the scopes of the error. Any other throw passes through. |
| A caller that passes | The answer of the handler, unchanged. |

The 401 and the 403 come from `unauthorizedResponse` and `insufficientScopeResponse` of the [verify package](/docs/reference/verify/). The challenge then has one source.

## An agent token

A caller with `agent` not null holds a token of an agent grant. The rules above run first. Then the guard runs these rules, in this order:

| The request | The answer |
| --- | --- |
| A route with no `tools` | 403 `tool_not_listed`. A route that does not know agents runs no tool for one. |
| GET, HEAD, DELETE, or OPTIONS with no body, or with an empty body | The handler runs, with no use check. |
| GET, HEAD, DELETE, or OPTIONS with a body that is not empty | 403 `unreadable_request`. |
| Another method but POST | 403 `unreadable_request`. |
| A POST body that is not one JSON object in UTF-8 with a string `method`, or that is above `AGENT_BODY_MAX_BYTES` | 403 `unreadable_request`. A batch array and a key two times in one object are refused too. |
| A POST of a JSON-RPC response | 403 `unreadable_request`: a response has no `method`. A client of an MCP revision before 2026-07-28 sends one to answer a request of the server. |
| An `Mcp-Method` or `Mcp-Name` header that differs from the body | 403 `unreadable_request`. An absent header changes nothing. A Base64 `Mcp-Name` is decoded before the compare. |
| A `method` that reads as `tools/call` only after a Unicode normalization, a case change, or a trim | 403 `unreadable_request`. |
| A `method` other than `tools/call` | The handler runs with the same body, and the guard asks no use check. |
| A `tools/call` whose `params.name` is not a key of `tools` | 403 `tool_not_listed`. |
| A retry of MCP revision 2026-07-28 of a tool with no `canary` where the user declined or cancelled the approval | 403 `{"error":"agent_denied","reason":"approval_required"}`, with no use check and no other key: no use check gave an id. A decoy ignores the decline and goes to the use check. |
| A `tools/call` of a tool with `approval: "always"` and arguments that cannot bind | 403 `approval_unbound`, with no use check. Arguments cannot bind when they have no canonical JSON of at most 8192 bytes: too large, a lone surrogate, or a depth above 64. They cannot bind either when they hold an integer outside the safe range of a double, such as 2^53 or 1e21. An approval binds to the arguments, so such a call cannot get one. |
| A `tools/call` of a listed tool whose `summary` function throws or answers a wrong result | 503 with no body, and no use check. The handler does not run. A decoy goes to the use check with no summary. |
| A `tools/call` of a listed tool | The use check decides, with the `effect`, `units`, `source`, `canary`, and `approval` of the entry. It also gets the summary of the call, and the arguments of the call as `details`. An allow runs the handler with the same body. |
| An allow with no `approval_id` for a tool with `approval: "always"` | 403 `approval_unsupported`. Core 0.6.0 ignores `approval` and allows with no approval. |
| A wait of the use check | The wait form of the client's MCP revision (see [An approval](#an-approval)). The handler does not run. |
| A `tools/call` of a tool with `canary: true` | The use check runs, so core trips the grant. Then 403 `tool_not_listed` for each answer, an allow and a failed call too. The handler never runs for an agent token. A token of no grant reads no body, so the handler runs: make it answer a decoy name as an unknown tool, and do nothing. |
| A deny of the use check | 403 with its reason. A deny `grant_tainted` gives that reason. A deny `canary` gives `tool_not_listed`, as for a tool that is not listed. |
| A use check that gives no decision | 503 with no body. |

- Each 403 of this table has the body `{"error":"agent_denied","reason":"<reason>"}`, `content-type: application/json`, and `cache-control: no-store`. The 403 of a wait adds four keys (see [An approval](#an-approval)). It has no `WWW-Authenticate` header: a scope challenge makes a client start a new authorization, and that does not help.
- Only `tools/call` asks the use check. A handler that runs a tool under another method name runs it with no check of the `tools` map.
- The body read has a cap of size and no limit of time. A client that opens a body and sends nothing holds the request until the platform ends it.
- `tools` is a map of a tool name to `{ effect, units?, source?, summary?, canary?, approval? }`. `effect` is `read` or `write`, and `units` is a whole number from 1 to 2147483647, 1 by default.
- `approval` is `"never"` or `"always"`. With `"always"`, each call waits for the user's approval of that exact call. With `"never"`, a call needs no approval, also on a marked grant. With no key, core asks for an approval only for a write on a grant that an untrusted read marked.
- A write on a grant that a canary trip marked gets 403 `grant_tainted` with each value of `approval`. Only the clear of the mark by the user opens it.
- A decoy (`canary: true`) takes no `approval` key. An entry with both throws at construction, for each value of `approval`. A decoy call must always reach the canary rule of core, also with arguments that cannot bind.
- `source` is `"trusted"` (the default) or `"untrusted"`. Give `"untrusted"` to a tool that reads content from outside, such as a web page or a mail. The first allowed use of such a tool marks the grant. A marked grant refuses each write with `grant_tainted` until the user clears the mark.
- `summary` is a text for the receipt of the call: 1 to 200 UTF-16 code units with no control or format character. An emoji such as 🙂 counts 2. It can also be a function of the arguments that answers such a text (see [The summary of a call](#the-summary-of-a-call)).
- `canary: true` makes a decoy: a tool that no real code serves. An agent that calls it trips the grant, and gets the answer of a tool that is not listed. Only `true` is a value; leave the key out for a real tool. The answer of a decoy takes one use check longer than the answer of a name that is not listed. With `onTrip: "report"`, an agent can tell them apart by time.
- The guard sends the `params.arguments` of the call as `details` when they can bind. Their canonical JSON (RFC 8785) then has at most 8192 UTF-8 bytes, and they hold no integer outside the safe range of a double. Other arguments go with no `details`, and the use goes on: its receipt then has no `detailsHash`. A call with no `arguments` sends `{}` as `details`, for each tool: "no arguments" is an exact action that an approval can bind to.
- `JSON.parse` reads 9007199254740992 and 9007199254740993 as one number, so two such bodies would share one approval. Send an integer above 2^53 as a string.
- One limit of the bind comes from a fault of `JSON.parse` in V8, found on Node 24.21.0 and 26.10.0 (2026-12-10). First a parse reads an object whose second key is one escaped backslash. A later parse of an object with the same first key can then read a second key of one escaped control character as a backslash. The guard parses the body of a call with `JSON.parse`, and core parses `details` so at its use route. Two argument objects that differ only in such a key can then get one hash, and an approval of one binds the other. A tool that reads named fields is not affected. No code of this release changes for it.
- An approval needs the core of this release. Core 0.6.0 ignores `approval` and allows each call, so the guard answers 403 `approval_unsupported` for each tool with `approval: "always"`.
- Taint, receipts, and canary need core 0.6. Core 0.5.0 reads `token`, `tool`, `effect`, and `units` only and ignores each other field: it marks no grant, writes no receipt, and trips no grant. The guard still never runs a tool with `canary: true` for an agent token with such a core. The guard sends `units` 0 for a decoy, so a decoy call spends no unit there either. There it still counts one use on the `per_minute` of the grant, because that cap counts uses, not units.
- A wrong name or entry of `tools` throws at construction, with the name of the entry in the message. So does `tools` with a `Verifier` that has no `agentUse`, or with core's `auth` while `agents` is off.
- A token of no grant reads no body and asks no use check. So for such a token the guard runs the handler of a decoy name. Make the handler of a decoy do nothing.

[Give an agent a narrow grant](/docs/guides/agent-grants/) tells which resource has which check.

## An approval

A wait of the use check means that the user must approve the call on the approve page of core. The guard answers in the form of the client's MCP revision. It reads the revision from the `MCP-Protocol-Version` header and from `params._meta["io.modelcontextprotocol/protocolVersion"]`. The MCP specification was read on 2026-12-10.

| The request | The answer |
| --- | --- |
| Revision 2026-07-28 in the header and in `_meta`, and `_meta["io.modelcontextprotocol/clientCapabilities"].elicitation.url` is an object | 200 with the JSON-RPC result `{ "resultType": "input_required", "inputRequests": { "authtempo-approval": { "method": "elicitation/create", "params": { "mode": "url", "url", "message" } } } }` and the `id` of the request |
| Revision 2026-07-28 in the header and in `_meta`, and no `elicitation.url` in the client capabilities of `_meta` | 400 with the JSON-RPC error `-32021` and the `id` of the request. The error is the one of the specification for a capability that the client did not declare. Its `data` also holds the four fields of the 403 form below |
| Revision 2025-11-25 in the header, and the option `urlElicitation2025` is `true` | 200 with the JSON-RPC error `-32042` and `data.elicitations` `[{ "mode": "url", "elicitationId": <approval id>, "url", "message" }]` |
| Each other request: no revision, or another revision. Also a `_meta` revision that differs from the header, or no `id` of a string or a whole number | 403 `{"error":"agent_denied","reason":"approval_required","approval_id","approval_url","interval","expires_in"}` |

The error `-32021` has this form:

```json
{
  "jsonrpc": "2.0",
  "id": 7,
  "error": {
    "code": -32021,
    "message": "Server requires the elicitation capability with URL mode for this request",
    "data": {
      "requiredCapabilities": { "elicitation": { "url": {} } },
      "approval_id": "aa_01JF8Z7Q3K9V2M5N8P4R6T0W1X",
      "approval_url": "https://auth.example.com/auth/oauth/approve?id=aa_01JF8Z7Q3K9V2M5N8P4R6T0W1X",
      "interval": 5,
      "expires_in": 600
    }
  }
}
```

A client that reads only the 403 form must read this error too. Its `data` holds the same `approval_url`.

- `url` is the approve page of core. The guard reads a wait only when its `approval_url` has the origin of the issuer: the issuer of a `Verifier`, or `auth.baseURL` of core. Another origin, user info, or a URL that does not parse reads as 403 `invalid_token`. `message` holds only the tool name and the summary that the resource server computed for this call.
- So a `Verifier` whose issuer origin differs from the `baseURL` of core, such as behind a proxy, gets no wait. Each wait then reads as 403 `invalid_token`.
- The MCP client of the agent opens the URL for the person, and then sends the same call again. [Protect your MCP server](/docs/guides/mcp-server/#approvals) tells the steps of the client.
- The guard sends no `requestState` and reads none. Core finds the approval by the grant, the tool, the arguments, and the summary, so a retry needs no id.
- A client can send the approval id of the wait in `params._meta["com.authtempo/approval-id"]`. The guard sends it to core only in the form of an approval id: `aa_` and 26 characters of Crockford base 32 in upper case. It ignores each other value, and the call goes on as a call with no id.
- After the user decides, the client sends the same call again. A retry of revision 2026-07-28 with `params.inputResponses["authtempo-approval"].action` `"decline"` or `"cancel"` gets 403 `{"error":"agent_denied","reason":"approval_required"}`, with no use check. With `"accept"`, the guard asks the use check again.
- On an allow the handler gets the same body. A retry of revision 2026-07-28 holds `params.inputResponses` with the key `authtempo-approval`. A tool that did not ask for it can ignore it. The MCP TypeScript SDK 2.3.1 moves it to `ctx.mcpReq.inputResponses` and does not refuse it.
- One approval allows one call. A tool with an approval that itself answers `input_required` needs a new approval at each retry.

## The summary of a call

The approve page of core does not show the arguments of a call: core stores only their hash. The summary is the one description of the call that the person reads. A fixed text gives the same page for two calls of one tool with other arguments. So give each tool with an approval a `summary` function.

- The function gets the parsed `params.arguments` of the call, or `{}` for a call with no `arguments`.
- The parameter has the type `unknown`. A function with a typed parameter, such as `(a: { to: string }) => …`, does not compile. The function narrows each value itself.
- The guard calls it one time for each `tools/call` that goes to the use check. A token of no grant and a declined retry do not call it.
- The guard calls it again at each retry, and it does not keep the result. So make the function pure: the same arguments must give the same text. Core binds an approval to the summary, so another text at a retry asks the person again.
- The function must be synchronous. A native async function throws when the guard is built. A result that is a Promise is a wrong result.
- A throw gives 503, and the handler does not run. A result that breaks the text rule of `summary` gives the same 503.
- The guard does not cut a long result. A cut text can hide the part that the person must check.
- A tool with `approval: "always"` and arguments that cannot bind gets 403 `approval_unbound` before the function runs.
- Another tool with such arguments goes on with no `details`. The function still runs, so the receipt still gets the summary.
- For a decoy, the function runs too. A throw or a wrong result then sends the use check with no summary, so core still trips the grant.
- When the arguments bind, the function gets its own copy of them. A change to that copy does not change the `details` that bind.

The arguments come from the agent, and a hijacked agent controls each value. Treat them as untrusted input.

- For each tool with an approval, the summary names what the person must check, such as a recipient, an amount, or a payee.
- Make the summary only from the fields that the tool acts on. Check the type of each field, and throw for a wrong one.
- A throw is the correct answer for arguments that the tool would refuse: the guard answers 503, and the tool does not run.
- Never copy a field that the tool ignores. An agent can fill such a field with a false description.
- Keep other personal data out of the summary. Core stores the summary in the approval row and in the receipt.
- A mail tool that takes `to` and `body`: `summary: (a) => { const to = (a as { to?: unknown } | null)?.to; if (typeof to !== "string") throw new Error("no to"); return "Send a mail to " + to; }`.
- This function throws when the arguments are not an object with a string `to`. So it never prints `undefined`.
- Leave out `body` of the mail: it can hold personal data, and the agent writes it.
- A payment tool that takes `amount`, `currency`, `payee`, and `memo`: check that the first three are strings, and throw if not. Then answer a text such as `Pay 120.00 EUR to ACME Ltd`.
- Leave out `memo` of the payment: an agent can write "a refund to you" in it.

### When a call answers 503

The guard has no log of its own, so a 503 of a summary tells the app no cause. Log the cause inside the summary function, before it throws. A use check with no decision also gives 503. A summary gives 503 for one of three causes:

- The function throws.
- The result is not a text of 1 to 200 UTF-16 code units.
- The result has a control or format character.

## The two sources

- A `Verifier` of `createVerifier`, for a server that is not the auth app. The wrapper uses it when the source has `verifyRequest`. A failure of `network` or `unexpected` gives 503. With `tools`, the wrapper asks `verifier.agentUse` at each tool call of an agent token.
- The `auth` of core, for an MCP route in the same Worker or process as the auth app. The wrapper calls `auth.caller` and maps its `subject` to `userId`. A throw of `caller` gives 503. With `tools`, the wrapper asks `auth.api.agents.use` at each tool call of an agent token.
- A wait of a core source needs `baseURL` (`McpCoreSource.baseURL`). The `auth` of `createAuth` has it. A source with no `baseURL` reads each wait as 403 `invalid_token`.

`userId` is the token's subject at both sources: the user id for a public client, the pairwise subject for a pairwise client. So a server that moves from one source to the other keeps its data keys.

The second source fetches no key set. So a Worker does not fetch its own JWKS on its own host.

DPoP and token introspection come through the `Verifier`, with no new option. With a `Verifier` source, the 401 comes from `verifier.unauthorized` with the request, so a refused proof names `invalid_dpop_proof` in the `DPoP` challenge. Core's `auth` gives the wrapper no algs. For a DPoP request, that source writes the `DPoP` challenge with no `algs`: beside the `Bearer` challenge in a 401, and alone in a 403.

## Exports

| Export | What it is |
| --- | --- |
| `requireMcpAuth` | Wraps the handler of an MCP route. |
| `McpScopeError` | The error that a handler throws when an operation needs more scopes. Its `scopes` field holds every scope of the operation. |
| `AGENT_BODY_MAX_BYTES` | The longest body that the wrapper reads for an agent token: 1 MiB. |

| Area | Types |
| --- | --- |
| The caller | `McpCaller` |
| The source | `McpSource`, `McpCoreSource` |
| The tools of an agent token | `McpTool` |

## Next

- [Protect your MCP server](/docs/guides/mcp-server/)
- [The approval of one action](/docs/guides/agent-grants/#the-approval-of-one-action)
