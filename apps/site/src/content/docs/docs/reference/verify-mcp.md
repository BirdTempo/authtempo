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
| A `tools/call` of a listed tool | The use check decides, with the `effect`, `units`, `source`, `summary`, and `canary` of the entry, and the arguments of the call as `details`. An allow runs the handler with the same body. |
| A `tools/call` of a tool with `canary: true` | The use check runs, so core trips the grant. Then 403 `tool_not_listed` for each answer, an allow and a failed call too. The handler never runs for an agent token. A token of no grant reads no body, so the handler runs: make it answer a decoy name as an unknown tool, and do nothing. |
| A deny of the use check | 403 with its reason. A deny `grant_tainted` gives that reason. A deny `canary` gives `tool_not_listed`, as for a tool that is not listed. |
| A use check that gives no decision | 503 with no body. |

- Each 403 of this table has the body `{"error":"agent_denied","reason":"<reason>"}`, `content-type: application/json`, and `cache-control: no-store`. It has no `WWW-Authenticate` header: a scope challenge makes a client start a new authorization, and that does not help.
- Only `tools/call` asks the use check. A handler that runs a tool under another method name runs it with no check of the `tools` map.
- The body read has a cap of size and no limit of time. A client that opens a body and sends nothing holds the request until the platform ends it.
- `tools` is a map of a tool name to `{ effect, units?, source?, summary?, canary? }`. `effect` is `read` or `write`, and `units` is a whole number from 1 to 2147483647, 1 by default.
- `source` is `"trusted"` (the default) or `"untrusted"`. Give `"untrusted"` to a tool that reads content from outside, such as a web page or a mail. The first allowed use of such a tool marks the grant. A marked grant refuses each write with `grant_tainted` until the user clears the mark.
- `summary` is a text for the receipt of the call: 1 to 200 UTF-16 code units with no control or format character. An emoji such as 🙂 counts 2.
- `canary: true` makes a decoy: a tool that no real code serves. An agent that calls it trips the grant, and gets the answer of a tool that is not listed. Only `true` is a value; leave the key out for a real tool. The answer of a decoy takes one use check longer than the answer of a name that is not listed. With `onTrip: "report"`, an agent can tell them apart by time.
- The guard sends the `params.arguments` of the call as `details` when their canonical JSON (RFC 8785) has at most 8192 UTF-8 bytes. Larger arguments go with no `details`, and the use goes on: its receipt then has no `detailsHash`. A call with no `arguments` sends no `details`.
- Taint, receipts, and canary need core 0.6. Core 0.5.0 reads `token`, `tool`, `effect`, and `units` only and ignores each other field: it marks no grant, writes no receipt, and trips no grant. The guard still never runs a tool with `canary: true` for an agent token with such a core. The guard sends `units` 0 for a decoy, so a decoy call spends no unit there either. There it still counts one use on the `per_minute` of the grant, because that cap counts uses, not units.
- A wrong name or entry of `tools` throws at construction, with the name of the entry in the message. So does `tools` with a `Verifier` that has no `agentUse`, or with core's `auth` while `agents` is off.
- A token of no grant reads no body and asks no use check. So for such a token the guard runs the handler of a decoy name. Make the handler of a decoy do nothing.

[Give an agent a narrow grant](/docs/guides/agent-grants/) tells which resource has which check.

## The two sources

- A `Verifier` of `createVerifier`, for a server that is not the auth app. The wrapper uses it when the source has `verifyRequest`. A failure of `network` or `unexpected` gives 503. With `tools`, the wrapper asks `verifier.agentUse` at each tool call of an agent token.
- The `auth` of core, for an MCP route in the same Worker or process as the auth app. The wrapper calls `auth.caller` and maps its `subject` to `userId`. A throw of `caller` gives 503. With `tools`, the wrapper asks `auth.api.agents.use` at each tool call of an agent token.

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
