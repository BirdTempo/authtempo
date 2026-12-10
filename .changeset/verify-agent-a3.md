---
"@authtempo/verify": minor
---

The MCP guard knows the approval of one agent action.

Breaking: a tool with `approval: "always"` needs core 0.7. Core 0.6.0 ignores the field, and it allows with no approval. So against core 0.6.0 the guard answers 403 `approval_unsupported`, and the handler does not run.

Breaking: the answer of `verifier.agentUse` (`AgentUseResult`) gains the decision `wait` of the `UseAnswer` of core, and its allow gains the optional `approval_id`. `McpTool.summary` can be a function. A `switch` over the decision with no default fails its type check, and so does code that reads `summary` as a text. Treat a `wait` as no allow.

A `tools` entry takes `approval`. With `"always"`, each call waits for the person's approval of that exact call. With `"never"`, no call waits, also on a tainted grant. With no `approval`, core asks for an approval only for a write on a tainted grant. Another value throws at construction. The guard sends `approval`, and the approval id of a retry, to the use check. `verifier.agentUse` sends them as the form fields `approval` and `approval_id`.

The guard answers a wait in the form of the MCP revision of the request. A request of revision 2026-07-28 that declares the client capability `elicitation.url` gets HTTP 200 with the JSON-RPC result `input_required`. The result holds a URL elicitation under the key `authtempo-approval`. A request of revision 2025-11-25 gets HTTP 200 with the JSON-RPC error `-32042`, but only with the new guard option `urlElicitation2025: true`. Set it when each client of that revision on the route supports URL elicitation. Each other request gets 403 with the `reason` `approval_required`, `approval_id`, `approval_url`, `interval`, and `expires_in`. The handler never runs on a wait. A client sends the approval id of a retry in `params._meta["com.authtempo/approval-id"]`. A retry of revision 2026-07-28 that declined or cancelled the elicitation gets 403 `approval_required`, with no use check.

The text of a wait names the tool and the summary of the call, and no argument. `McpTool.summary` is a text, or a function of the arguments of the call. Put the value that the person must check in it, such as the recipient or the amount. The guard calls the function one time for each call that goes to the use check. A throw, or a result that breaks the text rule of a summary, answers 503, and the handler does not run. An async function throws at construction.

The guard reads a `wait` only when `approval_url` has the origin of the issuer. Else the answer reads as the deny `invalid_token`. A `Verifier` of `createVerifier` knows its issuer, and the `auth` of core has `baseURL`. A core source of your own needs the new field `baseURL`, else each wait reads as the deny. A `Verifier` that `createVerifier` did not make reads each wait as the deny too.

Each agent call changes in these ways:

- A call with no `params.arguments` now sends `details` `{}`, for each tool. So the receipt of such a call has the hash of `{}`, where 0.6.0 has null.
- Arguments that hold an integer outside the safe range of a double, such as 2^53 or 1e21, send no `details`. Such a call has no hash, and it cannot get an approval. Send such a number as a string.
- For a tool with `approval: "always"`, arguments that cannot bind answer 403 `approval_unbound`, with no use check. Such arguments have no canonical JSON of at most 8192 bytes, or they hold such an integer.
- With core 0.7 and its default config, a write on a tainted grant gets a wait, where 0.6.0 answered 403 `grant_tainted`.

The new 403 reasons of the guard are `approval_required`, `approval_unbound`, and `approval_unsupported`. Core adds the deny reasons `approval_denied` and `approval_expired`, and the guard answers 403 with them. `USE_ANSWER_MAX_BYTES` grows from 1024 to 4096, so that the longest wait answer fits.
