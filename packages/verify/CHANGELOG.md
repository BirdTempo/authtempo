# @authtempo/verify

## 0.11.0

### Patch Changes

- Updated dependencies [ebc2bc0]
- Updated dependencies [317b87e]
  - @authtempo/core@0.11.0
  - @authtempo/client@0.11.0

## 0.10.0

### Patch Changes

- @authtempo/client@0.10.0
  - @authtempo/core@0.10.0

## 0.9.0

### Patch Changes

- Updated dependencies [7a7455a]
  - @authtempo/core@0.9.0
  - @authtempo/client@0.9.0

## 0.8.0

### Patch Changes

- Updated dependencies [5a93c79]
- Updated dependencies [906c25c]
- Updated dependencies [5a93c79]
- Updated dependencies [906c25c]
  - @authtempo/client@0.8.0
  - @authtempo/core@0.8.0

## 0.7.0

### Minor Changes

- cca15ef: The MCP guard knows the approval of one agent action.
  
  Breaking: a tool with `approval: "always"` needs core 0.7. Core 0.6.0 ignores the field, and it allows with no approval. So against core 0.6.0 the guard answers 403 `approval_unsupported`, and the handler does not run.
  
  Breaking: the answer of `verifier.agentUse` (`AgentUseResult`) gains the decision `wait` of the `UseAnswer` of core, and its allow gains the optional `approval_id`. `McpTool.summary` can be a function. A `switch` over the decision with no default fails its type check, and so does code that reads `summary` as a text. Treat a `wait` as no allow.
  
  Breaking: two answers of the guard change against core 0.7 for the same request. First, the guard now sends `details` `{}` for a `tools/call` with no `arguments`. Take a write tool with no `approval` key, and a grant that an untrusted read tainted. A call of that tool with no `arguments` now waits for an approval. The guard of 0.6 answered 403 `grant_tainted` for it. To keep the deny, give the tool `approval: "never"`. Second, the guard reads a wait only when its `approval_url` has the origin of core. A core source of your own, an object in place of `auth`, needs the new field `baseURL`, equal to `auth.baseURL`. With no `baseURL`, each wait reads as 403 `invalid_token`. Set `baseURL` on your own core source. The `auth` of `createAuth` has it.
  
  Breaking: a decoy tool takes no `approval` key. `requireMcpAuth` throws at construction for a `tools` entry with `canary: true` and an `approval` key, also an inherited one, for each value of it. Remove the `approval` key from each decoy entry. A decoy call must always reach the canary rule of core. With `approval: "always"`, arguments that cannot bind stopped the call before that rule, so the trap did not trip.
  
  A `tools` entry takes `approval`. With `"always"`, each call waits for the person's approval of that exact call. With `"never"`, no call waits, also on a tainted grant. With no `approval`, core asks for an approval only for a write on a grant that an untrusted read tainted. A write on a grant that a canary trip tainted gets 403 `grant_tainted` with each value of `approval`. Another value throws at construction. The guard sends `approval`, and the approval id of a retry, to the use check. `verifier.agentUse` sends them as the form fields `approval` and `approval_id`. The guard sends no `approval` and no approval id for a decoy tool.
  
  The guard answers a wait in the form of the MCP revision of the request. A request of revision 2026-07-28 that declares the client capability `elicitation.url` gets HTTP 200 with the JSON-RPC result `input_required`. The result holds a URL elicitation under the key `authtempo-approval`. A request of revision 2026-07-28 that does not declare `elicitation.url` gets HTTP 400 with the JSON-RPC error `-32021`. Its `data` holds `requiredCapabilities` and the fields `approval_id`, `approval_url`, `interval`, and `expires_in`. For each of these two forms, the header `MCP-Protocol-Version` and the revision in `_meta` must agree. A request of revision 2025-11-25 gets HTTP 200 with the JSON-RPC error `-32042`, but only with the new guard option `urlElicitation2025: true`. Set it when each client of that revision on the route supports URL elicitation. Each other request gets 403 with the `reason` `approval_required`, `approval_id`, `approval_url`, `interval`, and `expires_in`. A client that reads only the 403 form must also read the error `-32021`. The handler never runs on a wait.
  
  A client sends the approval id of a retry in `params._meta["com.authtempo/approval-id"]`. The guard sends it to core only in the form of an approval id: `aa_` and 26 characters. It ignores each other value, and the call goes on as a call with no id. A retry of revision 2026-07-28 that declined or cancelled the elicitation gets 403 `approval_required`, with no use check.
  
  The text of a wait names the tool and the summary of the call, and no argument. `McpTool.summary` is a text, or a function of the arguments of the call. Put the value that the person must check in it, such as the recipient or the amount. Core binds an approval to the summary too, so the function must give the same text for the same arguments. The guard calls the function one time for each call that goes to the use check. A throw, or a result that breaks the text rule of a summary, answers 503, and the handler does not run. An async function throws at construction.
  
  The guard reads a `wait` only when `approval_url` has the origin of the issuer. Else the answer reads as the deny `invalid_token`. A `Verifier` of `createVerifier` knows its issuer, and the `auth` of core has `baseURL`. A `Verifier` that `createVerifier` did not make reads each wait as the deny too.
  
  Each agent call changes in these ways:
  
  - A call with no `params.arguments` now sends `details` `{}`, for each tool. So the receipt of such a call has the hash of `{}`, where 0.6.0 has null.
  - Arguments that hold an integer outside the safe range of a double, such as 2^53 or 1e21, send no `details`. Such a call has no hash, and it cannot get an approval. Send such a number as a string.
  - For a tool with `approval: "always"`, arguments that cannot bind answer 403 `approval_unbound`, with no use check. Such arguments have no canonical JSON of at most 8192 bytes, or they hold such an integer.
  - With core 0.7 and its default config, a write on a grant that an untrusted read tainted gets a wait, where 0.6.0 answered 403 `grant_tainted`.
  
  A limit of the bind stays, found on Node 24.21.0 and 26.10.0. It is a fault of `JSON.parse` in V8. First a parse reads an object whose second key is one escaped backslash. A later parse of an object with the same first key can then read a second key of one escaped control character as a backslash. The guard of `@authtempo/verify` parses the body of a call with `JSON.parse`, and core parses `details` with `JSON.parse` at its use route. Two argument objects that differ only in such a key can then get one hash, so an approval of one binds the other. A tool that reads named fields is not affected.
  
  The new 403 reasons of the guard are `approval_required`, `approval_unbound`, and `approval_unsupported`. Core adds the deny reasons `approval_denied` and `approval_expired`, and the guard answers 403 with them. `USE_ANSWER_MAX_BYTES` grows from 1024 to 4096, so that the longest wait answer fits.

### Patch Changes

- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
  - @authtempo/core@0.7.0
  - @authtempo/client@0.7.0

## 0.6.0

### Minor Changes

- 4d7f0e3: The MCP guard knows the receipts, the canaries, and the taint of agent grants. A `tools` entry takes `source` (`"trusted"` or `"untrusted"`), `summary` (1 to 200 UTF-16 code units), and `canary: true`. A wrong value throws at construction, with the name of the entry. For an agent token the guard sends the `params.arguments` of a call as `details`, when their canonical JSON has at most 8192 bytes. A deny `grant_tainted` answers 403 with that reason. A deny `canary` answers the 403 of a tool that is not listed. For an agent token the guard never runs a tool with `canary: true`: each answer of core gives that same 403. A token of no grant gets no use check, so the handler runs for a decoy name: make it answer as for an unknown tool. The guard sends `units` 0 for a decoy, so core 0.5.0 spends no unit on a decoy call. Core 0.5.0 still counts the call as one use on the `per_minute` of the grant.
  
  `verifier.agentUse` sends `source`, `summary`, `details`, and `canary` as form fields. `verifier.checkReceiptHead({ head, receipts })` checks a page of the receipt read against its signed head, with the key set of the verifier. It answers `{ ok: true, grantId, first, last }` or a reason: `signature`, `claims`, `rows`, or `gap`. It compares the rows before the numbers. So a removed, added, or changed row answers `rows`, and `gap` answers only for rows that core signed with a missing number. The method is new in this release, so no released result changes.
  
  Breaking: `Verifier` gains the required method `checkReceiptHead`. A hand-built `Verifier`, such as a test double, must add it.
  
  Taint, receipts, and canary need core 0.6. Core 0.5.0 ignores the new fields.

### Patch Changes

- Updated dependencies [d232de0]
- Updated dependencies [13ccdba]
- Updated dependencies [70bac44]
- Updated dependencies [1a52ec0]
- Updated dependencies [6b6a94f]
- Updated dependencies [16cd884]
- Updated dependencies [f4ab267]
  - @authtempo/core@0.6.0
  - @authtempo/client@0.6.0

## 0.5.0

### Minor Changes

- de544ed: The verifier checks ML-DSA-44 tokens. It needs ML-DSA-44 in the Web Crypto of the runtime: Node 24.7 or newer, or the Workers flag `webcrypto_modern_algorithms`. Without it, such a token answers null, and tokens of the other algorithms still verify. `INTROSPECT_MAX_BYTES` stays 65,536.
  
  The verifier copies the body of an answer or a request into one buffer as it reads, and it keeps no chunk. A body of many small chunks now uses less memory. The limits and the answers do not change.
  
  Breaking: `KEY_SET_MAX_BYTES` is 262,144. It was 65,536. A verifier now reads up to four times more bytes from the host of the key set. A set of 101 ML-DSA-44 keys has 185,648 bytes. If your code holds the number 65,536 for this limit, use the constant.
  
  Breaking: the verifier drops a key of the key set with a `priv` member, so a token of that key answers null. Remove `priv` from the key set.
  
  Breaking: with `dpop`, the verifier refuses a proof whose `jwk` has a `priv` member. Send only the public members in the `jwk`.

### Patch Changes

- Updated dependencies [17997c7]
- Updated dependencies [de544ed]
  - @authtempo/core@0.5.0
  - @authtempo/client@0.5.0

## 0.4.2

### Patch Changes

- @authtempo/client@0.4.2
  - @authtempo/core@0.4.2

## 0.4.1

### Patch Changes

- Updated dependencies [9f1cbda]
  - @authtempo/core@0.4.1
  - @authtempo/client@0.4.1

## 0.4.0

### Patch Changes

- Updated dependencies [f3cfe30]
- Updated dependencies [7a064d3]
- Updated dependencies [7e5dc99]
- Updated dependencies [4f3e51c]
- Updated dependencies [cbf24d1]
- Updated dependencies [0418a8f]
- Updated dependencies [da3f7ba]
- Updated dependencies [733c70a]
- Updated dependencies [4908561]
- Updated dependencies [6470f5b]
  - @authtempo/client@0.4.0
  - @authtempo/core@0.4.0

## 0.3.0

### Minor Changes

- a4d067a: Add the use check of agent grants. The `oauth` caller of the `Verifier` and the `McpCaller` get the field `agent`. It holds the grant id and the purpose of a token of an agent grant, or it is null. The verifier refuses a token whose `gid`, `purpose`, or `act` claim has a form that core never signs. The new option `agentUse` takes the client of `introspect`. With it, `Verifier.agentUse` posts one tool call to `POST /oauth/agents/use` and answers allow, or deny with a reason. A decision or a reason that the package does not know reads as deny `invalid_token`.
  
  `requireMcpAuth` gets the option `tools`: the effect and the units of each tool that an agent token may call. For an agent token, the guard reads the JSON-RPC body one time, up to `AGENT_BODY_MAX_BYTES` (1 MiB). It asks the use check at each `tools/call` and gives the handler a request with the same bytes. A batch, a body that is not one JSON object, and a duplicate key answer 403 `unreadable_request`. A tool that is not in `tools` answers 403 `tool_not_listed`. A deny answers 403 with `{"error":"agent_denied","reason":"<reason>"}` and no `WWW-Authenticate` header. A use check that gives no decision answers 503, and the handler does not run. A token of no grant takes the path of before, with no body read and no use check.
  
  Breaking: a guard with no `tools` option answers 403 to an agent token. Code that builds an `oauth` caller or a `McpCaller` must set `agent`. A core-shaped source whose caller has no `agent` field gets 401.

### Patch Changes

- Updated dependencies [fd2cb6f]
- Updated dependencies [d05637e]
- Updated dependencies [7198cae]
- Updated dependencies [655f2fc]
- Updated dependencies [a9d839c]
- Updated dependencies [412799f]
- Updated dependencies [0098c6f]
  - @authtempo/core@0.3.0
  - @authtempo/client@0.3.0

## 0.2.0

### Patch Changes

- Updated dependencies [c79bf6c]
- Updated dependencies [45bcab6]
- Updated dependencies [41ad872]
- Updated dependencies [d182103]
- Updated dependencies [e386ff8]
- Updated dependencies [227d5c6]
- Updated dependencies [ee41ba3]
- Updated dependencies [b456151]
- Updated dependencies [bc4768d]
- Updated dependencies [8b3ccc6]
- Updated dependencies [2c2dcbd]
- Updated dependencies [7aa0599]
- Updated dependencies [1a22e8a]
- Updated dependencies [5a0384d]
- Updated dependencies [1b83f8c]
- Updated dependencies [04792aa]
- Updated dependencies [d64537a]
- Updated dependencies [01e1b69]
- Updated dependencies [35325a9]
- Updated dependencies [4d41f15]
  - @authtempo/core@0.2.0
  - @authtempo/client@0.2.0

## 0.1.1

### Patch Changes

- Updated dependencies
  - @authtempo/core@0.1.1
  - @authtempo/client@0.1.1

## 0.1.0

### Patch Changes

- 48a2484: Each package names its Node floor in `engines` and lists `CHANGELOG.md` in `files`. The floor is Node 22, or the higher floor that the package already had.
- Updated dependencies [552820d]
- Updated dependencies [8a8c319]
- Updated dependencies [b8b54a4]
- Updated dependencies [7762d73]
- Updated dependencies [39e5ca1]
- Updated dependencies [0347b96]
- Updated dependencies [b8b54a4]
- Updated dependencies [e239c83]
- Updated dependencies [28f0699]
- Updated dependencies [b6da6a3]
- Updated dependencies [552820d]
- Updated dependencies [abf1b79]
- Updated dependencies [f82781f]
- Updated dependencies [d9fe45b]
- Updated dependencies [30e85d8]
- Updated dependencies [a1c5ad8]
- Updated dependencies [48a2484]
- Updated dependencies [108fbf5]
- Updated dependencies [8953ed5]
- Updated dependencies [f9781f3]
- Updated dependencies [ba9405b]
- Updated dependencies [48a2484]
- Updated dependencies [d3cc382]
  - @authtempo/core@0.1.0
  - @authtempo/client@0.1.0
