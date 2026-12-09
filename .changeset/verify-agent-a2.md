---
"@authtempo/verify": minor
---

The MCP guard knows the receipts, the canaries, and the taint of agent grants. A `tools` entry takes `source` (`"trusted"` or `"untrusted"`), `summary` (1 to 200 characters), and `canary: true`. A wrong value throws at construction, with the name of the entry. For an agent token the guard sends the `params.arguments` of a call as `details`, when their canonical JSON has at most 8192 bytes. A deny `grant_tainted` answers 403 with that reason. A deny `canary` answers the 403 of a tool that is not listed. For an agent token the guard never runs a tool with `canary: true`: each answer of core gives that same 403.

`verifier.agentUse` sends `source`, `summary`, `details`, and `canary` as form fields. `verifier.checkReceiptHead({ head, receipts })` checks a page of the receipt read against its signed head, with the key set of the verifier. It answers `{ ok: true, grantId, first, last }` or a reason: `signature`, `claims`, `gap`, or `rows`.

Breaking: `Verifier` gains the required method `checkReceiptHead`. A hand-built `Verifier`, such as a test double, must add it.

Taint, receipts, and canary need core 0.6. Core 0.5.0 ignores the new fields.
