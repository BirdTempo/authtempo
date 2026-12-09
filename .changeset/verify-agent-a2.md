---
"@authtempo/verify": minor
---

The MCP guard knows the receipts, the canaries, and the taint of agent grants. A `tools` entry takes `source` (`"trusted"` or `"untrusted"`), `summary` (1 to 200 UTF-16 code units), and `canary: true`. A wrong value throws at construction, with the name of the entry. For an agent token the guard sends the `params.arguments` of a call as `details`, when their canonical JSON has at most 8192 bytes. A deny `grant_tainted` answers 403 with that reason. A deny `canary` answers the 403 of a tool that is not listed. For an agent token the guard never runs a tool with `canary: true`: each answer of core gives that same 403. A token of no grant gets no use check, so the handler runs for a decoy name: make it answer as for an unknown tool. The guard sends `units` 0 for a decoy, so core 0.5.0 spends no unit on a decoy call. Core 0.5.0 still counts the call as one use on the `per_minute` of the grant.

`verifier.agentUse` sends `source`, `summary`, `details`, and `canary` as form fields. `verifier.checkReceiptHead({ head, receipts })` checks a page of the receipt read against its signed head, with the key set of the verifier. It answers `{ ok: true, grantId, first, last }` or a reason: `signature`, `claims`, `rows`, or `gap`. It compares the rows before the numbers. So a removed, added, or changed row answers `rows`, and `gap` answers only for rows that core signed with a missing number. The method is new in this release, so no released result changes.

Breaking: `Verifier` gains the required method `checkReceiptHead`. A hand-built `Verifier`, such as a test double, must add it.

Taint, receipts, and canary need core 0.6. Core 0.5.0 ignores the new fields.
