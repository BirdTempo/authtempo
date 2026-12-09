---
"@authtempo/client": minor
---

Breaking: `AgentGrantNodeJSON` gains the required fields `taintedAt`, `taintedBy`, and `receipts`. `taintedAt` is ISO text, as `endedAt` is, and null for a clean grant. A test double of a node of `client.oauth.grants()` needs them.

Breaking: the field `endReason` of `AgentGrantNodeJSON` gains the reason `canary`, for a grant that a canary trip ended. A `switch` over it with no default fails its type check.

`client.oauth.receipts({ grantId, after? })` reads one page of the receipts of one agent grant of the signed-in person, on `GET /oauth/grants/receipts`. It answers `{ receipts, next, head }`. Pass `next` as `after` for the next page; `next` is null on the last page. `head` is the signed head of the page, and null for an empty page. `checkReceiptHead` of a `@authtempo/verify` verifier checks a head against its page. A page with no list, no `next`, or no `head` answers `unexpected`. The new type `AgentReceiptJSON` is one receipt.

`client.oauth.clearTaint({ grantId })` clears the taint of one agent grant on `POST /oauth/grants/clear-taint`, so the grant can write again. A grant below it keeps its own taint. It needs a fresh session: a stale one answers `session_not_fresh`, so wrap it in `withFresh`. The client README lists it under "A fresh session".
