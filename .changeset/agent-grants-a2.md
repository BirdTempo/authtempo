---
"@authtempo/core": minor
---

Agent grants get receipts, canaries, and taint.

The use check runs the rules `live`, `canary`, `taint`, `rate`, and `budget`, in this order. It has two new deny reasons: `grant_tainted` and `canary`. The use route `POST /oauth/agents/use` takes the form fields `source`, `summary`, `details` (JSON text), and `canary` (the text `true`). A wrong field answers 400 `invalid_request`.

Receipts: while `agents.receipts` is on, core writes numbered receipts of the tool calls that it decides. With `record: "writes"` it writes one for each allowed write, each deny, and each trip. With `record: "all"` it also writes one for each allowed read. A deny `rate_limited` or `invalid_token` gets no receipt. The number and the receipt commit in one transaction, so each receipt of a grant has the next number. The retention sweep removes the oldest numbers after `retainDays`. On D1 and SQLite a failed insert can leave a number with no row, when another use takes the next number before the undo. A trip can stand with no receipt, and a fault that loses a receipt emits `agents.receipt_failed`. A receipt holds the hash of `details`, never the value.

`GET /oauth/grants/receipts` and `api.oauth.receipts` read the receipts of one grant of the person, by pages. Each page with rows has a signed head, a JWS under the `jwtMint` key. An empty page has `head` null. `checkReceiptHead` of a `@authtempo/verify` verifier checks a head against its page.

Taint: while `agents.taint` is on, an allowed use with `source: "untrusted"` taints a clean grant. A tainted grant denies each write with `grant_tainted` until the person clears the taint.

Canaries: `api.agents.canaries.create({ grantId, shape })` mints a trap value of a live grant, in the form of an API token or an access token. The value shows once. `auth.caller`, `api.tokens.current`, the token endpoint, introspection, the use route, and userinfo look a failed value up as a canary. Each answers a canary as an unknown value. A use with `canary: true`, a call of a decoy tool, trips the grant too. `agents.canary.onTrip` ends the grant and each grant below it (`"end"`), taints them (`"read-only"`), or only records the trip (`"report"`). A trip writes a receipt while `agents.receipts` is on, runs `hooks.agents.tripped`, and sends the notice `agent_tripped`. A decoy call sends the notice only when it changed a grant. A decoy call that changed no grant passes the deny cap below: past it, the call writes no receipt and runs no hook. No mail goes to a deleted user, and none while `account.notices` is false. A later use of a tripped canary emits the event only.

New events: `agents.canary_tripped`, `agents.taint`, and the fault events `agents.receipt_failed` and `agents.trip_failed`. The new limiter family `agents-deny:grant` bounds the receipts of the denies and of the decoy calls that change no grant. Past its cap, such a call answers the same and writes no receipt.
