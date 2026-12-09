---
"@authtempo/core": minor
---

Agent grants get receipts, canaries, and taint.

Breaking: the type `UseDenyReason` gains `grant_tainted` and `canary`. A `switch` over the deny reasons with no default fails its type check.

Breaking: the field `endReason` of `AgentGrantNode` and of `AgentGrantRow` gains the reason `canary`. A `switch` over it with no default fails its type check.

The use check runs the rules `live`, `canary`, `taint`, `rate`, and `budget`, in this order. It has two new deny reasons: `grant_tainted` and `canary`. The use route `POST /oauth/agents/use` takes the form fields `source`, `summary`, `details` (JSON text), and `canary` (the text `true`). A wrong field answers 400 `invalid_request`.

Receipts: while `agents.receipts` is on, core writes numbered receipts of the tool calls that it decides. With `record: "writes"` it writes one for each allowed write, each deny, and each trip. With `record: "all"` it also writes one for each allowed read. A deny `rate_limited` or `invalid_token` gets no receipt. The number and the receipt commit in one transaction, so each receipt of a grant has the next number. The retention sweep removes the oldest numbers after `retainDays`. On D1 and SQLite a failed insert can leave a number with no row, when another use takes the next number before the undo. A trip can stand with no receipt, and a fault that loses a receipt emits `agents.receipt_failed`. A receipt holds the hash of `details`, never the value.

`GET /oauth/grants/receipts` and `api.oauth.receipts` read the receipts of one grant of the person, by pages. Each page with rows has a signed head, a JWS under the `jwtMint` key. An empty page has `head` null. `checkReceiptHead` of a `@authtempo/verify` verifier checks a head against its page.

Taint: while `agents.taint` is on, an allowed use with `source: "untrusted"` taints a clean grant. A tainted grant denies each write with `grant_tainted` until the person clears the taint.

Canaries: `api.agents.canaries.create({ grantId, shape })` mints a trap value of a live grant, in the form of an API token or an access token. The value shows once. `auth.caller`, `api.tokens.current`, the token endpoint, introspection, the use route, and userinfo look a failed value up as a canary. Each answers a canary as an unknown value. A use with `canary: true`, a call of a decoy tool, trips the grant too. `agents.canary.onTrip` ends the grant and each grant below it (`"end"`), taints them (`"read-only"`), or only records the trip (`"report"`). A trip writes a receipt while `agents.receipts` is on, runs `hooks.agents.tripped`, and sends the notice `agent_tripped`. A decoy call sends the notice only when it changed a grant. A decoy call that changed no grant passes the trip cap below: past it, the call writes no receipt and runs no hook. No mail goes to a deleted user, and none while `account.notices` is false. A later use of a tripped canary emits the event only. The action of a trip and the mark of its canary are two writes, the action first. A fault of the mark leaves the action done and no mark, so the next use of the value signals.

New events: `agents.canary_tripped`, `agents.taint`, and the fault events `agents.receipt_failed` and `agents.trip_failed`. Two new limiter families bound the rows of one grant. `agents-deny:grant` bounds the receipts of the denies, and `agents-trip:grant` bounds the decoy calls that change no grant. So the denies of an agent cannot use up the cap of its decoy calls. Past a cap, a call answers the same and writes no receipt. A fault of the limiter `agents-deny:grant` writes no receipt and emits `agents.receipt_failed`, and the deny keeps its reason.

With `oauth` on and no `agents` key, a deployment of 0.5.0 gets these changes with no config change:

- The routes `GET /oauth/grants/receipts` and `POST /oauth/grants/clear-taint`.
- A receipt row, and an update of the receipt number of the grant, for each allowed write and each deny of the use check. A deny `rate_limited` or `invalid_token`, and a deny past the cap `agents-deny:grant`, write none.
- One more query for each failed credential of a canary form at `auth.caller`, `api.tokens.current`, the token endpoint, introspection, the use route, and userinfo. A canary form is a `tk_` value, or a JWS with `typ: "at+jwt"` and a kid of core's id form.
- The taint, on by default. A grant gets it only from a resource server that sends `source: "untrusted"`. Then each write of that grant answers deny `grant_tainted`.
- The new sweep steps of the receipts and the canaries.

`agents.canary: false` turns the canary lookup and the trips off, so a failed credential costs no extra query. `agents.taint: false` turns the taint and its clear route off. `agents.receipts: false` turns the receipts and their read route off. The sweep steps of the receipts still run.
