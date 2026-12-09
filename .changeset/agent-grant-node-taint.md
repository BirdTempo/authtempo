---
"@authtempo/core": minor
---

Breaking: `AgentGrantNode` and `OAuthGrantSummary.agents` gain the required fields `taintedAt`, `taintedBy`, and `receipts`. A test double of a grant summary needs them.

A child of a tainted agent grant starts tainted. It gets the time of its delegation and the `taintedBy` of its parent, and no `agents.taint` event fires for it. The reserve of the delegation reads the taint of the parent in its one update. So a taint that commits during the delegation reaches the child, or the child came first.

`POST /oauth/grants/clear-taint` with `{ grantId }` clears the taint of one grant of the signed-in person. It needs a fresh session. A grant below it keeps its own taint. A grant of another user, a clean grant, and an unknown id answer the same `{ ok: true }` and change nothing. `api.oauth.clearTaint` does the same in process and applies no fresh rule: call `api.session.requireFresh` first. Both exist while `agents.taint` is on, and a clear emits `agents.taint` with `change: "clear"`.

The tree view of `GET /oauth/grants` shows `taintedAt`, `taintedBy`, and `receipts`, the last receipt number of the grant. `taintedAt` is ISO text in the JSON and a `Date` in process.
