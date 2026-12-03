---
"@authtempo/core": minor
---

The handoff start takes a `client` label and a `state`, and admits an exact https redirect of `handoff.redirects`. With `handoff.clients`, a start needs one label whose list holds the redirect, and the redeemed session keeps the label. Without the map, a start with a `client` is refused. The continue appends `&state=<state>` after the code. Two values of `client` or `state` answer `invalid_body`, with no start row.
