---
"@authtempo/core": minor
---

Breaking: `GET /handoff/start` refuses three starts that the old core accepted. Each answers 400 `invalid_body` and writes no start row. They are a `client` with no `handoff.clients`, a `state` outside `^[A-Za-z0-9_-]{16,128}$`, and two values of one parameter.

The handoff start takes a `client` label and a `state`, and admits an exact https redirect of `handoff.redirects`. With `handoff.clients`, a start needs one label whose list holds the redirect, and the redeemed session keeps the label. A redirect that only `devRedirectPattern` admits needs one label that is a key of `handoff.clients`, and its session has no label. The continue appends `&state=<state>` after the code.
