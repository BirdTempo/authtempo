---
"@authtempo/core": minor
---

`OpenApiOptions` gains the optional key `routes`, the keys of the mounted routes. The OpenAPI document that a deployment serves now lists only the routes that it mounts. So a sub-key such as `agents.receipts: false` removes the operation of that route from the document. `openApiOptionsFrom` passes the key too. The reference document passes no `routes` and does not change. This is not a breaking change: the key is optional.
