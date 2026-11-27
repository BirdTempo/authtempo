---
"@authtempo/core": minor
---

A delegation at `POST /oauth/token` can give the agent grant to another client. The request names that client in `target_client_id` and the thumbprint of the grant's key in `dpop_jkt`. A grant for another client is always bound to a key, so `target_client_id` needs `dpop_jkt`. The grant then needs the scope `delegate` in the subject token and in the user's consent. The row, the tokens, and the refresh token belong to the other client, and its `sub` is the subject of that client. The caller gives the tokens to that client, which refreshes them with its own client auth and a proof of the key. `dpop_jkt` alone binds a grant of the same client to that key.

The consent page shows `delegate` as its own line: "Give a part of this access to another app". A client scope of `api.oauth.clients` cannot hold `delegate`. A client row from the time of `agents: false` keeps its stored `delegate`, but the `client_credentials` grant no longer serves it. A stored consent to an app scope `delegate` gives no grant for another client until the user approves the built-in text one time. The caller receives the tokens of the other client, so the two clients can link their subjects of the user, also with pairwise subjects.

A reserve of units at a delegation tries at most 10 times. A spend of units at the use check tries at most 18 times. So the worst delegation and the worst use route call each send at most 50 subrequests on Workers Free. The bound counts each D1 query and each `fetch` of core in the worst combination. These are the D1 limiter, the schema check of a new adapter, and a `jwks_uri` fetch. A due key rotation that loses its race to a key that reseals or does not open counts too. A hook or an event sink of the app that writes to the same D1 binding adds its own queries.

Breaking: `delegate` is a built-in scope while `agents` is on, and `scopes_supported` lists it. An app scope of that name in `oauth.scopes` now throws a `ConfigError`. Set `agents: false` to keep an app scope `delegate`.
