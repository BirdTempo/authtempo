---
"@authtempo/core": minor
---

Serve the token exchange grant of RFC 8693 at `POST /oauth/token` while `agents` is on. A client changes an access token of its own into a narrower agent grant. The request takes `subject_token`, `subject_token_type`, `scope`, `purpose`, `agent_name`, and, optional, `resource`, `expires_in`, `requested_token_type`, and `budget`. The grant never gets a scope, a resource, a life, a key, or a budget wider than its source. The answer has `issued_token_type`, and the access token has `gid`, `purpose`, and `act`. The new events are `agents.delegate` and `agents.end`. The OpenAPI document lists the exchange grant, each field of the exchange with its rule, and `issued_token_type` only while `agents` is on.

A grant below a user token can outlive that token only while a refresh family of the user and the client is live. Only then does it get a refresh token. After a reset, an access end, or a refresh reuse, the grant ends with the token. Each answer of a delegation after the client auth and the proof check emits `agents.delegate`, and a refusal has its `code`. A refusal at the route emits no `agents.delegate`: a replay, a proof for another route, a bad `DPoP` header, or a failed client auth. The `request` event records it.

A public client delegates only from a DPoP-bound access token with a proof of that key, and a bearer token answers `invalid_dpop_proof`.

A refresh token of an agent grant refreshes while the grant is live, and its tokens never outlive the grant. Its revoke ends the grant and each grant below it. `auth.caller` of an agent token answers `agent` with the grant id and the purpose. Introspection of an agent token also answers `gid`, `purpose`, and `act`. A token of an ended grant passes neither.

The sweep deletes agent grants 30 days after their expiry, ended or not, counts them in `agentGrants`, and writes `sweep.agent_grants_stopped` on a fault. `SweepResult.agentGrantsLeft` is true when old grants can wait: then run the sweep again. The event field kind `flag` holds it. With `agents` on, a D1 sweep sends 1 more query, and 3 more when old grants wait. Each round of a SCIM deactivate keeps 3 queries for the agent trees, with `agents` on or off. So two raced SCIM PATCH deactivates on D1 answer 409 one lost round sooner. One lost a round at the member delete, and one with a name fill lost two at the member read. Each other race case keeps its answer.

Each end of a user grant keeps 3 more D1 queries for the end of the agent trees, with `agents` on or off. Each client delete sends more statements on D1 too. The SCIM race counts move too. An end while `agents` is off also ends the agent grants, so they do not work again when `agents` goes on. The routes reference (`/docs/reference/routes/`) gives the new SCIM counts. Each call of `sessions.endUser` keeps 3 storage calls for the end of the agent trees. So one call of the operator session end now ends at most 400 sessions, where it ended at most 500. The Better Auth route `/admin/revoke-user-sessions` ends 400 in one call, not 500 (measured 2026-11-28). Each client delete and each drop of a metadata document to `none` now emits one `agents.end` for each committed step that ended grants.

The idle OAuth client step of the sweep also ends the agent grants of each client that it deletes, with `agents` on or off. The sweep reads a live agent grant by the client and by its root client. After the delete it ends the grants that a request wrote meanwhile, and it keeps calls for that end. A client whose grants do not fit one sweep stays. When that sweep ended none of its grants, the client stays for 90 more days. A whole D1 sweep has no room for such a client (measured 2026-11-27).

A form body of the routes can now hold 256 pairs, not 128, because the token route reads 21 fields.

`GET /oauth/grants` and `api.oauth.grants` add the agent trees in `agents` and `agentsTruncated`, and the revoke takes `clientId` or `grantId`, exactly one. A revoke by `clientId` also ends each subtree that the client holds for the user below a root of another client. The revoke takes the refresh rows of those subtrees. On D1 a consent revoke sends 12 + 2H queries for H such subtrees, so one call ends at most 19. A retry ends the rest (measured 2026-11-28). The answer holds at most 200 agent grant nodes in all, the newest. When the user has more, `agentsTruncated` is true on each grant.

Breaking: `OAuthGrantSummary` has two new required fields, `agents` and `agentsTruncated`. Code that builds an `OAuthGrantSummary` value, such as a test double of `api.oauth.grants`, must add them.

Breaking: `grant_types_supported` of each OAuth deployment now lists `urn:ietf:params:oauth:grant-type:token-exchange`. A token exchange request of a client without the grant now answers `unauthorized_client` in place of `unsupported_grant_type`. Set `agents: false` to keep the old answers.
