---
title: The verify package
description: The options, the caller kinds, the answers, and every export of @authtempo/verify.
type: reference
sources:
  - packages/verify/README.md "The caller kinds"
  - packages/verify/README.md "Options"
  - packages/verify/README.md "The rules"
  - packages/verify/README.md "The 401 and the 403"
  - packages/verify/src/index.ts
  - packages/verify/README.md "DPoP"
  - packages/verify/README.md "Introspection"
  - packages/verify/src/agent-use.ts
---

**For:** a developer of a server that is not the auth app and must know the caller of a request.

**What it does:** this page lists the options of `createVerifier`, the six caller kinds, the answers, and every export of the package. The export check holds this page to `packages/verify/src/index.ts`.

## Before you start

- Read [Mint a JWT for your other services](/docs/guides/jwt/) for the session JWT that the auth app mints.

## Options

`createVerifier(options)` answers a `Verifier`. The type of the options is `VerifierOptions`. A wrong option throws at construction.

| Option | Default | What it does |
| --- | --- | --- |
| `issuer` | required | `baseURL` plus `basePath` of the auth app: the `iss` of its tokens. An http or https URL with no query, fragment, or user info. |
| `audience` | none | The `jwtMint.audience` entry or entries of this server, 1 to 10. Required for `session-jwt`. |
| `resources` | none | The `oauth.resources` entries that this server serves. Required for `oauth` and `oauth-client`. |
| `accept` | `["session-jwt"]` | The caller kinds to accept, of the type `CallerKind`. |
| `checkSessionEnd` | `false` | Asks `POST /token/live` for each session JWT, so a sign-out ends access at once. |
| `cache` | `{ apiTokenSeconds: 0 }` | How long the verifier keeps an API token answer: 0 to `API_TOKEN_CACHE_MAX_SECONDS` (60) seconds. A token with a window or a quota is never kept. An answer kept before the app adds a window or a quota lives up to `apiTokenSeconds`, as after a revoke. |
| `movedPrefixes` | none | The app's `tokens.movedPrefixes`, such as `laaa_`: the prefixes of keys that moved into core's token tables. A bearer with one goes to the route of `movedKind`. Each entry follows core's moved prefix rule, once. |
| `movedKind` | `"api-token"` | The kind of every moved key: `"api-token"` (`GET /tokens/current`) or `"organization-token"` (`GET /organizations/tokens/current`). It must be in `accept` while `movedPrefixes` has an entry. |
| `timeoutMs` | `TIMEOUT_DEFAULT_MS` (5000) | The deadline of each call to the auth app, from `TIMEOUT_MIN_MS` (100) to `TIMEOUT_MAX_MS` (30000). |
| `fetch` | `globalThis.fetch` | The fetch of every call to the auth app. Any function of a request and its init that answers a `Response`. |
| `clock` | the system clock | Tests inject one. |
| `dpop` | none | Accept `Authorization: DPoP` with a proof of RFC 9449. See [DPoP](#dpop). |
| `introspect` | none | `{ clientId, clientSecret }`: ask `POST /oauth/introspect` about each access token. See [Introspection](#introspection). |
| `agentUse` | none | `{ clientId, clientSecret }` of a confidential client with `introspect: true`. It adds `verifier.agentUse`. Needs `oauth` in `accept`. See [The use check](#the-use-check). |

`createVerifier` refuses a URL that is both an `audience` entry and a `resources` entry: one key signs both kinds of token.

**Warning: the verifier accepts an `http:` issuer on any host.** It then reads the key set and sends each bearer over plain HTTP. Use `https:` outside local development.

## The caller kinds

`verifier.verifyRequest(request)` answers a `VerifyResult`: `{ ok: true, value }` with a `Caller` or `null`, or a failure.

| Kind | The credential | The check | The fields |
| --- | --- | --- | --- |
| `session-jwt` | A session JWT, header `typ` `JWT` | Offline: the signature, `iss`, `sub`, `sid`, `aud`, and `exp` | `userId`, `sessionId`, `email`, `emailVerified`, `name`, `organizationId`, `claims`, `expiresAt` |
| `oauth` | An access token of a person, header `typ` `at+jwt` | Offline: the signature, `iss`, `sub`, `client_id`, `scope`, `jti`, and `exp`. `aud` must be the resource that the request URL falls under | `userId`, `clientId`, `scopes`, `resource`, `tokenId`, `expiresAt`, `dpopJkt`, `agent` |
| `oauth-client` | An access token of the `client_credentials` grant: its `sub` is its `client_id` | The checks of `oauth`. The client acts for no person | `clientId`, `scopes`, `resource`, `tokenId`, `expiresAt`, `dpopJkt` |
| `api-token` | A `tk_` bearer token, or a moved key with `movedKind` `"api-token"` | One call to `GET /tokens/current` | `user`, `apiToken` |
| `organization-token` | A `to_` bearer token, or a moved key with `movedKind` `"organization-token"` | One call to `GET /organizations/tokens/current`. The answer is never kept. | `organization`, `apiToken` |
| `session-token` | A `ts_` bearer token | One call to `GET /session`. Each check can extend the session, as a visit does. | `user`, `session` |

An impersonation session (plan 12f) shows in two callers. A `session-jwt` caller has `claims.act`, `{ sub }` with the operator's user id (RFC 8693 section 4.1). A `session-token` caller has `session.actorId`, which is null for every other session.

The `userId` of an `oauth` caller is the token's `sub`. That is the user id for a public client, and the pairwise subject (`ps_…`) for a pairwise client. Core's `auth.caller` names the same value `subject`, beside the user.

A kind that `accept` does not list answers `null` with no call.

The verifier reads the `Authorization` header only. It never reads the session cookie, whose default name is `__Host-tempo_session`. A request with only the cookie answers `null` with no call.

## The answers

- A bad, expired, or foreign credential answers `{ ok: true, value: null }`.
- A key set or an auth app that does not answer gives a failure with `network` or `unexpected`, never `null`. Answer 503, not 401.
- A 200 answer whose shape is not the shape of core gives `unexpected` with status 200.
- No call follows a redirect. A 3xx answer gives `unexpected`. A call with no answer before `timeoutMs` gives `network`.
- With `checkSessionEnd`, the live route counts on `token-live:session:<sessionId>`, 120 per minute ([Limits](/docs/reference/limits/)). A full count gives the failure `rate_limited` with status 429.
- An offline check of an access token does not see a deleted user. `auth.caller` of core does.

## DPoP

With `dpop`, the verifier reads `Authorization: DPoP <token>` and the `DPoP` header. The check runs offline with `checkDpopProof` of `@authtempo/core/credentials`.

| Option | Default | What it does |
| --- | --- | --- |
| `dpop.algs` | all of `FOREIGN_ALGS` | The algs of a proof. |
| `dpop.windowSeconds` | 60 | How far the `iat` of a proof may be from now, 10 to 300. |
| `dpop.replay` | `memoryReplayStore()` | The `ReplayStore` of the proofs seen: `seen(key, ttlSeconds)`. |
| `dpop.required` | `false` | True: an access token without the DPoP scheme answers `null`. |

- The token must be bound, and the proof key must have its thumbprint. The proof must hold `ath`, the method, and the URL.
- A bound token sent as a Bearer answers `null` (RFC 9449 section 7.2).
- The default store sees a replay only inside one isolate. A deployment with several isolates passes a shared store, or uses `auth.caller`, whose store is the database.
- A shared store implements `seen(key, ttlSeconds)` in one atomic step. It answers true for a key that it holds and whose life has not ended. Else it keeps the key for `ttlSeconds` and answers false.
- A store that answers false twice for one key lets a replay through. A read and a later write in two steps does that under load.
- `memoryReplayStore(max)` keeps at most `max` keys, `REPLAY_STORE_DEFAULT_MAX` (10,000) by default, and drops the oldest key above the bound.
- A store that throws gives `network`, never `null`.

## Introspection

With `introspect`, each access token that passes the offline check costs one call to `POST /oauth/introspect`, with `client_secret_basic`. A bad token costs no call.

- `active: false` answers `null`.
- An auth app with two or more `oauth.resources` must name this client in `oauth.introspection`. Without that entry, core answers `active: false`, and the verifier answers `null` for every token.
- Core counts each call on `oauth-introspect:ip:<ip>` and `oauth-introspect:client:<clientId>`, 600 per 60 s each ([Limits](/docs/reference/limits/)). Each request costs one call. Above about 10 requests per second the verifier gets 429 and answers `unexpected`, and `requireMcpAuth` answers 503.
- A call with no answer gives `network`. A status other than 200 gives `unexpected` with that status. A body over `INTROSPECT_MAX_BYTES` gives `unexpected` with status 200.

## The use check

An `oauth` caller has `agent`: `{ grantId, purpose }` for a token of an agent grant, from its claims `gid` and `purpose`. It is null for a token of no grant. The offline check cannot see the budget or the end of a grant. So ask `verifier.agentUse` at each tool call of such a caller. [Give an agent a narrow grant](/docs/guides/agent-grants/) tells the rules.

- `verifier.agentUse({ token, tool, effect, units })` posts one tool call to `POST /oauth/agents/use`, with `client_secret_basic`.
- The input also takes `source`, `summary`, `details`, and `canary: true`. Each goes as a form field only when it is set. `details` goes as its canonical JSON (RFC 8785), and only when the value can bind. That text then has at most 8192 UTF-8 bytes, and the value holds no integer outside the safe range of a double. A value that cannot bind sends no `details`, and the use goes on. Such a value is larger, has no JSON form (a lone surrogate, a depth above 64), or holds an integer such as 2^53 or 1e21.
- Taint, receipts, and canary need core 0.6. Core 0.5.0 ignores these fields.
- `summary` is a text here. A `summary` function of `requireMcpAuth` runs in the guard, and its result goes as this field ([The summary of a call](/docs/reference/verify-mcp/#the-summary-of-a-call)).
- The input also takes `approval` (`"never"` or `"always"`) and `approvalId`. They go as the form fields `approval` and `approval_id`. An approval needs core 0.7. Core 0.6.0 ignores both fields and allows with no approval. An allow after an approval has `approval_id`, so check it.
- `verifier.agentUse` sends `approvalId` as it is. Core answers 400 for a value that is not `aa_` and 26 characters, and that reads as `unexpected`. `requireMcpAuth` sends only an id of that form, and ignores each other value.
- Core binds an approval to the grant, the `tool`, the hash of `details`, and the `summary`. Send the same `summary` at each retry of one call, else core asks the person again.
- One limit of the bind comes from a fault of `JSON.parse` in V8, found on Node 24.21.0 and 26.10.0. Two argument objects can then get one hash at core's use route. They differ only in a key of one escaped control character or of one backslash. Then an approval of one binds the other. A tool that reads named fields is not affected. [The verify MCP entry](/docs/reference/verify-mcp/#an-agent-token) gives the exact case.
- The deny reasons are `invalid_token`, `grant_ended`, `budget_exhausted`, `rate_limited`, `grant_tainted`, `canary`, `approval_denied`, and `approval_expired`.
- The answer is `{ ok: true, value }` with `{ decision: "allow", approval_id? }`, `{ decision: "deny", reason }`, or `{ decision: "wait", approval_id, approval_url, interval, expires_in }`, or a failure. A wait means that the user must approve the call at `approval_url`. Ask again after `interval` seconds. The approval ends in `expires_in` seconds.
- A wait needs each of its four keys. `approval_id` has 1 to 64 characters. `approval_url` is an absolute URL of the origin of `issuer`, with no user info. `interval` and `expires_in` are whole numbers from 1. A wait with a key missing or of a wrong type reads as deny `invalid_token`.
- The verifier compares the origin of `approval_url` with the origin of its `issuer`. The `issuer` keeps its full value, path too, and no setting changes.
- So a verifier whose `issuer` has another origin than the `baseURL` of core, such as behind a proxy, gets no wait. Each wait then reads as deny `invalid_token`.
- [The approval of one action](/docs/guides/agent-grants/#the-approval-of-one-action) tells when core answers a wait, and what the agent does next.
- A decision or a reason that the package does not know reads as deny `invalid_token`. An extra key of a known answer is ignored.
- A 200 body that is not JSON, or longer than `USE_ANSWER_MAX_BYTES`, reads as deny `invalid_token`.
- A status other than 200 gives `unexpected` with that status. A call with no answer gives `network`. Treat each failure as a deny.
- The call sends the token only. Check a DPoP proof with the `dpop` option before the call.
- A token of an ended grant passes the offline check until its `exp`. Add `introspect` to see the end at each request.

## The receipt head

The receipt read of core answers a page of receipts of one agent grant and a signed `head`. `verifier.checkReceiptHead({ head, receipts })` holds the page against the head, with the key set of the verifier. It answers a `ReceiptHeadCheck`.

| The page | The answer |
| --- | --- |
| A head of a key of the issuer that covers these rows, with no gap | `{ ok: true, grantId, first, last }` |
| An empty list, with any head | `{ ok: false, reason: "claims" }`. A head never covers no rows. |
| A head that is no JWS, a head of another key, `alg` `none`, or an `alg` that is not the alg of the key | `{ ok: false, reason: "signature" }` |
| A header `typ` that is not `agent-receipts+jwt`, such as an access token | `{ ok: false, reason: "claims" }` |
| Another `iss`, or a claim of a wrong form | `{ ok: false, reason: "claims" }` |
| A row of another grant, or a first or a last number that the head does not name (a head of another page) | `{ ok: false, reason: "claims" }` |
| A row that differs from the rows that the head covers, such as a removed, added, or changed row | `{ ok: false, reason: "rows" }` |
| The rows that the head covers, with a number that is not one more than the number before it | `{ ok: false, reason: "gap" }`. Core signed these rows with a hole: the page is authentic but not whole. On D1 and SQLite a failed insert can leave a number with no row: see [Numbers with no gap](/docs/guides/agent-grants/#numbers-with-no-gap). |

- The checks run in this order: the JWS form, then `typ`, then the signature. The other rows follow in the order of the table.
- `ok: true` holds for a page of any grant of the issuer. Compare `grantId`, and `first` and `last`, with the grant and the numbers that you asked for.
- Only an empty page has no head. Treat a page with rows and no head as a failure.
- The rows hash is `receiptRowsHash` of `@authtempo/core/credentials`, the code that core signs with.
- A page with `head` null has no rows, so it has nothing to check.
- A key set that does not answer rejects the promise. That is no verdict on the head: try again later.
- A head proves that core signed these rows of one grant. It does not prove that the page is the last one.

## The key set

- The key set lives for the `max-age` of its answer: at least `KEY_SET_MIN_SECONDS` (60), at most `KEY_SET_MAX_SECONDS` (3600). With no `max-age`, it lives `KEY_SET_DEFAULT_SECONDS` (300).
- An unknown `kid` reads the key set again at most once per `UNKNOWN_KID_EVERY_MS` (30 seconds).
- After a failed read, the verifier answers the same failure for `FAILED_READ_PAUSE_MS` (5 seconds) with no read.
- A body over `KEY_SET_MAX_BYTES` (262,144 bytes) gives `unexpected`. A set of more than `KEY_SET_MAX_KEYS` keys gives `unexpected` too.
- `KEY_SET_MAX_KEYS` is `JWKS_RETIRED_MAX` plus 1: the signing key and the retired keys that core can list.
- The largest set of core has 101 keys. With ML-DSA-44 keys, it has 185,648 bytes. With the others: EdDSA 14,251, ES256 18,998, and RS256 43,945 bytes. All were measured on 2026-12-04 with Node 26.10.0.
- A verifier of 0.4.0 or older reads at most 65,536 bytes. [Older verifiers and many keys](/docs/operations/key-rotation/#older-verifiers-and-many-keys) tells what then fails.
- The verifier checks EdDSA, ES256, RS256, and ML-DSA-44 tokens. On a runtime with no ML-DSA-44, an ML-DSA-44 token answers `null`. Tokens of the other algs still verify.
- Core keeps a retired key in its set for 24 hours. A token of a rotated key verifies until its `exp`.
- The check runs on Web Crypto with the code of `@authtempo/core/credentials`, the same code as core.

## The 401 and the 403

- `verifier.unauthorized({ resource, scope })` answers 401 with `WWW-Authenticate: Bearer resource_metadata="…", scope="…"`. An MCP client reads the protected-resource document and the scopes to ask for.
- `invalidToken: true` adds `error="invalid_token"`. Pass it when the request held a token that you refused.
- `verifier.insufficientScope({ resource, scope, description })` answers 403 with `error="insufficient_scope"`. Name every scope of the operation in one challenge. With `dpop` and a DPoP `request`, the `DPoP` challenge carries the error.
- A scope with a quote, or `offline_access`, throws: `offline_access` is not a resource scope.
- A `resource` that is not a URL throws too. So does a `description` with a quote, a backslash, or a control character.
- The input of both is a `ChallengeInput`. `verifier.unauthorized` also takes `request` (the type `UnauthorizedInput`): the error then goes into the challenge of the request's scheme.
- With `dpop`, the 401 holds a `DPoP` challenge after the `Bearer` one, with `algs`, `resource_metadata`, and `scope`. A refused proof gives `error="invalid_dpop_proof"`.
- A verifier with no `dpop` answers a DPoP request with the plain challenge and no error code (RFC 6750 section 3.1).
- Pass the request that `verifyRequest` read, or a clone of it: the verifier finds a refused proof by the request or by its signature.

## Exports

| Export | What it is |
| --- | --- |
| `createVerifier` | Makes a `Verifier`. |
| `VERIFY_CALLS` | The table of the routes that the verifier calls. `VerifyOperation` is the type of its operation names. |
| `KEY_SET_DEFAULT_SECONDS`, `KEY_SET_MIN_SECONDS`, `KEY_SET_MAX_SECONDS` | The life of the key set. |
| `UNKNOWN_KID_EVERY_MS`, `FAILED_READ_PAUSE_MS` | The two waits between reads of the key set. |
| `KEY_SET_MAX_BYTES`, `KEY_SET_MAX_KEYS` | The two caps of the key set. |
| `TIMEOUT_DEFAULT_MS`, `TIMEOUT_MIN_MS`, `TIMEOUT_MAX_MS` | The default and the range of `timeoutMs`. |
| `API_TOKEN_CACHE_MAX_SECONDS` | The longest API token cache. |
| `unauthorizedResponse`, `insufficientScopeResponse`, `bearerChallenge` | The 401, the 403, and the challenge text, with no verifier. A server that checks the caller with `auth.caller` uses them. |
| `dpopChallenge` | The text of a `DPoP` challenge (RFC 9449 section 7.1). |
| `memoryReplayStore`, `REPLAY_STORE_DEFAULT_MAX` | The default replay store of one isolate, and its default bound. |
| `INTROSPECT_MAX_BYTES` | The longest introspection answer that the verifier reads: 64 KiB. |
| `USE_ANSWER_MAX_BYTES` | The longest answer of the use check of an agent grant that the verifier reads: 4 KiB. A wait with a `baseURL` of 2048 characters fits. |

| Area | Types |
| --- | --- |
| The verifier | `Verifier`, `VerifierOptions`, `DpopOptions`, `IntrospectOptions`, `ReplayStore` |
| The answers | `VerifyResult`, `Caller`, `CallerKind`, `AgentUseResult` |
| The receipt head | `ReceiptHeadCheck`, `ReceiptHeadInput` |
| The 401 and the 403 | `ChallengeInput`, `UnauthorizedInput` |
| The route table | `VerifyOperation` |

## Next

- [Verify a caller on another server](/docs/guides/verify-caller/)
- [Routes](/docs/reference/routes/)
- [Limits](/docs/reference/limits/)
