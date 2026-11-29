---
"@authtempo/core": minor
---

Move the schema to version 19. The new table `agentGrant` holds the agent grants of one consent as a tree. It has a unique `path`. It has indexes on `rootId`, `parentId`, `rootClientId`, `expiresAt`, on `clientId` with `userId`, on `userId` with `id`, and on `userId`, `rootClientId`, `depth`, and `expiresAt`. The refresh token gets the column `grantId` and an index on it. A consent gets the column `delegateAt`: the time when the user approved the built-in `delegate` scope, with no index. `OAuthConsentRow` holds it, so a storage adapter of your own stores it. Each new column is nullable, so an old row stays valid. The account delete keeps the agent grants of the user, and the sweep removes them (`goneUserGrants`).

Add the config key `agents`. It is on when `oauth` is on, and `agents: false` removes it. `accessTtlMinutes` is 1 to 15, default 5. `maxDepth` is 1 to 5, default 3. `maxLifeHours` is 1 to 720, default 24. `dpop` is `"required"` or `"when-offered"`, default `"when-offered"`. `budget` is true by default. An `agents` object with `oauth` off throws a `ConfigError`, and so do `agents: null` and each other key. Core exports the types `AgentsConfig` and `AgentGrantRow`.

Add the grant type of a token exchange (RFC 8693). While `agents` is on, `api.oauth.clients.create`, `api.oauth.clients.update`, and `POST /oauth/register` take it. A client metadata document cannot hold it: core drops it and emits `oauth.client_metadata_member_dropped`. The token endpoint serves the grant while `agents` is on.
