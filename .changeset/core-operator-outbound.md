---
"@authtempo/core": minor
---

The new operator route `GET /operator/outbound` lists the outbound hosts of a deployment. `authtempo check --outbound` reads it, and probes the TLS key agreement of each host. Core mounts the route with the other secret routes while the config sets `operator.secretHash` or `operator.secrets`. Without an operator secret, the route answers 404. A secret with any scope opens it, because the list holds hosts only.

The route lists the hosts that the config and the rows name, in four kinds:

- `social`: the token and key set hosts of each social provider, and the issuer of a provider with discovery.
- `sso`: the issuer, token, and key set hosts of each OIDC connection of each organization, while `sso.oidc` is on.
- `client_jwks`: the host of the `jwks_uri` of each registered client and each API client.
- `client_logout`: the host of the `backchannel_logout_uri` of each registered client and each API client.

Each entry is `{ kind, host, port, source }`, with a source such as `client.<id>.jwksUri`. An entry holds no path, no query, and no secret. The route sends no request to a host. It lists the host of an `https` URL only, and only a DNS name of letters, digits, hyphens, and dots, or an IP literal. Any other stored host gives no entry. Core holds no host for the breach check, the captcha, OTLP, mail, and SMS, so the route does not list them. The user info host of an `oauth2` provider is not in the list either.

The route answers one page at a time. `?cursor=` takes the `nextCursor` of the last answer, and `nextCursor` is null on the last page. A page holds at most 128 hosts, and names each host and port one time. Two pages can name one host. A page reads the database at most 8 times, so it can hold fewer hosts. No index holds the filter of a read, so a read can scan the whole client or connection table. Another query key, or a cursor of another form, answers 400 `invalid_body`.

The route counts on `operator-secrets:ip:<ip>` with the status, rewrap, and info routes: 120 calls for each IP in one hour, right or wrong secret. An impersonation session gets 403 `impersonation_session`.

`@authtempo/core/operator-secret` exports the names of the list: `OUTBOUND_KINDS`, the functions `isOutboundHostText` and `isOutboundSourceText`, and the types `OutboundKind` and `OutboundHost`. It also exports the bounds of the list. These are `OUTBOUND_HOST_MAX_CHARS` (253), `OUTBOUND_SOURCE_MAX_CHARS` (128), and `OUTBOUND_CURSOR_MAX_CHARS` (128). They are also `OUTBOUND_HOSTS_MAX` (128), `OUTBOUND_HOSTS_TOTAL_MAX` (1024), `OUTBOUND_PAGE_READS_MAX` (8), and `OUTBOUND_PAGES_MAX` (16).

A social provider with discovery keeps its configured issuer in the resolved config, as the new member `issuer`.

These changes reach each config:

- `ROUTES` and `RouteKey` of `@authtempo/core/routes` hold the new route.
- The enum of `operator.guard_refused.route` has one more value, the new route: 232 values. A reader of your own that refuses unknown values must accept `GET /operator/outbound`.
- The OpenAPI document lists the new route while the config turns it on.

The schema version stays 22.
