---
title: authtempo check
description: Check that a deployment answers as core promises, with one anchor and one fix for each code.
type: reference
sources:
  - packages/cli/README.md "check"
  - packages/cli/src/key-agreement.ts
  - packages/core/src/http/routes/sessions.ts
  - packages/core/src/http/cookies.ts
sidebar:
  order: 5
---

**For:** an operator who checks a deployment after a deploy, or a developer who reads a code of `authtempo check`.

**What it does:** this page lists each check of `authtempo check`, and each code that it reports, with its fix.

## Before you start

- A deployment that answers on its base URL. [Deploy](/docs/operations/deploy/) tells how. The command reads public documents only, and sends no credential.
- [The CLI](/docs/reference/cli/) lists the exit codes and the output.

## The command

The `@authtempo` packages are on npm. Add the CLI to your app with `pnpm add -D @authtempo/cli`, and run each command as `pnpm exec authtempo …`.

```sh
authtempo check https://api.example.com
authtempo check https://api.example.com --target postgres --url-env DATABASE_URL --strict
authtempo check https://api.example.com --target sqlite --file ./auth.db
```

| Flag | What it does |
| --- | --- |
| `<base url>` | The origin of the API, with no path. |
| `--base-path <path>` | The `basePath` of the deployment. The default is `/auth`. |
| `--timeout <seconds>` | The time limit of each request, from 1 to 120. The default is 10. |
| `--strict` | Counts each skipped check as a failure, except `compat_database`, `no_tls` of `key_agreement`, and `loopback` of `outbound_key_agreement`. |
| `--outbound` | Also checks the key agreement of each outbound host: the hosts that `GET /operator/outbound` lists, the database of `--target`, and each `--outbound-host`. It needs the operator secret. |
| `--outbound-host <host[:port]>` | With `--outbound`: one more host to check, such as a mail or SMS API. A bare host or `https://` is a TLS hop on port 443 by default; `http://` is a hop with no TLS. Give the flag once for each host. |
| `--token-env <NAME>` | With `--outbound`: the variable that holds the operator secret. The default is `AUTHTEMPO_OPERATOR_SECRET`. [Secrets](/docs/reference/cli/#secrets) gives the rule. |
| `--token-file <path>` | With `--outbound`: the file that holds the operator secret. A dash reads stdin. |
| `--target postgres`, `--target d1`, `--target sqlite`, `--target mysql` | Read the schema version and the table shape from this kind of database. Without it, the two schema checks skip. |
| `--url-env <NAME>`, `--url-file <path>` | Postgres and MySQL: the connection string. The default variable is `DATABASE_URL`. SQLite: a libSQL URL. [Secrets](/docs/reference/cli/#secrets) gives the rule. |
| `--file <path>` | SQLite: the database file. The command opens it read-only and makes no file. |
| `--auth-token-env <NAME>`, `--auth-token-file <path>` | SQLite with a libSQL URL: the token. The default variable is `LIBSQL_AUTH_TOKEN`. With no such variable, the command sends no token. |
| `--database <name>`, `--config <path>`, `--remote` | D1: the database of the wrangler config, as for `authtempo migrate`. |
| `--json` | Prints `{ base, checks, warnings, summary, exit, stopped }`. `exit`: the exit code of the run. `stopped`: the reason of a stop or a usage error, or null. |
| `-h`, `--help` | Prints the complete help. The command ignores every other argument. |

| Exit code | What it means |
| --- | --- |
| 0 | No check failed. A warning or a skip is no failure. |
| 1 | A check failed. A person must look. |
| 2 | A usage error, a host or a database that gives no answer, or a schema version that this CLI cannot read. |

The command runs ten checks. With `--outbound`, it adds one line for each outbound host. Each check reports `pass`, `fail` with a code, or `skip` with a reason. A skip never counts as a pass. The last line counts the checks, such as `checks: 10 run, 7 pass, 0 fail, 3 skip`.

The first read of the key set on a new database writes its first signing key. That is the first-use rule of core.

With `--file`, the command opens a SQLite file read-only. On a file in WAL mode, it can leave the `-wal` and `-shm` files of SQLite beside it. The main file does not change. The CLI deletes neither file, because another connection can hold them.

## https

<h3 id="base_not_https"><code>base_not_https</code></h3>

The base URL uses `http` on a host that is not this machine. A browser drops the `Secure` session cookie there. Serve the API on `https`.

## key_agreement

The check makes one TLS handshake with the host of the base URL, with certificate checks. It sends no request. It offers the post-quantum group `X25519MLKEM768` first, and then `X25519`, `prime256v1`, and `secp384r1`, as a browser does. It passes when the host chooses `X25519MLKEM768` with TLS 1.3. [Post-quantum cryptography](/docs/concepts/post-quantum/) tells why the group counts. A host that completes no handshake stops the command with exit 2.

<h3 id="post_quantum_off"><code>post_quantum_off</code></h3>

A skip: the host chooses a classical group, or TLS 1.2. A later quantum computer can open a recorded session of that connection. Turn the group on at the server or the proxy that ends TLS. With `--strict`, this skip is a failure.

<h3 id="no_tls"><code>no_tls</code></h3>

A skip: the base URL uses `http`, so no TLS handshake runs. `--strict` keeps this skip. A host of this machine has no TLS, and another `http` host fails `base_not_https`.

<h3 id="runtime_no_ml_kem"><code>runtime_no_ml_kem</code></h3>

A skip: the Node of the CLI cannot offer `X25519MLKEM768`, so no handshake runs. Its OpenSSL is older than 3.5. Run the command on Node 24 or newer. With `--strict`, this skip is a failure.

<h3 id="group_not_named"><code>group_not_named</code></h3>

A skip: the handshake uses TLS 1.3, but the Node of the CLI does not name its group. The check never guesses a group. Run the command on Node 24 or newer. With `--strict`, this skip is a failure.

<h3 id="no_tls_probe"><code>no_tls_probe</code></h3>

A skip: a program called `runChecks` with no TLS probe, such as a test in workerd. The command `authtempo check` always gives the probe. With `--strict`, this skip is a failure.

## mount

<h3 id="mount_missing"><code>mount_missing</code></h3>

`GET <basePath>/session` answers 404, or an answer that is not JSON. The routes are not at the base path. Mount `auth.handle` under `basePath`, or give `--base-path`.

<h3 id="mount_wrong_answer"><code>mount_wrong_answer</code></h3>

`GET <basePath>/session` with no credential answers JSON, but not 401 `unauthorized`. Another handler answers before `auth.handle`.

<h3 id="no_mount"><code>no_mount</code></h3>

A skip of `origin_rule`, `cookie`, and `jwks`, because these checks need the mount. Fix `mount_missing` or `mount_wrong_answer` first.

## origin_rule

<h3 id="origin_not_enforced"><code>origin_not_enforced</code></h3>

A POST with the `Origin` `https://check.invalid` answers another status than 403. A proxy drops the `Origin` header, or the app answers before `auth.handle`. Pass the header through.

## cookie

<h3 id="cookie_missing"><code>cookie_missing</code></h3>

`POST <basePath>/sign-out` answers no `Set-Cookie`. A proxy drops the header, or another handler serves the route.

<h3 id="cookie_not_httponly"><code>cookie_not_httponly</code></h3>

The session cookie has no `HttpOnly`, so a script of the page can read it. A proxy changes the cookie of core. Keep the header as core sends it.

<h3 id="cookie_not_secure"><code>cookie_not_secure</code></h3>

The session cookie has no `Secure`, so a browser sends it over `http`. A proxy changes the cookie of core. Keep the header as core sends it.

<h3 id="cookie_path_not_root"><code>cookie_path_not_root</code></h3>

The session cookie has no `Path=/`, so the browser sends it on some paths only. Keep the header as core sends it.

<h3 id="cookie_no_samesite"><code>cookie_no_samesite</code></h3>

The session cookie has no `SameSite` of `Lax`, `Strict`, or `None`, so the browser applies its own default. A proxy changes the cookie of core. Keep the header as core sends it.

<h3 id="cookie_samesite_none"><code>cookie_samesite_none</code></h3>

A warning, not a failure. The cookie is `SameSite=None`, from `cookie: { sameSite: "None" }` in the config. Keep it only for an app on another site.

## jwks

The check reads at most 262,144 bytes of the key set. A longer key set stops the command with exit 2.

<h3 id="jwt_mint_off"><code>jwt_mint_off</code></h3>

A skip: `GET <basePath>/jwks` answers 404, because the config sets `jwtMint: false`.

<h3 id="jwks_bad_answer"><code>jwks_bad_answer</code></h3>

The key set answers another status than 200, or no JSON with `keys`. The log of the API names the error.

<h3 id="jwks_empty"><code>jwks_empty</code></h3>

The key set holds no key. Core lists its signing key, so another handler answers this path.

<h3 id="jwks_private_part"><code>jwks_private_part</code></h3>

Warning: a key of the key set holds a private member: `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`, or `priv`. Rotate the key at once with `authtempo keys rotate`, and remove the handler that serves it.

The check finds these standard names only. A host that puts a secret under another name is not found.

<h3 id="jwks_bad_key"><code>jwks_bad_key</code></h3>

The detail is `a key is not a public signing key of EdDSA, ES256, RS256, or ML-DSA-44`. The key has no `kid`, or a `use` other than `sig`. Or its members do not fit its `alg`, its RSA modulus is under 2048 bits, or its ML-DSA-44 `pub` is not 1312 bytes. Another handler answers this path.

A key of a newer algorithm gives this code too. Core lists such a key when a newer core made it. This is also true after a return to an older core. Update the CLI to the version of the newest core.

The CLI of 0.4.0 or older gives this code for a good ML-DSA-44 key, if the key set has at most 65,536 bytes. Its detail names three algorithms only. A larger key set, such as one of 36 ML-DSA-44 keys, stops that CLI with exit 2 and no code. Update the CLI.

<h3 id="jwks_no_cache_control"><code>jwks_no_cache_control</code></h3>

The key set has no `cache-control` header. Core sends `public, max-age=300`, so a proxy drops the header.

<h3 id="jwks_cache_not_public"><code>jwks_cache_not_public</code></h3>

The `cache-control` of the key set is not `public` with a `max-age` above 0, or it holds `no-store`. Each verifier then fetches the keys for each token. Core sends `public, max-age=300`, so a proxy changes the header.

## well_known

<h3 id="oauth_off"><code>oauth_off</code></h3>

A skip: both documents answer 404, because the config has no `oauth`.

<h3 id="well_known_bad_answer"><code>well_known_bad_answer</code></h3>

One document answers and the other does not, or an answer is not JSON. Mount `auth.wellKnown` for each path under `/.well-known/`.

<h3 id="well_known_mismatch"><code>well_known_mismatch</code></h3>

The two documents name another `issuer` or another `jwks_uri`. A proxy or a cache serves an old copy of one of them.

<h3 id="well_known_issuer"><code>well_known_issuer</code></h3>

The `issuer` is not the base URL plus `basePath`. Set `baseURL` in the config to the origin that the check reads.

<h3 id="well_known_jwks_uri"><code>well_known_jwks_uri</code></h3>

The `jwks_uri` is not `<basePath>/jwks` on the base URL. Another handler serves the documents.

<h3 id="well_known_not_at_root"><code>well_known_not_at_root</code></h3>

The documents answer under `basePath` only. RFC 8414 puts them at the origin root, so mount `auth.wellKnown` there.

## schema_version

<h3 id="no_database"><code>no_database</code></h3>

A skip: the command has no database. Give `--target` and the inputs of the database.

<h3 id="schema_missing"><code>schema_missing</code></h3>

The database has no `ta_meta`. Run `authtempo migrate`.

<h3 id="schema_behind"><code>schema_behind</code></h3>

The database is at an older version than the core of the CLI. Run `authtempo migrate` before the deploy.

<h3 id="schema_ahead"><code>schema_ahead</code></h3>

The database is at a newer version than the core of the CLI. Use a newer CLI.

## schema_shape

The check compares each `ta_` table of the database with the tables that the migrations of the adapter make. It compares the columns, their types, the NOT NULL rules, the primary key, and the indexes. The order of the columns is no finding, and an extra index is no finding. A warning is a line that starts with its code. A name that is not a plain SQL name prints as "a name that is not a plain SQL name". The skip `no_database` is the one of `schema_version`.

<h3 id="schema_not_current"><code>schema_not_current</code></h3>

A skip: the `schema_version` check did not pass, so the tables are not the tables of this CLI. Run `authtempo migrate`, then check again.

<h3 id="compat_database"><code>compat_database</code></h3>

A skip: the database holds the Better Auth compatibility tables, which have another shape, and the check compares core's own tables only. `--strict` keeps this skip as a skip, because no fix applies to a supported compat database.

<h3 id="schema_table_missing"><code>schema_table_missing</code></h3>

A table of the migrations is missing, so core fails on each operation that uses it. Run `authtempo migrate`, or restore the table from a backup.

<h3 id="schema_column_missing"><code>schema_column_missing</code></h3>

A column of the migrations is missing, so core fails on each read or write of the table. Add the column again as the migration makes it.

<h3 id="schema_column_type"><code>schema_column_type</code></h3>

A column has another type than the migration makes, so core can read wrong values from it. Change the column back to the type of the migration.

<h3 id="schema_column_null"><code>schema_column_null</code></h3>

A column has another NOT NULL rule than the migration makes, and a NOT NULL column where core writes null fails each insert. Change the rule back to the rule of the migration.

<h3 id="schema_unique_missing"><code>schema_unique_missing</code></h3>

A unique index or the primary key is missing or has another column order, and the claim rule needs the unique email. Core maps a unique conflict to its fields by the index name, so make the index again as the migration makes it.

<h3 id="schema_index_missing"><code>schema_index_missing</code></h3>

A warning: a plain index of the migrations is missing or has another column order, so core reads a large table slowly. Make the index again.

<h3 id="schema_column_extra"><code>schema_column_extra</code></h3>

A warning: the table has a column that the migrations do not make, and core does not read or write it. Keep it only when your app needs it.

<h3 id="schema_column_extra_required"><code>schema_column_extra_required</code></h3>

A warning: the table has an extra NOT NULL column with no default, so each insert of core into the table fails. Give the column a default, or make it nullable.

<h3 id="schema_table_extra"><code>schema_table_extra</code></h3>

A warning: the database has a `ta_` table that the migrations do not make, and the `ta_` prefix is for core's tables. Give the table of your app another name.

## ready

The check reads `GET <basePath>/health`, then `GET <basePath>/ready`. It passes when both answer 200 with the JSON of core. The detail names the status code only: the command never prints a value of the answer body. The skip `no_mount` is the one of `mount`.

<h3 id="health_missing"><code>health_missing</code></h3>

`GET <basePath>/health` does not answer 200 `{ "status": "ok" }`. Core answers it in every deployment, so another handler answers the path, or the core of the deployment is older than the route. Mount core at `basePath`, or update core.

<h3 id="not_ready"><code>not_ready</code></h3>

`GET <basePath>/ready` answers with another status than 200 or 404, or answers 200 with a body whose `status` is not `ready`. Core answers 503 when its store gives no answer or holds an old schema. Check the database binding or the connection string, and run `authtempo migrate`.

Core gives its store 3 seconds, then answers 503. A `--timeout` of 3 seconds or less can stop the request before that answer. The command then stops with exit 2, as for a host that gives no answer.

<h3 id="readiness_off"><code>readiness_off</code></h3>

A skip: `GET <basePath>/ready` answers 404, because the app does not set `observe.readiness: true`. Set it to let a probe read the store. With `--strict`, this skip is a failure.

## outbound_key_agreement

With `--outbound`, the command adds one line for each outbound host after the ten checks. A pass ends with the limit of one probe: one handshake from this machine at this time. The codes `post_quantum_off`, `no_tls`, `runtime_no_ml_kem`, and `group_not_named` have the meaning of the `key_agreement` check. With `--strict`, each skip of this check is a failure, `no_tls` too. Only `loopback` stays a skip.

<h3 id="starttls_refused"><code>starttls_refused</code></h3>

The database refuses TLS: Postgres answers `N` to the TLS request, or the MySQL greeting has no TLS flag. Or the database sends bytes with its TLS answer, before the handshake. Turn on TLS at the database server.

<h3 id="tls_optional"><code>tls_optional</code></h3>

A skip: the database takes TLS, but its connection string does not require TLS, such as a URL with no `sslmode` or with `sslmode=prefer`. The app can still connect with no TLS. Set `sslmode=require` or `verify-full` in the URL, or set the TLS option of the app's own client. A URL that turns TLS off, such as `sslmode=disable`, gives `no_tls` with no probe. With `--strict`, this skip is a failure.

<h3 id="loopback"><code>loopback</code></h3>

A skip: the host is this machine: `localhost`, an address of `127.0.0.0/8`, `0.0.0.0`, `[::1]`, `[::]`, an IPv4-mapped form of one of them, or a Postgres socket. Short forms such as `127.1` count too. No network carries the hop, so the command makes no probe. With `--strict`, this skip stays a skip.

<h3 id="binding"><code>binding</code></h3>

A skip: `--target d1` names a D1 binding. Cloudflare carries the hop, and no probe from this machine reaches it. With `--strict`, this skip is a failure.

<h3 id="unreachable_here"><code>unreachable_here</code></h3>

A skip: the host gives no TLS answer to this machine in the time limit, such as a private database. Run the check from a machine inside the network of the host. With `--strict`, this skip is a failure.

<h3 id="certificate_untrusted"><code>certificate_untrusted</code></h3>

A skip: Node does not trust the certificate of the host, or the certificate does not name the host. For a private CA, set `NODE_EXTRA_CA_CERTS` to its PEM file. With `--strict`, this skip is a failure.

<h3 id="no_outbound_host"><code>no_outbound_host</code></h3>

A skip: the run has no outbound host. The route lists none, and no `--target` or `--outbound-host` names one. With `--strict`, this skip is a failure: a run that probes no host is no pass.

<h3 id="outbound_truncated"><code>outbound_truncated</code></h3>

A skip: the route lists more hosts than one run reads, 1024 hosts in at most 16 pages. The hosts after them have no line. Give each of them with `--outbound-host`. With `--strict`, this skip is a failure.

## Next

- [Deploy](/docs/operations/deploy/)
- [Routes](/docs/reference/routes/)
- [Cookies](/docs/reference/cookies/)
