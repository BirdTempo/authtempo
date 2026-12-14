# @authtempo/cli

## 0.11.0

### Minor Changes

- 99b145d: `authtempo secret --write-env <path>` writes a new app secret into the empty `AUTH_SECRET` line of an env file, with mode 0600, and prints no value. It writes only when git proves that the file is safe. A git work tree must hold it, git must not track it, and git must ignore it and its temp file. Each work tree around that one must do the same. With no git or no work tree it refuses: use `--out` and copy the value. It also refuses a line that has a value. When git does not ignore the temp file `<path>.authtempo-tmp`, the refusal names the exact line to add and the `.gitignore` to add it to.
  
  The next steps of `authtempo init` run as printed. Outside a git work tree they start with `git init`; inside one, `init` prints no `git init` and names the repository. A Postgres stack starts a local Postgres on `127.0.0.1` with `docker run`, and waits until it answers. `init` then says that this database is for local development only. Each stack fills `AUTH_SECRET` with `authtempo secret --write-env`. The Bun stack starts with `pnpm exec bun --env-file=.env`. `init` then prints a `curl` of `GET /auth/health`.
  
  Each scaffold gives a first sign-in on this machine with no mail provider. Its mail transport, `mailFor`, writes each mail as one console line on a local run only. A local run needs a `BASE_URL` whose host is `localhost`, `127.0.0.1`, or `[::1]`, and a second local sign. On Workers, the platform sets a local host in the request URL. On Node and Bun, the server listens on loopback. On any other run, it throws `NoMailTransportError` with the docs URL, so a deploy with no mail answers 500 at once. Neither test reads a header of a request. After the check, `init` prints the sign-in request, and the README gives the next steps up to `GET /me`, or `GET /auth/session` for `mcp-server`. The `.dev.vars.example` of a Worker stack sets `BASE_URL` to the origin of `wrangler dev`. The test pool of each Worker scaffold binds its own `BASE_URL`, so the copy changes no test.
  
  Each scaffold has a `pnpm-workspace.yaml` whose `allowBuilds` lets pnpm 11 and later run the install scripts of the stack. Its `.gitignore` lists each copy of a secrets file. The `.env.example` of Node and Bun names the local Postgres in `DATABASE_URL`. The files of `authtempo init` name no folder and no script of the authtempo repo.
  
  `@authtempo/cli/stacks` exports six new values: `LOCAL_POSTGRES_URL`, `LOCAL_POSTGRES_RUN`, `LOCAL_POSTGRES_WAIT`, `SIGN_IN_EMAIL`, `LOCAL_MAIL_LINE`, and `SESSION_COOKIE`.
  
  Breaking: `StackInfo` of `@authtempo/cli/stacks` has seven new required fields: `before`, `origin`, `check`, `signIn`, `whoami`, `mailFile`, and `builds`. A value of the type adds them.
  
  Breaking: the steps of a stack now start before the install. `git init`, and the `docker run` of a Postgres stack, are in the new field `before`, not in `next`. Print `before`, then `pnpm install`, then `next`.

### Patch Changes

- ebc2bc0: The CLI reads `POST_QUANTUM_GROUP`, `POST_QUANTUM_PROTOCOL`, `isLoopbackHost`, and `LOCAL_RULE_TEXT` from `@authtempo/core/operator-secret`, and exports them again under the same names. No value and no rule changes. The checks of the CLI and the key agreement report of core now read one source.
- Updated dependencies [ebc2bc0]
- Updated dependencies [317b87e]
  - @authtempo/core@0.11.0
  - @authtempo/adapter-d1@0.11.0
  - @authtempo/adapter-mysql@0.11.0
  - @authtempo/adapter-postgres@0.11.0
  - @authtempo/adapter-sqlite@0.11.0
  - @authtempo/compat-better-auth@0.11.0
  - @authtempo/import@0.11.0
  - @authtempo/legacy-hashes@0.11.0

## 0.10.0

### Patch Changes

- 7cd0f5e: The remote docs server has its public address, `https://mcp.authtempo.com/mcp`. The config of the Worker holds the route. The help of `authtempo mcp --remote` no longer says that the server is not live.
- @authtempo/adapter-d1@0.10.0
  - @authtempo/adapter-mysql@0.10.0
  - @authtempo/adapter-postgres@0.10.0
  - @authtempo/adapter-sqlite@0.10.0
  - @authtempo/compat-better-auth@0.10.0
  - @authtempo/core@0.10.0
  - @authtempo/import@0.10.0
  - @authtempo/legacy-hashes@0.10.0

## 0.9.0

### Minor Changes

- 7a7455a: `authtempo check <base url> --outbound` checks the TLS key agreement of each outbound host of a deployment. It adds one line `outbound_key_agreement` for each host, after the ten checks. A line passes when the host chooses `X25519MLKEM768` with TLS 1.3. Without `--outbound`, the command runs the ten checks only.
  
  The command reads the hosts from three sources, and probes each host, port, and hop one time:
  
  - The pages of the new route `GET /operator/outbound` of core. The call sends the operator secret, from `--token-env` (default `AUTHTEMPO_OPERATOR_SECRET`) or `--token-file`. So the base URL must use `https`, or `http` on this machine.
  - The database of `--target`, from `--url-env` or `--url-file`.
  - Each `--outbound-host <host[:port]>`. A bare host or `https://` is a TLS hop on port 443 by default. `http://` is a hop with no TLS, and gives `no_tls`.
  
  Give `--outbound-host` for each host that core cannot name. These are the hosts of the breach check, the captcha, and the OTLP endpoint. They are also each mail and SMS API, and the user info host of an `oauth2` provider. They are also the endpoints that a discovery document names, and the DNS resolvers of `sso.dns`. Give each host that a hook, a port, or an event sink of the app calls too. The page of `authtempo check` lists each one.
  
  Other parties choose some hosts of the route. A client of dynamic registration chooses its `jwks_uri` and `backchannel_logout_uri`, and an organization manager chooses its OIDC issuer. The command makes one TLS handshake with each such host from the machine of the run, on the port that the party chose. Such a host can fail a strict run, and only that party can clear it. Run `check --strict` as the gate, and `check --outbound` with no `--strict` as a second step. Run `--outbound` after each deploy and on a schedule: a provider can drop the group with no deploy of yours.
  
  A Postgres hop gets the TLS request of its protocol first. A MySQL hop gets the TLS request packet after the greeting of the server. The probe sends no user and no password. The two schema checks of `--target` still connect as before. A libSQL URL with `libsql:`, `https:`, or `wss:` is a TLS hop. `--target sqlite --file` gives no line, and `--target d1` gives the skip `binding`.
  
  The command reads the TLS rule of a Postgres connection string as postgres.js does. `sslmode=disable` or `ssl=false` gives `no_tls`, with no probe. With no `sslmode` and no `ssl`, or with `allow` or `prefer`, the line is the skip `tls_optional`, after the probe. An empty value counts as no value. Put `sslmode=verify-full` in the URL to clear the skip. `sslrootcert=system` gives the result of the probe.
  
  The new codes are the skips `tls_optional`, `loopback`, `binding`, `unreachable_here`, `certificate_untrusted`, `no_outbound_host`, and `outbound_truncated`, and the failure `starttls_refused`. An outbound line can also give `post_quantum_off`, `no_tls`, `runtime_no_ml_kem`, and `group_not_named`. With `--strict`, each skip of the outbound check is a failure, except `loopback`. A database URL on this machine, such as a tunnel or a proxy, gives `loopback` too. With a base URL on another machine, `--strict` fails that line, because the database hop of the deployment had no probe. A run with no host to probe gives `no_outbound_host`. The command reads at most 16 pages and 1024 hosts of the route. Past that, it gives `outbound_truncated`.
  
  `certificate_untrusted` names a certificate that Node does not trust, or that does not name the host. For a private CA, set `NODE_EXTRA_CA_CERTS` to its PEM file.
  
  Each pass ends with the limit of one probe: one handshake from this machine at this time. Another region, runtime, or time can get another group. No line names a URL.
  
  The local rule of the CLI takes more hosts. A host is this machine when it is `localhost`, an address of `127.0.0.0/8`, `0.0.0.0`, `::1`, `::`, or an IPv4-mapped form of one of these. Before, an `http` base URL and an `http` `--registry` of `authtempo upgrade` took `localhost`, `127.0.0.1`, and `[::1]` only. Now each operator command takes an `http` base URL on each host of the rule. For such a base, the `https` check of `check` passes, where it failed with `base_not_https` before. A MySQL or libSQL URL on a new local form needs no TLS now. Each host that the old rule took gets the same result.
  
  The old rule refused some local forms in at least one place. They are `127.1`, `2130706433`, `0`, `localhost.`, `0.0.0.0`, `[::]`, and the IPv4-mapped forms. For an `http` base URL and `--registry`, each address of `127.0.0.0/8` other than `127.0.0.1` is new too.
  
  `check` refuses two flags that each read standard input (`-`), with a usage error.
  
  `@authtempo/cli/program` exports `probeDatabaseKeyAgreement` and the type `DatabaseProbeTarget`. The help of `--strict` names the new exception.
  
  `@authtempo/cli` exports the outbound input of `runChecks`: `OutboundTarget`, `DatabaseKeyAgreement`, `OUTBOUND_CHECK_ID`, `OUTBOUND_PROBE_LIMIT`, and `OUTBOUND_STRICT_KEEPS`.
  
  Breaking: `CheckId` has the new member `outbound_key_agreement`, and `CHECK_CODES` has its key. A `switch` over `CheckId` needs a branch for it. With `--outbound`, the `checks` of `CheckJson` hold such lines after the ten.
  
  Breaking: the `Io` interface of `@authtempo/cli/program` has the new member `databaseKeyAgreement`. A program that implements `Io` adds it. `probeDatabaseKeyAgreement` is the Node implementation.

### Patch Changes

- Updated dependencies [7a7455a]
  - @authtempo/core@0.9.0
  - @authtempo/adapter-d1@0.9.0
  - @authtempo/adapter-mysql@0.9.0
  - @authtempo/adapter-postgres@0.9.0
  - @authtempo/adapter-sqlite@0.9.0
  - @authtempo/compat-better-auth@0.9.0
  - @authtempo/import@0.9.0
  - @authtempo/legacy-hashes@0.9.0

## 0.8.0

### Patch Changes

- Updated dependencies [5a93c79]
- Updated dependencies [906c25c]
- Updated dependencies [5a93c79]
- Updated dependencies [906c25c]
  - @authtempo/compat-better-auth@0.8.0
  - @authtempo/core@0.8.0
  - @authtempo/import@0.8.0
  - @authtempo/adapter-d1@0.8.0
  - @authtempo/adapter-mysql@0.8.0
  - @authtempo/adapter-postgres@0.8.0
  - @authtempo/adapter-sqlite@0.8.0
  - @authtempo/legacy-hashes@0.8.0

## 0.7.0

### Minor Changes

- cca15ef: Breaking: compat migration 0019 serves core's schema version 22. It adds `trip_due_at` and `trip_owed` to `ta_agent_grant`, nullable with no default, so each grant of compat 18 owes no trip signal. It adds an index on `trip_due_at`. It adds the table `ta_agent_approval`, with no unique key, and with two indexes on (`grant_id`, `expires_at`) and (`user_id`, `expires_at`). No column of the new table has a default. The migration changes no Better Auth row. The text names `ta_` tables only, so it is the same for every naming and for both D1 variants. The new export is `compatMigration0019Sql`. Apply 0019 first, then deploy core 0.7. Do not run core 0.6.0 on the database after core 0.7 used it, also not in a gradual rollout or an old cron Worker.
  
  The storage refuses a database at compat 18. Core 0.6.0 deletes grant rows and keeps their approval rows, and no later step deletes those rows. A rollout where 0.6.0 and 0.7 run on one database at the same time has the same effect as a return to 0.6.0. After either, when each process runs 0.7, delete each row of `ta_agent_approval` whose `grant_id` names no row of `ta_agent_grant`, one time.
  
  Better Auth has no approval of an agent action. `agentApproval` is core's own table in a compat database, as `agentGrant` is. No foreign key names it, so a user delete on the Better Auth tables does not delete its rows. The account delete keeps them, and the sweep removes them.
  
  The CLI knows schema version 22 and compat version 19. `authtempo migrate --target d1 --tables compat` copies 0019. `authtempo generate` writes the new table, the two new columns, and the three new indexes.

### Patch Changes

- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
- Updated dependencies [cca15ef]
  - @authtempo/adapter-d1@0.7.0
  - @authtempo/adapter-postgres@0.7.0
  - @authtempo/adapter-mysql@0.7.0
  - @authtempo/adapter-sqlite@0.7.0
  - @authtempo/core@0.7.0
  - @authtempo/compat-better-auth@0.7.0
  - @authtempo/import@0.7.0
  - @authtempo/legacy-hashes@0.7.0

## 0.6.0

### Minor Changes

- daa9fd9: Breaking: compat migration 0018 serves core's schema version 21. It adds `seq` to `ta_agent_grant`, not null with the default 0, so each grant of compat 17 reads 0: no receipt. It adds `tainted_at` and `tainted_by` to `ta_agent_grant`, nullable with no default, so each grant of compat 17 reads clean. It adds the table `ta_agent_receipt`, with a unique key on `grant_id` and `seq` and two indexes. It adds the table `ta_agent_canary`, with a unique key on `value_hash` and two indexes. No column of the two new tables has a default. The migration changes no Better Auth row. The text names `ta_` tables only, so it is the same for every naming. The new export is `compatMigration0018Sql`.
  
  Apply 0018 before you deploy core at version 21. The storage refuses a database at compat 17.
  
  Better Auth has no receipt and no canary. `agentReceipt` and `agentCanary` are core's own tables in a compat database, as `agentGrant` is. No foreign key names them, so a user delete on the Better Auth tables does not delete their rows. The account delete keeps them, and the sweep removes them.
  
  The CLI knows schema version 21 and compat version 18. `authtempo migrate --target d1 --tables compat` copies 0018, and `authtempo generate` writes the two new tables and the three new columns.

### Patch Changes

- Updated dependencies [3883603]
- Updated dependencies [d232de0]
- Updated dependencies [13ccdba]
- Updated dependencies [70bac44]
- Updated dependencies [daa9fd9]
- Updated dependencies [6b6a94f]
- Updated dependencies [16cd884]
- Updated dependencies [f4ab267]
- Updated dependencies [6b6a94f]
  - @authtempo/adapter-d1@0.6.0
  - @authtempo/adapter-postgres@0.6.0
  - @authtempo/adapter-mysql@0.6.0
  - @authtempo/adapter-sqlite@0.6.0
  - @authtempo/core@0.6.0
  - @authtempo/compat-better-auth@0.6.0
  - @authtempo/import@0.6.0
  - @authtempo/legacy-hashes@0.6.0

## 0.5.0

### Minor Changes

- fcf1391: Breaking: `authtempo check` runs a tenth check, `key_agreement`, so each count and each list of checks has one more entry. With `--strict`, the command now exits 1 for a host that negotiates a classical key agreement, and on a Node that cannot offer the group.
  
  The check makes one TLS handshake with the host of the base URL. It offers the post-quantum group `X25519MLKEM768` first and three classical groups after it, as a browser does. It passes when the host chooses that group with TLS 1.3. A host with a classical group gives the skip `post_quantum_off`, and an `http` base gives the skip `no_tls`. `--strict` keeps the skip `no_tls`, as it keeps `compat_database`. The probe needs Node 24 or newer: an older Node gives the skip `runtime_no_ml_kem`.
  
  `runChecks` takes the probe as the new input `keyAgreement`. A caller that gives none gets the skip `no_tls_probe`. The `check` tool of the MCP server answers the new check, and it makes the handshake behind the same gate as its fetch.
- de544ed: The `jwks` check of `authtempo check` accepts ML-DSA-44 keys. It reads a key set of up to 262,144 bytes. Each other read keeps its limit of 65,536 bytes. The text of `jwks_bad_key` names ML-DSA-44.
  
  Breaking: the `jwks` check now fails with `jwks_private_part` for a key that holds a `priv` member. Remove the private member from the key set, and rotate the key.

### Patch Changes

- Updated dependencies [17997c7]
- Updated dependencies [de544ed]
  - @authtempo/core@0.5.0
  - @authtempo/adapter-d1@0.5.0
  - @authtempo/adapter-mysql@0.5.0
  - @authtempo/adapter-postgres@0.5.0
  - @authtempo/adapter-sqlite@0.5.0
  - @authtempo/compat-better-auth@0.5.0
  - @authtempo/import@0.5.0
  - @authtempo/legacy-hashes@0.5.0

## 0.4.2

### Patch Changes

- Updated dependencies [4f7b709]
  - @authtempo/adapter-sqlite@0.4.2
  - @authtempo/compat-better-auth@0.4.2
  - @authtempo/import@0.4.2
  - @authtempo/adapter-d1@0.4.2
  - @authtempo/adapter-mysql@0.4.2
  - @authtempo/adapter-postgres@0.4.2
  - @authtempo/core@0.4.2
  - @authtempo/legacy-hashes@0.4.2

## 0.4.1

### Patch Changes

- Updated dependencies [9f1cbda]
  - @authtempo/core@0.4.1
  - @authtempo/adapter-d1@0.4.1
  - @authtempo/adapter-mysql@0.4.1
  - @authtempo/adapter-postgres@0.4.1
  - @authtempo/adapter-sqlite@0.4.1
  - @authtempo/compat-better-auth@0.4.1
  - @authtempo/import@0.4.1
  - @authtempo/legacy-hashes@0.4.1

## 0.4.0

### Minor Changes

- 17d7f4e: Breaking: compat migration 0017 serves core's schema version 20. It adds `taClient` to Better Auth's `session` table, nullable with no default and no fill. The mapping reads it as core's field `client`, so a session of compat 16 reads null. The migration changes no row. The text names the session table, so tables with other names take the text of the new export `compatMigration0017Sql`.
  
  Apply 0017 before you deploy core at version 20. The storage refuses a database at compat 16.
  
  The CLI knows schema version 20 and compat version 17. `authtempo migrate --target d1 --tables compat` copies 0017, and `authtempo generate` writes the new column.

### Patch Changes

- c3cc101: The last line of `create-admin` no longer says "mailed link or code". It now says "prove the mailbox", because an app can turn the mailed proofs off.
- 55b0a04: The `workers-d1` template has a test of an app with a desktop client and a web client. The test signs in through the handoff with an own sign-in page, the email code, and the passkey. The template now lists `@authtempo/handoff` in its dev dependencies.
- Updated dependencies [5ad9350]
- Updated dependencies [17d7f4e]
- Updated dependencies [7a064d3]
- Updated dependencies [7e5dc99]
- Updated dependencies [4f3e51c]
- Updated dependencies [cbf24d1]
- Updated dependencies [0418a8f]
- Updated dependencies [da3f7ba]
- Updated dependencies [733c70a]
- Updated dependencies [4908561]
- Updated dependencies [6470f5b]
- Updated dependencies [e0d6afe]
  - @authtempo/adapter-d1@0.4.0
  - @authtempo/adapter-postgres@0.4.0
  - @authtempo/adapter-mysql@0.4.0
  - @authtempo/adapter-sqlite@0.4.0
  - @authtempo/compat-better-auth@0.4.0
  - @authtempo/core@0.4.0
  - @authtempo/import@0.4.0
  - @authtempo/legacy-hashes@0.4.0

## 0.3.0

### Minor Changes

- 1504884: Compat migration 0016 serves core's schema version 19. It adds the table `ta_agent_grant`, with a unique key on `path` and seven indexes. It adds `grant_id` to `ta_oauth_token`, nullable with no default, with an index. It adds `delegate_at` to `ta_oauth_consent`, nullable with no default. No column of the new table has a default, and the migration changes no row. The text names `ta_` tables only, so it is the same for every naming. The new export is `compatMigration0016Sql`.
  
  Apply 0016 before you deploy core at version 19.
  
  Better Auth has no agent grant. `agentGrant` is core's own table in a compat database, as `oauthToken` is.
  
  The CLI knows schema version 19 and compat version 16. `authtempo migrate --target d1 --tables compat` copies 0016, and `authtempo generate` writes the new table and column.

### Patch Changes

- Updated dependencies [7f8b440]
- Updated dependencies [fd2cb6f]
- Updated dependencies [1504884]
- Updated dependencies [7198cae]
- Updated dependencies [655f2fc]
- Updated dependencies [a9d839c]
- Updated dependencies [412799f]
- Updated dependencies [0098c6f]
- Updated dependencies [3b3fb43]
  - @authtempo/adapter-d1@0.3.0
  - @authtempo/adapter-postgres@0.3.0
  - @authtempo/adapter-mysql@0.3.0
  - @authtempo/adapter-sqlite@0.3.0
  - @authtempo/core@0.3.0
  - @authtempo/compat-better-auth@0.3.0
  - @authtempo/import@0.3.0
  - @authtempo/legacy-hashes@0.3.0

## 0.2.0

### Minor Changes

- 91c6bca: Add the command `authtempo audit export <base url> --organization <id> --format ndjson|csv`. It reads each page of `GET /operator/audit` for one organization with the operator secret, up to `--max-calls`. It writes one row per line to stdout. A CSV file starts with a header line and uses RFC 4180 quotes. A CSV cell that starts with `=`, `+`, `-`, `@`, a tab, or a carriage return starts with `'`, so a spreadsheet runs no formula. A spreadsheet with `;` as its list separator splits the line at each `;`, also inside quotes. So a `'` also goes after each `;` and each line break in a cell, before one of those characters. It also goes there before a quote or the cell end. The command takes no `--json`, because stdout holds the export. The rows of `audit list --json` now hold `organizationId`. A deployment before schema version 18 answers no such key, and the CLI then gives null.
- 1a22e8a: Breaking: the binary `authtempo-import` is removed. Run `authtempo import` instead.
  
  In place of `--postgres <url>`, give `--target postgres` with `--url-env <NAME>` or `--url-file <path>`. In place of `--d1-bundle <file>`, give `--target d1-bundle --out <file>`.
- d2be91f: Compat migration 0014 serves core's schema version 17. It adds `ta_sso_setup_link`, `ta_sso_test_run`, and `ta_sso_setup_session`. It adds `draft` (default false), `version` (default 1), and `setup_link_id` to `ta_sso_connection`, `setup_link_id` to `ta_sso_domain`, and `pending` (default false) and `setup_link_id` to `ta_scim_token`. It changes no row. The text names `ta_` tables only, so it is the same for every naming. The new export is `compatMigration0014Sql`.
  
  Apply 0014 before you deploy core at version 17.
  
  The CLI knows schema version 17 and compat version 14. `authtempo migrate --target d1 --tables compat` copies 0014, and `authtempo generate` writes the three new models.
- c657924: Compat migration 0015 serves core's schema version 18. It adds `organization_id` to `ta_operator_audit`. It adds `certificate_ends_at`, `expiry_stage`, `expiry_notice_at`, `last_success_at`, `last_failure_at`, and `last_failure_step` to `ta_sso_connection`. It adds `expiry_stage` and `expiry_notice_at` to `ta_scim_token` and `ta_sso_setup_link`. Each new column is nullable with no default, and the migration changes no row. The text names `ta_` tables only, so it is the same for every naming. The new export is `compatMigration0015Sql`.
  
  Apply 0015 before you deploy core at version 18.
  
  The shim refuses a Better Auth `ac` resource named `audit`, as it refuses `apiToken`. Core 18 owns `audit`, the organization audit. Give the app's resource another name. Core ignores the `audit` key of each stored row of `organizationRole.permission`, so an old dynamic role grants no `audit:read`. A role create or update that names `audit` answers `INVALID_RESOURCE`.
  
  The role `owner` now holds core's `audit:read`, as core's owner rank does. So an owner reads `GET /organizations/audit`, and each other role gets `forbidden_rank`. A role statement that names `audit` is refused at start.
  
  The CLI knows schema version 18 and compat version 15. `authtempo migrate --target d1 --tables compat` copies 0015, and `authtempo generate` writes the new columns.

### Patch Changes

- f6ce98f: The peer range of `postgres` is now `^3.4.9 || ^4.1.1`. An app can bring postgres.js 4.1.1 or later. The tests of both packages run on 3.4.9 and on 4.1.1.
  
  Versions 4.0.0 and 4.1.0 are outside the range. 4.1.0 sends a query through Hyperdrive that never answers. Before 4.1.1, a late statement of `sql.begin` can write after a rollback.
  
  Each function of the adapter now takes a `PostgresClient`, a type of the adapter that names only the calls it makes. The `Sql` types of the two majors do not fit each other, and the client of each major fits this type. The compat storage takes the same type.
  
  The Worker example for Postgres uses 4.1.1 and has a test that runs it in workerd. No test runs the Hyperdrive service yet.
  
  `authtempo init --stack workers-postgres` copies that example. So a new app of that stack gets `postgres` 4.1.1 and the workerd test. The CLI itself still connects with 3.4.9.
  
  Major 4 of postgres.js changes how the driver types a parameter. Read its upgrade guide for your own queries on the same client.
- Updated dependencies [c79bf6c]
- Updated dependencies [996480b]
- Updated dependencies [d2be91f]
- Updated dependencies [c657924]
- Updated dependencies [d182103]
- Updated dependencies [e386ff8]
- Updated dependencies [227d5c6]
- Updated dependencies [ee41ba3]
- Updated dependencies [b456151]
- Updated dependencies [bc4768d]
- Updated dependencies [8b3ccc6]
- Updated dependencies [2c2dcbd]
- Updated dependencies [7aa0599]
- Updated dependencies [1a22e8a]
- Updated dependencies [5a0384d]
- Updated dependencies [1b83f8c]
- Updated dependencies [04792aa]
- Updated dependencies [d64537a]
- Updated dependencies [1a22e8a]
- Updated dependencies [f6ce98f]
- Updated dependencies [01e1b69]
- Updated dependencies [35325a9]
- Updated dependencies [4d41f15]
  - @authtempo/core@0.2.0
  - @authtempo/adapter-d1@0.2.0
  - @authtempo/adapter-postgres@0.2.0
  - @authtempo/adapter-mysql@0.2.0
  - @authtempo/adapter-sqlite@0.2.0
  - @authtempo/compat-better-auth@0.2.0
  - @authtempo/import@0.2.0
  - @authtempo/legacy-hashes@0.2.0

## 0.1.1

### Patch Changes

- Updated dependencies
  - @authtempo/core@0.1.1
  - @authtempo/adapter-d1@0.1.1
  - @authtempo/adapter-mysql@0.1.1
  - @authtempo/adapter-postgres@0.1.1
  - @authtempo/adapter-sqlite@0.1.1
  - @authtempo/compat-better-auth@0.1.1
  - @authtempo/import@0.1.1
  - @authtempo/legacy-hashes@0.1.1

## 0.1.0

### Minor Changes

- b4cd250: A published scaffold takes the CLI as a dev dependency and runs each authtempo step with pnpm exec.
- 363963e: Add `authtempo upgrade`: it moves every authtempo package of an app to one version and prints the Breaking lines, the deprecations, and the migrate step.

### Patch Changes

- e770fa4: The transport rule of `migrate` and `check` now reads each form of the IPv6 loopback address `::1` as a loopback host. A libSQL URL such as `http://[0:0:0:0:0:0:0:1]:8080` no longer needs TLS. Another IPv6 address still needs TLS, and so does an IPv4-mapped address such as `::ffff:127.0.0.1`.
  
  The rule now refuses a MySQL host that is an IP address but not a loopback address, even with TLS. mysql2 checks the name `localhost` against the certificate of an IP host, so the URL must use the DNS name that the certificate carries.
- 901654f: The transport rule of `migrate` and `check` now reads a host with a tab, LF, or CR as no loopback host. mysql2 decodes such a character in the URL, such as `%09` in `mysql://u:p@%3A%3A%091/db`. That host now needs TLS, as any other remote host does.
  
  An IPv4 address with a leading zero in an octet, such as `127.0.0.08`, is no loopback host either. Such a host needs TLS too.
- d7f436f: The Node server of the `node` and `bun` scaffolds of `authtempo init` now rejects its promise when the listen fails. An example is a port that another process holds. Before this change, the error ended the process, and the test of the scaffold left its database. The test of the scaffold now tries at most three ports, and it tries a new port only when the listen fails with `EADDRINUSE`. When all three ports are in use, its failure line names the last port, not Postgres.
- 48a2484: Each package names its Node floor in `engines` and lists `CHANGELOG.md` in `files`. The floor is Node 22, or the higher floor that the package already had.
- Updated dependencies [a1c5ad8]
- Updated dependencies [552820d]
- Updated dependencies [8a8c319]
- Updated dependencies [48a2484]
- Updated dependencies [b8b54a4]
- Updated dependencies [abf1b79]
- Updated dependencies [d4bc280]
- Updated dependencies [28f0699]
- Updated dependencies [3f1c11c]
- Updated dependencies [762c5c3]
- Updated dependencies [d9fe45b]
- Updated dependencies [30e85d8]
- Updated dependencies [f513359]
- Updated dependencies [7762d73]
- Updated dependencies [39e5ca1]
- Updated dependencies [0347b96]
- Updated dependencies [b8b54a4]
- Updated dependencies [e239c83]
- Updated dependencies [28f0699]
- Updated dependencies [b6da6a3]
- Updated dependencies [552820d]
- Updated dependencies [abf1b79]
- Updated dependencies [f82781f]
- Updated dependencies [d9fe45b]
- Updated dependencies [30e85d8]
- Updated dependencies [a1c5ad8]
- Updated dependencies [f9e9b1d]
- Updated dependencies [f2f1af1]
- Updated dependencies [da31e0f]
- Updated dependencies [49a63d9]
- Updated dependencies [48a2484]
- Updated dependencies [108fbf5]
- Updated dependencies [8953ed5]
- Updated dependencies [db69d5f]
- Updated dependencies [f9781f3]
- Updated dependencies [ba9405b]
- Updated dependencies [48a2484]
- Updated dependencies [d3cc382]
  - @authtempo/adapter-d1@0.1.0
  - @authtempo/adapter-sqlite@0.1.0
  - @authtempo/compat-better-auth@0.1.0
  - @authtempo/core@0.1.0
  - @authtempo/adapter-postgres@0.1.0
  - @authtempo/adapter-mysql@0.1.0
  - @authtempo/import@0.1.0
  - @authtempo/legacy-hashes@0.1.0
