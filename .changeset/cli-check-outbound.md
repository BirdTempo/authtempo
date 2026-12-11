---
"@authtempo/cli": minor
---

`authtempo check <base url> --outbound` checks the TLS key agreement of each outbound host of a deployment. It adds one line `outbound_key_agreement` for each host, after the ten checks. A line passes when the host chooses `X25519MLKEM768` with TLS 1.3. Without `--outbound`, the command runs the ten checks only.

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
