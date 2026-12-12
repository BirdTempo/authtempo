---
title: Know which connections are post-quantum.
description: ML-DSA-44 for the JWTs of core and for passkeys, and checks that read the key agreement of your host and of each outbound host that they can name.
page: /post-quantum/
---

`authtempo check` reads the [key agreement](/docs/concepts/post-quantum/#the-key-agreement-of-each-connection) of your host, `--outbound` adds each outbound host that it can name, and core can sign JWTs with ML-DSA-44.

## Recorded traffic is the risk today.

An attacker can record the TLS traffic of today and keep it. A later quantum computer opens each recorded session that used a classical key agreement. A sign-in request holds a password or a code, and its answer holds a session token. A signature has no such risk. An attacker can forge a classical signature from the day that a quantum computer exists, and not before. [The attack that starts today](/docs/concepts/post-quantum/#the-attack-that-starts-today) tells why the key agreement of TLS must change before the signatures.

## ML-DSA-44 for tokens and passkeys.

Set `jwtMint.alg` to `"ML-DSA-44"`, and core signs each JWT with the post-quantum signature of FIPS 204 and RFC 9964. The default stays `EdDSA`. The server that signs needs Node 24.7 or newer, or Workers with the flag `webcrypto_modern_algorithms`. Each server that checks the tokens needs ML-DSA-44 in its runtime too. ML-DSA-44 does not work with `oauth`: `createAuth` throws. [Switch to ML-DSA-44](/docs/operations/key-rotation/#switch-to-ml-dsa-44) gives the steps in their order.

`passkey.algorithms` takes `{COSE_ML_DSA_44}`, the COSE id of ML-DSA-44, when the Web Crypto of the runtime has that algorithm. The authenticator makes the key of a passkey, and most authenticators make classical keys. So a user needs an authenticator that makes an ML-DSA-44 key. [Passkeys](/docs/reference/config/#passkeys) gives the rule.

## Check the key agreement of your host.

`authtempo check` makes one TLS handshake from your machine with the host of your base URL. It offers `{POST_QUANTUM_GROUP}` before three classical groups, as a browser does. The check `key_agreement` passes when the host chooses `{POST_QUANTUM_GROUP}` with TLS 1.3. A classical group, or TLS 1.2, gives the skip `post_quantum_off`, and with `--strict` that skip is a failure. An `http` base URL gives the skip `no_tls`, and `--strict` keeps that skip. [key_agreement](/docs/reference/cli/check/#key_agreement) lists each code of the check.

## Check each outbound host by name.

`authtempo check --outbound` makes the same handshake with each outbound host that it can name, and gives one line `outbound_key_agreement` for each. It reads the hosts from the route `GET /operator/outbound` with the operator secret, from the database of `--target`, and from each `--outbound-host`. Each line starts with the host, the port, and its source, and no line names a URL. For a database hop, the probe sends the TLS request of the protocol, and no user and no password.

The route lists the hosts that the config and the rows name: social providers, OIDC connections of SSO, client key sets, and back-channel sign-out. Give each other host with `--outbound-host`, such as the hosts of mail, SMS, the captcha, the breach check, and OTLP. No list names the hosts of CIMD agents, because an agent gives its URL at run time. [The hosts that you give](/docs/reference/cli/check/#the-hosts-that-you-give) lists each host to give by hand.

A line passes, or gives a code, such as the skip `tls_optional` or the failure `starttls_refused`. With `--strict`, each skip of the outbound check is a failure, except `loopback`. A database URL on your machine gives `loopback` too, and fails `--strict` when the base URL is on another machine. [The outbound check](/docs/reference/cli/check/#outbound_key_agreement) lists each code.

Other parties choose some hosts, such as the `jwks_uri` of a client of dynamic registration. [Hosts that others choose](/docs/reference/cli/check/#hosts-that-others-choose) tells how to run the check for them. Run `authtempo check --outbound` after each deploy and on a schedule, because a provider can change its group with no deploy of yours.

## What stays classical.

Core hashes each token with SHA-256, keys each code with HMAC-SHA256, and seals each secret with AES-256-GCM. A quantum computer does not break them: its search halves the strength in bits, so a key of 256 bits keeps 128. [The three kinds](/docs/concepts/post-quantum/#the-three-kinds) gives the risk of each kind of cryptography.

Some parts stay classical, and core cannot change them: the certificate of the host, the ID tokens of social and SSO providers, and SAML signatures. ML-DSA-44 does not work with `oauth`, so an app with the OAuth provider signs its JWTs with a classical signature. No API of Workers shows the group of a `fetch`, so authtempo gives no signal for that hop. [What stays open](/docs/concepts/post-quantum/#what-stays-open) lists each point that stays open.

On Node, the key agreement report of core reads the group of each new outbound connection that the runtime shows. It says `unknown` where the runtime names no group. A database driver that connects in plain and then upgrades to TLS, as the Postgres wire protocol does, is judged by its plain socket only. So the hop to the database stays `unknown`, and `authtempo check --outbound` is its evidence. On the measured Node versions with OpenSSL 3.0, a TLS socket of `tls.connect` gives no event, and the report says so at its start. [The report of a running process](/docs/concepts/post-quantum/#the-report-of-a-running-process) gives each answer, and [the key agreement report](/docs/reference/runtimes/#the-key-agreement-report) lists each measured Node version.

## One handshake, one machine, one time.

Each check reads one handshake from one machine at one time. A pass shows what the host chooses when your machine offers the group. Another region, runtime, or time can get another group. A pass does not show what your deployment offers, or the group of the `fetch` of a Worker, which leaves from the edge. [The limit of one probe](/docs/reference/cli/check/#the-limit-of-one-probe) lists each hop that a pass does not show.
