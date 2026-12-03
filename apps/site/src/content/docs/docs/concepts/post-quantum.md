---
title: Post-quantum cryptography
description: What a quantum computer can do to an authtempo deployment, what it cannot do, and the check that reads the key agreement of your host.
type: explanation
sources:
  - packages/cli/src/checks.ts
  - packages/cli/src/key-agreement.ts
  - packages/core/src/primitives/aead.ts
  - packages/core/src/primitives/jwk.ts
  - packages/core/src/primitives/cose-algorithms.ts
---

**For:** a security reviewer, or an operator who must state what a quantum computer can do to a deployment.

**What it does:** this page explains the kinds of cryptography in a deployment, the risk of each, and the key agreement check.

## Before you start

- Read [The threat model](/docs/concepts/threat-model/) for the attackers and the assets.

## The attack that starts today

No quantum computer breaks a key today. But an attacker can record the TLS traffic of today and keep it. A later quantum computer opens each recorded session that used a classical key agreement. A sign-in request holds a password or a code, and its answer holds a session token. So the key agreement of TLS is the first part to change.

A signature has no such risk. To forge a signature, the attacker needs the quantum computer on the day of the forgery.

## The three kinds

| Kind | Where | What a quantum computer does |
| --- | --- | --- |
| Symmetric keys and hashes | The token hashes, the keyed hashes, the sealed values, and the password hash | It does not break them. Its search halves the strength in bits, so a key of 256 bits keeps 128. |
| Key agreement | The TLS handshake of each connection | It opens a recorded session of a classical group. The hybrid group `X25519MLKEM768` stops that. |
| Signatures | The JWTs that core signs, the passkeys, and the certificate of the host | It forges a classical signature, but only from the day that it exists. |

Core stores the SHA-256 of each token. It keys each code with HMAC-SHA256, and it seals each secret with AES-256-GCM. The keys come from the app secret. Make the app secret with `openssl rand -base64 32`, which gives 256 bits.

## The key agreement of each connection

Core does not end TLS. The host, the runtime, or the driver sets the group of each connection.

| Connection | Who sets the group | Who checks it |
| --- | --- | --- |
| A browser to the API | The server or the proxy that ends TLS | `authtempo check` |
| The API to a provider | The runtime and the provider | No check of authtempo |
| The API to its database | The runtime, the driver, and the database | No check of authtempo |

A connection has the group only when the two sides offer it. A browser of 2025 or later offers it first. An older client gets a classical group, and no setting of the host changes that.

Cloudflare states that each zone offers the group with TLS 1.3 by default. A default of a supplier can change, so do not take the statement as proof. Run the check.

## The check

`authtempo check` makes one TLS handshake with the host of the base URL. It offers `X25519MLKEM768` first and three classical groups after it, as a browser does. The check `key_agreement` passes when the host chooses that group with TLS 1.3. A host with a classical group gives the skip `post_quantum_off`.

```sh
authtempo check https://api.example.com --strict
```

With `--strict`, that skip is a failure, and the command exits 1. Run it after each deploy when you promise the group to your users. [authtempo check](/docs/reference/cli/check/#key_agreement) lists each code of the check.

## The signatures

- **The JWTs of core.** `jwtMint.alg` takes `EdDSA`, `ES256`, `RS256`, or `ML-DSA-44`. The default stays `EdDSA`. The first three are classical, and `ML-DSA-44` is post-quantum. `ML-DSA-44` does not work with `oauth`: `createAuth` throws. [Switch to ML-DSA-44](/docs/operations/key-rotation/#switch-to-ml-dsa-44) gives the steps.
- **The passkeys.** `passkey.algorithms` takes `-48`, the id of ML-DSA-44, when the Web Crypto of the runtime has that algorithm. [Configuration](/docs/reference/config/) gives the rule.
- **The certificate of the host.** It has a classical signature. The check does not read it.

## What stays open

- With a classical `jwtMint.alg`, a forged JWT is possible from the day that a quantum computer exists. A recorded JWT gives the attacker no key before that day. An app with `oauth` cannot set `ML-DSA-44`, so this point stays open for it.
- With `ML-DSA-44`, a JWT has one signature and no classical one beside it. A defect in ML-DSA has no second signature behind it.
- No check of authtempo reads the connection to a provider or to the database.
- The check reads one handshake from one machine. A host that serves another group to another region passes the check.

## Next

- [authtempo check](/docs/reference/cli/check/)
- [The threat model](/docs/concepts/threat-model/)
- [Deploy](/docs/operations/deploy/)
