---
"@authtempo/core": minor
---

Add four config keys and the value `magicLink: false`. Each is off by default, so a config that sets none of them works as before.

- `passkey.algorithms` lists the COSE algorithm ids that a passkey may use. `createAuth` refuses an empty list, an id given twice, a value that is not an integer, and an id outside `COSE_ALGORITHMS`. A `webauthn` seam needs the new member `credentialAlgorithm` while the list is set.
- `handoff.redirects` lists 1 to 16 exact https redirects. Each is in normal form, with no fragment, no query, and no user name or password, on an origin of `trustedOrigins`.
- `handoff.clients` maps 1 to 16 labels to their redirects. Each label matches `HANDOFF_CLIENT_RE`. One redirect is in the list of one label only.
- `handoff.browserSession` is `"keep"` or `"single-use"`. The default is `"keep"`.
- `magicLink: false` turns the magic link off. `createAuth` refuses it when no sign-in method stays on, and when core's sign-in page has no method on it.

The package also exports `COSE_ALGORITHMS`, `HANDOFF_CLIENT_RE`, `PasskeyAlgorithmError`, and the type `MagicLinkConfig`.

Breaking: `createAuth` throws for `magicLink: null`. Version 0.3.0 read it as no key. Remove the key, or pass an object or `false`.
