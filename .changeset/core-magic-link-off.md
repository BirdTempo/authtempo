---
"@authtempo/core": minor
"@authtempo/compat-better-auth": patch
---

`magicLink: false` now turns the magic link off. A config with no `magicLink` key works as before.

- The three link routes do not mount. A request gets the answer of a route that does not exist: 404 `not_found`.
- `api.requestMagicLink` and `api.verifyMagicLink` answer `not_found`. They send no mail and write no row.
- Core's sign-in page, for the handoff and for the sign-in step of the OAuth provider, shows no link form and has no link script.
- The OpenAPI tag `magicLink` names the config key `magicLink`, with the default on.
- The link life, the link builder, and the confirm page keep their defaults. The password verify link, the address change, the invitation page, and the handoff start read them.

`@authtempo/compat-better-auth`: no change of behaviour. Two comments now state the rule.
