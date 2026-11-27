---
"@authtempo/core": patch
---

An access token with the claim `purpose` or `act` and no `gid` is now no token. `auth.caller` answers null for it, and introspection answers `{ active: false }`. Core writes these claims only with `gid`, so no token of core changes. `@authtempo/verify` refuses the same token.
