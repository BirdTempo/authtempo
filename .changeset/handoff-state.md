---
"@authtempo/handoff": minor
"@authtempo/compat-better-auth": minor
---

Breaking: createHandoff sends a state and refuses a returned URL without the same state. Use a core of the same version.

Each `signIn()` makes a new state of 43 base64url characters and sends it on the start URL. The returned URL must hold one `state`, equal to the sent state byte for byte. A returned URL with no state, an empty state, two states, or another state answers the new code `state_mismatch`, and no redeem call happens. `HandoffCode` gets `state_mismatch`.

`createHandoff` takes `client`, the label of the API's `handoff.clients`. The start URL sends it as one `client` parameter. A label that does not match `^[a-z0-9-]{1,32}$`, an empty one included, throws at construction. `startUrl(challenge, state?)` adds `state` only when given.

The compat client answers `state_mismatch` with `INVALID_REDIRECT_URL` and status 403, as it answers `redirect_mismatch`.
