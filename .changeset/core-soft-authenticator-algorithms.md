---
"@authtempo/core": minor
---

The soft authenticator of `@authtempo/core/testing` makes RS256 and EdDSA keys. Set the new option `algorithm` to `"RS256"` or `"EdDSA"`. The default stays `"ES256"`. An RS256 key is RSASSA-PKCS1-v1_5 of 2048 bits with SHA-256. An EdDSA key is Ed25519. Each signature of RS256 and EdDSA is raw, as WebAuthn sends it.
