---
"@authtempo/core": minor
---

The default WebAuthn seam takes `passkey.algorithms`. The registration options offer exactly the list, in its order. Before the library verify, the seam reads the key algorithm of the registration response. A key outside the list throws `PasskeyAlgorithmError`. The library verify gets the list too. The new seam member `credentialAlgorithm` reads the COSE algorithm id of stored key bytes, or gives null. With this member, `passkey.algorithms` and the default seam start without a `ConfigError`.
